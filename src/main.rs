use clap::Parser;
use hostmcp::cli::completions;
use hostmcp::cli::daemon::{config_for, manage_command_sync, manage_command_sync_json, query_running_state_sync, start_instance};
use hostmcp::cli::menu::{run_menu_with_status, MenuOutcome};
use hostmcp::cli::ops;
use hostmcp::cli::service::manage_service;
use hostmcp::cli::{parse_cli, Cli, NormalizedOpts, ParsedCommand};
use hostmcp::core::audit::AuditLogger;
use hostmcp::core::auth::AuthService;
use hostmcp::core::config::{resolve_profile_home, ConfigOptions, RuntimeConfig};
use hostmcp::core::logging::ensure_private_dir;
use hostmcp::core::port_proxy::PortProxy;
use hostmcp::core::types::AccessMode;
use hostmcp::mcp::stdio::run_stdio;
use hostmcp::tools::ToolRegistry;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;

fn build_runtime(worker_threads: usize) -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to initialize async runtime: {e}"))
}

fn main() {
    let cli = Cli::parse();
    let parsed = match parse_cli(cli) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = dispatch(parsed) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn dispatch(cmd: ParsedCommand) -> Result<(), String> {
    match cmd {
        ParsedCommand::Stdio { opts } => {
            let rt = build_runtime(2)?;
            rt.block_on(run_stdio_mode(opts))
        }
        ParsedCommand::Status { profile, lang, json } => manage_command_sync_json("status", &profile, lang, json),
        ParsedCommand::Url { profile, lang, json } => manage_command_sync_json("url", &profile, lang, json),
        ParsedCommand::Stop { profile, lang, json } => manage_command_sync_json("stop", &profile, lang, json),
        ParsedCommand::Ps { lang, json } => ops::cmd_ps(json, lang),
        ParsedCommand::Doctor { lang, json } => ops::cmd_doctor(json, lang),
        ParsedCommand::Connect { target, apply, stdio, name, profile, lang, json } => {
            ops::cmd_connect(target.as_deref(), apply, stdio, &name, &profile, json, lang)
        }
        ParsedCommand::Logs { lines, follow, profile, lang } => ops::cmd_logs(&profile, lines, follow, lang),
        ParsedCommand::Audit { lines, follow, profile, lang, json } => ops::cmd_audit(&profile, lines, follow, json, lang),
        ParsedCommand::Reload { profile, lang, json } => ops::cmd_reload(&profile, json, lang),
        ParsedCommand::Restart { profile, lang, lang_raw } => {
            let _ = manage_command_sync("stop", &profile, lang);
            let opts = NormalizedOpts {
                lang,
                lang_raw: lang_raw.clone(),
                profile,
                mode: None,
                root: None,
                port: None,
                tunnel: None,
                daemon: None,
                resume: true,
                cf_token: None,
                cf_hostname: None,
                cf_relogin: false,
                frp_server: None,
                frp_port: None,
                frp_token: None,
                frp_domain: None,
                ts_authkey: None,
                ts_hostname: None,
            };
            let cfg = config_for(&opts)?;
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 8);
            let rt = build_runtime(workers)?;
            rt.block_on(start_instance(cfg, lang, &lang_raw, false))
        }
        ParsedCommand::RotateKey { profile, lang, json } => ops::cmd_rotate_key(&profile, json, lang),
        ParsedCommand::Completions { shell } => {
            print!("{}", completions::generate(&shell)?);
            Ok(())
        }
        ParsedCommand::Ui { no_open, profile, lang } => ops::cmd_ui(&profile, no_open, lang),
        ParsedCommand::ServiceInstall { profile, lang } => {
            manage_service(true, &profile, lang)?;
            println!("{}", lang.t("Done", "已完成", "完了"));
            Ok(())
        }
        ParsedCommand::ServiceUninstall { profile, lang } => {
            manage_service(false, &profile, lang)?;
            println!("{}", lang.t("Done", "已完成", "完了"));
            Ok(())
        }
        ParsedCommand::Start { opts, interactive } => {
            let mut cfg = config_for(&opts)?;
            if interactive && std::env::var("HOSTMCP_DAEMON_HANDSHAKE").is_err() {
                if !std::io::stdin().is_terminal() {
                    return Err(format!(
                        "{}\nCause: interactive wizard requires a TTY on stdin.\nNext: pass explicit flags (e.g. `hostmcp start --local-only --read-only -r . -d`, `hostmcp --tunnel cloudflare_auth`) or run `hostmcp --help`.",
                        opts.lang.t(
                            "Interactive mode requires a terminal",
                            "交互模式需要终端环境",
                            "対話モードには端末が必要です",
                        )
                    ));
                }
                let running = query_running_state_sync(&opts.profile);
                let is_running = running.is_some();
                let banner = running.as_ref().map(|r| format!("Running PID {} · {}", r.pid, r.url));
                let saved_exists = resolve_profile_home(&opts.profile).join("cli.json").is_file();
                let stdin = std::io::stdin();
                let stdout = std::io::stdout();
                let mut reader = stdin.lock();
                let mut writer = stdout.lock();
                match run_menu_with_status(cfg, opts.lang, is_running, banner.as_deref(), saved_exists, &mut reader, &mut writer) {
                    MenuOutcome::Start(next) => cfg = next,
                    MenuOutcome::Stop => return manage_command_sync("stop", &opts.profile, opts.lang),
                    MenuOutcome::Cancel => return Ok(()),
                }
            }
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 8);
            let rt = build_runtime(workers)?;
            rt.block_on(start_instance(cfg, opts.lang, &opts.lang_raw, interactive))
        }
    }
}

async fn run_stdio_mode(opts: NormalizedOpts) -> Result<(), String> {
    let mode = opts.mode.unwrap_or(AccessMode::Read);
    let root = opts
        .root
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).display().to_string());
    let root_path = PathBuf::from(&root);
    if !root_path.is_absolute() || !root_path.is_dir() {
        return Err(format!(
            "{}\nCause: root \"{}\" must be an existing absolute directory.\nNext: run `hostmcp stdio -r <existing-dir>`.",
            opts.lang.t("Invalid configuration", "配置无效", "設定が無効です"),
            root
        ));
    }
    let profile_home = resolve_profile_home(&opts.profile);
    let stdio_dir = profile_home.join("stdio");
    ensure_private_dir(&stdio_dir).map_err(|e| e.to_string())?;

    let full = if mode == AccessMode::Full { "1" } else { "0" };
    let mut overrides = BTreeMap::new();
    overrides.insert("PORT".into(), "0".into());
    overrides.insert("CONNECTION_MODE".into(), "local".into());
    overrides.insert("TUNNEL_MODE".into(), "stdio".into());
    overrides.insert("HOSTMCP_ROOTS".into(), root.clone());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), stdio_dir.display().to_string());
    overrides.insert("HOSTMCP_INSTANCE_ID".into(), opts.profile.instance_id("stdio"));
    overrides.insert("ALLOW_WRITES".into(), if mode == AccessMode::Read { "0" } else { "1" }.into());
    overrides.insert("ALLOW_SHELL".into(), full.into());
    overrides.insert("ALLOW_UNSAFE_SHELL".into(), full.into());
    overrides.insert("ALLOW_GUI".into(), full.into());
    overrides.insert("ALLOW_SCREENSHOT".into(), full.into());
    overrides.insert("ALLOW_OPEN".into(), full.into());
    if !opts.lang_raw.is_empty() {
        overrides.insert("HOSTMCP_LANG".into(), opts.lang_raw.clone());
    }

    let config = RuntimeConfig::load(ConfigOptions {
        cwd: root_path,
        env_overrides: overrides,
        env_file_override: Some(stdio_dir.join(".env")),
    });
    let st = config.snapshot();
    let audit = AuditLogger::new(&st.audit_dir);
    let auth = AuthService::new(config.clone());
    let port_proxy = PortProxy::new(config.clone());
    let (tx, _) = broadcast::channel(16);
    let registry = ToolRegistry::new(config, auth, audit, port_proxy, Arc::new(tx));
    run_stdio(registry).await.map_err(|e| e.to_string())
}
