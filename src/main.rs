use clap::Parser;
use hostmcp::cli::daemon::{config_for, manage_command, query_running_state, start_instance};
use hostmcp::cli::menu::{run_menu, MenuOutcome};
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
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let parsed = match parse_cli(cli) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = dispatch(parsed).await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn dispatch(cmd: ParsedCommand) -> Result<(), String> {
    match cmd {
        ParsedCommand::Stdio { opts } => run_stdio_mode(opts).await,
        ParsedCommand::Status { profile, lang } => manage_command("status", &profile, lang).await,
        ParsedCommand::Url { profile, lang } => manage_command("url", &profile, lang).await,
        ParsedCommand::Stop { profile, lang } => manage_command("stop", &profile, lang).await,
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
                let is_running = query_running_state(&opts.profile).await.is_some();
                let stdin = std::io::stdin();
                let stdout = std::io::stdout();
                let mut reader = stdin.lock();
                let mut writer = stdout.lock();
                match run_menu(cfg, opts.lang, is_running, &mut reader, &mut writer) {
                    MenuOutcome::Start(next) => cfg = next,
                    MenuOutcome::Stop => return manage_command("stop", &opts.profile, opts.lang).await,
                    MenuOutcome::Cancel => return Ok(()),
                }
            }
            start_instance(cfg, opts.lang, &opts.lang_raw).await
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
        return Err(opts
            .lang
            .t("Invalid configuration", "配置无效", "設定が無効です")
            .to_string());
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
