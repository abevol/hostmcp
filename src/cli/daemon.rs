use crate::cli::NormalizedOpts;
use crate::core::audit::AuditLogger;
use crate::core::auth::AuthService;
use crate::core::config::{resolve_profile_home, ConfigOptions, RuntimeConfig};
use crate::core::coord::{
    is_pid_alive, pick_available_port, register_active_instance, resolve_coord_dir, terminate_pid,
    unregister_active_instance, ActiveInstanceRecord,
};
use crate::core::logging::{
    append_bounded_log, bound_existing_log, ensure_private_dir, read_json_file, write_json_atomic,
    LOG_LIMIT_BYTES,
};
use crate::core::port_proxy::PortProxy;
use crate::core::types::{AccessMode, CliLang, ConnectionMode, PidRecord, ProfileSlug, SavedCliConfig, TunnelProvider};
use crate::mcp::http::{build_router, AppState};
use crate::tools::ToolRegistry;
use crate::tunnel::supervisor::TunnelSupervisor;
use crate::tunnel::{start_tunnel, TunnelConfig};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HandshakeMsg {
    Info { message: String },
    Ready { url: String, provider: String },
    Error { message: String },
}

pub fn config_for(opts: &NormalizedOpts) -> Result<SavedCliConfig, String> {
    let base_dir = resolve_profile_home(&opts.profile);
    let prior = if opts.resume {
        read_json_file::<SavedCliConfig>(&base_dir.join("cli.json"))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                opts.lang
                    .t("No saved configuration", "尚无已保存的配置", "保存済みの設定がありません")
                    .to_string()
            })?
    } else {
        let cwd = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .display()
            .to_string();
        SavedCliConfig {
            mode: AccessMode::Read,
            root: cwd,
            daemon: true,
            port: 8787,
            tunnel: TunnelProvider::Local,
            profile: opts.profile.as_str().to_string(),
            secret_key: None,
            cf_token: None,
            cf_hostname: None,
            frp_server: None,
            frp_port: None,
            frp_token: None,
            frp_domain: None,
            ts_auth_key: None,
            ts_hostname: None,
        }
    };

    Ok(SavedCliConfig {
        mode: opts.mode.unwrap_or(prior.mode),
        root: opts.root.clone().unwrap_or(prior.root),
        daemon: opts.daemon.unwrap_or(prior.daemon),
        port: opts.port.unwrap_or(prior.port),
        tunnel: opts.tunnel.unwrap_or(prior.tunnel),
        profile: if opts.profile.is_empty() {
            prior.profile
        } else {
            opts.profile.as_str().to_string()
        },
        secret_key: prior.secret_key,
        cf_token: opts.cf_token.clone().or(prior.cf_token),
        cf_hostname: opts.cf_hostname.clone().or(prior.cf_hostname),
        frp_server: opts.frp_server.clone().or(prior.frp_server),
        frp_port: opts.frp_port.or(prior.frp_port),
        frp_token: opts.frp_token.clone().or(prior.frp_token),
        frp_domain: opts.frp_domain.clone().or(prior.frp_domain),
        ts_auth_key: opts.ts_authkey.clone().or(prior.ts_auth_key),
        ts_hostname: opts.ts_hostname.clone().or(prior.ts_hostname),
    })
}

pub async fn query_running_state(profile: &ProfileSlug) -> Option<PidRecord> {
    let base_dir = resolve_profile_home(profile);
    let rec = read_json_file::<PidRecord>(&base_dir.join("cli.pid.json")).ok().flatten()?;
    if !is_pid_alive(rec.pid) {
        return None;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1500))
        .build()
        .ok()?;
    let resp = client
        .get(format!("http://127.0.0.1:{}/__local_admin/state", rec.port))
        .header("x-secret-key", &rec.key)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    if body.get("pid").and_then(|v| v.as_u64()) == Some(rec.pid as u64) {
        Some(rec)
    } else {
        None
    }
}

pub async fn manage_command(cmd: &str, profile: &ProfileSlug, lang: CliLang) -> Result<(), String> {
    let active = query_running_state(profile).await;
    let Some(inst) = active else {
        if cmd == "url" {
            return Err(lang
                .t("No running instance", "没有运行中的实例", "稼働中のインスタンスがありません")
                .to_string());
        }
        println!("{}", lang.t("Stopped", "已停止", "停止済み"));
        return Ok(());
    };

    match cmd {
        "stop" => {
            if let Ok(client) = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(1500))
                .build()
            {
                let _ = client
                    .post(format!("http://127.0.0.1:{}/__local_admin/shutdown", inst.port))
                    .header("x-secret-key", &inst.key)
                    .send()
                    .await;
            }
            for _ in 0..60 {
                if !is_pid_alive(inst.pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if is_pid_alive(inst.pid) {
                #[cfg(unix)]
                {
                    let _ = terminate_pid(inst.pid, false);
                    for _ in 0..40 {
                        if !is_pid_alive(inst.pid) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                if is_pid_alive(inst.pid) {
                    let _ = terminate_pid(inst.pid, true);
                    for _ in 0..60 {
                        if !is_pid_alive(inst.pid) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            if is_pid_alive(inst.pid) {
                return Err(lang
                    .t("Stop timed out", "停止超时", "停止がタイムアウトしました")
                    .to_string());
            }
            let pid_file = resolve_profile_home(profile).join("cli.pid.json");
            let _ = fs::remove_file(pid_file);
            println!("{}", lang.t("Stopped", "已停止", "停止しました"));
        }
        "url" => println!("{}", inst.url),
        _ => println!(
            "{} PID {} {}",
            lang.t("Running", "运行中", "稼働中"),
            inst.pid,
            inst.url
        ),
    }
    Ok(())
}

fn validate_config(cfg: &SavedCliConfig, lang: CliLang) -> Result<Vec<PathBuf>, String> {
    let roots = cfg.split_roots();
    if cfg.port == 0
        || roots.is_empty()
        || roots.iter().any(|r| !r.is_absolute() || !r.is_dir())
    {
        return Err(lang
            .t("Invalid configuration", "配置无效", "設定が無効です")
            .to_string());
    }
    Ok(roots)
}

fn parse_handshake_env() -> Option<(SocketAddr, String)> {
    let raw = std::env::var("HOSTMCP_DAEMON_HANDSHAKE").ok()?;
    let (addr_s, tok) = raw.split_once('|')?;
    let addr: SocketAddr = addr_s.parse().ok()?;
    Some((addr, tok.to_string()))
}

async fn send_handshake(stream_opt: &mut Option<TcpStream>, token: &str, msg: &HandshakeMsg) {
    let Some(stream) = stream_opt.as_mut() else {
        return;
    };
    let line = format!("{token} {}\n", serde_json::to_string(msg).unwrap_or_default());
    let _ = stream.write_all(line.as_bytes()).await;
    let _ = stream.flush().await;
}

pub async fn start_instance(cfg: SavedCliConfig, lang: CliLang, lang_raw: &str) -> Result<(), String> {
    let profile = ProfileSlug::parse(&cfg.profile);
    let _roots = validate_config(&cfg, lang)?;
    let profile_home = resolve_profile_home(&profile);
    ensure_private_dir(&profile_home).map_err(|e| e.to_string())?;

    if query_running_state(&profile).await.is_some() {
        return Err(lang
            .t("Already running", "已有实例运行中", "すでにインスタンスが稼働中です")
            .to_string());
    }

    let handshake_env = parse_handshake_env();
    if cfg.daemon && handshake_env.is_none() {
        return spawn_detached_daemon(&cfg, &profile, &profile_home, lang, lang_raw).await;
    }

    let log_file = profile_home.join("cli.log");
    if handshake_env.is_some() {
        let _ = bound_existing_log(&log_file, LOG_LIMIT_BYTES);
    }

    let lock_path = profile_home.join("cli-start.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| e.to_string())?;
    if lock_file.try_lock().is_err() {
        return Err(lang
            .t("Already running", "已有实例运行中", "すでにインスタンスが稼働中です")
            .to_string());
    }

    if query_running_state(&profile).await.is_some() {
        return Err(lang
            .t("Already running", "已有实例运行中", "すでにインスタンスが稼働中です")
            .to_string());
    }

    let mut hs_stream = None;
    let mut hs_token = String::new();
    if let Some((addr, tok)) = handshake_env {
        hs_token = tok;
        hs_stream = TcpStream::connect(addr).await.ok();
    }

    let res = run_server(cfg, &profile, &profile_home, lang_raw, &mut hs_stream, &hs_token, &log_file).await;
    if let Err(ref err) = res {
        let _ = append_bounded_log(&log_file, format!("[{}] {err}\n", Utc::now().to_rfc3339()).as_bytes(), false, LOG_LIMIT_BYTES);
        send_handshake(&mut hs_stream, &hs_token, &HandshakeMsg::Error { message: err.clone() }).await;
    }
    drop(lock_file);
    res
}

async fn spawn_detached_daemon(
    cfg: &SavedCliConfig,
    profile: &ProfileSlug,
    profile_home: &Path,
    lang: CliLang,
    lang_raw: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let hs_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let token = uuid::Uuid::new_v4().simple().to_string();

    let mut cmd_args = vec![
        "start".to_string(),
        "--resume".to_string(),
        "--daemon".to_string(),
    ];
    if !lang_raw.is_empty() {
        cmd_args.push("--lang".into());
        cmd_args.push(lang_raw.to_string());
    }
    if !profile.is_empty() {
        cmd_args.push("--profile".into());
        cmd_args.push(profile.as_str().to_string());
    }
    write_json_atomic(&profile_home.join("cli.json"), cfg).map_err(|e| e.to_string())?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&cmd_args)
        .env("HOSTMCP_DAEMON_HANDSHAKE", format!("{hs_addr}|{token}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::{
            SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Console::{
            GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        unsafe {
            for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let h = GetStdHandle(id);
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let wait_secs = match cfg.tunnel {
        TunnelProvider::Local => 30,
        TunnelProvider::TailscaleFunnel => 180,
        _ => 60,
    };

    let result = tokio::time::timeout(Duration::from_secs(wait_secs), async {
        let (sock, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut lines = BufReader::new(sock).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Some((tok, payload)) = line.split_once(' ') else { continue };
            if tok != token { continue; }
            let Ok(msg) = serde_json::from_str::<HandshakeMsg>(payload) else { continue };
            match msg {
                HandshakeMsg::Info { message } => eprintln!("{message}"),
                HandshakeMsg::Ready { url, .. } => return Ok(url),
                HandshakeMsg::Error { message } => return Err(message),
            }
        }
        Err(format!(
            "{}{}",
            lang.t("Startup failed, see ", "启动失败，查看 ", "起動に失敗しました。ログを確認してください: "),
            profile_home.join("cli.log").display()
        ))
    })
    .await;

    match result {
        Ok(Ok(url)) => {
            println!("{url}");
            Ok(())
        }
        Ok(Err(err)) => {
            let _ = child.kill();
            Err(err)
        }
        Err(_) => {
            let _ = child.kill();
            Err(lang
                .t("Startup timed out", "启动超时", "起動がタイムアウトしました")
                .to_string())
        }
    }
}

pub fn format_tunnel_mcp_url(origin: &str, secret_key: &str) -> String {
    format!(
        "{origin}/mcp?secret-key={}",
        crate::core::encode_query_component(secret_key)
    )
}

async fn run_server(
    cfg: SavedCliConfig,
    profile: &ProfileSlug,
    profile_home: &Path,
    lang_raw: &str,
    hs_stream: &mut Option<TcpStream>,
    hs_token: &str,
    log_file: &Path,
) -> Result<(), String> {
    let coord_dir = resolve_coord_dir();
    let instance_id = profile.instance_id("cli");
    let pid_file = profile_home.join("cli.pid.json");
    let default_pid = resolve_profile_home(&ProfileSlug::default()).join("cli.pid.json");
    let is_daemon = hs_stream.is_some();

    let report_info = |msg: &str| {
        if is_daemon {
            let _ = append_bounded_log(log_file, format!("[{}] {msg}\n", Utc::now().to_rfc3339()).as_bytes(), false, LOG_LIMIT_BYTES);
        } else {
            eprintln!("{msg}");
        }
    };

    let port_pick = pick_available_port(
        Some(cfg.port),
        &[],
        &coord_dir,
        std::process::id(),
        &profile_home.display().to_string(),
        &[default_pid, pid_file.clone()],
    )
    .await;
    let mut bound_port = port_pick.port;
    if port_pick.changed {
        let info = format!(
            "Port {} occupied; switched to {bound_port}",
            port_pick.previous_port.unwrap_or(cfg.port)
        );
        report_info(&info);
        send_handshake(hs_stream, hs_token, &HandshakeMsg::Info { message: info }).await;
    }

    let listener = match TcpListener::bind(("127.0.0.1", bound_port)).await {
        Ok(l) => l,
        Err(_) => {
            let retry = pick_available_port(None, &[bound_port], &coord_dir, std::process::id(), &profile_home.display().to_string(), &[]).await;
            bound_port = retry.port;
            TcpListener::bind(("127.0.0.1", bound_port)).await.map_err(|e| e.to_string())?
        }
    };

    let is_local = cfg.tunnel == TunnelProvider::Local;
    let secret_key = cfg
        .secret_key
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let first_root = cfg.split_roots().into_iter().next().unwrap_or_else(|| PathBuf::from("."));

    let full = if cfg.mode == AccessMode::Full { "1" } else { "0" };
    let mut overrides = BTreeMap::new();
    overrides.insert("PORT".into(), bound_port.to_string());
    overrides.insert("CONNECTION_MODE".into(), if is_local { "local" } else { "tunnel" }.into());
    overrides.insert("MCP_PATH".into(), "/mcp".into());
    overrides.insert("SECRET_KEY".into(), secret_key.clone());
    overrides.insert("HOSTMCP_ROOTS".into(), cfg.root.clone());
    overrides.insert("HOSTMCP_INSTANCE_ID".into(), instance_id.clone());
    overrides.insert("HOSTMCP_RUNTIME_DIR".into(), profile_home.display().to_string());
    overrides.insert("ALLOW_WRITES".into(), if cfg.mode == AccessMode::Read { "0" } else { "1" }.into());
    overrides.insert("ALLOW_SHELL".into(), full.into());
    overrides.insert("ALLOW_UNSAFE_SHELL".into(), full.into());
    overrides.insert("ALLOW_GUI".into(), full.into());
    overrides.insert("ALLOW_SCREENSHOT".into(), full.into());
    overrides.insert("ALLOW_OPEN".into(), full.into());
    if !lang_raw.is_empty() {
        overrides.insert("HOSTMCP_LANG".into(), lang_raw.to_string());
    }

    let config = RuntimeConfig::load(ConfigOptions {
        cwd: first_root,
        env_overrides: overrides,
        env_file_override: Some(profile_home.join(".env")),
    });
    let st = config.snapshot();
    let audit = AuditLogger::new(&st.audit_dir);
    let auth = AuthService::new(config.clone());
    let port_proxy = PortProxy::new(config.clone());
    let (tools_tx, _) = broadcast::channel(32);
    let tools_tx = Arc::new(tools_tx);
    let registry = ToolRegistry::new(config.clone(), auth.clone(), audit.clone(), port_proxy.clone(), tools_tx.clone());
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let app = build_router(AppState {
        config: config.clone(),
        auth,
        audit,
        port_proxy: port_proxy.clone(),
        registry,
        tools_changed_tx: tools_tx,
        shutdown_tx: Some(shutdown_notify.clone()),
    });

    let (srv_shutdown_tx, mut srv_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move {
                let _ = (&mut srv_shutdown_rx).await;
            })
            .await;
    });

    let instance_key = profile_home.display().to_string();
    let apply_state = |provider: &str, origin: &str| -> String {
        let local = provider == "local";
        let url = if local {
            format!("http://127.0.0.1:{bound_port}/mcp")
        } else {
            format_tunnel_mcp_url(origin, &secret_key)
        };
        config.update_network_state(
            bound_port,
            if local { ConnectionMode::Local } else { ConnectionMode::Tunnel },
            if local { String::new() } else { url.clone() },
            if local { "local".into() } else { provider.to_string() },
        );
        let mut saved = cfg.clone();
        saved.port = bound_port;
        if !local {
            saved.secret_key = Some(secret_key.clone());
        }
        let _ = write_json_atomic(&profile_home.join("cli.json"), &saved);
        let _ = write_json_atomic(
            &pid_file,
            &PidRecord {
                pid: std::process::id(),
                port: bound_port,
                key: secret_key.clone(),
                url: url.clone(),
                provider: provider.to_string(),
            },
        );
        let _ = register_active_instance(
            &coord_dir,
            &ActiveInstanceRecord {
                instance_key: instance_key.clone(),
                pid: std::process::id(),
                mode: "cli".into(),
                instance_id: instance_id.clone(),
                device_id: st.device_id.clone(),
                data_dir: instance_key.clone(),
                port: bound_port,
                public_origin: if local { String::new() } else { origin.to_string() },
                provider: provider.to_string(),
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        url
    };

    let mut supervisor: Option<TunnelSupervisor> = None;
    let final_url: String;
    let final_provider: String;

    if is_local {
        final_provider = "local".into();
        final_url = apply_state("local", &format!("http://127.0.0.1:{bound_port}"));
    } else {
        let ts_state_ready = profile_home.join("tsfunnel-state").join("tailscaled.state").is_file();
        let t_cfg = TunnelConfig {
            provider: cfg.tunnel,
            coord_dir: coord_dir.clone(),
            instance_id: instance_id.clone(),
            device_id: st.device_id.clone(),
            cf_token: cfg.cf_token.clone(),
            cf_hostname: cfg.cf_hostname.clone(),
            frp_server: cfg.frp_server.clone(),
            frp_port: cfg.frp_port,
            frp_token: cfg.frp_token.clone(),
            frp_domain: cfg.frp_domain.clone(),
            ts_auth_key: cfg
                .ts_auth_key
                .clone()
                .or_else(|| std::env::var("TS_AUTHKEY").ok()),
            ts_hostname: cfg
                .ts_hostname
                .clone()
                .or_else(|| std::env::var("HOSTMCP_TSFUNNEL_HOSTNAME").ok()),
            ts_state_ready,
            allow_conflict_fallback: true,
        };
        let log_path_owned = log_file.to_path_buf();
        let status_cb: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |msg: &str| {
            let _ = append_bounded_log(
                &log_path_owned,
                format!("[{}] {msg}\n", Utc::now().to_rfc3339()).as_bytes(),
                false,
                LOG_LIMIT_BYTES,
            );
            if !is_daemon {
                eprintln!("{msg}");
            }
        });
        let handle = match start_tunnel(&t_cfg, bound_port, profile_home, status_cb.clone()).await {
            Ok(h) => h,
            Err(err) => {
                let _ = srv_shutdown_tx.send(());
                unregister_active_instance(&coord_dir, &instance_key, std::process::id());
                return Err(err);
            }
        };
        final_provider = handle.provider.clone();
        final_url = apply_state(&handle.provider, &handle.origin);

        if final_provider != "local" {
            let cfg_sup = config.clone();
            let ph_sup = profile_home.to_path_buf();
            let sk_sup = secret_key.clone();
            let pid_sup = pid_file.clone();
            let orig_cfg = cfg.clone();
            let cd_sup = coord_dir.clone();
            let ik_sup = instance_key.clone();
            let id_sup = instance_id.clone();
            let dev_sup = st.device_id.clone();
            let log_rec = log_file.to_path_buf();
            let on_reconn: crate::tunnel::supervisor::ReconnectCallback = Arc::new(move |prov, orig| {
                let u = format_tunnel_mcp_url(orig, &sk_sup);
                cfg_sup.update_network_state(bound_port, ConnectionMode::Tunnel, u.clone(), prov.into());
                let mut saved = orig_cfg.clone();
                saved.port = bound_port;
                saved.secret_key = Some(sk_sup.clone());
                let _ = write_json_atomic(&ph_sup.join("cli.json"), &saved);
                let _ = write_json_atomic(&pid_sup, &PidRecord {
                    pid: std::process::id(),
                    port: bound_port,
                    key: sk_sup.clone(),
                    url: u,
                    provider: prov.into(),
                });
                let _ = register_active_instance(&cd_sup, &ActiveInstanceRecord {
                    instance_key: ik_sup.clone(),
                    pid: std::process::id(),
                    mode: "cli".into(),
                    instance_id: id_sup.clone(),
                    device_id: dev_sup.clone(),
                    data_dir: ph_sup.display().to_string(),
                    port: bound_port,
                    public_origin: orig.into(),
                    provider: prov.into(),
                    updated_at: Utc::now().to_rfc3339(),
                });
                let _ = append_bounded_log(&log_rec, format!("[{}] Tunnel reconnected ({prov}): {orig}\n", Utc::now().to_rfc3339()).as_bytes(), false, LOG_LIMIT_BYTES);
            });
            let log_down = log_file.to_path_buf();
            let cfg_down = config.clone();
            let on_down: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                cfg_down.update_network_state(bound_port, ConnectionMode::Local, String::new(), "local".into());
                let _ = append_bounded_log(&log_down, format!("[{}] Tunnel downgraded to local mode.\n", Utc::now().to_rfc3339()).as_bytes(), false, LOG_LIMIT_BYTES);
            });
            supervisor = Some(TunnelSupervisor::start(
                handle,
                t_cfg,
                bound_port,
                profile_home.to_path_buf(),
                on_reconn,
                on_down,
                status_cb,
            ));
        }
    }

    if is_daemon {
        send_handshake(
            hs_stream,
            hs_token,
            &HandshakeMsg::Ready {
                url: final_url,
                provider: final_provider,
            },
        )
        .await;
        hs_stream.take();
    } else {
        println!("{final_url}");
    }

    wait_shutdown_signal(shutdown_notify).await;

    if let Some(sup) = supervisor {
        sup.stop();
    }
    port_proxy.dispose();
    let _ = srv_shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_handle).await;
    unregister_active_instance(&coord_dir, &instance_key, std::process::id());
    let _ = fs::remove_file(&pid_file);
    Ok(())
}

async fn wait_shutdown_signal(notify: Arc<tokio::sync::Notify>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = notify.notified() => {}
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    tokio::select! {
        _ = notify.notified() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::format_tunnel_mcp_url;

    #[test]
    fn formats_tunnel_mcp_url_without_encoding_unreserved_chars() {
        assert_eq!(
            format_tunnel_mcp_url(
                "https://hostmcp-yuz.xuexiai.app",
                "7cbf515b-076b-4aed-900f-beddbd5a06bc"
            ),
            "https://hostmcp-yuz.xuexiai.app/mcp?secret-key=7cbf515b-076b-4aed-900f-beddbd5a06bc"
        );
        assert_eq!(
            format_tunnel_mcp_url("https://hostmcp-yuz.xuexiai.app", "a+b&c=d"),
            "https://hostmcp-yuz.xuexiai.app/mcp?secret-key=a%2Bb%26c%3Dd"
        );
    }
}
