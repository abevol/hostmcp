use crate::core::types::{AccessMode, CliLang, SavedCliConfig, TunnelProvider};
use std::io::{BufRead, Write};
use std::path::Path;

#[allow(clippy::large_enum_variant)]
pub enum MenuOutcome {
    Start(SavedCliConfig),
    Stop,
    Cancel,
}

fn read_line_trimmed<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
) -> Option<String> {
    let _ = write!(writer, "{prompt}");
    let _ = writer.flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

fn disk_root() -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    if cfg!(windows) {
        let s = cwd.display().to_string();
        if let Some(prefix) = s.get(..3)
            && prefix.as_bytes()[1] == b':'
        {
            return prefix.to_string();
        }
    }
    "/".to_string()
}

pub fn run_menu<R: BufRead, W: Write>(
    base: SavedCliConfig,
    lang: CliLang,
    is_running: bool,
    reader: &mut R,
    writer: &mut W,
) -> MenuOutcome {
    run_menu_with_status(base, lang, is_running, None, false, reader, writer)
}

pub fn run_menu_with_status<R: BufRead, W: Write>(
    base: SavedCliConfig,
    lang: CliLang,
    is_running: bool,
    status_banner: Option<&str>,
    saved_exists: bool,
    reader: &mut R,
    writer: &mut W,
) -> MenuOutcome {
    #[derive(Clone, Copy)]
    enum Stage {
        Main,
        Mode,
        Root,
        Path,
        Tunnel,
        CfAuth,
        FrpCfg,
        TsCfg,
        Run,
    }

    let back = lang.t("Back", "返回上一级", "戻る");
    let def = lang.t(" (default)", "（默认）", "（デフォルト）");
    let disk = disk_root();
    let cwd_str = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .display()
        .to_string();

    let mut stage = Stage::Main;
    let mut mode = base.mode;
    let mut root = base.root.clone();
    let mut root_choice = 1usize;
    let mut tunnel = base.tunnel;
    let mut cfg = base;

    loop {
        match stage {
            Stage::Path => {
                let Some(val) = read_line_trimmed(reader, writer, lang.t("Path: ", "路径: ", "パス: ")) else {
                    return MenuOutcome::Cancel;
                };
                if val == "0" {
                    stage = Stage::Root;
                } else if !val.is_empty() {
                    let p = Path::new(&val);
                    let abs = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        std::env::current_dir().unwrap_or_default().join(p)
                    };
                    let normalized = crate::core::config::normalize_lexical(&abs);
                    if !normalized.is_dir() {
                        let _ = writeln!(
                            writer,
                            "{} ({})",
                            lang.t("Warning: directory does not exist", "警告：目录不存在", "警告: ディレクトリが存在しません"),
                            normalized.display()
                        );
                        let confirm = read_line_trimmed(
                            reader,
                            writer,
                            lang.t("Use anyway? [y/N]: ", "仍要使用？[y/N]: ", "このまま使用しますか？[y/N]: "),
                        )
                        .unwrap_or_default();
                        if !confirm.eq_ignore_ascii_case("y") && !confirm.eq_ignore_ascii_case("yes") {
                            continue;
                        }
                    }
                    root = normalized.display().to_string();
                    stage = Stage::Tunnel;
                }
            }
            Stage::CfAuth => {
                let profile_slug = crate::core::types::ProfileSlug::parse(&cfg.profile);
                let profile_home = crate::core::config::resolve_profile_home(&profile_slug);
                let existing = crate::tunnel::cloudflare::read_cloudflare_cli_state(&profile_home)
                    .filter(|st| {
                        !st.tunnel_id.trim().is_empty()
                            && st.hostname.contains('.')
                            && std::path::Path::new(&st.credentials_file).is_file()
                    });
                let default_sub = if !profile_slug.is_empty() {
                    crate::tunnel::cloudflare::default_cf_subdomain(profile_slug.as_str(), "")
                } else {
                    let device_id = crate::core::config::resolve_or_create_device_id(
                        &profile_home.join(".hostmcp-artifacts"),
                        crate::core::config::current_platform(),
                        &profile_slug.instance_id("cli"),
                    );
                    crate::tunnel::cloudflare::default_cf_subdomain("", &device_id)
                };
                let confirm_prompt = match lang {
                    CliLang::Zh => format!("确认子域或完整域名 [{default_sub}]（回车确认，或输入自定义子域，0 返回）: "),
                    CliLang::Ja => format!("サブドメインまたは FQDN を確認 [{default_sub}]（Enter で確定、0 で戻る）: "),
                    CliLang::En => format!("Confirm subdomain or FQDN [{default_sub}] (Enter to confirm, 0 to back): "),
                };

                let _ = writeln!(writer, "{}", lang.t("Cloudflare Tunnel", "Cloudflare 隧道", "Cloudflare トンネル"));
                let (change_sub_idx, relogin_idx, manual_idx) = if let Some(ref st) = existing {
                    let domain_label = if !st.root_domain.trim().is_empty() {
                        st.root_domain.as_str()
                    } else {
                        st.hostname.as_str()
                    };
                    let _ = writeln!(
                        writer,
                        "  1. {}{}",
                        lang.t(
                            &format!("Cloudflare CLI auto-setup ({})", st.hostname),
                            &format!("Cloudflare CLI 自动配置（{}）", st.hostname),
                            &format!("Cloudflare CLI 自動設定（{}）", st.hostname),
                        ),
                        def
                    );
                    let _ = writeln!(
                        writer,
                        "  2. {}",
                        lang.t(
                            &format!("Change subdomain ({domain_label})"),
                            &format!("修改子域名（{domain_label}）"),
                            &format!("サブドメインを変更（{domain_label}）"),
                        )
                    );
                    let _ = writeln!(
                        writer,
                        "  3. {}",
                        lang.t(
                            "Re-login / switch Cloudflare domain",
                            "重新登录或切换 Cloudflare 主域名",
                            "再ログイン / Cloudflare ドメイン切り替え",
                        )
                    );
                    let _ = writeln!(
                        writer,
                        "  4. {}",
                        lang.t(
                            "Manual Zero Trust Token",
                            "手动输入 Zero Trust Token",
                            "Zero Trust Token を手動入力",
                        )
                    );
                    (Some(2usize), Some(3usize), 4usize)
                } else {
                    let _ = writeln!(
                        writer,
                        "  1. {}{}",
                        lang.t(
                            "Cloudflare CLI auto-setup (browser login & pick domain)",
                            "Cloudflare CLI 自动配置（浏览器登录并选主域名）",
                            "Cloudflare CLI 自動設定（ブラウザ認証・ドメイン選択）",
                        ),
                        def
                    );
                    let _ = writeln!(
                        writer,
                        "  2. {}",
                        lang.t(
                            "Manual Zero Trust Token",
                            "手动输入 Zero Trust Token",
                            "Zero Trust Token を手動入力",
                        )
                    );
                    (None, None, 2usize)
                };
                let _ = writeln!(writer, "  0. {back}");
                let prompt = format!("{} [1]: ", lang.t("Choose", "选择", "選択"));
                let Some(ans_raw) = read_line_trimmed(reader, writer, &prompt) else {
                    return MenuOutcome::Cancel;
                };
                let ans = if ans_raw.is_empty() { "1".to_string() } else { ans_raw };
                let Ok(n) = ans.parse::<usize>() else { continue };
                if n == 0 {
                    stage = Stage::Tunnel;
                    continue;
                }
                if n == 1 {
                    if let Some(st) = existing {
                        cfg.cf_token = None;
                        cfg.cf_hostname = Some(st.hostname);
                        cfg.cf_relogin = false;
                        stage = Stage::Run;
                    } else {
                        let Some(host) = read_line_trimmed(reader, writer, &confirm_prompt) else {
                            return MenuOutcome::Cancel;
                        };
                        if host == "0" { continue; }
                        cfg.cf_token = None;
                        cfg.cf_hostname = Some(if host.is_empty() { default_sub } else { host });
                        cfg.cf_relogin = false;
                        stage = Stage::Run;
                    }
                } else if Some(n) == change_sub_idx {
                    let Some(host) = read_line_trimmed(reader, writer, &confirm_prompt) else {
                        return MenuOutcome::Cancel;
                    };
                    if host == "0" { continue; }
                    cfg.cf_token = None;
                    cfg.cf_hostname = Some(if host.is_empty() { default_sub } else { host });
                    cfg.cf_relogin = false;
                    stage = Stage::Run;
                } else if Some(n) == relogin_idx {
                    let Some(host) = read_line_trimmed(reader, writer, &confirm_prompt) else {
                        return MenuOutcome::Cancel;
                    };
                    if host == "0" { continue; }
                    cfg.cf_token = None;
                    cfg.cf_hostname = Some(if host.is_empty() { default_sub } else { host });
                    cfg.cf_relogin = true;
                    stage = Stage::Run;
                } else if n == manual_idx {
                    let Some(tok) = read_line_trimmed(reader, writer, lang.t("CF Token (0 to back): ", "CF Token（0 返回）: ", "CF Token（0 で戻る）: ")) else {
                        return MenuOutcome::Cancel;
                    };
                    if tok == "0" { continue; }
                    let Some(host) = read_line_trimmed(reader, writer, lang.t("Hostname (0 to back): ", "访问域名（0 返回）: ", "ホスト名（0 で戻る）: ")) else {
                        return MenuOutcome::Cancel;
                    };
                    if host == "0" { continue; }
                    if !tok.is_empty() && !host.is_empty() {
                        cfg.cf_token = Some(tok);
                        cfg.cf_hostname = Some(host);
                        cfg.cf_relogin = false;
                        stage = Stage::Run;
                    }
                }
            }
            Stage::FrpCfg => {
                let Some(server) = read_line_trimmed(reader, writer, lang.t("FRP Server (0 to back): ", "FRP 服务器（0 返回）: ", "FRP サーバー（0 で戻る）: ")) else {
                    return MenuOutcome::Cancel;
                };
                if server == "0" { stage = Stage::Tunnel; continue; }
                let Some(port_s) = read_line_trimmed(reader, writer, lang.t("FRP Port [7000] (0 to back): ", "FRP 端口 [7000]（0 返回）: ", "FRP ポート [7000]（0 で戻る）: ")) else {
                    return MenuOutcome::Cancel;
                };
                if port_s == "0" { stage = Stage::Tunnel; continue; }
                let Some(token) = read_line_trimmed(reader, writer, lang.t("FRP Token (0 to back): ", "FRP Token（0 返回）: ", "FRP Token（0 で戻る）: ")) else {
                    return MenuOutcome::Cancel;
                };
                if token == "0" { stage = Stage::Tunnel; continue; }
                let Some(domain) = read_line_trimmed(reader, writer, lang.t("Custom Domain (0 to back): ", "访问域名（0 返回）: ", "カスタムドメイン（0 で戻る）: ")) else {
                    return MenuOutcome::Cancel;
                };
                if domain == "0" { stage = Stage::Tunnel; continue; }
                if !server.is_empty() && !domain.is_empty() {
                    cfg.frp_server = Some(server);
                    cfg.frp_port = Some(port_s.parse::<u16>().unwrap_or(7000));
                    cfg.frp_token = if token.is_empty() { None } else { Some(token) };
                    cfg.frp_domain = Some(domain);
                    stage = Stage::Run;
                }
            }
            Stage::TsCfg => {
                let Some(auth_key) = read_line_trimmed(
                    reader,
                    writer,
                    lang.t(
                        "TS_AUTHKEY (optional, Enter for browser login, 0 to back): ",
                        "TS_AUTHKEY（选填，回车走浏览器登录，0 返回）: ",
                        "TS_AUTHKEY（任意、Enter でブラウザ認証、0 で戻る）: ",
                    ),
                ) else {
                    return MenuOutcome::Cancel;
                };
                if auth_key == "0" { stage = Stage::Tunnel; continue; }
                let Some(host) = read_line_trimmed(
                    reader,
                    writer,
                    lang.t(
                        "Device hostname (optional, Enter for auto, 0 to back): ",
                        "设备名（选填，回车自动生成，0 返回）: ",
                        "デバイス名（任意、Enter で自動生成、0 で戻る）: ",
                    ),
                ) else {
                    return MenuOutcome::Cancel;
                };
                if host == "0" { stage = Stage::Tunnel; continue; }
                if !auth_key.is_empty() { cfg.ts_auth_key = Some(auth_key); }
                if !host.is_empty() { cfg.ts_hostname = Some(host); }
                stage = Stage::Run;
            }
            _ => {
                let (heading, items, fallback): (&str, Vec<String>, usize) = match stage {
                    Stage::Main => {
                        let mut list = vec![
                            format!("{}{}", lang.t("Automatic full-control MCP", "自动全权限 MCP", "自動フル権限 MCP"), def),
                            lang.t("Custom MCP", "自定义 MCP", "カスタム MCP").to_string(),
                        ];
                        if saved_exists {
                            list.push(lang.t("Quick resume saved config", "快速恢复上次配置", "保存済み設定ですぐ起動").to_string());
                        }
                        if is_running {
                            list.push(lang.t("Disconnect running instance", "断开当前连接", "実行中の接続を切断").to_string());
                        }
                        if let Some(banner) = status_banner {
                            let _ = writeln!(writer, "[{banner}]");
                        }
                        ("HostMCP CLI", list, 1)
                    }
                    Stage::Mode => (
                        lang.t("Permissions", "权限", "権限"),
                        vec![
                            lang.t("Read only", "只读", "読み取り専用").to_string(),
                            lang.t("Read and write", "文件读写", "読み書き").to_string(),
                            format!("{}{}", lang.t("Full control", "完全控制", "フル権限"), def),
                        ],
                        3,
                    ),
                    Stage::Root => (
                        lang.t("Directory", "目录", "ディレクトリ"),
                        vec![
                            format!("{}{}", lang.t("Entire disk", "全盘目录", "ディスク全体"), def),
                            lang.t("Current directory", "当前目录", "カレントディレクトリ").to_string(),
                            lang.t("Specify path", "指定路径", "パスを指定").to_string(),
                        ],
                        1,
                    ),
                    Stage::Tunnel => (
                        lang.t("Tunnel", "通道", "トンネル"),
                        vec![
                            format!("{}{}", lang.t("Smart route", "智能路由", "スマートルート"), def),
                            lang.t("Local only (no auth)", "仅本机（免鉴权）", "ローカルのみ（認証なし）").to_string(),
                            "Tunnl.gg".to_string(),
                            "localhost.run".to_string(),
                            lang.t("CF quick tunnel", "CF 临时隧道", "CF クイックトンネル").to_string(),
                            lang.t("CF account auth", "CF 账号授权", "CF アカウント認証").to_string(),
                            lang.t("Custom FRP", "自定义 FRP", "カスタム FRP").to_string(),
                            lang.t("Tailscale Funnel (free fixed URL)", "Tailscale Funnel（免费固定域名）", "Tailscale Funnel（無料固定 URL）").to_string(),
                        ],
                        1,
                    ),
                    Stage::Run => (
                        lang.t("Run", "运行", "実行モード"),
                        vec![
                            format!("{}{}", lang.t("Background", "后台常驻", "バックグラウンド常駐"), def),
                            lang.t("Foreground", "前台运行", "フォアグラウンド実行").to_string(),
                        ],
                        1,
                    ),
                    _ => unreachable!(),
                };

                let _ = writeln!(writer, "{heading}");
                for (i, item) in items.iter().enumerate() {
                    let _ = writeln!(writer, "  {}. {item}", i + 1);
                }
                let zero_label = if matches!(stage, Stage::Main) {
                    lang.t("Exit", "退出", "終了")
                } else {
                    back
                };
                let _ = writeln!(writer, "  0. {zero_label}");
                let prompt = format!("{} [{fallback}]: ", lang.t("Choose", "选择", "選択"));
                let Some(ans_raw) = read_line_trimmed(reader, writer, &prompt) else {
                    return MenuOutcome::Cancel;
                };
                let ans = if ans_raw.is_empty() { fallback.to_string() } else { ans_raw };
                let Ok(n) = ans.parse::<usize>() else { continue };
                if n > items.len() { continue; }
                if n == 0 {
                    match stage {
                        Stage::Main => return MenuOutcome::Cancel,
                        Stage::Mode => stage = Stage::Main,
                        Stage::Root => stage = Stage::Mode,
                        Stage::Tunnel => stage = if root_choice == 3 { Stage::Path } else { Stage::Root },
                        Stage::Run => stage = Stage::Tunnel,
                        _ => {}
                    }
                    continue;
                }
                match stage {
                    Stage::Main => {
                        if n == 1 {
                            cfg.mode = AccessMode::Full;
                            cfg.root = disk;
                            cfg.daemon = true;
                            cfg.tunnel = TunnelProvider::Auto;
                            return MenuOutcome::Start(cfg);
                        }
                        let resume_idx = if saved_exists { Some(3) } else { None };
                        let stop_idx = if is_running { Some(if saved_exists { 4 } else { 3 }) } else { None };
                        if Some(n) == resume_idx {
                            return MenuOutcome::Start(cfg);
                        }
                        if Some(n) == stop_idx {
                            return MenuOutcome::Stop;
                        }
                        stage = Stage::Mode;
                    }
                    Stage::Mode => {
                        mode = match n {
                            1 => AccessMode::Read,
                            2 => AccessMode::Write,
                            _ => AccessMode::Full,
                        };
                        stage = Stage::Root;
                    }
                    Stage::Root => {
                        root_choice = n;
                        if n == 1 {
                            root = disk.clone();
                            stage = Stage::Tunnel;
                        } else if n == 2 {
                            root = cwd_str.clone();
                            stage = Stage::Tunnel;
                        } else {
                            stage = Stage::Path;
                        }
                    }
                    Stage::Tunnel => {
                        tunnel = TunnelProvider::ALL[n - 1];
                        stage = match tunnel {
                            TunnelProvider::CloudflareAuth => Stage::CfAuth,
                            TunnelProvider::FrpCustom => Stage::FrpCfg,
                            TunnelProvider::TailscaleFunnel => Stage::TsCfg,
                            _ => Stage::Run,
                        };
                    }
                    Stage::Run => {
                        cfg.mode = mode;
                        cfg.root = root;
                        cfg.tunnel = tunnel;
                        cfg.daemon = n == 1;
                        return MenuOutcome::Start(cfg);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn base_cfg(profile: &str) -> SavedCliConfig {
        SavedCliConfig {
            mode: AccessMode::Read,
            root: ".".into(),
            daemon: true,
            port: 8787,
            tunnel: TunnelProvider::Local,
            profile: profile.into(),
            secret_key: None,
            cf_token: None,
            cf_hostname: None,
            cf_relogin: false,
            frp_server: None,
            frp_port: None,
            frp_token: None,
            frp_domain: None,
            ts_auth_key: None,
            ts_hostname: None,
        }
    }

    #[test]
    fn cf_auth_menu_supports_cli_auto_setup_and_manual_token() {
        let prof = format!("cf-menu-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let expected_sub = format!("mcp-{prof}");
        // Main: 2 (Custom) -> Mode: 1 (Read) -> Root: 2 (CWD) -> Tunnel: 6 (cloudflare_auth) -> CfAuth: 1 (CLI auto) -> Enter (confirm default) -> Run: 1 (Daemon)
        let mut reader = Cursor::new("2\n1\n2\n6\n1\n\n1\n");
        let mut out = Vec::new();
        match run_menu(base_cfg(&prof), CliLang::En, false, &mut reader, &mut out) {
            MenuOutcome::Start(cfg) => {
                assert_eq!(cfg.tunnel, TunnelProvider::CloudflareAuth);
                assert!(cfg.cf_token.is_none());
                assert_eq!(cfg.cf_hostname.as_deref(), Some(expected_sub.as_str()));
                assert!(!cfg.cf_relogin);
            }
            _ => panic!("expected Start"),
        }
        let printed = String::from_utf8_lossy(&out);
        assert!(printed.contains(&format!("[{expected_sub}]")));

        // Custom subdomain override: CfAuth: 1 -> mybox -> Run: 1
        let mut reader_custom = Cursor::new("2\n1\n2\n6\n1\nmybox\n1\n");
        let mut out_custom = Vec::new();
        match run_menu(base_cfg(&prof), CliLang::En, false, &mut reader_custom, &mut out_custom) {
            MenuOutcome::Start(cfg) => {
                assert_eq!(cfg.tunnel, TunnelProvider::CloudflareAuth);
                assert!(cfg.cf_token.is_none());
                assert_eq!(cfg.cf_hostname.as_deref(), Some("mybox"));
                assert!(!cfg.cf_relogin);
            }
            _ => panic!("expected Start"),
        }

        // Manual token path: CfAuth: 2 -> tok -> host -> Run: 1
        let mut reader2 = Cursor::new("2\n1\n2\n6\n2\ntok-abc\nmcp.example.com\n1\n");
        let mut out2 = Vec::new();
        match run_menu(base_cfg(&prof), CliLang::En, false, &mut reader2, &mut out2) {
            MenuOutcome::Start(cfg) => {
                assert_eq!(cfg.tunnel, TunnelProvider::CloudflareAuth);
                assert_eq!(cfg.cf_token.as_deref(), Some("tok-abc"));
                assert_eq!(cfg.cf_hostname.as_deref(), Some("mcp.example.com"));
                assert!(!cfg.cf_relogin);
            }
            _ => panic!("expected Start"),
        }
    }
}
