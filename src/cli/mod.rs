pub mod completions;
pub mod daemon;
pub mod menu;
pub mod ops;
pub mod service;

use crate::core::types::{AccessMode, CliLang, ProfileSlug, TunnelProvider};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Clone, Args, Default)]
pub struct SharedOpts {
    #[arg(short = 'r', long, value_name = "PATH")]
    pub root: Option<String>,

    #[arg(long, visible_alias = "instance", value_name = "NAME", env = "HOSTMCP_PROFILE")]
    pub profile: Option<String>,

    #[arg(long, conflicts_with_all = ["read_write", "full_control"])]
    pub read_only: bool,

    #[arg(long, conflicts_with_all = ["read_only", "full_control"])]
    pub read_write: bool,

    #[arg(long, conflicts_with_all = ["read_only", "read_write"])]
    pub full_control: bool,

    #[arg(long, value_name = "MODE")]
    pub tunnel: Option<TunnelProvider>,

    #[arg(long = "cf-token", value_name = "TOKEN")]
    pub cf_token: Option<String>,

    #[arg(long = "cf-hostname", value_name = "HOST")]
    pub cf_hostname: Option<String>,

    #[arg(long = "cf-relogin")]
    pub cf_relogin: bool,

    #[arg(long = "frp-server", value_name = "ADDR")]
    pub frp_server: Option<String>,

    #[arg(long = "frp-port", value_name = "PORT")]
    pub frp_port: Option<u16>,

    #[arg(long = "frp-token", value_name = "TOKEN")]
    pub frp_token: Option<String>,

    #[arg(long = "frp-domain", value_name = "DOMAIN")]
    pub frp_domain: Option<String>,

    #[arg(long = "ts-authkey", value_name = "KEY")]
    pub ts_authkey: Option<String>,

    #[arg(long = "ts-hostname", value_name = "NAME")]
    pub ts_hostname: Option<String>,

    #[arg(short = 'p', long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=65535))]
    pub port: Option<u16>,

    #[arg(long = "local-only")]
    pub local_only: bool,

    #[arg(short = 'd', long, conflicts_with = "foreground")]
    pub daemon: bool,

    #[arg(short = 'f', long, conflicts_with = "daemon")]
    pub foreground: bool,

    #[arg(long)]
    pub resume: bool,

    #[arg(long, value_name = "LANG")]
    pub lang: Option<String>,
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "hostmcp",
    version,
    about = "Single-binary host MCP server and tunnel daemon",
    args_conflicts_with_subcommands = false
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,

    #[command(flatten)]
    pub opts: SharedOpts,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    Start(SharedOpts),
    Stdio(SharedOpts),
    Status {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Url {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Stop {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Ps {
        #[arg(long)]
        lang: Option<String>,
    },
    Doctor {
        #[arg(long)]
        lang: Option<String>,
    },
    Connect {
        target: Option<String>,
        #[arg(long)]
        apply: bool,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long)]
        stdio: bool,
        #[arg(long, default_value = "hostmcp")]
        name: String,
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Logs {
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        #[arg(short = 'f', long)]
        follow: bool,
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Audit {
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        #[arg(short = 'f', long)]
        follow: bool,
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Reload {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Restart {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    RotateKey {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Completions {
        shell: String,
    },
    Ui {
        #[arg(long = "no-open")]
        no_open: bool,
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum ServiceAction {
    Install {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
    Uninstall {
        #[arg(long, visible_alias = "instance", env = "HOSTMCP_PROFILE")]
        profile: Option<String>,
        #[arg(long)]
        lang: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum ParsedCommand {
    Start {
        opts: NormalizedOpts,
        interactive: bool,
    },
    Stdio {
        opts: NormalizedOpts,
    },
    Status {
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Url {
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Stop {
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Ps {
        lang: CliLang,
        json: bool,
    },
    Doctor {
        lang: CliLang,
        json: bool,
    },
    Connect {
        target: Option<String>,
        apply: bool,
        stdio: bool,
        name: String,
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Logs {
        lines: usize,
        follow: bool,
        profile: ProfileSlug,
        lang: CliLang,
    },
    Audit {
        lines: usize,
        follow: bool,
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Reload {
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Restart {
        profile: ProfileSlug,
        lang: CliLang,
        lang_raw: String,
    },
    RotateKey {
        profile: ProfileSlug,
        lang: CliLang,
        json: bool,
    },
    Completions {
        shell: String,
    },
    Ui {
        no_open: bool,
        profile: ProfileSlug,
        lang: CliLang,
    },
    ServiceInstall {
        profile: ProfileSlug,
        lang: CliLang,
    },
    ServiceUninstall {
        profile: ProfileSlug,
        lang: CliLang,
    },
}

#[derive(Debug, Clone)]
pub struct NormalizedOpts {
    pub lang: CliLang,
    pub lang_raw: String,
    pub profile: ProfileSlug,
    pub mode: Option<AccessMode>,
    pub root: Option<String>,
    pub port: Option<u16>,
    pub tunnel: Option<TunnelProvider>,
    pub daemon: Option<bool>,
    pub resume: bool,
    pub cf_token: Option<String>,
    pub cf_hostname: Option<String>,
    pub cf_relogin: bool,
    pub frp_server: Option<String>,
    pub frp_port: Option<u16>,
    pub frp_token: Option<String>,
    pub frp_domain: Option<String>,
    pub ts_authkey: Option<String>,
    pub ts_hostname: Option<String>,
}

fn resolve_lang(raw: Option<&str>) -> Result<(CliLang, String), String> {
    if let Some(val) = raw {
        let parsed = CliLang::parse_opt(val)
            .ok_or_else(|| "--lang zh|en|ja (or zh-Hant|es|ko|fr|de|pt)".to_string())?;
        return Ok((parsed, val.trim().to_string()));
    }
    let env_locale = std::env::var("HOSTMCP_LANG")
        .or_else(|_| std::env::var("LC_ALL"))
        .or_else(|_| std::env::var("LANG"))
        .unwrap_or_default();
    let detected = CliLang::detect(&env_locale);
    Ok((detected, String::new()))
}

fn resolve_roots(raw: &str) -> Result<String, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut resolved = Vec::new();
    for part in std::env::split_paths(raw) {
        let text = part.to_string_lossy().trim().to_string();
        if text.is_empty() {
            continue;
        }
        let expanded = crate::core::config::expand_home(&text);
        let p = PathBuf::from(expanded);
        let abs = if p.is_absolute() { p } else { cwd.join(p) };
        resolved.push(crate::core::config::normalize_lexical(&abs));
    }
    if resolved.is_empty() {
        return Err("--root <path>".to_string());
    }
    let joined = std::env::join_paths(resolved).map_err(|e| e.to_string())?;
    Ok(joined.to_string_lossy().to_string())
}

fn has_non_interactive_start_flags(opts: &SharedOpts) -> bool {
    opts.root.is_some()
        || opts.read_only
        || opts.read_write
        || opts.full_control
        || opts.tunnel.is_some()
        || opts.cf_token.is_some()
        || opts.cf_hostname.is_some()
        || opts.cf_relogin
        || opts.frp_server.is_some()
        || opts.frp_port.is_some()
        || opts.frp_token.is_some()
        || opts.frp_domain.is_some()
        || opts.ts_authkey.is_some()
        || opts.ts_hostname.is_some()
        || opts.port.is_some()
        || opts.local_only
        || opts.daemon
        || opts.foreground
        || opts.resume
}

fn normalize_shared(opts: SharedOpts, is_stdio: bool) -> Result<NormalizedOpts, String> {
    let (lang, lang_raw) = resolve_lang(opts.lang.as_deref())?;
    if is_stdio
        && (opts.daemon
            || opts.foreground
            || opts.resume
            || opts.local_only
            || opts.port.is_some()
            || opts.tunnel.is_some()
            || opts.cf_token.is_some()
            || opts.cf_hostname.is_some()
            || opts.cf_relogin
            || opts.frp_server.is_some()
            || opts.frp_port.is_some()
            || opts.frp_token.is_some()
            || opts.frp_domain.is_some()
            || opts.ts_authkey.is_some()
            || opts.ts_hostname.is_some())
    {
        return Err(format!(
            "{}\nCause: `hostmcp stdio` does not accept HTTP/daemon/tunnel flags (--port, --tunnel, --local-only, --daemon, --foreground, --resume).\nNext: run `hostmcp stdio -r <dir> --read-only|--read-write|--full-control`.",
            lang.t("Conflicting options", "参数冲突", "オプションが競合しています")
        ));
    }

    let profile = opts
        .profile
        .as_deref()
        .map(ProfileSlug::parse)
        .unwrap_or_default();
    let mode = if opts.read_only {
        Some(AccessMode::Read)
    } else if opts.read_write {
        Some(AccessMode::Write)
    } else if opts.full_control {
        Some(AccessMode::Full)
    } else {
        None
    };
    let tunnel = if let Some(t) = opts.tunnel {
        Some(t)
    } else if opts.local_only {
        Some(TunnelProvider::Local)
    } else if opts.cf_relogin {
        Some(TunnelProvider::CloudflareAuth)
    } else {
        None
    };
    let root = match opts.root.as_deref() {
        Some(r) => Some(resolve_roots(r)?),
        None => None,
    };
    let daemon = if opts.daemon {
        Some(true)
    } else if opts.foreground {
        Some(false)
    } else {
        None
    };

    Ok(NormalizedOpts {
        lang,
        lang_raw,
        profile,
        mode,
        root,
        port: opts.port,
        tunnel,
        daemon,
        resume: opts.resume,
        cf_token: opts.cf_token,
        cf_hostname: opts.cf_hostname,
        cf_relogin: opts.cf_relogin,
        frp_server: opts.frp_server,
        frp_port: opts.frp_port,
        frp_token: opts.frp_token,
        frp_domain: opts.frp_domain,
        ts_authkey: opts.ts_authkey,
        ts_hostname: opts.ts_hostname,
    })
}

fn merge_opts(global: SharedOpts, sub: SharedOpts) -> Result<SharedOpts, String> {
    let mode_count = (global.read_only || sub.read_only) as u8
        + (global.read_write || sub.read_write) as u8
        + (global.full_control || sub.full_control) as u8;
    if mode_count > 1 {
        return Err("Conflicting options.\nCause: multiple access modes (--read-only, --read-write, --full-control) were combined.\nNext: pass only one access mode flag.".to_string());
    }
    if (global.daemon && sub.foreground) || (global.foreground && sub.daemon) {
        return Err("Conflicting options.\nCause: both --daemon and --foreground were specified.\nNext: pass only `-d/--daemon` or `-f/--foreground`.".to_string());
    }
    Ok(SharedOpts {
        root: sub.root.or(global.root),
        profile: sub.profile.or(global.profile),
        read_only: global.read_only || sub.read_only,
        read_write: global.read_write || sub.read_write,
        full_control: global.full_control || sub.full_control,
        tunnel: sub.tunnel.or(global.tunnel),
        cf_token: sub.cf_token.or(global.cf_token),
        cf_hostname: sub.cf_hostname.or(global.cf_hostname),
        cf_relogin: global.cf_relogin || sub.cf_relogin,
        frp_server: sub.frp_server.or(global.frp_server),
        frp_port: sub.frp_port.or(global.frp_port),
        frp_token: sub.frp_token.or(global.frp_token),
        frp_domain: sub.frp_domain.or(global.frp_domain),
        ts_authkey: sub.ts_authkey.or(global.ts_authkey),
        ts_hostname: sub.ts_hostname.or(global.ts_hostname),
        port: sub.port.or(global.port),
        local_only: global.local_only || sub.local_only,
        daemon: global.daemon || sub.daemon,
        foreground: global.foreground || sub.foreground,
        resume: global.resume || sub.resume,
        lang: sub.lang.or(global.lang),
    })
}

pub fn parse_from<I, T>(args: I) -> Result<ParsedCommand, String>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = Cli::try_parse_from(args).map_err(|e| e.to_string())?;
    parse_cli(cli)
}

pub fn parse_cli(cli: Cli) -> Result<ParsedCommand, String> {
    let json = cli.json;
    let global = cli.opts;
    match cli.command {
        None => {
            let interactive = !has_non_interactive_start_flags(&global);
            let opts = normalize_shared(global, false)?;
            Ok(ParsedCommand::Start { opts, interactive })
        }
        Some(Command::Start(sub)) => {
            let merged = merge_opts(global, sub)?;
            let opts = normalize_shared(merged, false)?;
            Ok(ParsedCommand::Start {
                opts,
                interactive: false,
            })
        }
        Some(Command::Stdio(sub)) => {
            let merged = merge_opts(global, sub)?;
            let opts = normalize_shared(merged, true)?;
            Ok(ParsedCommand::Stdio { opts })
        }
        Some(Command::Status { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Status { profile, lang, json })
        }
        Some(Command::Url { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Url { profile, lang, json })
        }
        Some(Command::Stop { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Stop { profile, lang, json })
        }
        Some(Command::Ps { lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            Ok(ParsedCommand::Ps { lang, json })
        }
        Some(Command::Doctor { lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            Ok(ParsedCommand::Doctor { lang, json })
        }
        Some(Command::Connect { target, apply, dry_run, stdio, name, profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Connect {
                target,
                apply: apply && !dry_run,
                stdio,
                name,
                profile,
                lang,
                json,
            })
        }
        Some(Command::Logs { lines, follow, profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Logs { lines, follow, profile, lang })
        }
        Some(Command::Audit { lines, follow, profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Audit { lines, follow, profile, lang, json })
        }
        Some(Command::Reload { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Reload { profile, lang, json })
        }
        Some(Command::Restart { profile, lang }) => {
            let (lang, lang_raw) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Restart { profile, lang, lang_raw })
        }
        Some(Command::RotateKey { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::RotateKey { profile, lang, json })
        }
        Some(Command::Completions { shell }) => Ok(ParsedCommand::Completions { shell }),
        Some(Command::Ui { no_open, profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Ui { no_open, profile, lang })
        }
        Some(Command::Service { action }) => match action {
            ServiceAction::Install { profile, lang } => {
                let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
                let profile = profile
                    .or(global.profile)
                    .as_deref()
                    .map(ProfileSlug::parse)
                    .unwrap_or_default();
                Ok(ParsedCommand::ServiceInstall { profile, lang })
            }
            ServiceAction::Uninstall { profile, lang } => {
                let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
                let profile = profile
                    .or(global.profile)
                    .as_deref()
                    .map(ProfileSlug::parse)
                    .unwrap_or_default();
                Ok(ParsedCommand::ServiceUninstall { profile, lang })
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_conflicting_flags() {
        assert!(parse_from(["hostmcp", "--daemon", "--foreground"]).is_err());
        assert!(parse_from(["hostmcp", "--read-only", "--full-control"]).is_err());
        assert!(parse_from(["hostmcp", "stdio", "--port", "8080"]).is_err());
        assert!(parse_from(["hostmcp", "stdio", "--tunnel", "cloudflare_quick"]).is_err());
        assert!(parse_from(["hostmcp", "stdio", "--local-only"]).is_err());
    }

    #[test]
    fn parses_interactive_and_non_interactive_start() {
        assert!(matches!(
            parse_from(["hostmcp"]).unwrap(),
            ParsedCommand::Start { interactive: true, .. }
        ));
        assert!(matches!(
            parse_from(["hostmcp", "--profile", "work"]).unwrap(),
            ParsedCommand::Start { interactive: true, .. }
        ));
        match parse_from(["hostmcp", "--lang", "zh"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(interactive);
                assert_eq!(opts.lang, CliLang::Zh);
            }
            _ => panic!("expected Start"),
        }
        assert!(matches!(
            parse_from(["hostmcp", "start"]).unwrap(),
            ParsedCommand::Start { interactive: false, .. }
        ));
        match parse_from(["hostmcp", "--tunnel", "cloudflare_auth"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert_eq!(opts.tunnel, Some(TunnelProvider::CloudflareAuth));
            }
            _ => panic!("expected Start"),
        }
        match parse_from(["hostmcp", "start", "--tunnel", "cloudflare_auth"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert_eq!(opts.tunnel, Some(TunnelProvider::CloudflareAuth));
            }
            _ => panic!("expected Start"),
        }
        match parse_from(["hostmcp", "--local-only", "--read-only", "--daemon"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert_eq!(opts.tunnel, Some(TunnelProvider::Local));
                assert_eq!(opts.mode, Some(AccessMode::Read));
                assert_eq!(opts.daemon, Some(true));
            }
            _ => panic!("expected Start"),
        }
    }

    #[test]
    fn parses_all_subcommands() {
        assert!(matches!(parse_from(["hostmcp", "status"]).unwrap(), ParsedCommand::Status { .. }));
        assert!(matches!(parse_from(["hostmcp", "url", "--profile", "work"]).unwrap(), ParsedCommand::Url { .. }));
        assert!(matches!(parse_from(["hostmcp", "stop"]).unwrap(), ParsedCommand::Stop { .. }));
        assert!(matches!(parse_from(["hostmcp", "ps", "--json"]).unwrap(), ParsedCommand::Ps { json: true, .. }));
        assert!(matches!(parse_from(["hostmcp", "doctor", "--json"]).unwrap(), ParsedCommand::Doctor { json: true, .. }));
        assert!(matches!(parse_from(["hostmcp", "connect", "print"]).unwrap(), ParsedCommand::Connect { apply: false, .. }));
        assert!(matches!(parse_from(["hostmcp", "logs", "-n", "10"]).unwrap(), ParsedCommand::Logs { lines: 10, .. }));
        assert!(matches!(parse_from(["hostmcp", "audit", "-n", "5", "--json"]).unwrap(), ParsedCommand::Audit { lines: 5, json: true, .. }));
        assert!(matches!(parse_from(["hostmcp", "reload"]).unwrap(), ParsedCommand::Reload { .. }));
        assert!(matches!(parse_from(["hostmcp", "restart"]).unwrap(), ParsedCommand::Restart { .. }));
        assert!(matches!(parse_from(["hostmcp", "rotate-key"]).unwrap(), ParsedCommand::RotateKey { .. }));
        assert!(matches!(parse_from(["hostmcp", "completions", "powershell"]).unwrap(), ParsedCommand::Completions { .. }));
        assert!(matches!(parse_from(["hostmcp", "ui", "--no-open"]).unwrap(), ParsedCommand::Ui { no_open: true, .. }));
        assert!(matches!(parse_from(["hostmcp", "service", "install"]).unwrap(), ParsedCommand::ServiceInstall { .. }));
        assert!(matches!(parse_from(["hostmcp", "service", "uninstall"]).unwrap(), ParsedCommand::ServiceUninstall { .. }));
    }

    #[test]
    fn parses_read_write_and_short_flags() {
        match parse_from(["hostmcp", "-r", ".", "-p", "9090", "-d", "--read-write"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert_eq!(opts.mode, Some(AccessMode::Write));
                assert_eq!(opts.port, Some(9090));
                assert_eq!(opts.daemon, Some(true));
                assert!(opts.root.is_some());
            }
            _ => panic!("expected Start"),
        }
        assert!(parse_from(["hostmcp", "--read-write", "--read-only"]).is_err());
        assert!(parse_from(["hostmcp", "--read-write", "--full-control"]).is_err());
    }

    #[test]
    fn parses_cf_relogin_and_tokenless_cloudflare_auth() {
        match parse_from(["hostmcp", "--cf-relogin"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert!(opts.cf_relogin);
                assert_eq!(opts.tunnel, Some(TunnelProvider::CloudflareAuth));
            }
            _ => panic!("expected Start"),
        }
        match parse_from(["hostmcp", "--tunnel", "cloudflare_auth", "--cf-hostname", "mcp"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(!interactive);
                assert_eq!(opts.tunnel, Some(TunnelProvider::CloudflareAuth));
                assert!(opts.cf_token.is_none());
                assert_eq!(opts.cf_hostname.as_deref(), Some("mcp"));
            }
            _ => panic!("expected Start"),
        }
        assert!(parse_from(["hostmcp", "stdio", "--cf-relogin"]).is_err());
    }
}
