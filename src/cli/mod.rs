pub mod daemon;
pub mod menu;
pub mod service;

use crate::core::types::{AccessMode, CliLang, ProfileSlug, TunnelProvider};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Clone, Args, Default)]
pub struct SharedOpts {
    #[arg(long, value_name = "PATH")]
    pub root: Option<String>,

    #[arg(long, visible_alias = "instance", value_name = "NAME", env = "HOSTMCP_PROFILE")]
    pub profile: Option<String>,

    #[arg(long, conflicts_with = "full_control")]
    pub read_only: bool,

    #[arg(long, conflicts_with = "read_only")]
    pub full_control: bool,

    #[arg(long, value_name = "MODE")]
    pub tunnel: Option<TunnelProvider>,

    #[arg(long = "cf-token", value_name = "TOKEN")]
    pub cf_token: Option<String>,

    #[arg(long = "cf-hostname", value_name = "HOST")]
    pub cf_hostname: Option<String>,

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

    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=65535))]
    pub port: Option<u16>,

    #[arg(long = "local-only")]
    pub local_only: bool,

    #[arg(long, conflicts_with = "foreground")]
    pub daemon: bool,

    #[arg(long, conflicts_with = "daemon")]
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
    },
    Url {
        profile: ProfileSlug,
        lang: CliLang,
    },
    Stop {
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
        || opts.full_control
        || opts.tunnel.is_some()
        || opts.cf_token.is_some()
        || opts.cf_hostname.is_some()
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
            || opts.frp_server.is_some()
            || opts.frp_port.is_some()
            || opts.frp_token.is_some()
            || opts.frp_domain.is_some()
            || opts.ts_authkey.is_some()
            || opts.ts_hostname.is_some())
    {
        return Err(lang
            .t("Conflicting options", "参数冲突", "オプションが競合しています")
            .to_string());
    }

    let profile = opts
        .profile
        .as_deref()
        .map(ProfileSlug::parse)
        .unwrap_or_default();
    let mode = if opts.read_only {
        Some(AccessMode::Read)
    } else if opts.full_control {
        Some(AccessMode::Full)
    } else {
        None
    };
    let tunnel = if let Some(t) = opts.tunnel {
        Some(t)
    } else if opts.local_only {
        Some(TunnelProvider::Local)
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
        frp_server: opts.frp_server,
        frp_port: opts.frp_port,
        frp_token: opts.frp_token,
        frp_domain: opts.frp_domain,
        ts_authkey: opts.ts_authkey,
        ts_hostname: opts.ts_hostname,
    })
}

fn merge_opts(global: SharedOpts, sub: SharedOpts) -> Result<SharedOpts, String> {
    if (global.read_only && sub.full_control) || (global.full_control && sub.read_only) {
        return Err("Conflicting options".to_string());
    }
    if (global.daemon && sub.foreground) || (global.foreground && sub.daemon) {
        return Err("Conflicting options".to_string());
    }
    Ok(SharedOpts {
        root: sub.root.or(global.root),
        profile: sub.profile.or(global.profile),
        read_only: global.read_only || sub.read_only,
        full_control: global.full_control || sub.full_control,
        tunnel: sub.tunnel.or(global.tunnel),
        cf_token: sub.cf_token.or(global.cf_token),
        cf_hostname: sub.cf_hostname.or(global.cf_hostname),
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
            Ok(ParsedCommand::Status { profile, lang })
        }
        Some(Command::Url { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Url { profile, lang })
        }
        Some(Command::Stop { profile, lang }) => {
            let (lang, _) = resolve_lang(lang.or(global.lang).as_deref())?;
            let profile = profile
                .or(global.profile)
                .as_deref()
                .map(ProfileSlug::parse)
                .unwrap_or_default();
            Ok(ParsedCommand::Stop { profile, lang })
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
        match parse_from(["hostmcp", "--lang", "zh"]).unwrap() {
            ParsedCommand::Start { interactive, opts } => {
                assert!(interactive);
                assert_eq!(opts.lang, CliLang::Zh);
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
        assert!(matches!(parse_from(["hostmcp", "service", "install"]).unwrap(), ParsedCommand::ServiceInstall { .. }));
        assert!(matches!(parse_from(["hostmcp", "service", "uninstall"]).unwrap(), ParsedCommand::ServiceUninstall { .. }));
    }
}
