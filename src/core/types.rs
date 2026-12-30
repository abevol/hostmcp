use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ProfileSlug(String);

impl ProfileSlug {
    pub fn parse(raw: &str) -> Self {
        let lowered = raw.trim().to_ascii_lowercase();
        let mut out = String::with_capacity(lowered.len().min(40));
        let mut last_dash = false;
        for ch in lowered.chars() {
            let valid = ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-');
            if valid {
                out.push(ch);
                last_dash = false;
            } else if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        }
        let trimmed = out.trim_matches(|c| matches!(c, '.' | '_' | '-'));
        let clipped: String = trimmed.chars().take(40).collect();
        let clean = clipped.trim_matches(|c| matches!(c, '.' | '_' | '-'));
        if clean.is_empty() || clean == "default" {
            Self(String::new())
        } else {
            Self(clean.to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn instance_id(&self, scope: &str) -> String {
        if self.0.is_empty() {
            scope.to_string()
        } else {
            format!("{scope}:{}", self.0)
        }
    }
}

impl fmt::Display for ProfileSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    #[default]
    Read,
    Write,
    Full,
}

impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Full => "full",
        }
    }

    pub fn allows_writes(self) -> bool {
        matches!(self, Self::Write | Self::Full)
    }

    pub fn allows_shell(self) -> bool {
        matches!(self, Self::Full)
    }
}

impl FromStr for AccessMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "full" => Ok(Self::Full),
            other => Err(format!("Unsupported mode: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelProvider {
    #[default]
    Auto,
    Local,
    TunnlGg,
    LocalhostRun,
    CloudflareQuick,
    CloudflareAuth,
    FrpCustom,
    TailscaleFunnel,
}

impl TunnelProvider {
    pub const ALL: &'static [Self] = &[
        Self::Auto,
        Self::Local,
        Self::TunnlGg,
        Self::LocalhostRun,
        Self::CloudflareQuick,
        Self::CloudflareAuth,
        Self::FrpCustom,
        Self::TailscaleFunnel,
    ];

    pub const ALL_NAMES: &'static [&'static str] = &[
        "auto",
        "local",
        "tunnl_gg",
        "localhost_run",
        "cloudflare_quick",
        "cloudflare_auth",
        "frp_custom",
        "tailscale_funnel",
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Local => "local",
            Self::TunnlGg => "tunnl_gg",
            Self::LocalhostRun => "localhost_run",
            Self::CloudflareQuick => "cloudflare_quick",
            Self::CloudflareAuth => "cloudflare_auth",
            Self::FrpCustom => "frp_custom",
            Self::TailscaleFunnel => "tailscale_funnel",
        }
    }

    pub fn is_quick_tunnel(self) -> bool {
        matches!(self, Self::TunnlGg | Self::LocalhostRun | Self::CloudflareQuick)
    }

    pub fn is_quick_tunnel_name(raw: &str) -> bool {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "tunnl_gg" | "localhost_run" | "cloudflare_quick"
        )
    }
}

impl fmt::Display for TunnelProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TunnelProvider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "local" => Ok(Self::Local),
            "tunnl_gg" => Ok(Self::TunnlGg),
            "localhost_run" => Ok(Self::LocalhostRun),
            "cloudflare_quick" => Ok(Self::CloudflareQuick),
            "cloudflare_auth" => Ok(Self::CloudflareAuth),
            "frp_custom" => Ok(Self::FrpCustom),
            "tailscale_funnel" => Ok(Self::TailscaleFunnel),
            _ => Err(format!(
                "Supported tunnels: {}",
                Self::ALL_NAMES.join("|")
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMode {
    #[default]
    Local,
    Tunnel,
}

impl ConnectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Tunnel => "tunnel",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CliLang {
    #[default]
    En,
    Zh,
    Ja,
}

impl CliLang {
    pub fn parse_opt(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase().replace('_', "-");
        if s.is_empty() {
            return None;
        }
        if s == "zh" || s.starts_with("zh-") || s.starts_with("zh@") {
            return Some(Self::Zh);
        }
        if s == "ja" || s.starts_with("ja-") || s.starts_with("ja@") {
            return Some(Self::Ja);
        }
        for prefix in ["en", "es", "ko", "fr", "de", "pt"] {
            if s == prefix || s.starts_with(&format!("{prefix}-")) || s.starts_with(&format!("{prefix}@")) {
                return Some(Self::En);
            }
        }
        None
    }

    pub fn detect(locale: &str) -> Self {
        Self::parse_opt(locale).unwrap_or(Self::En)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh",
            Self::Ja => "ja",
        }
    }

    pub fn t<'a>(self, en: &'a str, zh: &'a str, ja: &'a str) -> &'a str {
        match self {
            Self::Zh => zh,
            Self::Ja => ja,
            Self::En => en,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OAuthScope {
    #[serde(rename = "local.read")]
    LocalRead,
    #[serde(rename = "local.control")]
    LocalControl,
}

impl OAuthScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalRead => "local.read",
            Self::LocalControl => "local.control",
        }
    }

    pub fn parse_list(raw: Option<&str>) -> BTreeSet<Self> {
        let mut set = BTreeSet::new();
        if let Some(text) = raw {
            for part in text.split_whitespace() {
                match part {
                    "local.read" => {
                        set.insert(Self::LocalRead);
                    }
                    "local.control" => {
                        set.insert(Self::LocalControl);
                    }
                    _ => {}
                }
            }
        }
        if set.is_empty() {
            set.insert(Self::LocalRead);
            set.insert(Self::LocalControl);
        }
        if set.contains(&Self::LocalControl) {
            set.insert(Self::LocalRead);
        }
        set
    }

    pub fn normalize(raw: Option<&str>) -> String {
        let scopes = Self::parse_list(raw);
        let ordered: Vec<&str> = [Self::LocalRead, Self::LocalControl]
            .into_iter()
            .filter(|s| scopes.contains(s))
            .map(Self::as_str)
            .collect();
        ordered.join(" ")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallerInfo {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthContext {
    Anonymous,
    LocalLoopback {
        caller: CallerInfo,
    },
    SecretKey {
        caller: CallerInfo,
    },
    OAuthBearer {
        client_id: String,
        scope: String,
        grant_id: String,
        caller: CallerInfo,
    },
}

impl AuthContext {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::LocalLoopback { .. } => "local",
            Self::SecretKey { .. } => "secret-key",
            Self::OAuthBearer { .. } => "oauth",
        }
    }

    pub fn caller(&self) -> Option<&CallerInfo> {
        match self {
            Self::Anonymous => None,
            Self::LocalLoopback { caller }
            | Self::SecretKey { caller }
            | Self::OAuthBearer { caller, .. } => Some(caller),
        }
    }

    pub fn has_read(&self) -> bool {
        match self {
            Self::Anonymous => false,
            Self::LocalLoopback { .. } | Self::SecretKey { .. } => true,
            Self::OAuthBearer { scope, .. } => {
                let set = OAuthScope::parse_list(Some(scope));
                set.contains(&OAuthScope::LocalRead) || set.contains(&OAuthScope::LocalControl)
            }
        }
    }

    pub fn has_control_scope(&self) -> bool {
        match self {
            Self::Anonymous => false,
            Self::LocalLoopback { .. } | Self::SecretKey { .. } => true,
            Self::OAuthBearer { scope, .. } => {
                let set = OAuthScope::parse_list(Some(scope));
                set.contains(&OAuthScope::LocalControl)
            }
        }
    }

    pub fn is_secret_or_local(&self) -> bool {
        matches!(self, Self::LocalLoopback { .. } | Self::SecretKey { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub read_only_mode: bool,
    pub sensitive_path_guard: bool,
    pub writes: bool,
    pub shell: bool,
    pub unsafe_shell: bool,
    pub screenshot: bool,
    pub open: bool,
    pub apple_script: bool,
    pub gui: bool,
    pub power_shell: bool,
    pub read_tools_require_auth: bool,
    pub oauth: bool,
    pub pin_fallback_for_control: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCliConfig {
    pub mode: AccessMode,
    pub root: String,
    pub daemon: bool,
    pub port: u16,
    pub tunnel: TunnelProvider,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_hostname: Option<String>,
    #[serde(skip, default)]
    pub cf_relogin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frp_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frp_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frp_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_auth_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_hostname: Option<String>,
}

impl SavedCliConfig {
    pub fn split_roots(&self) -> Vec<PathBuf> {
        std::env::split_paths(&self.root)
            .filter(|p| !p.as_os_str().is_empty())
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PidRecord {
    pub pid: u32,
    pub port: u16,
    pub key: String,
    pub url: String,
    pub provider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopBackendInfo {
    pub available: bool,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_slug_sanitizes_and_reserves_default() {
        assert_eq!(ProfileSlug::parse("default").as_str(), "");
        assert_eq!(ProfileSlug::parse("  My Work_Profile! ").as_str(), "my-work_profile");
        assert_eq!(ProfileSlug::parse("---").as_str(), "");
        assert_eq!(ProfileSlug::parse(&"a".repeat(80)).as_str().len(), 40);
    }

    #[test]
    fn oauth_scope_normalizes_and_implies_read() {
        assert_eq!(OAuthScope::normalize(Some("local.control")), "local.read local.control");
        assert_eq!(OAuthScope::normalize(Some("local.read")), "local.read");
        assert_eq!(OAuthScope::normalize(None), "local.read local.control");
        assert_eq!(OAuthScope::normalize(Some("unknown")), "local.read local.control");
    }

    #[test]
    fn cli_lang_parses_variants() {
        assert_eq!(CliLang::parse_opt("zh-TW"), Some(CliLang::Zh));
        assert_eq!(CliLang::parse_opt("ja_JP.UTF-8"), Some(CliLang::Ja));
        assert_eq!(CliLang::parse_opt("fr-FR"), Some(CliLang::En));
        assert_eq!(CliLang::parse_opt("xx"), None);
    }
}
