use crate::core::types::{CliLang, OAuthScope};
use std::collections::BTreeSet;

pub struct AuthPageParams<'a> {
    pub lang: CliLang,
    pub use_pin: bool,
    pub scopes: &'a BTreeSet<OAuthScope>,
    pub redirect_host: &'a str,
    pub has_error: bool,
    pub error_kind: &'a str,
    pub client_name: &'a str,
    pub server_name: &'a str,
    pub host_display: &'a str,
    pub device_id: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub scope: &'a str,
    pub csrf_token: &'a str,
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_auth_page_html(p: &AuthPageParams<'_>) -> String {
    let title = p.lang.t("Authorize HostMCP", "授权接入 HostMCP", "HostMCP 接続の認可");
    let subtitle = p.lang.t(
        "Review client details and enter your credential to approve access.",
        "请核对客户端信息，并输入凭证以批准访问。",
        "クライアント情報を確認し、認証情報を入力してアクセスを承認してください。",
    );
    let client_label = p.lang.t("Client", "客户端", "クライアント");
    let redirect_label = p.lang.t("Redirect", "回调地址", "リダイレクト先");
    let scope_label = p.lang.t("Scopes", "权限范围", "権限スコープ");
    let cred_label = if p.use_pin {
        p.lang.t("Control PIN", "控制 PIN", "制御 PIN")
    } else {
        p.lang.t("Secret Key", "访问密钥", "シークレットキー")
    };
    let cred_placeholder_attr = if p.use_pin {
        String::new()
    } else {
        format!(
            " placeholder=\"{}\"",
            escape_html(p.lang.t(
                "Secret key or full MCP URL",
                "输入访问密钥或粘贴完整 MCP 链接",
                "シークレットキーまたは完全な MCP URL",
            ))
        )
    };
    let approve_label = p.lang.t("Approve", "允许授权", "承認");
    let deny_label = p.lang.t("Deny", "拒绝", "拒否");
    let error_msg = if !p.has_error {
        ""
    } else if p.error_kind == "csrf" {
        p.lang.t(
            "Security verification failed. Reload and try again.",
            "安全校验失败，请刷新页面后重试。",
            "セキュリティ検証に失敗しました。再読み込みして再試行してください。",
        )
    } else if p.use_pin {
        p.lang.t("Invalid control PIN.", "控制 PIN 不正确。", "制御 PIN が正しくありません。")
    } else {
        p.lang.t("Invalid secret key.", "访问密钥不正确。", "シークレットキーが正しくありません。")
    };

    let scope_badges: String = p
        .scopes
        .iter()
        .map(|s| format!("<span class=\"badge\">{}</span>", escape_html(s.as_str())))
        .collect::<Vec<_>>()
        .join(" ");

    let error_block = if p.has_error {
        format!("<div class=\"error\">{}</div>", escape_html(error_msg))
    } else {
        String::new()
    };

    let csrf_input = if p.csrf_token.is_empty() {
        String::new()
    } else {
        format!(
            "<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">",
            escape_html(p.csrf_token)
        )
    };

    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: dark light; }}
body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:#12110f; color:#f2ede4; display:flex; min-height:100vh; align-items:center; justify-content:center; padding:16px; box-sizing:border-box; }}
.card {{ width:100%; max-width:440px; background:#1c1a16; border:1px solid #38332a; border-radius:12px; padding:24px; box-sizing:border-box; }}
h1 {{ margin:0 0 8px; font-size:20px; font-weight:600; color:#dfb053; }}
.sub {{ margin:0 0 18px; font-size:13px; color:#b8b0a1; line-height:1.5; }}
.meta {{ background:#151310; border:1px solid #2c2821; border-radius:8px; padding:12px; margin-bottom:16px; font-size:13px; }}
.row {{ display:flex; justify-content:space-between; gap:12px; padding:4px 0; }}
.k {{ color:#9a9284; flex:none; }}
.v {{ color:#f2ede4; text-align:right; word-break:break-all; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; background:#2e281d; color:#dfb053; border:1px solid #594726; font-size:12px; }}
label {{ display:block; font-size:13px; margin-bottom:6px; color:#d7cfc0; }}
input[type=password] {{ width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #3d372d; background:#100f0d; color:#f2ede4; font-size:14px; margin-bottom:14px; }}
input[type=password]::placeholder {{ color:#6f685c; }}
input[type=password]:focus {{ outline:none; border-color:#dfb053; }}
.error {{ margin-bottom:12px; padding:10px 12px; border-radius:8px; background:#3a1e1c; border:1px solid #7c3531; color:#ffb4ae; font-size:13px; }}
.actions {{ display:flex; gap:10px; }}
button {{ flex:1; padding:10px 14px; border-radius:8px; font-size:14px; font-weight:600; cursor:pointer; border:1px solid transparent; }}
.approve {{ background:#dfb053; color:#16130d; }}
.deny {{ background:transparent; color:#c8bfb0; border-color:#443d32; }}
.foot {{ margin-top:14px; font-size:12px; color:#847c6e; text-align:center; }}
</style>
</head>
<body>
<div class="card">
<h1>{title}</h1>
<p class="sub">{subtitle}</p>
{error_block}
<div class="meta">
<div class="row"><span class="k">{client_label}</span><span class="v">{client_name}</span></div>
<div class="row"><span class="k">{redirect_label}</span><span class="v">{redirect_host}</span></div>
<div class="row"><span class="k">{scope_label}</span><span class="v">{scope_badges}</span></div>
</div>
<form method="post" action="/oauth/authorize">
<input type="hidden" name="client_id" value="{client_id}">
<input type="hidden" name="redirect_uri" value="{redirect_uri}">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="code_challenge" value="{code_challenge}">
<input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
<input type="hidden" name="scope" value="{scope}">
<input type="hidden" name="lang" value="{lang}">
{csrf_input}
<label for="pin">{cred_label}</label>
<input id="pin" name="pin" type="password" autocomplete="off"{cred_placeholder_attr} required>
<div class="actions">
<button class="deny" type="submit" name="approve" value="0" formnovalidate>{deny_label}</button>
<button class="approve" type="submit" name="approve" value="1">{approve_label}</button>
</div>
</form>
<div class="foot">{server_name} · {host_display} · {device_id}</div>
</div>
</body>
</html>"#,
        lang = p.lang.as_str(),
        title = escape_html(title),
        subtitle = escape_html(subtitle),
        error_block = error_block,
        client_label = escape_html(client_label),
        client_name = escape_html(p.client_name),
        redirect_label = escape_html(redirect_label),
        redirect_host = escape_html(p.redirect_host),
        scope_label = escape_html(scope_label),
        scope_badges = scope_badges,
        client_id = escape_html(p.client_id),
        redirect_uri = escape_html(p.redirect_uri),
        state = escape_html(p.state),
        code_challenge = escape_html(p.code_challenge),
        code_challenge_method = escape_html(p.code_challenge_method),
        scope = escape_html(p.scope),
        csrf_input = csrf_input,
        cred_label = escape_html(cred_label),
        cred_placeholder_attr = cred_placeholder_attr,
        deny_label = escape_html(deny_label),
        approve_label = escape_html(approve_label),
        server_name = escape_html(p.server_name),
        host_display = escape_html(p.host_display),
        device_id = escape_html(p.device_id),
    )
}
