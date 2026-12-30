use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

pub const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
pub const CLASSIC_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
pub const WEBSITE_URL: &str = "https://github.com/hostmcp/hostmcp";

pub fn supported_versions() -> Vec<&'static str> {
    let mut v = Vec::with_capacity(1 + CLASSIC_PROTOCOL_VERSIONS.len());
    v.push(MODERN_PROTOCOL_VERSION);
    v.extend_from_slice(CLASSIC_PROTOCOL_VERSIONS);
    v
}

pub fn truncate_text(text: &str, max_chars: usize) -> (String, bool, usize) {
    let orig_len = text.chars().count();
    if orig_len <= max_chars {
        return (text.to_string(), false, orig_len);
    }
    let prefix: String = text.chars().take(max_chars).collect();
    (
        format!("{prefix}\n... [truncated {} chars]", orig_len - max_chars),
        true,
        orig_len,
    )
}

pub fn ok_result(text: impl Into<String>, structured: Option<Value>) -> Value {
    let mut obj = json!({
        "content": [{ "type": "text", "text": text.into() }],
    });
    if let Some(sc) = structured {
        obj["structuredContent"] = sc;
    }
    obj
}

pub fn error_result(message: impl Into<String>, code: Option<&str>) -> Value {
    let msg = message.into();
    let mut obj = json!({
        "isError": true,
        "content": [{ "type": "text", "text": msg }],
    });
    if let Some(c) = code {
        obj["structuredContent"] = json!({
            "ok": false,
            "code": c,
            "error": msg,
        });
    }
    obj
}

pub fn decode_mcp_name_header(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix("=?base64?").and_then(|s| s.strip_suffix("?="))
        && let Ok(bytes) = B64.decode(inner)
        && let Ok(decoded) = String::from_utf8(bytes)
    {
        return decoded;
    }
    raw.to_string()
}

pub fn is_modern_rpc(body: &Value, proto_hdr: Option<&str>, method_hdr: Option<&str>) -> bool {
    let meta_ver = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"));
    meta_ver.is_some()
        || method_hdr.is_some()
        || proto_hdr == Some(MODERN_PROTOCOL_VERSION)
        || body.get("method").and_then(|v| v.as_str()) == Some("server/discover")
}

pub fn server_info_json(name: &str, version: &str) -> Value {
    json!({
        "name": name,
        "version": version,
        "websiteUrl": WEBSITE_URL,
    })
}

pub fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message,
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

pub fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub fn write_json_escaped_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x08 => Some(b"\\b"),
            0x0c => Some(b"\\f"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if last < i {
            out.extend_from_slice(&bytes[last..i]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]]);
        }
        last = i + 1;
    }
    if last < bytes.len() {
        out.extend_from_slice(&bytes[last..]);
    }
    out.push(b'"');
}

pub fn encode_ok_json_result(structured_json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(structured_json.len() * 2 + 80);
    out.extend_from_slice(b"{\"content\":[{\"type\":\"text\",\"text\":");
    let text = std::str::from_utf8(structured_json).unwrap_or("{}");
    write_json_escaped_str(&mut out, text);
    out.extend_from_slice(b"}],\"structuredContent\":");
    out.extend_from_slice(structured_json);
    out.push(b'}');
    out
}

pub fn encode_ok_text_and_struct(text: &str, structured_json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + structured_json.len() + 80);
    out.extend_from_slice(b"{\"content\":[{\"type\":\"text\",\"text\":");
    write_json_escaped_str(&mut out, text);
    out.extend_from_slice(b"}],\"structuredContent\":");
    out.extend_from_slice(structured_json);
    out.push(b'}');
    out
}

pub fn encode_error_result(message: &str, code: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() * 2 + 96);
    out.extend_from_slice(b"{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":");
    write_json_escaped_str(&mut out, message);
    out.extend_from_slice(b"}]");
    if let Some(c) = code {
        out.extend_from_slice(b",\"structuredContent\":{\"ok\":false,\"code\":");
        write_json_escaped_str(&mut out, c);
        out.extend_from_slice(b",\"error\":");
        write_json_escaped_str(&mut out, message);
        out.push(b'}');
    }
    out.push(b'}');
    out
}

pub fn gzip_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 2 + 32), Compression::fast());
    enc.write_all(raw).ok()?;
    enc.finish().ok()
}
