# HostMCP

Single-binary, zero-runtime-dependency host MCP server and tunnel daemon written in Rust.

HostMCP exposes guarded filesystem, search, patch, command execution, port preview, and optional desktop control tools over Streamable HTTP and stdio. A standalone Go `tsnet` sidecar under `tools/tsfunnel/` provides Tailscale Funnel support without external runtime downloads.

## Build

Requires Rust (`edition = 2024`, tested with `rustc 1.99.1`). Building the optional `tailscale_funnel` sidecar requires Go 1.27+.

```bash
cargo build --release
```

Build the standalone Tailscale Funnel sidecar and place it next to `hostmcp`:

```bash
cd tools/tsfunnel
go build -trimpath -ldflags="-s -w" -o ../../target/release/hostmcp-tsfunnel .
```

On Windows, append `.exe` to the output filename (`hostmcp-tsfunnel.exe`).

## Usage

Interactive wizard:

```bash
hostmcp
```

Local loopback daemon in read-only mode:

```bash
hostmcp --local-only --read-only --root . --daemon
```

Public tunnel daemon with full control:

```bash
hostmcp --tunnel auto --full-control --root /srv/project --daemon
```

Zero-port stdio MCP transport:

```bash
hostmcp stdio --read-only --root .
```

Lifecycle commands:

```bash
hostmcp status [--profile NAME]
hostmcp url [--profile NAME]
hostmcp stop [--profile NAME]
hostmcp --resume [--profile NAME]
hostmcp service install [--profile NAME]
hostmcp service uninstall [--profile NAME]
```

## Tunnels

Supported `--tunnel` values are `auto`, `local`, `tunnl_gg`, `localhost_run`, `cloudflare_quick`, `cloudflare_auth`, `frp_custom`, and `tailscale_funnel`.

- Fixed tunnels (`cloudflare_auth`, `frp_custom`, `tailscale_funnel`) acquire cross-process lease files under `~/.hostmcp-locks/tunnels/` to prevent concurrent hijacking.
- `tailscale_funnel` searches `HOSTMCP_TSFUNNEL_BIN`, the directory containing the `hostmcp` binary, `~/.hostmcp/bin/`, and `PATH`. If missing, explicit mode prints the build command and `auto` mode skips to the next provider.
- The `tsnet` sidecar emits JSON Lines events (`auth_url`, `connected`, `ready`, `cert_ready`, `cert_error`, `error`) on stdout and warms TLS certificates asynchronously via `CertPair` with backoff retries.
- Active tunnels are supervised with exponential backoff (`2s`, `4s`, `8s`, `15s`) and a `30s` healthy uptime reset.

## Tools

- `computer_status`, `hostmcp_info`, `code_diagnostics`
- `list_directory`, `read_file`, `write_file`, `edit_file`, `apply_patch`, `transfer_file`, `search_files`
- `run_command`, `run_shell`
- `expose_port` (local HTTP/WS proxy and NAT reverse relay under `/p/<token>/` and `/r/<token>`)
- `computer` (unified desktop control via OS-native commands, zero GUI crate dependencies)

Desktop control detects headless environments at runtime (Windows Session 0, Linux missing `DISPLAY`/`WAYLAND_DISPLAY`/`HYPRLAND_INSTANCE_SIGNATURE`, macOS without `WindowServer`, or `HOSTMCP_HEADLESS=1` / `HOSTMCP_PRELOGIN_HEADLESS=1`). On headless hosts or when GUI, screenshot, and open permissions are all disabled, `computer` is omitted from `tools/list` and rejected on direct call.

## Auth and OAuth 2.1

In fixed-tunnel mode, HostMCP exposes OAuth 2.1 with PKCE (`S256`):

- `GET /.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`
- `GET /.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`
- `POST /oauth/register`
- `GET|POST /oauth/authorize` (CSRF protected approval page requiring `SECRET_KEY` or `HOSTMCP_CONTROL_PIN`)
- `POST /oauth/token` (`authorization_code` with one-time persisted code replay guard, plus `refresh_token`)

Quick tunnels (`tunnl_gg`, `localhost_run`, `cloudflare_quick`) require `x-secret-key` or `secret-key` query auth. Secret key rotation immediately invalidates prior OAuth tokens and grants.

## Data Layout

- Profile config, PID record, and 5 MiB rotating logs: `~/.hostmcp/` (or `~/.hostmcp/profiles/<slug>/`)
- Runtime artifacts and OAuth state: `<runtime_dir>/.hostmcp-artifacts/`
- Bounded JSONL audit logs: `<runtime_dir>/.hostmcp-audit/actions.jsonl`
- Cross-instance port and tunnel leases: `~/.hostmcp-locks/`

Set `HOSTMCP_HOME` and `HOSTMCP_COORD_DIR` to isolate storage locations.
