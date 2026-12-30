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

## Benchmarks

Full benchmark comparing HostMCP `0.1.0` (`rustc 1.99.1`, optimized working tree based on `2e5d50c`) against LocalMCP-CLI `0.3.1` (`node v24.22.1`, invoked directly via `node bin/cli.js` to exclude Windows `.cmd` wrapper overhead) on Windows 11 Pro (AMD Ryzen 7 5800X, 16 logical threads, 63.9 GiB RAM), with `0` errors across all subtests:

| Metric | HostMCP | LocalMCP-CLI | Comparison |
| :--- | ---: | ---: | ---: |
| Artifact size / incl. `node.exe` | 5.22 MiB / 5.22 MiB | 31.45 MiB / 121.01 MiB | 6.03x / 23.20x smaller |
| File count / runtime deps | 1 / 0 | 4,229 / Node.js >= 24 | Single static binary |
| CLI `--version` p50 | 36.04 ms | 165.2 ms | 4.58x faster |
| Stdio cold start to first `read_file` 4KB p50 | 44.63 ms | 1934.7 ms | 43.35x faster |
| Foreground HTTP `/health` ready p50 | 52.93 ms | 447.7 ms | 8.46x faster |
| Daemon `start` p50 | 94.66 ms | 638.5 ms | 6.74x faster |
| Idle Working Set, Stdio / HTTP Daemon | 9.90 / 10.44 MiB | 131.73 / 82.70 MiB | 13.30x / 7.92x lower |
| Peak Working Set, mixed stress c64 | 28.98 MiB | 118.25 MiB | 4.08x lower |
| `GET /health` c64 | 61,179 QPS (0.974 ms p50) | 13,048 QPS (4.775 ms p50) | 4.69x QPS |
| `initialize` c16 | 50,207 QPS (0.297 ms p50) | 240 QPS (65.80 ms p50) | 209.47x QPS |
| `tools/list` plain c16 | 33,987 QPS (0.426 ms p50) | 2,814 QPS (5.633 ms p50) | 12.08x QPS |
| `computer_status` c16 | 46,276 QPS (0.319 ms p50) | 39 QPS (412.7 ms p50) | 1196.51x QPS |
| Stdio `tools/list` seq p50 | 0.120 ms | 0.230 ms | 1.92x faster |
| `list_directory` flat200 d1 / tree d3 p50 | 2.084 / 12.13 ms | 210.6 / 1149.8 ms | 101.08x / 94.78x faster |
| Core file ops (`read_file` 4KB / `write_file` 4KB / `edit_file` / `apply_patch`) p50 | 0.375–1.091 ms | 4.590–5.286 ms | 4.78x–12.24x faster |
| `read_file` batch 20 p50 | 6.511 ms | 66.54 ms | 10.22x faster |
| `run_command` `hostname` p50 | 41.95 ms | 1045.8 ms | 24.93x faster |
| Built-in filename search, 2,000 files p50 | 15.69 ms | 536.4 ms | 34.20x faster |
| Built-in content search, 2,000 files, literal / regex p50 | 43.72 / 45.17 ms | 9336.9 / 9272.3 ms | 213.55x / 205.30x faster |
| Default repo search, `*.rs` / `ToolRegistry` p50 | 3.344 / 3.397 ms | 257.8 / 180.6 ms | 77.09x / 53.17x faster |
| Mixed concurrent stress c64 | 13,826 QPS (4.312 ms p50) | 59 QPS (1483.5 ms p50) | 235.10x QPS / 344.07x p50 |

See the full report in [benchmarks/RESULTS.md](benchmarks/RESULTS.md), methodology and isolation details in [benchmarks/README.md](benchmarks/README.md), raw data in [benchmarks/results.json](benchmarks/results.json), and runner source in [examples/benchmark.rs](examples/benchmark.rs).

### Reproduce

```bash
cargo build --release
cargo run --release --example benchmark -- --quick   # smoke run
cargo run --release --example benchmark              # full suite
```
