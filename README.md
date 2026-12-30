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

Full benchmark comparing HostMCP `0.1.0` (`bf9c95c`, `rustc 1.99.1`) against LocalMCP-CLI `0.3.1` (`node v24.22.1`, invoked directly via `node bin/cli.js` to exclude Windows `.cmd` wrapper overhead) on Windows 11 Pro (AMD Ryzen 7 5800X, 16 logical threads, 63.9 GiB RAM), with `0` errors across all subtests:

| Metric | HostMCP | LocalMCP-CLI | Comparison |
| :--- | ---: | ---: | ---: |
| Artifact size / incl. `node.exe` | 5.14 MiB / 5.14 MiB | 31.45 MiB / 121.01 MiB | 6.11x / 23.52x smaller |
| File count / runtime deps | 1 / 0 | 4,229 / Node.js >= 24 | Single static binary |
| CLI `--version` p50 | 35.80 ms | 163.1 ms | 4.55x faster |
| Stdio cold start to first `read_file` 4KB p50 | 46.41 ms | 1921.6 ms | 41.41x faster |
| Foreground HTTP `/health` ready p50 | 48.50 ms | 443.7 ms | 9.15x faster |
| Daemon `start` p50 | 88.96 ms | 634.6 ms | 7.13x faster |
| Idle Working Set, Stdio / HTTP Daemon | 9.79 / 9.93 MiB | 131.30 / 82.91 MiB | 13.42x / 8.35x lower |
| Peak Working Set, mixed stress c64 | 23.98 MiB | 115.01 MiB | 4.80x lower |
| `GET /health` c64 | 63,878 QPS (0.941 ms p50) | 13,601 QPS (4.558 ms p50) | 4.70x QPS |
| `tools/list` plain c16 | 15,665 QPS (0.928 ms p50) | 2,800 QPS (5.625 ms p50) | 5.59x QPS |
| `computer_status` c16 | 3,123 QPS (4.892 ms p50) | 39 QPS (411.7 ms p50) | 80.41x QPS |
| Core file ops (`read_file` 4KB / `write_file` 4KB / `edit_file` / `apply_patch`) p50 | 2.257–2.679 ms | 4.920–5.158 ms | 1.91x–2.19x faster |
| `run_command` `hostname` p50 | 43.68 ms | 1094.2 ms | 25.05x faster |
| Built-in content search, 2,000 files, literal / regex p50 | 1341.5 / 1358.1 ms | 9507.1 / 9302.6 ms | 7.09x / 6.85x faster |
| Default repo search, `*.rs` / `ToolRegistry` p50 | 25.27 / 44.66 ms | 268.7 / 196.3 ms | 10.63x / 4.39x faster |
| Mixed concurrent stress c64 | 395 QPS (70.46 ms p50) | 58 QPS (1516.8 ms p50) | 6.83x QPS / 21.53x p50 |

LocalMCP-CLI is currently faster in two cases: pure built-in filename walk over 2,000 files (`551.3 ms` vs `973.7 ms` p50, due to per-entry `canonicalize_existing_prefix` in HostMCP's `assert_public_path`) and sequential stdio `tools/list` (`0.273 ms` vs `0.479 ms` p50, due to cached descriptors in LocalMCP-CLI).

See the full report in [benchmarks/RESULTS.md](benchmarks/RESULTS.md), methodology and isolation details in [benchmarks/README.md](benchmarks/README.md), raw data in [benchmarks/results.json](benchmarks/results.json), and runner source in [examples/benchmark.rs](examples/benchmark.rs).

### Reproduce

```bash
cargo build --release
cargo run --release --example benchmark -- --quick   # smoke run
cargo run --release --example benchmark              # full suite
```
