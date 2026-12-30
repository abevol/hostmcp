# HostMCP

Single-binary, zero-runtime-dependency host MCP server and tunnel daemon written in Rust.

HostMCP exposes guarded filesystem, search, patch, command execution, port preview, and optional desktop control tools over Streamable HTTP and stdio. A standalone Go `tsnet` sidecar under `tools/tsfunnel/` provides Tailscale Funnel support without external runtime downloads.

## Install

Prebuilt releases include both `hostmcp` and the optional `hostmcp-tsfunnel` sidecar for Windows, macOS, and Linux (`x86_64` and `arm64`).

Scoop (Windows):

```powershell
scoop bucket add abevol https://github.com/abevol/scoop-bucket
scoop install abevol/hostmcp
```

Homebrew (macOS / Linux):

```bash
brew tap abevol/tap
brew install hostmcp
```

WinGet (Windows, once submitted to `microsoft/winget-pkgs`):

```powershell
winget install abevol.HostMCP
```

Shell / PowerShell installers:

```bash
curl -fsSL https://github.com/abevol/hostmcp/releases/latest/download/install.sh | sh
```

```powershell
irm https://github.com/abevol/hostmcp/releases/latest/download/install.ps1 | iex
```

Rust (`cargo-binstall` downloads the prebuilt `hostmcp` binary; `cargo install` builds only the Rust binary without `hostmcp-tsfunnel`):

```bash
cargo binstall hostmcp
cargo install hostmcp
```

Direct archives, `.mcpb` bundles, and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/abevol/hostmcp/releases).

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

Interactive wizard (requires a TTY on stdin):

```bash
hostmcp
```

Passing any start flag (for example `--tunnel cloudflare_auth`) or using `start` / `restart` runs in strictly non-interactive command mode (never reads from stdin).

Local loopback daemon in read-only or read-write mode:

```bash
hostmcp --local-only --read-only -r . -d
hostmcp --local-only --read-write -r . -d
```

Public tunnel daemon with full control:

```bash
hostmcp --tunnel auto --full-control -r /srv/project -p 8787 -d
```

Zero-port stdio MCP transport:

```bash
hostmcp stdio --read-only -r .
```

Short flags: `-r`/`--root`, `-p`/`--port`, `-d`/`--daemon`, `-f`/`--foreground`. Pass `--json` globally for machine-readable output on status and ops commands.

Lifecycle and ops commands:

```bash
hostmcp status [--profile NAME] [--json]
hostmcp url [--profile NAME] [--json]
hostmcp stop [--profile NAME] [--json]
hostmcp --resume [--profile NAME]
hostmcp ps [--json]
hostmcp doctor [--json]
hostmcp connect [TARGET] [--apply | --dry-run] [--stdio] [--name NAME] [--profile NAME] [--json]
hostmcp logs [-n N] [-f] [--profile NAME]
hostmcp audit [-n N] [-f] [--profile NAME] [--json]
hostmcp reload [--profile NAME] [--json]
hostmcp restart [--profile NAME]
hostmcp rotate-key [--profile NAME] [--json]
hostmcp completions <bash|zsh|fish|powershell>
hostmcp ui [--no-open] [--profile NAME]
hostmcp service install [--profile NAME]
hostmcp service uninstall [--profile NAME]
```

Supported `connect` targets are `claude-desktop`, `claude-code`, `cursor`, `codex`, `vscode`, `windsurf`, `antigravity`, `gemini-cli`, and `print` (default). `--dry-run` is the default; `--apply` backs up the existing config to `<file>.bak` and merges the server entry idempotently.

`hostmcp ui` opens the embedded loopback-only console at `GET /__local_admin/ui` (`#key=...` is stripped via `history.replaceState`); non-loopback requests or spoofed `Host` / `X-Forwarded-For` headers return `404`.

## Tunnels

Supported `--tunnel` values are `auto`, `local`, `tunnl_gg`, `localhost_run`, `cloudflare_quick`, `cloudflare_auth`, `frp_custom`, and `tailscale_funnel`.

- Fixed tunnels (`cloudflare_auth`, `frp_custom`, `tailscale_funnel`) acquire cross-process lease files under `~/.hostmcp-locks/tunnels/` to prevent concurrent hijacking.
- `cloudflare_auth` supports both manual Zero Trust tokens (`--cf-token --cf-hostname`) and automatic locally-managed setup via `cloudflared` CLI (omit `--cf-token` to launch browser login once, choose a root domain, and isolate `cert.pem`, credentials, `state.json`, and dynamic `config.yml` under `<profile_home>/cloudflare/`). Pass `--cf-relogin` to re-authenticate or switch domains. By default, the subdomain uses `mcp-<profile>` when `--profile` is set (otherwise `mcp-<6-char-hash>.<root_domain>`): the interactive wizard confirms the subdomain in its menu, while non-interactive command mode never reads from stdin and directly uses the default subdomain unless `--cf-hostname` is passed (browser OAuth login still runs if local credentials are missing or `--cf-relogin` is set); the underlying named tunnel is isolated per device (`mcp-<profile>-<4-char-hash>` for named profiles) to avoid cross-machine collisions on shared accounts.
- `tailscale_funnel` searches `HOSTMCP_TSFUNNEL_BIN`, the directory containing the `hostmcp` binary, `~/.hostmcp/bin/`, and `PATH`. If missing, explicit mode prints the build command and `auto` mode skips to the next provider.
- The `tsnet` sidecar emits JSON Lines events (`auth_url`, `connected`, `ready`, `cert_ready`, `cert_error`, `error`) on stdout and warms TLS certificates asynchronously via `CertPair` with backoff retries.
- Active tunnels are supervised with exponential backoff (`2s`, `4s`, `8s`, `15s`) and a `30s` healthy uptime reset.

## Tools

- `computer_status`, `hostmcp_info`, `code_diagnostics` (runs detected `tsc`, `eslint`, `ruff`, `cargo`, `go vet`, and `biome` checks concurrently)
- `list_directory`, `read_file` (multi-`ranges`, mixed object `paths[]`, parallel batch budget), `write_file`, `edit_file` (nearest-line, EOL, and indent mismatch hints), `apply_patch` (nearest-line hunk hints), `transfer_file`
- `search_files` (two-stage lazy `WorkspaceIndex` with OS `ReadDirectoryChangesW` watcher and trigram index, `contextLines`, `outputMode`, `respectGitignore`)
- `run_command`, `run_shell` (`BackgroundJobManager` via `keep_background` and `jobAction`, plus lazy `ShellPool` with 60s idle auto-exit and per-call isolation)
- `expose_port` (local HTTP/WS proxy and NAT reverse relay under `/p/<token>/` and `/r/<token>`)
- `computer` (unified desktop control via native Win32 FFI on Windows with in-memory fast PNG encoding, zero PowerShell subprocesses, and zero GUI crate dependencies)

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

Set `HOSTMCP_HOME` and `HOSTMCP_COORD_DIR` to isolate storage locations. Tuning flags: `HOSTMCP_INDEX_BUDGET_MB` (default `8`, `0` disables `WorkspaceIndex`) and `HOSTMCP_SHELL_POOL` (default enabled, `0` disables lazy `ShellPool`).

## Benchmarks

Full benchmark comparing HostMCP `0.1.0` (`rustc 1.99.1`, commit `f0641a1`) against LocalMCP-CLI `0.3.1` (`node v24.22.1`, invoked directly via `node bin/cli.js` to exclude Windows `.cmd` wrapper overhead) on Windows 11 Pro (AMD Ryzen 7 5800X, 16 logical threads, 63.9 GiB RAM), with `0` errors across all subtests:

| Metric | HostMCP | LocalMCP-CLI | Comparison |
| :--- | ---: | ---: | ---: |
| Artifact size / incl. `node.exe` | 5.22 MiB / 5.22 MiB | 31.45 MiB / 121.01 MiB | 6.03x / 23.19x smaller |
| File count / runtime deps | 1 / 0 | 4,229 / Node.js >= 24 | Single static binary |
| CLI `--version` p50 | 34.44 ms | 170.7 ms | 4.96x faster |
| Stdio cold start to first `read_file` 4KB p50 | 46.14 ms | 2074.9 ms | 44.97x faster |
| Foreground HTTP `/health` ready p50 | 54.24 ms | 467.1 ms | 8.61x faster |
| Daemon `start` / `stop` p50 | 94.78 / 45.42 ms | 655.5 / 187.8 ms | 6.92x / 4.13x faster |
| Idle Working Set, Stdio / HTTP Daemon | 9.43 / 9.94 MiB | 131.50 / 82.99 MiB | 13.95x / 8.35x lower |
| Peak Working Set, mixed stress c64 | 22.77 MiB | 119.27 MiB | 5.24x lower |
| `GET /health` c64 | 63,705 QPS (0.954 ms p50) | 12,995 QPS (4.785 ms p50) | 4.90x QPS |
| `initialize` c16 | 52,025 QPS (0.292 ms p50) | 210 QPS (74.34 ms p50) | 248.26x QPS |
| `tools/list` plain c16 | 32,521 QPS (0.433 ms p50) | 2,744 QPS (5.653 ms p50) | 11.85x QPS |
| `tools/list` gzip c16 | 29,019 QPS (0.486 ms p50) | 2,074 QPS (7.238 ms p50) | 13.99x QPS / 14.90x p50 |
| `computer_status` c16 | 48,479 QPS (0.299 ms p50) | 38 QPS (414.3 ms p50) | 1259.32x QPS |
| Stdio `tools/list` seq p50 | 0.122 ms | 0.245 ms | 2.01x faster |
| `list_directory` flat200 d1 / tree d3 p50 | 1.155 / 6.811 ms | 226.2 / 1175.0 ms | 195.77x / 172.52x faster |
| Core file ops (`read_file` 4KB / `write_file` 4KB / `edit_file` / `apply_patch`) p50 | 0.329–1.107 ms | 4.778–5.769 ms | 5.01x–14.54x faster |
| `read_file` batch 20 p50 | 1.590 ms | 69.52 ms | 43.71x faster |
| `run_command` `hostname` p50 | 44.09 ms | 1309.8 ms | 29.70x faster |
| Built-in filename search, 2,000 files p50 | 1.224 ms | 583.1 ms | 476.49x faster |
| Built-in content search, 2,000 files, literal / regex p50 | 3.095 / 3.111 ms | 10006.5 / 9599.1 ms | 3233.53x / 3085.74x faster |
| Default repo search, `*.rs` / `ToolRegistry` p50 | 3.537 / 1.464 ms | 278.5 / 176.9 ms | 78.76x / 120.87x faster |
| Mixed concurrent stress c64 | 16,031 QPS (3.697 ms p50) | 57 QPS (1543.1 ms p50) | 282.53x QPS / 417.37x p50 |

In 3-round alternating HostMCP-only A/B runs comparing `f0641a1` against `cbdd655` (0 errors across all rounds), native Win32 desktop control improved `computer` `cursor` `274.76 -> 0.155 ms` (`1777.23x`), `windows` `1683.52 -> 1.197 ms` (`1406.80x`), and `screenshot` `354.42 -> 32.67 ms` (`10.85x`); lazy `ShellPool` improved repeated `run_shell` `388.21 -> 5.266 ms` (`73.72x`); concurrent `stdio` improved 8x pipelined RPC `2.994 -> 1.324 ms` (`2.26x`).

See the full report in [benchmarks/RESULTS.md](benchmarks/RESULTS.md), methodology and isolation details in [benchmarks/README.md](benchmarks/README.md), raw data in [benchmarks/results.json](benchmarks/results.json), and runner source in [examples/benchmark.rs](examples/benchmark.rs).

### Reproduce

```bash
cargo build --release
cargo run --release --example benchmark -- --quick        # smoke run
cargo run --release --example benchmark -- --hostmcp-only # HostMCP single-side suite
cargo run --release --example benchmark                   # full suite
```
