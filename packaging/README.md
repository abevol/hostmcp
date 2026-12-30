# HostMCP Release Packaging

This directory contains the unified release tooling used by `.github/workflows/release.yml` to verify versions, build deterministic `.mcpb` bundles, and render manifests for Homebrew, Scoop, the Official MCP Registry, and WinGet.

## Required and Optional GitHub Secrets

Configure these under **Settings → Secrets and variables → Actions** in `abevol/hostmcp`:

| Secret | Required For | Notes |
| :--- | :--- | :--- |
| `TAP_GITHUB_TOKEN` | Homebrew Tap (`abevol/homebrew-tap`) and Scoop fallback | Fine-grained or classic PAT with `contents: write` on `abevol/homebrew-tap` (and optionally `abevol/scoop-bucket`). |
| `SCOOP_BUCKET_TOKEN` | Scoop Bucket (`abevol/scoop-bucket`) | Optional override if you prefer a separate token from `TAP_GITHUB_TOKEN`. |
| `CARGO_REGISTRY_TOKEN` | `crates.io` (`cargo publish --locked`) | API token from `https://crates.io/settings/tokens` with `publish-new` / `publish-update`. |

If a secret is not configured, the corresponding job records a skip notice in `$GITHUB_STEP_SUMMARY` and succeeds without failing the release.

## Official MCP Registry

Publishing to `registry.modelcontextprotocol.io` uses **GitHub OIDC** (`id-token: write`) via `mcp-publisher` (`v1.8.61`, Sigstore-verified) and requires no static secret. It runs automatically on `v*` tag pushes (not `workflow_dispatch`).

## Release Checklist

1. Bump `version` in both `Cargo.toml` and `tools/tsfunnel/main.go`.
2. Commit and push to `main`, and ensure `CI` is green.
3. Create and push a version tag:

   ```bash
   git tag -a v0.1.0 -m "release: v0.1.0"
   git push origin v0.1.0
   ```

4. Wait for the `Release` workflow to finish. Download the `release-manifests` artifact if you want to submit or update WinGet manifests.

## First-Time WinGet Submission

The `release-manifests` artifact contains ready-to-submit WinGet `1.10.0` manifests under `winget/`:

- `abevol.HostMCP.yaml`
- `abevol.HostMCP.installer.yaml`
- `abevol.HostMCP.locale.en-US.yaml`

Copy them to `manifests/a/abevol/HostMCP/<version>/` in a fork of `microsoft/winget-pkgs` and open a pull request. Validate locally first if `winget` is installed:

```powershell
winget validate --manifest .\winget
```

## Local Self-Test

```bash
python packaging/release_tools.py self-test
```
