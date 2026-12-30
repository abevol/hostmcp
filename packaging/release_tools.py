#!/usr/bin/env python3
"""Release packaging, version verification, and manifest rendering for HostMCP."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile

REPO_DEFAULT = "abevol/hostmcp"
DESCRIPTION = "Single-binary host MCP server for files, search, shell, tunnels, and desktop."
MCP_SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
WINGET_SCHEMA_VERSION = "1.10.0"
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

TARGETS: dict[str, dict[str, str]] = {
    "x86_64-pc-windows-msvc": {
        "ext": "zip",
        "os": "windows",
        "arch": "x86_64",
        "bin": "hostmcp.exe",
        "sidecar": "hostmcp-tsfunnel.exe",
        "mcpb_platform": "win32",
        "winget_arch": "x64",
    },
    "aarch64-pc-windows-msvc": {
        "ext": "zip",
        "os": "windows",
        "arch": "aarch64",
        "bin": "hostmcp.exe",
        "sidecar": "hostmcp-tsfunnel.exe",
        "mcpb_platform": "win32",
        "winget_arch": "arm64",
    },
    "x86_64-apple-darwin": {
        "ext": "tar.gz",
        "os": "darwin",
        "arch": "x86_64",
        "bin": "hostmcp",
        "sidecar": "hostmcp-tsfunnel",
        "mcpb_platform": "darwin",
    },
    "aarch64-apple-darwin": {
        "ext": "tar.gz",
        "os": "darwin",
        "arch": "aarch64",
        "bin": "hostmcp",
        "sidecar": "hostmcp-tsfunnel",
        "mcpb_platform": "darwin",
    },
    "x86_64-unknown-linux-gnu": {
        "ext": "tar.gz",
        "os": "linux",
        "arch": "x86_64",
        "bin": "hostmcp",
        "sidecar": "hostmcp-tsfunnel",
        "mcpb_platform": "linux",
    },
    "aarch64-unknown-linux-gnu": {
        "ext": "tar.gz",
        "os": "linux",
        "arch": "aarch64",
        "bin": "hostmcp",
        "sidecar": "hostmcp-tsfunnel",
        "mcpb_platform": "linux",
    },
}

VERSION_TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def write_text_lf(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(normalized)


def archive_name(version: str, target: str) -> str:
    ext = TARGETS[target]["ext"]
    return f"hostmcp-v{version}-{target}.{ext}"


def mcpb_name(version: str, target: str) -> str:
    return f"hostmcp-v{version}-{target}.mcpb"


def parse_cargo_version(cargo_toml: Path) -> str:
    text = cargo_toml.read_text(encoding="utf-8")
    in_package = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_package = line == "[package]"
            continue
        if in_package:
            m = re.match(r'^version\s*=\s*"([^"]+)"', line)
            if m:
                return m.group(1)
    raise ValueError(f"Could not find [package] version in {cargo_toml}")


def parse_go_version(go_main: Path) -> str:
    text = go_main.read_text(encoding="utf-8")
    m = re.search(r'^\s*const\s+version\s*=\s*"([^"]+)"\s*$', text, re.MULTILINE)
    if not m:
        raise ValueError(f"Could not find const version in {go_main}")
    return m.group(1)


def cmd_verify_version(args: argparse.Namespace) -> None:
    m = VERSION_TAG_RE.match(args.tag)
    if not m:
        raise ValueError(
            f"Invalid tag {args.tag!r}; expected semantic version tag like v0.1.0"
        )
    tag_ver = m.group(1)
    cargo_ver = parse_cargo_version(Path(args.cargo_toml))
    go_ver = parse_go_version(Path(args.go_main))
    if cargo_ver != tag_ver or go_ver != tag_ver:
        raise ValueError(
            f"Version mismatch: tag={tag_ver}, Cargo.toml={cargo_ver}, {args.go_main}={go_ver}"
        )
    print(f"Verified version {tag_ver} across tag, Cargo.toml, and {args.go_main}")


def add_zip_bytes(
    zf: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    executable: bool = False,
) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3
    mode = 0o100755 if executable else 0o100644
    zi.external_attr = mode << 16
    zf.writestr(zi, data)


def build_mcpb(
    version: str,
    target: str,
    binary: Path,
    license_path: Path,
    readme_path: Path,
    out_path: Path,
    repo: str = REPO_DEFAULT,
) -> None:
    if target not in TARGETS:
        raise ValueError(f"Unknown target {target!r}")
    meta = TARGETS[target]
    bin_rel = f"bin/{meta['bin']}"
    owner = repo.split("/", 1)[0]
    manifest = {
        "manifest_version": "0.3",
        "name": "hostmcp",
        "display_name": "HostMCP",
        "version": version,
        "description": DESCRIPTION,
        "author": {
            "name": owner,
            "url": f"https://github.com/{owner}",
        },
        "repository": {
            "type": "git",
            "url": f"https://github.com/{repo}.git",
        },
        "homepage": f"https://github.com/{repo}",
        "license": "Apache-2.0",
        "server": {
            "type": "binary",
            "entry_point": bin_rel,
            "mcp_config": {
                "command": f"${{__dirname}}/{bin_rel}",
                "args": ["stdio", "--read-only"],
                "env": {},
            },
        },
        "compatibility": {
            "platforms": [meta["mcpb_platform"]],
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    is_unix = meta["os"] != "windows"
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_zip_bytes(zf, "manifest.json", manifest_bytes, executable=False)
        add_zip_bytes(zf, bin_rel, binary.read_bytes(), executable=is_unix)
        add_zip_bytes(zf, "LICENSE", license_path.read_bytes(), executable=False)
        add_zip_bytes(zf, "README.md", readme_path.read_bytes(), executable=False)


def cmd_build_mcpb(args: argparse.Namespace) -> None:
    build_mcpb(
        version=args.version,
        target=args.target,
        binary=Path(args.binary),
        license_path=Path(args.license),
        readme_path=Path(args.readme),
        out_path=Path(args.out),
        repo=args.repo,
    )
    print(f"Built MCPB bundle: {args.out}")


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Invalid checksum line {lineno} in {path}: {raw_line!r}")
        digest, fname = parts[0].lower(), parts[1].lstrip("*").strip()
        if not SHA256_RE.match(digest):
            raise ValueError(f"Invalid SHA-256 digest on line {lineno} in {path}: {digest!r}")
        sums[fname] = digest
    return sums


def require_hash(sums: dict[str, str], filename: str) -> str:
    if filename not in sums:
        raise ValueError(f"Missing checksum entry for {filename}")
    return sums[filename]


def render_homebrew(version: str, repo: str, sums: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/v{version}"
    mac_arm = archive_name(version, "aarch64-apple-darwin")
    mac_x64 = archive_name(version, "x86_64-apple-darwin")
    lin_arm = archive_name(version, "aarch64-unknown-linux-gnu")
    lin_x64 = archive_name(version, "x86_64-unknown-linux-gnu")
    return f"""class Hostmcp < Formula
  desc "{DESCRIPTION}"
  homepage "https://github.com/{repo}"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{require_hash(sums, mac_arm)}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{require_hash(sums, mac_x64)}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{require_hash(sums, lin_arm)}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{require_hash(sums, lin_x64)}"
    end
  end

  def install
    bin.install "hostmcp"
    bin.install "hostmcp-tsfunnel"
    bash_completion.install "completions/hostmcp.bash" => "hostmcp"
    zsh_completion.install "completions/_hostmcp"
    fish_completion.install "completions/hostmcp.fish"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/hostmcp --version")
  end
end
"""


def render_scoop(version: str, repo: str, sums: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/v{version}"
    win_x64 = archive_name(version, "x86_64-pc-windows-msvc")
    win_arm = archive_name(version, "aarch64-pc-windows-msvc")
    manifest = {
        "version": version,
        "description": DESCRIPTION,
        "homepage": f"https://github.com/{repo}",
        "license": "Apache-2.0",
        "architecture": {
            "64bit": {
                "url": f"{base}/{win_x64}",
                "hash": require_hash(sums, win_x64),
            },
            "arm64": {
                "url": f"{base}/{win_arm}",
                "hash": require_hash(sums, win_arm),
            },
        },
        "bin": [
            "hostmcp.exe",
            "hostmcp-tsfunnel.exe",
        ],
        "checkver": "github",
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{repo}/releases/download/v$version/hostmcp-v$version-x86_64-pc-windows-msvc.zip",
                },
                "arm64": {
                    "url": f"https://github.com/{repo}/releases/download/v$version/hostmcp-v$version-aarch64-pc-windows-msvc.zip",
                },
            },
            "hash": {
                "url": "$baseurl/SHA256SUMS.txt",
            },
        },
    }
    return json.dumps(manifest, indent=4, ensure_ascii=False) + "\n"


def render_server_json(version: str, repo: str, sums: dict[str, str]) -> str:
    owner, repo_name = repo.split("/", 1)
    base = f"https://github.com/{repo}/releases/download/v{version}"
    packages = []
    for target in TARGETS:
        bundle = mcpb_name(version, target)
        packages.append(
            {
                "registryType": "mcpb",
                "identifier": f"{base}/{bundle}",
                "version": version,
                "fileSha256": require_hash(sums, bundle),
                "transport": {
                    "type": "stdio",
                },
            }
        )
    data = {
        "$schema": MCP_SCHEMA_URL,
        "name": f"io.github.{owner}/{repo_name}",
        "title": "HostMCP",
        "description": DESCRIPTION,
        "version": version,
        "repository": {
            "url": f"https://github.com/{repo}",
            "source": "github",
        },
        "websiteUrl": f"https://github.com/{repo}",
        "packages": packages,
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(version: str, repo: str, sums: dict[str, str]) -> dict[str, str]:
    owner = repo.split("/", 1)[0]
    pkg_id = f"{owner}.HostMCP"
    base = f"https://github.com/{repo}/releases/download/v{version}"
    win_x64 = archive_name(version, "x86_64-pc-windows-msvc")
    win_arm = archive_name(version, "aarch64-pc-windows-msvc")

    version_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{WINGET_SCHEMA_VERSION}.schema.json

PackageIdentifier: {pkg_id}
PackageVersion: {version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: {WINGET_SCHEMA_VERSION}
"""

    installer_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{WINGET_SCHEMA_VERSION}.schema.json

PackageIdentifier: {pkg_id}
PackageVersion: {version}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: hostmcp.exe
    PortableCommandAlias: hostmcp
  - RelativeFilePath: hostmcp-tsfunnel.exe
    PortableCommandAlias: hostmcp-tsfunnel
Installers:
  - Architecture: x64
    InstallerUrl: {base}/{win_x64}
    InstallerSha256: {require_hash(sums, win_x64).upper()}
  - Architecture: arm64
    InstallerUrl: {base}/{win_arm}
    InstallerSha256: {require_hash(sums, win_arm).upper()}
ManifestType: installer
ManifestVersion: {WINGET_SCHEMA_VERSION}
"""

    locale_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{WINGET_SCHEMA_VERSION}.schema.json

PackageIdentifier: {pkg_id}
PackageVersion: {version}
PackageLocale: en-US
Publisher: {owner}
PublisherUrl: https://github.com/{owner}
PackageName: HostMCP
PackageUrl: https://github.com/{repo}
License: Apache-2.0
LicenseUrl: https://github.com/{repo}/blob/v{version}/LICENSE
ShortDescription: {DESCRIPTION}
Tags:
  - mcp
  - cli
  - daemon
  - tunnel
  - ai
ReleaseNotesUrl: https://github.com/{repo}/releases/tag/v{version}
ManifestType: defaultLocale
ManifestVersion: {WINGET_SCHEMA_VERSION}
"""
    return {
        f"winget/{pkg_id}.yaml": version_yaml,
        f"winget/{pkg_id}.installer.yaml": installer_yaml,
        f"winget/{pkg_id}.locale.en-US.yaml": locale_yaml,
    }


def render_manifests(version: str, repo: str, checksums_path: Path, out_dir: Path) -> None:
    sums = parse_checksums(checksums_path)
    write_text_lf(out_dir / "hostmcp.rb", render_homebrew(version, repo, sums))
    write_text_lf(out_dir / "hostmcp.json", render_scoop(version, repo, sums))
    write_text_lf(out_dir / "server.json", render_server_json(version, repo, sums))
    for rel_path, content in render_winget(version, repo, sums).items():
        write_text_lf(out_dir / rel_path, content)


def cmd_render_manifests(args: argparse.Namespace) -> None:
    render_manifests(
        version=args.version,
        repo=args.repo,
        checksums_path=Path(args.checksums),
        out_dir=Path(args.out_dir),
    )
    print(f"Rendered manifests to {args.out_dir}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_self_test(_args: argparse.Namespace) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    version = parse_cargo_version(repo_root / "Cargo.toml")
    go_version = parse_go_version(repo_root / "tools" / "tsfunnel" / "main.go")
    assert version == go_version, f"Cargo ({version}) != Go ({go_version})"
    assert len(DESCRIPTION) <= 100, f"DESCRIPTION too long: {len(DESCRIPTION)}"

    with tempfile.TemporaryDirectory(prefix="hostmcp-release-test-") as tmp_str:
        tmp = Path(tmp_str)
        license_path = tmp / "LICENSE"
        readme_path = tmp / "README.md"
        license_path.write_text("Apache-2.0\n", encoding="utf-8")
        readme_path.write_text("# HostMCP\n", encoding="utf-8")

        checksum_lines = []
        for target, meta in TARGETS.items():
            dummy_bin = tmp / f"bin-{target}"
            dummy_bin.write_bytes(f"binary-{target}".encode("utf-8"))

            arc = tmp / archive_name(version, target)
            arc.write_bytes(f"archive-{target}".encode("utf-8"))
            checksum_lines.append(f"{sha256_file(arc)}  {arc.name}")

            bundle_a = tmp / mcpb_name(version, target)
            bundle_b = tmp / f"repeat-{mcpb_name(version, target)}"
            build_mcpb(version, target, dummy_bin, license_path, readme_path, bundle_a)
            build_mcpb(version, target, dummy_bin, license_path, readme_path, bundle_b)
            hash_a = sha256_file(bundle_a)
            hash_b = sha256_file(bundle_b)
            assert hash_a == hash_b, f"Non-deterministic MCPB build for {target}"
            with zipfile.ZipFile(bundle_a, "r") as zf:
                names = set(zf.namelist())
                expected_bin = f"bin/{meta['bin']}"
                assert names == {"manifest.json", expected_bin, "LICENSE", "README.md"}, names
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                assert manifest["manifest_version"] == "0.3"
                assert manifest["server"]["type"] == "binary"
                assert manifest["server"]["entry_point"] == expected_bin
                assert manifest["compatibility"]["platforms"] == [meta["mcpb_platform"]]
            checksum_lines.append(f"{hash_a}  {bundle_a.name}")

        sums_path = tmp / "SHA256SUMS.txt"
        write_text_lf(sums_path, "\n".join(checksum_lines) + "\n")
        out_dir = tmp / "out"
        render_manifests(version, REPO_DEFAULT, sums_path, out_dir)

        rb = (out_dir / "hostmcp.rb").read_text(encoding="utf-8")
        for target in (
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-gnu",
        ):
            assert archive_name(version, target) in rb
        assert "bash_completion.install" in rb
        assert "zsh_completion.install" in rb
        assert "fish_completion.install" in rb
        assert "test do" in rb

        scoop_raw = (out_dir / "hostmcp.json").read_bytes()
        assert not scoop_raw.startswith(b"\xef\xbb\xbf")
        assert b"\r" not in scoop_raw
        scoop_text = scoop_raw.decode("utf-8")
        scoop_obj = json.loads(scoop_text)
        assert "\n    \"version\":" in scoop_text
        assert set(scoop_obj["architecture"].keys()) == {"64bit", "arm64"}
        assert scoop_obj["bin"] == ["hostmcp.exe", "hostmcp-tsfunnel.exe"]
        assert scoop_obj["checkver"] == "github"
        assert scoop_obj["autoupdate"]["hash"]["url"] == "$baseurl/SHA256SUMS.txt"

        server_obj = json.loads((out_dir / "server.json").read_text(encoding="utf-8"))
        assert server_obj["$schema"] == MCP_SCHEMA_URL
        assert server_obj["name"] == "io.github.abevol/hostmcp"
        assert len(server_obj["description"]) <= 100
        assert len(server_obj["packages"]) == len(TARGETS)
        for pkg in server_obj["packages"]:
            assert pkg["registryType"] == "mcpb"
            assert "mcp" in pkg["identifier"].lower()
            assert SHA256_RE.match(pkg["fileSha256"])
            assert pkg["transport"]["type"] == "stdio"

        owner = REPO_DEFAULT.split("/", 1)[0]
        winget_dir = out_dir / "winget"
        ver_yaml = (winget_dir / f"{owner}.HostMCP.yaml").read_text(encoding="utf-8")
        inst_yaml = (winget_dir / f"{owner}.HostMCP.installer.yaml").read_text(encoding="utf-8")
        loc_yaml = (winget_dir / f"{owner}.HostMCP.locale.en-US.yaml").read_text(encoding="utf-8")
        for text in (ver_yaml, inst_yaml, loc_yaml):
            assert f"ManifestVersion: {WINGET_SCHEMA_VERSION}" in text
        assert "NestedInstallerType: portable" in inst_yaml
        sha_matches = re.findall(r"InstallerSha256:\s*(\S+)", inst_yaml)
        assert len(sha_matches) == 2
        for digest in sha_matches:
            assert re.match(r"^[0-9A-F]{64}$", digest), digest

    print(f"self-test passed for version {version} ({len(TARGETS)} targets)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify-version", help="Verify tag matches Cargo.toml and Go sidecar")
    p_ver.add_argument("--tag", required=True)
    p_ver.add_argument("--cargo-toml", default="Cargo.toml")
    p_ver.add_argument("--go-main", default="tools/tsfunnel/main.go")
    p_ver.set_defaults(func=cmd_verify_version)

    p_mcpb = sub.add_parser("build-mcpb", help="Build a deterministic MCPB 0.3 bundle")
    p_mcpb.add_argument("--version", required=True)
    p_mcpb.add_argument("--target", required=True)
    p_mcpb.add_argument("--binary", required=True)
    p_mcpb.add_argument("--license", default="LICENSE")
    p_mcpb.add_argument("--readme", default="README.md")
    p_mcpb.add_argument("--repo", default=REPO_DEFAULT)
    p_mcpb.add_argument("--out", required=True)
    p_mcpb.set_defaults(func=cmd_build_mcpb)

    p_ren = sub.add_parser("render-manifests", help="Render Homebrew, Scoop, MCP Registry, and Winget manifests")
    p_ren.add_argument("--version", required=True)
    p_ren.add_argument("--repo", default=REPO_DEFAULT)
    p_ren.add_argument("--checksums", required=True)
    p_ren.add_argument("--out-dir", required=True)
    p_ren.set_defaults(func=cmd_render_manifests)

    p_test = sub.add_parser("self-test", help="Run built-in self-tests for packaging helpers")
    p_test.set_defaults(func=cmd_self_test)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
