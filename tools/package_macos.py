#!/usr/bin/env python3
"""Package the Apple Silicon client, starbridge-mcp, and Tailscale runtime as a signed .app and .zip."""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile

from fetch_runtime import load_toml, parse_manifest, sha256


REPO = Path(__file__).resolve().parents[1]
CLIENT_RUNTIME = {
    "tailscale": ("tailscaled", "tailscale"),
}
LICENSES = {"tailscale": ("LICENSE",)}


def package(
    binary: Path,
    runtime: Path,
    cache: Path,
    output: Path,
    signing_identity: str = "-",
    arch: str = "arm64",
    manifest_path: Path | None = None,
) -> Path:
    if arch not in ("arm64", "x86_64"):
        raise SystemExit(f"不支持的 macOS 目标架构: {arch}（仅支持 arm64 或 x86_64）")
    if output.suffix != ".app" or output.exists() or output.is_symlink():
        raise SystemExit("输出必须是尚不存在的 .app 路径；请使用新的 --output，保留已有应用和数据")
    if not binary.is_file():
        raise SystemExit(f"缺少客户端: {binary}，请先执行 cargo build --release -p starbridge-client --bins")
    mcp_binary = binary.with_name("starbridge-mcp")
    if not mcp_binary.is_file():
        raise SystemExit(f"缺少 MCP 组件: {mcp_binary}，请使用 --bins 完整构建客户端")

    manifest = json.loads((runtime / "runtime-manifest.json").read_text(encoding="utf-8"))
    locked_file = manifest_path or (REPO / f"vendor/manifest.darwin-{arch}.toml")
    locked = parse_manifest(locked_file)
    records = []
    licenses = {}

    for artifact in locked:
        name = artifact["name"]
        matches = [record for record in manifest if record.get("name") == name]
        if len(matches) != 1:
            raise SystemExit(f"运行时清单必须包含唯一的 {name} 记录")
        record = copy.deepcopy(matches[0])
        if any(record.get(key) != artifact[key] for key in ("version", "url", "sha256")):
            raise SystemExit(f"{name} 运行时与 macOS 锁定清单不一致")
        archive = cache / artifact["url"].rsplit("/", 1)[-1]
        if not archive.is_file() or sha256(archive) != artifact["sha256"]:
            raise SystemExit(f"来源包缺失或 SHA-256 校验失败: {archive}")
        for filename in CLIENT_RUNTIME[name]:
            source = runtime / filename
            expected = record.get("file_sha256", {}).get(filename)
            if not source.is_file() or not expected or sha256(source) != expected:
                raise SystemExit(f"运行时文件校验失败: {filename}，请重新执行 tools/fetch_runtime.py")
        with tarfile.open(archive) as bundle:
            licenses[name] = {}
            for filename in LICENSES[name]:
                members = [
                    member
                    for member in bundle.getmembers()
                    if member.isfile() and Path(member.name).name == filename
                ]
                if not members:
                    raise SystemExit(f"{name} 来源包缺少许可证 {filename}")
                # Prefer top-level repository LICENSE when sub-packages also have LICENSE files.
                members.sort(key=lambda m: len(Path(m.name).parts))
                with bundle.extractfile(members[0]) as source:
                    licenses[name][filename] = source.read()
        record["files"] = list(CLIENT_RUNTIME[name])
        record["file_sha256"] = {
            filename: record["file_sha256"][filename] for filename in record["files"]
        }
        records.append(record)

    for source in [
        binary,
        mcp_binary,
        *(runtime / filename for names in CLIENT_RUNTIME.values() for filename in names),
    ]:
        subprocess.run(["lipo", str(source), "-verify_arch", arch], check=True, capture_output=True)

    config = json.loads((REPO / "client/tauri.conf.json").read_text(encoding="utf-8"))
    version = load_toml(REPO / "Cargo.toml")["workspace"]["package"]["version"]
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".starbridge-package-", dir=output.parent) as temporary:
        app = Path(temporary) / "StarBridge.app"
        contents = app / "Contents"
        macos_dir = contents / "MacOS"
        resources = contents / "Resources"
        bundled_runtime = resources / "runtime"
        bundled_runtime.mkdir(parents=True)
        macos_dir.mkdir(parents=True)

        executable = macos_dir / "starbridge"
        shutil.copy2(binary, executable)
        executable.chmod(0o755)

        bundled_mcp = macos_dir / "starbridge-mcp"
        shutil.copy2(mcp_binary, bundled_mcp)
        bundled_mcp.chmod(0o755)
        subprocess.run(
            ["codesign", "--force", "--sign", signing_identity, str(bundled_mcp)],
            check=True,
            capture_output=True,
        )

        shutil.copy2(REPO / "client/icons/icon.icns", resources / "icon.icns")
        for record in records:
            for filename in record["files"]:
                destination = bundled_runtime / filename
                shutil.copy2(runtime / filename, destination)
                destination.chmod(0o755)
                subprocess.run(
                    ["codesign", "--force", "--sign", signing_identity, str(destination)],
                    check=True,
                    capture_output=True,
                )
            record["file_sha256"] = {
                filename: sha256(bundled_runtime / filename) for filename in record["files"]
            }

        manifest_bytes = (json.dumps(records, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        (bundled_runtime / "runtime-manifest.json").write_bytes(manifest_bytes)
        (resources / "runtime-manifest.json").write_bytes(manifest_bytes)

        for component, files in licenses.items():
            destination = resources / "licenses" / component
            destination.mkdir(parents=True)
            for filename, data in files.items():
                (destination / filename).write_bytes(data)

        (contents / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleName": config["productName"],
                    "CFBundleDisplayName": config["productName"],
                    "CFBundleIdentifier": config["identifier"],
                    "CFBundleExecutable": "starbridge",
                    "CFBundleIconFile": "icon.icns",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": version,
                    "CFBundleVersion": version,
                    "LSMinimumSystemVersion": "12.0",
                    "NSHighResolutionCapable": True,
                }
            )
        )
        subprocess.run(["codesign", "--force", "--sign", signing_identity, str(app)], check=True, capture_output=True)
        subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(app)],
            check=True,
            capture_output=True,
        )
        archive = Path(temporary) / "StarBridge.zip"
        subprocess.run(
            ["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app), str(archive)],
            check=True,
            capture_output=True,
        )
        app.rename(output)
        archive.replace(output.with_suffix(".zip"))
    return output.with_suffix(".zip")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=REPO / "target/release/starbridge-client")
    parser.add_argument("--runtime", type=Path, default=REPO / "state/runtime")
    parser.add_argument("--cache", type=Path, default=REPO / ".cache/runtime")
    parser.add_argument("--output", type=Path, default=REPO / "dist/StarBridge.app")
    parser.add_argument(
        "--arch",
        choices=("arm64", "x86_64"),
        default="arm64",
        help="目标 macOS 架构（arm64 或 x86_64）",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="可选：显式指定 macOS 运行时锁定清单路径",
    )
    parser.add_argument(
        "--signing-identity",
        default="-",
        help="正式包使用固定 Developer ID Application 身份；默认 - 为本地 ad-hoc 签名",
    )
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("macOS 打包需要在配备 Xcode 命令行工具的 Mac 上运行")
    try:
        archive = package(
            args.binary.resolve(),
            args.runtime.resolve(),
            args.cache.resolve(),
            args.output.absolute(),
            args.signing_identity,
            arch=args.arch,
            manifest_path=args.manifest.resolve() if args.manifest else None,
        )
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"打包命令失败: {error.cmd}\n{error.stderr.decode(errors='replace')}") from error
    print(args.output)
    print(archive)
    return 0


if __name__ == "__main__":
    sys.exit(main())
