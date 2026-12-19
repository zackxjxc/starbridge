#!/usr/bin/env python3
"""Assemble a portable Windows Tauri client + MCP directory and ZIP archive.

Run after `cargo build --release -p starbridge-client --bins` and
`python tools/fetch_runtime.py --manifest vendor/manifest.toml --output state/runtime`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import zipfile

CLIENT_RUNTIME = (
    "tailscaled.exe",
    "tailscale.exe",
)

PRIVATE_DATA_NAMES = {
    "state",
    "tailscale",
    "tailscaled.state",
    "controller-data",
    "executor-data",
    "ssh",
    "config.json",
    "identity.json",
    "identity.secure",
    "auth.json",
    "auth.secure",
    "session.enc",
    "secret.key",
    "runtime.json",
    "device-profiles.json",
    "machine.json",
    "instance-scope.json",
    "migrated-to.json",
    "legacy-migration.json",
}


def contains_client_data(directory: Path) -> bool:
    return directory.exists() and any(
        path.name.lower() in PRIVATE_DATA_NAMES
        or path.suffix.lower() in {".secure", ".enc", ".key", ".state"}
        for path in directory.rglob("*")
    )


def resolve_license_bytes(runtime_dir: Path, cache_dir: Path, manifest: list[dict]) -> bytes:
    runtime_license = runtime_dir / "LICENSE"
    if runtime_license.is_file():
        data = runtime_license.read_bytes()
        expected_sha = next(
            (r.get("license_sha256") for r in manifest if r.get("name") == "tailscale" and r.get("license_sha256")),
            None,
        )
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            raise SystemExit("Tailscale 许可证文件校验失败，请重新运行 tools/fetch_runtime.py")
        if data:
            return data

    for record in manifest:
        url = record.get("url", "")
        archive_name = url.rsplit("/", 1)[-1] if url else ""
        if archive_name and (cache_dir / archive_name).is_file() and zipfile.is_zipfile(cache_dir / archive_name):
            with zipfile.ZipFile(cache_dir / archive_name) as bundle:
                for member in bundle.namelist():
                    if Path(member).name in ("LICENSE", "LICENSE.txt", "NOTICE.txt"):
                        return bundle.read(member)

    raise SystemExit("缺少 Tailscale 许可证文件，请先运行 tools/fetch_runtime.py")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/starbridge-client.exe"))
    parser.add_argument("--runtime", type=Path, default=Path("state/runtime"))
    parser.add_argument("--cache", type=Path, default=Path(".cache/runtime"))
    parser.add_argument("--output", type=Path, default=Path("dist/StarBridge-test"))
    args = parser.parse_args()

    if not args.binary.is_file():
        raise SystemExit(f"缺少 {args.binary}，请先运行 cargo build --release -p starbridge-client --bins")
    mcp_binary = args.binary.with_name("starbridge-mcp.exe")
    if not mcp_binary.is_file():
        raise SystemExit(f"缺少 MCP 组件 {mcp_binary}，请使用 --bins 完整构建客户端")
    missing = [name for name in CLIENT_RUNTIME if not (args.runtime / name).is_file()]
    if missing:
        raise SystemExit(f"运行时缺少文件: {', '.join(missing)}，请先运行 tools/fetch_runtime.py")

    manifest_path = args.runtime / "runtime-manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"缺少运行时清单: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_files = {
        name: digest
        for record in manifest
        for name, digest in record.get("file_sha256", {}).items()
        if name in CLIENT_RUNTIME
    }
    for name in CLIENT_RUNTIME:
        if name not in expected_files:
            raise SystemExit("运行时缺少文件校验信息，请重新运行 tools/fetch_runtime.py")
        actual = hashlib.sha256((args.runtime / name).read_bytes()).hexdigest()
        if actual != expected_files[name]:
            raise SystemExit(f"运行时文件校验失败: {name}，请重新准备官方运行时")

    license_bytes = resolve_license_bytes(args.runtime, args.cache, manifest)

    output = args.output.resolve()
    sources = (
        args.binary.resolve(),
        mcp_binary.resolve(),
        args.runtime.resolve(),
        args.cache.resolve(),
        Path.cwd(),
        Path(__file__).resolve().parent.parent,
    )
    if (
        output == output.parent
        or args.output.is_symlink()
        or any(source == output or output in source.parents for source in sources)
    ):
        raise SystemExit("输出目录不能包含项目或打包输入文件，也不能是符号链接")
    if contains_client_data(args.output):
        raise SystemExit("输出目录包含客户端数据，请使用新的 --output 目录，避免删除数据或把登录状态打进 ZIP")

    if args.output.exists():
        shutil.rmtree(args.output)
    runtime_out = args.output / "runtime"
    bin_dir = args.output / "bin"
    license_dir = args.output / "licenses" / "tailscale"
    runtime_out.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    license_dir.mkdir(parents=True)

    shutil.copy2(args.binary, args.output / "starbridge.exe")
    shutil.copy2(mcp_binary, bin_dir / "starbridge-mcp.exe")
    for name in CLIENT_RUNTIME:
        shutil.copy2(args.runtime / name, runtime_out / name)

    clean_manifest = [
        {
            **{
                key: record[key]
                for key in ("name", "component", "version", "platform", "url", "sha256")
                if key in record
            },
            "files": [name for name in record["files"] if name in CLIENT_RUNTIME],
            "file_sha256": {name: expected_files[name] for name in record["files"] if name in CLIENT_RUNTIME},
        }
        for record in manifest
        if any(name in CLIENT_RUNTIME for name in record.get("files", []))
    ]
    (runtime_out / "runtime-manifest.json").write_text(
        json.dumps(clean_manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    (license_dir / "LICENSE").write_bytes(license_bytes)

    (args.output / "README.txt").write_text(
        "StarBridge 便携客户端 (Tailscale + MCP)\n\n"
        "完整解压 ZIP 后，双击 starbridge.exe 启动，无需管理员权限或安装虚拟网卡。\n"
        "请保留 bin、runtime 与 licenses 目录（Windows 10/11 需具备系统自带 OpenSSH 客户端与 WebView2 Runtime）。\n"
        "首次启动填入自建控制面 URL、用户名与密码即可后台常驻组网；点击「复制 MCP 配置」可一键接入本地 AI。\n"
        "用户会话与设备状态保存在 %LOCALAPPDATA%\\StarBridge，与程序解压目录无关。\n\n"
        "StarBridge Portable Client (Tailscale + MCP)\n\n"
        "Extract the entire ZIP and run starbridge.exe as a normal user (no admin rights or virtual NIC driver required).\n"
        "Keep the bin, runtime, and licenses directories. Windows 10/11 built-in OpenSSH client and WebView2 Runtime are used.\n"
        "Enter your self-hosted server URL, username, and password to join your mesh; click 'Copy MCP config' to connect local AI tools.\n"
        "Session state stays in %LOCALAPPDATA%\\StarBridge independently of this folder.\n",
        encoding="utf-8",
        newline="\n",
    )

    archive = shutil.make_archive(str(args.output), "zip", args.output)
    print(archive)
    return 0


if __name__ == "__main__":
    sys.exit(main())
