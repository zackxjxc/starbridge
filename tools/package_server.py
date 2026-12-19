#!/usr/bin/env python3
"""Package the minimal StarBridge control-plane server as a standalone single-binary archive."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

from release_metadata import REPO, release_version


PLATFORMS = {
    "linux-arm64": ".tar.gz",
    "linux-x86_64": ".tar.gz",
    "darwin-arm64": ".tar.gz",
    "windows-x86_64": ".zip",
}


def package(
    binary: Path,
    output: Path,
    platform: str = "linux-arm64",
    verify_executables: bool = False,
) -> Path:
    if platform not in PLATFORMS:
        raise SystemExit(f"不支持的服务端打包平台: {platform}")
    if not binary.is_file():
        raise SystemExit(f"缺少服务端二进制: {binary}")

    suffix = ".exe" if platform == "windows-x86_64" else ""
    archive_suffix = PLATFORMS[platform]
    destination = output / f"StarBridge-server-{release_version()}-{platform}{archive_suffix}"
    if destination.exists() or destination.is_symlink():
        raise SystemExit(f"发布包已存在，请使用新的输出目录: {destination}")

    policy_file = REPO / "deploy/headscale/policy.hujson"
    if not policy_file.is_file():
        raise SystemExit(f"缺少 Headscale ACL 模板: {policy_file}")

    if verify_executables:
        subprocess.run([str(binary.resolve()), "--version"], check=True, timeout=30)

    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".starbridge-server-", dir=output) as temporary:
        staging = Path(temporary)
        root = staging / "StarBridge-server"
        (root / "deploy/headscale").mkdir(parents=True)

        executable = root / f"starbridge-server{suffix}"
        shutil.copy2(binary, executable)
        if not suffix:
            executable.chmod(0o755)
        shutil.copy2(policy_file, root / "deploy/headscale/policy.hujson")

        (root / "README.txt").write_text(
            f"StarBridge 极简控制面网关 / Minimal Server {release_version()} ({platform})\n\n"
            "配合同机或内网部署的 Headscale 使用（ACL 模板见 deploy/headscale/policy.hujson）：\n\n"
            f"./starbridge-server{suffix} \\\n"
            "  --listen 127.0.0.1:17850 \\\n"
            "  --data-dir ./state/server \\\n"
            "  --headscale-api-url http://127.0.0.1:8080 \\\n"
            "  --headscale-control-url https://hs.your-domain.example.com \\\n"
            "  --headscale-api-key REPLACE_WITH_HEADSCALE_API_KEY\n\n"
            "如需临时开放新账号注册，附加 --allow-registration（或环境变量 STARBRIDGE_ALLOW_REGISTRATION=true）。\n"
            "生产环境请通过 Nginx / Caddy 为 127.0.0.1:17850 提供 HTTPS 反向代理。\n",
            encoding="utf-8",
            newline="\n",
        )

        archive_base = staging / "package"
        if suffix:
            archive = Path(shutil.make_archive(str(archive_base), "zip", staging, root.name))
        else:
            archive = archive_base.with_suffix(".tar.gz")

            def archive_permissions(member: tarfile.TarInfo) -> tarfile.TarInfo:
                executable_names = {f"{root.name}/starbridge-server"}
                member.mode = 0o755 if member.isdir() or member.name in executable_names else 0o644
                return member

            with tarfile.open(archive, "w:gz") as bundle:
                bundle.add(root, arcname=root.name, filter=archive_permissions)
        archive.replace(destination)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--platform", default="linux-arm64", choices=tuple(PLATFORMS))
    parser.add_argument("--output", type=Path, default=Path("dist/release"))
    parser.add_argument("--verify-executables", action="store_true", help="在本机构建时执行 starbridge-server --version 检查")
    args = parser.parse_args()
    print(package(args.binary, args.output, args.platform, args.verify_executables))


if __name__ == "__main__":
    main()
