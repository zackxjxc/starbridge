#!/usr/bin/env python3
"""Fetch and verify locked Tailscale runtime binaries for local builds and release packaging."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlparse
import urllib.request
import zipfile


def _parse_minimal_toml(text: str) -> dict:
    """Zero-dependency fallback parser for simple [a.b] / [[array]] / key = "value" TOML files (Python < 3.11 without tomli)."""
    root: dict = {}
    current: dict = root
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            name = line[2:-2].strip()
            bucket = root.setdefault(name, [])
            if not isinstance(bucket, list):
                raise ValueError(f"TOML table conflict: {name}")
            item: dict = {}
            bucket.append(item)
            current = item
            continue
        if line.startswith("[") and line.endswith("]"):
            parts = [part.strip() for part in line[1:-1].split(".") if part.strip()]
            node = root
            for part in parts:
                nxt = node.setdefault(part, {})
                if not isinstance(nxt, dict):
                    raise ValueError(f"TOML section conflict: {part}")
                node = nxt
            current = node
            continue
        match = re.match(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"\s*(?:#.*)?$', line)
        if match:
            current[match.group(1)] = match.group(2)
    return root


def load_toml(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    try:
        import tomllib
    except ModuleNotFoundError:
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError:
            return _parse_minimal_toml(text)
    return tomllib.loads(text)


def parse_manifest(path: Path) -> list[dict[str, str]]:
    data = load_toml(path)
    artifacts = data.get("artifact", [])
    if not isinstance(artifacts, list):
        raise SystemExit(f"{path} 中的 artifact 必须是数组")
    return artifacts


def validate(artifact: dict[str, str]) -> None:
    required = ("name", "version", "platform", "url", "sha256")
    missing = [key for key in required if not artifact.get(key)]
    if missing:
        raise SystemExit(f"依赖清单缺少字段: {', '.join(missing)}")
    if artifact["version"].startswith(("vX.", "vA.")) or artifact["version"] == "latest":
        raise SystemExit("依赖清单仍是示例版本，请先填入已审核版本")
    if artifact["sha256"] == "..." or len(artifact["sha256"]) != 64:
        raise SystemExit(f"{artifact['name']} 的 SHA-256 不是完整 64 位十六进制值")
    if not artifact["url"].startswith("https://"):
        raise SystemExit(f"{artifact['name']} 必须使用 HTTPS 下载地址")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_msiexec_log_tail(log_path: Path, max_chars: int = 2000) -> str:
    if not log_path.is_file():
        return ""
    raw = log_path.read_bytes()
    for encoding in ("utf-16", "utf-8", "mbcs", "latin-1"):
        try:
            text = raw.decode(encoding)
            return text[-max_chars:].strip()
        except (UnicodeDecodeError, LookupError):
            continue
    return ""


def download_file(url: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    curl = (shutil.which("curl.exe") if sys.platform == "win32" else None) or shutil.which("curl")
    if curl:
        cmd = [
            curl,
            "--fail",
            "--location",
            "--continue-at",
            "-",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "--connect-timeout",
            "20",
            "--speed-limit",
            "1024",
            "--speed-time",
            "30",
            "-o",
            str(destination),
            url,
        ]
        res = subprocess.run(cmd)
        if res.returncode == 0 and destination.is_file():
            return
        raise SystemExit(f"下载失败 ({url}, curl exit {res.returncode})")

    try:
        with urllib.request.urlopen(url, timeout=60) as response, destination.open("wb") as out:
            shutil.copyfileobj(response, out, length=256 * 1024)
    except Exception as exc:
        destination.unlink(missing_ok=True)
        raise SystemExit(f"下载失败 ({url}): {exc}") from exc


def ensure_verified_archive(artifact: dict[str, str], cache: Path) -> tuple[Path, str]:
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / Path(urlparse(artifact["url"]).path).name
    expected = artifact["sha256"].lower()

    if archive.exists():
        actual = sha256(archive)
        if actual.lower() == expected:
            return archive, actual
        print(f"检测到损坏或不完整缓存，删除重下: {archive}")
        archive.unlink(missing_ok=True)

    part = archive.with_suffix(archive.suffix + ".part")
    print(f"下载 {artifact['name']} -> {archive}")
    download_file(artifact["url"], part)

    actual = sha256(part)
    if actual.lower() != expected:
        part.unlink(missing_ok=True)
        raise SystemExit(f"{artifact['name']} SHA-256 校验失败: 期望 {artifact['sha256']}，实际 {actual}")

    part.replace(archive)
    return archive, actual


def extract_windows_msi(archive: Path, unpacked: Path) -> None:
    target = unpacked / "msi_extracted"
    seven_zip = shutil.which("7z") or shutil.which("7za")
    if seven_zip:
        target.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [seven_zip, "x", "-y", f"-o{target}", str(archive.resolve())],
            capture_output=True,
            text=True,
        )
        found = {p.name.lower() for p in target.rglob("*") if p.is_file()}
        if res.returncode == 0 and not {"tailscaled.exe", "tailscale.exe"}.issubset(found):
            for idx, cab in enumerate(sorted(p for p in target.rglob("*.cab") if p.is_file())):
                cab_dir = target / f"cab_{idx}"
                cab_dir.mkdir(parents=True, exist_ok=True)
                subprocess.run(
                    [seven_zip, "x", "-y", f"-o{cab_dir}", str(cab.resolve())],
                    capture_output=True,
                    text=True,
                )
            found = {p.name.lower() for p in target.rglob("*") if p.is_file()}
        if res.returncode == 0 and {"tailscaled.exe", "tailscale.exe"}.issubset(found):
            return
        shutil.rmtree(target, ignore_errors=True)

    if sys.platform != "win32":
        raise SystemExit("非 Windows 环境解包 MSI 需要先安装 7z")

    target.mkdir(parents=True, exist_ok=True)
    log_path = unpacked / "msiexec.log"
    cmd = [
        "msiexec.exe",
        "/a",
        str(archive.resolve()),
        "/qn",
        "/l*v",
        str(log_path.resolve()),
        f"TARGETDIR={target.resolve()}",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip() or _read_msiexec_log_tail(log_path)
        raise SystemExit(f"静态解包 Tailscale MSI 失败 (exit {res.returncode}): {detail}")


def verify_windows_authenticode(binaries: list[Path]) -> None:
    if sys.platform != "win32":
        return
    for binary in binaries:
        script = (
            "$ErrorActionPreference = 'Stop'; "
            f"$sig = Get-AuthenticodeSignature -LiteralPath '{str(binary.resolve()).replace(chr(39), chr(39)*2)}'; "
            "$subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }; "
            "if ($sig.Status -ne 'Valid' -or $subject -notlike '*Tailscale Inc.*') { "
            "  Write-Error \"Signature invalid: status=$($sig.Status) subject=$subject\"; exit 1 "
            "}"
        )
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            raise SystemExit(f"{binary.name} 官方数字签名校验未通过: {detail}")


def build_tailscale_go(unpacked: Path, version: str, platform: str = "darwin-arm64") -> Path:
    go_mods = [path.parent for path in unpacked.rglob("go.mod") if (path.parent / "cmd/tailscaled").is_dir()]
    if len(go_mods) != 1:
        raise SystemExit("Tailscale 源码归档中未找到唯一的根目录 go.mod")
    source = go_mods[0]
    out_dir = unpacked / "go_built"
    out_dir.mkdir(parents=True, exist_ok=True)

    goarch = "amd64" if platform.endswith("x86_64") or platform.endswith("amd64") else "arm64"
    env = os.environ.copy()
    env["GOOS"] = "darwin"
    env["GOARCH"] = goarch
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "auto"
    env["TS_PERMIT_TOOLCHAIN_MISMATCH"] = "1"
    ldflags = f"-s -w -X tailscale.com/version.longStamp={version} -X tailscale.com/version.shortStamp={version}"

    for target_name, pkg in (("tailscaled", "./cmd/tailscaled"), ("tailscale", "./cmd/tailscale")):
        dest = out_dir / target_name
        cmd = ["go", "build", "-trimpath", f"-ldflags={ldflags}", "-o", str(dest), pkg]
        print(f"编译 Tailscale ({target_name}, darwin/{goarch}): {' '.join(cmd)}")
        res = subprocess.run(cmd, cwd=source, env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise SystemExit(f"编译 {target_name} 失败: {(res.stdout + res.stderr)[-2000:]}")
        dest.chmod(0o755)

    license_src = source / "LICENSE"
    if license_src.is_file():
        shutil.copy2(license_src, out_dir / "LICENSE")
    return out_dir


def resolve_tailscale_license(search_root: Path, version: str) -> bytes:
    for candidate_name in ("LICENSE", "LICENSE.txt", "NOTICE.txt"):
        matches = [p for p in search_root.rglob(candidate_name) if p.is_file() and p.stat().st_size > 0]
        if matches:
            matches.sort(key=lambda p: len(p.parts))
            return matches[0].read_bytes()
    notice = (
        f"Tailscale {version}\n"
        "Licensed under the BSD 3-Clause License by Tailscale Inc.\n"
        f"Source & full license terms: https://github.com/tailscale/tailscale/blob/v{version}/LICENSE\n"
    )
    return notice.encode("utf-8")


def fetch(artifact: dict[str, str], cache: Path, output: Path) -> dict[str, str]:
    validate(artifact)
    archive, actual = ensure_verified_archive(artifact, cache)

    build_mode = artifact.get("build", "")
    with tempfile.TemporaryDirectory(prefix="starbridge-runtime-") as directory:
        unpacked = Path(directory)
        search_root = unpacked
        if build_mode == "tailscale-msi" or archive.suffix.lower() == ".msi":
            extract_windows_msi(archive, unpacked)
            expected_bins = ("tailscaled.exe", "tailscale.exe")
        elif zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as bundle:
                for member in bundle.infolist():
                    destination = (unpacked / member.filename).resolve()
                    if not destination.is_relative_to(unpacked.resolve()):
                        raise SystemExit(f"压缩包路径越界: {member.filename}")
                bundle.extractall(unpacked)
            expected_bins = ("tailscaled.exe", "tailscale.exe", "tailscaled", "tailscale")
        elif tarfile.is_tarfile(archive):
            with tarfile.open(archive) as bundle:
                safe_members: list[tarfile.TarInfo] = []
                unpacked_root = unpacked.resolve()
                for member in bundle.getmembers():
                    destination = (unpacked / member.name).resolve()
                    if not destination.is_relative_to(unpacked_root):
                        raise SystemExit(f"归档路径越界: {member.name}")
                    if member.issym() or member.islnk():
                        # 仅允许源码构建归档（如官方 Tailscale 的 .stignore -> .gitignore）中的内部相对符号链接，并跳过不解压
                        target = Path(member.linkname)
                        if build_mode == "tailscale-go" and member.issym() and not target.is_absolute():
                            resolved_target = (destination.parent / target).resolve()
                            if resolved_target.is_relative_to(unpacked_root):
                                continue
                        raise SystemExit(f"归档包含不允许的链接项: {member.name}")
                    safe_members.append(member)
                if "filter" in inspect.signature(bundle.extractall).parameters:
                    bundle.extractall(unpacked, members=safe_members, filter="data")
                else:
                    bundle.extractall(unpacked, members=safe_members)
            if build_mode == "tailscale-go":
                search_root = build_tailscale_go(
                    unpacked,
                    artifact["version"],
                    artifact.get("platform", "darwin-arm64"),
                )
                expected_bins = ("tailscaled", "tailscale")
            else:
                expected_bins = ("tailscaled", "tailscale")
        else:
            raise SystemExit(f"不支持的运行时归档格式: {archive.name}")

        output.mkdir(parents=True, exist_ok=True)
        copied: list[str] = []
        for candidate in search_root.rglob("*"):
            if candidate.is_file() and candidate.name in expected_bins and candidate.name not in copied:
                destination = output / candidate.name
                destination.unlink(missing_ok=True)
                shutil.copy2(candidate, destination)
                if not destination.name.endswith(".exe"):
                    destination.chmod(0o755)
                copied.append(candidate.name)

        if build_mode == "tailscale-msi" or archive.suffix.lower() == ".msi":
            if set(copied) != {"tailscaled.exe", "tailscale.exe"}:
                raise SystemExit(f"MSI 解包后未找到完整的 tailscaled.exe / tailscale.exe (实际: {copied})")
            verify_windows_authenticode([output / "tailscaled.exe", output / "tailscale.exe"])
        elif build_mode == "tailscale-go":
            if set(copied) != {"tailscaled", "tailscale"}:
                raise SystemExit(f"Go 构建后未找到完整的 tailscaled / tailscale (实际: {copied})")
        elif not copied:
            raise SystemExit(f"{artifact['name']} 归档中未找到允许的运行时二进制")

        license_bytes = resolve_tailscale_license(unpacked, artifact["version"])
        license_dest = output / "LICENSE"
        license_dest.unlink(missing_ok=True)
        license_dest.write_bytes(license_bytes)
        copied.sort()

    return {
        "name": artifact["name"],
        "version": artifact["version"],
        "platform": artifact["platform"],
        "url": artifact["url"],
        "sha256": actual,
        "files": copied,
        "file_sha256": {name: sha256(output / name) for name in copied},
        "license_sha256": sha256(output / "LICENSE"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("vendor/manifest.toml"))
    parser.add_argument("--cache", type=Path, default=Path(".cache/runtime"))
    parser.add_argument("--output", type=Path, default=Path("state/runtime"))
    args = parser.parse_args()
    records = [fetch(artifact, args.cache, args.output) for artifact in parse_manifest(args.manifest)]
    (args.output / "runtime-manifest.json").write_text(
        json.dumps(records, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
