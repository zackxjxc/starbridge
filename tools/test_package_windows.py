"""Portable Windows client package checks; fixtures do not execute application binaries."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import fetch_runtime
import package_windows


class PortablePackageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="starbridge package ")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.binary = self.root / "starbridge-client.exe"
        self.binary.write_bytes(b"test-client")
        self.mcp_binary = self.binary.with_name("starbridge-mcp.exe")
        self.mcp_binary.write_bytes(b"test-mcp-binary")
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        for name in package_windows.CLIENT_RUNTIME:
            (self.runtime / name).write_bytes(name.encode())
        license_bytes = b"Tailscale BSD-3-Clause fixture license"
        (self.runtime / "LICENSE").write_bytes(license_bytes)
        (self.runtime / "runtime-manifest.json").write_text(
            json.dumps(
                [
                    {
                        "name": "tailscale",
                        "version": "1.106.6",
                        "platform": "windows-x86_64",
                        "url": "https://pkgs.tailscale.com/stable/tailscale-setup-1.106.6-amd64.msi",
                        "sha256": "9b7bef47bc3b6eb717118fc591413321eb0737c59b801c5347ec71dd25cab38b",
                        "files": [*package_windows.CLIENT_RUNTIME],
                        "file_sha256": {
                            name: hashlib.sha256(name.encode()).hexdigest()
                            for name in package_windows.CLIENT_RUNTIME
                        },
                        "license_sha256": hashlib.sha256(license_bytes).hexdigest(),
                    }
                ]
            ),
            encoding="utf-8",
        )
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.output = self.root / "portable output"

    def package(self):
        argv = [
            "package_windows.py",
            "--binary",
            str(self.binary),
            "--runtime",
            str(self.runtime),
            "--cache",
            str(self.cache),
            "--output",
            str(self.output),
        ]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            return package_windows.main()

    def test_portable_archive_contains_client_mcp_tailscale_and_license(self):
        self.assertEqual(self.package(), 0)
        self.assertEqual((self.output / "starbridge.exe").read_bytes(), b"test-client")
        self.assertEqual((self.output / "bin" / "starbridge-mcp.exe").read_bytes(), b"test-mcp-binary")
        manifest = json.loads((self.output / "runtime" / "runtime-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(len(manifest), 1)
        self.assertEqual(
            manifest[0]["file_sha256"]["tailscaled.exe"],
            hashlib.sha256(b"tailscaled.exe").hexdigest(),
        )
        self.assertTrue((self.output / "licenses" / "tailscale" / "LICENSE").is_file())
        readme = (self.output / "README.txt").read_text(encoding="utf-8")
        self.assertIn("starbridge.exe", readme)

        expected_files = {
            "starbridge.exe",
            "bin/starbridge-mcp.exe",
            "README.txt",
            "runtime/runtime-manifest.json",
            "runtime/tailscaled.exe",
            "runtime/tailscale.exe",
            "licenses/tailscale/LICENSE",
        }
        self.assertEqual(
            {path.relative_to(self.output).as_posix() for path in self.output.rglob("*") if path.is_file()},
            expected_files,
        )
        with zipfile.ZipFile(self.output.with_suffix(".zip")) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(
                {entry.filename for entry in archive.infolist() if not entry.is_dir()},
                expected_files,
            )

    def test_private_session_and_tailscale_state_block_overwriting_used_output(self):
        for name in ("identity.json", "session.enc", "secret.key", "runtime.json", "device-profiles.json", "tailscaled.state"):
            with self.subTest(name=name):
                data = self.output / "user-data"
                data.mkdir(parents=True, exist_ok=True)
                sentinel = data / name
                sentinel.write_text("private", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "客户端数据"):
                    self.package()
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "private")
                sentinel.unlink()

    def test_runtime_input_never_leaks_private_files_into_zip(self):
        for name in ("identity.json", "session.enc", "secret.key", "runtime.json", "tailscaled.state"):
            (self.runtime / name).write_bytes(b"private-sentinel")
        self.assertEqual(self.package(), 0)
        with zipfile.ZipFile(self.output.with_suffix(".zip")) as archive:
            for name in archive.namelist():
                self.assertNotIn(b"private-sentinel", archive.read(name))

    def test_changed_runtime_or_missing_mcp_is_rejected_before_replacing_output(self):
        self.output.mkdir()
        sentinel = self.output / "previous.txt"
        sentinel.write_text("keep", encoding="utf-8")
        (self.runtime / "tailscaled.exe").write_bytes(b"tampered")
        with self.assertRaisesRegex(SystemExit, "文件校验失败"):
            self.package()
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

        (self.runtime / "tailscaled.exe").write_bytes(b"tailscaled.exe")
        self.mcp_binary.unlink()
        with self.assertRaisesRegex(SystemExit, "缺少 MCP 组件"):
            self.package()
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_corrupted_cache_is_replaced_atomically_via_part_file(self):
        payload = b"valid-tailscale-msi-payload"
        expected_hash = hashlib.sha256(payload).hexdigest()
        artifact = {
            "name": "tailscale",
            "version": "1.106.6",
            "platform": "windows-x86_64",
            "url": "https://example.test/tailscale-setup-1.106.6-amd64.msi",
            "sha256": expected_hash,
        }
        cached = self.cache / "tailscale-setup-1.106.6-amd64.msi"
        cached.write_bytes(b"")  # 模拟上次下载卡死留下的 0 字节残缺文件

        seen_destinations = []

        def fake_download(url: str, destination: Path) -> None:
            seen_destinations.append(destination.name)
            self.assertTrue(destination.name.endswith(".part"))
            destination.write_bytes(payload)

        with patch.object(fetch_runtime, "download_file", side_effect=fake_download), contextlib.redirect_stdout(io.StringIO()):
            archive, actual = fetch_runtime.ensure_verified_archive(artifact, self.cache)

        self.assertEqual(seen_destinations, ["tailscale-setup-1.106.6-amd64.msi.part"])
        self.assertEqual(archive, cached)
        self.assertEqual(actual, expected_hash)
        self.assertEqual(cached.read_bytes(), payload)
        self.assertFalse(cached.with_suffix(cached.suffix + ".part").exists())

    def test_mismatched_download_cleans_part_without_creating_cache_file(self):
        artifact = {
            "name": "tailscale",
            "version": "1.106.6",
            "platform": "windows-x86_64",
            "url": "https://example.test/bad.msi",
            "sha256": "a" * 64,
        }

        def fake_download(url: str, destination: Path) -> None:
            destination.write_bytes(b"corrupted-download")

        with patch.object(fetch_runtime, "download_file", side_effect=fake_download), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "SHA-256 校验失败"):
                fetch_runtime.ensure_verified_archive(artifact, self.cache)

        self.assertFalse((self.cache / "bad.msi").exists())
        self.assertFalse((self.cache / "bad.msi.part").exists())


if __name__ == "__main__":
    unittest.main()
