"""macOS packaging safety, starbridge-mcp signing, and Tailscale manifest checks."""

import io
import json
import os
from pathlib import Path
import plistlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import fetch_runtime
from fetch_runtime import load_toml
import package_macos


class MacPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="starbridge mac package ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / "starbridge-client"
        self.binary.write_bytes(b"fixture-client")
        self.mcp_binary = self.root / "starbridge-mcp"
        self.mcp_binary.write_bytes(b"fixture-mcp")
        self.runtime = self.root / "runtime"
        self.cache = self.root / "cache"
        self.runtime.mkdir()
        self.cache.mkdir()
        self.output = self.root / "StarBridge.app"
        self.locked = []
        self.signing_commands = []
        records = []
        for component, filenames in package_macos.CLIENT_RUNTIME.items():
            archive = self.cache / f"{component}.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                for filename in package_macos.LICENSES[component]:
                    data = b"fixture-tailscale-license"
                    member = tarfile.TarInfo(f"tailscale-1.106.6/{filename}")
                    member.size = len(data)
                    bundle.addfile(member, io.BytesIO(data))
            record = {
                "name": component,
                "version": "1.106.6",
                "url": f"https://example.test/{archive.name}",
                "sha256": package_macos.sha256(archive),
                "files": list(filenames),
                "file_sha256": {},
            }
            for filename in filenames:
                (self.runtime / filename).write_bytes(filename.encode())
                record["file_sha256"][filename] = package_macos.sha256(self.runtime / filename)
            self.locked.append(dict(record))
            records.append(record)
        (self.runtime / "session.enc").write_bytes(b"private")
        (self.runtime / "runtime-manifest.json").write_text(json.dumps(records), encoding="utf-8")

    def run_command(self, command, **kwargs):
        if command[0] == "codesign" and "--sign" in command:
            self.signing_commands.append(command)
        if command[0] == "codesign" and "--sign" in command and Path(command[-1]).is_file():
            with Path(command[-1]).open("ab") as destination:
                destination.write(b"signed")
        if command[0] == "ditto":
            app = Path(command[-2])
            with zipfile.ZipFile(command[-1], "w") as archive:
                for path in app.rglob("*"):
                    if path.is_file():
                        archive.write(path, path.relative_to(app.parent))

    def package(self, signing_identity="-"):
        with patch.object(package_macos, "parse_manifest", return_value=self.locked), patch.object(
            package_macos.subprocess, "run", side_effect=self.run_command
        ):
            return package_macos.package(self.binary, self.runtime, self.cache, self.output, signing_identity)

    def test_fixed_signing_identity_signs_mcp_tailscale_binaries_and_app_bundle(self):
        identity = "Developer ID Application: Fixture"
        self.package(identity)
        # 1 app bundle + 1 starbridge-mcp + 2 tailscale runtime binaries = 4 codesign --sign calls
        expected_count = 2 + sum(map(len, package_macos.CLIENT_RUNTIME.values()))
        self.assertEqual(len(self.signing_commands), expected_count)
        self.assertTrue(all(command[command.index("--sign") + 1] == identity for command in self.signing_commands))

    def test_app_contains_mcp_signed_tailscale_runtime_and_no_user_state(self):
        archive = self.package()
        contents = self.output / "Contents"
        info = plistlib.loads((contents / "Info.plist").read_bytes())
        self.assertEqual(info["CFBundleExecutable"], "starbridge")
        version = load_toml(package_macos.REPO / "Cargo.toml")["workspace"]["package"]["version"]
        self.assertEqual(info["CFBundleShortVersionString"], version)
        self.assertTrue((contents / "MacOS" / "starbridge").is_file())
        self.assertTrue((contents / "MacOS" / "starbridge-mcp").is_file())

        resources = contents / "Resources"
        records = json.loads((resources / "runtime-manifest.json").read_bytes())
        for record in records:
            for name, digest in record["file_sha256"].items():
                binary = resources / "runtime" / name
                self.assertEqual(package_macos.sha256(binary), digest)
                if os.name != "nt":
                    self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
        self.assertTrue((resources / "licenses/tailscale/LICENSE").is_file())
        self.assertFalse((resources / "runtime/session.enc").exists())
        with zipfile.ZipFile(archive) as bundle:
            names = set(bundle.namelist())
            self.assertIn("StarBridge.app/Contents/MacOS/starbridge", names)
            self.assertIn("StarBridge.app/Contents/MacOS/starbridge-mcp", names)

    def test_existing_application_and_tampered_inputs_are_rejected(self):
        (self.runtime / "tailscaled").write_bytes(b"changed")
        with self.assertRaisesRegex(SystemExit, "运行时文件校验失败"):
            self.package()
        self.assertFalse(self.output.exists())

        (self.runtime / "tailscaled").write_bytes(b"tailscaled")
        (self.cache / "tailscale.tar.gz").write_bytes(b"changed")
        with self.assertRaisesRegex(SystemExit, "来源包缺失或 SHA-256"):
            self.package()
        self.assertFalse(self.output.exists())

    def test_fetch_runtime_skips_safe_internal_symlink_in_tailscale_source_tarball(self):
        archive = self.cache / "v1.106.6.tar.gz"
        with tarfile.open(archive, "w:gz") as bundle:
            for rel_path, content in (
                ("tailscale-1.106.6/go.mod", b"module tailscale.com\n"),
                ("tailscale-1.106.6/LICENSE", b"BSD-3-Clause\n"),
                ("tailscale-1.106.6/.gitignore", b"*.out\n"),
            ):
                info = tarfile.TarInfo(rel_path)
                info.size = len(content)
                bundle.addfile(info, io.BytesIO(content))
            symlink = tarfile.TarInfo("tailscale-1.106.6/.stignore")
            symlink.type = tarfile.SYMTYPE
            symlink.linkname = ".gitignore"
            bundle.addfile(symlink)

        artifact = {
            "name": "tailscale",
            "version": "1.106.6",
            "platform": "darwin-arm64",
            "build": "tailscale-go",
            "url": "https://example.test/v1.106.6.tar.gz",
            "sha256": fetch_runtime.sha256(archive),
        }
        out_dir = self.root / "fetched-runtime"

        def fake_build(unpacked: Path, version: str, platform: str = "darwin-arm64") -> Path:
            self.assertEqual(platform, "darwin-arm64")
            self.assertFalse((unpacked / "tailscale-1.106.6" / ".stignore").exists())
            built = unpacked / "go_built"
            built.mkdir(parents=True, exist_ok=True)
            (built / "tailscaled").write_bytes(b"fake-tailscaled")
            (built / "tailscale").write_bytes(b"fake-tailscale")
            return built

        with patch.object(fetch_runtime, "build_tailscale_go", side_effect=fake_build):
            record = fetch_runtime.fetch(artifact, self.cache, out_dir)

        self.assertEqual(record["files"], ["tailscale", "tailscaled"])
        self.assertEqual((out_dir / "LICENSE").read_bytes(), b"BSD-3-Clause\n")

    def test_fetch_runtime_rejects_escaping_symlink_in_source_tarball(self):
        archive = self.cache / "v1.106.6-bad.tar.gz"
        with tarfile.open(archive, "w:gz") as bundle:
            symlink = tarfile.TarInfo("tailscale-1.106.6/escape")
            symlink.type = tarfile.SYMTYPE
            symlink.linkname = "../../etc/passwd"
            bundle.addfile(symlink)

        artifact = {
            "name": "tailscale",
            "version": "1.106.6",
            "platform": "darwin-arm64",
            "build": "tailscale-go",
            "url": "https://example.test/v1.106.6-bad.tar.gz",
            "sha256": fetch_runtime.sha256(archive),
        }
        with self.assertRaisesRegex(SystemExit, "归档包含不允许的链接项"):
            fetch_runtime.fetch(artifact, self.cache, self.root / "fetched-bad")


if __name__ == "__main__":
    unittest.main()
