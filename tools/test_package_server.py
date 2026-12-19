"""Exercise single-binary server archives and three-package release gates."""

import hashlib
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

import fetch_runtime
import package_server
import release_metadata


class ServerPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="starbridge server package ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / "starbridge-server"
        self.binary.write_bytes(b"fixture-server")
        self.output = self.root / "output"

    def test_server_archive_is_pure_single_binary_with_headscale_policy_and_no_frps(self):
        for platform in ("linux-arm64", "linux-x86_64", "windows-x86_64"):
            with self.subTest(platform=platform):
                archive = package_server.package(self.binary, self.output, platform=platform)
                suffix = ".exe" if platform == "windows-x86_64" else ""
                if archive.suffix == ".zip":
                    with zipfile.ZipFile(archive) as bundle:
                        files = {
                            entry.filename: bundle.read(entry)
                            for entry in bundle.infolist()
                            if not entry.is_dir()
                        }
                else:
                    with tarfile.open(archive) as bundle:
                        files = {
                            member.name: bundle.extractfile(member).read()
                            for member in bundle.getmembers()
                            if member.isfile()
                        }
                        for member in bundle.getmembers():
                            if member.name.endswith("/starbridge-server"):
                                self.assertEqual(member.mode & 0o777, 0o755)

                self.assertEqual(
                    set(files),
                    {
                        f"StarBridge-server/starbridge-server{suffix}",
                        "StarBridge-server/deploy/headscale/policy.hujson",
                        "StarBridge-server/README.txt",
                    },
                )
                self.assertEqual(files[f"StarBridge-server/starbridge-server{suffix}"], b"fixture-server")
                self.assertIn(b"tcp:2222", files["StarBridge-server/deploy/headscale/policy.hujson"])
                self.assertFalse(any("frps" in name for name in files))

    def test_existing_release_is_not_overwritten(self):
        archive = package_server.package(self.binary, self.output, platform="linux-arm64")
        before = archive.read_bytes()
        with self.assertRaisesRegex(SystemExit, "发布包已存在"):
            package_server.package(self.binary, self.output, platform="linux-arm64")
        self.assertEqual(archive.read_bytes(), before)


class ReleaseValidationTests(unittest.TestCase):
    def test_version_must_match_tag(self):
        version = release_metadata.release_version()
        self.assertEqual(release_metadata.release_version(version), version)
        self.assertEqual(release_metadata.release_version(f"v{version}"), version)
        for tag in ("v999.0.0", "latest", "../../escape", f"v{version}-rc.1"):
            with self.subTest(tag=tag), self.assertRaisesRegex(SystemExit, "不一致"):
                release_metadata.release_version(tag)

    def test_missing_empty_or_extra_packages_block_checksums(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version = release_metadata.release_version()
            names = release_metadata.asset_names(version)
            self.assertEqual(len(names), 5)
            for name in names[:-1]:
                (root / name).write_bytes(b"fixture")
            with self.assertRaisesRegex(SystemExit, "发布物不完整"):
                release_metadata.checksums(root, version)
            (root / names[-1]).touch()
            with self.assertRaisesRegex(SystemExit, "发布包为空"):
                release_metadata.checksums(root, version)
            (root / names[-1]).write_bytes(b"fixture")
            (root / "session.enc").write_bytes(b"private")
            with self.assertRaisesRegex(SystemExit, "额外文件"):
                release_metadata.checksums(root, version)

    def test_complete_set_produces_repeatable_checksums_for_exactly_five_packages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            version = release_metadata.release_version()
            names = release_metadata.asset_names(version)
            self.assertEqual(
                set(names),
                {
                    f"StarBridge-client-{version}-windows-x86_64.zip",
                    f"StarBridge-client-{version}-darwin-arm64.zip",
                    f"StarBridge-client-{version}-darwin-x86_64.zip",
                    f"StarBridge-server-{version}-linux-arm64.tar.gz",
                    f"StarBridge-server-{version}-linux-x86_64.tar.gz",
                },
            )
            for name in names:
                (root / name).write_bytes(name.encode())
            checksums = release_metadata.checksums(root, version)
            before = checksums.read_bytes()
            self.assertEqual(len(before.splitlines()), 5)
            for line in before.decode().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(digest, hashlib.sha256(name.encode()).hexdigest())
            self.assertEqual(release_metadata.checksums(root, version).read_bytes(), before)

    def test_minimal_toml_fallback_matches_stdlib_on_repo_manifests(self):
        for rel in (
            "Cargo.toml",
            "vendor/manifest.toml",
            "vendor/manifest.darwin-arm64.toml",
            "vendor/manifest.darwin-x86_64.toml",
        ):
            path = release_metadata.REPO / rel
            fallback = fetch_runtime._parse_minimal_toml(path.read_text(encoding="utf-8"))
            loaded = fetch_runtime.load_toml(path)
            if rel == "Cargo.toml":
                self.assertEqual(
                    fallback["workspace"]["package"]["version"],
                    loaded["workspace"]["package"]["version"],
                )
            else:
                self.assertEqual(fallback["artifact"], loaded["artifact"])


if __name__ == "__main__":
    unittest.main()
