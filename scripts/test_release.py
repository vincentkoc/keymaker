"""Exercise the release gate with deliberately corrupted candidate artifacts."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="keymaker-release-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.incoming = self.root / "incoming"
        self.incoming.mkdir()
        self.output = self.root / "release"
        self.addCleanup(patch.stopall)
        patch.object(release, "version", return_value="0.1.0").start()
        patch.object(release, "source_commit", return_value="1" * 40).start()
        for target in release.TARGETS:
            directory = self.incoming / f"release-{target['target']}"
            directory.mkdir()
            assets = {}
            for name in release.names(target, "0.1.0"):
                path = directory / name
                path.write_bytes(name.encode())
                assets[name] = release.digest(path)
            (directory / "build.json").write_text(json.dumps({
                "version": "0.1.0", "commit": "1" * 40, "target": target["target"],
                "binary_sha256": "2" * 64, "assets": assets,
            }))

    def first(self):
        return self.incoming / f"release-{release.TARGETS[0]['target']}"

    def test_complete_candidate_has_exact_assets_and_checksums(self):
        release.assemble(self.incoming, self.output)
        files = {path.name for path in self.output.iterdir()}
        expected = {name for target in release.TARGETS for name in release.names(target, "0.1.0")}
        self.assertEqual(files, expected | {"release-manifest.json", "sha256sums.txt"})
        lines = (self.output / "sha256sums.txt").read_text().splitlines()
        self.assertEqual(len(lines), 10)
        for line in lines:
            sha, name = line.split("  ")
            self.assertEqual(sha, release.digest(self.output / name))

    def test_refuses_missing_target(self):
        (self.first() / "build.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing or unexpected files"):
            release.assemble(self.incoming, self.output)

    def test_refuses_extra_target(self):
        (self.incoming / "unexpected").mkdir()
        with self.assertRaisesRegex(ValueError, "missing or unexpected target"):
            release.assemble(self.incoming, self.output)

    def test_refuses_extra_asset(self):
        (self.first() / "unexpected.txt").write_text("extra")
        with self.assertRaisesRegex(ValueError, "missing or unexpected files"):
            release.assemble(self.incoming, self.output)

    def test_refuses_modified_asset(self):
        (self.first() / release.names(release.TARGETS[0], "0.1.0")[0]).write_text("corrupted")
        with self.assertRaisesRegex(ValueError, "artifact digest mismatch"):
            release.assemble(self.incoming, self.output)

    def test_refuses_another_source_commit(self):
        path = self.first() / "build.json"
        data = json.loads(path.read_text())
        data["commit"] = "3" * 40
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "artifact source identity mismatch"):
            release.assemble(self.incoming, self.output)

    def test_refuses_duplicate_assets(self):
        with patch.object(release, "TARGETS", release.TARGETS + [release.TARGETS[0]]):
            with self.assertRaisesRegex(ValueError, "duplicate release asset"):
                release.assemble(self.incoming, self.output)


class VersionTests(unittest.TestCase):
    def test_refuses_tag_that_disagrees_with_cargo(self):
        with patch.dict("os.environ", {"GITHUB_REF": "refs/tags/v99.99.99"}):
            with self.assertRaisesRegex(ValueError, "tag does not match"):
                release.version()


class WindowsImportTests(unittest.TestCase):
    def test_system_libraries_are_allowed(self):
        release.check_windows_imports("  DLL Name: KERNEL32.dll\n  DLL Name: ADVAPI32.dll\n")

    def test_visual_cpp_runtime_is_rejected(self):
        for name in ["VCRUNTIME140.dll", "vcruntime140_1.dll", "MSVCP140.dll"]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "redistributable"):
                release.check_windows_imports(f"  DLL Name: {name}\n")

    def test_unrecognized_inspection_output_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "could not inspect"):
            release.check_windows_imports("unknown binary format")


if __name__ == "__main__":
    unittest.main()
