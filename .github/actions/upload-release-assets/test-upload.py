"""Exercise the real upload script with real ZIP/MSI fixtures and a fake gh."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


HERE = Path(__file__).resolve().parent
TAG = "v1.9.0"
PAIRS = [
    (f"rustnet-{TAG}-x86_64-pc-windows-msvc.zip", "Rustnet_Windows_64-bit.msi"),
    (f"rustnet-{TAG}-i686-pc-windows-msvc.zip", "Rustnet_Windows_32-bit.msi"),
]
NAMES = [name for pair in PAIRS for name in pair]

# A real embedded CAB, using the same File name as the production WiX source.
WXS = """<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="Fixture" Language="1033" Version="1.0.0"
      Manufacturer="RustNet" UpgradeCode="455c823b-9665-43e0-baa4-bd0fcb762463">
    <Package InstallerVersion="200" Compressed="yes"/>
    <Media Id="1" Cabinet="fixture.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFilesFolder">
        <Directory Id="INSTALLDIR" Name="Rustnet">
          <Component Id="Executable" Guid="455c823b-9665-43e0-baa4-bd0fcb762464">
            <File Id="Exe" Name="rustnet.exe" Source="rustnet.exe" KeyPath="yes"/>
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Main" Title="Fixture" Level="1">
      <ComponentRef Id="Executable"/>
    </Feature>
  </Product>
</Wix>
"""

FAKE_GH = """#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import sys

args = sys.argv[1:]
assert args[0] == "release", args
release = Path(os.environ["FAKE_RELEASE"])
if args[1] == "view":
    print("\\n".join(sorted(path.name for path in release.iterdir())))
elif args[1] == "download":
    name = args[args.index("--pattern") + 1]
    dest = Path(args[args.index("--dir") + 1]) / name
    shutil.copyfile(release / name, dest)
elif args[1] == "upload":
    source = Path(args[3])
    dest = release / source.name
    with open(os.environ["UPLOAD_LOG"], "a") as log:
        print(source.name, "--clobber" in args, file=log)
    if dest.exists() and "--clobber" not in args:
        sys.exit(1)
    shutil.copyfile(source, dest)
else:
    raise AssertionError(args)
"""


class ReleaseUploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.fixtures = cls.root / "fixtures"
        cls.fixtures.mkdir()
        work = cls.root / "wix"
        work.mkdir()
        (work / "fixture.wxs").write_text(WXS)
        for label in ("A", "B"):
            data = f"simulated signed executable {label}".encode()
            (work / "rustnet.exe").write_bytes(data)
            subprocess.run(
                ["wixl", "-o", str(cls.fixtures / f"{label}.msi"), "fixture.wxs"],
                cwd=work, check=True,
            )
            with zipfile.ZipFile(cls.fixtures / f"{label}.zip", "w") as archive:
                archive.writestr("rustnet-fixture/rustnet.exe", data)
        with zipfile.ZipFile(cls.fixtures / "empty.zip", "w") as archive:
            archive.writestr("README.md", "missing executable")
        (cls.fixtures / "corrupt.msi").write_bytes(b"not an MSI")
        bin_dir = cls.root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)

    def run_case(self, existing, candidates=None, *, overwrite=False, success=True,
                 validate=True, expected=None):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir()
            artifacts = root / "artifacts"
            artifacts.mkdir()
            candidates = dict.fromkeys(NAMES, "B") if candidates is None else candidates

            def populate(dest, labels):
                for name, label in labels.items():
                    suffix = Path(name).suffix
                    shutil.copyfile(self.fixtures / f"{label}{suffix}", dest / name)

            def snapshot():
                return {path.name: path.read_bytes() for path in release.iterdir()}

            populate(release, existing)
            populate(artifacts, candidates)
            before = snapshot()
            log = root / "uploads"
            env = dict(
                os.environ, PATH=f"{self.root / 'bin'}:{os.environ['PATH']}",
                FAKE_RELEASE=str(release), UPLOAD_LOG=str(log),
                TAG=TAG, GITHUB_REPOSITORY="test/rustnet",
                FILES=str(artifacts / "*"),
                OVERWRITE=str(overwrite).lower(),
                VALIDATE_WINDOWS=str(validate).lower(),
            )
            result = subprocess.run(
                ["bash", str(HERE / "upload.sh")], env=env,
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
            if not success:
                self.assertFalse(log.exists(), "validation must precede every upload")
                self.assertEqual(snapshot(), before)
                return
            uploaded = log.read_text().splitlines() if log.exists() else []
            expected_uploads = set(candidates) if overwrite else set(candidates) - set(existing)
            self.assertEqual(set(uploaded), {
                f"{name} {overwrite}" for name in expected_uploads
            })
            self.assertEqual(len(uploaded), len(expected_uploads))
            if expected is None:
                expected = dict(candidates)
                if not overwrite:
                    expected.update(existing)
            expected_bytes = {
                name: (self.fixtures / f"{label}{Path(name).suffix}").read_bytes()
                for name, label in expected.items()
            }
            self.assertEqual(snapshot(), expected_bytes)
            if not overwrite:
                for name, data in before.items():
                    self.assertEqual(snapshot()[name], data)

    def test_fresh_release(self):
        self.run_case({})

    def test_partial_backfill_rejects_different_executable(self):
        for name in NAMES:
            with self.subTest(existing=name):
                self.run_case({name: "A"}, success=False)

    def test_partial_backfill_accepts_matching_executable(self):
        for name in NAMES:
            with self.subTest(existing=name):
                self.run_case({name: "B"})

    def test_complete_release_preserves_existing_checksums(self):
        self.run_case(dict.fromkeys(NAMES, "A"))

    def test_complete_architecture_and_missing_other_architecture(self):
        self.run_case(dict.fromkeys(PAIRS[0], "A"))

    def test_existing_mismatched_pair_is_rejected(self):
        self.run_case({PAIRS[0][0]: "A", PAIRS[0][1]: "B"}, success=False)

    def test_second_architecture_failure_precedes_all_uploads(self):
        self.run_case({PAIRS[1][0]: "A"}, success=False)

    def test_missing_effective_asset(self):
        candidates = dict.fromkeys(NAMES, "B")
        del candidates[NAMES[-1]]
        self.run_case({}, candidates, success=False)

    def test_missing_executable_and_corrupt_installer(self):
        for name, label in ((NAMES[0], "empty"), (NAMES[1], "corrupt")):
            with self.subTest(name=name):
                candidates = dict.fromkeys(NAMES, "B")
                candidates[name] = label
                self.run_case({}, candidates, success=False)

    def test_explicit_overwrite_uses_new_pair(self):
        self.run_case(dict.fromkeys(NAMES, "A"), overwrite=True)

    def test_explicit_overwrite_still_validates_new_pair(self):
        candidates = dict.fromkeys(NAMES, "B")
        candidates[NAMES[-1]] = "A"
        self.run_case(dict.fromkeys(NAMES, "A"), candidates, overwrite=True, success=False)

    def test_non_windows_upload_keeps_previous_behavior(self):
        self.run_case({NAMES[0]: "A"}, {NAMES[0]: "B"}, validate=False)


if __name__ == "__main__":
    unittest.main()
