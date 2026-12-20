"""Check the Windows assets that will actually remain after a release upload."""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import zipfile


def zip_hash(path):
    with zipfile.ZipFile(path) as archive:
        members = [
            member for member in archive.infolist()
            if not member.is_dir()
            and PurePosixPath(member.filename).name.casefold() == "rustnet.exe"
        ]
        if len(members) != 1:
            raise ValueError(f"{path.name}: expected exactly one rustnet.exe")
        with archive.open(members[0]) as exe:
            return hashlib.file_digest(exe, "sha256").hexdigest()


def msi_hash(path):
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(
            ["msiextract", "-C", directory, str(path.resolve())],
            check=True, stdout=subprocess.DEVNULL,
        )
        members = [
            member for member in Path(directory).rglob("*")
            if member.is_file() and member.name.casefold() == "rustnet.exe"
        ]
        if len(members) != 1:
            raise ValueError(f"{path.name}: expected exactly one rustnet.exe")
        with members[0].open("rb") as exe:
            return hashlib.file_digest(exe, "sha256").hexdigest()


def validate(tag, repo, overwrite, existing, files):
    candidates = {}
    for path in map(Path, files):
        if path.name in candidates:
            raise ValueError(f"Duplicate candidate asset: {path.name}")
        candidates[path.name] = path

    with tempfile.TemporaryDirectory() as directory:
        def effective(name):
            if not overwrite and name in existing:
                subprocess.run(
                    ["gh", "release", "download", tag, "--repo", repo,
                     "--pattern", name, "--dir", directory],
                    check=True,
                )
                path = Path(directory) / name
            else:
                path = candidates.get(name)
            if path is None or not path.is_file():
                raise ValueError(f"Missing effective Windows asset: {name}")
            return path

        for arch, target in (
            ("64-bit", "x86_64-pc-windows-msvc"),
            ("32-bit", "i686-pc-windows-msvc"),
        ):
            zip_name = f"rustnet-{tag}-{target}.zip"
            msi_name = f"Rustnet_Windows_{arch}.msi"
            zip_digest = zip_hash(effective(zip_name))
            msi_digest = msi_hash(effective(msi_name))
            if zip_digest != msi_digest:
                raise ValueError(
                    f"{arch}: ZIP and MSI contain different executables "
                    f"(SHA-256 {zip_digest} != {msi_digest}). "
                    "Recover the original signed asset; refusing release upload."
                )
            print(f"{arch}: matching executable SHA-256 {zip_digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("repo")
    parser.add_argument("overwrite", choices=("true", "false", ""))
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()
    try:
        validate(
            args.tag, args.repo, args.overwrite == "true",
            set(os.environ["EXISTING_ASSETS"].splitlines()), args.files,
        )
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile,
            subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Windows release validation failed: {exc}\n")


if __name__ == "__main__":
    main()
