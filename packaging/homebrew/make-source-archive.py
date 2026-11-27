#!/usr/bin/env python3
"""Create a deterministic LOCAL source archive without including build state."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import tarfile


ROOT_FILES = (
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "README.md",
    "VERIFIED.md",
    "design.md",
)
ROOT_DIRECTORIES = ("src", "tests", "scripts", "plugin", "packaging")
SKIPPED_DIRECTORIES = {".git", "node_modules", "target", ".sandbox-home", ".sandbox-tmp"}


def source_version(repo: Path) -> str:
    in_package = False
    for line in (repo / "Cargo.toml").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
        elif in_package:
            match = re.fullmatch(r'version\s*=\s*"([0-9A-Za-z.+_-]+)"', stripped)
            if match:
                return match.group(1)
    raise ValueError("cannot read the package version from Cargo.toml")


def source_files(repo: Path):
    for name in ROOT_FILES:
        path = repo / name
        if path.is_file():
            yield path
    for name in ROOT_DIRECTORIES:
        root = repo / name
        if not root.is_dir():
            continue
        for directory, directory_names, file_names in os.walk(root):
            directory_names[:] = sorted(
                child for child in directory_names if child not in SKIPPED_DIRECTORIES
            )
            for file_name in sorted(file_names):
                path = Path(directory) / file_name
                if path.is_symlink():
                    raise ValueError(f"refusing to archive a source symlink: {path}")
                if path.is_file():
                    yield path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="archive path below this checkout's target/")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[2]
    output = args.output.expanduser().resolve()
    target = (repo / "target").resolve()
    if output == target or target not in output.parents:
        parser.error(f"--output must be below {target}")

    version = source_version(repo)
    prefix = f"seatbelt-extender-{version}"
    files = sorted(source_files(repo), key=lambda path: path.relative_to(repo).as_posix())
    output.parent.mkdir(parents=True, exist_ok=True)

    # This intentionally archives the working tree, not a tag. It is for local
    # formula development only; published formulae must use an immutable URL.
    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for path in files:
                    relative = path.relative_to(repo).as_posix()
                    info = archive.gettarinfo(str(path), arcname=f"{prefix}/{relative}")
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    info.mode = 0o755 if info.mode & 0o111 else 0o644
                    with path.open("rb") as source:
                        archive.addfile(info, source)

    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    print(f"version={version}")
    print(f"archive={output}")
    print(f"sha256={digest}")
    print("source=working-tree-local-development-only (not a published release)")


if __name__ == "__main__":
    main()
