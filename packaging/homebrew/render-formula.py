#!/usr/bin/env python3
"""Render the Homebrew formula with a real source URL, checksum and homepage."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


MARKERS = {
    "homepage": "__HOMEPAGE_RUBY__",
    "source": "__SOURCE_URL_RUBY__",
    "sha256": "__SHA256_RUBY__",
    "version": "__VERSION_RUBY__",
}


def manifest_version(repo: Path) -> str:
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--source-archive", type=Path, help="existing local archive; SHA-256 is computed from it")
    source.add_argument("--source-url", help="immutable published source archive URL")
    parser.add_argument("--sha256", help="published archive SHA-256 (required and checked with --source-url)")
    parser.add_argument("--homepage", help="real project homepage (required for a published source URL)")
    parser.add_argument("--version", help="formula version (default: current Cargo.toml package version)")
    parser.add_argument("--output", required=True, type=Path, help="formula path below this checkout's target/")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[2]
    output = args.output.expanduser().resolve()
    target = (repo / "target").resolve()
    if output == target or target not in output.parents:
        parser.error(f"--output must be below {target}")

    version = args.version or manifest_version(repo)
    if not re.fullmatch(r"[0-9A-Za-z.+_-]+", version):
        parser.error("invalid formula version")

    homepage = args.homepage
    if args.source_archive:
        archive = args.source_archive.expanduser().resolve()
        if not archive.is_file():
            parser.error(f"source archive does not exist: {archive}")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if args.sha256 and args.sha256.lower() != digest:
            parser.error("the supplied SHA-256 does not match --source-archive")
        source_url = archive.as_uri()
        homepage = homepage or (repo / "README.md").as_uri()
    else:
        if not args.sha256:
            parser.error("--sha256 is required with --source-url")
        if not args.homepage:
            parser.error("--homepage is required with --source-url")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
            parser.error("--sha256 must contain exactly 64 hexadecimal characters")
        source_url = args.source_url
        digest = args.sha256.lower()

    if not source_url or not homepage or any(character.isspace() for character in source_url + homepage):
        parser.error("source URL and homepage must be nonempty and contain no whitespace")

    template_path = Path(__file__).resolve().parent / "Formula" / "seatbelt-extender.rb.template"
    rendered = template_path.read_text(encoding="utf-8")
    replacements = {
        MARKERS["homepage"]: json.dumps(homepage),
        MARKERS["source"]: json.dumps(source_url),
        MARKERS["sha256"]: json.dumps(digest),
        MARKERS["version"]: json.dumps(version),
    }
    for marker, value in replacements.items():
        if rendered.count(marker) != 1:
            raise ValueError(f"formula template must contain {marker} exactly once")
        rendered = rendered.replace(marker, value)
    if any(marker in rendered for marker in MARKERS.values()):
        raise ValueError("unrendered formula template marker")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")
    print(f"rendered={output}")
    print(f"version={version}")
    print(f"source_url={source_url}")
    print(f"sha256={digest}")
    if args.source_archive:
        print("homepage=local-checkout (development only; supply --homepage for publication)", file=sys.stderr)


if __name__ == "__main__":
    main()
