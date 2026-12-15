"""Calculate release versions and validate version-only Maven POM changes."""

import argparse
from pathlib import Path
import re
import sys
from xml.etree import ElementTree


COMPONENT = r"(0|[1-9][0-9]*)"
SNAPSHOT = re.compile(rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}-SNAPSHOT")
MAVEN = "{http://maven.apache.org/POM/4.0.0}"


def snapshot_parts(value):
    match = SNAPSHOT.fullmatch(value)
    if not match:
        raise ValueError("Expected an X.Y.Z-SNAPSHOT snapshot version")
    return tuple(map(int, match.groups()))


def versions(snapshot, override):
    major, minor, patch = current = snapshot_parts(snapshot)
    if override and snapshot_parts(override) <= current:
        raise ValueError("The next snapshot version must be greater than the release version")
    return snapshot.removesuffix("-SNAPSHOT"), override or f"{major}.{minor}.{patch + 1}-SNAPSHOT"


def read_pom(path):
    content = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    root = ElementTree.fromstring(content)
    if root.tag != f"{MAVEN}project":
        raise ValueError("Expected a Maven project POM")
    nodes = root.findall(f"{MAVEN}version")
    if len(nodes) != 1 or len(nodes[0]) or not (nodes[0].text or "").strip():
        raise ValueError("Expected one explicit project version in the POM")
    return content, nodes[0].text.strip()


def check_bump(base, updated, expected):
    original, old_version = read_pom(base)
    changed, new_version = read_pom(updated)
    if old_version == expected or new_version != expected:
        raise ValueError("POM does not change to the expected project version")
    old = old_version.encode()
    new = new_version.encode()
    if not any(
        original[:match.start()] + new + original[match.end():] == changed
        for match in re.finditer(re.escape(old), original)
    ):
        raise ValueError("POM changes more than the project version")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    calculate = commands.add_parser("versions")
    calculate.add_argument("snapshot")
    calculate.add_argument("override", nargs="?")
    read = commands.add_parser("pom-version")
    read.add_argument("pom")
    check = commands.add_parser("check-bump")
    check.add_argument("base")
    check.add_argument("updated")
    check.add_argument("expected")
    args = parser.parse_args()

    try:
        if args.command == "versions":
            print(*versions(args.snapshot, args.override), sep="\n")
        elif args.command == "pom-version":
            _, value = read_pom(args.pom)
            print(value)
        else:
            check_bump(args.base, args.updated, args.expected)
    except (OSError, ElementTree.ParseError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
