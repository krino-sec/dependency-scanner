"""Read the dependency graphs that build tools export, which OSV-SCALIBR doesn't read.

Each reader takes a file's text and gives every package in it, or raises ValueError. One that can't
account for a line or an entry raises rather than skipping it, since a package left out would look
fixed.
"""

import json
import re
from collections.abc import Iterator, Mapping
from typing import Any

from krino_dependency_scanner.model import Package

_BRANCH = re.compile(r"^[| ]*(?:\+---|\\---) (?P<node>.+)$")
_NOTE = re.compile(r" \((?:\*|c|n)\)$")
_EMPTY = "No dependencies"


def _text(entry: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value
    raise ValueError(f"an entry has no {keys[0]}")


def _children(entry: Mapping[str, Any], key: str) -> Iterator[Mapping[str, Any]]:
    children = entry.get(key)
    if children is None:
        return
    if not isinstance(children, list):
        raise ValueError(f"{key} isn't a list")
    for child in children:
        if not isinstance(child, dict):
            raise ValueError(f"an entry in {key} isn't an object")
        yield child


def maven(text: str) -> set[Package]:
    """`mvn dependency:tree -DoutputType=json`. The root is the project itself."""
    root = json.loads(text)
    if not isinstance(root, dict):
        raise ValueError("expected an object")
    _text(root, "artifactId")
    packages: set[Package] = set()
    pending = list(_children(root, "children"))
    while pending:
        node = pending.pop()
        name = f"{_text(node, 'groupId')}:{_text(node, 'artifactId')}"
        packages.add(Package("maven", name, _text(node, "version")))
        pending.extend(_children(node, "children"))
    return packages


def pip(text: str) -> set[Package]:
    """`pipdeptree --json` or `--json-tree`, or `pipenv graph --json-tree`."""
    entries = json.loads(text)
    if not isinstance(entries, list):
        raise ValueError("expected a list")
    packages: set[Package] = set()
    pending = list(_children({"packages": entries}, "packages"))
    while pending:
        entry = pending.pop()
        details = entry.get("package", entry)
        if not isinstance(details, dict):
            raise ValueError("package isn't an object")
        name = _text(details, "package_name", "key")
        version = _text(details, "installed_version")
        if version == "?":
            raise ValueError(f"{name} is required but isn't installed")
        packages.add(Package("pypi", name.lower().replace("_", "-"), version))
        pending.extend(_children(entry, "dependencies"))
    return packages


def nebula(text: str) -> set[Package]:
    """Nebula's Gradle dependency lock plugin. Older versions have no configurations, so the
    dependencies are at the top."""
    document = json.loads(text)
    if not isinstance(document, dict):
        raise ValueError("expected an object")
    packages: set[Package] = set()
    for key, value in document.items():
        if not isinstance(value, dict):
            raise ValueError(f"{key} isn't an object")
        for name, entry in ({key: value} if ":" in key else value).items():
            if not isinstance(entry, dict):
                raise ValueError(f"{name} isn't an object")
            if entry.get("project") is True:
                continue
            if name.count(":") != 1:
                raise ValueError(f"{name} isn't a group and a name")
            packages.add(Package("maven", name, _text(entry, "locked")))
    return packages


def _gradle_node(node: str) -> Package | None:
    if node.endswith(" FAILED"):
        raise ValueError(f"Gradle could not resolve {node.removesuffix(' FAILED')}")
    if node.endswith(" (n)"):  # Declared by a configuration that Gradle doesn't resolve.
        return None
    requested, arrow, selected = _NOTE.sub("", node).partition(" -> ")
    chosen = selected if arrow else requested
    if chosen.startswith("project "):
        return None
    if arrow and ":" not in chosen:  # `group:name:1.0 -> 1.1`, or `group:name -> 1.1`
        chosen = ":".join([*requested.split(":", 2)[:2], chosen])
    parts = chosen.split(":")
    if len(parts) != 3 or not all(parts) or re.search(r"[\s{}]", chosen):
        raise ValueError(f"could not read the dependency {node!r}")
    return Package("maven", f"{parts[0]}:{parts[1]}", parts[2])


def gradle(text: str) -> set[Package]:
    """`gradle dependencies`. The last entry at each level of a tree is drawn with a backslash, so a
    tree that ends with another level still open was cut short."""
    packages: set[Package] = set()
    recognised = False
    previous = ""
    for line in [*text.splitlines(), ""]:
        branch = _BRANCH.match(line)
        if not branch and _BRANCH.match(previous) and not previous.lstrip(" ").startswith("\\"):
            raise ValueError("a dependency tree is cut short")
        previous = line
        if branch:
            recognised = True
            package = _gradle_node(branch["node"].rstrip())
            if package:
                packages.add(package)
        elif line.strip() == _EMPTY:
            recognised = True
        elif "+---" in line or "\\---" in line:
            raise ValueError(f"could not read the line {line!r}")
    if not recognised:
        raise ValueError("it holds no Gradle dependency tree")
    return packages
