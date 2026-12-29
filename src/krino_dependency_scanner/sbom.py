"""Write CycloneDX SBOMs to the contract Krino reads."""

import hashlib
import json
import re
import uuid
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from krino_dependency_scanner.model import Lockfile, Package

LOCKFILE_PROPERTY = "krino:lockfile:path"
RELATION_PROPERTY = "krino:relation"
"""Whether a package is `direct` or `transitive`. Left out when that isn't known."""
SCOPE_PROPERTY = "krino:scope"
"""Whether a package is used in `production` or only in `development`. Left out when that isn't
known. CycloneDX's own `scope` says whether a component is required, which is another matter."""
PROJECT = "project"
"""The reference of the project itself, the root of the graph."""
EMPTY = "krino-sbom-none.cdx.json"
"""The SBOM of a repository with no lockfiles, so Krino can tell that from a scan that failed."""
_NAMESPACE = uuid.UUID("5b0b64ee-8e0e-5c0c-9f3e-6d1d8f2c7a10")
_LONGEST = 150


def _component(package: Package, lockfile: Lockfile) -> dict[str, Any]:
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": package.purl,
        "name": package.name,
        "version": package.version,
        "purl": package.purl,
    }
    if package.type == "maven" and ":" in package.name:
        component["group"], component["name"] = package.name.split(":", 1)
    if licences := lockfile.licences.get(package):
        # By name, since a lockfile may not use an SPDX identifier.
        component["licenses"] = [{"license": {"name": name}} for name in licences]
    properties = {}
    if package in lockfile.direct:
        properties[RELATION_PROPERTY] = "direct"
    elif package in lockfile.transitive:
        properties[RELATION_PROPERTY] = "transitive"
    if scope := lockfile.scopes.get(package):
        properties[SCOPE_PROPERTY] = scope
    if properties:
        component["properties"] = [{"name": n, "value": v} for n, v in properties.items()]
    return component


def _dependencies(lockfile: Lockfile, root: str) -> list[dict[str, Any]]:
    """The graph, with the project at its root only when what it asks for is known."""
    found = {root: lockfile.direct} if lockfile.direct else {}
    found |= {package.purl: lockfile.edges[package] for package in sorted(lockfile.edges)}
    return [{"ref": ref, "dependsOn": sorted(p.purl for p in to)} for ref, to in found.items()]


def document(lockfile: Lockfile | None) -> dict[str, Any]:
    """The SBOM for a lockfile, or for a repository without one. The same packages always give the
    same document."""
    components = [_component(p, lockfile) for p in sorted(lockfile.packages)] if lockfile else []
    metadata: dict[str, Any] = {
        "tools": {
            "components": [
                {"type": "application", "group": "krino-sec", "name": "dependency-scanner"}
            ]
        }
    }
    if lockfile:
        metadata["properties"] = [{"name": LOCKFILE_PROPERTY, "value": lockfile.path}]
    body: dict[str, Any] = {"metadata": metadata, "components": components}
    if lockfile and (dependencies := _dependencies(lockfile, PROJECT)):
        body["dependencies"] = dependencies
        if lockfile.direct:
            metadata["component"] = {
                "type": "application",
                "bom-ref": PROJECT,
                "name": lockfile.path,
            }
    serial = uuid.uuid5(_NAMESPACE, json.dumps(body, sort_keys=True))
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        **body,
    }


def file_names(paths: Iterable[str]) -> dict[str, str]:
    """An SBOM file name for each lockfile path, with a hash only where the plain name is unclear or
    taken."""
    paths = list(paths)
    plain = {path: re.sub(r"[^A-Za-z0-9._-]+", "-", path).strip("-") for path in paths}
    # Some file systems ignore case, and `none` is the empty SBOM's.
    taken = Counter(name.lower() for name in plain.values())
    names = {}
    for path, name in plain.items():
        if taken[name.lower()] > 1 or len(name) > _LONGEST or name.lower() in ("", "none"):
            digest = hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:12]
            name = f"{name[-_LONGEST:]}-{digest}"
        names[path] = f"krino-sbom-{name}.cdx.json"
    return names


def write(directory: Path, lockfiles: list[Lockfile]) -> list[Path]:
    """Write an SBOM for each lockfile, in place of any an earlier run left in `directory`."""
    directory.mkdir(parents=True, exist_ok=True)
    for old in directory.glob("krino-sbom-*.cdx.json"):
        old.unlink()
    names = file_names(lockfile.path for lockfile in lockfiles)
    documents = {names[lockfile.path]: document(lockfile) for lockfile in lockfiles}
    written = []
    for name, content in (documents or {EMPTY: document(None)}).items():
        path = directory / name
        path.write_text(json.dumps(content, indent=2) + "\n")
        written.append(path)
    return written
