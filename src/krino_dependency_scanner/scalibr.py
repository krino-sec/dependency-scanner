"""Run OSV-SCALIBR on the lockfiles it can read."""

import os
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from krino_dependency_scanner import textproto
from krino_dependency_scanner.model import Lockfile, Package, ScanError

PINNED = frozenset({"==", "==="})
LOG = 2000
"""The most characters of OSV-SCALIBR's log an error shows."""
REQUIREMENTS = "python_requirements_metadata"


def _first(message: Mapping[str, Any], *keys: str) -> Any:
    """The first value at a path of fields, or None."""
    value: Any = message
    for key in keys:
        values = value.get(key) if isinstance(value, dict) else None
        if not values:
            return None
        value = values[0]
    return value


def _problems(result: Mapping[str, Any]) -> list[ScanError]:
    problems: list[ScanError] = []
    for plugin in result.get("plugin_status", []):
        if _first(plugin, "status", "status") == "SUCCEEDED":
            continue
        errors = (_first(plugin, "status") or {}).get("file_errors", [])
        problems += [
            ScanError(_first(e, "error_message") or "could not be read", _first(e, "file_path"))
            for e in errors
        ]
        if not errors:
            reason = _first(plugin, "status", "failure_reason") or "no reason given"
            problems.append(ScanError(f"{_first(plugin, 'name')} failed: {reason}"))
    return problems


def _owner(locations: list[str], lockfiles: Mapping[str, Lockfile]) -> Lockfile:
    """The lockfile a package came from. A requirements file's own path comes before those it
    includes. Before Go 1.17, indirect modules are only in the `go.sum` beside `go.mod`."""
    for location in locations:
        path = PurePosixPath(location)
        if path.name == "go.sum":
            path = path.with_name("go.mod")
        if str(path) in lockfiles:
            return lockfiles[str(path)]
    raise ScanError(f"OSV-SCALIBR found a package in an unexpected file, {locations}")


def read(root: Path, plugins: Mapping[str, str]) -> tuple[list[Lockfile], list[ScanError]]:
    """Each lockfile in `plugins` with its packages, and every problem OSV-SCALIBR had."""
    if not plugins:
        return [], []
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory, "result.textproto")
        command = [
            os.environ.get("KRINO_SCALIBR", "scalibr"),
            "-offline",
            "-explicit-plugins",
            f"-root={root}",
            f"-plugins={','.join(sorted(set(plugins.values())))}",
            f"-result={output}",
            "--",
            # Absolute, since it would look for a relative path in the working directory.
            *(str(root / path) for path in plugins),
        ]
        run = subprocess.run(command, capture_output=True, text=True, errors="replace")
        if not output.is_file():
            raise ScanError(f"OSV-SCALIBR gave no result: {run.stderr.strip()[-LOG:]}")
        try:
            result = textproto.parse(output.read_text())
        except ValueError as error:
            raise ScanError(f"could not read OSV-SCALIBR's result: {error}") from error
    problems = _problems(result)
    if not problems and (run.returncode or _first(result, "status", "status") != "SUCCEEDED"):
        log = run.stderr.strip()[-LOG:]
        problems.append(ScanError(f"OSV-SCALIBR failed with exit code {run.returncode}: {log}"))

    lockfiles = {path: Lockfile(path) for path in plugins}
    for package in (_first(result, "inventory") or {}).get("packages", []):
        lockfile = _owner(package.get("locations", []), lockfiles)
        name, version = _first(package, "name"), _first(package, "version")
        purl_type = _first(package, "purl", "type")
        requirement = _first(package, REQUIREMENTS)
        if requirement and _first(requirement, "version_comparator") not in PINNED:
            # OSV-SCALIBR gives the lowest version a range allows, which may not be the one used.
            lockfile.unpinned.add(_first(requirement, "requirement") or name)
        elif name and version and purl_type:
            lockfile.packages.add(Package(purl_type, name, version))
    return list(lockfiles.values()), problems
