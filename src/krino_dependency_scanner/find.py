"""Find the lockfiles in a repository."""

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

from krino_dependency_scanner import graphs
from krino_dependency_scanner.model import Package, ScanError

SCALIBR_PLUGINS = {
    "package-lock.json": "javascript/packagelockjson",
    "npm-shrinkwrap.json": "javascript/packagelockjson",
    "yarn.lock": "javascript/yarnlock",
    "pnpm-lock.yaml": "javascript/pnpmlock",
    "bun.lock": "javascript/bunlock",
    "*requirements*.txt": "python/requirements",
    "poetry.lock": "python/poetrylock",
    "Pipfile.lock": "python/pipfilelock",
    "pdm.lock": "python/pdmlock",
    "uv.lock": "python/uvlock",
    "pylock.toml": "python/pylock",
    "pylock.*.toml": "python/pylock",
    "go.mod": "go/gomod",
    "gradle.lockfile": "java/gradlelockfile",
    "buildscript-gradle.lockfile": "java/gradlelockfile",
    "Cargo.lock": "rust/cargolock",
    "composer.lock": "php/composerlock",
    "Gemfile.lock": "ruby/gemfilelock",
    "gems.locked": "ruby/gemfilelock",
    "packages.lock.json": "dotnet/packageslockjson",
    "conan.lock": "cpp/conanlock",
    "pubspec.lock": "dart/pubspec",
    "Podfile.lock": "swift/podfilelock",
    "Package.resolved": "swift/packageresolved",
}
"""The OSV-SCALIBR plugin that reads each file name. The plugins match the same names."""

GRAPH_READERS: dict[str, Callable[[str], set[Package]]] = {
    "maven.graph.json": graphs.maven,
    "gradle.graph.txt": graphs.gradle,
    "dependencies.lock": graphs.nebula,
    "pipdeptree.json": graphs.pip,
    "pipenv.graph.json": graphs.pip,
}
"""Files OSV-SCALIBR doesn't read, and the function that reads each."""

VENDORED = frozenset(
    {".bundle", ".git", ".tox", ".venv", "bower_components", "node_modules", "site-packages"}
    | {"vendor", "venv"}
)
"""Directories of other people's code, whose lockfiles don't describe this repository."""

_NPM = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")
_GRADLE = ("gradle.graph.txt", "gradle.lockfile", "dependencies.lock")
MANIFESTS = {
    "pom.xml": ("maven.graph.json",),
    "build.gradle": _GRADLE,
    "build.gradle.kts": _GRADLE,
    "package.json": _NPM,
    "Pipfile": ("Pipfile.lock", "pipenv.graph.json"),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
}
"""Files that declare dependencies, and the lockfiles that would list them in full."""


ONE_MODULE = frozenset({"pom.xml", "build.gradle", "build.gradle.kts"})
"""Manifests whose lockfiles cover their own module alone, so one in a directory above doesn't
count. The others' workspaces share a lockfile at the top."""


@dataclass
class Found:
    scalibr: dict[str, str] = field(default_factory=dict)
    """The plugin for each lockfile OSV-SCALIBR reads, by path."""
    graphs: dict[str, Callable[[str], set[Package]]] = field(default_factory=dict)
    """The reader for each file read here, by path."""
    unlocked: list[str] = field(default_factory=list)
    """Manifests that no lockfile covers."""
    links: list[str] = field(default_factory=list)
    """Lockfiles that are symbolic links, which are never followed."""

    @property
    def paths(self) -> list[str]:
        return sorted([*self.scalibr, *self.graphs])


def _plugin(name: str) -> str | None:
    return next((p for glob, p in SCALIBR_PLUGINS.items() if fnmatchcase(name, glob)), None)


def _refuse(error: OSError) -> None:
    raise ScanError(f"could not read a directory: {error.strerror}", error.filename)


def find(root: Path) -> Found:
    """Every lockfile under `root`, at any depth, outside vendored directories."""
    found = Found()
    names: dict[str, set[str]] = {}
    for directory, subdirectories, files in os.walk(root, onerror=_refuse):
        subdirectories[:] = sorted(
            d
            for d in subdirectories
            if d not in VENDORED and not Path(directory, d, "pyvenv.cfg").is_file()
        )
        relative = Path(directory).relative_to(root)
        names[relative.as_posix()] = set(files)
        for name in sorted(files):
            plugin, reader = _plugin(name), GRAPH_READERS.get(name)
            if plugin is None and reader is None:
                continue
            path = (relative / name).as_posix()
            if Path(directory, name).is_symlink():
                found.links.append(path)
            elif plugin is not None:
                found.scalibr[path] = plugin
            elif reader is not None:
                found.graphs[path] = reader
    for directory, files in names.items():
        here = Path(directory)
        above = [names.get(p.as_posix(), set()) for p in here.parents]
        for name in sorted(files & MANIFESTS.keys()):
            levels = [files] if name in ONE_MODULE else [files, *above]
            if not any(lockfile in level for lockfile in MANIFESTS[name] for level in levels):
                found.unlocked.append((here / name).as_posix())
    return found
