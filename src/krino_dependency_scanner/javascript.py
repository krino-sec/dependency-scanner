"""What npm, Yarn, pnpm and Bun lockfiles say of how packages relate."""

import json
import re
from collections import defaultdict
from collections.abc import Hashable, Iterable, Iterator, Mapping
from typing import Any

from krino_dependency_scanner import blocks
from krino_dependency_scanner.manifests import Manifests
from krino_dependency_scanner.model import DEVELOPMENT, PRODUCTION, Package, Scope
from krino_dependency_scanner.relations import Graph

_PNPM: tuple[tuple[str, Scope], ...] = (
    ("dependencies", PRODUCTION),
    ("optionalDependencies", PRODUCTION),
    ("devDependencies", DEVELOPMENT),
)
_YARN = ("dependencies", "optionalDependencies")
"""Yarn doesn't install the peers a project names, unlike npm and Bun."""
_RUNTIME = ("dependencies", "optionalDependencies", "peerDependencies")


def _names(entry: Mapping[str, Any], *keys: str) -> Iterator[tuple[str, str]]:
    for key in keys:
        value = entry.get(key) or {}
        if not isinstance(value, dict):
            raise ValueError(f"{key} isn't an object")
        yield from ((name, str(wanted)) for name, wanted in value.items())


def _brings(entry: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """What a package brings in. An optional peer is only used if something else asks for it."""
    optional = {n for n, meta in (entry.get("peerDependenciesMeta") or {}).items() if meta}
    optional.update(entry.get("optionalPeers") or ())
    yield from _names(entry, "dependencies", "optionalDependencies")
    yield from ((n, w) for n, w in _names(entry, "peerDependencies") if n not in optional)


def _asked(
    manifest: Mapping[str, Any], runtime: tuple[str, ...] = _RUNTIME
) -> list[tuple[str, str, Scope]]:
    """What a `package.json`, or a lockfile's copy of one, asks for. A package it asks for twice
    is used in production."""
    return [
        *((name, wanted, PRODUCTION) for name, wanted in _names(manifest, *runtime)),
        *((name, wanted, DEVELOPMENT) for name, wanted in _names(manifest, "devDependencies")),
    ]


def _object(text: str) -> dict[str, Any]:
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def npm(text: str, _: frozenset[Package], manifests: Manifests) -> Graph:
    document = _object(text)
    if isinstance(document.get("packages"), dict):
        return _npm(document["packages"])
    return _npm_v1(document, manifests)


def _above(path: str) -> Iterator[str]:
    """Each directory Node.js looks for a package in, from a package's own upwards."""
    while path:
        yield path
        path = path.rpartition("/")[0]
    yield ""


def _npm(packages: dict[str, dict[str, Any]]) -> Graph:
    """Versions 2 and 3. Packages are kept by the path npm installs them at."""
    graph = Graph(states_scopes=True)

    def find(path: str, name: str) -> str | None:
        for directory in _above(path):
            if directory.endswith("node_modules"):
                continue
            at = f"{directory}/node_modules/{name}".lstrip("/")
            if at in packages:
                entry = packages[at]
                return entry.get("resolved") if entry.get("link") else at
        return None

    for path, entry in packages.items():
        if entry.get("link"):
            continue
        project = "node_modules/" not in f"{path}/"
        if project:
            graph.nodes[path] = None
            for name, _wanted, scope in _asked(entry):
                if (at := find(path, name)) is not None:
                    graph.roots.append((at, scope))
            continue
        name = entry.get("name") or path.rpartition("node_modules/")[2]
        package = Package("npm", name, str(entry.get("version") or ""))
        graph.nodes[path] = package
        for child, _wanted in _brings(entry):
            if (at := find(path, child)) is not None:
                graph.edges[path].add(at)
        # `devOptional` is also an optional dependency of something in production.
        if not entry.get("extraneous"):
            graph.scopes[package].add(DEVELOPMENT if entry.get("dev") else PRODUCTION)
        licence = entry.get("license")
        if isinstance(licence, str) and licence.strip():
            graph.licences[package] = (licence.strip(),)
    return graph


def _npm_v1(document: dict[str, Any], manifests: Manifests) -> Graph:
    graph = Graph(states_scopes=True)
    entries: dict[tuple[str, ...], dict[str, Any]] = {}

    def add(at: tuple[str, ...], dependencies: Any) -> None:
        for name, entry in (dependencies or {}).items():
            entries[(*at, name)] = entry
            add((*at, name), entry.get("dependencies"))

    def find(at: tuple[str, ...], name: str) -> tuple[str, ...] | None:
        while True:
            if (*at, name) in entries:
                return (*at, name)
            if not at:
                return None
            at = at[:-1]

    add((), document.get("dependencies"))
    for at, entry in entries.items():
        name, version = at[-1], str(entry.get("version") or "")
        if version.startswith("npm:"):
            name, _, version = version.removeprefix("npm:").rpartition("@")
        package = Package("npm", name, version)
        graph.nodes[at] = package
        graph.scopes[package].add(DEVELOPMENT if entry.get("dev") else PRODUCTION)
        requires = entry.get("requires")
        for child in requires if isinstance(requires, dict) else ():
            if (found := find(at, child)) is not None:
                graph.edges[at].add(found)
    for name, _wanted, scope in _asked(manifests.json("package.json") or {}):
        if (name,) in entries:
            graph.roots.append(((name,), scope))
    return graph


class _Yarn:
    """The entries of a `yarn.lock`, by each `name@range` that chose them."""

    def __init__(self) -> None:
        self.graph = Graph()
        self.chosen: dict[str, Hashable] = {}
        self.named: defaultdict[str, set[Hashable]] = defaultdict(set)
        self.local: set[str] = set()
        """The names of a Yarn 1 project's own workspaces, which its lockfile leaves out."""
        self.resolutions: dict[str, str] = {}
        """The ranges a project's `resolutions` put in place of others, by name or requirement."""
        self.catalogs: dict[str, dict[str, Any]] = {}

    def add(self, patterns: Iterable[str], node: Hashable, package: Package | None) -> None:
        self.graph.nodes[node] = package
        for pattern in patterns:
            self.chosen[pattern] = node
            self.named[_name(pattern)].add(node)

    def find(self, name: str, wanted: str) -> Hashable | None:
        """The entry for a requirement. One name can have several versions, so a requirement that
        matches none of them exactly, such as one a resolution overrides, can't be placed."""
        if wanted.startswith("catalog:"):
            wanted = str(self.catalogs.get(wanted.removeprefix("catalog:"), {}).get(name, wanted))
        bare = wanted.removeprefix("npm:")
        for key in (f"{name}@{wanted}", f"{name}@{bare}", f"{name}@npm:{bare}", name):
            if key in self.resolutions:
                wanted = self.resolutions[key]
                break
        for pattern in (f"{name}@{wanted}", f"{name}@npm:{wanted}"):
            if pattern in self.chosen:
                return self.chosen[pattern]
        if name in self.local:
            return None
        if wanted.startswith("patch:"):
            # The lockfile's key also says which range it patches, and in full.
            patch = wanted.partition("#")[2]
            patched = {
                node
                for pattern, node in self.chosen.items()
                if pattern.startswith(f"{name}@patch:")
                and pattern.partition("#")[2].partition("::")[0] == patch
            }
            if len(patched) == 1:
                return patched.pop()
        found = self.named.get(name, set())
        if len(found) > 1:
            raise ValueError(f"it has several versions of {name}, and none is for {wanted!r}")
        return next(iter(found), None)

    def ask(self, manifest: Mapping[str, Any]) -> None:
        for name, wanted, scope in _asked(manifest, _YARN):
            if (node := self.find(name, wanted)) is not None:
                self.graph.roots.append((node, scope))


def _name(pattern: str) -> str:
    """The name in `name@range`, where the name may start with an `@` too."""
    return pattern[: pattern.index("@", 1)] if "@" in pattern[1:] else pattern


def yarn(text: str, _: frozenset[Package], manifests: Manifests) -> Graph:
    if "__metadata:" in text:
        return _yarn_berry(blocks.parse(text), manifests)
    return _yarn_v1(text, manifests)


def rename_yarn_tags(text: str, packages: set[Package]) -> None:
    """Give the packages of a later `yarn.lock` their own names where OSV-SCALIBR doesn't.

    It takes the tag in `node-gyp@npm:latest` for another package's name, and lists `latest`. Only
    its `resolution` says for certain what an entry is."""
    if "__metadata:" not in text:
        return
    named: set[Package] = set()
    mistaken: set[Package] = set()
    for entry in re.split(r"\n(?=\S)", text):
        version = re.search(r'^  version: "?([^"\s]+)"?\s*$', entry, re.MULTILINE)
        resolution = re.search(r'^  resolution: "(.+)@npm:[^"]*"\s*$', entry, re.MULTILINE)
        if not version or not resolution:
            continue
        package = Package("npm", resolution[1], version[1])
        named.add(package)
        # OSV-SCALIBR reads the first of an entry's requirements.
        wanted = entry.partition(",")[0].partition("\n")[0].rstrip(":").strip('"')
        tag = wanted.partition("@npm:")[2]
        if tag and Package("npm", tag, version[1]) in packages and package not in packages:
            mistaken.add(Package("npm", tag, version[1]))
            packages.add(package)
    packages -= mistaken - named


def _yarn_v1(text: str, manifests: Manifests) -> Graph:
    lock = _Yarn()
    wanted: defaultdict[Hashable, list[tuple[str, str]]] = defaultdict(list)
    patterns: list[str] = []
    section = ""
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        indent, content = len(line) - len(line.lstrip(" ")), line.strip()
        if indent == 0:
            patterns = [p.strip().strip('"') for p in content.rstrip(":").split(", ")]
            section = ""
        elif indent == 2 and content.endswith(":"):
            section = content[:-1]
        elif indent == 2 and content.startswith("version "):
            version = content.removeprefix("version ").strip('"')
            _, _, alias = patterns[0].partition("@npm:")
            name = _name(alias) if alias else _name(patterns[0])
            lock.add(patterns, patterns[0], Package("npm", name, version))
        elif indent == 4 and section in ("dependencies", "optionalDependencies"):
            match = re.fullmatch(r'(?:"([^"]+)"|(\S+)) (?:"([^"]*)"|(.+))', content)
            if not match:
                raise ValueError(f"could not read the line {content!r}")
            wanted[patterns[0]].append((match[1] or match[2], match[3] or match[4] or ""))
    for node, children in wanted.items():
        for name, version in children:
            if (found := lock.find(name, version)) is not None:
                lock.graph.edges[node].add(found)

    manifest = manifests.json("package.json")
    if manifest is None:
        return lock.graph
    asking = [manifest]
    workspaces = manifest.get("workspaces") or []
    if isinstance(workspaces, dict):
        workspaces = workspaces.get("packages") or []
    for pattern in workspaces:
        for path in manifests.members(pattern, "package.json"):
            asking.append(manifests.json(path) or {})
    lock.local = {str(project.get("name")) for project in asking}
    for project in asking:
        lock.ask(project)
    return lock.graph


def _yarn_berry(document: dict[str, Any], manifests: Manifests) -> Graph:
    lock = _Yarn()
    resolutions = (manifests.json("package.json") or {}).get("resolutions") or {}
    lock.resolutions = {name: str(wanted) for name, wanted in resolutions.items()}
    if any(
        wanted.startswith("catalog:")
        for entry in document.values()
        for _package, wanted in _names(entry, "dependencies")
    ):
        settings = manifests.blocks(".yarnrc.yml") or {}
        lock.catalogs = {"": settings.get("catalog") or {}, **(settings.get("catalogs") or {})}
    projects: dict[str, dict[str, Any]] = {}
    entries = {key: entry for key, entry in document.items() if key != "__metadata"}
    for key, entry in entries.items():
        if "@workspace:" in entry["resolution"]:
            name, _, path = str(entry["resolution"]).partition("@workspace:")
            projects[path] = entry
            lock.add(key.split(", "), key, None)
            continue
        # `name@npm:1.0.0`, or `name@patch:name@npm%3A1.0.0#...`, whose version is its own line.
        name = _name(str(entry["resolution"]))
        lock.add(key.split(", "), key, Package("npm", name, str(entry.get("version") or "")))
    for key, entry in entries.items():
        for name, wanted in _names(entry, "dependencies"):
            if (found := lock.find(name, wanted)) is not None:
                lock.graph.edges[key].add(found)
    for path, entry in projects.items():
        # The lockfile merges a project's development dependencies with the rest.
        manifest = manifests.json(f"{path}/package.json")
        development = {n for n, _ in _names(manifest or {}, "devDependencies")}
        runtime = {n for n, _ in _names(manifest or {}, *_YARN)}
        for name, wanted in _names(entry, "dependencies"):
            if (found := lock.find(name, wanted)) is None:
                continue
            scope = None
            if name in runtime:
                scope = PRODUCTION
            elif name in development:
                scope = DEVELOPMENT
            lock.graph.roots.append((found, scope))
    return lock.graph


def pnpm(text: str, _: frozenset[Package], __: Manifests) -> Graph:
    """Versions 5 to 9. pnpm 11 and later put a document before the project's own, which holds pnpm
    itself, so what is only in that one isn't known to be either."""
    graph = Graph()
    for number, document in enumerate(blocks.documents(text)):
        _pnpm(graph, number, document)
    return graph


def _pnpm(graph: Graph, number: int, document: dict[str, Any]) -> None:
    old = str(document.get("lockfileVersion", "")).startswith("5")
    entries = document.get("snapshots") or document.get("packages") or {}

    def key(name: str, version: str) -> tuple[int, str] | None:
        """The entry for a dependency, whose version may be another package's whole key."""
        slash = "/" if old else "@"
        for found in (f"{name}@{version}", f"/{name}{slash}{version}", version, f"/{version}"):
            if found in entries:
                return number, found
        if version.startswith(("link:", "file:")):
            return None
        raise ValueError(f"{name} {version} isn't listed")

    for at, entry in entries.items():
        # A package's key holds its peers too, in brackets, or after an underscore in version 5.
        bare = at.lstrip("/").partition("(")[0]
        name, _slash, version = bare.rpartition("/" if old else "@")
        if old:
            version = version.partition("_")[0]
        graph.nodes[number, at] = Package("npm", name, version)
        for child, wanted in _names(entry or {}, "dependencies", "optionalDependencies"):
            if (found := key(child, wanted)) is not None:
                graph.edges[number, at].add(found)
    for project in (document.get("importers") or {".": document}).values():
        for name, wanted, scope in _pnpm_asked(project or {}):
            if (found := key(name, wanted)) is not None:
                graph.roots.append((found, scope))


def _pnpm_asked(project: Mapping[str, Any]) -> Iterator[tuple[str, str, Scope]]:
    for section, scope in _PNPM:
        for name, value in (project.get(section) or {}).items():
            yield name, str(value["version"] if isinstance(value, dict) else value), scope


def _without_trailing_commas(text: str) -> str:
    return re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m[1] or "", text)


def bun(text: str, _: frozenset[Package], __: Manifests) -> Graph:
    """Packages are kept by the path of names that leads to them, such as `a/@scope/b`."""
    document = _object(_without_trailing_commas(text))
    packages: dict[str, list[Any]] = document.get("packages") or {}
    workspaces: dict[str, dict[str, Any]] = document.get("workspaces") or {}
    graph = Graph()

    def find(at: str, name: str) -> str | None:
        parts = re.findall(r"@[^/]+/[^/]+|[^/]+", at)
        for end in range(len(parts), -1, -1):
            if (found := "/".join([*parts[:end], name])) in packages:
                return found
        return None

    for at, entry in packages.items():
        name, version = _name(entry[0]), entry[0][len(_name(entry[0])) + 1 :]
        if version.startswith("workspace:"):
            graph.nodes[at] = None
            continue
        graph.nodes[at] = Package("npm", name, version)
        details = next((part for part in entry if isinstance(part, dict)), {})
        for child, _wanted in _brings(details):
            if (found := find(at, child)) is not None:
                graph.edges[at].add(found)
    for path, project in workspaces.items():
        at = str(project.get("name") or "") if path else ""
        for name, _wanted, scope in _asked(project):
            if (found := find(at, name)) is not None:
                graph.roots.append((found, scope))
    return graph
