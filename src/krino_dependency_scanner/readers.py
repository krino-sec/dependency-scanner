"""What the lockfiles of other ecosystems say of how packages relate."""

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Callable, Hashable, Mapping
from typing import Any

from krino_dependency_scanner import blocks, graphs, javascript, python
from krino_dependency_scanner.manifests import Manifests
from krino_dependency_scanner.model import DEVELOPMENT, PRODUCTION, Lockfile, Package, Scope
from krino_dependency_scanner.relations import Graph, resolve

_CARGO: tuple[tuple[str, Scope], ...] = (
    ("dev-dependencies", DEVELOPMENT),
    ("dev_dependencies", DEVELOPMENT),
    ("dependencies", PRODUCTION),
    ("build-dependencies", PRODUCTION),
    ("build_dependencies", PRODUCTION),
)
_COMPOSER: tuple[tuple[str, str, Scope], ...] = (
    ("packages", "require", PRODUCTION),
    ("packages-dev", "require-dev", DEVELOPMENT),
)
_BUILT = frozenset({"node_modules", "target", "vendor", ".git"})


def go(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """`go.mod` marks what the module doesn't import itself, but not what brings it in."""
    graph = Graph()
    replaced: dict[str, str] = {}
    required: dict[str, bool] = {}
    block = ""
    for line in text.splitlines():
        code, _slashes, comment = line.partition("//")
        words = code.split()
        if not words:
            continue
        if words[0] == ")":
            block = ""
            continue
        if not block and words[-1] == "(":
            block = words[0]
            continue
        verb, words = (block, words) if block else (words[0], words[1:])
        if verb == "require" and words:
            required[words[0].strip('"')] = "indirect" in comment.replace(";", " ").split()
        elif verb == "replace" and "=>" in words:
            to = words[words.index("=>") + 1].strip('"')
            replaced[words[0].strip('"')] = to
    by_name: defaultdict[str, set[Package]] = defaultdict(set)
    for package in listed:
        by_name[package.name].add(package)
        graph.nodes[package] = package
    direct = {replaced.get(name, name) for name, indirect in required.items() if not indirect}
    for name, packages in by_name.items():
        if name in direct:
            graph.roots.extend((package, None) for package in packages)
        else:
            # Before Go 1.17 some are only in `go.sum`, which holds nothing the module asks for.
            graph.transitive.update(packages)
    return graph


def cargo(text: str, _: frozenset[Package], manifests: Manifests) -> Graph:
    """Packages with no source are the workspace's own. What they need for development is only
    told apart in their manifests."""
    graph = Graph()
    entries = tomllib.loads(text).get("package") or []
    by_name: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        by_name[entry["name"]].append(entry)
        local = "source" not in entry
        package = Package("cargo", entry["name"], entry["version"])
        graph.nodes[entry["name"], entry["version"]] = None if local else package

    def find(wanted: str) -> list[tuple[str, str]]:
        name, _, rest = wanted.partition(" ")
        version = rest.partition(" ")[0]
        found = [(e["name"], e["version"]) for e in by_name[name]]
        return [f for f in found if not version or f[1] == version]

    scopes = _cargo_scopes({e["name"] for e in entries if "source" not in e}, manifests)
    for entry in entries:
        node = (entry["name"], entry["version"])
        for wanted in entry.get("dependencies") or ():
            children = find(wanted)
            if "source" not in entry:
                known = scopes.get(entry["name"], {})
                scope = known.get(wanted.partition(" ")[0])
                graph.roots.extend((child, scope) for child in children)
                # A local project's own dependencies are asked for already, each in its scope.
                continue
            graph.edges[node].update(children)
    return graph


def _cargo_scopes(names: set[str], manifests: Manifests) -> dict[str, dict[str, Scope]]:
    """The scope each workspace package asks for each dependency in, by both names."""
    found: dict[str, dict[str, Scope]] = {}
    shared = (manifests.toml("Cargo.toml") or {}).get("workspace", {}).get("dependencies") or {}
    for path in manifests.below("Cargo.toml", _BUILT):
        manifest = manifests.toml(path) or {}
        name = (manifest.get("package") or {}).get("name")
        if name not in names:
            continue
        scopes = found.setdefault(name, {})
        for part in (manifest, *(manifest.get("target") or {}).values()):
            for section, scope in _CARGO:
                for alias, details in (part.get(section) or {}).items():
                    table = details if isinstance(details, dict) else {}
                    if table.get("workspace"):
                        table = shared.get(alias)
                        table = table if isinstance(table, dict) else {}
                    real = table.get("package") or alias
                    if scope == PRODUCTION or real not in scopes:
                        scopes[real] = scope
    return found


def composer(text: str, _: frozenset[Package], manifests: Manifests) -> Graph:
    document = json.loads(text)
    graph = Graph(states_scopes=True)
    provides: defaultdict[str, set[str]] = defaultdict(set)
    needs: dict[str, dict[str, str]] = {}
    for section, _asked, scope in _COMPOSER:
        for entry in document.get(section) or ():
            name = entry["name"].lower()
            package = Package("composer", entry["name"], str(entry["version"]))
            graph.nodes[name] = package
            graph.scopes[package].add(scope)
            needs[name] = entry.get("require") or {}
            provides[name].add(name)
            for other in [*(entry.get("replace") or {}), *(entry.get("provide") or {})]:
                provides[other.lower()].add(name)
            licences = entry.get("license") or ()
            licences = [licences] if isinstance(licences, str) else licences
            graph.licences[package] = tuple(x for x in licences if isinstance(x, str) and x)

    def find(name: str) -> set[str]:
        # A package itself comes before any other that stands in for it.
        return {name.lower()} if name.lower() in graph.nodes else provides[name.lower()]

    for name, wanted in needs.items():
        for child in wanted:
            graph.edges[name].update(find(child))
    manifest = manifests.json("composer.json") or {}
    for _section, asked, scope in _COMPOSER:
        for name in manifest.get(asked) or {}:
            graph.roots.extend((node, scope) for node in find(name))
    return graph


def _tree(
    text: str, listed: frozenset[Package], entry: re.Pattern[str], sections: Mapping[str, bool]
) -> Graph:
    """Bundler's and CocoaPods' lists, where each package's needs are indented under it.
    `sections` says which hold packages, and whether they are local."""
    graph = Graph()
    by_name: defaultdict[str, set[Package]] = defaultdict(set)
    for package in listed:
        by_name[package.name].add(package)
    wanted: list[tuple[str, str]] = []
    section = current = ""
    asked: list[str] = []
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip().rstrip(":")
            continue
        match = entry.match(line)
        if not match:
            continue
        name = match["name"]
        if section == "DEPENDENCIES":
            asked.append(name)
        elif section in sections:
            if match["child"]:
                wanted.append((current, name))
                continue
            current = name
            local = sections[section]
            graph.nodes[name] = None
            for package in () if local else by_name[name]:
                graph.nodes[package] = package
                graph.edges[name].add(package)
    for parent, child in wanted:
        parents: set[Hashable] = {n for n in graph.edges.get(parent, ()) if n in by_name[parent]}
        for node in parents or {parent}:
            graph.edges[node].add(child)
    graph.roots = [(name, None) for name in asked]
    return graph


_GEM = re.compile(r"^(?: {4}|(?P<child> {6})| {2})(?P<name>[^\s!(]+)!?(?: \(.*\))?!?$")
_POD = re.compile(r'^(?: {2}|(?P<child> {4}))- "?(?P<name>[^\s"(]+)[^:]*:?$')


def bundler(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """Groups are only in the Gemfile, which is Ruby code."""
    return _tree(text, listed, _GEM, {"GEM": False, "GIT": False, "PATH": True})


def cocoapods(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    return _tree(text, listed, _POD, {"PODS": False})


def nuget(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    graph = Graph()
    by_name = {(p.name.lower(), p.version): p for p in listed}
    for framework, packages in (json.loads(text).get("dependencies") or {}).items():
        for name, entry in packages.items():
            at = (framework, name.lower())
            graph.nodes[at] = by_name.get((name.lower(), str(entry.get("resolved") or "")))
            for child in entry.get("dependencies") or {}:
                graph.edges[at].add((framework, child.lower()))
            if entry.get("type") == "Direct":
                graph.roots.append((at, None))
    return graph


def pub(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """A direct development dependency may be used in production through another, which `pub`
    doesn't say, so only one asked for in production has a scope."""
    graph = Graph()
    by_name = {p.name: p for p in listed}
    for name, entry in (blocks.parse(text).get("packages") or {}).items():
        if (package := by_name.get(name)) is None:
            continue
        graph.nodes[name] = package
        kind = str(entry.get("dependency") or "")
        if kind.startswith("direct"):
            graph.roots.append((name, PRODUCTION if kind == "direct main" else None))
        elif kind == "transitive":
            graph.transitive.add(package)
    return graph


def configuration_scope(name: str) -> Scope | None:
    """Whether a Gradle configuration is for production, by the names Gradle and Android give
    their own. A build can name one anything, so any other isn't known."""
    if re.match(r"(test|androidTest|unitTest|integrationTest)(?![a-z])", name) or re.search(
        r"(UnitTest|AndroidTest|TestFixtures)(?![a-z])", name
    ):
        return DEVELOPMENT
    standard = r"([a-z]\w*(Runtime|Compile)Classpath|(runtime|compile)Classpath|default)"
    if re.fullmatch(standard, name) or name in ("api", "implementation", "runtimeOnly"):
        return PRODUCTION
    return None


def gradle_lockfile(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """It lists each configuration a package is in, but not how they relate."""
    graph = Graph(states_scopes=True)
    by_name = {f"{p.name}:{p.version}": p for p in listed}
    for line in text.splitlines():
        name, _equals, configurations = line.strip().partition("=")
        if name in by_name:
            graph.scopes[by_name[name]].update(map(configuration_scope, configurations.split(",")))
    return graph


def gradle_graph(text: str, _: frozenset[Package], __: Manifests) -> Graph:
    graph = Graph()
    configuration = ""
    parents: list[Hashable] = []
    for number, line in enumerate(text.splitlines()):
        if not (branch := graphs.BRANCH.match(line)):
            if line.strip() and not line.startswith(" "):
                configuration = line.split(" ", 1)[0]
            continue
        node = branch["node"].rstrip()
        depth = (len(line) - len(branch["node"])) // 5 - 1
        del parents[depth:]
        package = graphs.gradle_node(node)
        # A constraint only settles a version, and `(n)` is never resolved.
        at: Hashable = package or number
        parents.append(at)
        if node.endswith((" (c)", " (n)")):
            continue
        graph.nodes[at] = package
        if depth:
            graph.edges[parents[depth - 1]].add(at)
        else:
            graph.roots.append((at, configuration_scope(configuration)))
    return graph


def nebula(text: str, _: frozenset[Package], __: Manifests) -> Graph:
    graph = Graph(states_scopes=True)
    document = json.loads(text)
    for key, value in document.items():
        old = ":" in key
        configuration = "" if old else key
        for name, entry in ({key: value} if old else value).items():
            at = (configuration, name)
            project = entry.get("project") is True
            package = None if project else Package("maven", name, entry["locked"])
            graph.nodes[at] = package
            if package:
                graph.scopes[package].add(configuration_scope(configuration))
            parents = [*(entry.get("transitive") or ()), *(entry.get("firstLevelTransitive") or ())]
            for parent in parents:
                graph.edges[configuration, parent].add(at)
            if not parents or "requested" in entry:
                graph.roots.append((at, None))
            elif package:
                graph.transitive.add(package)
    return graph


def maven(text: str, _: frozenset[Package], __: Manifests) -> Graph:
    graph = Graph(states_scopes=True)
    root = json.loads(text)
    pending: list[tuple[Hashable, Mapping[str, Any]]] = [(None, c) for c in _children(root)]
    while pending:
        parent, node = pending.pop()
        name = f"{node['groupId']}:{node['artifactId']}"
        package = Package("maven", name, node["version"])
        graph.nodes[package] = package
        scope = str(node.get("scope") or "")
        if scope:
            graph.scopes[package].add(DEVELOPMENT if scope == "test" else PRODUCTION)
        if parent is None:
            graph.roots.append((package, None))
        else:
            graph.edges[parent].add(package)
        pending.extend((package, child) for child in _children(node))
    return graph


def _children(node: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return node.get("children") or []


READERS: dict[str, Callable[[str, frozenset[Package], Manifests], Graph]] = {
    "package-lock.json": javascript.npm,
    "npm-shrinkwrap.json": javascript.npm,
    "yarn.lock": javascript.yarn,
    "pnpm-lock.yaml": javascript.pnpm,
    "bun.lock": javascript.bun,
    "uv.lock": python.uv,
    "poetry.lock": python.poetry,
    "pdm.lock": python.pdm,
    "Pipfile.lock": python.pipfile,
    "pipdeptree.json": python.pipdeptree,
    "pipenv.graph.json": python.pipenv_graph,
    "go.mod": go,
    "Cargo.lock": cargo,
    "composer.lock": composer,
    "Gemfile.lock": bundler,
    "gems.locked": bundler,
    "Podfile.lock": cocoapods,
    "packages.lock.json": nuget,
    "pubspec.lock": pub,
    "gradle.lockfile": gradle_lockfile,
    "gradle.graph.txt": gradle_graph,
    "dependencies.lock": nebula,
    "maven.graph.json": maven,
}
"""The reader for each lockfile that says how its packages relate. Swift's, Conan's, `pylock.toml`
and a Gradle build script's don't."""


def relate(lockfile: Lockfile, text: str, manifests: Manifests) -> None:
    """Record how the lockfile's packages relate, where it says. Raises if it can't be read."""
    name = lockfile.path.rpartition("/")[2]
    reader = READERS.get(name)
    if reader is None and name.endswith(".txt"):
        reader = python.requirements
    if reader is not None and lockfile.packages:
        resolve(reader(text, frozenset(lockfile.packages), manifests), lockfile)
