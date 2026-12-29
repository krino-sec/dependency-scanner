"""What Python lockfiles say of how packages relate."""

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from krino_dependency_scanner.manifests import Manifests
from krino_dependency_scanner.model import DEVELOPMENT, PRODUCTION, Package, Scope
from krino_dependency_scanner.relations import Graph, group_scope

type Wanted = tuple[str, frozenset[str]]
"""A package's name, and the extras asked for with it."""
type Asked = list[tuple[str, frozenset[str], Scope | None]]

_PIPENV: tuple[tuple[str, str, Scope], ...] = (
    ("default", "packages", PRODUCTION),
    ("develop", "dev-packages", DEVELOPMENT),
)

_REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?")


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement(text: str) -> Wanted:
    match = _REQUIREMENT.match(text)
    if not match:
        raise ValueError(f"could not read the requirement {text!r}")
    extras = frozenset(_normal(e) for e in (match[2] or "").split(",") if e.strip())
    return _normal(match[1]), extras


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


@dataclass
class _Locked:
    package: Package | None
    needs: list[Wanted] = field(default_factory=list)
    extras: dict[str, list[Wanted]] = field(default_factory=dict)


class _Lock:
    """Locked versions by name. A name with several versions leads to all of them, since which one
    is used can depend on the platform. Each extra is a node of its own, so what it needs is only
    counted where something asks for it."""

    def __init__(self, listed: Iterable[Package]) -> None:
        self.graph = Graph()
        self.locked: defaultdict[str, list[_Locked]] = defaultdict(list)
        self.listed = {(_normal(p.name), p.version): p for p in listed}

    def add(self, name: str, version: str, *, project: bool = False) -> _Locked:
        package = self.listed.get((_normal(name), version)) or Package("pypi", name, version)
        entry = _Locked(None if project else package)
        self.locked[_normal(name)].append(entry)
        return entry

    def _nodes(self, name: str, extras: frozenset[str]) -> Iterable[tuple[str, int, str]]:
        for index, entry in enumerate(self.locked.get(name, ())):
            yield name, index, ""
            yield from ((name, index, extra) for extra in extras & entry.extras.keys())

    def build(self, asked: Asked) -> Graph:
        for name, entries in self.locked.items():
            for index, entry in enumerate(entries):
                for extra, needs in {"": entry.needs, **entry.extras}.items():
                    node = (name, index, extra)
                    self.graph.nodes[node] = entry.package
                    for child, extras in needs:
                        self.graph.edges[node].update(self._nodes(child, extras))
        for name, extras, scope in asked:
            self.graph.roots.extend((n, scope) for n in self._nodes(name, extras))
        return self.graph


def _pyproject(manifest: Mapping[str, Any]) -> Asked:
    """What a `pyproject.toml` asks for, in its standard fields and in Poetry's and PDM's."""
    asked: Asked = []
    project = manifest.get("project") or {}
    for text in project.get("dependencies") or ():
        asked.append((*_requirement(text), PRODUCTION))
    for texts in (project.get("optional-dependencies") or {}).values():
        asked.extend((*_requirement(text), PRODUCTION) for text in texts)
    tool = manifest.get("tool") or {}
    groups = [manifest.get("dependency-groups"), (tool.get("pdm") or {}).get("dev-dependencies")]
    for group, texts in ((g, t) for found in groups for g, t in (found or {}).items()):
        # Any other entry includes another group, which is read as itself.
        asked.extend((*_requirement(t), group_scope(group)) for t in texts if isinstance(t, str))
    poetry = tool.get("poetry") or {}
    asked.extend(_poetry_asked(poetry.get("dependencies"), PRODUCTION))
    asked.extend(_poetry_asked(poetry.get("dev-dependencies"), DEVELOPMENT))
    for group, details in (poetry.get("group") or {}).items():
        scope = PRODUCTION if group == "main" else group_scope(group)
        asked.extend(_poetry_asked(details.get("dependencies"), scope))
    return asked


def _poetry_asked(dependencies: Mapping[str, Any] | None, scope: Scope | None) -> Asked:
    return [
        (name, extras, scope)
        for name, extras, _ in _poetry_needs(dependencies or {})
        if name != "python"
    ]


def _poetry_needs(dependencies: Mapping[str, Any]) -> list[tuple[str, frozenset[str], bool]]:
    """Each dependency in Poetry's own form, with whether it is optional."""
    found = []
    for name, constraints in dependencies.items():
        for constraint in _list(constraints):
            table = constraint if isinstance(constraint, dict) else {}
            extras = frozenset(_normal(e) for e in table.get("extras") or ())
            found.append((_normal(name), extras, bool(table.get("optional"))))
    return found


def uv(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    document = tomllib.loads(text)
    lock = _Lock(listed)
    members = {_normal(n) for n in (document.get("manifest") or {}).get("members") or ()}
    asked: Asked = []

    def needs(entries: Iterable[Mapping[str, Any]]) -> list[Wanted]:
        return [
            (_normal(e["name"]), frozenset(_normal(x) for x in e.get("extra") or ()))
            for e in entries
        ]

    for package in document.get("package") or ():
        name, source = package["name"], package.get("source") or {}
        local = source.get("virtual") or source.get("editable") or source.get("directory")
        entry = lock.add(name, str(package.get("version") or ""), project=bool(local))
        entry.needs = needs(package.get("dependencies") or ())
        optional = (package.get("optional-dependencies") or {}).items()
        entry.extras = {_normal(extra): needs(entries) for extra, entries in optional}
        if _normal(name) in members or (not members and local == "."):
            asked.extend((*w, PRODUCTION) for w in entry.needs)
            asked.extend((*w, PRODUCTION) for wanted in entry.extras.values() for w in wanted)
            for group, entries in (package.get("dev-dependencies") or {}).items():
                asked.extend((*w, group_scope(group)) for w in needs(entries))
    for group, entries in ((document.get("manifest") or {}).get("dependency-groups") or {}).items():
        asked.extend((*w, group_scope(group)) for w in needs(entries))
    return lock.build(asked)


def poetry(text: str, listed: frozenset[Package], manifests: Manifests) -> Graph:
    """Poetry says which groups use a package, except in versions 1.5 to 1.8."""
    lock = _Lock(listed)
    stated = True
    for package in tomllib.loads(text).get("package") or ():
        entry = lock.add(package["name"], str(package["version"]))
        needed = _poetry_needs(package.get("dependencies") or {})
        entry.needs = [(name, extras) for name, extras, optional in needed if not optional]
        optional = (package.get("extras") or {}).items()
        entry.extras = {_normal(extra): [_requirement(t) for t in ts] for extra, ts in optional}
        groups = package.get("groups") or _list(package.get("category") or [])
        stated = stated and bool(groups)
        if entry.package:
            lock.graph.scopes[entry.package].update(
                PRODUCTION if group == "main" else group_scope(group) for group in groups
            )
    lock.graph.states_scopes = stated
    if not stated:
        lock.graph.scopes.clear()
    return lock.build(_pyproject(manifests.toml("pyproject.toml") or {}))


def pdm(text: str, listed: frozenset[Package], manifests: Manifests) -> Graph:
    lock = _Lock(listed)
    stated = True
    entries: dict[tuple[str, str], _Locked] = {}
    for package in tomllib.loads(text).get("package") or ():
        name, version = package["name"], str(package.get("version") or "")
        if (name, version) not in entries:
            entries[name, version] = lock.add(name, version)
        entry = entries[name, version]
        needs = [_requirement(t) for t in package.get("dependencies") or ()]
        # A package locked with extras has an entry for them, beside its own.
        extras = [_normal(e) for e in package.get("extras") or ()]
        for extra in extras:
            entry.extras[extra] = needs
        if not extras:
            entry.needs = needs
        groups = package.get("groups") or ()
        stated = stated and bool(groups)
        if entry.package:
            lock.graph.scopes[entry.package].update(
                PRODUCTION if group == "default" else group_scope(group) for group in groups
            )
    lock.graph.states_scopes = stated
    if not stated:
        lock.graph.scopes.clear()
    return lock.build(_pyproject(manifests.toml("pyproject.toml") or {}))


def pipfile(text: str, listed: frozenset[Package], manifests: Manifests) -> Graph:
    """`Pipfile.lock` doesn't say what brings a package in, only that nobody asked for it."""
    document = json.loads(text)
    lock = _Lock(listed)
    lock.graph.states_scopes = True
    for section, _asked, scope in _PIPENV:
        for name, details in (document.get(section) or {}).items():
            version = str(details.get("version") or "").removeprefix("==")
            if package := lock.add(name, version).package:
                lock.graph.scopes[package].add(scope)
    graph = lock.build(_pipfile_asked(manifests))
    if graph.roots:
        graph.transitive = {p for p in graph.nodes.values() if p}
    return graph


def _pipfile_asked(manifests: Manifests) -> Asked:
    manifest = manifests.toml("Pipfile") or {}
    return [
        (_normal(name), frozenset(), scope)
        for _section, asked, scope in _PIPENV
        for name in manifest.get(asked) or {}
    ]


def _installed(text: str, listed: frozenset[Package]) -> _Lock:
    lock = _Lock(listed)
    entries: dict[tuple[str, str], _Locked] = {}

    def add(item: Mapping[str, Any]) -> Wanted:
        details = item.get("package", item)
        name = _normal(details.get("package_name") or details["key"])
        key = (name, str(details["installed_version"]))
        if key not in entries:
            entries[key] = lock.add(*key)
        entries[key].needs += [add(child) for child in item.get("dependencies") or ()]
        return name, frozenset()

    for item in json.loads(text):
        add(item)
    return lock


def pipdeptree(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """It lists everything installed, and can't say which the project asked for."""
    return _installed(text, listed).build([])


def pipenv_graph(text: str, listed: frozenset[Package], manifests: Manifests) -> Graph:
    return _installed(text, listed).build(_pipfile_asked(manifests))


def requirements(text: str, listed: frozenset[Package], _: Manifests) -> Graph:
    """The `via` comments that pip-compile and uv write. Any other requirements file says
    nothing."""
    lock = _Lock(listed)
    asked: Asked = []
    current: str | None = None
    via: defaultdict[str, list[str]] = defaultdict(list)
    inside = False
    for line in text.splitlines():
        content = line.strip()
        if content and not content.startswith(("#", "-")):
            match = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?==([^\s;\\]+)", content)
            current, inside = None, False
            if match:
                current = _normal(match[1])
                lock.add(current, match[2])
            content = content.partition(" # ")[2] and f"# {content.partition(' # ')[2]}"
        if current is None or not content.startswith("#"):
            continue
        note = content.lstrip("# ").strip()
        if note == "via" or note.startswith("via "):
            inside, note = True, note.removeprefix("via").strip()
        if inside and note:
            via[current].extend(part.strip() for part in note.split(", "))
    for name, reasons in via.items():
        for reason in reasons:
            if reason.startswith("-c "):
                continue
            if reason.startswith("-r ") or reason.endswith((".toml)", ".py)", ".cfg)")):
                asked.append((name, frozenset(), None))
            else:
                for entry in lock.locked.get(_requirement(reason)[0], ()):
                    entry.needs.append((name, frozenset()))
    return lock.build(asked)
