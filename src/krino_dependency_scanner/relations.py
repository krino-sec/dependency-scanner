"""How a lockfile's packages relate to the project: direct or transitive, and production or
development.

A reader gives a `Graph` of what its lockfile says, and `resolve` works out the rest. Anything the
lockfile doesn't settle is left unknown, since a package wrongly called development only would be
put off by the people who should fix it.
"""

from collections import defaultdict
from collections.abc import Hashable, Iterable
from dataclasses import dataclass, field

from krino_dependency_scanner.model import DEVELOPMENT, PRODUCTION, Lockfile, Package, Scope

DEVELOPMENT_GROUPS = frozenset(
    {"dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "typing"}
    | {"types", "doc", "docs", "documentation", "format", "formatting"}
)
"""Dependency groups whose names say they are for development. Any other could be deployed."""


def group_scope(group: str) -> Scope | None:
    return DEVELOPMENT if group.lower() in DEVELOPMENT_GROUPS else None


@dataclass
class Graph:
    """What a lockfile says. A node is anything a reader can tell apart, such as a path."""

    nodes: dict[Hashable, Package | None] = field(default_factory=dict)
    """The package at each node, or None for a local project, which its own dependencies replace."""
    edges: defaultdict[Hashable, set[Hashable]] = field(default_factory=lambda: defaultdict(set))
    roots: list[tuple[Hashable, Scope | None]] = field(default_factory=list)
    """What the project asks for itself, each with the scope it asks for it in, if known."""
    scopes: defaultdict[Package, set[Scope | None]] = field(
        default_factory=lambda: defaultdict(set)
    )
    """The scopes the lockfile states, which are taken over any worked out from the roots."""
    transitive: set[Package] = field(default_factory=set)
    """Packages the lockfile states aren't direct, with or without what brings them in."""
    licences: dict[Package, tuple[str, ...]] = field(default_factory=dict)
    states_scopes: bool = False
    """Whether `scopes` is all there is to know, so nothing is worked out from the roots."""


def _scope(scopes: Iterable[Scope | None]) -> Scope | None:
    """Production wins, then not knowing, since what isn't known could be production."""
    found = set(scopes)
    if PRODUCTION in found:
        return PRODUCTION
    return DEVELOPMENT if found == {DEVELOPMENT} else None


def _packages(graph: Graph, starts: Iterable[Hashable]) -> set[Package]:
    """The packages at `starts`, seeing through local projects to what they ask for."""
    found: set[Package] = set()
    seen: set[Hashable] = set()
    pending = list(starts)
    while pending:
        node = pending.pop()
        if node in seen or node not in graph.nodes:
            continue
        seen.add(node)
        package = graph.nodes[node]
        if package is None:
            pending.extend(graph.edges.get(node, ()))
        else:
            found.add(package)
    return found


def _reached(graph: Graph, starts: Iterable[Hashable]) -> set[Package]:
    seen: set[Hashable] = set()
    pending = list(starts)
    while pending:
        node = pending.pop()
        if node not in seen and node in graph.nodes:
            seen.add(node)
            pending.extend(graph.edges.get(node, ()))
    return {p for node in seen if (p := graph.nodes[node]) is not None}


def resolve(graph: Graph, lockfile: Lockfile) -> None:
    """Record on `lockfile` what `graph` settles about the packages it lists."""
    listed = lockfile.packages
    direct = _packages(graph, (node for node, _ in graph.roots)) & listed
    if direct:
        lockfile.direct = direct
        reached = _reached(graph, (node for node, _ in graph.roots)) & listed
        lockfile.transitive = (reached | (graph.transitive & listed)) - direct
    for node, package in graph.nodes.items():
        if package in listed:
            children = (_packages(graph, graph.edges.get(node, ())) & listed) - {package}
            if children:
                lockfile.edges.setdefault(package, set()).update(children)

    scopes: defaultdict[Package, set[Scope | None]] = defaultdict(set)
    if not graph.states_scopes:
        for scope in (PRODUCTION, DEVELOPMENT, None):
            for package in _reached(graph, (n for n, s in graph.roots if s == scope)):
                scopes[package].add(scope)
    scopes.update(graph.scopes)
    lockfile.scopes = {
        package: scope for package in listed if (scope := _scope(scopes.get(package, ())))
    }
    lockfile.licences = {p: names for p, names in graph.licences.items() if p in listed and names}
