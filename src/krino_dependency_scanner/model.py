"""What the readers give and the SBOM writer takes."""

from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import quote

type Scope = Literal["production", "development"]
PRODUCTION: Scope = "production"
DEVELOPMENT: Scope = "development"


class ScanError(Exception):
    """The scan can't be trusted to be complete, so no SBOM may be written."""

    def __init__(self, message: str, path: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.path = path


@dataclass(frozen=True, order=True)
class Package:
    """One version of a package. `name` is as its ecosystem writes it, with a Maven group before a
    colon."""

    type: str
    """The purl type, such as `npm`."""
    name: str
    version: str

    @property
    def purl(self) -> str:
        """Built here rather than taken from OSV-SCALIBR, which lowercases Go module paths. OSV.dev
        matches those by case, so a lowercased one hides its vulnerabilities."""
        name = self.name.replace(":", "/", 1) if self.type == "maven" else self.name
        version = self.version
        if self.type == "golang" and not version.startswith("v"):
            version = f"v{version}"
        path = "/".join(quote(part, safe="") for part in name.split("/"))
        return f"pkg:{self.type}/{path}@{quote(version, safe='+')}"


@dataclass
class Lockfile:
    """A lockfile and what it lists."""

    path: str
    """Its path in the repository, with forward slashes."""
    packages: set[Package] = field(default_factory=set)
    unpinned: set[str] = field(default_factory=set)
    """Requirements that name no exact version, which the SBOM leaves out."""
    direct: set[Package] = field(default_factory=set)
    """What the project asks for itself. Empty when that isn't known."""
    transitive: set[Package] = field(default_factory=set)
    """What only other packages bring in. A package in neither isn't known to be either."""
    edges: dict[Package, set[Package]] = field(default_factory=dict)
    """What each package brings in, as far as the lockfile says."""
    scopes: dict[Package, Scope] = field(default_factory=dict)
    """Whether each package is used in production or only in development, where that is known."""
    licences: dict[Package, tuple[str, ...]] = field(default_factory=dict)
    """The licences the lockfile gives each package, as it writes them."""
