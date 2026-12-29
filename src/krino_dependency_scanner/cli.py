"""The command the image runs."""

import argparse
import re
from collections import defaultdict
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from krino_dependency_scanner import log, sbom, scalibr
from krino_dependency_scanner.find import MANIFESTS, Found, find
from krino_dependency_scanner.javascript import rename_yarn_tags
from krino_dependency_scanner.manifests import Manifests
from krino_dependency_scanner.model import Lockfile, ScanError
from krino_dependency_scanner.readers import relate

_CONFLICT = re.compile(rb"^<{7} .*^>{7} ", re.MULTILINE | re.DOTALL)
SHOWN = 10
"""The most names one warning lists."""


def _some(names: list[str]) -> str:
    more = len(names) - SHOWN
    return ", ".join(names[:SHOWN]) + (f" and {more} more" if more > 0 else "")


def _check(path: str, content: bytes) -> None:
    """Refuse a broken file that OSV-SCALIBR would read as one with few packages or none."""
    if _CONFLICT.search(content):
        raise ScanError("it has unresolved merge conflicts", path)
    # An empty requirements file is valid, and needs nothing. No tool writes another lockfile empty.
    requirements = fnmatchcase(PurePosixPath(path).name, "*requirements*.txt")
    if not content.strip() and not requirements:
        raise ScanError("it is empty", path)


def _read(root: Path, found: Found) -> tuple[list[Lockfile], list[ScanError]]:
    lockfiles: list[Lockfile] = []
    problems: list[ScanError] = []
    good = dict(found.scalibr)
    for path in found.paths:
        try:
            content = (root / path).read_bytes()
            _check(path, content)
            if path in found.graphs:
                packages = found.graphs[path](content.decode("utf-8-sig"))
                lockfiles.append(Lockfile(path, packages))
        except ScanError as error:
            problems.append(error)
            good.pop(path, None)
        except (OSError, ValueError, RecursionError) as error:
            problems.append(ScanError(f"could not be read: {error}", path))
            good.pop(path, None)
    read, failed = scalibr.read(root, good)
    for lockfile in read:
        if PurePosixPath(lockfile.path).name == "yarn.lock":
            text = (root / lockfile.path).read_text("utf-8-sig", errors="replace")
            rename_yarn_tags(text, lockfile.packages)
    return sorted([*lockfiles, *read], key=lambda f: f.path), [*problems, *failed]


def _relate(root: Path, lockfiles: list[Lockfile]) -> None:
    """Work out how each lockfile's packages relate. What can't be is left out of its SBOM, which
    still lists every package."""
    for lockfile in lockfiles:
        try:
            text = (root / lockfile.path).read_bytes().decode("utf-8-sig")
            relate(lockfile, text, Manifests(root, lockfile.path))
        except (ArithmeticError, AttributeError, LookupError, OSError, RecursionError) as error:
            _unrelated(lockfile, f"{type(error).__name__}")
        except (TypeError, ValueError) as error:
            _unrelated(lockfile, str(error))


def _unrelated(lockfile: Lockfile, reason: str) -> None:
    log.warning(
        f"could not tell direct and development dependencies apart: {reason}", lockfile.path
    )


def _warn(found: Found, lockfiles: list[Lockfile]) -> None:
    for path in found.links:
        log.warning("it is a symbolic link, so it was not read", path)
    for lockfile in lockfiles:
        if lockfile.unpinned:
            names = _some(sorted(lockfile.unpinned))
            log.warning(f"left out, with no exact version: {names}", lockfile.path)
    unlocked: defaultdict[str, list[str]] = defaultdict(list)
    for path in found.unlocked:
        unlocked[PurePosixPath(path).name].append(path)
    for name, paths in unlocked.items():
        wanted = " or ".join(MANIFESTS[name])
        log.warning(f"not read, with no lockfile ({wanted}): {_some(paths)}")


def scan(root: Path, output: Path) -> int:
    """Write the SBOMs for `root` to `output`, or none at all if any lockfile can't be read."""
    if not root.is_dir():
        raise ScanError("it isn't a directory", str(root))
    found = find(root)
    lockfiles, problems = _read(root, found)
    _warn(found, lockfiles)
    if problems:
        for problem in problems:
            log.error(problem.message, problem.path)
        log.error("No SBOMs were written, since an incomplete one would make findings look fixed")
        return 1
    _relate(root, lockfiles)
    written = sbom.write(output, lockfiles)
    for lockfile in lockfiles:
        log.info(f"{lockfile.path}: {len(lockfile.packages)} packages")
    if not lockfiles:
        log.warning("No lockfiles were found, so the SBOM is empty")
    log.info(f"Wrote {len(written)} SBOMs to {output}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="krino-dependency-scanner",
        description="Write a CycloneDX SBOM for each lockfile in a repository.",
    )
    parser.add_argument("root", nargs="?", default=".", type=Path, help="the repository")
    parser.add_argument(
        "--output", default="krino-sboms", type=Path, help="the directory to write SBOMs to"
    )
    arguments = parser.parse_args()
    try:
        return scan(arguments.root.resolve(), arguments.output)
    except ScanError as error:
        log.error(error.message, error.path)
        return 1
