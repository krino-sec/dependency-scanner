"""Read the manifests beside a lockfile, for the formats whose lockfiles don't say what the project
asks for itself."""

import json
import os
import tomllib
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import Any

from krino_dependency_scanner import blocks


class Manifests:
    """Files near a lockfile. None is followed out of the repository or through a link."""

    def __init__(self, root: Path, lockfile: str) -> None:
        self.root = root
        self.directory = root / PurePosixPath(lockfile).parent

    def _text(self, path: Path) -> str | None:
        real = path.resolve()
        if path.is_symlink() or not real.is_relative_to(self.root.resolve()) or not real.is_file():
            return None
        return real.read_text("utf-8-sig")

    def json(self, name: str) -> dict[str, Any] | None:
        text = self._text(self.directory / name)
        value = json.loads(text) if text is not None else None
        return value if isinstance(value, dict) else None

    def toml(self, name: str) -> dict[str, Any] | None:
        text = self._text(self.directory / name)
        return tomllib.loads(text) if text is not None else None

    def blocks(self, name: str) -> dict[str, Any] | None:
        text = self._text(self.directory / name)
        return blocks.parse(text) if text is not None else None

    def members(self, pattern: str, name: str) -> list[str]:
        """The `name` files in the directories a workspace pattern matches, by relative path."""
        parts = PurePosixPath(pattern).parts
        if pattern.startswith(("/", "!")) or ".." in parts or not parts:
            raise ValueError(f"could not follow the workspace {pattern!r}")
        found = (p / name for p in self.directory.glob(pattern) if "node_modules" not in p.parts)
        return sorted(p.relative_to(self.directory).as_posix() for p in found if p.is_file())

    def below(self, name: str, skip: frozenset[str]) -> Iterator[str]:
        """Every `name` in this directory or one under it, by relative path."""
        for directory, subdirectories, files in os.walk(self.directory):
            subdirectories[:] = sorted(d for d in subdirectories if d not in skip)
            if name in files:
                yield (Path(directory, name).relative_to(self.directory)).as_posix()
