"""Read the YAML that package managers write, since Python's standard library can't.

They write a small part of it, nested mappings and lists in blocks. This reads only that, and
raises ValueError for a line it can't place. Flow collections other than an empty one are kept as
text, since nothing here needs what they hold.
"""

import json
from typing import Any


def _scalar(text: str) -> Any:
    text = text.strip()
    if text == "{}":
        return {}
    if text == "[]":
        return []
    if text.startswith('"'):
        value = json.loads(text)
        if not isinstance(value, str):
            raise ValueError(f"could not read {text!r}")
        return value
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ValueError(f"could not read {text!r}")
        return text[1:-1].replace("''", "'")
    return text


def _split(text: str) -> tuple[str, str] | None:
    """A mapping entry's key and the rest of its line, or None if the line isn't one."""
    if text[:1] in ("'", '"'):
        quote, end = text[0], 1
        while end < len(text):
            if text[end] == "\\" and quote == '"':
                end += 2
            elif text[end] != quote:
                end += 1
            elif quote == "'" and text[end + 1 : end + 2] == "'":
                end += 2
            else:
                break
        key, rest = text[: end + 1], text[end + 1 :]
        if not rest.startswith(":"):
            return None
        return _scalar(key), rest[1:].strip()
    if text.endswith(":") and ": " not in text:
        return text[:-1], ""
    key, colon, rest = text.partition(": ")
    return (key, rest.strip()) if colon else None


def parse(text: str) -> dict[str, Any]:
    """The only document in `text`, or an empty one."""
    found = documents(text)
    if len(found) > 1:
        raise ValueError("it holds more than one document")
    return found[0] if found else {}


def documents(text: str) -> list[dict[str, Any]]:
    """Each document in `text`, which a line of three hyphens starts."""
    split: list[list[tuple[int, str]]] = [[]]
    for line in text.splitlines():
        if line.rstrip() == "---":
            split.append([])
        elif line.strip() and not line.lstrip().startswith("#"):
            split[-1].append((len(line) - len(line.lstrip(" ")), line.strip()))
    return [_document(lines) for lines in split if lines]


def _document(lines: list[tuple[int, str]]) -> dict[str, Any]:
    value, end = _block(lines, 0, 0)
    if end != len(lines):
        raise ValueError(f"could not read the line {lines[end][1]!r}")
    if not isinstance(value, dict):
        raise ValueError("expected a mapping")
    return value


def _value(lines: list[tuple[int, str]], at: int, indent: int, rest: str) -> tuple[Any, int]:
    """An entry's value, from the rest of its line or the lines under it."""
    if rest[:1] in ("|", ">"):
        while at < len(lines) and lines[at][0] > indent:
            at += 1
        return "", at
    if rest:
        return _scalar(rest), at
    # A list may sit at the same indent as the key it belongs to.
    if at < len(lines) and (
        lines[at][0] > indent or (lines[at][0] == indent and lines[at][1].startswith("- "))
    ):
        return _block(lines, at, lines[at][0])
    return None, at


def _block(lines: list[tuple[int, str]], at: int, indent: int) -> tuple[Any, int]:
    if lines[at][1].startswith("- "):
        items = []
        while at < len(lines) and lines[at][0] == indent and lines[at][1].startswith("- "):
            text = lines[at][1][2:]
            entry = _split(text)
            at += 1
            if entry and not entry[1] and at < len(lines) and lines[at][0] > indent:
                value, at = _block(lines, at, lines[at][0])
                items.append({entry[0]: value})
            else:
                items.append(_scalar(text))
        return items, at
    found: dict[str, Any] = {}
    while at < len(lines) and lines[at][0] == indent:
        text = lines[at][1]
        at += 1
        if text.startswith("? "):  # A long key, with its value on the next line.
            key = _scalar(text[2:])
            if at >= len(lines) or lines[at][0] != indent or lines[at][1][:1] != ":":
                raise ValueError(f"could not read the line {text!r}")
            rest = lines[at][1][1:].strip()
            entry = _split(rest) if rest else None
            if entry and rest[:1] not in "{[":  # The value's first entry shares the colon's line.
                lines[at] = (indent + 2, rest)
                found[key], at = _block(lines, at, indent + 2)
                continue
            found[key], at = _value(lines, at + 1, indent, rest)
            continue
        entry = _split(text)
        if entry is None:
            raise ValueError(f"could not read the line {text!r}")
        if entry[0] in found:
            raise ValueError(f"{entry[0]!r} is given twice")
        found[entry[0]], at = _value(lines, at, indent, entry[1])
    if at < len(lines) and lines[at][0] > indent:
        raise ValueError(f"could not read the line {lines[at][1]!r}")
    return found, at
