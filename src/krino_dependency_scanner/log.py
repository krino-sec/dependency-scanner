"""Messages for a CI job's log.

File names and lockfile contents come from the repository, so they are escaped. Otherwise one with a
line break in it could write a workflow command, which GitHub's runner would obey.
"""

import os


def _plain(text: str) -> str:
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _line(level: str, message: str, path: str | None) -> str:
    message, path = _plain(message), _plain(path) if path else None
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return f"{level}: {f'{path}: ' if path else ''}{message}"
    text = (f"{path}: {message}" if path else message).replace("%", "%25")
    if not path:
        return f"::{level}::{text}"
    file = path.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")
    return f"::{level} file={file}::{text}"


def info(message: str) -> None:
    # The indent keeps a name that starts with `::` from being read as a workflow command.
    print(f"- {_plain(message)}", flush=True)


def warning(message: str, path: str | None = None) -> None:
    print(_line("warning", message, path), flush=True)


def error(message: str, path: str | None = None) -> None:
    print(_line("error", message, path), flush=True)
