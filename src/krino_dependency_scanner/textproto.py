"""Read protobuf's text format, which OSV-SCALIBR writes its results in.

Its CycloneDX output doesn't say why a file failed or which requirements are pinned, and reading its
binary format would need a protobuf dependency. Every field reads as a list, since the text doesn't
say which repeat.
"""

import ast
import re
from typing import Any

Message = dict[str, list[Any]]

_TOKEN = re.compile(
    r"""\s*(?:\#[^\n]*\n\s*)*(?:
        (?P<string>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
      | (?P<word>\[[^\]\n]*\]|[-+.\w]+)
      | (?P<mark>[:{}<>;,])
      | (?P<end>\Z)
    )""",
    re.VERBOSE,
)


def _string(literal: str) -> str:
    # A byte escape can be part of a longer UTF-8 character, so join the bytes before decoding.
    if "\\" not in literal:
        return literal[1:-1]
    value = ast.literal_eval(literal)
    try:
        return value.encode("latin-1").decode()
    except UnicodeError:
        return value


def parse(text: str) -> Message:
    """The message in `text`. Raises ValueError if it isn't complete."""
    root: Message = {}
    stack = [root]
    name: str | None = None
    filled = False  # whether `name` already has a value, which adjoining strings extend
    position = 0
    while True:
        token = _TOKEN.match(text, position)
        if token is None:
            raise ValueError(f"unexpected text at character {position}")
        position = token.end()
        kind, value = token.lastgroup, token[token.lastgroup or 0]
        if kind == "end":
            if len(stack) != 1 or (name is not None and not filled):
                raise ValueError("it ends too soon")
            return root
        if kind == "word" and (name is None or filled):
            name, filled = value.strip("[]"), False
        elif kind == "mark" and value in ":;,":
            continue
        elif kind == "mark" and value in "{<":
            if name is None or filled:
                raise ValueError(f"a message has no name at character {position}")
            child: Message = {}
            stack[-1].setdefault(name, []).append(child)
            stack.append(child)
            name = None
        elif kind == "mark":
            if len(stack) == 1 or (name is not None and not filled):
                raise ValueError(f"unexpected {value} at character {position}")
            stack.pop()
            name = None
        elif name is None:
            raise ValueError(f"a value has no name at character {position}")
        elif filled:
            stack[-1][name][-1] += _string(value)
        else:
            stack[-1].setdefault(name, []).append(_string(value) if kind == "string" else value)
            filled = True
