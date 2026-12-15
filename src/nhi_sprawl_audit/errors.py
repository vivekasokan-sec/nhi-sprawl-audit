"""Parse and usage errors. Library code raises ParseError; the CLI maps it to exit 2."""

from __future__ import annotations

from pathlib import Path


class ParseError(Exception):
    """An export is not in a shape this version can read."""

    def __init__(self, message: str, path: Path | None = None, line: int | None = None) -> None:
        self.path = path
        self.line = line
        location = ""
        if path is not None:
            location = str(path)
            if line is not None:
                location += f":{line}"
            location += ": "
        super().__init__(f"{location}{message}")
