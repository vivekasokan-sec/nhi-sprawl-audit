"""Fail when the README's measured block drifts from evaluate."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "labelled_positives="


def _readme_block() -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    start = text.find("```text\n" + MARKER)
    if start < 0:
        raise SystemExit("README is missing the measured-rate block")
    start = text.find("\n", start) + 1
    end = text.find("```", start)
    return text[start:end].strip()


def main() -> None:
    completed = subprocess.run(
        ["nhi-sprawl-audit", "evaluate", "--samples", "samples"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise SystemExit(completed.returncode)
    actual = completed.stdout.strip()
    expected = _readme_block()
    if actual != expected:
        raise SystemExit(f"README rates differ from evaluate:\n{actual}")
    print(actual)


if __name__ == "__main__":
    main()
