"""Load a `.env` file into the environment — stdlib only, no new dependency.

Reads KEY=VALUE lines from `.env` in the repo root. Skips blank lines
and `#` comments, strips an optional `export ` prefix and surrounding
single or double quotes. A value already present in the real
environment always wins — the file never overrides it.

Call load_env() once at startup, before anything reads config.
The `.env` file itself is gitignored: it holds real keys and must
never be committed. `.env.example` is the template that IS committed.
"""

from __future__ import annotations

import os
from pathlib import Path


def load_env(path: Path | None = None) -> int:
    """Load `.env` (default: repo root) into os.environ. Returns how
    many keys were set."""
    path = path or Path(__file__).parent.parent / ".env"
    if not path.exists():
        return 0
    loaded = 0
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded += 1
    return loaded
