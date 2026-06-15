"""Minimal systemd-style unit / .service file parser.

Unit files are INI-ish but NOT configparser-compatible: duplicate keys are allowed
and meaningful, an empty value resets a list, line continuations use a trailing
backslash, and there are no inline comments. This keeps every value per key.
Shared by the systemd and dbus providers (dbus .service files use the same syntax).
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional


def parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    """Return ``{section: {key: [values, ...]}}``."""
    out: dict[str, dict[str, list[str]]] = {}
    section: Optional[str] = None
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out

    cont = ""
    for raw in text.splitlines():
        line = cont + raw if cont else raw
        cont = ""
        if line.rstrip().endswith("\\"):
            cont = line.rstrip()[:-1]
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            out.setdefault(section, {})
            continue
        if section is None or "=" not in stripped:
            continue
        key, _, val = stripped.partition("=")
        key, val = key.strip(), val.strip()
        bucket = out[section].setdefault(key, [])
        if val == "":
            bucket.clear()          # systemd reset semantics
        else:
            bucket.append(val)
    return out


def first(section: dict[str, list[str]], key: str) -> Optional[str]:
    """Last assignment wins (systemd semantics for single-valued keys)."""
    vals = section.get(key)
    return vals[-1] if vals else None
