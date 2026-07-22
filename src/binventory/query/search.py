"""Symbol and binary search utilities."""

from __future__ import annotations

import sqlite3

from ..db.queries import search_imports_regex, search_exports_regex


def _pattern_to_globs(pattern: str) -> list[str]:
    """Convert a user-supplied pattern to a list of SQLite GLOB patterns.

    Supports:
    - ``*`` wildcards (passed through as GLOB wildcards)
    - ``|`` for alternation (e.g. "system|execve|popen")
    - Plain strings are treated as exact matches
    """
    # Split on pipe for alternation
    parts = [p.strip() for p in pattern.split("|") if p.strip()]
    return parts


def find_imports(
    conn: sqlite3.Connection, firmware_id: int, pattern: str, mode: str = "either"
) -> list[dict]:
    """Find imported symbols matching *pattern*.

    Parameters
    ----------
    pattern : str
        A GLOB-style pattern (``*`` wildcards) or ``|``-separated alternation.
    mode : str
        ``"either"`` (default) matches the mangled or demangled name;
        ``"raw"`` matches only the mangled name; ``"demangled"`` matches only
        the demangled name.

    Returns
    -------
    list[dict]
        Each dict has keys ``binary_path``, ``symbol_name`` (mangled), and
        ``symbol_demangled`` (``None`` for plain C symbols).
    """
    return _collect(search_imports_regex, conn, firmware_id, pattern, mode)


def find_exports(
    conn: sqlite3.Connection, firmware_id: int, pattern: str, mode: str = "either"
) -> list[dict]:
    """Find exported symbols matching *pattern*.

    Parameters
    ----------
    pattern : str
        A GLOB-style pattern (``*`` wildcards) or ``|``-separated alternation.
    mode : str
        ``"either"`` (default) matches the mangled or demangled name;
        ``"raw"`` matches only the mangled name; ``"demangled"`` matches only
        the demangled name.

    Returns
    -------
    list[dict]
        Each dict has keys ``binary_path``, ``symbol_name`` (mangled), and
        ``symbol_demangled`` (``None`` for plain C symbols).
    """
    return _collect(search_exports_regex, conn, firmware_id, pattern, mode)


def _collect(search_fn, conn, firmware_id, pattern, mode) -> list[dict]:
    """Run *search_fn* over each alternation part, dedupe, and sort."""
    globs = _pattern_to_globs(pattern)
    seen: set[tuple[str, str]] = set()
    results: list[dict] = []
    for glob_pat in globs:
        for binary_path, symbol_name, demangled in search_fn(
            conn, firmware_id, glob_pat, mode
        ):
            key = (binary_path, symbol_name)
            if key not in seen:
                seen.add(key)
                results.append({
                    "binary_path": binary_path,
                    "symbol_name": symbol_name,
                    "symbol_demangled": demangled,
                })
    results.sort(key=lambda d: (d["binary_path"], d["symbol_name"]))
    return results


def find_binaries_importing(
    conn: sqlite3.Connection, firmware_id: int, symbol_names: list[str]
) -> list[dict]:
    """Find binaries that import any of the given symbol names.

    Returns a list of dicts grouped by binary, each with keys
    ``binary_path`` and ``matched_symbols``.
    """
    grouped: dict[str, list[str]] = {}
    for name in symbol_names:
        rows = search_imports_regex(conn, firmware_id, name)
        for binary_path, symbol_name, _demangled in rows:
            grouped.setdefault(binary_path, [])
            if symbol_name not in grouped[binary_path]:
                grouped[binary_path].append(symbol_name)

    results = [
        {"binary_path": path, "matched_symbols": sorted(syms)}
        for path, syms in grouped.items()
    ]
    results.sort(key=lambda d: d["binary_path"])
    return results
