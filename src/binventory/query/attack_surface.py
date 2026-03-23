"""Pre-built security analysis queries for firmware attack surface assessment."""

from __future__ import annotations

import sqlite3

from ..db.queries import (
    count_binaries,
    list_binaries,
    list_binaries_filtered,
)
from .search import find_binaries_importing


# Well-known dangerous/security-relevant symbol groups

NETWORK_FUNCTIONS = [
    "socket", "bind", "listen", "accept", "connect",
    "recv", "send", "recvfrom", "sendto", "recvmsg", "sendmsg",
]

UNSAFE_FUNCTIONS = [
    "gets", "strcpy", "strcat", "sprintf", "vsprintf",
    "scanf", "sscanf", "system", "popen",
    "execve", "execl", "execlp", "execvp",
]


def security_overview(conn: sqlite3.Connection, firmware_id: int) -> dict:
    """Return aggregate security statistics for a firmware image.

    Returns a dict with:
    - total_binaries
    - by_type: dict mapping elf_type to count
    - with_pie, with_nx, with_canary, with_full_relro: counts
    - setuid: count of setuid binaries
    - with_dangerous_imports: count of binaries importing unsafe functions
    """
    all_bins = list_binaries(conn, firmware_id)
    total = len(all_bins)

    by_type = count_binaries(conn, firmware_id)

    with_pie = sum(1 for b in all_bins if b.security.pie)
    with_nx = sum(1 for b in all_bins if b.security.nx)
    with_canary = sum(1 for b in all_bins if b.security.canary)
    with_full_relro = sum(
        1 for b in all_bins if b.security.relro == "full"
    )
    setuid_count = sum(1 for b in all_bins if b.permissions.is_setuid)

    dangerous = find_binaries_importing(conn, firmware_id, UNSAFE_FUNCTIONS)

    return {
        "total_binaries": total,
        "by_type": by_type,
        "with_pie": with_pie,
        "with_nx": with_nx,
        "with_canary": with_canary,
        "with_full_relro": with_full_relro,
        "setuid": setuid_count,
        "with_dangerous_imports": len(dangerous),
    }


def network_facing_binaries(
    conn: sqlite3.Connection, firmware_id: int
) -> list[dict]:
    """Find binaries that import socket/network functions.

    Returns list of dicts with ``binary_path`` and ``matched_symbols``.
    """
    return find_binaries_importing(conn, firmware_id, NETWORK_FUNCTIONS)


def unsafe_function_users(
    conn: sqlite3.Connection, firmware_id: int
) -> list[dict]:
    """Find binaries that import dangerous/unsafe functions.

    Returns list of dicts with ``binary_path`` and ``matched_symbols``.
    """
    return find_binaries_importing(conn, firmware_id, UNSAFE_FUNCTIONS)


def privileged_binaries(
    conn: sqlite3.Connection, firmware_id: int
) -> list[dict]:
    """Find setuid and setgid binaries.

    Returns list of dicts with ``binary_path``, ``is_setuid``, ``is_setgid``.
    """
    all_bins = list_binaries(conn, firmware_id)
    results = []
    for b in all_bins:
        if b.permissions.is_setuid or b.permissions.is_setgid:
            results.append({
                "binary_path": b.path,
                "is_setuid": b.permissions.is_setuid,
                "is_setgid": b.permissions.is_setgid,
            })
    results.sort(key=lambda d: d["binary_path"])
    return results


def weak_security_binaries(
    conn: sqlite3.Connection, firmware_id: int
) -> list[dict]:
    """Find executables with weak security settings.

    An executable is considered weak if it is missing PIE, missing
    stack canary, or has partial/no RELRO.

    Returns list of dicts with ``binary_path``, ``pie``, ``canary``, ``relro``.
    """
    all_bins = list_binaries(conn, firmware_id)
    results = []
    for b in all_bins:
        if b.elf_type != "ET_EXEC":
            continue
        missing_pie = not b.security.pie
        missing_canary = not b.security.canary
        weak_relro = b.security.relro in (None, "none", "partial")
        if missing_pie or missing_canary or weak_relro:
            results.append({
                "binary_path": b.path,
                "pie": b.security.pie,
                "canary": b.security.canary,
                "relro": b.security.relro,
            })
    results.sort(key=lambda d: d["binary_path"])
    return results
