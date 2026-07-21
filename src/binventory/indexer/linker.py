"""Parse ld.so.conf and resolve library dependencies."""

from __future__ import annotations

import glob as globmod
import os
import sqlite3
from pathlib import Path
from typing import Optional

from binventory.db import queries
from binventory.models import LibSearchPath


# Default library search paths used by the dynamic linker.
_DEFAULT_SEARCH_PATHS = ["/lib", "/usr/lib", "/lib64", "/usr/lib64"]


def parse_ld_so_conf(rootfs: Path) -> list[str]:
    """Parse ``<rootfs>/etc/ld.so.conf`` and included files.

    Returns an ordered list of library search paths (relative-to-rootfs
    style, e.g. ``/lib``, ``/usr/lib``).  Handles ``include`` directives
    with glob patterns.
    """
    rootfs = rootfs.resolve()
    conf_path = rootfs / "etc" / "ld.so.conf"

    paths: list[str] = []
    seen: set[str] = set()

    if conf_path.is_file():
        _parse_conf_file(conf_path, rootfs, paths, seen)

    return paths


def _parse_conf_file(
    conf_path: Path,
    rootfs: Path,
    paths: list[str],
    seen: set[str],
) -> None:
    """Recursively parse an ld.so.conf-style file."""
    try:
        text = conf_path.read_text(errors="replace")
    except OSError:
        return

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("include"):
            pattern = line.split(None, 1)[1] if len(line.split(None, 1)) > 1 else ""
            if not pattern:
                continue
            # The pattern is absolute from the real filesystem root, but we
            # need to anchor it under our rootfs.
            if os.path.isabs(pattern):
                real_pattern = str(rootfs) + pattern
            else:
                real_pattern = str(conf_path.parent / pattern)

            for match in sorted(globmod.glob(real_pattern)):
                match_path = Path(match)
                if match_path.is_file():
                    _parse_conf_file(match_path, rootfs, paths, seen)
        else:
            # It's a directory path.
            dir_path = line
            if dir_path not in seen:
                seen.add(dir_path)
                paths.append(dir_path)


def resolve_dependencies(
    conn: sqlite3.Connection, firmware_id: int, rootfs: Path
) -> None:
    """Resolve all ``DT_NEEDED`` dependencies to actual library binaries.

    For each unresolved dependency in the ``dependency`` table:

    1. Look up by SONAME first.
    2. If not found, try matching by filename in the library search paths.
    3. Update ``dependency.resolved_id``.

    Then resolve symbol imports to exports across resolved dependency edges.
    """
    rootfs = rootfs.resolve()

    # --- Step 1: resolve DT_NEEDED -> binary ---
    _resolve_needed(conn, firmware_id, rootfs)

    # --- Step 2: resolve import symbols to export symbols ---
    _resolve_symbols(conn, firmware_id)


def _resolve_needed(
    conn: sqlite3.Connection, firmware_id: int, rootfs: Path
) -> None:
    """Resolve DT_NEEDED names to binary ids.

    Mirrors the dynamic linker's search order: a binary's own
    DT_RPATH/DT_RUNPATH (with ``$ORIGIN`` expanded) is consulted before the
    global ld.so.conf / default paths.  SONAME matching is tried first as a
    path-independent shortcut.
    """
    # Gather global search paths in priority order (ld.so.conf entries first).
    search_rows = conn.execute(
        "SELECT path FROM lib_search_path WHERE firmware_id = ? ORDER BY priority",
        (firmware_id,),
    ).fetchall()
    global_paths = [row["path"] for row in search_rows]

    # Add default paths that aren't already present.
    existing = set(global_paths)
    for dp in _DEFAULT_SEARCH_PATHS:
        if dp not in existing:
            global_paths.append(dp)

    # Get all unresolved dependencies, with the consumer's path (for $ORIGIN)
    # and its RPATH/RUNPATH.
    rows = conn.execute(
        """SELECT d.binary_id, d.needed_name, b.path AS consumer_path, b.rpath
           FROM dependency d
           JOIN binary b ON d.binary_id = b.id
           WHERE b.firmware_id = ? AND d.resolved_id IS NULL""",
        (firmware_id,),
    ).fetchall()

    for row in rows:
        binary_id = row["binary_id"]
        needed_name = row["needed_name"]

        # 1. Try SONAME match (path-independent).
        lib = queries.find_binary_by_soname(conn, firmware_id, needed_name)
        if lib is not None:
            queries.update_dependency_resolved(
                conn, binary_id, needed_name, lib.id
            )
            continue

        # 2. Try matching by filename: consumer RPATH/RUNPATH first, then the
        #    global search paths.
        search_paths = (
            _rpath_dirs(row["rpath"], row["consumer_path"]) + global_paths
        )
        resolved = _find_lib_in_paths(
            conn, firmware_id, needed_name, search_paths
        )
        if resolved is not None:
            queries.update_dependency_resolved(
                conn, binary_id, needed_name, resolved
            )


def _rpath_dirs(rpath: Optional[str], consumer_path: str) -> list[str]:
    """Expand a consumer's DT_RPATH/DT_RUNPATH into search directories.

    ``$ORIGIN`` (and ``${ORIGIN}``) expands to the directory containing the
    consuming binary, matching the dynamic linker.  Entries are colon-separated.
    """
    if not rpath:
        return []
    origin = os.path.dirname(consumer_path)
    dirs: list[str] = []
    for entry in rpath.split(":"):
        entry = entry.strip()
        if not entry:
            continue
        entry = entry.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
        dirs.append(entry)
    return dirs


def _find_lib_in_paths(
    conn: sqlite3.Connection,
    firmware_id: int,
    lib_name: str,
    search_paths: list[str],
) -> Optional[int]:
    """Try to locate a library by name in the given search paths.

    ``binary.path`` is stored rootfs-relative with no leading slash, so each
    candidate is normalised (``..`` collapsed) and stripped of any leading
    slash before lookup — otherwise an absolute search dir like ``/usr/lib``
    would never match the stored ``usr/lib`` form.
    """
    for sp in search_paths:
        candidate = os.path.normpath(sp.rstrip("/") + "/" + lib_name).lstrip("/")
        binfo = queries.get_binary_by_path(conn, firmware_id, candidate)
        if binfo is not None:
            return binfo.id
    return None


def _resolve_symbols(conn: sqlite3.Connection, firmware_id: int) -> None:
    """For each import symbol, find a matching export in resolved libraries."""
    # Get all resolved dependency edges for this firmware.
    dep_rows = conn.execute(
        """SELECT d.binary_id, d.resolved_id
           FROM dependency d
           JOIN binary b ON d.binary_id = b.id
           WHERE b.firmware_id = ? AND d.resolved_id IS NOT NULL""",
        (firmware_id,),
    ).fetchall()

    if not dep_rows:
        return

    # Build mapping: binary_id -> list of resolved library binary_ids.
    dep_map: dict[int, list[int]] = {}
    for row in dep_rows:
        dep_map.setdefault(row["binary_id"], []).append(row["resolved_id"])

    for binary_id, lib_ids in dep_map.items():
        # Get import symbols for this binary.
        import_rows = conn.execute(
            "SELECT id, name FROM symbol WHERE binary_id = ? AND is_import = 1",
            (binary_id,),
        ).fetchall()

        if not import_rows:
            continue

        # For each library this binary depends on, build export lookup.
        export_map: dict[str, int] = {}
        for lib_id in lib_ids:
            export_rows = conn.execute(
                "SELECT id, name FROM symbol WHERE binary_id = ? AND is_import = 0",
                (lib_id,),
            ).fetchall()
            for erow in export_rows:
                # First match wins (priority by dependency order).
                if erow["name"] not in export_map:
                    export_map[erow["name"]] = erow["id"]

        # Match imports to exports.
        for imp_row in import_rows:
            export_id = export_map.get(imp_row["name"])
            if export_id is not None:
                queries.insert_symbol_resolution(conn, imp_row["id"], export_id)
