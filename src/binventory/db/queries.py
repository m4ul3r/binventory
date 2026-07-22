"""Named query functions — the API that other modules use to read/write the index."""

from __future__ import annotations

import sqlite3
from typing import Optional

from ..models import (
    BinaryInfo,
    Dependency,
    FilePermissions,
    LibSearchPath,
    SecurityInfo,
    Symbol,
)


# ---------------------------------------------------------------------------
# Insert operations (used by indexer)
# ---------------------------------------------------------------------------


def insert_firmware(
    conn: sqlite3.Connection, name: str, rootfs_path: str
) -> int:
    """Insert a firmware record and return its id."""
    cur = conn.execute(
        "INSERT INTO firmware (name, rootfs_path) VALUES (?, ?)",
        (name, rootfs_path),
    )
    return cur.lastrowid


def insert_binary(conn: sqlite3.Connection, b: BinaryInfo) -> int:
    """Insert a binary record and return its id."""
    cur = conn.execute(
        """INSERT INTO binary (
            firmware_id, path, sha256, size, elf_type, machine, soname,
            source_path, is_symlink, symlink_target_id,
            file_mode, file_uid, file_gid, is_setuid, is_setgid, is_world_writable,
            nx, pie, relro, canary, fortify, rpath
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            b.firmware_id,
            b.path,
            b.sha256,
            b.size,
            b.elf_type,
            b.machine,
            b.soname,
            b.source_path,
            int(b.is_symlink),
            b.symlink_target_id,
            b.permissions.mode,
            b.permissions.uid,
            b.permissions.gid,
            int(b.permissions.is_setuid),
            int(b.permissions.is_setgid),
            int(b.permissions.is_world_writable),
            int(b.security.nx) if b.security.nx is not None else None,
            int(b.security.pie) if b.security.pie is not None else None,
            b.security.relro,
            int(b.security.canary) if b.security.canary is not None else None,
            int(b.security.fortify) if b.security.fortify is not None else None,
            b.security.rpath,
        ),
    )
    return cur.lastrowid


def insert_symbol(conn: sqlite3.Connection, sym: Symbol) -> int:
    """Insert a symbol record and return its id."""
    cur = conn.execute(
        """INSERT INTO symbol (
            binary_id, name, is_import, sym_type, binding, size, address, demangled
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            sym.binary_id,
            sym.name,
            int(sym.is_import),
            sym.sym_type,
            sym.binding,
            sym.size,
            sym.address,
            sym.demangled,
        ),
    )
    return cur.lastrowid


def insert_symbols_batch(conn: sqlite3.Connection, symbols: list[Symbol]) -> None:
    """Bulk insert symbols for performance."""
    conn.executemany(
        """INSERT INTO symbol (
            binary_id, name, is_import, sym_type, binding, size, address, demangled
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            (
                s.binary_id,
                s.name,
                int(s.is_import),
                s.sym_type,
                s.binding,
                s.size,
                s.address,
                s.demangled,
            )
            for s in symbols
        ],
    )


def insert_dependency(conn: sqlite3.Connection, dep: Dependency) -> None:
    """Insert a dependency edge."""
    conn.execute(
        "INSERT OR IGNORE INTO dependency (binary_id, needed_name, resolved_id) VALUES (?, ?, ?)",
        (dep.binary_id, dep.needed_name, dep.resolved_id),
    )


def insert_dependencies_batch(
    conn: sqlite3.Connection, deps: list[Dependency]
) -> None:
    """Bulk insert dependencies."""
    conn.executemany(
        "INSERT OR IGNORE INTO dependency (binary_id, needed_name, resolved_id) VALUES (?, ?, ?)",
        [(d.binary_id, d.needed_name, d.resolved_id) for d in deps],
    )


def insert_lib_search_path(conn: sqlite3.Connection, lsp: LibSearchPath) -> None:
    """Insert a library search path."""
    conn.execute(
        "INSERT OR IGNORE INTO lib_search_path (firmware_id, path, priority, source) VALUES (?, ?, ?, ?)",
        (lsp.firmware_id, lsp.path, lsp.priority, lsp.source),
    )


def insert_symbol_resolution(
    conn: sqlite3.Connection, import_id: int, export_id: int
) -> None:
    """Record that an import is resolved by an export."""
    conn.execute(
        "INSERT OR IGNORE INTO symbol_resolution (import_symbol_id, export_symbol_id) VALUES (?, ?)",
        (import_id, export_id),
    )


# ---------------------------------------------------------------------------
# Update operations
# ---------------------------------------------------------------------------


def update_dependency_resolved(
    conn: sqlite3.Connection, binary_id: int, needed_name: str, resolved_id: int
) -> None:
    """Set the resolved_id for a dependency."""
    conn.execute(
        "UPDATE dependency SET resolved_id = ? WHERE binary_id = ? AND needed_name = ?",
        (resolved_id, binary_id, needed_name),
    )


def rename_firmware(
    conn: sqlite3.Connection, firmware_id: int, new_name: str
) -> None:
    """Change the display name of a firmware record."""
    conn.execute(
        "UPDATE firmware SET name = ? WHERE id = ?",
        (new_name, firmware_id),
    )


def mark_bn_analyzed(
    conn: sqlite3.Connection,
    binary_id: int,
    bndb_path: str,
    analyzed_at: str,
    func_count: Optional[int] = None,
) -> None:
    """Mark a binary as analyzed from a pre-existing BNDB (reconcile).

    Unlike :func:`update_bn_status`, ``func_count`` is optional — reconcile
    records that a valid BNDB exists on disk without opening it, so the
    function count stays unknown (``NULL``) until a real analysis runs.
    """
    conn.execute(
        """UPDATE binary SET
            bn_analyzed = 1, bndb_path = ?, bn_func_count = ?, bn_analyzed_at = ?
        WHERE id = ?""",
        (bndb_path, func_count, analyzed_at, binary_id),
    )


def update_symlink_target(
    conn: sqlite3.Connection, binary_id: int, target_id: int
) -> None:
    """Set the symlink target for a binary."""
    conn.execute(
        "UPDATE binary SET symlink_target_id = ? WHERE id = ?",
        (target_id, binary_id),
    )


def update_bn_status(
    conn: sqlite3.Connection,
    binary_id: int,
    bndb_path: str,
    func_count: int,
    analyzed_at: str,
) -> None:
    """Mark a binary as analyzed by Binary Ninja."""
    conn.execute(
        """UPDATE binary SET
            bn_analyzed = 1, bndb_path = ?, bn_func_count = ?, bn_analyzed_at = ?
        WHERE id = ?""",
        (bndb_path, func_count, analyzed_at, binary_id),
    )


# ---------------------------------------------------------------------------
# Read operations (used by query engine)
# ---------------------------------------------------------------------------


def _row_to_binary(row: sqlite3.Row) -> BinaryInfo:
    """Convert a database row to a BinaryInfo dataclass."""
    # source_path was added after the initial release; a pre-existing database
    # opened read-only (which skips migration) may not have the column yet.
    keys = row.keys()
    return BinaryInfo(
        id=row["id"],
        firmware_id=row["firmware_id"],
        path=row["path"],
        sha256=row["sha256"],
        size=row["size"],
        elf_type=row["elf_type"],
        machine=row["machine"],
        soname=row["soname"],
        source_path=row["source_path"] if "source_path" in keys else None,
        is_symlink=bool(row["is_symlink"]),
        symlink_target_id=row["symlink_target_id"],
        permissions=FilePermissions(
            mode=row["file_mode"],
            uid=row["file_uid"],
            gid=row["file_gid"],
            is_setuid=bool(row["is_setuid"]),
            is_setgid=bool(row["is_setgid"]),
            is_world_writable=bool(row["is_world_writable"]),
        ),
        security=SecurityInfo(
            nx=bool(row["nx"]) if row["nx"] is not None else None,
            pie=bool(row["pie"]) if row["pie"] is not None else None,
            relro=row["relro"],
            canary=bool(row["canary"]) if row["canary"] is not None else None,
            fortify=bool(row["fortify"]) if row["fortify"] is not None else None,
            rpath=row["rpath"],
        ),
        bndb_path=row["bndb_path"],
        bn_analyzed=bool(row["bn_analyzed"]),
        bn_func_count=row["bn_func_count"],
        bn_analyzed_at=row["bn_analyzed_at"],
    )


def get_firmware(conn: sqlite3.Connection, firmware_id: int) -> Optional[sqlite3.Row]:
    """Get firmware record by id."""
    return conn.execute(
        "SELECT * FROM firmware WHERE id = ?", (firmware_id,)
    ).fetchone()


def get_firmware_by_name(
    conn: sqlite3.Connection, name: str
) -> Optional[sqlite3.Row]:
    """Get firmware record by name."""
    return conn.execute(
        "SELECT * FROM firmware WHERE name = ?", (name,)
    ).fetchone()


def get_all_firmwares(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """List all firmware records."""
    return conn.execute("SELECT * FROM firmware ORDER BY name").fetchall()


def get_binary_by_path(
    conn: sqlite3.Connection, firmware_id: int, path: str
) -> Optional[BinaryInfo]:
    """Look up a binary by its path within a firmware."""
    row = conn.execute(
        "SELECT * FROM binary WHERE firmware_id = ? AND path = ?",
        (firmware_id, path),
    ).fetchone()
    return _row_to_binary(row) if row else None


def find_binaries_by_basename(
    conn: sqlite3.Connection, firmware_id: int, name: str
) -> list[BinaryInfo]:
    """Find binaries matching ``name`` by basename, then by path suffix.

    Resolution is tiered so an exact basename is never drowned out by a
    broader suffix collision (``sh`` must resolve to ``bin/sh`` and not go
    ambiguous just because ``bin/bash`` ends in ``sh``):

    1. **Basename matches** — ``path == name`` or ``path`` ending in
       ``/name``. If any exist, only these are returned.
    2. **Path-suffix matches** — ``path`` ending in ``name`` — used only as a
       fallback when there is no basename match at all.

    Results are ordered by path so duplicate true basenames (e.g. ``bin/sh``
    and ``usr/bin/sh``) yield deterministic ambiguity. Used for the ``which``
    command and not-found "did you mean" hints when an exact-path lookup
    misses.

    The ``LIKE`` prefilter escapes ``%``/``_`` so a name like ``app_1`` is not
    treated as a wildcard, and results are re-checked in Python with a
    case-sensitive comparison (SQLite ``LIKE`` is case-insensitive).
    """
    esc = name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = conn.execute(
        r"""SELECT * FROM binary
           WHERE firmware_id = ?
             AND (path = ? OR path LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\')
           ORDER BY path""",
        (firmware_id, name, f"%/{esc}", f"%{esc}"),
    ).fetchall()

    basename_rows = [
        row
        for row in rows
        if row["path"] == name or row["path"].endswith("/" + name)
    ]
    if basename_rows:
        return [_row_to_binary(row) for row in basename_rows]

    suffix_rows = [row for row in rows if row["path"].endswith(name)]
    return [_row_to_binary(row) for row in suffix_rows]


def get_binary_by_id(
    conn: sqlite3.Connection, binary_id: int
) -> Optional[BinaryInfo]:
    """Look up a binary by its database id."""
    row = conn.execute(
        "SELECT * FROM binary WHERE id = ?", (binary_id,)
    ).fetchone()
    return _row_to_binary(row) if row else None


def list_binaries(
    conn: sqlite3.Connection,
    firmware_id: int,
    elf_type: Optional[str] = None,
    path_glob: Optional[str] = None,
) -> list[BinaryInfo]:
    """List binaries with optional filters."""
    query = "SELECT * FROM binary WHERE firmware_id = ?"
    params: list = [firmware_id]

    if elf_type:
        query += " AND elf_type = ?"
        params.append(elf_type)

    if path_glob:
        query += " AND path GLOB ?"
        params.append(path_glob)

    query += " ORDER BY path"
    return [_row_to_binary(row) for row in conn.execute(query, params).fetchall()]


def list_binaries_filtered(
    conn: sqlite3.Connection,
    firmware_id: int,
    elf_type: Optional[str] = None,
    path_glob: Optional[str] = None,
    no_pie: bool = False,
    no_canary: bool = False,
    setuid: bool = False,
    no_nx: bool = False,
) -> list[BinaryInfo]:
    """List binaries with security property filters."""
    query = "SELECT * FROM binary WHERE firmware_id = ?"
    params: list = [firmware_id]

    if elf_type:
        query += " AND elf_type = ?"
        params.append(elf_type)
    if path_glob:
        query += " AND path GLOB ?"
        params.append(path_glob)
    if no_pie:
        query += " AND (pie = 0 OR pie IS NULL)"
    if no_canary:
        query += " AND (canary = 0 OR canary IS NULL)"
    if setuid:
        query += " AND is_setuid = 1"
    if no_nx:
        query += " AND (nx = 0 OR nx IS NULL)"

    query += " ORDER BY path"
    return [_row_to_binary(row) for row in conn.execute(query, params).fetchall()]


def get_dependencies(
    conn: sqlite3.Connection, binary_id: int
) -> list[tuple[str, Optional[int]]]:
    """Get direct dependencies for a binary: list of (needed_name, resolved_id)."""
    rows = conn.execute(
        "SELECT needed_name, resolved_id FROM dependency WHERE binary_id = ?",
        (binary_id,),
    ).fetchall()
    return [(row["needed_name"], row["resolved_id"]) for row in rows]


def get_reverse_dependencies(
    conn: sqlite3.Connection, binary_id: int
) -> list[BinaryInfo]:
    """Get binaries that depend on the given binary (via resolved_id)."""
    rows = conn.execute(
        """SELECT b.* FROM binary b
        JOIN dependency d ON d.binary_id = b.id
        WHERE d.resolved_id = ?
        ORDER BY b.path""",
        (binary_id,),
    ).fetchall()
    return [_row_to_binary(row) for row in rows]


def find_binary_by_soname(
    conn: sqlite3.Connection, firmware_id: int, soname: str
) -> Optional[BinaryInfo]:
    """Find a library binary by its SONAME."""
    row = conn.execute(
        "SELECT * FROM binary WHERE firmware_id = ? AND soname = ?",
        (firmware_id, soname),
    ).fetchone()
    return _row_to_binary(row) if row else None


def search_symbols(
    conn: sqlite3.Connection,
    firmware_id: int,
    pattern: str,
    is_import: Optional[bool] = None,
    sym_type: Optional[str] = None,
) -> list[tuple[Symbol, str]]:
    """Search symbols by name pattern. Returns list of (Symbol, binary_path)."""
    query = """
        SELECT s.*, b.path as binary_path
        FROM symbol s
        JOIN binary b ON s.binary_id = b.id
        WHERE b.firmware_id = ?
        AND (s.name LIKE ? OR s.demangled LIKE ?)
    """
    like_pattern = f"%{pattern}%"
    params: list = [firmware_id, like_pattern, like_pattern]

    if is_import is not None:
        query += " AND s.is_import = ?"
        params.append(int(is_import))
    if sym_type:
        query += " AND s.sym_type = ?"
        params.append(sym_type)

    query += " ORDER BY b.path, s.name"
    results = []
    for row in conn.execute(query, params).fetchall():
        sym = Symbol(
            id=row["id"],
            binary_id=row["binary_id"],
            name=row["name"],
            is_import=bool(row["is_import"]),
            sym_type=row["sym_type"],
            binding=row["binding"],
            size=row["size"],
            address=row["address"],
            demangled=row["demangled"],
        )
        results.append((sym, row["binary_path"]))
    return results


_column_cache: dict[int, set[str]] = {}


def _symbol_has_demangled(conn: sqlite3.Connection) -> bool:
    """Return True if the symbol table has a ``demangled`` column.

    Cached per connection so old indexes (created before the column existed)
    degrade to mangled-only matching instead of raising ``no such column``.
    """
    key = id(conn)
    cols = _column_cache.get(key)
    if cols is None:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(symbol)")}
        _column_cache[key] = cols
    return "demangled" in cols


def _symbol_match_clause(conn: sqlite3.Connection, mode: str) -> tuple[str, list]:
    """Build the WHERE fragment and params matching a symbol against *pattern*.

    ``mode`` is one of:
    - ``"raw"``      — match only the mangled name.
    - ``"demangled"`` — match only the demangled name (full form or
      function name with the parameter list ignored).
    - ``"either"``   — match the mangled or the demangled name (default).

    The caller supplies the ``pattern`` params in the returned order.
    """
    has_dem = _symbol_has_demangled(conn)
    if mode == "raw" or not has_dem:
        return "s.name GLOB ?", ["pat"]

    # "pat" matches the full demangled form; "pat_paren" (pattern + "(*") lets a
    # bare function name match with its parameter list ignored, e.g. pattern
    # "Foo::bar" matches "Foo::bar(int, char*)".
    if mode == "demangled":
        return "(s.demangled GLOB ? OR s.demangled GLOB ?)", ["pat", "pat_paren"]
    # "either": mangled name, full demangled, or demangled without params.
    return (
        "(s.name GLOB ? OR s.demangled GLOB ? OR s.demangled GLOB ?)",
        ["pat", "pat", "pat_paren"],
    )


def _resolve_match_params(param_kinds: list[str], pattern: str) -> list[str]:
    """Expand param placeholders from :func:`_symbol_match_clause` to values."""
    values: list[str] = []
    for kind in param_kinds:
        if kind == "pat":
            values.append(pattern)
        elif kind == "pat_paren":
            values.append(pattern + "(*")
    return values


def search_imports_regex(
    conn: sqlite3.Connection,
    firmware_id: int,
    pattern: str,
    mode: str = "either",
) -> list[tuple[str, str, str | None]]:
    """Search imported symbols matching a GLOB pattern.

    ``mode`` selects which name is matched (see :func:`_symbol_match_clause`).
    Returns ``(binary_path, symbol_name, demangled)`` tuples; ``demangled`` is
    ``None`` for plain C symbols.
    """
    clause, kinds = _symbol_match_clause(conn, mode)
    dem_col = "s.demangled" if _symbol_has_demangled(conn) else "NULL AS demangled"
    rows = conn.execute(
        f"""SELECT DISTINCT b.path, s.name, {dem_col}
        FROM symbol s
        JOIN binary b ON s.binary_id = b.id
        WHERE b.firmware_id = ? AND s.is_import = 1
        AND {clause}
        ORDER BY b.path, s.name""",
        [firmware_id] + _resolve_match_params(kinds, pattern),
    ).fetchall()
    return [(row["path"], row["name"], row["demangled"]) for row in rows]


def search_exports_regex(
    conn: sqlite3.Connection,
    firmware_id: int,
    pattern: str,
    mode: str = "either",
) -> list[tuple[str, str, str | None]]:
    """Search exported symbols matching a GLOB pattern.

    ``mode`` selects which name is matched (see :func:`_symbol_match_clause`).
    Returns ``(binary_path, symbol_name, demangled)`` tuples; ``demangled`` is
    ``None`` for plain C symbols.
    """
    clause, kinds = _symbol_match_clause(conn, mode)
    dem_col = "s.demangled" if _symbol_has_demangled(conn) else "NULL AS demangled"
    rows = conn.execute(
        f"""SELECT DISTINCT b.path, s.name, {dem_col}
        FROM symbol s
        JOIN binary b ON s.binary_id = b.id
        WHERE b.firmware_id = ? AND s.is_import = 0
        AND {clause}
        ORDER BY b.path, s.name""",
        [firmware_id] + _resolve_match_params(kinds, pattern),
    ).fetchall()
    return [(row["path"], row["name"], row["demangled"]) for row in rows]


def get_all_dependencies_for_graph(
    conn: sqlite3.Connection, firmware_id: int
) -> list[tuple[int, str, Optional[int], str]]:
    """Get all dependency edges for building the NetworkX graph.
    Returns: (binary_id, binary_path, resolved_id, needed_name)."""
    rows = conn.execute(
        """SELECT d.binary_id, b1.path as src_path, d.resolved_id, d.needed_name,
                  b2.path as dst_path
        FROM dependency d
        JOIN binary b1 ON d.binary_id = b1.id
        LEFT JOIN binary b2 ON d.resolved_id = b2.id
        WHERE b1.firmware_id = ?""",
        (firmware_id,),
    ).fetchall()
    return [
        (row["binary_id"], row["src_path"], row["resolved_id"], row["needed_name"])
        for row in rows
    ]


def get_all_binaries_for_graph(
    conn: sqlite3.Connection, firmware_id: int
) -> list[tuple[int, str, str]]:
    """Get all binaries for building graph nodes. Returns: (id, path, elf_type)."""
    rows = conn.execute(
        "SELECT id, path, elf_type FROM binary WHERE firmware_id = ? ORDER BY path",
        (firmware_id,),
    ).fetchall()
    return [(row["id"], row["path"], row["elf_type"]) for row in rows]


def get_pending_analysis(
    conn: sqlite3.Connection, firmware_id: int, max_size: int = 0
) -> list[BinaryInfo]:
    """Get binaries that haven't been analyzed by BN yet, ordered by size ascending."""
    query = """SELECT * FROM binary
        WHERE firmware_id = ? AND bn_analyzed = 0 AND is_symlink = 0"""
    params: list = [firmware_id]

    if max_size > 0:
        query += " AND size <= ?"
        params.append(max_size)

    query += " ORDER BY size ASC"
    return [_row_to_binary(row) for row in conn.execute(query, params).fetchall()]


def get_analysis_stats(
    conn: sqlite3.Connection, firmware_id: int
) -> dict:
    """Get analysis progress statistics."""
    row = conn.execute(
        """SELECT
            COUNT(*) as total,
            SUM(CASE WHEN bn_analyzed = 1 THEN 1 ELSE 0 END) as analyzed,
            SUM(CASE WHEN is_symlink = 1 THEN 1 ELSE 0 END) as symlinks
        FROM binary WHERE firmware_id = ?""",
        (firmware_id,),
    ).fetchone()
    return {
        "total": row["total"],
        "analyzed": row["analyzed"],
        "symlinks": row["symlinks"],
        "pending": row["total"] - row["analyzed"] - row["symlinks"],
    }


def count_binaries(conn: sqlite3.Connection, firmware_id: int) -> dict:
    """Count binaries by ELF type."""
    rows = conn.execute(
        "SELECT elf_type, COUNT(*) as cnt FROM binary WHERE firmware_id = ? GROUP BY elf_type",
        (firmware_id,),
    ).fetchall()
    return {row["elf_type"]: row["cnt"] for row in rows}
