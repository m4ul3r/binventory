"""Parse ld.so.conf and resolve library dependencies."""

from __future__ import annotations

import glob as globmod
import os
import posixpath
import sqlite3
from pathlib import Path
from typing import Optional

from binventory.db import queries
from binventory.models import Layer, LibSearchPath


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


def parse_ld_so_conf_composed(layers: list[Layer]) -> list[str]:
    """Parse ``ld.so.conf`` against the composed multi-layer namespace.

    Unlike :func:`parse_ld_so_conf` (which anchors everything under one
    on-disk root), this resolves *virtual* paths through the layer mount map:

    * Seeding starts from the composed ``/etc/ld.so.conf`` — whichever layer
      supplies that path at the visible root — rather than treating every
      mounted partition's private config as a root config.
    * ``include`` globs and directory entries are interpreted as virtual
      composed paths. An absolute include such as
      ``include /rootfs2/etc/ld.so.conf.d/*.conf`` is mapped onto the layer
      mounted at ``/rootfs2`` (longest matching mount), so fragments on a
      mounted partition are actually read.

    Returns an ordered list of composed (virtual, leading-slash) library
    search paths, e.g. ``/lib``, ``/rootfs2/usr/vendor/lib``. For a single
    ``/`` layer this reduces exactly to :func:`parse_ld_so_conf` behaviour.

    Limitation: an include glob is mapped to a single physical layer by its
    literal leading path, so a wildcard that spans a mountpoint itself (e.g.
    ``include /rootfs*/etc/*.conf`` with ``/rootfs2`` mounted separately) only
    searches the root layer. Real ``ld.so.conf`` files wildcard the filename
    (``/etc/ld.so.conf.d/*.conf``), which is handled; a wildcard in the mount
    component is not expanded across layers.
    """
    mounts = _build_mount_map(layers)

    paths: list[str] = []
    seen: set[str] = set()
    visited_files: set[str] = set()
    _parse_composed_conf_file(
        "/etc/ld.so.conf", mounts, paths, seen, visited_files
    )
    return paths


def _build_mount_map(layers: list[Layer]) -> list[tuple[str, Path]]:
    """Build ``(virtual-prefix, physical-base)`` pairs, longest prefix first.

    The virtual prefix is the normalised mountpoint (``""`` for the ``/``
    layer). Ordering matches the two rules the scanner applies when composing
    layers:

    * longest prefix first, so a lookup prefers the most specific mount
      (``/rootfs2`` over ``/``);
    * for an identical mountpoint declared twice, the *later* layer wins
      (``scan_layers`` lets a later layer shadow an earlier one at the same
      mountpoint), so equal prefixes are ordered later-declared first.
    """
    indexed: list[tuple[str, Path, int]] = []
    for i, layer in enumerate(layers):
        prefix = layer.mount.strip("/").strip()
        indexed.append((prefix, Path(layer.path).resolve(), i))
    indexed.sort(key=lambda m: (len(m[0]), m[2]), reverse=True)
    return [(prefix, base) for prefix, base, _ in indexed]


def _virtual_to_physical(
    vpath: str, mounts: list[tuple[str, Path]]
) -> Optional[Path]:
    """Map an absolute virtual path to its backing physical path via mounts."""
    rel = posixpath.normpath(vpath.lstrip("/"))
    if rel == ".":
        rel = ""
    for prefix, base in mounts:  # longest prefix first
        if prefix == "":
            within = rel
        elif rel == prefix:
            within = ""
        elif rel.startswith(prefix + "/"):
            within = rel[len(prefix) + 1 :]
        else:
            continue
        return base / within if within else base
    return None


def _physical_to_virtual(
    phys: Path, mounts: list[tuple[str, Path]]
) -> Optional[str]:
    """Map a physical path back to its absolute virtual path via mounts.

    Prefers the longest (most specific) physical base so a nested layer wins.
    """
    best: Optional[str] = None
    best_len = -1
    for prefix, base in mounts:
        try:
            within = phys.resolve().relative_to(base)
        except ValueError:
            continue
        base_len = len(str(base))
        if base_len <= best_len:
            continue
        best_len = base_len
        parts = [p for p in (prefix, str(within)) if p and p != "."]
        best = "/" + "/".join(parts) if parts else "/"
    return best


def _parse_composed_conf_file(
    vpath_conf: str,
    mounts: list[tuple[str, Path]],
    paths: list[str],
    seen: set[str],
    visited_files: set[str],
) -> None:
    """Recursively parse an ld.so.conf-style file addressed by virtual path."""
    phys = _virtual_to_physical(vpath_conf, mounts)
    if phys is None:
        return
    phys = phys.resolve()
    key = str(phys)
    if key in visited_files:  # include cycle guard
        return
    visited_files.add(key)

    try:
        text = phys.read_text(errors="replace")
    except OSError:
        return

    vdir = posixpath.dirname(vpath_conf)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("include"):
            parts = line.split(None, 1)
            pattern = parts[1].strip() if len(parts) > 1 else ""
            if not pattern:
                continue
            if os.path.isabs(pattern):
                vpattern = pattern
            else:
                vpattern = posixpath.normpath(posixpath.join(vdir, pattern))
            phys_pattern = _virtual_to_physical(vpattern, mounts)
            if phys_pattern is None:
                continue
            for match in sorted(globmod.glob(str(phys_pattern))):
                match_path = Path(match)
                if not match_path.is_file():
                    continue
                vmatch = _physical_to_virtual(match_path, mounts)
                if vmatch is not None:
                    _parse_composed_conf_file(
                        vmatch, mounts, paths, seen, visited_files
                    )
        else:
            # A directory search path, in the composed (virtual) namespace.
            if line not in seen:
                seen.add(line)
                paths.append(line)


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
    """Resolve DT_NEEDED names to binary ids."""
    # Gather search paths in priority order.
    search_rows = conn.execute(
        "SELECT path FROM lib_search_path WHERE firmware_id = ? ORDER BY priority",
        (firmware_id,),
    ).fetchall()
    search_paths = [row["path"] for row in search_rows]

    # Add default paths that aren't already present.
    existing = set(search_paths)
    for dp in _DEFAULT_SEARCH_PATHS:
        if dp not in existing:
            search_paths.append(dp)

    # Get all unresolved dependencies, along with the consumer's own path and
    # RPATH/RUNPATH so per-binary search directories can be honored.
    rows = conn.execute(
        """SELECT d.binary_id, d.needed_name, b.path AS binary_path, b.rpath
           FROM dependency d
           JOIN binary b ON d.binary_id = b.id
           WHERE b.firmware_id = ? AND d.resolved_id IS NULL""",
        (firmware_id,),
    ).fetchall()

    for row in rows:
        binary_id = row["binary_id"]
        needed_name = row["needed_name"]

        # Resolution follows the dynamic linker's directory order so that a
        # library actually on the search path wins over an arbitrary
        # same-SONAME copy elsewhere in the tree:
        #   1. DT_RPATH / DT_RUNPATH (with $ORIGIN expansion) — authoritative.
        rpath_dirs = _expand_rpath(row["rpath"], row["binary_path"])
        resolved = _find_lib_in_paths(conn, firmware_id, needed_name, rpath_dirs)

        #   2. The global search paths (ld.so.conf + defaults), by filename.
        if resolved is None:
            resolved = _find_lib_in_paths(
                conn, firmware_id, needed_name, search_paths
            )

        #   3. Last resort: a SONAME match anywhere in the indexed tree. This
        #      still recovers vendor libraries in non-standard directories that
        #      the loader itself would only find via rpath/cache.
        if resolved is None:
            lib = queries.find_binary_by_soname(conn, firmware_id, needed_name)
            if lib is not None:
                resolved = lib.id

        if resolved is not None:
            queries.update_dependency_resolved(
                conn, binary_id, needed_name, resolved
            )


def _expand_rpath(rpath: Optional[str], binary_path: str) -> list[str]:
    """Expand a ``:``-joined RPATH/RUNPATH into composed-relative directories.

    ``$ORIGIN`` (and ``${ORIGIN}``) expand to the directory of the consuming
    binary. Leading slashes are stripped so the result matches the
    rootfs-relative paths stored in the index.
    """
    if not rpath:
        return []

    origin = os.path.dirname(binary_path)
    dirs: list[str] = []
    for part in rpath.split(":"):
        part = part.strip()
        if not part:
            continue
        part = part.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
        part = part.lstrip("/")
        if not part:
            continue
        dirs.append(os.path.normpath(part))
    return dirs


def _find_lib_in_paths(
    conn: sqlite3.Connection,
    firmware_id: int,
    lib_name: str,
    search_paths: list[str],
) -> Optional[int]:
    """Try to locate a library by name in the given search paths.

    Indexed binary paths are relative to the rootfs (no leading slash), so
    each search directory is normalised the same way before matching — an
    ``/usr/lib`` entry from ld.so.conf is compared as ``usr/lib``.
    """
    for sp in search_paths:
        rel_dir = sp.strip("/")
        candidate = (rel_dir + "/" + lib_name) if rel_dir else lib_name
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
