"""Orchestrate the full Phase 1 indexing pipeline."""

from __future__ import annotations

import sys
import sqlite3
from pathlib import Path

from binventory.db.connection import create_database, transaction
from binventory.db import queries
from binventory.models import BinaryInfo, Dependency, LibSearchPath

from .scanner import scan_rootfs
from .elf_parser import parse_elf
from .linker import parse_ld_so_conf, resolve_dependencies


def build_index(
    rootfs: Path, output_dir: Path, name: str, force: bool = False
) -> Path:
    """Run the full Phase 1 indexing pipeline.

    1. Create/open SQLite database at ``output_dir/binventory.db``.
    2. Insert firmware record.
    3. Scan rootfs for ELF files.
    4. Parse each ELF, insert binary + symbols + dependencies.
    5. Resolve symlink targets.
    6. Parse ``ld.so.conf``, resolve library dependencies.
    7. Resolve symbol imports to exports.
    8. Return path to database.
    """
    rootfs = rootfs.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    db_path = output_dir / "binventory.db"

    conn = create_database(db_path)

    try:
        firmware_id = _prepare_firmware(conn, name, rootfs, force)

        # --- Stage 1: Scan ---
        _print_status("Scanning rootfs...")
        scan_results = list(scan_rootfs(rootfs))
        _print_status(f"  Found {len(scan_results)} ELF files")

        # --- Stage 2: Parse ELF headers and insert ---
        _print_status("Parsing ELF headers...")
        # Map from rel_path -> binary database id, for symlink resolution.
        path_to_id: dict[str, int] = {}
        # Map from sha256 -> binary database id, for symlink target resolution.
        sha256_to_id: dict[str, int] = {}
        # Track symlinks to resolve after all binaries are inserted.
        symlink_entries: list[tuple[int, str, str | None]] = []

        with transaction(conn) as txn:
            for sr in scan_results:
                elf_result = parse_elf(Path(sr.abs_path))

                binary_info = BinaryInfo(
                    firmware_id=firmware_id,
                    path=sr.rel_path,
                    sha256=sr.sha256,
                    size=sr.size,
                    elf_type=elf_result.elf_type,
                    machine=elf_result.machine,
                    soname=elf_result.soname,
                    is_symlink=sr.is_symlink,
                    permissions=sr.permissions,
                    security=elf_result.security,
                )

                binary_id = queries.insert_binary(txn, binary_info)
                path_to_id[sr.rel_path] = binary_id

                if not sr.is_symlink:
                    sha256_to_id[sr.sha256] = binary_id

                if sr.is_symlink and sr.symlink_target is not None:
                    symlink_entries.append(
                        (binary_id, sr.sha256, sr.symlink_target)
                    )

                # Insert symbols.
                for sym in elf_result.imports:
                    sym.binary_id = binary_id
                for sym in elf_result.exports:
                    sym.binary_id = binary_id

                all_syms = elf_result.imports + elf_result.exports
                if all_syms:
                    queries.insert_symbols_batch(txn, all_syms)

                # Insert dependencies.
                deps = [
                    Dependency(
                        binary_id=binary_id,
                        needed_name=needed,
                    )
                    for needed in elf_result.needed
                ]
                if deps:
                    queries.insert_dependencies_batch(txn, deps)

        # --- Stage 3: Resolve symlink targets ---
        _print_status("Resolving symlink targets...")
        with transaction(conn) as txn:
            for sym_id, sym_sha256, sym_target in symlink_entries:
                # Try to resolve by path first.
                target_id = path_to_id.get(sym_target)
                if target_id is None:
                    # Fall back to sha256 matching.
                    target_id = sha256_to_id.get(sym_sha256)
                if target_id is not None and target_id != sym_id:
                    queries.update_symlink_target(txn, sym_id, target_id)

        # --- Stage 4: Parse ld.so.conf and insert search paths ---
        _print_status("Resolving dependencies...")
        with transaction(conn) as txn:
            ld_paths = parse_ld_so_conf(rootfs)
            for priority, path in enumerate(ld_paths):
                queries.insert_lib_search_path(
                    txn,
                    LibSearchPath(
                        firmware_id=firmware_id,
                        path=path,
                        priority=priority,
                        source="ld.so.conf",
                    ),
                )

            # Insert default paths with lower priority.
            default_start = len(ld_paths)
            for i, dp in enumerate(
                ["/lib", "/usr/lib", "/lib64", "/usr/lib64"]
            ):
                queries.insert_lib_search_path(
                    txn,
                    LibSearchPath(
                        firmware_id=firmware_id,
                        path=dp,
                        priority=default_start + i,
                        source="default",
                    ),
                )

        # --- Stage 5: Resolve DT_NEEDED + symbol resolution ---
        with transaction(conn) as txn:
            resolve_dependencies(txn, firmware_id, rootfs)

        # --- Stage 6: Activation / reachability graph (Phase 1.5) ---
        # Best-effort: a provider bug must never break the inventory index.
        _print_status("Building activation graph...")
        try:
            from binventory.activation.orchestrator import build_activation

            coverage = build_activation(conn, firmware_id, rootfs)
            for c in coverage:
                if c.detected:
                    _print_status(
                        f"  {c.provider}: {c.nodes} nodes, {c.edges} edges"
                    )
        except Exception as exc:  # noqa: BLE001 — never fatal
            _print_status(f"  activation graph skipped: {exc}")

        _print_status("Indexing complete.")

    finally:
        conn.close()

    return db_path


def _prepare_firmware(
    conn: sqlite3.Connection,
    name: str,
    rootfs: Path,
    force: bool,
) -> int:
    """Insert (or re-create if *force*) the firmware record."""
    rootfs_str = str(rootfs)

    existing = queries.get_firmware_by_name(conn, name)
    if existing is not None:
        if force:
            # Delete all data for this firmware and re-create.
            firmware_id = existing["id"]
            _delete_firmware_data(conn, firmware_id)
            conn.commit()
            return firmware_id
        else:
            return existing["id"]

    return queries.insert_firmware(conn, name, rootfs_str)


def _delete_firmware_data(conn: sqlite3.Connection, firmware_id: int) -> None:
    """Remove all indexed data for a firmware so it can be re-indexed.

    Deletes every table that references ``binary``/``firmware`` before the
    ``binary`` rows themselves, so the FK constraints (enforced via
    ``PRAGMA foreign_keys=ON``) hold at each step. Note the maintenance
    coupling: any new table that references ``binary`` must be cleared here
    too — the v2 activation tables are an example.
    """
    # symbol_resolution -> symbol -> binary
    conn.execute(
        """DELETE FROM symbol_resolution WHERE import_symbol_id IN (
            SELECT id FROM symbol WHERE binary_id IN (
                SELECT id FROM binary WHERE firmware_id = ?
            )
        )""",
        (firmware_id,),
    )
    conn.execute(
        """DELETE FROM symbol WHERE binary_id IN (
            SELECT id FROM binary WHERE firmware_id = ?
        )""",
        (firmware_id,),
    )
    conn.execute(
        """DELETE FROM dependency WHERE binary_id IN (
            SELECT id FROM binary WHERE firmware_id = ?
        )""",
        (firmware_id,),
    )
    # v2 activation tier: activation_edge -> activation_node -> binary.
    conn.execute(
        "DELETE FROM activation_edge WHERE firmware_id = ?", (firmware_id,)
    )
    conn.execute(
        "DELETE FROM activation_node WHERE firmware_id = ?", (firmware_id,)
    )
    conn.execute(
        "DELETE FROM lib_search_path WHERE firmware_id = ?", (firmware_id,)
    )
    # binary.symlink_target_id is self-referential; break those links first so
    # the bulk delete below is independent of SQLite's intra-statement row order.
    conn.execute(
        "UPDATE binary SET symlink_target_id = NULL WHERE firmware_id = ?",
        (firmware_id,),
    )
    conn.execute("DELETE FROM binary WHERE firmware_id = ?", (firmware_id,))


def _print_status(msg: str) -> None:
    """Print a progress message to stderr."""
    print(msg, file=sys.stderr)
