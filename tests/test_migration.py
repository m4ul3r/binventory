"""Back-compat: pre-existing DBs without the source_path column still work (P3)."""

from __future__ import annotations

from pathlib import Path

from binventory.db.connection import connect
from binventory.db.queries import get_binary_by_path
from binventory.db.schema import init_schema

# A legacy 'binary' table as it existed before source_path was added.
_LEGACY_BINARY = """
CREATE TABLE binary (
    id INTEGER PRIMARY KEY, firmware_id INTEGER NOT NULL, path TEXT NOT NULL,
    sha256 TEXT NOT NULL, size INTEGER NOT NULL, elf_type TEXT NOT NULL,
    machine TEXT NOT NULL, soname TEXT,
    is_symlink INTEGER NOT NULL DEFAULT 0, symlink_target_id INTEGER,
    file_mode INTEGER NOT NULL DEFAULT 0, file_uid INTEGER NOT NULL DEFAULT 0,
    file_gid INTEGER NOT NULL DEFAULT 0, is_setuid INTEGER NOT NULL DEFAULT 0,
    is_setgid INTEGER NOT NULL DEFAULT 0, is_world_writable INTEGER NOT NULL DEFAULT 0,
    nx INTEGER, pie INTEGER, relro TEXT, canary INTEGER, fortify INTEGER, rpath TEXT,
    bndb_path TEXT, bn_analyzed INTEGER NOT NULL DEFAULT 0,
    bn_func_count INTEGER, bn_analyzed_at TEXT
);
"""


def _make_legacy_db(path: Path) -> None:
    # Use the project's own connect() so the file is WAL-mode, matching a real
    # pre-existing database (a plain rollback-journal file cannot be opened
    # read-only because connect() issues PRAGMA journal_mode=WAL).
    conn = connect(path)
    conn.execute(_LEGACY_BINARY)
    conn.execute(
        "INSERT INTO binary (id, firmware_id, path, sha256, size, elf_type, machine) "
        "VALUES (1, 1, 'bin/sh', 'abc', 10, 'ET_EXEC', 'EM_X86_64')"
    )
    conn.commit()
    conn.close()


def test_readonly_query_on_legacy_db(tmp_path: Path) -> None:
    """A legacy DB opened read-only reads without KeyError; source_path is None."""
    db = tmp_path / "legacy.db"
    _make_legacy_db(db)

    conn = connect(db, readonly=True)
    b = get_binary_by_path(conn, 1, "bin/sh")
    conn.close()

    assert b is not None
    assert b.source_path is None


def test_migration_adds_column(tmp_path: Path) -> None:
    """Opening a legacy DB for write adds the source_path column."""
    db = tmp_path / "legacy.db"
    _make_legacy_db(db)

    conn = connect(db)
    init_schema(conn)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(binary)").fetchall()}
    conn.close()

    assert "source_path" in cols
