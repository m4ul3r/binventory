"""SQLite schema definitions for the cross-binary index."""

SCHEMA_VERSION = 1

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS firmware (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    rootfs_path TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(rootfs_path)
);

CREATE TABLE IF NOT EXISTS binary (
    id                  INTEGER PRIMARY KEY,
    firmware_id         INTEGER NOT NULL REFERENCES firmware(id),
    path                TEXT NOT NULL,
    sha256              TEXT NOT NULL,
    size                INTEGER NOT NULL,
    elf_type            TEXT NOT NULL,
    machine             TEXT NOT NULL,
    soname              TEXT,
    source_path         TEXT,
    is_symlink          INTEGER NOT NULL DEFAULT 0,
    symlink_target_id   INTEGER REFERENCES binary(id),
    file_mode           INTEGER NOT NULL DEFAULT 0,
    file_uid            INTEGER NOT NULL DEFAULT 0,
    file_gid            INTEGER NOT NULL DEFAULT 0,
    is_setuid           INTEGER NOT NULL DEFAULT 0,
    is_setgid           INTEGER NOT NULL DEFAULT 0,
    is_world_writable   INTEGER NOT NULL DEFAULT 0,
    nx                  INTEGER,
    pie                 INTEGER,
    relro               TEXT,
    canary              INTEGER,
    fortify             INTEGER,
    rpath               TEXT,
    bndb_path           TEXT,
    bn_analyzed         INTEGER NOT NULL DEFAULT 0,
    bn_func_count       INTEGER,
    bn_analyzed_at      TEXT,
    UNIQUE(firmware_id, path)
);

CREATE TABLE IF NOT EXISTS dependency (
    binary_id   INTEGER NOT NULL REFERENCES binary(id),
    needed_name TEXT NOT NULL,
    resolved_id INTEGER REFERENCES binary(id),
    PRIMARY KEY (binary_id, needed_name)
);

CREATE TABLE IF NOT EXISTS symbol (
    id          INTEGER PRIMARY KEY,
    binary_id   INTEGER NOT NULL REFERENCES binary(id),
    name        TEXT NOT NULL,
    is_import   INTEGER NOT NULL,
    sym_type    TEXT,
    binding     TEXT,
    size        INTEGER DEFAULT 0,
    address     INTEGER DEFAULT 0,
    demangled   TEXT
);

CREATE TABLE IF NOT EXISTS symbol_resolution (
    import_symbol_id  INTEGER NOT NULL REFERENCES symbol(id),
    export_symbol_id  INTEGER NOT NULL REFERENCES symbol(id),
    PRIMARY KEY (import_symbol_id, export_symbol_id)
);

CREATE TABLE IF NOT EXISTS lib_search_path (
    firmware_id INTEGER NOT NULL REFERENCES firmware(id),
    path        TEXT NOT NULL,
    priority    INTEGER NOT NULL,
    source      TEXT,
    PRIMARY KEY (firmware_id, path)
);
"""

CREATE_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_binary_firmware ON binary(firmware_id);
CREATE INDEX IF NOT EXISTS idx_binary_soname ON binary(soname) WHERE soname IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_binary_elf_type ON binary(elf_type);
CREATE INDEX IF NOT EXISTS idx_binary_sha256 ON binary(sha256);
CREATE INDEX IF NOT EXISTS idx_dependency_needed ON dependency(needed_name);
CREATE INDEX IF NOT EXISTS idx_dependency_resolved ON dependency(resolved_id);
CREATE INDEX IF NOT EXISTS idx_symbol_name ON symbol(name);
CREATE INDEX IF NOT EXISTS idx_symbol_binary_import ON symbol(binary_id, is_import);
CREATE INDEX IF NOT EXISTS idx_symbol_demangled ON symbol(demangled) WHERE demangled IS NOT NULL;
"""


def init_schema(conn) -> None:
    """Create all tables and indexes. Safe to call multiple times."""
    conn.executescript(CREATE_TABLES)
    conn.executescript(CREATE_INDEXES)
    _migrate(conn)
    # Set schema version if not present
    cur = conn.execute("SELECT COUNT(*) FROM schema_version")
    if cur.fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,)
        )
    conn.commit()


def _migrate(conn) -> None:
    """Apply in-place additive migrations to pre-existing databases.

    Columns added after the initial release are appended here so older
    ``binventory.db`` files keep working without a full re-index.
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(binary)").fetchall()}
    if "source_path" not in cols:
        conn.execute("ALTER TABLE binary ADD COLUMN source_path TEXT")
