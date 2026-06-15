"""SQLite schema definitions for the cross-binary index."""

# v1: base inventory tables. v2: activation/reachability tier (Phase 1.5).
SCHEMA_VERSION = 2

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


# ---------------------------------------------------------------------------
# v2 — Activation / reachability tier (Phase 1.5)
#
# A graph orthogonal to DT_NEEDED: what actually runs, as whom, triggered by what.
# Populated by pluggable per-mechanism providers (systemd, dbus, ...); see
# binventory.activation. exec_binary_id is the join key back to the inventory.
# ---------------------------------------------------------------------------

ACTIVATION_TABLES = """
CREATE TABLE IF NOT EXISTS activation_node (
    id             INTEGER PRIMARY KEY,
    firmware_id    INTEGER NOT NULL REFERENCES firmware(id),
    key            TEXT NOT NULL,            -- provider-stable, cross-provider name
    kind           TEXT NOT NULL,            -- service|socket|dbus|target|device|timer|launch_entry
    provider       TEXT NOT NULL,            -- which provider emitted this
    name           TEXT,
    source_file    TEXT,                     -- rootfs-relative file it came from
    exec_raw       TEXT,                     -- raw ExecStart / command string
    exec_path      TEXT,                     -- argv[0], rootfs-relative
    exec_binary_id INTEGER REFERENCES binary(id),   -- JOIN KEY back to inventory
    trigger        TEXT NOT NULL DEFAULT 'unknown',
    enabled        INTEGER,                  -- 1/0/NULL
    confidence     REAL NOT NULL DEFAULT 1.0,
    run_user       TEXT,
    run_uid        INTEGER,
    run_gid        INTEGER,
    run_caps       TEXT,
    run_selinux    TEXT,
    run_cgroup     TEXT,
    extra          TEXT                      -- provider-specific JSON
);

CREATE TABLE IF NOT EXISTS activation_edge (
    id            INTEGER PRIMARY KEY,
    firmware_id   INTEGER NOT NULL REFERENCES firmware(id),
    src_node_id   INTEGER NOT NULL REFERENCES activation_node(id),
    dst_node_id   INTEGER REFERENCES activation_node(id),
    relation      TEXT NOT NULL,             -- activates|wants|requires|after|before|references
    trigger       TEXT NOT NULL DEFAULT 'unknown',
    confidence    REAL NOT NULL DEFAULT 1.0,
    provider      TEXT
);
"""

ACTIVATION_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_act_node_fw ON activation_node(firmware_id);
CREATE INDEX IF NOT EXISTS idx_act_node_bin ON activation_node(exec_binary_id);
CREATE INDEX IF NOT EXISTS idx_act_node_trigger ON activation_node(firmware_id, trigger);
CREATE INDEX IF NOT EXISTS idx_act_edge_src ON activation_edge(src_node_id);
CREATE INDEX IF NOT EXISTS idx_act_edge_dst ON activation_edge(dst_node_id);
"""

# version -> migration script applied when an existing DB is below that version.
MIGRATIONS = {
    2: ACTIVATION_TABLES + ACTIVATION_INDEXES,
}


def init_schema(conn) -> None:
    """Create base tables/indexes, then apply any pending migrations.

    Idempotent and forward-only. ``schema_version`` records every applied version;
    the current version is ``MAX(version)``. A fresh DB is seeded at v1 (the base
    tables) and then migrated up to ``SCHEMA_VERSION``.
    """
    conn.executescript(CREATE_TABLES)
    conn.executescript(CREATE_INDEXES)

    current = conn.execute(
        "SELECT COALESCE(MAX(version), 0) FROM schema_version"
    ).fetchone()[0]
    if current == 0:
        conn.execute("INSERT INTO schema_version (version) VALUES (1)")
        current = 1

    for version in sorted(MIGRATIONS):
        if version > current:
            conn.executescript(MIGRATIONS[version])
            conn.execute("INSERT INTO schema_version (version) VALUES (?)", (version,))

    conn.commit()
