"""Persistence + read queries for the activation graph.

Keeps the SQL in one place (mirrors db/queries.py style). Node keys are resolved to
row ids at insert time; an edge that references a key with no emitted node gets a
synthetic stub node so the edge (e.g. ``After=network.target`` where network.target
has no unit file) is still recorded.
"""

from __future__ import annotations

import json
import sqlite3

from .model import ROOT_TRIGGERS, ActivationEdge, ActivationNode


# --- index load (resolver input) -------------------------------------------------

def load_binary_path_index(conn: sqlite3.Connection, firmware_id: int) -> dict[str, int]:
    rows = conn.execute(
        "SELECT id, path FROM binary WHERE firmware_id = ?", (firmware_id,)
    ).fetchall()
    return {row["path"]: row["id"] for row in rows}


# --- write -----------------------------------------------------------------------

def clear_activation(conn: sqlite3.Connection, firmware_id: int) -> None:
    conn.execute("DELETE FROM activation_edge WHERE firmware_id = ?", (firmware_id,))
    conn.execute("DELETE FROM activation_node WHERE firmware_id = ?", (firmware_id,))


def persist(
    conn: sqlite3.Connection,
    firmware_id: int,
    nodes: list[ActivationNode],
    edges: list[ActivationEdge],
) -> None:
    # dedupe nodes by key (first wins -> structured providers beat the fallback,
    # since the orchestrator concatenates structured nodes first)
    deduped: dict[str, ActivationNode] = {}
    for n in nodes:
        deduped.setdefault(n.key, n)

    key_to_id: dict[str, int] = {}
    for n in deduped.values():
        key_to_id[n.key] = _insert_node(conn, firmware_id, n)

    for e in edges:
        src = key_to_id.get(e.src_key) or _stub(conn, firmware_id, e.src_key, key_to_id)
        dst = None
        if e.dst_key:
            dst = key_to_id.get(e.dst_key) or _stub(conn, firmware_id, e.dst_key, key_to_id)
        conn.execute(
            """INSERT INTO activation_edge
               (firmware_id, src_node_id, dst_node_id, relation, trigger, confidence, provider)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (firmware_id, src, dst, e.relation.value, e.trigger.value, e.confidence, e.provider),
        )


def _insert_node(conn: sqlite3.Connection, firmware_id: int, n: ActivationNode) -> int:
    cur = conn.execute(
        """INSERT INTO activation_node
           (firmware_id, key, kind, provider, name, source_file, exec_raw, exec_path,
            exec_binary_id, trigger, enabled, confidence,
            run_user, run_uid, run_gid, run_caps, run_selinux, run_cgroup, extra)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            firmware_id, n.key, n.kind.value, n.provider, n.name, n.source_file,
            n.exec_raw, n.exec_path, n.exec_binary_id, n.trigger.value,
            None if n.enabled is None else int(n.enabled), n.confidence,
            n.run_as.user, n.run_as.uid, n.run_as.gid, n.run_as.caps,
            n.run_as.selinux, n.run_as.cgroup,
            json.dumps(n.extra) if n.extra else None,
        ),
    )
    return cur.lastrowid


def _stub(conn, firmware_id, key, key_to_id) -> int:
    cur = conn.execute(
        """INSERT INTO activation_node (firmware_id, key, kind, provider, name, confidence)
           VALUES (?, ?, 'target', 'synthetic', ?, 0.5)""",
        (firmware_id, key, key),
    )
    key_to_id[key] = cur.lastrowid
    return cur.lastrowid


# --- read ------------------------------------------------------------------------

def activation_for_binary(conn: sqlite3.Connection, firmware_id: int, path: str):
    return conn.execute(
        """SELECT n.* FROM activation_node n
           JOIN binary b ON n.exec_binary_id = b.id
           WHERE b.firmware_id = ? AND b.path = ?
           ORDER BY n.confidence DESC""",
        (firmware_id, path),
    ).fetchall()


def reachable_nodes(conn: sqlite3.Connection, firmware_id: int):
    """Nodes reachable from a root trigger via activates/wants/requires edges."""
    placeholders = ", ".join("?" for _ in ROOT_TRIGGERS)
    query = f"""
        WITH RECURSIVE reach(id) AS (
            SELECT id FROM activation_node
            WHERE firmware_id = ? AND trigger IN ({placeholders})
            UNION
            SELECT e.dst_node_id
            FROM activation_edge e JOIN reach r ON e.src_node_id = r.id
            WHERE e.dst_node_id IS NOT NULL
              AND e.relation IN ('activates', 'wants', 'requires')
        )
        SELECT n.* FROM activation_node n
        WHERE n.firmware_id = ? AND n.id IN (SELECT id FROM reach)
        ORDER BY n.trigger, n.name
    """
    return conn.execute(query, (firmware_id, *ROOT_TRIGGERS, firmware_id)).fetchall()


# Imports that mark a binary as a *service* (listens / does IPC) rather than a CLI
# tool — used to rank the orphan list so daemons launched by an unparsed mechanism
# float to the top instead of drowning in coreutils.
_SERVICE_IMPORTS = (
    "bind", "listen", "accept", "recv", "recvfrom", "recvmsg",
    "dbus_bus_get", "dbus_bus_request_name", "dbus_connection_send",
    "dbus_connection_read_write_dispatch", "g_bus_own_name", "g_dbus_connection_new",
    "sd_listen_fds", "sd_bus_open_system",
)


def orphan_executables(conn: sqlite3.Connection, firmware_id: int):
    """Programs that NO activation node launches — ranked by daemon-likeness.

    Excludes shared libraries (``soname IS NULL``) and relocatables, so this is
    *programs*, not the whole binary list. Each row carries ``service_like`` (it
    imports a listen/IPC symbol), so the genuinely interesting orphans — daemons
    started by a mechanism no provider parses yet — sort to the top, above the
    coreutils/CLI noise. This ordered list is the worklist for the next provider.
    """
    placeholders = ", ".join("?" for _ in _SERVICE_IMPORTS)
    query = f"""
        SELECT b.path, b.elf_type,
               EXISTS(
                   SELECT 1 FROM symbol s
                   WHERE s.binary_id = b.id AND s.is_import = 1
                     AND s.name IN ({placeholders})
               ) AS service_like
        FROM binary b
        WHERE b.firmware_id = ?
          AND b.is_symlink = 0
          AND b.elf_type != 'ET_REL'
          AND b.soname IS NULL                  -- exclude shared libraries
          AND (b.file_mode & 73) != 0           -- any execute bit (0o111)
          AND b.id NOT IN (
              SELECT exec_binary_id FROM activation_node
              WHERE firmware_id = ? AND exec_binary_id IS NOT NULL
          )
        ORDER BY service_like DESC, b.path
    """
    return conn.execute(query, (*_SERVICE_IMPORTS, firmware_id, firmware_id)).fetchall()
