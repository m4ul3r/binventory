"""Tests for the query engine: search, attack surface, and engine dispatch."""

from __future__ import annotations

import sqlite3

import pytest

from binventory.db.queries import (
    insert_binary,
    insert_dependency,
    insert_firmware,
    insert_symbol,
)
from binventory.models import (
    BinaryInfo,
    Dependency,
    FilePermissions,
    SecurityInfo,
    Symbol,
)
from binventory.query.attack_surface import (
    network_facing_binaries,
    privileged_binaries,
    security_overview,
    unsafe_function_users,
    weak_security_binaries,
)
from binventory.query.search import find_binaries_importing, find_exports, find_imports


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _populate(conn: sqlite3.Connection) -> int:
    """Insert a sample firmware with binaries, symbols, and dependencies.

    Layout:
        /usr/bin/httpd      ET_EXEC  (imports: socket, bind, listen, accept, gets, strcpy)
        /usr/bin/cli         ET_EXEC  (imports: system, popen)
        /usr/lib/libc.so     ET_DYN   (exports: socket, bind, listen, accept, gets, strcpy, system, popen, printf)
        /usr/sbin/admin      ET_EXEC  setuid (imports: connect, send)

    httpd  depends on libc.so
    cli    depends on libc.so
    admin  depends on libc.so

    Returns the firmware_id.
    """
    fw_id = insert_firmware(conn, "test-fw", "/tmp/rootfs")

    # --- httpd ---
    httpd = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/bin/httpd",
        sha256="aaa",
        size=100_000,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=False, relro="partial", canary=False),
        permissions=FilePermissions(mode=0o755),
    )
    httpd_id = insert_binary(conn, httpd)

    # --- cli ---
    cli = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/bin/cli",
        sha256="bbb",
        size=50_000,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    cli_id = insert_binary(conn, cli)

    # --- libc.so ---
    libc = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/lib/libc.so",
        sha256="ccc",
        size=1_000_000,
        elf_type="ET_DYN",
        machine="EM_AARCH64",
        soname="libc.so",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    libc_id = insert_binary(conn, libc)

    # --- admin (setuid) ---
    admin = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/sbin/admin",
        sha256="ddd",
        size=20_000,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=False, relro="none", canary=False),
        permissions=FilePermissions(mode=0o4755, is_setuid=True),
    )
    admin_id = insert_binary(conn, admin)

    # --- imports for httpd ---
    for name in ["socket", "bind", "listen", "accept", "gets", "strcpy"]:
        insert_symbol(conn, Symbol(binary_id=httpd_id, name=name, is_import=True, sym_type="FUNC"))

    # --- imports for cli ---
    for name in ["system", "popen"]:
        insert_symbol(conn, Symbol(binary_id=cli_id, name=name, is_import=True, sym_type="FUNC"))

    # --- imports for admin ---
    for name in ["connect", "send"]:
        insert_symbol(conn, Symbol(binary_id=admin_id, name=name, is_import=True, sym_type="FUNC"))

    # --- exports for libc.so ---
    for name in ["socket", "bind", "listen", "accept", "gets", "strcpy", "system", "popen", "printf"]:
        insert_symbol(conn, Symbol(binary_id=libc_id, name=name, is_import=False, sym_type="FUNC"))

    # --- dependencies ---
    insert_dependency(conn, Dependency(binary_id=httpd_id, needed_name="libc.so", resolved_id=libc_id))
    insert_dependency(conn, Dependency(binary_id=cli_id, needed_name="libc.so", resolved_id=libc_id))
    insert_dependency(conn, Dependency(binary_id=admin_id, needed_name="libc.so", resolved_id=libc_id))

    conn.commit()
    return fw_id


# ---------------------------------------------------------------------------
# Tests: search
# ---------------------------------------------------------------------------


class TestFindImports:
    def test_exact_match(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_imports(tmp_db, fw_id, "socket")
        assert len(results) == 1
        assert results[0]["binary_path"] == "/usr/bin/httpd"
        assert results[0]["symbol_name"] == "socket"

    def test_glob_wildcard(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_imports(tmp_db, fw_id, "s*")
        # Should match: socket, strcpy, system, send
        names = {r["symbol_name"] for r in results}
        assert names == {"socket", "strcpy", "system", "send"}

    def test_pipe_alternation(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_imports(tmp_db, fw_id, "system|popen")
        names = {r["symbol_name"] for r in results}
        assert names == {"system", "popen"}
        # Both come from cli
        paths = {r["binary_path"] for r in results}
        assert paths == {"/usr/bin/cli"}

    def test_no_match(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_imports(tmp_db, fw_id, "nonexistent_symbol")
        assert results == []


class TestFindExports:
    def test_exact_match(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_exports(tmp_db, fw_id, "printf")
        assert len(results) == 1
        assert results[0]["binary_path"] == "/usr/lib/libc.so"
        assert results[0]["symbol_name"] == "printf"

    def test_glob_wildcard(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_exports(tmp_db, fw_id, "s*")
        names = {r["symbol_name"] for r in results}
        assert names == {"socket", "strcpy", "system"}

    def test_pipe_alternation(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_exports(tmp_db, fw_id, "gets|popen|printf")
        names = {r["symbol_name"] for r in results}
        assert names == {"gets", "popen", "printf"}


class TestFindBinariesImporting:
    def test_single_symbol(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_binaries_importing(tmp_db, fw_id, ["socket"])
        assert len(results) == 1
        assert results[0]["binary_path"] == "/usr/bin/httpd"
        assert "socket" in results[0]["matched_symbols"]

    def test_multiple_symbols(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = find_binaries_importing(tmp_db, fw_id, ["system", "socket"])
        paths = {r["binary_path"] for r in results}
        assert paths == {"/usr/bin/httpd", "/usr/bin/cli"}


# ---------------------------------------------------------------------------
# Tests: attack surface
# ---------------------------------------------------------------------------


class TestSecurityOverview:
    def test_counts(self, tmp_db):
        fw_id = _populate(tmp_db)
        overview = security_overview(tmp_db, fw_id)
        assert overview["total_binaries"] == 4
        assert overview["by_type"]["ET_EXEC"] == 3
        assert overview["by_type"]["ET_DYN"] == 1
        # PIE: cli + libc = 2
        assert overview["with_pie"] == 2
        # NX: all 4
        assert overview["with_nx"] == 4
        # Canary: cli + libc = 2
        assert overview["with_canary"] == 2
        # Full RELRO: cli + libc = 2
        assert overview["with_full_relro"] == 2
        # setuid: admin
        assert overview["setuid"] == 1
        # dangerous imports: httpd (gets, strcpy), cli (system, popen)
        assert overview["with_dangerous_imports"] == 2


class TestNetworkFacingBinaries:
    def test_finds_network(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = network_facing_binaries(tmp_db, fw_id)
        paths = {r["binary_path"] for r in results}
        assert "/usr/bin/httpd" in paths
        assert "/usr/sbin/admin" in paths


class TestUnsafeFunctionUsers:
    def test_finds_unsafe(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = unsafe_function_users(tmp_db, fw_id)
        paths = {r["binary_path"] for r in results}
        assert "/usr/bin/httpd" in paths
        assert "/usr/bin/cli" in paths


class TestPrivilegedBinaries:
    def test_finds_setuid(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = privileged_binaries(tmp_db, fw_id)
        assert len(results) == 1
        assert results[0]["binary_path"] == "/usr/sbin/admin"
        assert results[0]["is_setuid"] is True


class TestWeakSecurityBinaries:
    def test_finds_weak(self, tmp_db):
        fw_id = _populate(tmp_db)
        results = weak_security_binaries(tmp_db, fw_id)
        paths = {r["binary_path"] for r in results}
        # httpd: no PIE, no canary, partial relro
        assert "/usr/bin/httpd" in paths
        # admin: no PIE, no canary, no relro
        assert "/usr/sbin/admin" in paths
        # cli: all good -- should NOT be in the list
        assert "/usr/bin/cli" not in paths
