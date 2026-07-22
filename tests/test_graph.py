"""Tests for the FirmwareGraph dependency graph module."""

from __future__ import annotations

import sqlite3

import pytest

from binventory.db.queries import (
    insert_binary,
    insert_dependency,
    insert_firmware,
)
from binventory.models import (
    BinaryInfo,
    Dependency,
    FilePermissions,
    SecurityInfo,
)
from binventory.query.graph import FirmwareGraph


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_graph(conn: sqlite3.Connection) -> tuple[int, FirmwareGraph]:
    """Insert a small firmware and build a graph.

    Layout:
        /usr/bin/app    (ET_EXEC)  depends on libB
        /usr/lib/libB   (ET_DYN)   depends on libC
        /usr/lib/libC   (ET_DYN)   no deps
        /usr/bin/tool   (ET_EXEC)  depends on libC
        /usr/bin/standalone (ET_EXEC) no deps

    Dependency tree::

        app  -->  libB  -->  libC  <--  tool
        standalone (isolated)
    """
    fw_id = insert_firmware(conn, "graph-fw", "/tmp/rootfs")

    app = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/bin/app",
        sha256="a1",
        size=1000,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    app_id = insert_binary(conn, app)

    libB = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/lib/libB",
        sha256="b1",
        size=2000,
        elf_type="ET_DYN",
        machine="EM_AARCH64",
        soname="libB.so",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    libB_id = insert_binary(conn, libB)

    libC = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/lib/libC",
        sha256="c1",
        size=3000,
        elf_type="ET_DYN",
        machine="EM_AARCH64",
        soname="libC.so",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    libC_id = insert_binary(conn, libC)

    tool = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/bin/tool",
        sha256="d1",
        size=500,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    tool_id = insert_binary(conn, tool)

    standalone = BinaryInfo(
        firmware_id=fw_id,
        path="/usr/bin/standalone",
        sha256="e1",
        size=400,
        elf_type="ET_EXEC",
        machine="EM_AARCH64",
        security=SecurityInfo(nx=True, pie=True, relro="full", canary=True),
        permissions=FilePermissions(mode=0o755),
    )
    standalone_id = insert_binary(conn, standalone)

    # app -> libB -> libC, tool -> libC
    insert_dependency(conn, Dependency(binary_id=app_id, needed_name="libB.so", resolved_id=libB_id))
    insert_dependency(conn, Dependency(binary_id=libB_id, needed_name="libC.so", resolved_id=libC_id))
    insert_dependency(conn, Dependency(binary_id=tool_id, needed_name="libC.so", resolved_id=libC_id))

    conn.commit()

    graph = FirmwareGraph(conn, fw_id)
    return fw_id, graph


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestTransitiveDeps:
    def test_direct_dep(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        deps = graph.transitive_deps("/usr/bin/tool")
        assert deps == {"/usr/lib/libC"}

    def test_two_levels(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        deps = graph.transitive_deps("/usr/bin/app")
        assert deps == {"/usr/lib/libB", "/usr/lib/libC"}

    def test_leaf_has_no_deps(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        deps = graph.transitive_deps("/usr/lib/libC")
        assert deps == set()

    def test_standalone_has_no_deps(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        deps = graph.transitive_deps("/usr/bin/standalone")
        assert deps == set()


class TestReverseDeps:
    def test_libC_reverse(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        rdeps = graph.reverse_deps("/usr/lib/libC")
        # app (transitively via libB), libB (directly), tool (directly)
        assert rdeps == {"/usr/bin/app", "/usr/lib/libB", "/usr/bin/tool"}

    def test_libB_reverse(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        rdeps = graph.reverse_deps("/usr/lib/libB")
        assert rdeps == {"/usr/bin/app"}

    def test_executable_has_no_reverse(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        rdeps = graph.reverse_deps("/usr/bin/app")
        assert rdeps == set()


class TestImpactAnalysis:
    def test_libC_impact(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        result = graph.impact_analysis("/usr/lib/libC")
        assert result["binary_path"] == "/usr/lib/libC"
        assert set(result["affected_binaries"]) == {
            "/usr/bin/app", "/usr/lib/libB", "/usr/bin/tool"
        }
        # Only ET_EXEC binaries in affected_executables
        assert set(result["affected_executables"]) == {
            "/usr/bin/app", "/usr/bin/tool"
        }
        assert result["total_affected"] == 3

    def test_libB_impact(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        result = graph.impact_analysis("/usr/lib/libB")
        assert result["total_affected"] == 1
        assert result["affected_binaries"] == ["/usr/bin/app"]
        assert result["affected_executables"] == ["/usr/bin/app"]


class TestMostCriticalLibraries:
    def test_ranking(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        critical = graph.most_critical_libraries(top_n=10)
        # libC has in-degree 2 (from libB and tool), libB has in-degree 1 (from app)
        assert len(critical) == 2
        assert critical[0] == ("/usr/lib/libC", 2)
        assert critical[1] == ("/usr/lib/libB", 1)

    def test_top_n_limits(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        critical = graph.most_critical_libraries(top_n=1)
        assert len(critical) == 1
        assert critical[0][0] == "/usr/lib/libC"


class TestConnectedComponents:
    def test_components(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        comps = graph.connected_components()
        # standalone is isolated, the rest form a connected component
        assert len(comps) == 2
        # Find the big component and the singleton
        sizes = sorted(len(c) for c in comps)
        assert sizes == [1, 4]
        # The singleton should be standalone
        singleton = [c for c in comps if len(c) == 1][0]
        assert singleton == {"/usr/bin/standalone"}


class TestNodeNotFound:
    def test_transitive_deps_raises(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        with pytest.raises(ValueError, match="not found in the dependency graph"):
            graph.transitive_deps("/nonexistent/binary")

    def test_reverse_deps_raises(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        with pytest.raises(ValueError, match="not found in the dependency graph"):
            graph.reverse_deps("/nonexistent/binary")

    def test_impact_analysis_raises(self, tmp_db):
        _, graph = _build_graph(tmp_db)
        with pytest.raises(ValueError, match="not found in the dependency graph"):
            graph.impact_analysis("/nonexistent/binary")
