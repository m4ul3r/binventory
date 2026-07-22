"""Tests for C++ demangling at index time and demangled-aware symbol search."""

from __future__ import annotations

import sqlite3

import pytest

from binventory.db.queries import insert_binary, insert_firmware, insert_symbol
from binventory.indexer.demangle import cxxfilt_available, demangle_names
from binventory.models import BinaryInfo, SecurityInfo, Symbol
from binventory.query.search import find_exports, find_imports

# The symbol from the bug report.
MANGLED = "_Z19PasGetMsgDataOfSizePvS_j17_ESMRetrieveTypes"
DEMANGLED = "PasGetMsgDataOfSize(void*, void*, unsigned int, _ESMRetrieveTypes)"

MANGLED_NS = "_ZN5pumll9ns_helper23PasGetMsgDataOfSize_repEPvS1_j17_ESMRetrieveTypes"

requires_cxxfilt = pytest.mark.skipif(
    not cxxfilt_available(), reason="c++filt / llvm-cxxfilt not available"
)


# ---------------------------------------------------------------------------
# Demangler
# ---------------------------------------------------------------------------


class TestDemangleNames:
    def test_no_mangled_names_skips_subprocess(self):
        # Plain C names never look mangled -> empty mapping, no subprocess.
        assert demangle_names(["malloc", "socket", "printf"]) == {}

    def test_empty_input(self):
        assert demangle_names([]) == {}

    @requires_cxxfilt
    def test_demangles_itanium_symbol(self):
        result = demangle_names([MANGLED])
        assert result.get(MANGLED) == DEMANGLED

    @requires_cxxfilt
    def test_only_returns_changed_names(self):
        # Plain names are dropped even when mixed with mangled ones.
        result = demangle_names(["malloc", MANGLED])
        assert "malloc" not in result
        assert MANGLED in result

    @requires_cxxfilt
    def test_batch_preserves_mapping(self):
        result = demangle_names([MANGLED, MANGLED_NS])
        assert result[MANGLED] == DEMANGLED
        assert result[MANGLED_NS].startswith("pumll::ns_helper::PasGetMsgDataOfSize_rep")


# ---------------------------------------------------------------------------
# Search with demangled names
# ---------------------------------------------------------------------------


def _populate_cpp(conn: sqlite3.Connection) -> int:
    """Insert one binary exporting the mangled C++ symbol with a demangled form."""
    fw_id = insert_firmware(conn, "cpp-fw", "/tmp/rootfs")
    lib = BinaryInfo(
        firmware_id=fw_id,
        path="usr/pana/lib/libNS_FrameworkUnified.so",
        sha256="e1",
        size=1000,
        elf_type="ET_DYN",
        machine="EM_AARCH64",
        security=SecurityInfo(),
    )
    lib_id = insert_binary(conn, lib)
    insert_symbol(
        conn,
        Symbol(
            binary_id=lib_id,
            name=MANGLED,
            is_import=False,
            sym_type="FUNC",
            demangled=DEMANGLED,
        ),
    )
    # A plain C export to make sure it is unaffected.
    insert_symbol(
        conn, Symbol(binary_id=lib_id, name="plain_c_export", is_import=False)
    )
    conn.commit()
    return fw_id


class TestDemangledSearch:
    def test_bare_demangled_name_matches_without_wildcards(self, tmp_db):
        # The core bug: searching the readable name found nothing.
        fw_id = _populate_cpp(tmp_db)
        results = find_exports(tmp_db, fw_id, "PasGetMsgDataOfSize")
        assert len(results) == 1
        r = results[0]
        assert r["symbol_name"] == MANGLED
        assert r["symbol_demangled"] == DEMANGLED

    def test_mangled_name_still_matches(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        results = find_exports(tmp_db, fw_id, MANGLED)
        assert len(results) == 1
        assert results[0]["symbol_name"] == MANGLED

    def test_wildcard_matches_demangled(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        results = find_exports(tmp_db, fw_id, "*GetMsgDataOfSize*")
        assert len(results) == 1

    def test_raw_mode_ignores_demangled(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        # Bare readable name matches nothing when only the mangled column is used.
        assert find_exports(tmp_db, fw_id, "PasGetMsgDataOfSize", mode="raw") == []
        # ...but the mangled string still works.
        assert len(find_exports(tmp_db, fw_id, MANGLED, mode="raw")) == 1

    def test_demangled_mode_ignores_mangled(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        assert len(find_exports(tmp_db, fw_id, "PasGetMsgDataOfSize", mode="demangled")) == 1
        assert find_exports(tmp_db, fw_id, MANGLED, mode="demangled") == []

    def test_full_demangled_with_params_matches(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        results = find_exports(tmp_db, fw_id, DEMANGLED)
        assert len(results) == 1

    def test_plain_c_symbol_has_no_demangled(self, tmp_db):
        fw_id = _populate_cpp(tmp_db)
        results = find_exports(tmp_db, fw_id, "plain_c_export")
        assert len(results) == 1
        assert results[0]["symbol_demangled"] is None

    def test_imports_search_matches_demangled(self, tmp_db):
        fw_id = insert_firmware(tmp_db, "imp-fw", "/tmp/rootfs")
        b = BinaryInfo(
            firmware_id=fw_id, path="bin/app", sha256="i1", size=10,
            elf_type="ET_EXEC", machine="EM_X86_64", security=SecurityInfo(),
        )
        bid = insert_binary(tmp_db, b)
        insert_symbol(
            tmp_db,
            Symbol(binary_id=bid, name=MANGLED, is_import=True, demangled=DEMANGLED),
        )
        tmp_db.commit()
        results = find_imports(tmp_db, fw_id, "PasGetMsgDataOfSize")
        assert len(results) == 1
        assert results[0]["symbol_demangled"] == DEMANGLED
