"""Tests for the linker module (ld.so.conf parsing and dependency resolution)."""

from __future__ import annotations

from pathlib import Path

import pytest

from binventory.db import queries
from binventory.indexer.linker import (
    parse_ld_so_conf,
    resolve_dependencies,
    _expand_rpath,
)
from binventory.models import BinaryInfo, Dependency, LibSearchPath, SecurityInfo


class TestParseLdSoConf:
    """Tests for parse_ld_so_conf()."""

    def test_simple_paths(self, tmp_path: Path) -> None:
        """Plain directory paths are collected."""
        rootfs = tmp_path / "rootfs"
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc" / "ld.so.conf").write_text(
            "/lib/arm-linux-gnueabihf\n"
            "/usr/lib/arm-linux-gnueabihf\n"
        )

        paths = parse_ld_so_conf(rootfs)
        assert paths == [
            "/lib/arm-linux-gnueabihf",
            "/usr/lib/arm-linux-gnueabihf",
        ]

    def test_comments_and_blanks(self, tmp_path: Path) -> None:
        """Comment lines and blank lines are ignored."""
        rootfs = tmp_path / "rootfs"
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc" / "ld.so.conf").write_text(
            "# This is a comment\n"
            "\n"
            "/lib/custom\n"
            "  # indented comment\n"
            "\n"
        )

        paths = parse_ld_so_conf(rootfs)
        assert paths == ["/lib/custom"]

    def test_include_directive(self, tmp_path: Path) -> None:
        """The include directive pulls in additional conf files."""
        rootfs = tmp_path / "rootfs"
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc" / "ld.so.conf.d").mkdir()

        (rootfs / "etc" / "ld.so.conf").write_text(
            "include /etc/ld.so.conf.d/*.conf\n"
        )

        (rootfs / "etc" / "ld.so.conf.d" / "libc.conf").write_text(
            "/lib/x86_64-linux-gnu\n"
            "/usr/lib/x86_64-linux-gnu\n"
        )
        (rootfs / "etc" / "ld.so.conf.d" / "extra.conf").write_text(
            "/opt/lib\n"
        )

        paths = parse_ld_so_conf(rootfs)
        assert "/lib/x86_64-linux-gnu" in paths
        assert "/usr/lib/x86_64-linux-gnu" in paths
        assert "/opt/lib" in paths

    def test_no_ld_so_conf(self, tmp_path: Path) -> None:
        """Missing ld.so.conf returns an empty list."""
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()

        paths = parse_ld_so_conf(rootfs)
        assert paths == []

    def test_no_duplicates(self, tmp_path: Path) -> None:
        """Duplicate paths are deduplicated."""
        rootfs = tmp_path / "rootfs"
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc" / "ld.so.conf").write_text(
            "/lib/custom\n"
            "/lib/custom\n"
            "/usr/lib/custom\n"
        )

        paths = parse_ld_so_conf(rootfs)
        assert paths == ["/lib/custom", "/usr/lib/custom"]


# ---------------------------------------------------------------------------
# Dependency resolution (P4: RPATH/RUNPATH + ld.so search paths)
# ---------------------------------------------------------------------------


class TestExpandRpath:
    def test_origin_relative(self) -> None:
        """$ORIGIN expands to the consumer's directory and normalises."""
        dirs = _expand_rpath("$ORIGIN/../lib", "usr/vendor/bin/app")
        assert dirs == ["usr/vendor/lib"]

    def test_absolute_stripped_to_relative(self) -> None:
        """Absolute rpath entries are stripped to rootfs-relative form."""
        dirs = _expand_rpath("/usr/vendor/lib:${ORIGIN}", "usr/vendor/bin/app")
        assert dirs == ["usr/vendor/lib", "usr/vendor/bin"]

    def test_empty(self) -> None:
        assert _expand_rpath(None, "a/b") == []
        assert _expand_rpath("", "a/b") == []


def _insert_lib(conn, fw_id, path, soname=None):
    return queries.insert_binary(
        conn,
        BinaryInfo(
            firmware_id=fw_id, path=path, sha256=path, size=1,
            elf_type="ET_DYN", machine="EM_AARCH64", soname=soname,
            security=SecurityInfo(),
        ),
    )


def _insert_consumer(conn, fw_id, path, rpath=None):
    return queries.insert_binary(
        conn,
        BinaryInfo(
            firmware_id=fw_id, path=path, sha256=path, size=1,
            elf_type="ET_EXEC", machine="EM_AARCH64",
            security=SecurityInfo(rpath=rpath),
        ),
    )


class TestResolveDependencies:
    def test_rpath_origin_resolves_vendor_lib(self, tmp_db, tmp_path) -> None:
        """A consumer's $ORIGIN rpath resolves a vendor lib with no soname."""
        fw_id = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        lib_id = _insert_lib(tmp_db, fw_id, "usr/vendor/lib/libvendor.so", soname=None)
        app_id = _insert_consumer(
            tmp_db, fw_id, "usr/vendor/bin/app", rpath="$ORIGIN/../lib"
        )
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app_id, needed_name="libvendor.so")
        )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw_id, tmp_path)

        deps = queries.get_dependencies(tmp_db, app_id)
        assert deps == [("libvendor.so", lib_id)]

    def test_search_path_leading_slash_normalised(self, tmp_db, tmp_path) -> None:
        """An /usr/lib ld.so.conf entry matches an indexed 'usr/lib' path."""
        fw_id = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        lib_id = _insert_lib(tmp_db, fw_id, "usr/lib/libc.so.6", soname=None)
        app_id = _insert_consumer(tmp_db, fw_id, "bin/app", rpath=None)
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app_id, needed_name="libc.so.6")
        )
        queries.insert_lib_search_path(
            tmp_db,
            LibSearchPath(firmware_id=fw_id, path="/usr/lib", priority=0, source="ld.so.conf"),
        )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw_id, tmp_path)

        deps = queries.get_dependencies(tmp_db, app_id)
        assert deps == [("libc.so.6", lib_id)]

    def test_search_path_wins_over_offpath_soname(self, tmp_db, tmp_path) -> None:
        """A lib on a configured search path beats a same-SONAME lib off-path."""
        fw_id = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        # Off-path copy inserted FIRST, so a naive global-soname lookup would
        # return it. The fix must prefer the one on the configured search path.
        _offpath = _insert_lib(tmp_db, fw_id, "opt/lib/libx.so", soname="libx.so")
        onpath = _insert_lib(tmp_db, fw_id, "usr/lib/libx.so", soname="libx.so")
        app_id = _insert_consumer(tmp_db, fw_id, "bin/app", rpath=None)
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app_id, needed_name="libx.so")
        )
        queries.insert_lib_search_path(
            tmp_db,
            LibSearchPath(firmware_id=fw_id, path="/usr/lib", priority=0, source="ld.so.conf"),
        )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw_id, tmp_path)

        assert queries.get_dependencies(tmp_db, app_id) == [("libx.so", onpath)]

    def test_offpath_soname_still_resolves_as_fallback(self, tmp_db, tmp_path) -> None:
        """A vendor lib on no search path still resolves via SONAME fallback."""
        fw_id = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        lib_id = _insert_lib(tmp_db, fw_id, "opt/vendor/libv.so", soname="libv.so")
        app_id = _insert_consumer(tmp_db, fw_id, "bin/app", rpath=None)
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app_id, needed_name="libv.so")
        )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw_id, tmp_path)

        assert queries.get_dependencies(tmp_db, app_id) == [("libv.so", lib_id)]

    def test_rpath_wins_over_global_soname(self, tmp_db, tmp_path) -> None:
        """When rpath names a specific copy, it beats a same-soname lib elsewhere."""
        fw_id = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        vendored = _insert_lib(tmp_db, fw_id, "opt/app/lib/libz.so.1", soname="libz.so.1")
        _system = _insert_lib(tmp_db, fw_id, "usr/lib/libz.so.1", soname="libz.so.1")
        app_id = _insert_consumer(tmp_db, fw_id, "opt/app/bin/app", rpath="$ORIGIN/../lib")
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app_id, needed_name="libz.so.1")
        )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw_id, tmp_path)

        deps = queries.get_dependencies(tmp_db, app_id)
        assert deps == [("libz.so.1", vendored)]
