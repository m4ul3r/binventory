"""Tests for the linker module (ld.so.conf parsing and dependency resolution)."""

from __future__ import annotations

from pathlib import Path

import pytest

from binventory.indexer.linker import parse_ld_so_conf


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
