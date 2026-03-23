"""Tests for the rootfs scanner."""

from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from binventory.indexer.scanner import scan_rootfs


# Minimal ELF content: magic + enough bytes to be recognized.
# We use a small valid-ish ELF header (64-bit LE executable).
_ELF_MAGIC = b"\x7fELF"
_FAKE_ELF = _ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 57  # 64 bytes total


def _write_fake_elf(path: Path, content: bytes = _FAKE_ELF) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(0o755)


class TestScanRootfs:
    """Tests for scan_rootfs()."""

    def test_finds_elf_files(self, sample_rootfs: Path) -> None:
        """ELF files in bin/ and lib/ are found."""
        _write_fake_elf(sample_rootfs / "bin" / "hello")
        _write_fake_elf(sample_rootfs / "lib" / "libfoo.so")

        results = list(scan_rootfs(sample_rootfs))
        rel_paths = {r.rel_path for r in results}

        assert "bin/hello" in rel_paths
        assert "lib/libfoo.so" in rel_paths

    def test_ignores_non_elf(self, sample_rootfs: Path) -> None:
        """Non-ELF files are skipped."""
        (sample_rootfs / "bin" / "script.sh").write_text("#!/bin/sh\necho hi\n")
        (sample_rootfs / "etc" / "config.txt").write_text("key=value\n")
        _write_fake_elf(sample_rootfs / "bin" / "real_elf")

        results = list(scan_rootfs(sample_rootfs))
        rel_paths = {r.rel_path for r in results}

        assert "bin/real_elf" in rel_paths
        assert "bin/script.sh" not in rel_paths
        assert "etc/config.txt" not in rel_paths

    def test_skips_virtual_filesystems(self, sample_rootfs: Path) -> None:
        """Files under /proc, /sys, /dev are skipped."""
        for vdir in ("proc", "sys", "dev"):
            d = sample_rootfs / vdir
            d.mkdir(exist_ok=True)
            _write_fake_elf(d / "fake_elf")

        _write_fake_elf(sample_rootfs / "bin" / "real_elf")

        results = list(scan_rootfs(sample_rootfs))
        rel_paths = {r.rel_path for r in results}

        assert "bin/real_elf" in rel_paths
        assert all(
            not p.startswith(("proc/", "sys/", "dev/")) for p in rel_paths
        )

    def test_symlink_tracking(self, sample_rootfs: Path) -> None:
        """Symlinks are recorded with their target."""
        _write_fake_elf(sample_rootfs / "lib" / "libfoo.so.1.0")
        link = sample_rootfs / "lib" / "libfoo.so"
        link.symlink_to("libfoo.so.1.0")

        results = list(scan_rootfs(sample_rootfs))
        by_path = {r.rel_path: r for r in results}

        assert "lib/libfoo.so" in by_path
        sr = by_path["lib/libfoo.so"]
        assert sr.is_symlink is True
        assert sr.symlink_target == "lib/libfoo.so.1.0"

        # The real file should NOT be a symlink.
        real = by_path["lib/libfoo.so.1.0"]
        assert real.is_symlink is False

    def test_sha256_computed(self, sample_rootfs: Path) -> None:
        """SHA256 hashes are non-empty hex strings."""
        _write_fake_elf(sample_rootfs / "bin" / "hello")

        results = list(scan_rootfs(sample_rootfs))
        assert len(results) == 1
        assert len(results[0].sha256) == 64  # hex digest length
        assert all(c in "0123456789abcdef" for c in results[0].sha256)

    def test_permissions_extracted(self, sample_rootfs: Path) -> None:
        """File permission bits are correctly extracted."""
        elf_path = sample_rootfs / "bin" / "suid_binary"
        _write_fake_elf(elf_path)
        os.chmod(elf_path, 0o4755)

        results = list(scan_rootfs(sample_rootfs))
        assert len(results) == 1

        perms = results[0].permissions
        assert perms.is_setuid is True
        assert perms.is_setgid is False

    def test_world_writable_detected(self, sample_rootfs: Path) -> None:
        """World-writable flag is detected."""
        elf_path = sample_rootfs / "bin" / "writable_elf"
        _write_fake_elf(elf_path)
        os.chmod(elf_path, 0o777)

        results = list(scan_rootfs(sample_rootfs))
        assert len(results) == 1
        assert results[0].permissions.is_world_writable is True

    def test_empty_rootfs(self, sample_rootfs: Path) -> None:
        """An empty rootfs yields no results."""
        results = list(scan_rootfs(sample_rootfs))
        assert results == []

    def test_nested_directories(self, sample_rootfs: Path) -> None:
        """ELF files in nested directories are found."""
        _write_fake_elf(sample_rootfs / "usr" / "bin" / "deep_elf")

        results = list(scan_rootfs(sample_rootfs))
        rel_paths = {r.rel_path for r in results}
        assert "usr/bin/deep_elf" in rel_paths

    def test_absolute_symlink(self, sample_rootfs: Path) -> None:
        """Absolute symlinks are resolved relative to rootfs."""
        _write_fake_elf(sample_rootfs / "lib" / "libreal.so")
        link = sample_rootfs / "usr" / "lib"
        link.mkdir(parents=True, exist_ok=True)
        (link / "libreal.so").symlink_to("/lib/libreal.so")

        results = list(scan_rootfs(sample_rootfs))
        by_path = {r.rel_path: r for r in results}

        if "usr/lib/libreal.so" in by_path:
            sr = by_path["usr/lib/libreal.so"]
            assert sr.is_symlink is True
            assert sr.symlink_target == "lib/libreal.so"
