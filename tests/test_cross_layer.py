"""Cross-layer symlink metadata + composed ld.so.conf resolution (P1/P3).

Covers the two multi-partition resolution issues:

* A cross-mount symlink whose on-disk target is a host-absolute path that does
  not exist must still be hashed and ELF-parsed against the *terminal* physical
  file on another layer — not left with size 0 / empty metadata.
* ``ld.so.conf`` must be parsed against the composed namespace so an absolute
  ``include`` that points into a mounted partition is actually read.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from binventory.db import queries
from binventory.db.connection import connect
from binventory.indexer.index_builder import build_index
from binventory.indexer.linker import (
    parse_ld_so_conf_composed,
    resolve_dependencies,
)
from binventory.indexer.scanner import scan_layers
from binventory.models import (
    BinaryInfo,
    Dependency,
    Layer,
    LibSearchPath,
    SecurityInfo,
)

_ELF_MAGIC = b"\x7fELF"
_FAKE_ELF = _ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 57

# A real host ELF so parse_elf yields a usable elf_type/machine end-to-end.
_HOST_ELF = Path("/bin/sh")


def _write_fake_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_FAKE_ELF)
    path.chmod(0o755)


def _write_host_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_HOST_ELF.read_bytes())
    path.chmod(0o755)


# ---------------------------------------------------------------------------
# P1: cross-layer symlink content resolution (scanner level)
# ---------------------------------------------------------------------------


class TestCrossLayerSymlinkContent:
    def test_absolute_cross_mount_link_borrows_terminal_content(
        self, tmp_path: Path
    ) -> None:
        """An absolute '/rootfs2/...' symlink hashes the real file on p16."""
        p14 = tmp_path / "p14"
        p16 = tmp_path / "p16"
        link = p14 / "usr" / "lib" / "libcross.so"
        link.parent.mkdir(parents=True)
        link.symlink_to("/rootfs2/usr/lib/libcross.so")  # dangling on host
        _write_fake_elf(p16 / "usr" / "lib" / "libcross.so")

        results = list(
            scan_layers([Layer(str(p14), "/"), Layer(str(p16), "/rootfs2")])
        )
        by_rel = {r.rel_path: r for r in results}

        real = by_rel["rootfs2/usr/lib/libcross.so"]
        sl = by_rel["usr/lib/libcross.so"]
        assert sl.is_symlink is True
        assert sl.symlink_target == "rootfs2/usr/lib/libcross.so"
        # Borrowed the terminal file's bytes/path rather than size 0 / "".
        assert sl.size == real.size and sl.size > 0
        assert sl.sha256 == real.sha256 and len(sl.sha256) == 64
        assert Path(sl.abs_path).is_file()
        assert sl.abs_path == real.abs_path

    def test_relative_cross_mount_link(self, tmp_path: Path) -> None:
        """A relative '../' symlink that climbs into a mounted layer resolves."""
        p14 = tmp_path / "p14"
        p16 = tmp_path / "p16"
        link = p14 / "usr" / "vendor" / "lib" / "libcross.so"
        link.parent.mkdir(parents=True)
        link.symlink_to("../../../rootfs2/usr/vendor/lib/libvendor.so")
        _write_fake_elf(p16 / "usr" / "vendor" / "lib" / "libvendor.so")

        results = list(
            scan_layers([Layer(str(p14), "/"), Layer(str(p16), "/rootfs2")])
        )
        by_rel = {r.rel_path: r for r in results}

        sl = by_rel["usr/vendor/lib/libcross.so"]
        real = by_rel["rootfs2/usr/vendor/lib/libvendor.so"]
        assert sl.symlink_target == "rootfs2/usr/vendor/lib/libvendor.so"
        assert sl.sha256 == real.sha256 and sl.size == real.size > 0

    def test_multi_hop_chain(self, tmp_path: Path) -> None:
        """A -> B -> real, where both A and B dangle on disk, still resolves."""
        p14 = tmp_path / "p14"
        p16 = tmp_path / "p16"
        top = p14 / "usr" / "lib" / "libtop.so"
        top.parent.mkdir(parents=True)
        top.symlink_to("/rootfs2/usr/lib/libmid.so")
        mid = p16 / "usr" / "lib" / "libmid.so"
        mid.parent.mkdir(parents=True)
        mid.symlink_to("/rootfs2/usr/lib/libreal.so.1")  # dangling on host too
        _write_fake_elf(p16 / "usr" / "lib" / "libreal.so.1")

        results = list(
            scan_layers([Layer(str(p14), "/"), Layer(str(p16), "/rootfs2")])
        )
        by_rel = {r.rel_path: r for r in results}

        real = by_rel["rootfs2/usr/lib/libreal.so.1"]
        top_sr = by_rel["usr/lib/libtop.so"]
        assert top_sr.sha256 == real.sha256 and top_sr.size == real.size > 0

    def test_symlink_cycle_is_safe(self, tmp_path: Path) -> None:
        """A -> B -> A never lands on ELF; both are dropped, no recursion blow-up."""
        root = tmp_path / "root"
        a = root / "lib" / "libA.so"
        a.parent.mkdir(parents=True)
        a.symlink_to("libB.so")
        (root / "lib" / "libB.so").symlink_to("libA.so")

        results = list(scan_layers([Layer(str(root), "/")]))
        assert results == []

    def test_absolute_symlink_resolves_firmware_not_host(
        self, tmp_path: Path
    ) -> None:
        """An absolute link like '/bin/sh' hashes the firmware's own file, never
        the analysis host's /bin/sh (which exists and would contaminate)."""
        root = tmp_path / "root"
        link = root / "usr" / "bin" / "shell"
        link.parent.mkdir(parents=True)
        link.symlink_to("/bin/sh")  # host has /bin/sh
        # The firmware ships its OWN bin/sh with distinct bytes.
        firmware_sh = root / "bin" / "sh"
        firmware_sh.parent.mkdir(parents=True)
        firmware_sh.write_bytes(_ELF_MAGIC + b"\x02\x01\x01FIRMWARE" + b"\x00" * 49)
        firmware_sh.chmod(0o755)

        by_rel = {r.rel_path: r for r in scan_layers([Layer(str(root), "/")])}
        sl = by_rel["usr/bin/shell"]
        fw = by_rel["bin/sh"]
        assert sl.sha256 == fw.sha256  # firmware bytes, not host
        assert sl.size == fw.size

    def test_absolute_symlink_with_no_firmware_target_is_dropped(
        self, tmp_path: Path
    ) -> None:
        """When the firmware provides no target, a '/bin/sh' link is dropped —
        it must NOT be indexed with the host file's bytes."""
        root = tmp_path / "root"
        link = root / "usr" / "bin" / "shell"
        link.parent.mkdir(parents=True)
        link.symlink_to("/bin/sh")  # only the host satisfies this
        results = list(scan_layers([Layer(str(root), "/")]))
        assert "usr/bin/shell" not in {r.rel_path for r in results}


# ---------------------------------------------------------------------------
# P1: cross-layer symlink content resolution (end-to-end index)
# ---------------------------------------------------------------------------


class TestCrossLayerIndex:
    def test_index_records_symlink_metadata_and_linkage(
        self, tmp_path: Path
    ) -> None:
        """build_index gives a cross-mount symlink real ELF metadata + target id."""
        p14 = tmp_path / "p14"
        p16 = tmp_path / "p16"
        out = tmp_path / "proj"

        link = p14 / "usr" / "lib" / "libcross.so"
        link.parent.mkdir(parents=True)
        link.symlink_to("/rootfs2/usr/lib/libcross.so")
        _write_host_elf(p16 / "usr" / "lib" / "libcross.so")

        layers = [Layer(str(p14), "/"), Layer(str(p16), "/rootfs2")]
        db_path = build_index(
            rootfs=p14, output_dir=out, name="fw", layers=layers
        )

        conn = connect(db_path, readonly=True)
        fw = queries.get_firmware_by_name(conn, "fw")["id"]
        sl = queries.get_binary_by_path(conn, fw, "usr/lib/libcross.so")
        real = queries.get_binary_by_path(
            conn, fw, "rootfs2/usr/lib/libcross.so"
        )
        conn.close()

        assert sl is not None and real is not None
        # Useful ELF metadata, not the old size-0 / empty-header record.
        assert sl.size > 0
        assert len(sl.sha256) == 64 and sl.sha256 == real.sha256
        assert sl.elf_type == real.elf_type and sl.elf_type != ""
        assert sl.machine == real.machine and sl.machine != ""
        # Target linkage preserved: the symlink points at the real binary.
        assert sl.is_symlink is True
        assert sl.symlink_target_id == real.id


# ---------------------------------------------------------------------------
# P3: composed ld.so.conf resolution
# ---------------------------------------------------------------------------


class TestComposedLdSoConf:
    def _make_composed_conf(self, tmp_path: Path):
        """Root /etc/ld.so.conf includes a fragment living on the p16 layer."""
        p14 = tmp_path / "p14"
        p16 = tmp_path / "p16"

        (p14 / "etc").mkdir(parents=True)
        (p14 / "etc" / "ld.so.conf").write_text(
            "/usr/lib\n"
            "include /rootfs2/etc/ld.so.conf.d/*.conf\n"
        )
        # The included fragment physically resides on the mounted partition.
        (p16 / "etc" / "ld.so.conf.d").mkdir(parents=True)
        (p16 / "etc" / "ld.so.conf.d" / "vendor.conf").write_text(
            "/rootfs2/usr/vendor/lib\n"
        )
        return [Layer(str(p14), "/"), Layer(str(p16), "/rootfs2")]

    def test_absolute_include_reaches_mounted_layer(self, tmp_path: Path) -> None:
        """An absolute include into /rootfs2 records the fragment's search dir."""
        layers = self._make_composed_conf(tmp_path)
        paths = parse_ld_so_conf_composed(layers)
        assert "/usr/lib" in paths
        # The fragment on the mounted partition is actually read.
        assert "/rootfs2/usr/vendor/lib" in paths

    def test_search_path_resolves_without_soname_fallback(
        self, tmp_path: Path, tmp_db
    ) -> None:
        """The composed search path resolves a no-SONAME vendor lib on p16."""
        layers = self._make_composed_conf(tmp_path)
        paths = parse_ld_so_conf_composed(layers)

        fw = queries.insert_firmware(tmp_db, "fw", str(tmp_path))
        # No SONAME -> the ONLY way to resolve is the recorded search path.
        lib = queries.insert_binary(
            tmp_db,
            BinaryInfo(
                firmware_id=fw,
                path="rootfs2/usr/vendor/lib/libvendor.so",
                sha256="x", size=1, elf_type="ET_DYN", machine="EM_AARCH64",
                soname=None, security=SecurityInfo(),
            ),
        )
        app = queries.insert_binary(
            tmp_db,
            BinaryInfo(
                firmware_id=fw, path="usr/vendor/bin/app", sha256="y", size=1,
                elf_type="ET_EXEC", machine="EM_AARCH64", security=SecurityInfo(),
            ),
        )
        queries.insert_dependency(
            tmp_db, Dependency(binary_id=app, needed_name="libvendor.so")
        )
        for prio, p in enumerate(paths):
            queries.insert_lib_search_path(
                tmp_db,
                LibSearchPath(firmware_id=fw, path=p, priority=prio, source="ld.so.conf"),
            )
        tmp_db.commit()

        resolve_dependencies(tmp_db, fw, tmp_path)
        assert queries.get_dependencies(tmp_db, app) == [("libvendor.so", lib)]

    def test_duplicate_mount_later_layer_wins(self, tmp_path: Path) -> None:
        """Two layers at the same mountpoint: the parser reads the later layer's
        config, matching the scanner's later-shadows-earlier semantics."""
        root, old, new = tmp_path / "root", tmp_path / "old", tmp_path / "new"
        (root / "etc").mkdir(parents=True)
        (root / "etc" / "ld.so.conf").write_text(
            "include /rootfs2/etc/ld.so.conf\n"
        )
        (old / "etc").mkdir(parents=True)
        (old / "etc" / "ld.so.conf").write_text("/old/lib\n")
        (new / "etc").mkdir(parents=True)
        (new / "etc" / "ld.so.conf").write_text("/new/lib\n")

        layers = [
            Layer(str(root), "/"),
            Layer(str(old), "/rootfs2"),
            Layer(str(new), "/rootfs2"),  # later — wins
        ]
        paths = parse_ld_so_conf_composed(layers)
        assert "/new/lib" in paths
        assert "/old/lib" not in paths

    def test_single_layer_matches_legacy_behavior(self, tmp_path: Path) -> None:
        """A lone '/' layer parses exactly like the single-rootfs path."""
        root = tmp_path / "root"
        (root / "etc" / "ld.so.conf.d").mkdir(parents=True)
        (root / "etc" / "ld.so.conf").write_text(
            "/lib/custom\n"
            "include /etc/ld.so.conf.d/*.conf\n"
        )
        (root / "etc" / "ld.so.conf.d" / "x.conf").write_text("/opt/lib\n")

        paths = parse_ld_so_conf_composed([Layer(str(root), "/")])
        assert paths == ["/lib/custom", "/opt/lib"]
