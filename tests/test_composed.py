"""Tests for composed multi-partition rootfs scanning (P1)."""

from __future__ import annotations

from pathlib import Path

from binventory.indexer.scanner import scan_layers
from binventory.models import Layer

_ELF_MAGIC = b"\x7fELF"
_FAKE_ELF = _ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 57


def _write_fake_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_FAKE_ELF)
    path.chmod(0o755)


def _make_layers(tmp_path: Path):
    """Two partitions: p14 at '/', p16 at '/rootfs2', with a symlink farm."""
    p14 = tmp_path / "p14"
    p16 = tmp_path / "p16"

    # p14: a consumer binary plus a symlink into the p16 mountpoint.
    _write_fake_elf(p14 / "usr" / "vendor" / "bin" / "netdaemon")
    link = p14 / "usr" / "vendor" / "lib" / "libvendor.so"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to("/rootfs2/usr/vendor/lib/libvendor.so")

    # p16: the real vendor library that p14 links to.
    _write_fake_elf(p16 / "usr" / "vendor" / "lib" / "libvendor.so")

    return [
        Layer(path=str(p14), mount="/"),
        Layer(path=str(p16), mount="/rootfs2"),
    ]


class TestScanLayers:
    def test_mount_prefix_applied(self, tmp_path: Path) -> None:
        """Files from the p16 layer gain the 'rootfs2/' composed prefix."""
        results = list(scan_layers(_make_layers(tmp_path)))
        rel_paths = {r.rel_path for r in results}

        assert "usr/vendor/bin/netdaemon" in rel_paths  # root layer, no prefix
        assert "rootfs2/usr/vendor/lib/libvendor.so" in rel_paths  # mounted layer

    def test_abs_path_points_at_real_file(self, tmp_path: Path) -> None:
        """abs_path stays on the real partition dir (needed for BN analysis)."""
        results = list(scan_layers(_make_layers(tmp_path)))
        by_rel = {r.rel_path: r for r in results}

        lib = by_rel["rootfs2/usr/vendor/lib/libvendor.so"]
        assert lib.abs_path.endswith("p16/usr/vendor/lib/libvendor.so")
        assert Path(lib.abs_path).is_file()

    def test_absolute_symlink_maps_across_mount(self, tmp_path: Path) -> None:
        """An absolute symlink '/rootfs2/...' resolves into the composed tree."""
        results = list(scan_layers(_make_layers(tmp_path)))
        by_rel = {r.rel_path: r for r in results}

        link = by_rel["usr/vendor/lib/libvendor.so"]
        assert link.is_symlink is True
        # The composed target must land on the p16 mountpoint namespace.
        assert link.symlink_target == "rootfs2/usr/vendor/lib/libvendor.so"

    def test_single_layer_matches_root_behavior(self, tmp_path: Path) -> None:
        """A lone '/' layer produces unprefixed paths (single-partition case)."""
        _write_fake_elf(tmp_path / "root" / "bin" / "sh")
        results = list(scan_layers([Layer(path=str(tmp_path / "root"), mount="/")]))
        assert {r.rel_path for r in results} == {"bin/sh"}


class TestMountShadowing:
    def test_mounted_layer_shadows_parent_subtree(self, tmp_path: Path) -> None:
        """A mount hides the parent's files under the mountpoint (no dup path)."""
        root = tmp_path / "root"
        mnt = tmp_path / "mnt"
        _write_fake_elf(root / "mnt" / "app")   # collides on composed 'mnt/app'
        _write_fake_elf(root / "mnt" / "stale")  # hidden by the mount
        _write_fake_elf(root / "bin" / "sh")     # outside the mountpoint, kept
        _write_fake_elf(mnt / "app")

        results = list(
            scan_layers([Layer(str(root), "/"), Layer(str(mnt), "/mnt")])
        )
        rels = [r.rel_path for r in results]

        # No duplicate composed path (would violate UNIQUE(firmware_id, path)).
        assert len(rels) == len(set(rels))
        assert set(rels) == {"mnt/app", "bin/sh"}
        # The surviving mnt/app comes from the mounted layer, not the parent.
        winner = next(r for r in results if r.rel_path == "mnt/app")
        assert winner.abs_path.startswith(str(mnt))

    def test_mount_dotdot_not_reachable_via_scan(self, tmp_path: Path) -> None:
        """Even a crafted '..' mount cannot emit a path outside the root."""
        base = tmp_path / "layer"
        _write_fake_elf(base / "app")
        results = list(scan_layers([Layer(str(base), "/../../escape")]))
        assert all(not r.rel_path.startswith("../") for r in results)
