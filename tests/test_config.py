"""Tests for project Settings, including composed-layer roundtrip (P1)."""

from __future__ import annotations

from pathlib import Path

from binventory.config import Settings
from binventory.models import Layer


class TestSettingsLayers:
    def test_single_rootfs_synthesizes_root_layer(self, tmp_path: Path) -> None:
        """Omitting layers yields one layer mounted at '/'."""
        s = Settings(name="fw", rootfs=Path("/mnt/rootfs"), output_dir=tmp_path)
        assert s.is_composed is False
        assert len(s.layers) == 1
        assert s.layers[0].mount == "/"
        assert s.layers[0].path == "/mnt/rootfs"

    def test_composed_roundtrip(self, tmp_path: Path) -> None:
        """Composed layers survive save() -> load()."""
        layers = [
            Layer(path="/mnt/p14", mount="/"),
            Layer(path="/mnt/p16", mount="/rootfs2"),
        ]
        s = Settings(
            name="acme",
            rootfs=Path("/mnt/p14"),
            output_dir=tmp_path,
            layers=layers,
        )
        s.save()

        loaded = Settings.load(tmp_path)
        assert loaded.is_composed is True
        assert [(l.path, l.mount) for l in loaded.layers] == [
            ("/mnt/p14", "/"),
            ("/mnt/p16", "/rootfs2"),
        ]

    def test_legacy_config_without_layers(self, tmp_path: Path) -> None:
        """A toml lacking [[layers]] still loads as a single-layer project."""
        (tmp_path / "binventory.toml").write_text(
            '[project]\nname = "old"\nrootfs = "/mnt/old"\n'
        )
        loaded = Settings.load(tmp_path)
        assert loaded.is_composed is False
        assert loaded.layers[0].path == "/mnt/old"
