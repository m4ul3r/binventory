"""Project configuration — reads binventory.toml and provides Settings."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import Layer


@dataclass
class AnalysisSettings:
    max_binary_size: int = 50 * 1024 * 1024  # 50MB
    bn_workers: int = 4
    bn_timeout: int = 300  # seconds per binary


@dataclass
class Settings:
    name: str
    rootfs: Path
    output_dir: Path
    database: str = "binventory.db"
    bndb_dir: str = "bndbs"
    analysis: AnalysisSettings = field(default_factory=AnalysisSettings)
    layers: list[Layer] = field(default_factory=list)

    def __post_init__(self) -> None:
        # A project always has at least one layer. When none is declared
        # explicitly, the whole rootfs mounts at "/" (single-partition case).
        if not self.layers:
            self.layers = [Layer(path=str(self.rootfs), mount="/")]

    @property
    def db_path(self) -> Path:
        return self.output_dir / self.database

    @property
    def bndbs_path(self) -> Path:
        return self.output_dir / self.bndb_dir

    @property
    def is_composed(self) -> bool:
        """True when the runtime root spans more than one partition layer."""
        return len(self.layers) > 1

    def save(self) -> None:
        """Write settings to binventory.toml in the output directory."""
        content = f"""[project]
name = "{self.name}"
rootfs = "{self.rootfs}"

[analysis]
max_binary_size = {self.analysis.max_binary_size}
bn_workers = {self.analysis.bn_workers}
bn_timeout = {self.analysis.bn_timeout}

[paths]
database = "{self.database}"
bndbs = "{self.bndb_dir}"
"""
        for layer in self.layers:
            content += f'\n[[layers]]\npath = "{layer.path}"\nmount = "{layer.mount}"\n'

        config_path = self.output_dir / "binventory.toml"
        config_path.write_text(content)

    @classmethod
    def load(cls, project_dir: Path) -> Settings:
        """Load settings from binventory.toml in the given directory."""
        config_path = project_dir / "binventory.toml"
        if not config_path.exists():
            raise FileNotFoundError(
                f"No binventory.toml found in {project_dir}. "
                "Run 'binventory init' first."
            )

        with open(config_path, "rb") as f:
            data = tomllib.load(f)

        project = data.get("project", {})
        analysis_data = data.get("analysis", {})
        paths = data.get("paths", {})

        analysis = AnalysisSettings(
            max_binary_size=analysis_data.get(
                "max_binary_size", AnalysisSettings.max_binary_size
            ),
            bn_workers=analysis_data.get("bn_workers", AnalysisSettings.bn_workers),
            bn_timeout=analysis_data.get("bn_timeout", AnalysisSettings.bn_timeout),
        )

        layers = [
            Layer(path=entry["path"], mount=entry.get("mount", "/"))
            for entry in data.get("layers", [])
        ]

        return cls(
            name=project["name"],
            rootfs=Path(project["rootfs"]),
            output_dir=project_dir,
            database=paths.get("database", "binventory.db"),
            bndb_dir=paths.get("bndbs", "bndbs"),
            analysis=analysis,
            layers=layers,
        )


def find_project_dir(start: Optional[Path] = None) -> Path:
    """Walk up from start (default: cwd) looking for binventory.toml."""
    current = (start or Path.cwd()).resolve()
    while True:
        if (current / "binventory.toml").exists():
            return current
        parent = current.parent
        if parent == current:
            raise FileNotFoundError(
                "No binventory.toml found in current directory or parents. "
                "Run 'binventory init' first."
            )
        current = parent
