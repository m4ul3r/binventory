"""Central query dispatcher for the bInventory query engine."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..db.connection import connect
from ..db.queries import (
    get_binary_by_path,
    get_dependencies,
    get_reverse_dependencies,
    list_binaries,
    search_imports_regex,
    search_exports_regex,
)
from ..models import BinaryInfo
from .attack_surface import security_overview as _security_overview
from .graph import FirmwareGraph
from .search import find_imports, find_exports


class QueryEngine:
    """High-level query interface for a single firmware image.

    All database access goes through ``binventory.db.queries``.
    The NetworkX graph is built lazily on first access.
    """

    def __init__(self, db_path: Path, firmware_id: int):
        self.conn = connect(db_path, readonly=True)
        self.firmware_id = firmware_id
        self._graph: Optional[FirmwareGraph] = None

    @property
    def graph(self) -> FirmwareGraph:
        """Lazily build and return the firmware dependency graph."""
        if self._graph is None:
            self._graph = FirmwareGraph(self.conn, self.firmware_id)
        return self._graph

    def list_binaries(self, **filters) -> list[BinaryInfo]:
        """List binaries with optional filters (elf_type, path_glob)."""
        return list_binaries(
            self.conn,
            self.firmware_id,
            elf_type=filters.get("elf_type"),
            path_glob=filters.get("path_glob"),
        )

    def binary_info(self, path: str) -> Optional[BinaryInfo]:
        """Look up a single binary by its path within the firmware."""
        return get_binary_by_path(self.conn, self.firmware_id, path)

    def dependencies(
        self, path: str, transitive: bool = False
    ) -> list[tuple[str, Optional[int]]] | set[str]:
        """Get dependencies for a binary.

        With ``transitive=False`` (default), returns direct dependencies
        as a list of ``(needed_name, resolved_id)`` tuples.

        With ``transitive=True``, delegates to the graph module and
        returns the full set of transitive dependency paths.
        """
        if transitive:
            return self.graph.transitive_deps(path)

        info = get_binary_by_path(self.conn, self.firmware_id, path)
        if info is None or info.id is None:
            return []
        return get_dependencies(self.conn, info.id)

    def reverse_dependencies(
        self, path: str, transitive: bool = False
    ) -> list[BinaryInfo] | set[str]:
        """Get reverse dependencies (binaries that depend on this one).

        With ``transitive=False``, returns direct reverse dependencies.
        With ``transitive=True``, delegates to the graph module.
        """
        if transitive:
            return self.graph.reverse_deps(path)

        info = get_binary_by_path(self.conn, self.firmware_id, path)
        if info is None or info.id is None:
            return []
        return get_reverse_dependencies(self.conn, info.id)

    def search_imports(self, pattern: str, mode: str = "either") -> list[dict]:
        """Search imported symbols matching a pattern.

        The pattern can use ``*`` wildcards (GLOB style) or ``|`` for
        alternation. ``mode`` is ``"either"`` (mangled or demangled, default),
        ``"raw"`` (mangled only), or ``"demangled"``. Returns a list of dicts
        with keys ``binary_path``, ``symbol_name``, and ``symbol_demangled``.
        """
        return find_imports(self.conn, self.firmware_id, pattern, mode)

    def search_exports(self, pattern: str, mode: str = "either") -> list[dict]:
        """Search exported symbols matching a pattern.

        The pattern can use ``*`` wildcards (GLOB style) or ``|`` for
        alternation. ``mode`` is ``"either"`` (mangled or demangled, default),
        ``"raw"`` (mangled only), or ``"demangled"``. Returns a list of dicts
        with keys ``binary_path``, ``symbol_name``, and ``symbol_demangled``.
        """
        return find_exports(self.conn, self.firmware_id, pattern, mode)

    def security_overview(self) -> dict:
        """Return aggregate security statistics for the firmware."""
        return _security_overview(self.conn, self.firmware_id)

    def impact_analysis(self, path: str) -> dict:
        """Analyse the impact of a library being compromised or removed."""
        return self.graph.impact_analysis(path)
