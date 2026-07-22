"""NetworkX dependency graph with traversal and analysis algorithms."""

from __future__ import annotations

import sqlite3

import networkx as nx

from ..db.queries import get_all_binaries_for_graph, get_all_dependencies_for_graph


class FirmwareGraph:
    """Directed graph of binary dependencies within a firmware image.

    Nodes represent binaries (keyed by path), edges represent DT_NEEDED
    dependency relationships.
    """

    def __init__(self, conn: sqlite3.Connection, firmware_id: int):
        self.g: nx.DiGraph = nx.DiGraph()
        self._build(conn, firmware_id)

    def _build(self, conn: sqlite3.Connection, firmware_id: int) -> None:
        """Populate the graph from database records."""
        # Add nodes from all binaries
        nodes = get_all_binaries_for_graph(conn, firmware_id)
        id_to_path: dict[int, str] = {}
        for binary_id, path, elf_type in nodes:
            self.g.add_node(path, elf_type=elf_type, binary_id=binary_id)
            id_to_path[binary_id] = path

        # Add edges from dependency records
        edges = get_all_dependencies_for_graph(conn, firmware_id)
        for binary_id, src_path, resolved_id, needed_name in edges:
            if resolved_id is not None and resolved_id in id_to_path:
                dst_path = id_to_path[resolved_id]
                self.g.add_edge(src_path, dst_path, needed_name=needed_name)

    def _check_node(self, path: str) -> None:
        """Raise ValueError if path is not in the graph."""
        if path not in self.g:
            available = sorted(self.g.nodes)[:10]
            hint = ", ".join(available)
            raise ValueError(
                f"Binary '{path}' not found in the dependency graph. "
                f"Available nodes (first 10): {hint}"
            )

    def transitive_deps(self, binary_path: str) -> set[str]:
        """Return all transitive dependencies of a binary (everything it needs)."""
        self._check_node(binary_path)
        return nx.descendants(self.g, binary_path)

    def reverse_deps(self, library_path: str) -> set[str]:
        """Return all binaries that transitively depend on this library."""
        self._check_node(library_path)
        return nx.ancestors(self.g, library_path)

    def impact_analysis(self, library_path: str) -> dict:
        """Analyse the impact of a library being compromised or removed.

        Returns a dict with:
        - binary_path: the library path
        - affected_binaries: all binaries that transitively depend on it
        - affected_executables: subset that are ET_EXEC
        - total_affected: count of affected binaries
        """
        self._check_node(library_path)
        affected = nx.ancestors(self.g, library_path)
        affected_list = sorted(affected)
        affected_executables = sorted(
            p for p in affected
            if self.g.nodes[p].get("elf_type") == "ET_EXEC"
        )
        return {
            "binary_path": library_path,
            "affected_binaries": affected_list,
            "affected_executables": affected_executables,
            "total_affected": len(affected_list),
        }

    def most_critical_libraries(self, top_n: int = 20) -> list[tuple[str, int]]:
        """Rank libraries by in-degree (most depended-on first)."""
        in_degrees = [(node, deg) for node, deg in self.g.in_degree() if deg > 0]
        in_degrees.sort(key=lambda x: x[1], reverse=True)
        return in_degrees[:top_n]

    def connected_components(self) -> list[set[str]]:
        """Return weakly connected components of the dependency graph."""
        return [comp for comp in nx.weakly_connected_components(self.g)]
