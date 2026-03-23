"""Query engine for cross-binary search, graph traversal, and attack surface analysis."""

from .attack_surface import (
    network_facing_binaries,
    privileged_binaries,
    security_overview,
    unsafe_function_users,
    weak_security_binaries,
)
from .engine import QueryEngine
from .graph import FirmwareGraph
from .search import find_binaries_importing, find_exports, find_imports

__all__ = [
    "QueryEngine",
    "FirmwareGraph",
    "find_imports",
    "find_exports",
    "find_binaries_importing",
    "security_overview",
    "network_facing_binaries",
    "unsafe_function_users",
    "privileged_binaries",
    "weak_security_binaries",
]
