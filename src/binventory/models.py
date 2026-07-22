"""Data models for bInventory — shared across all modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SecurityInfo:
    """Checksec-equivalent security properties extracted from ELF headers."""

    nx: Optional[bool] = None
    pie: Optional[bool] = None
    relro: Optional[str] = None  # "none", "partial", "full"
    canary: Optional[bool] = None
    fortify: Optional[bool] = None
    rpath: Optional[str] = None


@dataclass
class FilePermissions:
    """Unix file permission metadata."""

    mode: int = 0
    uid: int = 0
    gid: int = 0
    is_setuid: bool = False
    is_setgid: bool = False
    is_world_writable: bool = False


@dataclass
class BinaryInfo:
    """Metadata for a single ELF binary, as stored in the index."""

    id: Optional[int] = None
    firmware_id: int = 0
    path: str = ""  # relative to rootfs
    sha256: str = ""
    size: int = 0
    elf_type: str = ""  # ET_EXEC, ET_DYN, ET_REL
    machine: str = ""  # EM_AARCH64, etc.
    soname: Optional[str] = None
    source_path: Optional[str] = None  # absolute on-disk path (composed layers)
    is_symlink: bool = False
    symlink_target_id: Optional[int] = None
    permissions: FilePermissions = field(default_factory=FilePermissions)
    security: SecurityInfo = field(default_factory=SecurityInfo)
    bndb_path: Optional[str] = None
    bn_analyzed: bool = False
    bn_func_count: Optional[int] = None
    bn_analyzed_at: Optional[str] = None


@dataclass
class Symbol:
    """A dynamic symbol (import or export)."""

    id: Optional[int] = None
    binary_id: int = 0
    name: str = ""
    is_import: bool = True
    sym_type: Optional[str] = None  # FUNC, OBJECT, NOTYPE
    binding: Optional[str] = None  # GLOBAL, WEAK
    size: int = 0
    address: int = 0
    demangled: Optional[str] = None


@dataclass
class Dependency:
    """A DT_NEEDED dependency edge."""

    binary_id: int = 0
    needed_name: str = ""
    resolved_id: Optional[int] = None


@dataclass
class LibSearchPath:
    """A library search path entry from ld.so.conf or RPATH."""

    firmware_id: int = 0
    path: str = ""
    priority: int = 0
    source: str = ""  # "ld.so.conf", "rpath", "default"


@dataclass
class Layer:
    """A single filesystem layer in a composed rootfs.

    ``path`` is the extracted partition directory on disk; ``mount`` is the
    mountpoint within the composed firmware namespace (e.g. ``/`` or
    ``/rootfs2``).
    """

    path: str = ""
    mount: str = "/"


@dataclass
class ScanResult:
    """Result from scanning a single file in the rootfs."""

    abs_path: str = ""
    rel_path: str = ""  # relative to rootfs
    sha256: str = ""
    size: int = 0
    is_symlink: bool = False
    symlink_target: Optional[str] = None  # resolved relative path
    permissions: FilePermissions = field(default_factory=FilePermissions)


@dataclass
class ElfParseResult:
    """Result from parsing a single ELF binary's headers."""

    elf_type: str = ""
    machine: str = ""
    soname: Optional[str] = None
    needed: list[str] = field(default_factory=list)
    imports: list[Symbol] = field(default_factory=list)
    exports: list[Symbol] = field(default_factory=list)
    security: SecurityInfo = field(default_factory=SecurityInfo)


@dataclass
class AnalysisResult:
    """Result from Binary Ninja analysis of a single binary."""

    binary_id: int = 0
    bndb_path: str = ""
    func_count: int = 0
    success: bool = False
    error: Optional[str] = None
    elapsed_seconds: float = 0.0
