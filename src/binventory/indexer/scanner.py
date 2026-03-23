"""Walk a rootfs directory and find all ELF files."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Iterator

from binventory.models import FilePermissions, ScanResult

# Virtual filesystem prefixes to skip during scanning.
_SKIP_DIRS = {"proc", "sys", "dev"}

# ELF magic bytes.
_ELF_MAGIC = b"\x7fELF"


def _compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hex digest for a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_elf(file_path: str) -> bool:
    """Check if a file starts with the ELF magic bytes."""
    try:
        with open(file_path, "rb") as f:
            return f.read(4) == _ELF_MAGIC
    except (OSError, PermissionError):
        return False


def scan_rootfs(rootfs: Path) -> Iterator[ScanResult]:
    """Walk *rootfs* and yield a :class:`ScanResult` for every ELF file found.

    - Uses :func:`os.walk` with ``followlinks=False`` so symlinks are not
      traversed as directories.
    - Skips ``/proc``, ``/sys``, and ``/dev`` virtual filesystems.
    - Records symlinks and resolves their targets relative to the rootfs.
    """
    rootfs = rootfs.resolve()
    rootfs_str = str(rootfs)

    for dirpath, dirnames, filenames in os.walk(rootfs, followlinks=False):
        # Compute the relative directory path from rootfs.
        rel_dir = os.path.relpath(dirpath, rootfs_str)

        # Skip virtual filesystems at the top level.
        if rel_dir != ".":
            top_component = rel_dir.split(os.sep)[0]
            if top_component in _SKIP_DIRS:
                dirnames.clear()
                continue

        for fname in filenames:
            abs_path = os.path.join(dirpath, fname)

            # Determine symlink status *before* following the link.
            is_symlink = os.path.islink(abs_path)
            symlink_target: str | None = None

            if is_symlink:
                # Resolve the symlink target relative to rootfs.
                try:
                    raw_target = os.readlink(abs_path)
                    if os.path.isabs(raw_target):
                        # Absolute symlink — treat as relative to rootfs.
                        resolved = os.path.normpath(
                            os.path.join(rootfs_str, raw_target.lstrip("/"))
                        )
                    else:
                        resolved = os.path.normpath(
                            os.path.join(dirpath, raw_target)
                        )
                    symlink_target = os.path.relpath(resolved, rootfs_str)
                except OSError:
                    symlink_target = None

                # For ELF check, we need the real file.  If the target
                # doesn't exist (dangling symlink), skip.
                if not os.path.isfile(abs_path):
                    continue
            else:
                if not os.path.isfile(abs_path):
                    continue

            if not _is_elf(abs_path):
                continue

            # Gather file metadata (from the link itself for symlinks,
            # from the file for regular files).
            try:
                st = os.lstat(abs_path)
            except OSError:
                continue

            mode = stat.S_IMODE(st.st_mode)
            permissions = FilePermissions(
                mode=mode,
                uid=st.st_uid,
                gid=st.st_gid,
                is_setuid=bool(mode & 0o4000),
                is_setgid=bool(mode & 0o2000),
                is_world_writable=bool(mode & 0o002),
            )

            # For size and hash, use the real file content.
            try:
                real_st = os.stat(abs_path)
                size = real_st.st_size
                sha256 = _compute_sha256(abs_path)
            except OSError:
                continue

            rel_path = os.path.relpath(abs_path, rootfs_str)

            yield ScanResult(
                abs_path=abs_path,
                rel_path=rel_path,
                sha256=sha256,
                size=size,
                is_symlink=is_symlink,
                symlink_target=symlink_target,
                permissions=permissions,
            )
