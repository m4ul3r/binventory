"""Walk a rootfs (or a composition of partition layers) and find all ELF files."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Iterator, Optional

from binventory.models import FilePermissions, Layer, ScanResult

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


def _norm_mount(mount: str) -> str:
    """Normalise a mountpoint to a relative prefix ("" for the root layer)."""
    return mount.strip("/").strip()


def _composed_symlink_target(
    raw_target: str, dirpath: str, base: str, mount_prefix: str
) -> str:
    """Resolve a symlink target into the composed firmware namespace.

    Absolute targets are anchored at the composed root (so ``/rootfs2/x``
    reaches whichever layer mounts at ``/rootfs2``). Relative targets are
    resolved within the current layer and then re-prefixed with the layer's
    mountpoint.
    """
    if os.path.isabs(raw_target):
        return os.path.normpath(raw_target.lstrip("/"))

    resolved = os.path.normpath(os.path.join(dirpath, raw_target))
    within = os.path.relpath(resolved, base)
    if mount_prefix:
        return os.path.normpath(os.path.join(mount_prefix, within))
    return os.path.normpath(within)


def _escapes_root(rel_path: str) -> bool:
    """True if a composed path climbs above the composed root (contains '..')."""
    return rel_path == ".." or rel_path.startswith("../")


def _scan_one_layer(layer: Layer) -> Iterator[tuple[ScanResult, bool]]:
    """Walk a single layer, yielding ``(ScanResult, is_pending)`` pairs.

    ``is_pending`` marks a dangling-on-disk symlink whose composed target may
    live on another layer; the caller decides whether to keep it.
    """
    base = str(Path(layer.path).resolve())
    mount_prefix = _norm_mount(layer.mount)

    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        rel_dir = os.path.relpath(dirpath, base)

        # Skip virtual filesystems at the layer's top level.
        if rel_dir != ".":
            top_component = rel_dir.split(os.sep)[0]
            if top_component in _SKIP_DIRS:
                dirnames.clear()
                continue

        for fname in filenames:
            abs_path = os.path.join(dirpath, fname)

            is_symlink = os.path.islink(abs_path)
            readable = os.path.isfile(abs_path)  # follows the link

            # Regular files must be readable ELF; symlinks are always
            # considered (a dangling on-disk target may live on another
            # layer) and pruned later if the target is not really an ELF.
            if not is_symlink:
                if not readable or not _is_elf(abs_path):
                    continue
            elif readable and not _is_elf(abs_path):
                # Symlink to a readable non-ELF file — not our concern.
                continue

            symlink_target: Optional[str] = None
            if is_symlink:
                try:
                    raw_target = os.readlink(abs_path)
                    symlink_target = _composed_symlink_target(
                        raw_target, dirpath, base, mount_prefix
                    )
                except OSError:
                    symlink_target = None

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

            if readable:
                try:
                    size = os.stat(abs_path).st_size
                    sha256 = _compute_sha256(abs_path)
                except OSError:
                    continue
            else:
                size = 0
                sha256 = ""

            within = os.path.relpath(abs_path, base)
            rel_path = (
                os.path.normpath(os.path.join(mount_prefix, within))
                if mount_prefix
                else within
            )

            sr = ScanResult(
                abs_path=abs_path,
                rel_path=rel_path,
                sha256=sha256,
                size=size,
                is_symlink=is_symlink,
                symlink_target=symlink_target,
                permissions=permissions,
            )
            yield sr, (is_symlink and not readable)


def scan_layers(layers: list[Layer]) -> Iterator[ScanResult]:
    """Walk each partition *layer* and yield composed :class:`ScanResult`\\ s.

    Every layer is walked under its own on-disk ``path``; the emitted
    ``rel_path`` is prefixed with the layer's ``mount`` so that files from
    different partitions share a single composed namespace (e.g. p16 mounted
    at ``/rootfs2`` yields paths like ``rootfs2/usr/...``). ``abs_path`` always
    holds the real on-disk location so Binary Ninja analysis can find the file.

    Layers are applied in order with real mount semantics: a layer mounted at
    ``/rootfs2`` shadows everything an earlier layer contributed under that
    path, so a composed path is never emitted twice (which would otherwise
    break the ``UNIQUE(firmware_id, path)`` index).
    """
    # Ordered composed path -> (result, is_pending); later layers overwrite.
    by_rel: dict[str, tuple[ScanResult, bool]] = {}

    for layer in layers:
        prefix = _norm_mount(layer.mount)
        if prefix:
            # Mounting at `prefix` hides any earlier-layer entry beneath it.
            shadowed = [
                k for k in by_rel if k == prefix or k.startswith(prefix + "/")
            ]
            for k in shadowed:
                del by_rel[k]

        for sr, pending in _scan_one_layer(layer):
            # Containment: never index a path that escapes the composed root.
            if _escapes_root(sr.rel_path):
                continue
            by_rel[sr.rel_path] = (sr, pending)

    known_elf = {rel for rel, (_sr, pending) in by_rel.items() if not pending}
    symlink_map: dict[str, Optional[str]] = {
        rel: sr.symlink_target for rel, (sr, _p) in by_rel.items() if sr.is_symlink
    }

    for rel, (sr, pending) in by_rel.items():
        if not pending:
            yield sr
        elif _chain_hits_elf(sr.symlink_target, symlink_map, known_elf):
            # A dangling symlink is kept only if its target chain lands on
            # real ELF content somewhere in the composed tree.
            yield sr


def _chain_hits_elf(
    target: Optional[str],
    symlink_map: dict[str, Optional[str]],
    known_elf: set[str],
    _depth: int = 0,
) -> bool:
    """Follow a symlink target chain; True if it reaches indexed ELF content."""
    if target is None or _depth > 40:
        return False
    if target in known_elf:
        return True
    if target in symlink_map:
        return _chain_hits_elf(symlink_map[target], symlink_map, known_elf, _depth + 1)
    return False


def scan_rootfs(rootfs: Path) -> Iterator[ScanResult]:
    """Walk a single *rootfs* and yield a :class:`ScanResult` per ELF file.

    Thin wrapper over :func:`scan_layers` for the single-partition case
    (whole tree mounted at ``/``).
    """
    yield from scan_layers([Layer(path=str(rootfs), mount="/")])
