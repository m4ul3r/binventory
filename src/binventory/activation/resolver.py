"""Resolve an exec command string to a binary row.

Same job linker.py does for DT_NEEDED, generalized to ``argv[0] -> binary.id``.
Paths in unit/manifest files are absolute from the target root; ``binary.path`` is
rootfs-relative without a leading slash (see binventory "Known Quirks").
"""

from __future__ import annotations

import shlex
from typing import Optional

# argv[0]s that are interpreters: the real target is the next non-flag argument.
_INTERPRETERS = {
    "sh", "bash", "dash", "ash", "python", "python3", "python2",
    "perl", "lua", "env", "busybox",
}


class ExecResolver:
    def __init__(self, path_to_id: dict[str, int]):
        # path_to_id: rootfs-relative path (no leading slash) -> binary.id
        self._by_path = dict(path_to_id)
        self._by_base: dict[str, list[int]] = {}
        for p, bid in self._by_path.items():
            self._by_base.setdefault(p.rsplit("/", 1)[-1], []).append(bid)

    def known_paths(self) -> dict[str, int]:
        return dict(self._by_path)

    @staticmethod
    def split_exec(exec_raw: str) -> tuple[Optional[str], list[str]]:
        """Return (argv0, argv). Strips systemd ExecStart prefixes (@ - : ! +)."""
        s = exec_raw.strip()
        while s and s[0] in "@-:!+ ":
            s = s[1:]
        try:
            argv = shlex.split(s)
        except ValueError:
            argv = s.split()
        if not argv:
            return None, []
        return argv[0], argv

    def resolve(self, exec_raw: str) -> tuple[Optional[str], Optional[int]]:
        """Return (exec_path_rootfs_relative, binary_id or None)."""
        argv0, argv = self.split_exec(exec_raw)
        if argv0 is None:
            return None, None
        cand = self._normalize(argv0)
        bid = self._lookup(cand)
        if bid is None and self._is_interpreter(argv0):
            # interpreter: the launched target is the first non-flag argument
            # (often a shell script — not an ELF, so binary_id may stay None, but
            # we still record its path so the fallback/queries can see it).
            for a in argv[1:]:
                if a.startswith("-"):
                    continue
                cand2 = self._normalize(a)
                return cand2, self._lookup(cand2)
        return cand, bid

    def _is_interpreter(self, argv0: str) -> bool:
        return argv0.rsplit("/", 1)[-1] in _INTERPRETERS

    @staticmethod
    def _normalize(p: str) -> str:
        return p.lstrip("/")

    def _lookup(self, path: str) -> Optional[int]:
        if path in self._by_path:
            return self._by_path[path]
        # fall back to a unique basename match (handles /sbin vs /usr/sbin drift)
        ids = self._by_base.get(path.rsplit("/", 1)[-1])
        if ids and len(ids) == 1:
            return ids[0]
        return None
