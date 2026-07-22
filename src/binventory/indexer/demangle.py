"""Demangle C++ (Itanium ABI) symbol names at index time.

Uses the ``c++filt`` / ``llvm-cxxfilt`` command-line tool in batch mode: all
candidate names are fed on stdin (one per line) and the demangled forms are read
back in the same order.  Names that are not mangled — plain C symbols — are
cheaply skipped without ever spawning the subprocess, so C-only binaries pay no
cost.
"""

from __future__ import annotations

import shutil
import subprocess

# Prefixes that indicate an Itanium C++ ABI mangled name. ``_Z``/``__Z`` cover
# functions and data; ``_GLOBAL_`` covers static (de)initializers.
_MANGLED_PREFIXES = ("_Z", "__Z", "_GLOBAL_")

_cxxfilt_checked = False
_cxxfilt_path: str | None = None


def cxxfilt_available() -> bool:
    """Return True if a demangler binary is on PATH."""
    return _resolve_cxxfilt() is not None


def _resolve_cxxfilt() -> str | None:
    """Locate ``c++filt``/``llvm-cxxfilt`` once and cache the result."""
    global _cxxfilt_checked, _cxxfilt_path
    if not _cxxfilt_checked:
        _cxxfilt_path = shutil.which("c++filt") or shutil.which("llvm-cxxfilt")
        _cxxfilt_checked = True
    return _cxxfilt_path


def _looks_mangled(name: str) -> bool:
    return name.startswith(_MANGLED_PREFIXES)


def demangle_names(names: list[str]) -> dict[str, str]:
    """Demangle a batch of symbol names.

    Returns a mapping of ``raw -> demangled`` containing only names that
    actually demangled to something different (i.e. genuine C++ symbols).
    Plain C names, unmangled names, and failures are omitted, so callers can
    treat a missing key as "no demangled form".

    Returns an empty dict if no demangler is available or no candidate names
    look mangled — in the latter case no subprocess is spawned.
    """
    tool = _resolve_cxxfilt()
    if not tool:
        return {}

    # Deduplicate while preserving order, and keep only mangled-looking names.
    candidates = [n for n in dict.fromkeys(names) if _looks_mangled(n)]
    if not candidates:
        return {}

    try:
        proc = subprocess.run(
            [tool],
            input="\n".join(candidates) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return {}

    # c++filt preserves line structure: one input line -> one output line.
    out_lines = proc.stdout.split("\n")
    result: dict[str, str] = {}
    for raw, demangled in zip(candidates, out_lines):
        demangled = demangled.strip()
        if demangled and demangled != raw:
            result[raw] = demangled
    return result
