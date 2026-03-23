"""Tests for the ELF parser module."""

from __future__ import annotations

from pathlib import Path

import pytest

from binventory.indexer.elf_parser import parse_elf


def _find_system_elf() -> Path | None:
    """Find a real ELF binary available on the system for testing."""
    candidates = [
        Path("/usr/bin/ls"),
        Path("/bin/ls"),
        Path("/usr/bin/true"),
        Path("/bin/true"),
        Path("/usr/bin/cat"),
        Path("/bin/cat"),
    ]
    for c in candidates:
        if c.exists() and c.is_file():
            # Verify it's actually an ELF.
            try:
                with open(c, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        return c
            except OSError:
                continue
    return None


_SYSTEM_ELF = _find_system_elf()
_REQUIRES_SYSTEM_ELF = pytest.mark.skipif(
    _SYSTEM_ELF is None,
    reason="No suitable system ELF binary found",
)


class TestParseElf:
    """Tests for parse_elf() on real system binaries."""

    @_REQUIRES_SYSTEM_ELF
    def test_basic_header(self) -> None:
        """ELF type and machine are extracted."""
        result = parse_elf(_SYSTEM_ELF)

        assert result.elf_type in ("ET_EXEC", "ET_DYN")
        assert result.machine != ""
        assert result.machine.startswith("EM_")

    @_REQUIRES_SYSTEM_ELF
    def test_imports_present(self) -> None:
        """A dynamically-linked binary has import symbols."""
        result = parse_elf(_SYSTEM_ELF)

        # Most system binaries are dynamically linked.
        if result.needed:
            assert len(result.imports) > 0
            # All imports should have names.
            for sym in result.imports:
                assert sym.name != ""
                assert sym.is_import is True
                assert sym.binding in ("GLOBAL", "WEAK")

    @_REQUIRES_SYSTEM_ELF
    def test_needed_libraries(self) -> None:
        """DT_NEEDED entries are extracted."""
        result = parse_elf(_SYSTEM_ELF)

        # Most system ELFs link against libc.
        if result.needed:
            # All entries should be non-empty strings.
            for lib in result.needed:
                assert isinstance(lib, str)
                assert len(lib) > 0

    @_REQUIRES_SYSTEM_ELF
    def test_security_properties(self) -> None:
        """Security properties are extracted."""
        result = parse_elf(_SYSTEM_ELF)
        sec = result.security

        # NX should be set (virtually all modern binaries).
        assert sec.nx is not None

        # PIE should be set for ET_DYN.
        if result.elf_type == "ET_DYN":
            assert sec.pie is True

        # RELRO should have a valid value.
        assert sec.relro in ("none", "partial", "full")

        # Canary and fortify should be booleans.
        assert isinstance(sec.canary, bool)
        assert isinstance(sec.fortify, bool)

    @_REQUIRES_SYSTEM_ELF
    def test_symbol_types(self) -> None:
        """Symbol types are one of the expected values."""
        result = parse_elf(_SYSTEM_ELF)
        valid_types = {"FUNC", "OBJECT", "NOTYPE", "TLS", "IFUNC", "SECTION", "FILE"}

        for sym in result.imports + result.exports:
            assert sym.sym_type in valid_types, f"unexpected type: {sym.sym_type}"

    def test_malformed_binary(self, tmp_path: Path) -> None:
        """A malformed file returns a partial (default) result without crashing."""
        bad_elf = tmp_path / "bad_elf"
        bad_elf.write_bytes(b"\x7fELF" + b"\x00" * 10)

        result = parse_elf(bad_elf)
        # Should not raise — just return a partial result.
        assert result is not None

    def test_nonexistent_file(self, tmp_path: Path) -> None:
        """A nonexistent file returns a default result without crashing."""
        result = parse_elf(tmp_path / "does_not_exist")
        assert result is not None
        assert result.elf_type == ""


class TestParseElfExports:
    """Tests focusing on export symbol extraction."""

    @_REQUIRES_SYSTEM_ELF
    def test_exports_on_shared_lib(self) -> None:
        """Shared libraries should have export symbols."""
        # Try to find a shared library.
        lib_candidates = [
            Path("/usr/lib/x86_64-linux-gnu/libc.so.6"),
            Path("/lib/x86_64-linux-gnu/libc.so.6"),
            Path("/lib64/libc.so.6"),
            Path("/usr/lib/libc.so.6"),
        ]
        lib_path = None
        for c in lib_candidates:
            if c.exists() and c.is_file():
                lib_path = c
                break

        if lib_path is None:
            pytest.skip("No system libc shared library found")

        result = parse_elf(lib_path)
        assert result.elf_type == "ET_DYN"
        assert len(result.exports) > 0

        # Check that exports have is_import=False.
        for sym in result.exports:
            assert sym.is_import is False
