"""Parse ELF headers using pyelftools to extract metadata."""

from __future__ import annotations

from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.dynamic import DynamicSection
from elftools.elf.sections import SymbolTableSection

from binventory.models import ElfParseResult, SecurityInfo, Symbol

# Mapping from pyelftools e_type strings to our canonical names.
_TYPE_MAP = {
    "ET_EXEC": "ET_EXEC",
    "ET_DYN": "ET_DYN",
    "ET_REL": "ET_REL",
    "ET_CORE": "ET_CORE",
    "ET_NONE": "ET_NONE",
}

# Mapping from pyelftools e_machine strings to our canonical names.
_MACHINE_MAP = {
    "EM_AARCH64": "EM_AARCH64",
    "EM_ARM": "EM_ARM",
    "EM_386": "EM_386",
    "EM_X86_64": "EM_X86_64",
    "EM_MIPS": "EM_MIPS",
    "EM_PPC": "EM_PPC",
    "EM_PPC64": "EM_PPC64",
    "EM_RISCV": "EM_RISCV",
    "EM_S390": "EM_S390",
    "EM_SH": "EM_SH",
    "EM_SPARC": "EM_SPARC",
}

# Flags for RELRO/BIND_NOW detection.
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1

# PF_X flag for segment permissions.
_PF_X = 0x1


def parse_elf(file_path: Path) -> ElfParseResult:
    """Parse an ELF binary and return structured metadata.

    Extracts header info, dynamic dependencies, symbols, and security
    properties.  Handles malformed binaries gracefully by returning a
    partial result.
    """
    result = ElfParseResult()

    try:
        with open(file_path, "rb") as f:
            elf = ELFFile(f)

            # --- ELF header basics ---
            e_type = elf.header.e_type
            result.elf_type = _TYPE_MAP.get(e_type, e_type)

            e_machine = elf.header.e_machine
            result.machine = _MACHINE_MAP.get(e_machine, e_machine)

            # --- Security: NX (via PT_GNU_STACK) ---
            _extract_segment_security(elf, result)

            # --- Dynamic section: NEEDED, SONAME, RPATH/RUNPATH, BIND_NOW ---
            _extract_dynamic(elf, result)

            # --- Dynamic symbol table: imports / exports ---
            _extract_symbols(elf, result)

            # --- Security: PIE ---
            if result.elf_type == "ET_DYN":
                result.security.pie = True
            elif result.elf_type == "ET_EXEC":
                result.security.pie = False

            # --- Security: canary and FORTIFY (from imports) ---
            import_names = {s.name for s in result.imports}
            result.security.canary = "__stack_chk_fail" in import_names
            result.security.fortify = any(
                n.endswith("_chk") for n in import_names
            )

    except Exception:
        # Return whatever we have so far for malformed binaries.
        pass

    return result


def _extract_segment_security(elf: ELFFile, result: ElfParseResult) -> None:
    """Analyse program headers for NX and RELRO segments."""
    has_gnu_stack = False
    has_gnu_relro = False

    for seg in elf.iter_segments():
        seg_type = seg.header.p_type
        if seg_type == "PT_GNU_STACK":
            has_gnu_stack = True
            # NX is enabled when the stack is NOT executable.
            result.security.nx = not bool(seg.header.p_flags & _PF_X)
        elif seg_type == "PT_GNU_RELRO":
            has_gnu_relro = True

    if not has_gnu_stack:
        # No PT_GNU_STACK segment — NX is likely enabled on modern systems.
        result.security.nx = True

    if has_gnu_relro:
        # Start with partial; upgraded to full if BIND_NOW detected later.
        result.security.relro = "partial"
    else:
        result.security.relro = "none"


def _extract_dynamic(elf: ELFFile, result: ElfParseResult) -> None:
    """Extract information from the dynamic section."""
    rpath_parts: list[str] = []

    for section in elf.iter_sections():
        if not isinstance(section, DynamicSection):
            continue

        for tag in section.iter_tags():
            d_tag = tag.entry.d_tag
            if d_tag == "DT_NEEDED":
                result.needed.append(tag.needed)
            elif d_tag == "DT_SONAME":
                result.soname = tag.soname
            elif d_tag in ("DT_RPATH", "DT_RUNPATH"):
                rpath_parts.append(tag.runpath if d_tag == "DT_RUNPATH" else tag.rpath)
            elif d_tag == "DT_BIND_NOW":
                # RELRO upgrade: partial -> full
                if result.security.relro == "partial":
                    result.security.relro = "full"
            elif d_tag == "DT_FLAGS":
                if tag.entry.d_val & _DF_BIND_NOW:
                    if result.security.relro == "partial":
                        result.security.relro = "full"
            elif d_tag == "DT_FLAGS_1":
                if tag.entry.d_val & _DF_1_NOW:
                    if result.security.relro == "partial":
                        result.security.relro = "full"

    if rpath_parts:
        result.security.rpath = ":".join(rpath_parts)


def _extract_symbols(elf: ELFFile, result: ElfParseResult) -> None:
    """Extract imports and exports from .dynsym."""
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is None or not isinstance(dynsym, SymbolTableSection):
        return

    for sym in dynsym.iter_symbols():
        name = sym.name
        if not name:
            continue

        binding = sym.entry.st_info.bind
        if binding not in ("STB_GLOBAL", "STB_WEAK"):
            continue

        # Normalise type/binding strings.
        sym_type_raw = sym.entry.st_info.type
        sym_type = _normalise_sym_type(sym_type_raw)
        binding_str = "GLOBAL" if binding == "STB_GLOBAL" else "WEAK"

        shndx = sym.entry.st_shndx

        if shndx == "SHN_UNDEF":
            result.imports.append(
                Symbol(
                    name=name,
                    is_import=True,
                    sym_type=sym_type,
                    binding=binding_str,
                    size=sym.entry.st_size,
                    address=sym.entry.st_value,
                )
            )
        else:
            result.exports.append(
                Symbol(
                    name=name,
                    is_import=False,
                    sym_type=sym_type,
                    binding=binding_str,
                    size=sym.entry.st_size,
                    address=sym.entry.st_value,
                )
            )


def _normalise_sym_type(raw: str) -> str:
    """Convert pyelftools symbol type to a short canonical string."""
    mapping = {
        "STT_FUNC": "FUNC",
        "STT_OBJECT": "OBJECT",
        "STT_NOTYPE": "NOTYPE",
        "STT_SECTION": "SECTION",
        "STT_FILE": "FILE",
        "STT_TLS": "TLS",
        "STT_GNU_IFUNC": "IFUNC",
    }
    return mapping.get(raw, raw)
