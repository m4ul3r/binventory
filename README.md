# binventory

Binary inventory framework for firmware analysis. Index ELF binaries, map dependency graphs, and assess attack surfaces across firmware filesystems.

## Install

```bash
uv sync
```

## Quick Start

```bash
# Initialize and index a firmware rootfs
binventory init /path/to/rootfs --name my_firmware --output ./analysis
cd ./analysis
binventory index

# Query
binventory ls --type exec
binventory imports "system|execve|popen"
binventory deps usr/bin/some_binary --transitive
binventory security
binventory impact usr/lib/libcritical.so
```

## Commands

### Project Setup

| Command | Description |
|---------|-------------|
| `binventory init <rootfs> --name <name> --output <dir>` | Initialize a project |
| `binventory index [--force]` | Phase 1: index ELF headers (~60s) |
| `binventory analyze [--workers N] [--resume]` | Phase 2: BN batch analysis (hours) |
| `binventory status` | Show progress |

### Queries

| Command | Description |
|---------|-------------|
| `binventory ls [--type exec\|dyn\|rel] [--path GLOB]` | List binaries |
| `binventory info <path>` | Detailed binary info |
| `binventory deps <path> [--transitive]` | Dependency tree |
| `binventory rdeps <path> [--transitive]` | Reverse dependencies |
| `binventory imports <pattern>` | Search imported symbols |
| `binventory exports <pattern>` | Search exported symbols |

### Security

| Command | Description |
|---------|-------------|
| `binventory security` | Attack surface overview |
| `binventory impact <library>` | Library blast radius |
| `binventory ls --setuid` | Setuid binaries |
| `binventory ls --no-pie --no-canary` | Weak security executables |

All query commands support `--json` for machine-readable output.

## Architecture

```
rootfs ──▶ scanner ──▶ elf_parser ──▶ SQLite index (binventory.db)
             (Phase 1: ~60 sec)              │
                                      NetworkX graph (in-memory)

rootfs ──▶ BN headless pool ──▶ bndbs/ *.bndb
             (Phase 2: hours)     (mirror filesystem)
```

**Two-tier storage:**
- **SQLite index** — cross-binary metadata: paths, checksec, permissions, imports, exports, dependency edges, symbol resolution
- **BNDB mirror** — per-binary Binary Ninja analysis artifacts, queried by `bn`

Phase 1 uses `pyelftools` for fast ELF header extraction. Phase 2 runs Binary Ninja headless in parallel to generate `.bndb` files.

## Pattern Syntax

Symbol search supports GLOB wildcards and pipe alternation:

```bash
binventory imports "system"              # exact match
binventory imports "system|execve|popen" # alternation
binventory imports "*_chk"              # wildcard
binventory exports "NS_*"              # prefix match
```

## Claude Code Skill

```bash
binventory skill install
```

Installs the binventory skill into `~/.claude/skills/` so Claude Code can use the CLI for firmware analysis tasks.

## Phase 2: Binary Ninja Analysis

Requires Binary Ninja on `PYTHONPATH`:

```bash
PYTHONPATH=/opt/binaryninja/python binventory analyze --workers 4
binventory analyze --resume  # pick up where you left off
```

Generated `.bndb` files mirror the rootfs layout under `bndbs/`. Pairs well with [bn](https://github.com/banteg/bn) for deep per-binary analysis on the generated artifacts.

## Dependencies

- [pyelftools](https://github.com/eliben/pyelftools) — ELF header parsing
- [click](https://click.palletsprojects.com/) — CLI framework
- [networkx](https://networkx.org/) — dependency graph algorithms
- [Binary Ninja](https://binary.ninja/) — Phase 2 only, system install
