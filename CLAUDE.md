# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

`binventory` is a binary inventory framework for firmware analysis. It indexes ELF binaries in a rootfs, resolves library dependencies and symbols, maps activation/launch paths, and answers cross-binary questions that no single-binary tool can answer.

Two-tier storage:

- **SQLite index** (`binventory.db`) — paths, checksec, imports/exports, dependency edges, symbol resolution, activation graph
- **BNDB mirror** (`bndbs/`) — per-binary Binary Ninja artifacts, rootfs-shaped, opened with `bn`

Phase 1 indexing is fast (ELF headers via `pyelftools`). Phase 2 batch-analyzes with Binary Ninja headless. Activation (Phase 1.5) parses init systems and vendor launch configs into a reachability graph.

## Build & Run

```bash
uv sync
uv run binventory --help

# Or install the CLI
uv tool install -e .
```

## Testing

```bash
uv run pytest
uv run pytest tests/test_queries.py
uv run pytest tests/test_queries.py::test_foo -v
```

Tests use synthetic ELF fixtures and mock data — no real firmware required.

## Architecture

```
src/binventory/
  cli.py              # Click CLI entry
  config.py           # Project config (binventory.toml)
  models.py           # Shared models
  indexer/            # Phase 1: scan, parse ELF, link DT_NEEDED, build index
  analyzer/           # Phase 2: BN headless batch → bndbs/
  activation/         # Phase 1.5: systemd/dbus/vendor providers → activation graph
  db/                 # SQLite schema, connection, queries
  query/              # Search, dependency graph, attack-surface aggregates
```

**Division of labor with `bn`:** binventory answers “which binaries?”; `bn` answers “what’s inside this binary?”. Typical hop: inventory query → identify target → `bn load bndbs/<path>.bndb`.

### Path convention

Index paths are **rootfs-relative without a leading slash** (`usr/bin/foo`, not `/usr/bin/foo`). Symlinks are separate index rows from their targets.

### Pattern syntax

Symbol search: `*` GLOB wildcards, `|` alternation. Not full regex.

## Conventions

- Type hints preferred; keep CLI text and `--json` output consistent for agent use
- Query commands that list binaries should support filters (`--type`, `--path`, security flags) when practical
- Prefer structured errors over tracebacks for user-facing CLI failures
- Test files mirror concern: `test_scanner.py`, `test_linker.py`, `test_queries.py`, etc.

## Issues, PRs & Commits — Sanitize Test Data

This tool is dogfooded against real firmware images (and other proprietary rootfs trees). **Never disclose data from those targets in anything shared or committed** — GitHub issues, PR descriptions, commit messages, review notes, or checked-in fixtures.

Treat as sensitive:

- Firmware / product / OEM / program names
- Binary and library basenames or full paths that identify a target
- Subsystem, service, unit, or config names unique to a product
- Real function / symbol / soname strings from a target
- Concrete addresses, socket paths, config file contents, or decompiled output from a target
- Project directory names, rootfs mount paths, or instance IDs that reveal the engagement

Instead, **reproduce the bug or demonstrate the need with realistic mock data that stands on its own.** Invent plausible firmware layouts, binary paths, symbols, and activation units that exhibit the same behavior, and keep them internally consistent so the example reads like a real session. A reader should understand the defect or feature from the example alone, without access to — or knowledge of — the original firmware.

### Good mock patterns

```text
# Fictional rootfs paths
usr/platform/bin/SvcOrchestrator
usr/platform/lib/libIpcBus.so
usr/vendor/bin/MediaBridge
usr/vendor/lib/libHalCan.so
etc/platform/launch/modules.cfg

# Fictional symbols / IPC
Ipc_StartServer, Ipc_ProcessRequest
/tmp/platform_svc.sock
```

### Bad (do not paste from dogfood sessions)

- Real product codenames, vendor trees, or service binary names from a live index
- Unredacted `binventory ls` / `security` / `runs` / `deps` dumps from a sensitive project
- Decompilation or strings lifted from a target’s BNDB

When in doubt: rewrite with mock names before filing or committing.
