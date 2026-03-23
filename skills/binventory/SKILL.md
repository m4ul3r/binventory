---
name: binventory
description: Use the local binventory CLI for firmware binary inventory work. Prefer this skill for cross-binary dependency graphs, import/export search, attack surface analysis, security posture assessment, and impact analysis across firmware filesystems. Works with any indexed firmware image.
---

# binventory

Use this skill when the user wants to query, search, or analyze binaries across a firmware filesystem and a binventory project has been initialized. The tool indexes all ELF binaries in a rootfs, resolves library dependencies, and provides cross-binary queries that no single-binary tool can answer.

## Workflow

1. Check if a project exists:

```bash
binventory status
```

If no project exists, initialize and index:

```bash
binventory init /path/to/rootfs --name firmware_name --output ./analysis
cd ./analysis
binventory index
```

Phase 1 indexing takes ~60 seconds and extracts imports, exports, dependencies, and security properties from ELF headers without Binary Ninja.

2. Query the index. All query commands support `--json` for structured output.

3. For deep per-binary analysis (decompilation, xrefs), use `bn` or `binja-analyze` on the individual binary or its `.bndb` artifact. binventory answers "which binaries?" questions; `bn` answers "what's inside this binary?" questions.

## High-Value Commands

### Discovery and status

```bash
binventory status                                    # Show index stats and BN analysis progress
binventory ls                                        # List all binaries
binventory ls --type exec                            # List executables only
binventory ls --type dyn                             # List shared objects only
binventory ls --path "usr/tagl/*"                    # Filter by path glob
binventory ls --type exec --path "usr/local/bin/*"   # Combine filters
binventory info usr/tagl/bin/DiagService             # Full detail for one binary
```

### Dependency analysis

```bash
binventory deps usr/tagl/bin/DiagService             # Direct dependencies
binventory deps usr/tagl/bin/DiagService --transitive  # Full transitive closure
binventory rdeps usr/tagl/lib/libNS_FrameworkUnified.so  # Who depends on this lib?
binventory rdeps usr/tagl/lib/libCAN_API.so --transitive  # Full reverse transitive
```

Use `deps` to understand what a binary needs. Use `rdeps` to understand who would be affected if a library has a vulnerability.

### Symbol search

```bash
binventory imports "system"                          # Find binaries importing system()
binventory imports "system|execve|popen"             # Pipe-separated alternation
binventory imports "recv|accept|socket" --type exec  # Network-facing executables only
binventory imports "*_chk"                           # GLOB wildcards
binventory exports "Clock_*"                         # Find exported Clock API symbols
binventory exports "NS_*"                            # All NS_ framework exports
```

Pattern syntax: `*` for GLOB wildcards, `|` for alternation (OR). Patterns match against symbol names.

### Security analysis

```bash
binventory security                                  # Full attack surface overview
binventory security --json                           # Machine-readable security data
binventory ls --setuid                               # Setuid binaries
binventory ls --no-pie                               # Executables without PIE
binventory ls --no-canary                            # Executables without stack canary
binventory ls --no-pie --no-canary                   # Combine security filters
binventory impact usr/tagl/lib/libNS_FrameworkUnified.so  # Blast radius analysis
```

`binventory security` aggregates: total binary counts, PIE/NX/canary/RELRO coverage, setuid binaries, network-facing binaries, unsafe function users, and weak security executables.

`binventory impact` shows the full transitive blast radius — all binaries (and specifically all executables) that would be affected if a given library is compromised.

### Binary Ninja batch analysis (Phase 2)

```bash
binventory analyze --workers 4                       # Run BN headless on all binaries
binventory analyze --workers 2 --max-size 10MB       # Limit to small binaries first
binventory analyze --resume                          # Resume interrupted analysis
binventory status                                    # Check progress
```

Phase 2 generates `.bndb` files in a mirror filesystem under the project's `bndbs/` directory. These can be opened with `bn load` or Binary Ninja directly. Phase 2 requires Binary Ninja on `PYTHONPATH`.

### JSON output

All query commands accept `--json` for machine-readable output:

```bash
binventory ls --type exec --json
binventory imports "system|execve" --json
binventory security --json
binventory impact usr/tagl/lib/libNS_FrameworkUnified.so --json
binventory info usr/tagl/bin/DiagService --json
binventory deps usr/tagl/bin/DiagService --json
```

Use `--json` when you need to pipe results to `jq`, process them programmatically, or when the text output is too long to scan.

## Re-indexing

If the rootfs changes or you want a clean slate:

```bash
binventory index --force
```

This drops all existing index data for the firmware and re-indexes from scratch. Phase 2 BN analysis state is also reset.

## Data Model

binventory uses a two-tier storage model:

- **SQLite index** (`binventory.db`): cross-binary metadata — binary paths, checksec properties, file permissions, imports, exports, dependency edges, symbol resolution. This is what all query commands read.
- **BNDB mirror** (`bndbs/`): per-binary Binary Ninja analysis artifacts. These mirror the rootfs directory structure (e.g., `bndbs/usr/tagl/bin/DiagService.bndb`). Queried by `bn`/`binja-analyze`, not by binventory.

The index stores everything extractable from ELF headers. Deep per-binary data (decompilation, xrefs, CFGs) lives in the BNDBs.

## Complementary tools

- **`bn`**: deep per-binary analysis — decompile, xrefs, type inspection, struct editing. Use after binventory identifies interesting binaries.
- **`pry`**: dynamic debugging — breakpoints, stepping, memory inspection. Use after binventory identifies attack surface targets.
- **`binja-analyze`**: headless BN CLI for quick one-off analysis without the bridge.

Typical workflow: `binventory imports "recv|accept"` to find network-facing binaries → `bn load bndbs/usr/tagl/bin/target.bndb` to reverse engineer the interesting one → `pry launch` to debug it.

## Known Quirks

- **Path format**: All binary paths are relative to the rootfs without a leading slash. Use `usr/tagl/bin/DiagService`, not `/usr/tagl/bin/DiagService`.
- **Symlinks are indexed separately**: A symlink and its target are separate entries in the index. Use `binventory info` to see if a binary is a symlink and what it points to.
- **GLOB vs regex**: `binventory imports` uses GLOB patterns (`*` wildcards), not regex. Use `|` for alternation. `system|execve` works; `system.*` does not (use `system*` instead).
- **Phase 2 requires BN on PYTHONPATH**: If `binventory analyze` fails with "Binary Ninja Python API not available", set `PYTHONPATH=/opt/binaryninja/python` before running.
- **Large firmwares**: Phase 1 indexing scales linearly. For a 4,000-binary firmware, expect ~60 seconds. Phase 2 BN analysis is the bottleneck at ~4-8 hours with 4 workers.
