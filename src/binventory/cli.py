"""Click CLI entry point for bInventory."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Optional

import click

from .config import Settings, find_project_dir


def _load_settings(project: Optional[str]) -> Settings:
    """Load settings from the project directory."""
    try:
        if project:
            return Settings.load(Path(project))
        return Settings.load(find_project_dir())
    except FileNotFoundError as exc:
        # Expected condition (no project / no config) — render cleanly
        # instead of dumping a traceback. Click prints "Error: <msg>" to
        # stderr and exits 1.
        raise click.ClickException(str(exc)) from exc


def _get_firmware_id(settings: Settings) -> int:
    """Get the firmware_id from the database for the configured firmware."""
    from .db.connection import connect
    from .db.queries import get_firmware_by_name

    conn = connect(settings.db_path, readonly=True)
    row = get_firmware_by_name(conn, settings.name)
    conn.close()
    if row is None:
        click.echo(f"Error: firmware '{settings.name}' not found. Run 'binventory index' first.", err=True)
        raise SystemExit(1)
    return row["id"]


def _output(data, as_json: bool) -> None:
    """Output data as JSON or formatted text."""
    if as_json:
        click.echo(json.dumps(data, indent=2, default=str))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                click.echo("  ".join(f"{k}={v}" for k, v in item.items()))
            else:
                click.echo(item)
    elif isinstance(data, dict):
        for k, v in data.items():
            click.echo(f"{k}: {v}")
    else:
        click.echo(data)


@click.group()
@click.option("--project", "-p", default=None, help="Path to project directory (default: search upward for binventory.toml)")
@click.pass_context
def main(ctx, project):
    """bInventory: Binary inventory framework for firmware analysis."""
    ctx.ensure_object(dict)
    ctx.obj["project"] = project


# ---------------------------------------------------------------------------
# Project setup commands
# ---------------------------------------------------------------------------


@main.command()
@click.argument("rootfs_path", type=click.Path(exists=True))
@click.option("--name", "-n", required=True, help="Name for this firmware image")
@click.option("--output", "-o", default=".", help="Output directory for analysis artifacts")
def init(rootfs_path, name, output):
    """Initialize a new firmware analysis project."""
    output_dir = Path(output).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    settings = Settings(
        name=name,
        rootfs=Path(rootfs_path).resolve(),
        output_dir=output_dir,
    )
    settings.save()

    # Create bndbs directory
    settings.bndbs_path.mkdir(parents=True, exist_ok=True)

    click.echo(f"Initialized bInventory project '{name}'")
    click.echo(f"  Rootfs:  {settings.rootfs}")
    click.echo(f"  Output:  {output_dir}")
    click.echo(f"  Config:  {output_dir / 'binventory.toml'}")
    click.echo(f"\nRun 'binventory index' to start Phase 1 indexing.")


@main.command()
@click.option("--force", is_flag=True, help="Drop existing data and re-index")
@click.pass_context
def index(ctx, force):
    """Run Phase 1 ELF header indexing (fast, ~60 seconds)."""
    settings = _load_settings(ctx.obj["project"])

    from .indexer.index_builder import build_index

    db_path = build_index(
        rootfs=settings.rootfs,
        output_dir=settings.output_dir,
        name=settings.name,
        force=force,
    )
    click.echo(f"\nDatabase: {db_path}", err=True)


@main.command()
@click.option("--workers", "-w", default=4, help="Number of parallel BN worker processes")
@click.option("--max-size", default="50MB", help="Skip binaries larger than this (e.g., 50MB, 10MB)")
@click.option("--resume/--no-resume", default=True, help="Resume from where we left off")
@click.pass_context
def analyze(ctx, workers, max_size, resume):
    """Run Phase 2 Binary Ninja batch analysis (slow, hours)."""
    from .analyzer.worker import check_binja_available

    if not check_binja_available():
        click.echo("Error: Binary Ninja Python API not available.", err=True)
        click.echo("Ensure /opt/binaryninja/python is on PYTHONPATH.", err=True)
        raise SystemExit(1)

    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    # Parse max-size
    max_bytes = _parse_size(max_size)

    from .analyzer.batch import analyze_batch

    result = analyze_batch(
        db_path=settings.db_path,
        rootfs=settings.rootfs,
        bndb_dir=settings.bndbs_path,
        firmware_id=firmware_id,
        max_workers=workers,
        max_binary_size=max_bytes,
        resume=resume,
    )

    click.echo(f"\nBatch complete: {result.succeeded} succeeded, {result.failed} failed, {result.skipped} skipped", err=True)
    if result.errors:
        click.echo(f"Errors ({len(result.errors)}):", err=True)
        for path, err in result.errors[:10]:
            click.echo(f"  {path}: {err}", err=True)


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def status(ctx, as_json):
    """Show indexing and analysis progress."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .db.queries import get_analysis_stats, count_binaries

    conn = connect(settings.db_path, readonly=True)
    stats = get_analysis_stats(conn, firmware_id)
    type_counts = count_binaries(conn, firmware_id)
    conn.close()

    data = {
        "firmware": settings.name,
        "rootfs": str(settings.rootfs),
        "total_binaries": stats["total"],
        "by_type": type_counts,
        "bn_analyzed": stats["analyzed"],
        "bn_pending": stats["pending"],
        "symlinks": stats["symlinks"],
    }

    if as_json:
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"Firmware: {settings.name}")
        click.echo(f"Rootfs:   {settings.rootfs}")
        click.echo(f"Total:    {stats['total']} binaries")
        for elf_type, count in sorted(type_counts.items()):
            click.echo(f"  {elf_type}: {count}")
        click.echo(f"BN analyzed: {stats['analyzed']}")
        click.echo(f"BN pending:  {stats['pending']}")
        click.echo(f"Symlinks:    {stats['symlinks']}")


# ---------------------------------------------------------------------------
# Query commands
# ---------------------------------------------------------------------------


@main.command("ls")
@click.option("--type", "elf_type", type=click.Choice(["exec", "dyn", "rel"]), help="Filter by ELF type")
@click.option("--path", "path_glob", default=None, help="Filter by path GLOB pattern")
@click.option("--no-pie", is_flag=True, help="Show only binaries without PIE")
@click.option("--no-canary", is_flag=True, help="Show only binaries without stack canary")
@click.option("--no-nx", is_flag=True, help="Show only binaries without NX")
@click.option("--setuid", is_flag=True, help="Show only setuid binaries")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def ls_cmd(ctx, elf_type, path_glob, no_pie, no_canary, no_nx, setuid, as_json):
    """List binaries with optional filters."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .db.queries import list_binaries_filtered

    elf_type_map = {"exec": "ET_EXEC", "dyn": "ET_DYN", "rel": "ET_REL"}
    mapped_type = elf_type_map.get(elf_type) if elf_type else None

    conn = connect(settings.db_path, readonly=True)
    binaries = list_binaries_filtered(
        conn, firmware_id,
        elf_type=mapped_type,
        path_glob=path_glob,
        no_pie=no_pie,
        no_canary=no_canary,
        no_nx=no_nx,
        setuid=setuid,
    )
    conn.close()

    if as_json:
        data = [
            {
                "path": b.path,
                "elf_type": b.elf_type,
                "size": b.size,
                "pie": b.security.pie,
                "nx": b.security.nx,
                "relro": b.security.relro,
                "canary": b.security.canary,
                "setuid": b.permissions.is_setuid,
            }
            for b in binaries
        ]
        click.echo(json.dumps(data, indent=2))
    else:
        for b in binaries:
            flags = []
            if b.permissions.is_setuid:
                flags.append("SUID")
            if b.security.pie:
                flags.append("PIE")
            if b.security.nx:
                flags.append("NX")
            if b.security.canary:
                flags.append("CAN")
            if b.security.relro == "full":
                flags.append("RELRO")
            flag_str = " ".join(flags)
            click.echo(f"{b.path:60s} {b.elf_type:8s} {b.size:>10d}  {flag_str}")

        click.echo(f"\n{len(binaries)} binaries", err=True)


@main.command()
@click.argument("binary_path")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def info(ctx, binary_path, as_json):
    """Show detailed info for a binary."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .db.queries import get_binary_by_path, get_dependencies

    conn = connect(settings.db_path, readonly=True)
    b = get_binary_by_path(conn, firmware_id, binary_path)
    if b is None:
        click.echo(f"Error: binary '{binary_path}' not found.", err=True)
        conn.close()
        raise SystemExit(1)

    deps = get_dependencies(conn, b.id)
    conn.close()

    if as_json:
        data = {
            "path": b.path,
            "sha256": b.sha256,
            "size": b.size,
            "elf_type": b.elf_type,
            "machine": b.machine,
            "soname": b.soname,
            "permissions": {
                "mode": oct(b.permissions.mode),
                "uid": b.permissions.uid,
                "gid": b.permissions.gid,
                "setuid": b.permissions.is_setuid,
                "setgid": b.permissions.is_setgid,
                "world_writable": b.permissions.is_world_writable,
            },
            "security": {
                "nx": b.security.nx,
                "pie": b.security.pie,
                "relro": b.security.relro,
                "canary": b.security.canary,
                "fortify": b.security.fortify,
                "rpath": b.security.rpath,
            },
            "dependencies": [{"name": name, "resolved": rid is not None} for name, rid in deps],
            "bn_analyzed": b.bn_analyzed,
            "bn_func_count": b.bn_func_count,
        }
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"Path:     {b.path}")
        click.echo(f"SHA256:   {b.sha256}")
        click.echo(f"Size:     {b.size} bytes")
        click.echo(f"Type:     {b.elf_type}")
        click.echo(f"Machine:  {b.machine}")
        if b.soname:
            click.echo(f"SONAME:   {b.soname}")
        click.echo(f"Mode:     {oct(b.permissions.mode)}")
        if b.permissions.is_setuid:
            click.echo(f"SETUID:   yes")
        click.echo()
        click.echo("Security:")
        click.echo(f"  NX:      {'yes' if b.security.nx else 'no'}")
        click.echo(f"  PIE:     {'yes' if b.security.pie else 'no'}")
        click.echo(f"  RELRO:   {b.security.relro or 'none'}")
        click.echo(f"  Canary:  {'yes' if b.security.canary else 'no'}")
        click.echo(f"  Fortify: {'yes' if b.security.fortify else 'no'}")
        if b.security.rpath:
            click.echo(f"  RPATH:   {b.security.rpath}")
        click.echo()
        if deps:
            click.echo(f"Dependencies ({len(deps)}):")
            for name, rid in deps:
                resolved = "resolved" if rid else "UNRESOLVED"
                click.echo(f"  {name} [{resolved}]")
        if b.bn_analyzed:
            click.echo(f"\nBN Analysis: {b.bn_func_count} functions")


@main.command()
@click.argument("binary_path")
@click.option("--transitive", "-t", is_flag=True, help="Show transitive (full) dependency tree")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def deps(ctx, binary_path, transitive, as_json):
    """Show dependency tree for a binary."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    result = engine.dependencies(binary_path, transitive=transitive)

    if transitive:
        # result is a set of paths
        data = sorted(result)
        if as_json:
            click.echo(json.dumps({"binary": binary_path, "transitive_deps": data}, indent=2))
        else:
            click.echo(f"Transitive dependencies of {binary_path} ({len(data)}):")
            for dep in data:
                click.echo(f"  {dep}")
    else:
        # result is list of (needed_name, resolved_id)
        if as_json:
            data = [{"name": name, "resolved": rid is not None} for name, rid in result]
            click.echo(json.dumps({"binary": binary_path, "dependencies": data}, indent=2))
        else:
            click.echo(f"Dependencies of {binary_path}:")
            for name, rid in result:
                resolved = "resolved" if rid else "UNRESOLVED"
                click.echo(f"  {name} [{resolved}]")


@main.command()
@click.argument("library_path")
@click.option("--transitive", "-t", is_flag=True, help="Show transitive reverse dependencies")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def rdeps(ctx, library_path, transitive, as_json):
    """Show reverse dependencies — what depends on this library."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    result = engine.reverse_dependencies(library_path, transitive=transitive)

    if transitive:
        data = sorted(result)
        if as_json:
            click.echo(json.dumps({"library": library_path, "reverse_deps": data}, indent=2))
        else:
            click.echo(f"Reverse dependencies of {library_path} ({len(data)}):")
            for dep in data:
                click.echo(f"  {dep}")
    else:
        if as_json:
            data = [{"path": b.path, "elf_type": b.elf_type} for b in result]
            click.echo(json.dumps({"library": library_path, "reverse_deps": data}, indent=2))
        else:
            click.echo(f"Binaries depending on {library_path}:")
            for b in result:
                click.echo(f"  {b.path} ({b.elf_type})")


@main.command("imports")
@click.argument("pattern")
@click.option("--type", "elf_type", type=click.Choice(["exec", "dyn"]), help="Filter by binary type")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def imports_cmd(ctx, pattern, elf_type, as_json):
    """Search for binaries importing symbols matching PATTERN.

    PATTERN supports * wildcards and | alternation (e.g., "system|execve|popen").
    """
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    results = engine.search_imports(pattern)

    # Optional type filter
    if elf_type:
        from .db.queries import get_binary_by_path
        elf_type_map = {"exec": "ET_EXEC", "dyn": "ET_DYN"}
        target_type = elf_type_map[elf_type]
        filtered = []
        for bpath, sym in results:
            b = get_binary_by_path(engine.conn, firmware_id, bpath)
            if b and b.elf_type == target_type:
                filtered.append((bpath, sym))
        results = filtered

    if as_json:
        # Group by binary
        grouped: dict[str, list[str]] = {}
        for bpath, sym in results:
            grouped.setdefault(bpath, []).append(sym)
        data = [{"binary_path": k, "symbols": v} for k, v in sorted(grouped.items())]
        click.echo(json.dumps(data, indent=2))
    else:
        # Group by binary for readable output
        grouped = {}
        for bpath, sym in results:
            grouped.setdefault(bpath, []).append(sym)
        for bpath in sorted(grouped):
            syms = grouped[bpath]
            click.echo(f"{bpath}")
            for s in sorted(syms):
                click.echo(f"    {s}")
        click.echo(f"\n{len(grouped)} binaries, {len(results)} imports", err=True)


@main.command("exports")
@click.argument("pattern")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def exports_cmd(ctx, pattern, as_json):
    """Search for binaries exporting symbols matching PATTERN.

    PATTERN supports * wildcards and | alternation.
    """
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    results = engine.search_exports(pattern)

    if as_json:
        grouped: dict[str, list[str]] = {}
        for bpath, sym in results:
            grouped.setdefault(bpath, []).append(sym)
        data = [{"binary_path": k, "symbols": v} for k, v in sorted(grouped.items())]
        click.echo(json.dumps(data, indent=2))
    else:
        grouped = {}
        for bpath, sym in results:
            grouped.setdefault(bpath, []).append(sym)
        for bpath in sorted(grouped):
            syms = grouped[bpath]
            click.echo(f"{bpath}")
            for s in sorted(syms):
                click.echo(f"    {s}")
        click.echo(f"\n{len(grouped)} binaries, {len(results)} exports", err=True)


# ---------------------------------------------------------------------------
# Security commands
# ---------------------------------------------------------------------------


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def security(ctx, as_json):
    """Show firmware security overview and attack surface."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .query.attack_surface import (
        security_overview,
        network_facing_binaries,
        unsafe_function_users,
        privileged_binaries,
        weak_security_binaries,
    )

    conn = connect(settings.db_path, readonly=True)

    overview = security_overview(conn, firmware_id)
    network = network_facing_binaries(conn, firmware_id)
    unsafe = unsafe_function_users(conn, firmware_id)
    privileged = privileged_binaries(conn, firmware_id)
    weak = weak_security_binaries(conn, firmware_id)
    conn.close()

    if as_json:
        data = {
            "overview": overview,
            "network_facing": network,
            "unsafe_function_users": unsafe,
            "privileged": privileged,
            "weak_security": weak,
        }
        click.echo(json.dumps(data, indent=2, default=str))
    else:
        click.echo("=== Security Overview ===\n")
        click.echo(f"Total binaries: {overview['total_binaries']}")
        click.echo(f"  With PIE:        {overview['with_pie']}")
        click.echo(f"  With NX:         {overview['with_nx']}")
        click.echo(f"  With Canary:     {overview['with_canary']}")
        click.echo(f"  With Full RELRO: {overview['with_full_relro']}")
        click.echo(f"  Setuid:          {overview['setuid']}")
        click.echo(f"  Dangerous imports: {overview['with_dangerous_imports']}")

        if privileged:
            click.echo(f"\n--- Privileged Binaries ({len(privileged)}) ---")
            for p in privileged:
                flags = []
                if p["is_setuid"]:
                    flags.append("SUID")
                if p["is_setgid"]:
                    flags.append("SGID")
                click.echo(f"  {p['binary_path']} [{', '.join(flags)}]")

        if network:
            click.echo(f"\n--- Network-Facing ({len(network)}) ---")
            for n in network[:20]:
                syms = ", ".join(n["matched_symbols"][:5])
                click.echo(f"  {n['binary_path']}: {syms}")
            if len(network) > 20:
                click.echo(f"  ... and {len(network) - 20} more")

        if unsafe:
            click.echo(f"\n--- Unsafe Function Users ({len(unsafe)}) ---")
            for u in unsafe[:20]:
                syms = ", ".join(u["matched_symbols"][:5])
                click.echo(f"  {u['binary_path']}: {syms}")
            if len(unsafe) > 20:
                click.echo(f"  ... and {len(unsafe) - 20} more")

        if weak:
            click.echo(f"\n--- Weak Security Executables ({len(weak)}) ---")
            for w in weak[:20]:
                issues = []
                if not w["pie"]:
                    issues.append("no-PIE")
                if not w["canary"]:
                    issues.append("no-canary")
                if w["relro"] in (None, "none", "partial"):
                    issues.append(f"RELRO={w['relro'] or 'none'}")
                click.echo(f"  {w['binary_path']}: {', '.join(issues)}")
            if len(weak) > 20:
                click.echo(f"  ... and {len(weak) - 20} more")


@main.command()
@click.argument("library_path")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def impact(ctx, library_path, as_json):
    """Analyze the blast radius if a library is compromised."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)

    try:
        result = engine.impact_analysis(library_path)
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        raise SystemExit(1)

    if as_json:
        click.echo(json.dumps(result, indent=2, default=list))
    else:
        click.echo(f"Impact analysis for: {library_path}")
        click.echo(f"  Total affected: {result['total_affected']}")
        click.echo(f"  Affected executables: {len(result['affected_executables'])}")
        if result["affected_executables"]:
            click.echo("\n  Executables:")
            for exe in sorted(result["affected_executables"]):
                click.echo(f"    {exe}")
        if result["affected_binaries"]:
            other = set(result["affected_binaries"]) - set(result["affected_executables"])
            if other:
                click.echo(f"\n  Other affected ({len(other)}):")
                for lib in sorted(other)[:20]:
                    click.echo(f"    {lib}")
                if len(other) > 20:
                    click.echo(f"    ... and {len(other) - 20} more")


# ---------------------------------------------------------------------------
# Activation / reachability (Phase 1.5)
# ---------------------------------------------------------------------------


@main.group()
def activation():
    """Activation/reachability graph: what runs, as whom, triggered by what."""
    pass


@activation.command("build")
@click.pass_context
def activation_build(ctx):
    """(Re)parse init systems (systemd, dbus, ...) into the activation graph."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .activation.orchestrator import build_activation

    conn = connect(settings.db_path)
    coverage = build_activation(conn, firmware_id, settings.rootfs)
    conn.close()

    for c in coverage:
        mark = "+" if c.detected else "-"
        click.echo(
            f"[{mark}] {c.provider:16s} conf={c.confidence:.2f} "
            f"nodes={c.nodes} edges={c.edges} files={c.files_parsed}"
        )
        for note in c.notes:
            click.echo(f"      note: {note}")


@activation.command("coverage")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def activation_coverage(ctx, as_json):
    """How many executables have a known launch path — and the orphans that don't."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .activation import store

    conn = connect(settings.db_path, readonly=True)
    reachable_rows = store.reachable_nodes(conn, firmware_id)
    orphans = store.orphan_executables(conn, firmware_id)
    conn.close()

    service_like = [r["path"] for r in orphans if r["service_like"]]
    data = {
        "reachable_nodes": len(reachable_rows),
        "orphan_programs": len(orphans),
        "service_like_orphans": service_like,
        "orphans": [r["path"] for r in orphans],
    }
    if as_json:
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"Reachable activation nodes: {len(reachable_rows)}")
        click.echo(
            f"Orphan programs (no known launch path): {len(orphans)} "
            f"({len(service_like)} look like services — launched by an unparsed mechanism)"
        )
        if service_like:
            click.echo("\n  service-like orphans (audit / next-provider worklist):")
            for p in service_like[:40]:
                click.echo(f"    {p}")
            if len(service_like) > 40:
                click.echo(f"    ... and {len(service_like) - 40} more")


@main.command()
@click.argument("binary_path")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def runs(ctx, binary_path, as_json):
    """Show how a binary is launched: trigger, run-as, source unit."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .activation import store

    conn = connect(settings.db_path, readonly=True)
    rows = store.activation_for_binary(conn, firmware_id, binary_path)
    conn.close()

    if as_json:
        click.echo(json.dumps([dict(r) for r in rows], indent=2, default=str))
        return
    if not rows:
        click.echo(f"{binary_path}: no known activation (orphan or unparsed mechanism)")
        return
    for r in rows:
        click.echo(
            f"{r['name']}  [{r['provider']}]  trigger={r['trigger']}  enabled={r['enabled']}"
        )
        if r["run_user"] or r["run_selinux"] or r["run_caps"]:
            click.echo(
                f"    run-as: user={r['run_user']} caps={r['run_caps']} selinux={r['run_selinux']}"
            )
        if r["source_file"]:
            click.echo(f"    source: {r['source_file']}")
        if r["exec_raw"]:
            click.echo(f"    exec:   {r['exec_raw']}")


@main.command()
@click.option("--trigger", help="Filter by trigger (boot|socket|dbus|device|timer)")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def reachable(ctx, trigger, as_json):
    """List activation nodes reachable from boot/socket/dbus/device/timer."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .activation import store

    conn = connect(settings.db_path, readonly=True)
    rows = store.reachable_nodes(conn, firmware_id)
    conn.close()

    if trigger:
        rows = [r for r in rows if r["trigger"] == trigger]

    if as_json:
        click.echo(json.dumps([dict(r) for r in rows], indent=2, default=str))
        return
    for r in rows:
        click.echo(
            f"{r['trigger']:8s} {(r['name'] or ''):40s} "
            f"user={r['run_user'] or '-'} {r['exec_path'] or ''}"
        )
    click.echo(f"\n{len(rows)} reachable nodes", err=True)


# ---------------------------------------------------------------------------
# Skill management
# ---------------------------------------------------------------------------


def _repo_root() -> Path:
    """Get the binventory repository root."""
    return Path(__file__).resolve().parents[2]


def _skill_source_dir() -> Path:
    return _repo_root() / "skills" / "binventory"


def _claude_skills_dir() -> Path:
    claude_home = os.environ.get("CLAUDE_HOME", str(Path.home() / ".claude"))
    return Path(claude_home) / "skills"


def _skill_install_dir() -> Path:
    return _claude_skills_dir() / "binventory"


@main.group()
def skill():
    """Manage the Claude Code skill."""
    pass


@skill.command("install")
@click.option("--dest", type=click.Path(), default=None, help="Custom install destination")
@click.option("--mode", type=click.Choice(["symlink", "copy"]), default="symlink", help="Install mode")
@click.option("--force", is_flag=True, help="Overwrite existing installation")
def skill_install(dest, mode, force):
    """Install the binventory skill into Claude Code."""
    source = _skill_source_dir()
    target = Path(dest) if dest else _skill_install_dir()

    if not source.exists():
        click.echo(f"Error: skill source not found at {source}", err=True)
        raise SystemExit(1)

    target.parent.mkdir(parents=True, exist_ok=True)

    if target.exists() or target.is_symlink():
        if not force:
            click.echo(f"Error: {target} already exists. Use --force to overwrite.", err=True)
            raise SystemExit(1)
        if target.is_symlink() or target.is_file():
            target.unlink()
        else:
            shutil.rmtree(target)

    if mode == "copy":
        shutil.copytree(source, target)
    else:
        os.symlink(source, target, target_is_directory=True)

    click.echo(f"Installed binventory skill ({mode})")
    click.echo(f"  Source:      {source}")
    click.echo(f"  Destination: {target}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_size(size_str: str) -> int:
    """Parse a human-readable size string like '50MB' to bytes."""
    size_str = size_str.strip().upper()
    multipliers = {"B": 1, "KB": 1024, "MB": 1024 * 1024, "GB": 1024 ** 3}
    for suffix, mult in sorted(multipliers.items(), key=lambda x: -len(x[0])):
        if size_str.endswith(suffix):
            return int(float(size_str[: -len(suffix)]) * mult)
    return int(size_str)
