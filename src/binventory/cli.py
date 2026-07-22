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
from .models import Layer


def _build_layers(rootfs_path: Optional[str], layer_specs: tuple[str, ...]) -> list[Layer]:
    """Build the ordered layer list from a ROOTFS_PATH and --layer specs.

    Each spec is ``PATH:MOUNT``; MOUNT is taken as the final ``:``-delimited
    field so filesystem paths (which do not contain ``:`` on Linux) parse
    cleanly. A bare ROOTFS_PATH becomes the layer mounted at ``/``.
    """
    layers: list[Layer] = []
    if rootfs_path:
        layers.append(Layer(path=str(Path(rootfs_path).resolve()), mount="/"))

    for spec in layer_specs:
        if ":" not in spec:
            raise click.BadParameter(
                f"--layer '{spec}' must be PATH:MOUNT (e.g. /mnt/p16:/rootfs2)"
            )
        path_part, mount_part = spec.rsplit(":", 1)
        if not path_part or not mount_part:
            raise click.BadParameter(
                f"--layer '{spec}' must be PATH:MOUNT (e.g. /mnt/p16:/rootfs2)"
            )
        _validate_mount(mount_part)
        resolved = Path(path_part).resolve()
        if not resolved.exists():
            raise click.BadParameter(f"--layer path does not exist: {path_part}")
        layers.append(Layer(path=str(resolved), mount=mount_part))

    return layers


def _validate_mount(mount: str) -> None:
    """Reject mountpoints that would escape the composed namespace.

    A ``..`` component lets an indexed path climb out of the rootfs, and later
    out of the ``bndbs/`` output directory when BNDB paths are derived from it.
    """
    if ".." in mount.split("/"):
        raise click.BadParameter(
            f"--layer mount '{mount}' must not contain '..' components"
        )


# A Binary Ninja database is a SQLite file and begins with this magic string.
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _is_valid_bndb(path: Path) -> bool:
    """True if *path* looks like a real (non-truncated) Binary Ninja database.

    Guards ``reconcile`` against marking an empty or corrupt file as analyzed;
    a full open-with-BN check is deferred to the actual analyze pass.
    """
    try:
        if not path.is_file() or path.stat().st_size < len(_SQLITE_MAGIC):
            return False
        with open(path, "rb") as f:
            return f.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return False


def _quarantine_bndbs(bndbs_path: Path) -> Optional[Path]:
    """Move an existing bndbs/ tree aside so stale analysis can't be reused.

    Renames ``bndbs/`` to a sibling ``bndbs.stale.<n>`` (smallest free ``n``)
    so a re-init cannot let ``reconcile`` re-attach an unrelated old BNDB that
    happens to sit at a reused binary path. An empty (or absent) tree needs no
    quarantine. Returns the quarantine directory, or ``None`` if nothing moved.
    """
    if not bndbs_path.exists() or not any(bndbs_path.iterdir()):
        return None

    n = 0
    while True:
        dest = bndbs_path.with_name(bndbs_path.name + f".stale.{n}")
        if not dest.exists():
            break
        n += 1
    bndbs_path.rename(dest)
    return dest


def _resolve_binary_ref(conn, firmware_id: int, ref: str) -> str:
    """Resolve a user-supplied binary reference to an exact indexed path.

    Tries an exact path match first, then a basename/suffix match. Exits
    non-zero (consistently with ``info``) when nothing matches, and offers a
    "did you mean" hint when the basename is ambiguous. Returns the resolved
    path on success.
    """
    from .db.queries import get_binary_by_path, find_binaries_by_basename

    if get_binary_by_path(conn, firmware_id, ref) is not None:
        return ref

    candidates = find_binaries_by_basename(conn, firmware_id, ref)
    if len(candidates) == 1:
        resolved = candidates[0].path
        click.echo(f"Note: resolved '{ref}' to '{resolved}'", err=True)
        return resolved

    if len(candidates) > 1:
        click.echo(f"Error: '{ref}' is ambiguous. Did you mean:", err=True)
        for c in candidates[:10]:
            click.echo(f"  {c.path}", err=True)
        if len(candidates) > 10:
            click.echo(f"  ... and {len(candidates) - 10} more", err=True)
        raise SystemExit(1)

    click.echo(f"Error: binary '{ref}' not found.", err=True)
    raise SystemExit(1)


def _load_settings(project: Optional[str]) -> Settings:
    """Load settings from the project directory."""
    if project:
        return Settings.load(Path(project))
    return Settings.load(find_project_dir())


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
@click.argument("rootfs_path", type=click.Path(exists=True), required=False)
@click.option("--name", "-n", required=True, help="Name for this firmware image")
@click.option("--output", "-o", default=".", help="Output directory for analysis artifacts")
@click.option(
    "--layer",
    "layer_specs",
    multiple=True,
    metavar="PATH:MOUNT",
    help="Add a partition layer mounted at MOUNT (repeatable, e.g. "
    "'/mnt/p14:/ --layer /mnt/p16:/rootfs2'). Composes a multi-partition rootfs.",
)
@click.option("--force", is_flag=True, help="Overwrite an existing project in --output")
def init(rootfs_path, name, output, layer_specs, force):
    """Initialize a new firmware analysis project.

    Point at a single extracted rootfs (ROOTFS_PATH), or compose several
    partitions with one or more --layer PATH:MOUNT options (highest-value for
    firmware whose runtime root spans partitions, e.g. p16 mounted at
    /rootfs2). ROOTFS_PATH, if also given, becomes the layer mounted at '/'.
    """
    output_dir = Path(output).resolve()

    config_path = output_dir / "binventory.toml"
    if config_path.exists() and not force:
        click.echo(
            f"Error: {config_path} already exists. Use --force to overwrite.",
            err=True,
        )
        raise SystemExit(1)

    layers = _build_layers(rootfs_path, layer_specs)
    if not layers:
        click.echo(
            "Error: provide a ROOTFS_PATH and/or one or more --layer PATH:MOUNT.",
            err=True,
        )
        raise SystemExit(1)

    root_layer = next((l for l in layers if l.mount.strip("/") == ""), layers[0])

    output_dir.mkdir(parents=True, exist_ok=True)

    settings = Settings(
        name=name,
        rootfs=Path(root_layer.path).resolve(),
        output_dir=output_dir,
        layers=layers,
    )

    # A re-init must not leave a stale index behind: the old database still
    # holds the previous firmware row (keyed UNIQUE on rootfs_path/name), so a
    # subsequent 'index' would collide. Remove it so indexing starts clean.
    if force:
        for db_file in (
            settings.db_path,
            settings.db_path.with_name(settings.db_path.name + "-wal"),
            settings.db_path.with_name(settings.db_path.name + "-shm"),
        ):
            db_file.unlink(missing_ok=True)

        # The old bndbs/ tree must not survive a re-init either. reconcile
        # trusts '<path>.bndb' + SQLite magic, so re-initialising different
        # firmware that reuses a binary path would otherwise silently re-attach
        # an unrelated stale analysis. Quarantine (don't delete) the old tree so
        # prior work is recoverable but can never be reconciled by accident.
        quarantined = _quarantine_bndbs(settings.bndbs_path)
        if quarantined is not None:
            click.echo(f"  Quarantined stale BNDBs -> {quarantined}")

    settings.save()

    # Create bndbs directory
    settings.bndbs_path.mkdir(parents=True, exist_ok=True)

    click.echo(f"Initialized bInventory project '{name}'")
    if settings.is_composed:
        click.echo(f"  Layers ({len(layers)}):")
        for l in layers:
            click.echo(f"    {l.mount:12s} <- {l.path}")
    else:
        click.echo(f"  Rootfs:  {settings.rootfs}")
    click.echo(f"  Output:  {output_dir}")
    click.echo(f"  Config:  {config_path}")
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
        layers=settings.layers,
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


@main.command()
@click.pass_context
def reconcile(ctx):
    """Mark binaries whose .bndb already exists in bndbs/ as analyzed.

    Scans the project's bndbs/ mirror and, for every pending binary whose
    matching '<path>.bndb' is present and non-empty, records it as analyzed
    without re-running Binary Ninja. Recovers prior analysis after moving,
    renaming, or merging projects. Function counts stay unknown until a real
    analyze pass fills them in.
    """
    from datetime import datetime, timezone

    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .db.queries import get_pending_analysis, mark_bn_analyzed

    bndb_dir = settings.bndbs_path
    conn = connect(settings.db_path)
    try:
        pending = get_pending_analysis(conn, firmware_id, max_size=0)
        reconciled = 0
        analyzed_at = datetime.now(timezone.utc).isoformat()
        for binary in pending:
            bndb_path = bndb_dir / (binary.path + ".bndb")
            if _is_valid_bndb(bndb_path):
                mark_bn_analyzed(conn, binary.id, str(bndb_path), analyzed_at)
                reconciled += 1
        conn.commit()
    finally:
        conn.close()

    remaining = len(pending) - reconciled
    click.echo(f"Reconciled {reconciled} pre-existing BNDBs; {remaining} still pending.")


@main.command()
@click.argument("new_name")
@click.pass_context
def rename(ctx, new_name):
    """Change the project's internal firmware name (DB + binventory.toml)."""
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)
    old_name = settings.name

    from .db.connection import connect
    from .db.queries import rename_firmware

    conn = connect(settings.db_path)
    try:
        rename_firmware(conn, firmware_id, new_name)
        conn.commit()
    finally:
        conn.close()

    settings.name = new_name
    settings.save()

    click.echo(f"Renamed firmware '{old_name}' -> '{new_name}'")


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
                "binary_path": b.path,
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
    binary_path = _resolve_binary_ref(conn, firmware_id, binary_path)
    b = get_binary_by_path(conn, firmware_id, binary_path)

    deps = get_dependencies(conn, b.id)
    conn.close()

    if as_json:
        data = {
            "binary_path": b.path,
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
    binary_path = _resolve_binary_ref(engine.conn, firmware_id, binary_path)
    result = engine.dependencies(binary_path, transitive=transitive)

    if transitive:
        # result is a set of paths
        data = sorted(result)
        if as_json:
            click.echo(json.dumps({"binary_path": binary_path, "transitive_deps": data}, indent=2))
        else:
            click.echo(f"Transitive dependencies of {binary_path} ({len(data)}):")
            for dep in data:
                click.echo(f"  {dep}")
    else:
        # result is list of (needed_name, resolved_id)
        if as_json:
            data = [{"name": name, "resolved": rid is not None} for name, rid in result]
            click.echo(json.dumps({"binary_path": binary_path, "dependencies": data}, indent=2))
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
    library_path = _resolve_binary_ref(engine.conn, firmware_id, library_path)
    result = engine.reverse_dependencies(library_path, transitive=transitive)

    if transitive:
        data = sorted(result)
        if as_json:
            click.echo(json.dumps({"binary_path": library_path, "reverse_deps": data}, indent=2))
        else:
            click.echo(f"Reverse dependencies of {library_path} ({len(data)}):")
            for dep in data:
                click.echo(f"  {dep}")
    else:
        if as_json:
            data = [{"binary_path": b.path, "elf_type": b.elf_type} for b in result]
            click.echo(json.dumps({"binary_path": library_path, "reverse_deps": data}, indent=2))
        else:
            click.echo(f"Binaries depending on {library_path}:")
            for b in result:
                click.echo(f"  {b.path} ({b.elf_type})")


def _resolve_symbol_mode(raw: bool, demangled: bool) -> str:
    """Map the --raw/--demangled flags to a search mode."""
    if raw and demangled:
        raise click.UsageError("--raw and --demangled are mutually exclusive.")
    if raw:
        return "raw"
    if demangled:
        return "demangled"
    return "either"


def _render_symbol_search(results, mode: str, as_json: bool, noun: str) -> None:
    """Render import/export search results, demangled-first.

    *results* is a list of dicts with ``binary_path``, ``symbol_name`` (mangled),
    and ``symbol_demangled`` keys. *noun* is "imports" or "exports".
    """
    # Group by binary, preserving each symbol's mangled/demangled pair.
    grouped: dict[str, list[dict]] = {}
    for r in results:
        grouped.setdefault(r["binary_path"], []).append(r)

    if as_json:
        data = []
        for bpath in sorted(grouped):
            syms = sorted(grouped[bpath], key=lambda r: r["symbol_name"])
            data.append({
                "binary_path": bpath,
                "symbols": [
                    {"name": r["symbol_name"], "demangled": r["symbol_demangled"]}
                    for r in syms
                ],
            })
        click.echo(json.dumps(data, indent=2))
        return

    for bpath in sorted(grouped):
        click.echo(f"{bpath}")
        for r in sorted(grouped[bpath], key=lambda r: r["symbol_name"]):
            raw_name = r["symbol_name"]
            dem = r["symbol_demangled"]
            if mode == "raw" or not dem:
                # No demangled form to show (or explicitly raw-only).
                click.echo(f"    {raw_name}")
            elif mode == "demangled":
                click.echo(f"    {dem}")
            else:
                # Default: readable form primary, mangled beneath it.
                click.echo(f"    {dem}")
                click.echo(f"        {raw_name}")
    click.echo(f"\n{len(grouped)} binaries, {len(results)} {noun}", err=True)


@main.command("imports")
@click.argument("pattern")
@click.option("--type", "elf_type", type=click.Choice(["exec", "dyn"]), help="Filter by binary type")
@click.option("--raw", "--mangled", "raw", is_flag=True, help="Match/display only the mangled name")
@click.option("--demangled", is_flag=True, help="Match/display only the demangled name")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def imports_cmd(ctx, pattern, elf_type, raw, demangled, as_json):
    """Search for binaries importing symbols matching PATTERN.

    Matches the mangled or demangled (C++) name by default, so a plain
    "PasGetMsgDataOfSize" finds the symbol without wildcards.

    PATTERN supports * wildcards and | alternation (e.g., "system|execve|popen").
    """
    mode = _resolve_symbol_mode(raw, demangled)
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    results = engine.search_imports(pattern, mode)

    # Optional type filter
    if elf_type:
        from .db.queries import get_binary_by_path
        elf_type_map = {"exec": "ET_EXEC", "dyn": "ET_DYN"}
        target_type = elf_type_map[elf_type]
        filtered = []
        for r in results:
            b = get_binary_by_path(engine.conn, firmware_id, r["binary_path"])
            if b and b.elf_type == target_type:
                filtered.append(r)
        results = filtered

    _render_symbol_search(results, mode, as_json, "imports")


@main.command("exports")
@click.argument("pattern")
@click.option("--raw", "--mangled", "raw", is_flag=True, help="Match/display only the mangled name")
@click.option("--demangled", is_flag=True, help="Match/display only the demangled name")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def exports_cmd(ctx, pattern, raw, demangled, as_json):
    """Search for binaries exporting symbols matching PATTERN.

    Matches the mangled or demangled (C++) name by default, so a plain
    "PasGetMsgDataOfSize" finds the symbol without wildcards.

    PATTERN supports * wildcards and | alternation.
    """
    mode = _resolve_symbol_mode(raw, demangled)
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .query.engine import QueryEngine

    engine = QueryEngine(settings.db_path, firmware_id)
    results = engine.search_exports(pattern, mode)

    _render_symbol_search(results, mode, as_json, "exports")


@main.command("which")
@click.argument("name")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON")
@click.pass_context
def which_cmd(ctx, name, as_json):
    """Resolve a bare NAME (or path suffix) to full indexed path(s).

    Useful after composition adds a non-obvious prefix (e.g. 'rootfs2/') — a
    basename lookup finds the binary without the operator knowing the prefix.
    """
    settings = _load_settings(ctx.obj["project"])
    firmware_id = _get_firmware_id(settings)

    from .db.connection import connect
    from .db.queries import find_binaries_by_basename

    conn = connect(settings.db_path, readonly=True)
    matches = find_binaries_by_basename(conn, firmware_id, name)
    conn.close()

    if as_json:
        data = [{"binary_path": b.path, "elf_type": b.elf_type} for b in matches]
        click.echo(json.dumps(data, indent=2))
    else:
        for b in matches:
            click.echo(b.path)
        click.echo(f"\n{len(matches)} matches", err=True)

    if not matches:
        raise SystemExit(1)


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
    library_path = _resolve_binary_ref(engine.conn, firmware_id, library_path)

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
