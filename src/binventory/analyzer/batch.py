"""Batch analysis orchestrator — runs BN headless on all pending binaries."""

from __future__ import annotations

import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed, Future
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from binventory.db.connection import connect
from binventory.db import queries
from binventory.models import AnalysisResult, BinaryInfo


@dataclass
class BatchResult:
    """Aggregate result from a batch analysis run."""

    total: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    elapsed_seconds: float = 0.0
    errors: list[tuple[str, str]] = field(default_factory=list)


def _format_duration(seconds: float) -> str:
    """Format seconds into a human-readable duration string like '2h05m' or '12m'."""
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes = int(seconds) // 60
    if minutes < 60:
        return f"{minutes}m"
    hours = minutes // 60
    remaining_min = minutes % 60
    return f"{hours}h{remaining_min:02d}m"


def _format_size(size_bytes: int) -> str:
    """Format byte count into a human-readable string like '45KB' or '1.2MB'."""
    if size_bytes < 1024:
        return f"{size_bytes}B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes // 1024}KB"
    return f"{size_bytes / (1024 * 1024):.1f}MB"


def analyze_batch(
    db_path: Path,
    rootfs: Path,
    bndb_dir: Path,
    firmware_id: int,
    max_workers: int = 4,
    max_binary_size: int = 50_000_000,
    timeout_per_binary: int = 300,
    resume: bool = True,
) -> BatchResult:
    """Run BN analysis on all pending binaries for a firmware.

    Parameters
    ----------
    db_path:
        Path to the binventory SQLite database.
    rootfs:
        Root of the extracted firmware filesystem.
    bndb_dir:
        Directory where .bndb files will be stored (mirrors rootfs structure).
    firmware_id:
        The firmware record to process.
    max_workers:
        Maximum number of parallel Binary Ninja worker processes.
    max_binary_size:
        Skip binaries larger than this (bytes).  0 means no limit.
    timeout_per_binary:
        Per-binary analysis timeout in seconds.
    resume:
        When True (default), only process binaries where ``bn_analyzed = 0``.
    """
    result = BatchResult()
    batch_start = time.monotonic()

    # Open our own connection (main-process only).
    conn = connect(db_path)

    try:
        # Fetch pending binaries (already ordered by size ascending).
        if resume:
            pending = queries.get_pending_analysis(conn, firmware_id, max_binary_size)
        else:
            # When not resuming, still use get_pending_analysis since we want
            # un-analyzed binaries.  The function already filters on
            # bn_analyzed = 0 and is_symlink = 0.
            pending = queries.get_pending_analysis(conn, firmware_id, max_binary_size)

        result.total = len(pending)

        if result.total == 0:
            result.elapsed_seconds = time.monotonic() - batch_start
            return result

        # Build the work list: (binary_info, binary_path, bndb_path)
        work: list[tuple[BinaryInfo, Path, Path]] = []
        for binary in pending:
            # Prefer the recorded on-disk source path (correct for composed
            # multi-partition layers); fall back to rootfs/path for older
            # single-layer indexes that predate the source_path column.
            binary_abs = Path(binary.source_path) if binary.source_path else rootfs / binary.path
            # Mirror the composed namespace in bndb_dir.
            bndb_path = bndb_dir / (binary.path + ".bndb")
            work.append((binary, binary_abs, bndb_path))

        completed = 0

        # Map Future -> BinaryInfo so we can update the DB when results arrive.
        future_to_binary: dict[Future[AnalysisResult], BinaryInfo] = {}

        try:
            with ProcessPoolExecutor(max_workers=max_workers) as executor:
                # Lazy import: worker module uses binaryninja lazily inside
                # analyze_single, but we import the function here.
                from binventory.analyzer.worker import analyze_single

                for binary, binary_abs, bndb_path in work:
                    future = executor.submit(
                        analyze_single,
                        binary_abs,
                        bndb_path,
                        timeout_per_binary,
                    )
                    future_to_binary[future] = binary

                for future in as_completed(future_to_binary):
                    binary = future_to_binary[future]
                    completed += 1

                    try:
                        analysis: AnalysisResult = future.result()
                    except Exception as exc:
                        # Worker process crashed or was killed.
                        result.failed += 1
                        result.errors.append((binary.path, str(exc)))
                        _print_progress(
                            completed,
                            result.total,
                            binary.path,
                            binary.size,
                            batch_start,
                        )
                        continue

                    if analysis.success:
                        result.succeeded += 1
                        analyzed_at = datetime.now(timezone.utc).isoformat()
                        queries.update_bn_status(
                            conn,
                            binary.id,
                            analysis.bndb_path,
                            analysis.func_count,
                            analyzed_at,
                        )
                        conn.commit()
                    else:
                        result.failed += 1
                        error_msg = analysis.error or "Unknown error"
                        result.errors.append((binary.path, error_msg))

                    _print_progress(
                        completed,
                        result.total,
                        binary.path,
                        binary.size,
                        batch_start,
                    )

        except KeyboardInterrupt:
            # Save progress — DB updates already committed as we go.
            print(
                "\nInterrupted. Progress has been saved; "
                "re-run with resume=True to continue.",
                file=sys.stderr,
            )
            result.skipped = result.total - completed

    finally:
        result.elapsed_seconds = time.monotonic() - batch_start
        conn.close()

    return result


def _print_progress(
    completed: int,
    total: int,
    current_path: str,
    current_size: int,
    batch_start: float,
) -> None:
    """Print a progress line to stderr."""
    elapsed = time.monotonic() - batch_start
    pct = (completed / total * 100) if total else 0

    if completed > 0 and elapsed > 0:
        eta_seconds = (elapsed / completed) * (total - completed)
        eta_str = _format_duration(eta_seconds)
    else:
        eta_str = "?"

    print(
        f"[{completed}/{total}] {pct:.1f}% "
        f"| current: {current_path} ({_format_size(current_size)}) "
        f"| elapsed: {_format_duration(elapsed)} "
        f"| ETA: {eta_str}",
        file=sys.stderr,
    )
