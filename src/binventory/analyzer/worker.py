"""Single-binary Binary Ninja headless analysis worker."""

from __future__ import annotations

import time
from pathlib import Path

from binventory.models import AnalysisResult


def check_binja_available() -> bool:
    """Check if Binary Ninja Python API is importable."""
    try:
        import binaryninja  # noqa: F401

        return True
    except ImportError:
        return False


def analyze_single(
    binary_path: Path,
    bndb_path: Path,
    timeout: int = 300,
) -> AnalysisResult:
    """Run Binary Ninja headless analysis on a single binary.

    1. Load binary with binaryninja.load()
    2. Wait for analysis to complete
    3. Save as .bndb via bv.create_database()
    4. Extract summary: function count
    5. Close the binary view
    6. Return AnalysisResult

    This function imports binaryninja lazily so the module is importable
    even when Binary Ninja is not installed.  It is designed to be called
    from a ``ProcessPoolExecutor`` worker process.
    """
    try:
        import binaryninja  # noqa: F811
    except ImportError:
        return AnalysisResult(
            success=False,
            error="Binary Ninja Python API is not available (ImportError)",
        )

    start = time.monotonic()

    # Ensure the bndb output directory exists.
    bndb_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        bv = binaryninja.load(str(binary_path))
    except Exception as exc:
        elapsed = time.monotonic() - start
        return AnalysisResult(
            bndb_path=str(bndb_path),
            success=False,
            error=f"Failed to load binary: {exc}",
            elapsed_seconds=elapsed,
        )

    if bv is None:
        elapsed = time.monotonic() - start
        return AnalysisResult(
            bndb_path=str(bndb_path),
            success=False,
            error="binaryninja.load() returned None",
            elapsed_seconds=elapsed,
        )

    partial = False
    try:
        # binaryninja.load() starts analysis automatically; wait for it
        # to finish, but respect the caller's timeout.
        deadline = start + timeout
        remaining = deadline - time.monotonic()
        if remaining > 0:
            bv.update_analysis_and_wait()
            # Check if we exceeded the timeout during the wait.
            if time.monotonic() - start > timeout:
                partial = True
        else:
            partial = True

        func_count = len(bv.functions)

        # Save the .bndb database.
        bv.create_database(str(bndb_path))

        elapsed = time.monotonic() - start

        error_msg: str | None = None
        if partial:
            error_msg = f"Analysis timed out after {timeout}s; saved partial results"

        return AnalysisResult(
            bndb_path=str(bndb_path),
            func_count=func_count,
            success=True,
            error=error_msg,
            elapsed_seconds=elapsed,
        )

    except Exception as exc:
        elapsed = time.monotonic() - start
        # Try to save whatever we have before reporting the error.
        try:
            bv.create_database(str(bndb_path))
        except Exception:
            pass

        return AnalysisResult(
            bndb_path=str(bndb_path),
            func_count=len(bv.functions) if bv.functions is not None else 0,
            success=False,
            error=f"Analysis error: {exc}",
            elapsed_seconds=elapsed,
        )

    finally:
        bv.file.close()
