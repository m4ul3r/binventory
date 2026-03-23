"""Tests for the analyzer module — importability and BatchResult dataclass."""

from __future__ import annotations

from dataclasses import fields


def test_analyzer_module_imports():
    """The analyzer package should be importable without Binary Ninja installed."""
    from binventory.analyzer import (
        BatchResult,
        analyze_batch,
        analyze_single,
        check_binja_available,
    )

    assert callable(analyze_batch)
    assert callable(analyze_single)
    assert callable(check_binja_available)
    assert BatchResult is not None


def test_batch_result_defaults():
    """BatchResult should have sensible defaults for all fields."""
    from binventory.analyzer.batch import BatchResult

    br = BatchResult()
    assert br.total == 0
    assert br.succeeded == 0
    assert br.failed == 0
    assert br.skipped == 0
    assert br.elapsed_seconds == 0.0
    assert br.errors == []


def test_batch_result_with_values():
    """BatchResult should accept keyword arguments."""
    from binventory.analyzer.batch import BatchResult

    br = BatchResult(
        total=100,
        succeeded=90,
        failed=8,
        skipped=2,
        elapsed_seconds=123.45,
        errors=[("bin/foo", "timeout"), ("lib/bar.so", "load failed")],
    )
    assert br.total == 100
    assert br.succeeded == 90
    assert br.failed == 8
    assert br.skipped == 2
    assert br.elapsed_seconds == 123.45
    assert len(br.errors) == 2
    assert br.errors[0] == ("bin/foo", "timeout")


def test_batch_result_errors_are_independent():
    """Each BatchResult instance should have its own errors list."""
    from binventory.analyzer.batch import BatchResult

    a = BatchResult()
    b = BatchResult()
    a.errors.append(("x", "y"))
    assert b.errors == []


def test_batch_result_is_dataclass():
    """BatchResult should be a proper dataclass with expected fields."""
    from binventory.analyzer.batch import BatchResult

    field_names = {f.name for f in fields(BatchResult)}
    assert field_names == {
        "total",
        "succeeded",
        "failed",
        "skipped",
        "elapsed_seconds",
        "errors",
    }


def test_check_binja_available_returns_bool():
    """check_binja_available should return False when BN is not installed."""
    from binventory.analyzer.worker import check_binja_available

    result = check_binja_available()
    assert isinstance(result, bool)
    # On this system BN is likely not installed, so expect False.
    # But we don't assert False in case it is installed — just check the type.


def test_analyze_single_without_binja(tmp_path):
    """analyze_single should return a failed AnalysisResult when BN is not installed."""
    from binventory.analyzer.worker import analyze_single, check_binja_available

    if check_binja_available():
        # BN is available — skip this test since it tests the no-BN path.
        import pytest

        pytest.skip("Binary Ninja is installed; skipping no-BN test")

    fake_binary = tmp_path / "fake_binary"
    fake_binary.write_bytes(b"\x7fELF" + b"\x00" * 100)
    bndb_out = tmp_path / "out" / "fake_binary.bndb"

    result = analyze_single(fake_binary, bndb_out)
    assert result.success is False
    assert result.error is not None
    assert "ImportError" in result.error


def test_worker_module_importable():
    """worker.py should be importable without Binary Ninja."""
    from binventory.analyzer import worker

    assert hasattr(worker, "analyze_single")
    assert hasattr(worker, "check_binja_available")


def test_batch_module_importable():
    """batch.py should be importable without Binary Ninja."""
    from binventory.analyzer import batch

    assert hasattr(batch, "analyze_batch")
    assert hasattr(batch, "BatchResult")


def test_format_helpers():
    """Internal formatting helpers should produce readable output."""
    from binventory.analyzer.batch import _format_duration, _format_size

    assert _format_duration(30) == "30s"
    assert _format_duration(90) == "1m"
    assert _format_duration(3720) == "1h02m"
    assert _format_duration(7500) == "2h05m"

    assert _format_size(500) == "500B"
    assert _format_size(45 * 1024) == "45KB"
    assert _format_size(1_500_000) == "1.4MB"
