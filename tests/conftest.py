"""Shared test fixtures for bInventory."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from binventory.db.connection import create_database


@pytest.fixture
def tmp_db(tmp_path: Path) -> sqlite3.Connection:
    """Create a temporary in-memory-like database for testing."""
    db_path = tmp_path / "test.db"
    conn = create_database(db_path)
    yield conn
    conn.close()


@pytest.fixture
def sample_rootfs(tmp_path: Path) -> Path:
    """Create a minimal fake rootfs for testing the scanner."""
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    (rootfs / "bin").mkdir()
    (rootfs / "lib").mkdir()
    (rootfs / "usr" / "bin").mkdir(parents=True)
    (rootfs / "etc").mkdir()
    return rootfs
