"""Basename resolution precedence (P4): exact basenames beat suffix collisions."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from binventory.cli import main
from binventory.db.queries import (
    find_binaries_by_basename,
    insert_binary,
    insert_firmware,
)
from binventory.models import BinaryInfo, SecurityInfo


def _bin(conn, fw, path):
    return insert_binary(
        conn,
        BinaryInfo(
            firmware_id=fw, path=path, sha256=path, size=1,
            elf_type="ET_EXEC", machine="EM_X86_64", security=SecurityInfo(),
        ),
    )


class TestBasenamePrecedence:
    def test_exact_basename_beats_suffix_collision(self, tmp_db) -> None:
        """'sh' resolves to bin/sh only, not the bin/bash suffix collision."""
        fw = insert_firmware(tmp_db, "fw", "/x")
        sh = _bin(tmp_db, fw, "bin/sh")
        _bin(tmp_db, fw, "bin/bash")
        tmp_db.commit()

        matches = find_binaries_by_basename(tmp_db, fw, "sh")
        assert [m.path for m in matches] == ["bin/sh"]
        assert matches[0].id == sh

    def test_bash_still_resolves(self, tmp_db) -> None:
        fw = insert_firmware(tmp_db, "fw", "/x")
        _bin(tmp_db, fw, "bin/sh")
        _bin(tmp_db, fw, "bin/bash")
        tmp_db.commit()
        assert [m.path for m in find_binaries_by_basename(tmp_db, fw, "bash")] == [
            "bin/bash"
        ]

    def test_duplicate_true_basenames_stay_ambiguous(self, tmp_db) -> None:
        """Two genuine bin/sh basenames remain a deterministic, ordered set."""
        fw = insert_firmware(tmp_db, "fw", "/x")
        _bin(tmp_db, fw, "usr/bin/sh")
        _bin(tmp_db, fw, "bin/sh")
        tmp_db.commit()
        matches = find_binaries_by_basename(tmp_db, fw, "sh")
        assert [m.path for m in matches] == ["bin/sh", "usr/bin/sh"]

    def test_suffix_fallback_when_no_basename(self, tmp_db) -> None:
        """With no true basename, the broader path-suffix match still works."""
        fw = insert_firmware(tmp_db, "fw", "/x")
        _bin(tmp_db, fw, "usr/lib/libfoo.so")
        tmp_db.commit()
        # 'foo.so' is not a basename of any path, but is a suffix of libfoo.so.
        matches = find_binaries_by_basename(tmp_db, fw, "foo.so")
        assert [m.path for m in matches] == ["usr/lib/libfoo.so"]


_HOST_ELF = Path("/bin/sh")


def _fake_elf(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_HOST_ELF.read_bytes())
    path.chmod(0o755)


class TestBasenameCli:
    def test_info_sh_not_ambiguous_with_bash(self, tmp_path: Path) -> None:
        """`info sh` resolves cleanly even though bin/bash ends in 'sh' (P4)."""
        root = tmp_path / "r"
        _fake_elf(root / "bin" / "sh")
        _fake_elf(root / "bin" / "bash")
        out = tmp_path / "proj"
        runner = CliRunner()
        assert runner.invoke(
            main, ["init", "-n", "fw", "-o", str(out), str(root)]
        ).exit_code == 0
        assert runner.invoke(main, ["-p", str(out), "index"]).exit_code == 0

        r = runner.invoke(main, ["-p", str(out), "info", "sh"])
        assert r.exit_code == 0, r.output
        assert "bin/sh" in r.output
        assert "ambiguous" not in r.output

        r = runner.invoke(main, ["-p", str(out), "which", "sh"])
        assert r.exit_code == 0
        assert "bin/sh" in r.output.splitlines()
        assert "bin/bash" not in r.output
