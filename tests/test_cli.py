"""End-to-end CLI tests: composition, not-found handling, reconcile, rename, JSON."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from binventory.cli import main

# A real ELF the parser accepts: reuse an existing ELF on the host so
# parse_elf yields a usable elf_type/soname rather than a partial result.
_HOST_ELF = Path("/bin/sh")


def _fake_elf(path: Path) -> None:
    """Copy a real host ELF so parse_elf produces a valid record."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_HOST_ELF.read_bytes())
    path.chmod(0o755)


@pytest.fixture
def project(tmp_path: Path):
    """Init + index a composed two-layer project; return (runner, out_dir)."""
    p14 = tmp_path / "p14"
    p16 = tmp_path / "p16"
    _fake_elf(p14 / "usr" / "vendor" / "bin" / "netdaemon")
    _fake_elf(p16 / "usr" / "vendor" / "lib" / "libvendor.so")
    out = tmp_path / "proj"

    runner = CliRunner()
    r = runner.invoke(
        main,
        ["init", "--name", "acme_hub", "-o", str(out),
         "--layer", f"{p14}:/", "--layer", f"{p16}:/rootfs2"],
    )
    assert r.exit_code == 0, r.output
    r = runner.invoke(main, ["-p", str(out), "index"])
    assert r.exit_code == 0, r.output
    return runner, out


def _run(runner, out, *args):
    return runner.invoke(main, ["-p", str(out), *args])


class TestComposition:
    def test_both_layers_indexed(self, project) -> None:
        runner, out = project
        r = _run(runner, out, "ls", "--json")
        paths = {item["binary_path"] for item in json.loads(r.output)}
        assert "usr/vendor/bin/netdaemon" in paths
        assert "rootfs2/usr/vendor/lib/libvendor.so" in paths


class TestNotFound:
    def test_deps_unknown_errors(self, project) -> None:
        """deps on a truly unknown name exits non-zero (P2)."""
        runner, out = project
        r = _run(runner, out, "deps", "does_not_exist_xyz")
        assert r.exit_code == 1

    def test_deps_basename_resolves(self, project) -> None:
        """A bare basename resolves to the full composed path (P2)."""
        runner, out = project
        r = _run(runner, out, "deps", "netdaemon")
        assert r.exit_code == 0
        assert "usr/vendor/bin/netdaemon" in r.output

    def test_info_basename_resolves(self, project) -> None:
        runner, out = project
        r = _run(runner, out, "info", "netdaemon")
        assert r.exit_code == 0
        assert "usr/vendor/bin/netdaemon" in r.output


class TestWhich:
    def test_which_finds_prefixed_path(self, project) -> None:
        runner, out = project
        r = _run(runner, out, "which", "libvendor.so")
        assert r.exit_code == 0
        assert "rootfs2/usr/vendor/lib/libvendor.so" in r.output

    def test_which_unknown_exits_nonzero(self, project) -> None:
        runner, out = project
        r = _run(runner, out, "which", "nope_nope")
        assert r.exit_code == 1


class TestReconcile:
    def test_marks_existing_bndbs(self, project) -> None:
        runner, out = project
        # Fabricate a BNDB with the real SQLite magic (BNDBs are SQLite files).
        bndb = out / "bndbs" / "usr" / "vendor" / "bin" / "netdaemon.bndb"
        bndb.parent.mkdir(parents=True, exist_ok=True)
        bndb.write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)

        r = _run(runner, out, "reconcile")
        assert r.exit_code == 0
        assert "Reconciled 1" in r.output

        r = _run(runner, out, "status", "--json")
        assert json.loads(r.output)["bn_analyzed"] == 1


class TestRename:
    def test_rename_updates_name(self, project) -> None:
        runner, out = project
        r = _run(runner, out, "rename", "acme_hub_runtime")
        assert r.exit_code == 0
        r = _run(runner, out, "status", "--json")
        assert json.loads(r.output)["firmware"] == "acme_hub_runtime"


class TestInitForce:
    def test_init_refuses_existing_without_force(self, tmp_path: Path) -> None:
        root = tmp_path / "r"
        _fake_elf(root / "bin" / "sh")
        out = tmp_path / "proj"
        runner = CliRunner()
        assert runner.invoke(main, ["init", "-n", "a", "-o", str(out), str(root)]).exit_code == 0
        # Second init without --force must fail.
        r = runner.invoke(main, ["init", "-n", "b", "-o", str(out), str(root)])
        assert r.exit_code == 1
        assert "already exists" in r.output
        # With --force it succeeds.
        r = runner.invoke(main, ["init", "-n", "b", "-o", str(out), str(root), "--force"])
        assert r.exit_code == 0


class TestInitForceReindex:
    def test_force_reinit_then_index_succeeds(self, tmp_path: Path) -> None:
        """init --force clears the stale DB so a fresh index does not collide."""
        root = tmp_path / "r"
        _fake_elf(root / "bin" / "sh")
        out = tmp_path / "proj"
        runner = CliRunner()

        assert runner.invoke(main, ["init", "-n", "old", "-o", str(out), str(root)]).exit_code == 0
        assert runner.invoke(main, ["-p", str(out), "index"]).exit_code == 0
        # Re-init the SAME rootfs under a NEW name, then re-index.
        assert runner.invoke(main, ["init", "-n", "new", "-o", str(out), str(root), "--force"]).exit_code == 0
        r = runner.invoke(main, ["-p", str(out), "index"])
        assert r.exit_code == 0, r.output
        assert r.exception is None
        s = json.loads(runner.invoke(main, ["-p", str(out), "status", "--json"]).output)
        assert s["firmware"] == "new"


class TestForceQuarantinesStaleBndbs:
    def test_reconcile_cannot_reuse_stale_bndb_after_force(
        self, tmp_path: Path
    ) -> None:
        """A re-init with different content at the same path can't inherit an
        unrelated old BNDB via reconcile (P6)."""
        root = tmp_path / "r"
        out = tmp_path / "proj"
        runner = CliRunner()

        # First firmware: a binary at bin/app, plus a "prior" BNDB for it.
        _fake_elf(root / "bin" / "app")
        assert runner.invoke(
            main, ["init", "-n", "fw_a", "-o", str(out), str(root)]
        ).exit_code == 0
        assert runner.invoke(main, ["-p", str(out), "index"]).exit_code == 0
        bndb = out / "bndbs" / "bin" / "app.bndb"
        bndb.parent.mkdir(parents=True, exist_ok=True)
        bndb.write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)

        # Confirm that stale BNDB WOULD reconcile before the re-init.
        r = runner.invoke(main, ["-p", str(out), "reconcile"])
        assert "Reconciled 1" in r.output

        # Re-init DIFFERENT content at the SAME path, then re-index.
        (root / "bin" / "app").write_bytes(
            Path("/bin/ls").read_bytes()  # different bytes -> different sha256
        )
        r = runner.invoke(
            main, ["init", "-n", "fw_b", "-o", str(out), str(root), "--force"]
        )
        assert r.exit_code == 0, r.output
        assert "Quarantined stale BNDBs" in r.output
        assert runner.invoke(main, ["-p", str(out), "index"]).exit_code == 0

        # The stale BNDB must no longer be reconcilable.
        r = runner.invoke(main, ["-p", str(out), "reconcile"])
        assert r.exit_code == 0
        assert "Reconciled 0" in r.output
        s = json.loads(_run(runner, out, "status", "--json").output)
        assert s["bn_analyzed"] == 0
        # The prior tree was preserved (quarantined), not destroyed.
        assert any(
            p.name.startswith("bndbs.stale.") for p in out.iterdir()
        )


class TestMountValidation:
    def test_dotdot_mount_rejected(self, tmp_path: Path) -> None:
        root = tmp_path / "r"
        _fake_elf(root / "bin" / "sh")
        out = tmp_path / "proj"
        r = CliRunner().invoke(
            main,
            ["init", "-n", "a", "-o", str(out), "--layer", f"{root}:/../escape"],
        )
        assert r.exit_code != 0
        assert ".." in r.output


class TestBasenameWildcard:
    def test_like_metacharacters_not_treated_as_wildcards(self, project) -> None:
        """`_` / `%` in a name must be literal, not SQL LIKE wildcards (P2)."""
        runner, out = project
        # 'libvendor.s_' would match 'libvendor.so' if '_' were a wildcard.
        assert _run(runner, out, "which", "libvendor.s_").exit_code == 1
        assert _run(runner, out, "which", "libvendor%").exit_code == 1
        # The literal name still resolves.
        assert _run(runner, out, "which", "libvendor.so").exit_code == 0


class TestJsonSchema:
    def test_path_key_is_binary_path_everywhere(self, project) -> None:
        """ls, imports, and rdeps all key the path as 'binary_path' (P5)."""
        runner, out = project
        ls_items = json.loads(_run(runner, out, "ls", "--json").output)
        assert all("binary_path" in it for it in ls_items)
        assert all("path" not in it for it in ls_items)

    def test_envelope_subject_key_is_binary_path(self, project) -> None:
        """deps/rdeps/impact envelopes name the subject 'binary_path' (P5)."""
        runner, out = project
        # Exact paths avoid the basename-resolution note on stderr (which
        # CliRunner mixes into output) so the JSON parses cleanly.
        app = "usr/vendor/bin/netdaemon"
        lib = "rootfs2/usr/vendor/lib/libvendor.so"
        deps = json.loads(_run(runner, out, "deps", app, "--json").output)
        assert "binary_path" in deps and "binary" not in deps
        rdeps = json.loads(_run(runner, out, "rdeps", lib, "--json").output)
        assert "binary_path" in rdeps and "library" not in rdeps
        impact = json.loads(_run(runner, out, "impact", lib, "--json").output)
        assert "binary_path" in impact and "library" not in impact
