# ABOUTME: Round-340 authored regressions for project.py nested same-basename handling, standalone assembly, and verify.
# ABOUTME: Covers template basename collision, >32-char startup keys, CLI assemble/verify, and path+multiplicity parity.

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from foxlift import dbf, project  # noqa: E402
from test_appcontainer import build_container  # noqa: E402


def _make_minimal_app(path: Path, entries: list[tuple[str, bytes]], word_b: int = 0) -> Path:
    """Build a synthetic valid VFP APP container with explicit paths, payloads, and word_b."""
    buf, _ = build_container([(n, b, 0) for n, b in entries])
    data = bytearray(buf)
    data[7:9] = int(word_b).to_bytes(2, "little")
    path.write_bytes(bytes(data))
    return path


def test_write_generated_pjx_keeps_nested_same_basename_resources_and_programs(tmp_path: Path):
    """Template holding root logo.bmp and root main.prg must NOT omit nested same-basename files."""
    tmpl_tree = tmp_path / "tmpl_tree"
    tmpl_tree.mkdir()
    (tmpl_tree / "main.prg").write_text("RETURN 0\n", encoding="ascii")
    (tmpl_tree / "logo.bmp").write_bytes(b"BM_ROOT")
    tmpl_pjx = tmp_path / "tmpl.pjx"
    project.assemble_project(tmpl_tree, tmpl_pjx, startup_prg="main.prg")

    tree = tmp_path / "tree"
    (tree / "img" / "a").mkdir(parents=True)
    (tree / "img" / "b").mkdir(parents=True)
    (tree / "progs" / "a").mkdir(parents=True)
    (tree / "progs" / "b").mkdir(parents=True)
    (tree / "img" / "a" / "logo.bmp").write_bytes(b"BM_A")
    (tree / "img" / "b" / "logo.bmp").write_bytes(b"BM_B")
    (tree / "progs" / "a" / "main.prg").write_text("RETURN 1\n", encoding="ascii")
    (tree / "progs" / "b" / "main.prg").write_text("RETURN 2\n", encoding="ascii")

    dest = tmp_path / "out.pjx"
    project.write_generated_pjx(
        dest, tmpl_pjx, tree, project.VFP_DEFAULT_TIMESTAMP, "progs/b/main.prg"
    )
    t = dbf.Table(dest)
    rows = [
        (project._row_type(r), project._row_name(r).lower(), r.get("MAINPROG", b"")[:1])
        for r in t.records()
    ]
    names = [nm for tp, nm, _ in rows if tp != "H"]
    assert "img\\a\\logo.bmp" in names
    assert "img\\b\\logo.bmp" in names
    assert "progs\\a\\main.prg" in names
    assert "progs\\b\\main.prg" in names
    # Exactly ONE MAINPROG, and it must be progs\b\main.prg — not root or progs\a!
    mains = [nm for tp, nm, mp in rows if tp == "P" and mp in (b"T", b"Y")]
    assert mains == ["progs\\b\\main.prg"]


def test_assemble_project_handles_long_startup_keys_and_attached_objects(tmp_path: Path):
    """Startup names > 32 chars (truncated PJX KEY) match exactly and attach sibling .fxp/.mpx."""
    tree = tmp_path / "tree"
    (tree / "progs").mkdir(parents=True)
    (tree / "menus").mkdir(parents=True)
    long_name = "very_long_startup_program_name_exceeding_32_characters.prg"
    (tree / "progs" / long_name).write_text("RETURN 1\n", encoding="ascii")
    (tree / "progs" / long_name).with_suffix(".fxp").write_bytes(b"FAKE_FXP_OBJ")
    (tree / "menus" / "top.mpr").write_text("* menu\n", encoding="ascii")
    (tree / "menus" / "top.mpx").write_bytes(b"FAKE_MPX_OBJ")

    dest = tmp_path / "proj.pjx"
    rep = project.assemble_project(tree, dest, startup_prg=f"progs/{long_name}")
    assert rep["member_count"] == 2
    assert rep["attached_objects"] == 2
    assert rep["startup_matched"].lower() == f"progs\\{long_name}".lower()
    assert dest.is_file() and dest.with_suffix(".pjt").is_file()

    t = dbf.Table(dest)
    p_rows = [r for r in t.records() if project._row_type(r) == "P"]
    assert len(p_rows) == 2
    mains = [project._row_name(r).lower() for r in p_rows if r.get("MAINPROG", b"")[:1] in (b"T", b"Y")]
    assert mains == [f"progs\\{long_name}".lower()]
    objs = {project._row_name(r).lower(): r.get("OBJECT") for r in p_rows}
    assert objs[f"progs\\{long_name}".lower()] == b"FAKE_FXP_OBJ"
    assert objs["menus\\top.mpx".replace(".mpx", ".mpr")] == b"FAKE_MPX_OBJ"
    for r in p_rows:
        assert r.get("SYMBOLS") == project._PRECOMPILED_SYMBOLS
        assert int(r.get("CKVAL", b"").decode("ascii").strip()) == project._PRECOMPILED_CKVAL
        assert int(r.get("OBJREV", b"").decode("ascii").strip()) == 544


def test_cli_assemble_and_verify_path_and_multiplicity_strictness(tmp_path: Path):
    """CLI assemble builds PJX offline; CLI verify preserves paths & multiplicity (never basename-only)."""
    tree = tmp_path / "tree"
    (tree / "img" / "a").mkdir(parents=True)
    (tree / "img" / "b").mkdir(parents=True)
    (tree / "main.prg").write_text("RETURN 1\n", encoding="ascii")
    (tree / "img" / "a" / "icon.ico").write_bytes(b"ICO_A")
    (tree / "img" / "b" / "icon.ico").write_bytes(b"ICO_B")

    pjx = tmp_path / "app.pjx"
    r_asm = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(pjx), "--startup", "main.prg", "--json"],
        capture_output=True, text=True, check=True,
    )
    asm = json.loads(r_asm.stdout)
    assert asm["member_count"] == 3
    assert asm["startup_matched"] == "main.prg"
    assert "icon.ico" in asm["duplicate_basenames"]

    # Build two APP containers that have the SAME basenames at DIFFERENT paths -> verify MUST fail!
    a1 = _make_minimal_app(tmp_path / "a1.app", [("img\\a\\logo.bmp", b"BM1")], word_b=0)
    a2 = _make_minimal_app(tmp_path / "a2.app", [("img\\b\\logo.bmp", b"BM1")], word_b=0)
    r_diff = subprocess.run(
        [sys.executable, "-m", "foxlift", "verify", str(a1), str(a2), "--json"],
        capture_output=True, text=True,
    )
    assert r_diff.returncode == 2
    d_diff = json.loads(r_diff.stdout)
    assert d_diff["missing_paths"] == ["img/a/logo.bmp"]
    assert d_diff["extra_paths"] == ["img/b/logo.bmp"]
    assert d_diff["exact_member_parity"] is False
    assert d_diff["full_parity"] is False

    # Multiplicity mismatch (duplicate path in orig vs single in rebuilt) -> verify MUST fail!
    a_dup = _make_minimal_app(
        tmp_path / "adup.app",
        [("img\\a\\logo.bmp", b"BM1"), ("img\\a\\logo.bmp", b"BM1")],
        word_b=0,
    )
    r_dup = subprocess.run(
        [sys.executable, "-m", "foxlift", "verify", str(a_dup), str(a1), "--json"],
        capture_output=True, text=True,
    )
    assert r_dup.returncode == 2
    d_dup = json.loads(r_dup.stdout)
    assert d_dup["orig_duplicate_paths"] == {"img/a/logo.bmp": 2}
    assert d_dup["multiplicity_diffs"] == {"img/a/logo.bmp": {"orig": 2, "rebuilt": 1}}
    assert d_dup["exact_member_parity"] is False

    # Identical containers -> exit 0, full_parity=True
    a1_copy = _make_minimal_app(tmp_path / "a1_copy.app", [("img\\a\\logo.bmp", b"BM1")], word_b=0)
    r_ok = subprocess.run(
        [sys.executable, "-m", "foxlift", "verify", str(a1), str(a1_copy), "--json"],
        capture_output=True, text=True, check=True,
    )
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["exact_member_parity"] is True
    assert d_ok["full_parity"] is True
