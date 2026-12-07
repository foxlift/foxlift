# ABOUTME: Round-340 authored regressions for project.py nested same-basename handling, standalone assembly, and verify.
# ABOUTME: Covers template basename collision, >32-char startup keys, CLI assemble/verify, and path+multiplicity parity.

from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from foxlift import appcontainer, dbf, extract, project  # noqa: E402
from test_appcontainer import build_container  # noqa: E402
from test_container import _module  # noqa: E402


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


def test_verify_compares_raw_memos_indexes_and_orphan_sidecars(tmp_path: Path):
    extensions = (".fpt", ".cdx", ".mnt", ".vct", ".sct", ".frt", ".lbt")
    entries = [(f"sample{ext}", b"original") for ext in extensions]
    original = _make_minimal_app(tmp_path / "original.app", entries)
    assert project.compare_apps(original, original)["res_eq"] == len(entries)

    for index, (name, _) in enumerate(entries):
        changed = entries.copy()
        changed[index] = (name, b"changed")
        other = _make_minimal_app(tmp_path / "other.app", changed)
        report = project.compare_apps(original, other)
        assert not report["full_parity"], name
        assert report["res_diff"] == 1, name


def test_inspect_reports_application_directory_and_startup(tmp_path: Path):
    app = _make_minimal_app(tmp_path / "test.app",
                            [("assets\\page.bmp", b"BM12"), ("work.fxp", b"abc")], word_b=1)
    result = subprocess.run([sys.executable, "-m", "foxlift", "inspect", str(app), "--json"],
                            capture_output=True, text=True, check=True)
    metadata = json.loads(result.stdout)
    assert metadata["format"] == "app"
    assert metadata["entry_count"] == 2
    assert metadata["startup_member"] == "work.fxp"
    assert [(r["order"], r["name"], r["size"]) for r in metadata["entries"]] == [
        (0, "assets\\page.bmp", 4), (1, "work.fxp", 3)
    ]


def test_assemble_serializes_codepage_keys_and_opaque_resources(tmp_path: Path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "workµ.prg").write_bytes(b"RETURN 1\r\n")
    for filename in ("forms.dll", "drawing.shs"):
        (tree / filename).write_bytes(b"resource")
    pjx = tmp_path / "out.pjx"
    report = project.assemble_project(tree, pjx, startup_prg="workµ.prg")
    assert report["startup_matched"] == "workµ.prg"
    members = {project._row_name(r): r for r in dbf.Table(pjx).records()}
    assert members["workµ.prg"]["KEY"].rstrip() == b"WORK\xb5"
    assert all(project._row_type(members[name]) == "x" for name in ("forms.dll", "drawing.shs"))

    # 0x61 is also a valid GBK trail byte. Uppercasing it as ASCII changes the character.
    carried = b"\x81\x61".decode("latin1")
    assert project._project_key("p" + carried, 0x7A) == "P" + carried
    assert project._project_key("p" * 31 + carried, 0x7A) == "P" * 31


def test_refused_startup_does_not_select_an_unrelated_program(tmp_path: Path):
    compiled = bytes.fromhex((TESTS_DIR / "fixtures" / "g01_assign.fxp.hex").read_text())
    directory = appcontainer.load(compiled)
    helper = directory.extract(compiled, directory.entries[0])
    assert extract.is_startup_fxp(helper, "helper.fxp")
    entries = [("unavailable.fxp", b"\xfe\xf2\xee\x00"), ("helper.fxp", helper)]
    original = _make_minimal_app(tmp_path / "input.app", entries)
    result = extract.extract_container(original, tmp_path / "output")
    assert result["landed"] == 1
    assert result["startup_prg"] is None
    no_header = _make_minimal_app(tmp_path / "legacy.app", entries, word_b=0xffff)
    assert extract.extract_container(no_header, tmp_path / "legacy")["startup_prg"] == "helper.prg"


def test_project_selects_startup_form_with_same_stem_program(tmp_path: Path):
    tree = tmp_path / "forms"
    tree.mkdir()
    (tree / "window.scx").write_bytes(b"form")
    (tree / "window.prg").write_bytes(b"RETURN 1")
    template = tmp_path / "first.pjx"
    report = project.assemble_project(tree, template, startup_prg="window.scx")
    assert report["startup_matched"] == "window.scx"
    changed = tmp_path / "second.pjx"
    project.write_generated_pjx(changed, template, tree, project.VFP_DEFAULT_TIMESTAMP, "window.prg")
    for path, expected in ((template, "window.scx"), (changed, "window.prg")):
        main_names = [project._row_name(r) for r in dbf.Table(path).records() if r["MAINPROG"] == b"T"]
        assert main_names == [expected]


def test_verify_detects_form_property_changes_without_any_method_changes(tmp_path: Path):
    from test_cli import _write_table

    def application(label, caption):
        folder = tmp_path / label
        folder.mkdir()
        table = _write_table(folder, [("form", caption, b"")], memo_field="PROPERTIES")
        return _make_minimal_app(tmp_path / (label + ".app"),
                                 [(table.name, table.read_bytes()),
                                  ("demoform.sct", table.with_suffix(".sct").read_bytes())])

    original = application("original", b'Caption = "Submit"')
    changed = application("changed", b'Caption = "Cancel"')
    assert project.compare_apps(original, original)["full_parity"]
    report = project.compare_apps(original, changed)
    assert report["table_design_diffs"] == ["demoform.scx"]
    assert report["tbl_recs_diff"] == 0
    assert not report["full_parity"]


def test_cli_roundtrips_dbcs_directory_names_and_project_code_page(tmp_path: Path):
    # A GBK trail byte equal to the Windows directory separator belongs to the character.
    stem = b"\x81\x5c".decode("gbk") + "工"
    compiled = bytes.fromhex((TESTS_DIR / "fixtures" / "g01_assign.fxp.hex").read_text())
    directory = appcontainer.load(compiled)
    body = directory.extract(compiled, directory.entries[0])
    name = "src\\" + stem
    original = tmp_path / "compiled.app"
    original.write_bytes(build_container([(name + ".fxp", body, 0), ("end.ico", b"icon", 0)],
                                         name_encoding="gbk")[0])

    def run(*args):
        process = subprocess.run([sys.executable, "-m", "foxlift", *map(str, args),
                                  "--code-page", "936", "--json"], capture_output=True, check=True)
        return json.loads(process.stdout)

    assert run("inspect", original)["startup_member"] == name + ".fxp"
    tree = tmp_path / "tree"
    result = run("extract", original, "-o", tree)
    start = result["startup_prg"]
    assert start == "src/" + stem + ".prg"
    assert (tree / start).is_file()
    pjx = tree / "project.pjx"
    built = run("assemble", tree, "-o", pjx, "--startup", start)
    assert built["startup_matched"] == name + ".prg"
    table = dbf.Table(pjx)
    assert table.code_page_mark == 0x7a
    main = next(r for r in table.records() if r["MAINPROG"] == b"T")
    assert main["NAME"].rstrip(b"\0") == (name + ".prg").encode("gbk")
    assert int(main["CPID"]) == 936
    assert main["KEY"].rstrip() == stem.encode("gbk")
    assert run("verify", original, original)["startup_orig"] == "src/" + stem + ".fxp"


def test_project_writes_polish_names_in_the_selected_code_page(tmp_path: Path):
    tree = tmp_path / "source"
    tree.mkdir()
    name = "z\u0307aba.prg"
    (tree / name).write_bytes(b"RETURN 1")
    path = tree / "project.pjx"
    report = project.assemble_project(tree, path, startup_prg=name, filename_code_page=1250)
    assert report["startup_matched"] == "żaba.prg"
    table = dbf.Table(path)
    assert table.code_page_mark == 0xc8
    main = next(r for r in table.records() if r["MAINPROG"] == b"T")
    assert main["NAME"].rstrip(b"\0") == "żaba.prg".encode("cp1250")
    assert main["KEY"].rstrip() == "ŻABA".encode("cp1250")


def test_verify_accepts_packed_deleted_controls_and_rejects_lost_live_controls(tmp_path: Path):
    from test_cli import _write_table

    def application(label, rows, deleted_first=False):
        folder = tmp_path / label
        folder.mkdir()
        table = _write_table(folder, rows, memo_field="PROPERTIES")
        raw = bytearray(table.read_bytes())
        if deleted_first:
            raw[int.from_bytes(raw[8:10], "little")] = ord("*")
        return _make_minimal_app(tmp_path / (label + ".app"),
                                 [(table.name, bytes(raw)), ("demoform.sct", table.with_suffix(".sct").read_bytes())])

    rows = [("old", b"Top=0", b""), ("active", b"Top=1", b"")]
    packed = application("packed", rows[1:])
    assert project.compare_apps(application("deleted", rows, True), packed)["full_parity"]
    report = project.compare_apps(application("live", rows), packed)
    assert report["table_design_diffs"] == ["demoform.scx"]
    assert not report["full_parity"]


def test_assemble_keeps_standalone_memos_and_indexes_without_duplicating_table_sidecars(tmp_path: Path):
    tree = tmp_path / "input"
    (tree / "assets").mkdir(parents=True)
    (tree / "main.prg").write_bytes(b"RETURN 1")
    for ext in (".DBF", ".fpt", ".cdx", ".FRX", ".frt"):
        (tree / ("data" + ext)).write_bytes(b"paired")
    for ext in (".fpt", ".frt", ".cdx", ".vct", ".sct", ".mnt", ".lbt"):
        (tree / "assets" / ("data" + ext)).write_bytes(b"standalone")
    pjx = tmp_path / "test.pjx"
    project.assemble_project(tree, pjx, startup_prg="main.prg")
    members = {project._row_name(r).lower(): project._row_type(r) for r in dbf.Table(pjx).records()}
    assert members["data.dbf"] == "D" and members["data.frx"] == "R"
    assert all("data" + ext not in members for ext in (".fpt", ".cdx", ".frt"))
    for ext in (".fpt", ".frt", ".cdx", ".vct", ".sct", ".mnt", ".lbt"):
        assert members["assets\\data" + ext] == "x"

def test_native_verification_checks_section_count_and_procedure_bindings(tmp_path):
    stmt = bytes.fromhex("02f80301fe")
    section = (0xfc, False, [stmt])
    body = _module([section, section], header_pad=36)
    # The second section is 12 bytes past the VFP procedure directory base.
    def procedure(name, offset):
        return struct.pack("<H", len(name)) + name + struct.pack("<IHH", offset, 0, 0xffff)

    original = _make_minimal_app(tmp_path / "original.app", [("main.fxp", body + procedure(b"blue", 12))])
    for changed in (body + procedure(b"rose", 12), body + procedure(b"blue", 0),
                    _module([section, section, section], header_pad=36) + procedure(b"blue", 12)):
        other = _make_minimal_app(tmp_path / "rebuilt.app", [("main.fxp", changed)])
        result = project.compare_apps(original, other)
        assert not result["full_parity"] and result["prg_diff"] == 1
        assert result["code_diffs"][0]["path"] == "main.fxp"


def test_native_verification_preserves_class_and_method_names(tmp_path):
    fxp = bytes.fromhex((TESTS_DIR / "fixtures" / "g04_empty_method.fxp.hex").read_text())
    original = _make_minimal_app(tmp_path / "original.app", [("main.fxp", fxp)])
    for old, new in ((b"probe", b"shade"), (b"m1", b"m2")):
        other = _make_minimal_app(tmp_path / "rebuilt.app", [("main.fxp", fxp.replace(old, new))])
        assert not project.compare_apps(original, other)["full_parity"]
    assert project.compare_apps(original, original)["full_parity"]


def test_verify_empty_program_checks_its_bound_source_and_other_bytes(tmp_path):
    # VFP9-built comment-only program. Its sole native section has no statements or names.
    empty = bytes.fromhex(
        "fef2ff20000000002500000000000000000000002e000000010000002c000000"
        "0531442a36000000fc03000300550000310000000000000000000000000000000000"
    )
    paths = ["specimen.fxp", "first/specimen.prg", "second/specimen.prg", "other.prg"]
    offsets = {path: sum(len(name) + 1 for name in paths[:i]) for i, path in enumerate(paths)}

    def make(label, timestamp, offset, change_tail=False):
        blob = bytearray(empty)
        blob[32:36] = timestamp.to_bytes(4, "little")
        blob[36:40] = offset.to_bytes(4, "little")
        if change_tail:
            blob[-1] ^= 1
        members = [(paths[0], bytes(blob[4:]))] + [(path, b"text") for path in paths[1:]]
        return _make_minimal_app(tmp_path / (label + ".app"), members)

    orig = make("original", 1, offsets[paths[1]])
    rebuilt = make("rebuilt", 2, offsets[paths[2]])
    for other in (orig, rebuilt):
        report = project.compare_apps(orig, other)
        assert report["full_parity"] and report["prg_empty_only"] == 1
        assert report["prg_eq"] == report["prg_diff"] == 0
    for other in (make("different", 1, offsets["other.prg"]),
                  make("outside", 1, 0xFFFFFFFF),
                  make("suffix", 1, offsets[paths[1]] + len("first/")),
                  make("tail", 2, offsets[paths[2]], change_tail=True)):
        report = project.compare_apps(orig, other)
        assert not report["full_parity"]
        assert report["prg_empty_only"] == 0 and report["prg_diff"] == 1

    # Multi-line comment/preprocessor-only empty PRGs emit 1+ debug line-skip entries (0x00F0..0xFFF0) + 0x31..0x3F.
    def make_multiline(label, skips, final_byte=0x31, flag=0xFC, offset=None, mutate=None):
        count = 1 + len(skips)
        blob = bytearray(
            project._NODEBUG_EMPTY_HEAD[:20]
            + struct.pack("<III", 44 + 2 * count, count, 44)
            + struct.pack("<II", 7, offsets[paths[1]] if offset is None else offset)
            + bytes([flag])
            + project._NODEBUG_EMPTY_SEC
            + b"".join(struct.pack("<H", w) for w in skips)
            + bytes([final_byte])
            + (b"\x00" * 17)
        )
        if mutate is not None:
            mutate(blob)
        members = [(paths[0], bytes(blob[4:]))] + [(path, b"text") for path in paths[1:]]
        return _make_minimal_app(tmp_path / (label + ".app"), members)

    for tag, orig_kw, reb_app in (
        ("ml_15lines", dict(skips=(), final_byte=0x3F), rebuilt),
        ("ml_57lines", dict(skips=(0x0380,), final_byte=0x31), rebuilt),
        ("ml_5000lines", dict(skips=(0xFFF0, 0x3880), final_byte=0x31), rebuilt),
        ("ml_unmarked_cp0", dict(skips=(0x00F0,), final_byte=0x31, flag=0xFF), rebuilt),
        ("ml_cp936_pair", dict(skips=(0x0100,), final_byte=0x31, flag=0x85),
         make_multiline("reb_cp936", (), final_byte=0x31, flag=0x85, offset=offsets[paths[2]])),
        ("ml_cp1250_pair", dict(skips=(0x00F0,), final_byte=0x31, flag=0x37),
         make_multiline("reb_cp1250", (), final_byte=0x31, flag=0x37, offset=offsets[paths[2]])),
    ):
        report = project.compare_apps(make_multiline(tag, **orig_kw), reb_app)
        assert report["full_parity"] and report["prg_empty_only"] == 1 and report["prg_diff"] == 0, (tag, report)

    for tag, bad in (
        ("bad_skip_lo", make_multiline("bad_skip_lo", (0x0381,))),
        ("bad_skip_zero", make_multiline("bad_skip_zero", (0x0000,))),
        ("bad_final_lo", make_multiline("bad_final_lo", (0x0380,), final_byte=0x30)),
        ("bad_final_hi", make_multiline("bad_final_hi", (0x0380,), final_byte=0x40)),
        ("bad_flag", make_multiline("bad_flag", (0x0380,), flag=0xAA)),
        ("bad_cp_mismatch", make_multiline("bad_cp_mismatch", (0x0380,), flag=0x85)),
        ("bad_line_end", make_multiline("bad_line_end", (0x0380,), mutate=lambda b: struct.pack_into("<I", b, 20, 46))),
        ("bad_line_start", make_multiline("bad_line_start", (0x0380,), mutate=lambda b: struct.pack_into("<I", b, 28, 42))),
        ("bad_trailer", make_multiline("bad_trailer", (0x0380,), mutate=lambda b: b.__setitem__(-1, 1))),
        ("bad_src", make_multiline("bad_src", (0x0380,), offset=offsets["other.prg"])),
    ):
        report = project.compare_apps(bad, rebuilt)
        assert not report["full_parity"] and report["prg_empty_only"] == 0 and report["prg_diff"] == 1, (tag, report)


def test_verify_report_dataenvironment_include_cache_keeps_layout_fontface_strict(tmp_path: Path):
    import struct
    from foxlift import container

    def write_frx(path: Path, rows: list[tuple[bytes, bytes, bytes, bytes]]) -> Path:
        # Build a minimal VFP9 FRX + FRT with OBJTYPE (N,2), FONTFACE (M), TAG (M), TAG2 (M)
        specs = [
            ("OBJTYPE", "N", 2),
            ("FONTFACE", "M", 4),
            ("TAG", "M", 4),
            ("TAG2", "M", 4),
        ]
        memo_blocks = bytearray(b"\x00" * 512)
        struct.pack_into(">I", memo_blocks, 0, 1)
        struct.pack_into(">H", memo_blocks, 6, 64)

        def add_memo(data: bytes) -> bytes:
            if not data:
                return b"\x00\x00\x00\x00"
            blk = len(memo_blocks) // 64
            chunk = struct.pack(">II", 1, len(data)) + data
            pad = (-len(chunk)) % 64
            memo_blocks.extend(chunk + b"\x00" * pad)
            struct.pack_into(">I", memo_blocks, 0, len(memo_blocks) // 64)
            return struct.pack("<I", blk)

        rec_len = 1 + sum(length for _, _, length in specs)
        hdr_len = 32 + 32 * len(specs) + 1 + 263
        hdr = bytearray(hdr_len)
        hdr[0] = 0x30
        struct.pack_into("<I", hdr, 4, len(rows))
        struct.pack_into("<HH", hdr, 8, hdr_len, rec_len)
        hdr[28] = 0x02
        hdr[29] = 0x03
        off = 1
        for i, (nm, typ, length) in enumerate(specs):
            d = bytearray(32)
            d[:len(nm)] = nm.encode("ascii")
            d[11] = ord(typ)
            struct.pack_into("<I", d, 12, off)
            d[16] = length
            hdr[32 + 32 * i:32 + 32 * (i + 1)] = d
            off += length
        hdr[32 + 32 * len(specs)] = 0x0D

        body = bytearray()
        for objtype, fontface, tag, tag2 in rows:
            body.append(0x20)
            body.extend(objtype.rjust(2))
            body.extend(add_memo(fontface))
            body.extend(add_memo(tag))
            body.extend(add_memo(tag2))
        body.append(0x1A)
        path.write_bytes(bytes(hdr) + bytes(body))
        path.with_suffix(".frt").write_bytes(bytes(memo_blocks))
        return path

    code_blob = container.MAGIC_VFP9 + b"\x00" * 40
    inc_cache = (
        b"\x01\x00" + b"\x06\x00def1.h" + b"\x4e\x7e\x00\x58\x1d\x5d"
    )
    inc_cache_other_ts = (
        b"\x01\x00" + b"\x06\x00def1.h" + b"\xce\x69\x00\x58\x1d\x5d"
    )
    inc_cache_other_hdr = (
        b"\x01\x00" + b"\x06\x00def2.h" + b"\x4e\x7e\x00\x58\x1d\x5d"
    )
    inc_cache_two_ab = (
        b"\x02\x00"
        + b"\x03\x00a.h" + b"\x01\x02\x03\x04\x05\x06"
        + b"\x03\x00b.h" + b"\x01\x02\x03\x04\x05\x06"
    )
    inc_cache_two_ba = (
        b"\x02\x00"
        + b"\x03\x00b.h" + b"\x01\x02\x03\x04\x05\x06"
        + b"\x03\x00a.h" + b"\x01\x02\x03\x04\x05\x06"
    )

    assert project._parse_frx_include_cache(b"") == []
    assert project._parse_frx_include_cache(inc_cache) == [b"def1.h"]
    assert project._parse_frx_include_cache(inc_cache_two_ab) == [b"a.h", b"b.h"]
    assert project._parse_frx_include_cache(b"Arial") is None
    assert project._parse_frx_include_cache(inc_cache + b"\x00") is None
    assert project._parse_frx_include_cache(b"\x00\x00") is None

    orig = write_frx(
        tmp_path / "orig.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache, b"orig", code_blob)],
    )
    rebuilt = write_frx(
        tmp_path / "rebuilt.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", b"", b"expanded", code_blob)],
    )
    rebuilt_other_ts = write_frx(
        tmp_path / "rebuilt_ts.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache_other_ts, b"orig", code_blob)],
    )
    rebuilt_other_hdr = write_frx(
        tmp_path / "rebuilt_hdr.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache_other_hdr, b"orig", code_blob)],
    )
    orig_two_ab = write_frx(
        tmp_path / "orig_ab.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache_two_ab, b"orig", code_blob)],
    )
    rebuilt_two_ba = write_frx(
        tmp_path / "rebuilt_ba.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache_two_ba, b"orig", code_blob)],
    )
    orig_no_code = write_frx(
        tmp_path / "orig_nocode.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", inc_cache, b"orig", b"")],
    )
    rebuilt_no_code = write_frx(
        tmp_path / "rebuilt_nocode.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", b"", b"expanded", b"")],
    )
    mutated_layout = write_frx(
        tmp_path / "mutated_layout.frx",
        [(b" 8", b"Courier New", b"", b""), (b"25", b"", b"expanded", code_blob)],
    )
    corrupt_de_font = write_frx(
        tmp_path / "corrupt_de.frx",
        [(b" 8", b"Arial", b"", b""), (b"25", b"Courier New", b"expanded", code_blob)],
    )

    # Positive controls: original cache cleared on rebuild; same ordered header names with varying metadata
    assert project._same_table_design(dbf.Table(orig), dbf.Table(rebuilt))
    assert project._same_table_design(dbf.Table(orig), dbf.Table(rebuilt_other_ts))
    # Negative controls: different header names, reordered headers, reverse added cache, missing TAG2, layout mutation, corrupt DE font
    assert not project._same_table_design(dbf.Table(orig), dbf.Table(rebuilt_other_hdr))
    assert not project._same_table_design(dbf.Table(orig_two_ab), dbf.Table(rebuilt_two_ba))
    assert not project._same_table_design(dbf.Table(rebuilt), dbf.Table(orig))
    assert not project._same_table_design(dbf.Table(orig_no_code), dbf.Table(rebuilt))
    assert not project._same_table_design(dbf.Table(orig), dbf.Table(rebuilt_no_code))
    assert not project._same_table_design(dbf.Table(orig), dbf.Table(mutated_layout))
    assert not project._same_table_design(dbf.Table(orig), dbf.Table(corrupt_de_font))


def test_assemble_and_template_support_all_native_startup_types_with_same_stem(tmp_path: Path):
    """VFP9 native startup types (P: .prg/.mpr/.spr, Q: .qpr, K: .scx, M: .mnx) match exact suffix even on same stem."""
    tree = tmp_path / "same_stem"
    tree.mkdir()
    (tree / "entry.prg").write_bytes(b"RETURN 1\r\n")
    (tree / "entry.mpr").write_bytes(b"SET SYSMENU TO DEFAULT\r\n")
    (tree / "entry.spr").write_bytes(b"RETURN 2\r\n")
    (tree / "entry.qpr").write_bytes(b"SELECT 1 AS a INTO CURSOR q1\r\n")
    (tree / "entry.scx").write_bytes(b"form")
    (tree / "entry.mnx").write_bytes(b"menu")
    (tree / "entry.dbf").write_bytes(b"table")
    (tree / "entry.vcx").write_bytes(b"classlib")
    (tree / "entry.frx").write_bytes(b"report")
    (tree / "entry.bmp").write_bytes(b"BM12")

    expected_types = {
        "entry.prg": "P",
        "entry.mpr": "P",
        "entry.spr": "P",
        "entry.qpr": "Q",
        "entry.scx": "K",
        "entry.mnx": "M",
    }
    base_tmpl = tmp_path / "tmpl_q_only.pjx"
    q_only = tmp_path / "q_only"
    q_only.mkdir()
    (q_only / "seed.qpr").write_bytes(b"SELECT 1\r\n")
    project.assemble_project(q_only, base_tmpl, startup_prg="seed.qpr")

    for target, want_type in expected_types.items():
        pjx = tmp_path / f"asm_{target.replace('.', '_')}.pjx"
        rep = project.assemble_project(tree, pjx, startup_prg=target)
        assert rep["startup_matched"] == target
        mains = [
            (project._row_name(r), project._row_type(r))
            for r in dbf.Table(pjx).records()
            if r["MAINPROG"] == b"T"
        ]
        assert mains == [(target, want_type)]

        # Also certify write_generated_pjx from a query-only template (no P row in template).
        tpjx = tmp_path / f"tmpl_{target.replace('.', '_')}.pjx"
        project.write_generated_pjx(tpjx, base_tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, target)
        tmains = [
            (project._row_name(r), project._row_type(r))
            for r in dbf.Table(tpjx).records()
            if r["MAINPROG"] == b"T"
        ]
        assert tmains == [(target, want_type)]


def test_query_project_cli_startup_qpx_attachment_and_no_guessing(tmp_path: Path):
    """Query-only projects select explicit .qpr startup, attach .qpx siblings, and do not guess when omitted."""
    tree = tmp_path / "queries"
    tree.mkdir()
    for name in ("alpha.qpr", "beta.qpr", "gamma.qpr"):
        (tree / name).write_bytes(b"SELECT 1 AS x\r\n")
    (tree / "beta.qpx").write_bytes(b"FAKE_QPX_OBJECT")

    # Explicit --startup beta.qpr succeeds via CLI and attaches sibling .qpx.
    pjx_explicit = tmp_path / "explicit.pjx"
    r_ok = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(pjx_explicit),
         "--startup", "beta.qpr", "--json"],
        capture_output=True, text=True, check=True,
    )
    asm = json.loads(r_ok.stdout)
    assert asm["member_count"] == 3
    assert asm["type_counts"] == {"Q": 3}
    assert asm["attached_objects"] == 1
    assert asm["startup_matched"] == "beta.qpr"
    recs = {project._row_name(r): r for r in dbf.Table(pjx_explicit).records() if project._row_type(r) == "Q"}
    assert [k for k, r in recs.items() if r["MAINPROG"] == b"T"] == ["beta.qpr"]
    assert recs["beta.qpr"]["OBJECT"] == b"FAKE_QPX_OBJECT"
    assert int(recs["beta.qpr"]["TIMESTAMP"].decode("ascii").strip()) == project.VFP_DEFAULT_TIMESTAMP
    assert recs["alpha.qpr"]["OBJECT"] == b""
    assert int(recs["alpha.qpr"]["TIMESTAMP"].decode("ascii").strip()) == 0

    # Omitting --startup on a multi-query tree preserves absent-startup behavior without guessing.
    pjx_none = tmp_path / "none.pjx"
    r_none = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(pjx_none), "--json"],
        capture_output=True, text=True, check=True,
    )
    asm_none = json.loads(r_none.stdout)
    assert asm_none["startup_requested"] == ""
    assert asm_none["startup_matched"] is None
    assert not any(r["MAINPROG"] == b"T" for r in dbf.Table(pjx_none).records())

    # Single-query tree without --startup unambiguously selects the lone query.
    single = tmp_path / "single_q"
    single.mkdir()
    (single / "only.qpr").write_bytes(b"SELECT 1\r\n")
    rep_single = project.assemble_project(single, tmp_path / "single.pjx")
    assert rep_single["startup_matched"] == "only.qpr"


def test_unmatchable_explicit_startup_rejected_with_actionable_diagnostic(tmp_path: Path):
    """Explicit --startup that is unsupported, missing, wrong-dir, wrong-ext, or ambiguous fails cleanly."""
    import pytest

    tree = tmp_path / "neg"
    (tree / "a").mkdir(parents=True)
    (tree / "b").mkdir(parents=True)
    (tree / "a" / "start.qpr").write_bytes(b"SELECT 1\r\n")
    (tree / "b" / "start.qpr").write_bytes(b"SELECT 2\r\n")
    (tree / "only.prg").write_bytes(b"RETURN 1\r\n")
    (tree / "data.dbf").write_bytes(b"dbf")
    (tree / "lib.vcx").write_bytes(b"vcx")
    (tree / "rpt.frx").write_bytes(b"frx")
    (tree / "logo.bmp").write_bytes(b"BM")

    tmpl = tmp_path / "tmpl.pjx"
    project.assemble_project(tree, tmpl, startup_prg="only.prg")

    bad_cases = [
        ("data.dbf", "unsupported type"),
        ("lib.vcx", "unsupported type"),
        ("rpt.frx", "unsupported type"),
        ("logo.bmp", "unsupported type"),
        ("only.fxp", "unsupported extension"),
        ("only.qpr", "not found"),
        ("only.mpr", "not found"),
        ("start.qpr", "ambiguous"),
        ("c/start.qpr", "not found"),
        ("missing.prg", "not found"),
        ("   ", "blank"),
    ]
    for bad_startup, expected_substr in bad_cases:
        out_pjx = tmp_path / "should_not_exist.pjx"
        with pytest.raises(ValueError, match=expected_substr):
            project.assemble_project(tree, out_pjx, startup_prg=bad_startup)
        assert not out_pjx.exists()

        with pytest.raises(ValueError, match=expected_substr):
            project.write_generated_pjx(out_pjx, tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, bad_startup)
        assert not out_pjx.exists()

        proc = subprocess.run(
            [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(out_pjx),
             "--startup", bad_startup, "--json"],
            capture_output=True, text=True,
        )
        assert proc.returncode != 0
        assert expected_substr in proc.stderr
        assert not out_pjx.exists()

    # Valid explicit nested paths, bare unique stem, and explicit empty absent-startup still succeed.
    assert project.assemble_project(tree, tmp_path / "ok_a.pjx", startup_prg="a/start.qpr")["startup_matched"] == "a\\start.qpr"
    assert project.assemble_project(tree, tmp_path / "ok_b.pjx", startup_prg="b\\start.qpr")["startup_matched"] == "b\\start.qpr"
    assert project.assemble_project(tree, tmp_path / "ok_stem.pjx", startup_prg="only")["startup_matched"] == "only.prg"
    assert project.assemble_project(tree, tmp_path / "ok_empty.pjx", startup_prg="")["startup_matched"] is None


def test_nested_query_startup_respects_code_page_in_assemble_and_template(tmp_path: Path):
    """Nested non-ASCII query startups (cp1250 Polish & cp936 GBK 0x5c trail byte) work in both project paths."""
    # 1. Polish cp1250 with NFD input and nested directory
    pl_tree = tmp_path / "pl"
    (pl_tree / "zapytania").mkdir(parents=True)
    nfd_name = "z\u0307aba.qpr"
    (pl_tree / "zapytania" / nfd_name).write_bytes(b"SELECT 1\r\n")
    (pl_tree / "zapytania" / "z\u0307aba.prg").write_bytes(b"RETURN 1\r\n")

    pl_pjx = tmp_path / "pl_asm.pjx"
    rep_pl = project.assemble_project(
        pl_tree, pl_pjx, startup_prg=f"zapytania/{nfd_name}", filename_code_page=1250
    )
    assert rep_pl["startup_matched"] == "zapytania\\żaba.qpr"
    t_pl = dbf.Table(pl_pjx)
    assert t_pl.code_page_mark == 0xC8
    main_pl = next(r for r in t_pl.records() if r["MAINPROG"] == b"T")
    assert project._row_type(main_pl) == "Q"
    assert main_pl["NAME"].rstrip(b"\0") == "zapytania\\żaba.qpr".encode("cp1250")
    assert main_pl["KEY"].rstrip() == "ŻABA".encode("cp1250")

    pl_tmpl_out = tmp_path / "pl_tmpl_out.pjx"
    project.write_generated_pjx(
        pl_tmpl_out, pl_pjx, pl_tree, project.VFP_DEFAULT_TIMESTAMP,
        f"zapytania/{nfd_name}", filename_code_page=1250,
    )
    t_pl2 = dbf.Table(pl_tmpl_out)
    main_pl2 = [r for r in t_pl2.records() if r["MAINPROG"] == b"T"]
    assert len(main_pl2) == 1
    assert main_pl2[0]["NAME"].rstrip(b"\0") == "zapytania\\żaba.qpr".encode("cp1250")

    # 2. GBK cp936 with 0x5c trail byte in nested directories
    gbk_stem = b"\x81\x5c".decode("gbk") + "工"
    gbk_tree = tmp_path / "gbk"
    (gbk_tree / "a").mkdir(parents=True)
    (gbk_tree / "b").mkdir(parents=True)
    (gbk_tree / "a" / (gbk_stem + ".qpr")).write_bytes(b"SELECT 1\r\n")
    (gbk_tree / "b" / (gbk_stem + ".qpr")).write_bytes(b"SELECT 2\r\n")

    gbk_pjx = tmp_path / "gbk_asm.pjx"
    rep_gbk = project.assemble_project(
        gbk_tree, gbk_pjx, startup_prg=f"b/{gbk_stem}.qpr", filename_code_page=936
    )
    assert rep_gbk["startup_matched"] == f"b\\{gbk_stem}.qpr"
    t_gbk = dbf.Table(gbk_pjx)
    assert t_gbk.code_page_mark == 0x7A
    main_gbk = next(r for r in t_gbk.records() if r["MAINPROG"] == b"T")
    assert main_gbk["NAME"].rstrip(b"\0") == f"b\\{gbk_stem}.qpr".encode("gbk")

    # Template path switches startup from b to a cleanly without corrupting 0x5c trail byte.
    gbk_tmpl_out = tmp_path / "gbk_tmpl_out.pjx"
    project.write_generated_pjx(
        gbk_tmpl_out, gbk_pjx, gbk_tree, project.VFP_DEFAULT_TIMESTAMP,
        f"a/{gbk_stem}.qpr", filename_code_page=936,
    )
    t_gbk2 = dbf.Table(gbk_tmpl_out)
    main_gbk2 = [r for r in t_gbk2.records() if r["MAINPROG"] == b"T"]
    assert len(main_gbk2) == 1
    assert main_gbk2[0]["NAME"].rstrip(b"\0") == f"a\\{gbk_stem}.qpr".encode("gbk")


def test_template_deleted_and_excluded_rows_do_not_win_over_live_startup(tmp_path: Path):
    """Live excluded template rows stay deduplicated/excluded; deleted-only rows re-add; live included duplicates stay unambiguous."""
    import pytest

    # Build a template with:
    # - seed.prg (live included)
    # - only_excl.qpr (live excluded, also physically present in source tree)
    # - deleted_only.qpr (deleted in template, physically present in source tree -> must re-add)
    # - live_dup.qpr (one live included row + one live excluded duplicate + one deleted duplicate)
    seed = tmp_path / "seed"
    seed.mkdir()
    for name in ("seed.prg", "only_excl.qpr", "deleted_only.qpr", "live_dup.qpr"):
        (seed / name).write_bytes(b"SELECT 0\r\n" if name.endswith(".qpr") else b"RETURN 0\r\n")
    tmpl = tmp_path / "tmpl.pjx"
    project.assemble_project(seed, tmpl, startup_prg="seed.prg")

    t = dbf.Table(tmpl)
    recs = list(t.records())
    idx_by_name = {project._row_name(r): i for i, r in enumerate(recs) if project._row_type(r) != "H"}
    t.set_field(idx_by_name["only_excl.qpr"], "EXCLUDE", True)
    t.set_field(idx_by_name["only_excl.qpr"], "MAINPROG", True)
    # Mark deleted_only.qpr as deleted (with MAINPROG=T to verify deleted row never wins).
    del_only_idx = idx_by_name["deleted_only.qpr"]
    t.set_field(del_only_idx, "MAINPROG", True)
    t.record_bytes[del_only_idx] = b"*" + t.record_bytes[del_only_idx][1:]
    # Add an excluded duplicate and a deleted duplicate of live_dup.qpr (both with MAINPROG=T).
    live_dup_idx = idx_by_name["live_dup.qpr"]
    t.append_clone(live_dup_idx, NAME=b"live_dup.qpr\x00", EXCLUDE=True, MAINPROG=True)
    t.append_clone(live_dup_idx, NAME=b"live_dup.qpr\x00", EXCLUDE=False, MAINPROG=True)
    del_dup_idx = len(t.record_bytes) - 1
    t.record_bytes[del_dup_idx] = b"*" + t.record_bytes[del_dup_idx][1:]
    dbf.write_table(t, tmpl)

    # Source tree physically contains the excluded file, the deleted-only file, and the live duplicate.
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "only_excl.qpr").write_bytes(b"SELECT 1\r\n")
    (tree / "deleted_only.qpr").write_bytes(b"SELECT 2\r\n")
    (tree / "live_dup.qpr").write_bytes(b"SELECT 3\r\n")

    # 1. Normal assembly: excluded file in tree is NOT duplicated with EXCLUDE=False; deleted-only file IS re-added.
    out_normal = tmp_path / "out_normal.pjx"
    project.write_generated_pjx(out_normal, tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, "seed.prg")
    norm_recs = list(dbf.Table(out_normal).records())
    live_excl_rows = [
        r for r in norm_recs
        if not r["_deleted"] and project._row_name(r) == "only_excl.qpr"
    ]
    assert len(live_excl_rows) == 1
    assert live_excl_rows[0]["EXCLUDE"] == b"T"
    assert live_excl_rows[0]["MAINPROG"] == b"F"
    live_readded = [
        r for r in norm_recs
        if not r["_deleted"] and project._row_name(r) == "deleted_only.qpr"
    ]
    assert len(live_readded) == 1 and live_readded[0]["EXCLUDE"] == b"F"

    # 2. Explicit startup on excluded-only file (even though physically present in tree) is rejected.
    bad_excl = tmp_path / "bad_excl.pjx"
    with pytest.raises(ValueError, match="excluded"):
        project.write_generated_pjx(bad_excl, tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, "only_excl.qpr")
    assert not bad_excl.exists()

    # 3. Deleted-only path re-added from tree can be selected cleanly as startup.
    out_readd = tmp_path / "out_readd.pjx"
    project.write_generated_pjx(out_readd, tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, "deleted_only.qpr")
    readd_mains = [r for r in dbf.Table(out_readd).records() if not r["_deleted"] and r["MAINPROG"] == b"T"]
    assert len(readd_mains) == 1
    assert project._row_name(readd_mains[0]) == "deleted_only.qpr"
    assert readd_mains[0]["EXCLUDE"] == b"F"

    # 4. Existing live included row remains unambiguous alongside excluded and deleted duplicates.
    out_dup = tmp_path / "out_dup.pjx"
    project.write_generated_pjx(out_dup, tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, "live_dup.qpr")
    dup_recs = list(dbf.Table(out_dup).records())
    dup_live_rows = [r for r in dup_recs if not r["_deleted"] and project._row_name(r) == "live_dup.qpr"]
    assert len(dup_live_rows) == 2  # original live included + original live excluded; no third copy appended
    dup_mains = [r for r in dup_recs if not r["_deleted"] and r["MAINPROG"] == b"T"]
    assert len(dup_mains) == 1
    assert project._row_name(dup_mains[0]) == "live_dup.qpr"
    assert dup_mains[0]["EXCLUDE"] == b"F"


def test_template_code_page_override_rejects_non_ascii_mismatch_and_allows_safe_cases(tmp_path: Path):
    """Template code-page overrides accept matching or ASCII-only templates and reject non-ASCII mismatches."""
    import pytest

    # 1. ASCII-only cp1252 template safely upgrades to cp1250.
    ascii_src = tmp_path / "ascii_src"
    ascii_src.mkdir()
    (ascii_src / "seed.prg").write_bytes(b"RETURN 0\r\n")
    ascii_tmpl = tmp_path / "ascii_1252.pjx"
    project.assemble_project(ascii_src, ascii_tmpl, startup_prg="seed.prg", filename_code_page=1252)

    pl_tree = tmp_path / "pl_tree"
    pl_tree.mkdir()
    (pl_tree / "żaba.qpr").write_bytes(b"SELECT 1\r\n")
    upgraded = tmp_path / "upgraded_1250.pjx"
    project.write_generated_pjx(
        upgraded, ascii_tmpl, pl_tree, project.VFP_DEFAULT_TIMESTAMP, "żaba.qpr", filename_code_page=1250
    )
    t_up = dbf.Table(upgraded)
    assert t_up.code_page_mark == 0xC8
    mains = [r for r in t_up.records() if r["MAINPROG"] == b"T"]
    assert len(mains) == 1 and mains[0]["NAME"].rstrip(b"\0") == "żaba.qpr".encode("cp1250")

    # 2. Non-ASCII cp1250 template (NAME) rejected when overridden to cp1252 or cp936.
    for target_cp in (1252, 936):
        bad = tmp_path / f"bad_name_{target_cp}.pjx"
        with pytest.raises(ValueError, match="cannot be safely reinterpreted"):
            project.write_generated_pjx(
                bad, upgraded, pl_tree, project.VFP_DEFAULT_TIMESTAMP, "seed.prg", filename_code_page=target_cp
            )
        assert not bad.exists()

    # 3. Non-ASCII cp1250 template (HOMEDIR only, ASCII member NAME) rejected when overridden to cp1252.
    hd_tmpl = tmp_path / "hd_1250.pjx"
    project.assemble_project(
        ascii_src, hd_tmpl, startup_prg="seed.prg", homedir="łódź", filename_code_page=1250
    )
    bad_hd = tmp_path / "bad_hd_1252.pjx"
    with pytest.raises(ValueError, match="cannot be safely reinterpreted"):
        project.write_generated_pjx(
            bad_hd, hd_tmpl, ascii_src, project.VFP_DEFAULT_TIMESTAMP, "seed.prg", filename_code_page=1252
        )
    assert not bad_hd.exists()

    # Matching cp1250 on the same HOMEDIR template succeeds cleanly.
    ok_hd = tmp_path / "ok_hd_1250.pjx"
    project.write_generated_pjx(
        ok_hd, hd_tmpl, pl_tree, project.VFP_DEFAULT_TIMESTAMP, "żaba.qpr", filename_code_page=1250
    )
    assert dbf.Table(ok_hd).code_page_mark == 0xC8

    # 4. Non-ASCII cp1252 template (café.prg) rejected when overridden to cp1250 or cp936.
    fr_src = tmp_path / "fr_src"
    fr_src.mkdir()
    (fr_src / "café.prg").write_bytes(b"RETURN 1\r\n")
    fr_tmpl = tmp_path / "fr_1252.pjx"
    project.assemble_project(fr_src, fr_tmpl, startup_prg="café.prg", filename_code_page=1252)
    for target_cp in (1250, 936):
        bad_fr = tmp_path / f"bad_fr_{target_cp}.pjx"
        with pytest.raises(ValueError, match="cannot be safely reinterpreted"):
            project.write_generated_pjx(
                bad_fr, fr_tmpl, ascii_src, project.VFP_DEFAULT_TIMESTAMP, "seed.prg", filename_code_page=target_cp
            )
        assert not bad_fr.exists()


def test_assemble_preserves_crm_and_xsl_resources_and_skips_unrelated_tool_output(tmp_path: Path):
    """Embedded .crm/.xsl resources assemble as type 'x' and compare byte-for-byte; tool outputs are skipped."""
    tree = tmp_path / "res_tree"
    (tree / "cursors").mkdir(parents=True)
    (tree / "main.prg").write_bytes(b"RETURN 1\r\n")
    (tree / "cursors" / "drag.crm").write_bytes(b"\x00\x02\x01\x00CURSOR_MASK")
    (tree / "template.xsl").write_bytes(b"<xsl:stylesheet/>")
    # Unrelated tool/compiler output must NOT be pulled into the project.
    for ignored in ("build.log", "main.err", "extract.json", "notes.bak", "scratch.tmp", "main.fxp", "out.app", "out.exe"):
        (tree / ignored).write_bytes(b"tool-noise")

    pjx = tmp_path / "out.pjx"
    rep = project.assemble_project(tree, pjx, startup_prg="main.prg")
    assert rep["member_count"] == 3
    members = {project._row_name(r).lower(): project._row_type(r) for r in dbf.Table(pjx).records() if project._row_type(r) != "H"}
    assert members == {
        "main.prg": "P",
        "cursors\\drag.crm": "x",
        "template.xsl": "x",
    }

    # Byte-for-byte negative control in verify for .crm and .xsl payloads.
    orig = _make_minimal_app(tmp_path / "orig.app", [
        ("cursors\\drag.crm", b"\x00\x02\x01\x00CURSOR_MASK"),
        ("template.xsl", b"<xsl:stylesheet/>"),
    ])
    assert project.compare_apps(orig, orig)["full_parity"] is True
    for name, mutated in (("cursors\\drag.crm", b"\x00\x02\x01\x00CHANGED_MSK"), ("template.xsl", b"<xsl:other/>")):
        entries = [
            ("cursors\\drag.crm", mutated if name.endswith(".crm") else b"\x00\x02\x01\x00CURSOR_MASK"),
            ("template.xsl", mutated if name.endswith(".xsl") else b"<xsl:stylesheet/>"),
        ]
        other = _make_minimal_app(tmp_path / f"mut_{Path(name).suffix[1:]}.app", entries)
        cmp = project.compare_apps(orig, other)
        assert cmp["full_parity"] is False and cmp["res_diff"] == 1


def test_assemble_build_script_emits_two_stage_vfp9_driver_and_excludes_self(tmp_path: Path):
    """CLI --build-script emits a safe two-stage VFP9 script, guards collisions, handles spaces, and skips itself on re-runs."""
    import pytest

    tree = tmp_path / "My App"
    (tree / "sub dir").mkdir(parents=True)
    (tree / "sub dir" / "order entry.prg").write_bytes(b"RETURN 1\r\n")
    (tree / "main.prg").write_bytes(b"RETURN 1\r\n")
    (tree / "menu.mpr").write_bytes(b"SET SYSMENU TO DEFAULT\r\n")
    pjx = tree / "my project.pjx"
    bs_outer = tmp_path / "My Scripts" / "build app.prg"

    r_ok = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(pjx),
         "--startup", "sub dir/order entry.prg", "--build-script", str(bs_outer), "--json"],
        capture_output=True, text=True, check=True,
    )
    asm = json.loads(r_ok.stdout)
    assert asm["member_count"] == 3
    assert asm["startup_matched"] == "sub dir\\order entry.prg"
    assert asm["build_script"] == str(bs_outer)
    raw = bs_outer.read_bytes()
    assert b"\r\n" in raw and raw.isascii()
    text = raw.decode("ascii")
    assert 'FULLPATH("..\\My App\\my project.pjx", lcScriptDir)' in text
    assert "FDATE(tcFile, 1)" in text
    assert "COMPILE FORM" in text and "COMPILE CLASSLIB" in text
    assert "BUILD APP (lcTmpApp) FROM (lcPjx)" in text
    assert "COPY FILE (lcTmpApp) TO (lcOutApp)" in text
    assert "CD (lcPrevDir)" in text
    assert "ERROR LEFT(" in text
    assert "RECOMPILE" not in text.split("BUILD APP (lcTmpApp) FROM (lcPjx)", 1)[1]
    assert "LOCAL ARRAY laMembers[1, 3]" in text
    assert 'lcAlias = "_" + SYS(2015)' in text
    assert "_fl_pjx" not in text
    assert "lnPrevArea = SELECT(0)" in text and "SELECT (lnPrevArea)" in text
    assert 'LOWER(JUSTEXT(lcOutApp)) != "app"' in text
    assert "output target aliases project member:" in text
    assert 'IF NOT (lcType $ "PQKVRB")' in text
    assert "ExitProcess(1)" in text
    # Stage 2 must stamp SYMBOLS/CKVAL/OBJREV on non-PQ members too so cache-cleared native PJXs pack without forced recompile.
    else_stage2 = text.replace("\r\n", "\n").split("ELSE\n                REPLACE TIMESTAMP WITH lnTs", 1)[1].split("ENDIF", 1)[0]
    assert "SYMBOLS WITH lcPreSyms" in else_stage2 and "CKVAL WITH 22339" in else_stage2 and "OBJREV WITH 544" in else_stage2

    # Guard: refusing to overwrite an existing recovered source member (including case variant) or alias project/sidecar.
    for bad_bs, pattern in (
        (tree / "main.prg", "overwrite"),
        (tree / "Main.prg", "overwrite"),
        (pjx, "must end with .prg"),
        (tree / "build.txt", "must end with .prg"),
    ):
        with pytest.raises(ValueError, match=pattern):
            project.assemble_project(tree, pjx, startup_prg="main.prg", build_script=bad_bs)
    assert (tree / "main.prg").read_bytes() == b"RETURN 1\r\n"

    # Guard: pre-existing hand-written non-generated .prg outside tree is NOT overwritten.
    hand = tmp_path / "hand.prg"
    hand.write_bytes(b"* user script\r\nRETURN 42\r\n")
    with pytest.raises(ValueError, match="overwrite"):
        project.assemble_project(tree, pjx, startup_prg="main.prg", build_script=hand)
    assert hand.read_bytes() == b"* user script\r\nRETURN 42\r\n"

    # Guard: pre-existing same-stem .fxp sibling (inside or outside tree) is protected before first generation.
    for fxp_dir in (tree, tmp_path):
        pre_fxp = fxp_dir / "compiled_sibling.fxp"
        pre_fxp.write_bytes(b"KEEP_EXISTING_FXP")
        with pytest.raises(ValueError, match="existing FXP sibling"):
            project.assemble_project(
                tree, pjx, startup_prg="main.prg", build_script=fxp_dir / "compiled_sibling.prg"
            )
        assert pre_fxp.read_bytes() == b"KEEP_EXISTING_FXP"
        assert not (fxp_dir / "compiled_sibling.prg").exists()
        pre_fxp.unlink()

    # Repeated execution with --build-script inside tree (plus compiled .fxp sibling) NEVER packages build.prg!
    bs_inner = tree / "build helper.prg"
    rep1 = project.assemble_project(tree, pjx, startup_prg="main.prg", build_script=bs_inner)
    assert rep1["member_count"] == 3
    bs_inner.with_suffix(".fxp").write_bytes(b"COMPILED_HELPER")
    # Re-run WITH --build-script (updates generated script cleanly, still excludes itself).
    rep2 = project.assemble_project(tree, pjx, startup_prg="main.prg", build_script=bs_inner)
    assert rep2["member_count"] == 3
    # Re-run WITHOUT --build-script (marker detection STILL skips generated build helper!).
    rep3 = project.assemble_project(tree, pjx, startup_prg="main.prg")
    assert rep3["member_count"] == 3
    names = {project._row_name(r).lower() for r in dbf.Table(pjx).records() if project._row_type(r) != "H"}
    assert "build helper.prg" not in names and names == {"main.prg", "menu.mpr", "sub dir\\order entry.prg"}
    assert 'FULLPATH("my project.pjx", lcScriptDir)' in bs_inner.read_text(encoding="ascii")

    # Failed startup validation writes neither .pjx nor build script.
    bad_pjx = tmp_path / "bad.pjx"
    bad_bs = tmp_path / "bad_build.prg"
    r_bad = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(tree), "-o", str(bad_pjx),
         "--startup", "missing.prg", "--build-script", str(bad_bs), "--json"],
        capture_output=True, text=True,
    )
    assert r_bad.returncode == 1
    assert not bad_pjx.exists() and not bad_bs.exists()


def test_build_script_non_ascii_code_page_encoding(tmp_path):
    """Non-ASCII project-relative paths in --build-script use the selected filename code page."""
    import pytest

    pl_dir = tmp_path / "żółć"
    pl_dir.mkdir()
    (pl_dir / "żaba.qpr").write_text("SELECT 1 FROM dummy\n", encoding="cp1250")
    pjx = pl_dir / "projekt.pjx"
    bs = tmp_path / "build_pl.prg"

    # Without --code-page, non-Latin1 Polish relative path fails cleanly instructing --code-page.
    with pytest.raises(ValueError, match="code-page"):
        project.write_native_build_script(bs, pjx, tree=pl_dir)
    assert not bs.exists()

    # With --code-page 1250 via normal CLI, both PJX and build script encode cleanly in cp1250.
    r = subprocess.run(
        [sys.executable, "-m", "foxlift", "assemble", str(pl_dir), "-o", str(pjx),
         "--code-page", "1250", "--startup", "żaba.qpr", "--build-script", str(bs), "--json"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    raw = bs.read_bytes()
    expected_rel = "żółć\\projekt.pjx".encode("cp1250")
    assert expected_rel in raw
    assert 'FULLPATH("żółć\\projekt.pjx", lcScriptDir)' in raw.decode("cp1250")


def test_assemble_preserves_nested_pjx_pjt_resources_and_excludes_generated_projects(tmp_path: Path):
    """Nested template .pjx/.pjt resources assemble as type 'x', while generated/output/template projects are excluded."""
    tree = tmp_path / "app_tree"
    (tree / "templates").mkdir(parents=True)
    (tree / "main.prg").write_bytes(b"RETURN 1\r\n")

    # Author genuine nested template .pjx/.pjt resources (no FoxLift generated-project marker).
    def _write_raw_nested_pjx(dest: Path) -> None:
        rows = [
            {
                "NAME": (dest.name + "\x00").encode("latin1"),
                "TYPE": "H",
                "TIMESTAMP": project.VFP_DEFAULT_TIMESTAMP,
                "OUTFILE": b"\x00",
                "HOMEDIR": b"c:\\src\\wiz\x00",
                "SAVECODE": True,
                "DEBUG": False,
                "ENCRYPT": False,
                "NOLOGO": False,
                "CMNTSTYLE": 1,
                "OBJREV": 260,
                "OBJECT": b"",
                "KEY": dest.stem.upper(),
            },
            {
                "NAME": b"upsize.dbc\x00",
                "TYPE": "d",
                "ID": project.VFP_DEFAULT_TIMESTAMP,
                "TIMESTAMP": 0,
                "EXCLUDE": False,
                "MAINPROG": False,
                "KEY": "UPSIZE",
            },
        ]
        project._write_synth_pjx(dest, rows)

    _write_raw_nested_pjx(tree / "project1.pjx")
    _write_raw_nested_pjx(tree / "templates" / "blank.pjx")
    (tree / "alone.pjt").write_bytes(b"STANDALONE_PJT_RESOURCE")

    # 1. Assemble inside tree -> project.pjx/.pjt is excluded, nested resources + sidecars are included as 'x'.
    out1 = tree / "project.pjx"
    rep1 = project.assemble_project(tree, out1, startup_prg="main.prg")
    expected_members = {
        "main.prg": "P",
        "project1.pjx": "x",
        "project1.pjt": "x",
        "templates\\blank.pjx": "x",
        "templates\\blank.pjt": "x",
        "alone.pjt": "x",
    }
    assert rep1["member_count"] == len(expected_members)
    got1 = {
        project._row_name(r).lower(): project._row_type(r)
        for r in dbf.Table(out1).records()
        if project._row_type(r) != "H"
    }
    assert got1 == expected_members
    assert project._is_generated_project(out1)
    assert not project._is_generated_project(tree / "project1.pjx")

    # 2. Repeated assemble to SAME path or DIFFERENT path (inside or outside tree) NEVER packages generated project.pjx/.pjt!
    rep1_again = project.assemble_project(tree, out1, startup_prg="main.prg")
    assert rep1_again["member_count"] == len(expected_members)
    out2 = tree / "second.pjx"
    rep2 = project.assemble_project(tree, out2, startup_prg="main.prg")
    assert rep2["member_count"] == len(expected_members)
    got2 = {
        project._row_name(r).lower(): project._row_type(r)
        for r in dbf.Table(out2).records()
        if project._row_type(r) != "H"
    }
    assert got2 == expected_members
    assert "project.pjx" not in got2 and "project.pjt" not in got2

    out_ext = tmp_path / "outside.pjx"
    rep_ext = project.assemble_project(tree, out_ext, startup_prg="main.prg")
    assert rep_ext["member_count"] == len(expected_members)
    got_ext = {
        project._row_name(r).lower(): project._row_type(r)
        for r in dbf.Table(out_ext).records()
        if project._row_type(r) != "H"
    }
    assert got_ext == expected_members

    # 3. Template path: write_generated_pjx excludes BOTH its output and its template (.pjx/.pjt), marks output generated.
    raw_tmpl = tree / "raw_tmpl.pjx"
    _write_raw_nested_pjx(raw_tmpl)
    # Give raw_tmpl a live P row so write_generated_pjx can clone it cleanly.
    t_rt = dbf.Table(raw_tmpl)
    t_rt.append_clone(1, NAME=b"main.prg\x00", TYPE="P", KEY="MAIN", EXCLUDE=False, MAINPROG=True)
    dbf.write_table(t_rt, raw_tmpl)
    from_tmpl = tree / "from_tmpl.pjx"
    project.write_generated_pjx(from_tmpl, raw_tmpl, tree, project.VFP_DEFAULT_TIMESTAMP, "main.prg")
    assert project._is_generated_project(from_tmpl)
    got_tmpl = {
        project._row_name(r).lower(): project._row_type(r)
        for r in dbf.Table(from_tmpl).records()
        if project._row_type(r) != "H"
    }
    for banned in ("project.pjx", "project.pjt", "second.pjx", "second.pjt",
                   "from_tmpl.pjx", "from_tmpl.pjt", "raw_tmpl.pjx", "raw_tmpl.pjt"):
        assert banned not in got_tmpl, (banned, got_tmpl)
    for req in ("project1.pjx", "project1.pjt", "templates\\blank.pjx", "templates\\blank.pjt", "alone.pjt"):
        assert got_tmpl.get(req) == "x", (req, got_tmpl)

    # 4. compare_apps verifies exact raw bytes of nested .pjx and .pjt (and catches 1-byte mutation in either).
    pjx_bytes = (tree / "project1.pjx").read_bytes()
    pjt_bytes = (tree / "project1.pjt").read_bytes()
    orig = _make_minimal_app(tmp_path / "orig_nested.app", [
        ("project1.pjx", pjx_bytes),
        ("project1.pjt", pjt_bytes),
    ])
    assert project.compare_apps(orig, orig)["full_parity"] is True
    for which in ("pjx", "pjt"):
        mut_pjx = (pjx_bytes[:-1] + bytes([pjx_bytes[-1] ^ 1])) if which == "pjx" else pjx_bytes
        mut_pjt = (pjt_bytes[:-1] + bytes([pjt_bytes[-1] ^ 1])) if which == "pjt" else pjt_bytes
        mut = _make_minimal_app(tmp_path / f"mut_{which}.app", [
            ("project1.pjx", mut_pjx),
            ("project1.pjt", mut_pjt),
        ])
        cmp = project.compare_apps(orig, mut)
        assert cmp["full_parity"] is False and cmp["res_diff"] == 1
