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
