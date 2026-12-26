# ABOUTME: FoxPro 2.x programs end to end: authored container images through inspect, decompile and assemble.
# ABOUTME: Every image is built here from authored statements; no third-party bytes, no VM.

import json
import struct
import subprocess
import sys

import pytest

from foxlift import container, lifter, project

GARBAGE = b"~LEAKED~~~~"


def _slot(name, size):
    """A fixed name slot: NUL behind a shorter name, then whatever memory held."""
    return (name.encode("latin1") + b"\0" + GARBAGE)[:size] if len(name) < size else name.encode()


def _sym(i):
    return b"\xf7" + struct.pack("<H", i)


def _text(s):
    return b"\xfb" + struct.pack("<H", len(s)) + s.encode("latin1")


def _section(names, bodies):
    """<u16 length> statements 03 00, then the 10-byte name slots. A body is stream + fe."""
    code = b"".join(struct.pack("<H", len(b) + 2) + b for b in bodies) + b"\x03\x00"
    return (struct.pack("<H", len(code) + 1) + code + b"\x55" + struct.pack("<H", len(names))
            + b"".join(_slot(n, 10) for n in names))


def _image(main, procedures=(), last=0xFF):
    """One FoxPro 2.x file: header, sections, procedure directory, line map, names, entry."""
    code, directory = bytearray(_section(*main)), b""
    for name, names, bodies in procedures:
        directory += _slot(name, 11) + struct.pack("<I", 30 + len(code))
        code += _section(names, bodies)
    lines = 1
    proc_at = 30 + len(code)
    map_at = proc_at + len(directory)
    source, module = b"C:\\DEMO\\STOCK.PRG\0", b"STOCK.FXP\0"
    program = (struct.pack("<HIIIIIII", len(procedures), 30, proc_at if procedures else 0,
                           map_at + 2 * lines, lines, map_at, 0, len(module))
               + code + directory + struct.pack("<H", 0x31))
    pool = 42 + len(program)
    entry = pool + len(module + source)
    head = (b"\xfe\xf2\xff" + bytes([last]) + b"\x0c\x02" + struct.pack("<HHII", 1, 0, entry, pool))
    return (head.ljust(42, b"\0") + program + module + source
            + struct.pack("<BIIII", 0, 42, pool, 0, 0))


def _program():
    """Main code plus two procedures, holding each place where 2.x and VFP9 streams differ."""
    names = ["CNAME", "LUSE", "A", "CODE", "ITEM", "QTY", "TOTAL", "STOCK", "AITEMS", "NPICK",
             "LONGNAMETE"]
    a_code = b"\xf5\x01" + _sym(3)
    before_if = [
        # cName = SPACE(6)
        b"\x54" + _sym(0) + b"\x10\xfc\x46\xf8\x01\x06\x5c\xfd\xfe",
        # SELECT A.code AS item, SUM(A.qty) AS total FROM stock A WHERE A.code != 'x'
        #   GROUP BY A.code INTO CURSOR tot: the columns stand ahead of FROM
        b"\x6f\xfc" + a_code + b"\xfd\xdf" + _sym(4) + b"\x07\xfc\x46\xf5\x01" + _sym(5)
        + b"\xea\xfa\xfd\xdf" + _sym(6) + b"\x15" + _text("stock") + _sym(2)
        + b"\xd3\xfc" + a_code + _text("x") + b"\x0f\xfd\xcc\xfc" + a_code + b"\xfd\xc9\xca"
        + _text("tot") + b"\xfe",
        # SET RELATION TO code INTO stock ADDITIVE: the 01 stands last
        b"\x47\x2d\x28\xfc" + _sym(3) + b"\xfd\xc9" + _sym(7) + b"\x01\xfe",
        # SELECT 2: the work area is one byte wide here and a word in VFP9
        b"\x46\xf8\x01\x02\xfe",
        # BROWSE COLOR SCHEME 8: SCHEME is d9 behind the colour mark
        b"\x09\x0d\xd9\xfc\xf8\x01\x08\xfd\xfe",
        # @ 01, 2 GET nPick FROM aItems: 2.x has no 0x literals, so a second digit is a
        # leading zero; the array is a name-table reference
        b"\x04\xfc\xf8\x02\x01\xfd\x07\xfc\xf8\x01\x02\xfd\xce" + _sym(9) + b"\x15" + _sym(8) + b"\xfe",
    ]
    macro = b"\x01? &cName\x0a"
    # IF lUse AND INSMODE(): INSMODE is one byte here and two in VFP9, inside the AND's skip
    cond = b"\x25\xfc" + _sym(1) + b"\xf0\x03\x00\x46\xbb\x09\xfd"
    at = sum(len(b) + 2 for b in before_if) + 2 + len(cond) + 5 + 2 + len(macro)
    statements = before_if + [cond + b"\xf9\x05" + struct.pack("<H", at) + b"\xfe", macro, b"\x1e\xfe",
                              b"\x18" + _sym(10) + b"\xfe"]
    return _image((names, statements), [
        ("LONGNAMETE", [], [b"\x42\xfc\x2f\xfd\xfe"]),
        ("SUMA", ["CNAME"], [b"\x42\xfc\x46" + _sym(0) + b"\xf8\x01\x02\x3f\xfd\xfe"]),
    ])


SOURCE = """\
CNAME = SPACE(6)
SELECT A.CODE AS ITEM, SUM(A.QTY) AS TOTAL FROM stock A WHERE A.CODE != 'x' GROUP BY A.CODE INTO CURSOR tot
SET RELATION TO CODE INTO STOCK ADDITIVE
SELECT 2
BROWSE COLOR SCHEME 8
@ 01, 2 GET NPICK FROM AITEMS
IF LUSE AND INSMODE()
    ? &cName
ENDIF
DO LONGNAMETE
PROCEDURE LONGNAMETE
RETURN .F.
ENDPROC
PROCEDURE SUMA
RETURN LEFT(CNAME, 2)
ENDPROC
"""


def _cli(*args):
    return subprocess.run([sys.executable, "-m", "foxlift", *map(str, args)],
                          capture_output=True, text=True)


@pytest.mark.parametrize("last", [0xFC, 0xFD, 0xFE, 0xFF])
def test_program_decompiles_to_its_source(tmp_path, last):
    image = bytearray(_program())
    image[3] = last
    path = tmp_path / "stock.fxp"
    path.write_bytes(image)

    seen = json.loads(_cli("inspect", path, "--json").stdout)
    assert seen["format"] == "foxpro2x"
    assert seen["source_path"] == "C:\\DEMO\\STOCK.PRG"
    assert seen["procedures"] == ["LONGNAMETE", "SUMA"]

    run = _cli("decompile", path, "-o", tmp_path / "out", "--json")
    assert run.returncode == 0, run.stdout + run.stderr
    assert (tmp_path / "out/module_000000/source.prg").read_text().splitlines() == SOURCE.splitlines()
    for written in (tmp_path / "out").rglob("*.*"):
        assert "LEAK" not in written.read_text()


def test_unmeasured_token_refuses_its_section_only(tmp_path):
    """A function byte no source line has shown is named, and the other procedure still lifts."""
    image = _image((["X"], [b"\x54" + _sym(0) + b"\x10\xfc\x46\xfe\xfd\xfe"]),
                   [("SUMA", [], [b"\x42\xfc\x65\xfd\xfe"])])
    mod = container.parse(image)
    with pytest.raises(lifter.Unsupported, match="expression token fe"):
        lifter.lift_section(mod.sections[0])
    assert lifter.lift_section(mod.sections[1]) == ["RETURN .T."]
    with pytest.raises(lifter.Unsupported, match="expression token fe"):
        lifter.lift_program(mod)

    path = tmp_path / "x.fxp"
    path.write_bytes(image)
    run = _cli("decompile", path, "-o", tmp_path / "out", "--json")
    assert run.returncode == 2
    assert json.loads(run.stdout)["verified"] is False


def test_menu_names_functions_and_clause_orders_of_2x():
    """The numbers and word orders only 2.x uses, each read as the statement it was."""
    names = ["CODE", "SALES", "RIVER"]
    bodies = [
        # DEFINE PAD river OF _MSYSMENU PROMPT "River" BEFORE _MSYSTEM: 2.x menu number 0a
        b"\x73\xc9" + _sym(2) + b"\xd0\xec\x02\x22\xfc" + _text("River") + b"\xfd\xcb\xec\x0a\xfe",
        # code = MAX(RAT('a', code), 1)
        b"\x54" + _sym(0) + b"\x10\xfc\x46\x46" + _text("a") + _sym(0) + b"\xb9\xf8\x01\x01\x47\xfd\xfe",
        # SET ORDER TO code OF sales DESCENDING
        b"\x47\x28\x28" + _text("code") + b"\xd0" + _text("sales") + b"\xca\xfe",
        # GATHER MEMVAR MEMO FIELDS code: MEMO stands behind MEMVAR
        b"\x5f\xcf\x1b\x11" + _sym(0) + b"\xfe",
        # APPEND FROM river TYPE DELIMITED WITH TAB
        b"\x06\x15" + _text("river") + b"\xe1\xcb\xde\xd1\xfe",
        # READ MODAL COLOR ,W+/BG
        b"\x39\x0d\x07\xf8\x03\x3f\xdd\xfe",
        # @ 1, 2 GET code FROM m.sales
        b"\x04\xfc\xf8\x01\x01\xfd\x07\xfc\xf8\x01\x02\xfd\xce" + _sym(0) + b"\x15\xf5\x0d" + _sym(1) + b"\xfe",
        # CREATE REPORT river FROM sales COLUMN NOOVERWRITE WIDTH 80
        b"\x13\x33" + _text("river") + b"\x15" + _text("sales") + b"\xe2\xd3\xe1\xfc\xf8\x02\x50\xfd\xfe",
        # REPORT FORM river PDSETUP NOEJECT SUMMARY TO PRINTER NOCONSOLE
        b"\x3f\x14" + _text("river") + b"\xdd\xd1\xdb\x28\x21\x39\xfe",
        # EDIT NEXT 1 FIELDS code :B=0,3 :F
        b"\x19\x1e\xfc\xf8\x01\x01\xfd\x11" + _sym(0) + b"\xd4\x10\xfc\xf8\x01\x00\xfd\x07\xfc\xf8\x01\x03\xfd\xd3\xfe",
        # CALCULATE SUM(code) TO sales
        b"\x7d\x28" + _sym(1) + b"\xcf\x02\xfc" + _sym(0) + b"\xfd\x03\xfe",
        # code = SOUNDEX(sales)
        b"\x54" + _sym(0) + b"\x10\xfc\x46" + _sym(1) + b"\x5b\xfd\xfe",
        # SELECT MIN(code), AVG(code) FROM sales TO FILE river
        b"\x6f\xfc\x46" + _sym(0) + b"\xea\xfd\xfd\x07\xfc\x46" + _sym(0) + b"\xea\xfb\xfd\x15" + _text("sales")
        + b"\x28\x12" + _text("river") + b"\xfe",
        # SELECT code FROM sales TO FILE river NOCONSOLE
        b"\x6f\xfc" + _sym(0) + b"\xfd\x15" + _text("sales") + b"\x28\x12" + _text("river") + b"\x39\xfe",
    ]
    section = container.parse(_image((names, bodies))).sections[0]
    assert lifter.lift_section(section) == [
        "DEFINE PAD RIVER OF _MSYSMENU PROMPT 'River' BEFORE _MSYSTEM",
        "CODE = MAX(RAT('a', CODE), 1)",
        "SET ORDER TO code OF sales DESCENDING",
        "GATHER MEMVAR MEMO FIELDS CODE",
        "APPEND FROM river TYPE DELIMITED WITH TAB",
        "READ MODAL COLOR ,W+/BG",
        "@ 1, 2 GET CODE FROM m.SALES",
        "CREATE REPORT river FROM sales COLUMN NOOVERWRITE WIDTH 80",
        "REPORT FORM river PDSETUP NOEJECT SUMMARY TO PRINTER NOCONSOLE",
        "EDIT NEXT 1 FIELDS CODE :B = 0, 3 :F",
        "CALCULATE SUM(CODE) TO SALES",
        "CODE = SOUNDEX(SALES)",
        "SELECT MIN(CODE), AVG(CODE) FROM sales TO FILE river",
        "SELECT CODE FROM sales TO FILE river NOCONSOLE",
    ]

    # 2.x number 40 names no menu any source line shows, though VFP9 has one with that number
    unknown = _image((names, [bodies[0].replace(b"\xec\x0a", b"\xec\x40")]))
    with pytest.raises(lifter.Unsupported, match="system name ec 40"):
        lifter.lift_section(container.parse(unknown).sections[0])


def test_menu_numbers_are_not_read_as_an_earlier_vfp_numbering():
    """DEFINE BAR _MEDIT becomes number 39, which in a VFP module proves the older menu table."""
    section = container.parse(_image((["RIVER"], [
        b"\x73\x06\xfc\xec\x27\xfd\xd0" + _sym(0) + b"\x22\xfc" + _text("a") + b"\xfd\xfe",
        b"\x3c\x06\xfc\xec\x3a\xfd\xd0\xec\x27\xfe",
    ]))).sections[0]
    assert lifter.lift_section(section) == [
        "DEFINE BAR _MEDIT OF RIVER PROMPT 'a'", "RELEASE BAR _MED_FINDA OF _MEDIT"]


def test_early_compilers_activate_a_popup_under_the_lead_that_clears_a_handler():
    """7b with ACTIVATE POPUP is an ON with an action; without one it clears the handler."""
    names = ["SALES", "RIVER"]
    pad = b"\xc9" + _sym(0) + b"\xd0\xec\x02"
    section = container.parse(_image((names, [
        b"\x7b" + pad + b"\xc9\xd3" + _sym(1) + b"\xfe",
        b"\x31" + pad + b"\xc9\xd3" + _sym(1) + b"\xfe",
        b"\x7b" + pad + b"\xfb\x00\x00\xfe",
    ]))).sections[0]
    assert lifter.lift_section(section) == [
        "ON PAD SALES OF _MSYSMENU ACTIVATE POPUP RIVER",
        "ON PAD SALES OF _MSYSMENU ACTIVATE POPUP RIVER",
        "ON PAD SALES OF _MSYSMENU",
    ]


def test_late_system_bars_need_a_popup_that_shows_their_numbering():
    """One compiler counts these bars two higher; a bar alone could be another bar."""
    hide = b"\x3c\x06\xfc\xec\x6a\xfd\xd0" + _sym(0) + b"\xfe"             # RELEASE BAR .. OF river
    popup = b"\x3c\x06\xfc\xf8\x01\x01\xfd\xd0\xec\x69\xfe"             # RELEASE BAR 1 OF _MWINDOW
    shown = container.parse(_image((["RIVER"], [hide, popup]))).sections[0]
    assert lifter.lift_section(shown) == ["RELEASE BAR _MWI_HIDE OF RIVER", "RELEASE BAR 1 OF _MWINDOW"]
    alone = container.parse(_image((["RIVER"], [hide]))).sections[0]
    with pytest.raises(lifter.Unsupported, match="menu numbering"):
        lifter.lift_section(alone)


def _application(members, main=0):
    """An application of (type, name, bytes); a program member is given as its _image."""
    pool, table, body = b"C:\\DEMO\\\0", b"", b""
    for kind, name, data in members:
        if kind == 0:
            data = data[42:struct.unpack_from("<I", data, 14)[0]]
        elif kind in (4, 5):
            body += bytes(-(42 + len(body)) % 512)
        at = 42 + len(body)
        table += struct.pack("<BIIII", kind, at, at + len(data), 0, len(pool))
        pool += name.encode() + b"\0"
        body += data
    pool_at = 42 + len(body)
    head = b"\xfe\xf2\xff\xff\x0c\x02" + struct.pack(
        "<HHIII", len(members), main, pool_at + len(pool), pool_at, len(pool))
    return head.ljust(42, b"\0") + body + pool + table


def test_application_members_come_out_by_name(tmp_path):
    """Programs lift, every other member keeps its bytes, and a directory that disagrees is refused."""
    release = bytearray(_program())            # compiled without debugging information
    lines, = struct.unpack_from("<I", release, 42 + 18)
    release[42 + 10:42 + 22] = bytes(12)
    pool, = struct.unpack_from("<I", release, 14)
    del release[42 + lines:pool]
    for field in (10, 14):
        struct.pack_into("<I", release, field, struct.unpack_from("<I", release, field)[0] - (pool - 42 - lines))
    files = {"SALES.DBF": (2, b"\x03table"), "SALES.CDX": (4, b"index" * 9), "LOGO.BMP": (6, b"BM\xfe\xf2\xff\xff"),
             "SALES.FPT": (3, b"memo")}
    image = _application([(0, "HELPER.FXP", _program()), *((k, n, d) for n, (k, d) in files.items()),
                          (0, "MAIN.SPX", bytes(release))], main=5)
    path = tmp_path / "shop.app"
    path.write_bytes(image)

    seen = json.loads(_cli("inspect", path, "--json").stdout)
    assert (seen["format"], seen["entry_count"], seen["startup_member"]) == ("app", 6, "MAIN.SPX")
    run = _cli("extract", path, "-o", tmp_path / "out", "--json")
    assert run.returncode == 0, run.stdout + run.stderr
    for name, (_kind, data) in files.items():
        assert (tmp_path / "out" / name).read_bytes() == data
    for name in ("HELPER.prg", "MAIN.spr"):
        assert (tmp_path / "out" / name).read_text().splitlines() == SOURCE.splitlines()

    def chunk(letter, data):
        return data + b"\0\x83" + letter + bytes(7) + struct.pack("<I", len(data) + 14)
    # An executable: the loader, the application, and in some a resource chunk behind it.
    for behind in (b"", chunk(b"R", b"fonts" * 40)):
        exe = tmp_path / "shop.exe"
        exe.write_bytes(b"MZ" + bytes(700) + chunk(b"P", b"loader") + chunk(b"A", image) + behind)
        out = tmp_path / ("exe%d" % len(behind))
        run = _cli("extract", exe, "-o", out, "--json")
        assert run.returncode == 0, run.stdout + run.stderr
        written = {f.name: f.read_bytes() for f in (tmp_path / "out").iterdir() if f.name in files or f.suffix in (".prg", ".spr")}
        assert len(written) == 6
        assert written == {name: (out / name).read_bytes() for name in written}

    table = struct.unpack_from("<I", image, 10)[0]
    for at, value in ((table, 9), (table + 17 + 1, image[table + 18] ^ 1), (8, 6), (8, 1), (18, 0)):
        bad = bytearray(image)
        bad[at] = value
        path.write_bytes(bad)
        run = _cli("extract", path, "-o", tmp_path / "bad", "--json")
        assert run.returncode == 1 and "FoxPro 2.x" in run.stderr, (at, run.stderr)
    assert not (tmp_path / "bad").exists()


def test_a_block_the_compiler_reported_as_unclosed_keeps_its_line():
    """Its jump was never written: four bytes of old memory follow the statement's end mark."""
    names = ["STOCK", "QTY"]
    section = container.parse(_image((names, [
        b"\x7e\xfe" + b"\xfe\x00\xfe9",
        b"\x25\xfc" + _sym(1) + b"\xf8\x01\x00\x0f\xfd\xfe" + b"\x00\x06\xf7\x18",
        b"\x54" + _sym(0) + b"\x10\xfc" + _sym(1) + b"\xfd\xfe",
        b"\x7f\xfe",
    ]))).sections[0]
    assert lifter.lift_section(section) == ["SCAN", "IF QTY != 0", "STOCK = QTY", "ENDSCAN"]


def test_total_for_and_on_readerror_of_2x():
    names = ["CODE", "QTY"]
    section = container.parse(_image((names, [
        b"\x4e\x20\xfc" + _sym(0) + b"\xfd\x28" + _text("sums") + b"\x13\xfc" + _sym(1) + b"\xfd\xfe",
        b"\x31\xd5" + _text('? "range"') + b"\xfe",
        b"\x7b\xd5\xfb\x00\x00\xfe",
    ]))).sections[0]
    assert lifter.lift_section(section) == [
        "TOTAL ON CODE TO sums FOR QTY", 'ON READERROR ? "range"', "ON READERROR"]


def test_operand_byte_fd_is_not_the_terminator():
    """A string ending on fd reads as the terminator pair fd fe; the length says it is text."""
    mod = container.parse(_image((["X"], [b"\x20\xfb\x02\x00a\xfd\xfe"])))
    assert mod.statements[0].stream == b"\x20\xfb\x02\x00a\xfd"


@pytest.mark.parametrize("field", [10, 14, 44, 48, 52, 56, 60])
def test_header_that_does_not_agree_is_refused(tmp_path, field):
    """Each header offset is cross-checked; a damaged one is an error, not a search."""
    image = bytearray(_program())
    image[field] ^= 0x04
    path = tmp_path / "bad.fxp"
    path.write_bytes(image)
    with pytest.raises(ValueError, match="FoxPro 2.x"):
        container.parse(bytes(image))
    run = _cli("decompile", path, "-o", tmp_path / "out")
    assert run.returncode == 1 and "FoxPro 2.x" in run.stderr and "Traceback" not in run.stderr


def test_directory_entry_must_bind_a_section():
    image = bytearray(_program())
    image[image.index(b"LONGNAMETE\0") + 11] ^= 1
    with pytest.raises(ValueError, match="does not bind"):
        container.parse(bytes(image))


def test_assemble_leaves_a_fox2x_object_out(tmp_path):
    """A 2.x object beside its source is no object for a VFP9 project."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "stock.prg").write_bytes(b"x = 1\r\n")
    (tree / "stock.fxp").write_bytes(_program())
    result = project.assemble_project(tree, tmp_path / "out" / "p.pjx", startup_prg="stock.prg")
    assert result["member_count"] == 1
    assert result["attached_objects"] == 0
