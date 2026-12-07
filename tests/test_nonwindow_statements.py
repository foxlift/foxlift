# ABOUTME: Clean-room oracle-verified regressions for non-window VFP9 statement families.
# ABOUTME: Covers SET COMPATIBLE, _CODESENSE, ADD OBJECT PROTECTED/NOINIT, PROCEDURES, APPEND AS, BUILD, and LIST.
"""Authored oracle-verified bytecode regressions for non-window VFP9 statements.

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and verified canonically equal on round-trip recompilation.
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


def test_set_compatible_modes_and_negatives():
    assert L.statement_source(bytes.fromhex("474120"), []) == "SET COMPATIBLE ON"
    assert L.statement_source(bytes.fromhex("47411f"), []) == "SET COMPATIBLE OFF"
    assert L.statement_source(bytes.fromhex("47412022"), []) == "SET COMPATIBLE ON PROMPT"
    assert L.statement_source(bytes.fromhex("4741204d"), []) == "SET COMPATIBLE ON NOPROMPT"
    assert L.statement_source(bytes.fromhex("47411f22"), []) == "SET COMPATIBLE OFF PROMPT"
    assert L.statement_source(bytes.fromhex("47411f4d"), []) == "SET COMPATIBLE OFF NOPROMPT"
    for bad in ("4741", "474199", "47411f99", "47411f4d01"):
        with pytest.raises(L.Unsupported, match="SET variant outside forced subset"):
            L.statement_source(bytes.fromhex(bad), [])


def test_sysvar_codesense_all_channels():
    syms = ["X", "XPROC"]
    assert L.statement_source(bytes.fromhex("54f7000010fced4f"), syms) == "X = _CODESENSE"
    assert L.statement_source(
        bytes.fromhex("54ed4f10fcfb0300616263"), syms
    ) == "_CODESENSE = 'abc'"
    assert L.statement_source(
        bytes.fromhex("4afcfb0300616263fd28ed4f"), syms
    ) == "STORE 'abc' TO _CODESENSE"
    assert L.statement_source(bytes.fromhex("18fced4f03"), syms) == "DO (_CODESENSE)"
    assert L.statement_source(bytes.fromhex("18f70100d1ed4f"), syms) == "DO XPROC WITH _CODESENSE"
    assert L.statement_source(
        bytes.fromhex("54f7000010fc4343ed4fead5eacdfb0c00464f58544f4f4c532e464c4c06"), syms
    ) == "X = ADDBS(JUSTPATH(_CODESENSE)) + 'FOXTOOLS.FLL'"
    with pytest.raises(L.Unsupported, match="unmapped"):
        L.statement_source(bytes.fromhex("54f7000010fced4c"), syms)


def test_sysvar_tasklist_all_channels():
    syms = ["X", "XPROC"]
    assert L.statement_source(bytes.fromhex("54f7000010fced4a"), syms) == "X = _TASKLIST"
    assert L.statement_source(
        bytes.fromhex("54ed4a10fcfb0300616263"), syms
    ) == "_TASKLIST = 'abc'"
    assert L.statement_source(
        bytes.fromhex("4afcfb0300616263fd28ed4a"), syms
    ) == "STORE 'abc' TO _TASKLIST"
    assert L.statement_source(bytes.fromhex("18fced4a03"), syms) == "DO (_TASKLIST)"
    assert L.statement_source(bytes.fromhex("18f70100d1ed4a"), syms) == "DO XPROC WITH _TASKLIST"
    assert L.statement_source(
        bytes.fromhex("54f7000010fc4343ed4aead5eacd"), syms
    ) == "X = ADDBS(JUSTPATH(_TASKLIST))"
    for gap in ("2c", "2d", "4c", "5a", "ff"):
        with pytest.raises(L.Unsupported, match="unmapped"):
            L.statement_source(bytes.fromhex("54f7000010fced" + gap), syms)


def test_add_object_protected_and_noinit():
    syms = ["O1", "CUSTOM", "O2", "O3", "O4", "O5", "P1", "O6", "P2", "O7", "O8"]
    assert L.statement_source(
        bytes.fromhex("962eccf7020051f70100"), syms
    ) == "ADD OBJECT PROTECTED O2 AS CUSTOM"
    assert L.statement_source(
        bytes.fromhex("962ef7030051f70100c2"), syms
    ) == "ADD OBJECT O3 AS CUSTOM NOINIT"
    assert L.statement_source(
        bytes.fromhex("962eccf7040051f70100c2"), syms
    ) == "ADD OBJECT PROTECTED O4 AS CUSTOM NOINIT"
    assert L.statement_source(
        bytes.fromhex("962eccf7070051f70100d1f7060010fcf80101fd07f7080010fcfb010061"), syms
    ) == "ADD OBJECT PROTECTED O6 AS CUSTOM WITH P1 = 1, P2 = 'a'"
    assert L.statement_source(
        bytes.fromhex("962eccf70a0051f70100c2d1f7060010fcf80101"), syms
    ) == "ADD OBJECT PROTECTED O8 AS CUSTOM NOINIT WITH P1 = 1"
    with pytest.raises(L.Unsupported, match="ADD OBJECT name missing"):
        L.statement_source(bytes.fromhex("962ecc"), syms)
    with pytest.raises(L.Unsupported, match="ADD OBJECT trailing bytes"):
        L.statement_source(bytes.fromhex("962eccf7020051f70100c2c2"), syms)


def test_copy_and_append_procedures():
    syms = ["MYPROC", "PRG", "XF"]
    assert L.statement_source(
        bytes.fromhex("11be28fb0a006d7970726f632e707267"), syms
    ) == "COPY PROCEDURES TO myproc.prg"
    assert L.statement_source(
        bytes.fromhex("11be28fcf50df7020003"), syms
    ) == "COPY PROCEDURES TO (m.XF)"
    assert L.statement_source(
        bytes.fromhex("11be28fcfb0a006d7970726f632e707267"), syms
    ) == "COPY PROCEDURES TO 'myproc.prg'"
    assert L.statement_source(
        bytes.fromhex("11be28fcd90a006d7970726f632e707267"), syms
    ) == 'COPY PROCEDURES TO "myproc.prg"'
    assert L.statement_source(
        bytes.fromhex("11be28fcf50df7020003fd01"), syms
    ) == "COPY PROCEDURES TO (m.XF) ADDITIVE"
    assert L.statement_source(
        bytes.fromhex("11be28fcf50df7020003fd51fcf904e404fd01"), syms
    ) == "COPY PROCEDURES TO (m.XF) ADDITIVE AS 1252"
    assert L.statement_source(
        bytes.fromhex("06be15fb0a006d7970726f632e707267"), syms
    ) == "APPEND PROCEDURES FROM myproc.prg"
    assert L.statement_source(
        bytes.fromhex("06be15fcf50df7020003fdc5"), syms
    ) == "APPEND PROCEDURES FROM (m.XF) OVERWRITE"
    assert L.statement_source(
        bytes.fromhex("06be15fcf50df7020003fdc551fcf904e404"), syms
    ) == "APPEND PROCEDURES FROM (m.XF) OVERWRITE AS 1252"
    with pytest.raises(L.Unsupported, match="COPY PROCEDURES target form"):
        L.statement_source(bytes.fromhex("11be28"), syms)
    with pytest.raises(L.Unsupported, match="APPEND PROCEDURES trailing bytes"):
        L.statement_source(bytes.fromhex("06be15fcf50df7020003fdc501"), syms)


def test_append_from_codepage_and_delimited_variants():
    syms = ["XF", "MYFILE", "TXT", "X1", "XCP", "THIS", "S1", "A", "B"]
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fd51fcf904e404"), syms
    ) == "APPEND FROM (m.XF) AS 1252"
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fd13fcf70300f8010110fdd4be51fcf40500f70400"), syms
    ) == "APPEND FROM (m.XF) FOR X1 = 1 TYPE DELIMITED AS THIS.XCP"
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fd13fcf70300f8010110fdd4bed1bfc451fcf40500f70400"), syms
    ) == "APPEND FROM (m.XF) FOR X1 = 1 TYPE DELIMITED WITH TAB AS THIS.XCP"
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fd13fcf70300f8010110fdd4bed1bf0851fcf40500f70400"), syms
    ) == "APPEND FROM (m.XF) FOR X1 = 1 TYPE DELIMITED WITH BLANK AS THIS.XCP"
    assert L.statement_source(
        bytes.fromhex(
            "0615fcf50df7000003fd13fcf70300f8010110fdd4bed1fb010022d1bffb01002c51fcf40500f70400"
        ),
        syms,
    ) == "APPEND FROM (m.XF) FOR X1 = 1 TYPE DELIMITED WITH '\"' WITH CHARACTER ',' AS THIS.XCP"
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fd13fcf70300f8010110fdd4d051fcf40500f70400"), syms
    ) == "APPEND FROM (m.XF) FOR X1 = 1 TYPE SDF AS THIS.XCP"
    assert L.statement_source(
        bytes.fromhex("0615fcf50df7000003fdd4bbd6fb0200733151fcf904e404"), syms
    ) == "APPEND FROM (m.XF) TYPE XL5 SHEET s1 AS 1252"
    with pytest.raises(L.Unsupported, match="APPEND trailing bytes"):
        L.statement_source(bytes.fromhex("0615fcf50df7000003fd51"), syms)


def test_build_project_optional_from_and_multi_file():
    syms = ["MYP", "THIS", "X", "PRG", "Y", "Z", "MYA", "MYE", "MYD", "MYM"]
    assert L.statement_source(
        bytes.fromhex("8fc5fb03006d7970"), syms
    ) == "BUILD PROJECT myp"
    assert L.statement_source(
        bytes.fromhex("8fc5fcf40100f7020003"), syms
    ) == "BUILD PROJECT (THIS.X)"
    assert L.statement_source(
        bytes.fromhex("8fc5fcf40100f7020003fdcb"), syms
    ) == "BUILD PROJECT (THIS.X) RECOMPILE"
    assert L.statement_source(
        bytes.fromhex("8fc5fb03006d797015fb0500612e70726707fb0500622e707267"), syms
    ) == "BUILD PROJECT myp FROM a.prg, b.prg"
    assert L.statement_source(
        bytes.fromhex("8fc5fcf40100f7020003fdcb15fcf40100f7040003fd07fcf40100f7050003"), syms
    ) == "BUILD PROJECT (THIS.X) FROM (THIS.Y), (THIS.Z) RECOMPILE"
    # Non-PROJECT BUILD still requires FROM
    with pytest.raises(L.Unsupported, match="statement lead 0x8f"):
        L.statement_source(bytes.fromhex("8fbdfb03006d7961"), syms)
    # Duplicate RECOMPILE stays refused
    with pytest.raises(L.Unsupported, match="statement lead 0x8f"):
        L.statement_source(bytes.fromhex("8fc5fb03006d7970cbcb"), syms)


def test_list_record_fields_off_scope_and_to_file():
    syms = ["X1", "X2", "XF", "MYFILE", "TXT"]
    assert L.statement_source(
        bytes.fromhex("2b1f11f80301f70000"), syms
    ) == "LIST OFF FIELDS X1"
    assert L.statement_source(
        bytes.fromhex("2b1f11f80302f7000007fcf70100f8010106"), syms
    ) == "LIST OFF FIELDS X1, X2 + 1"
    assert L.statement_source(
        bytes.fromhex("2b11f80302f7000007f70100"), syms
    ) == "LIST FIELDS X1, X2"
    assert L.statement_source(
        bytes.fromhex("2bf80302f7000007f70100"), syms
    ) == "LIST X1, X2"
    assert L.statement_source(
        bytes.fromhex("2b1ff80300"), syms
    ) == "LIST OFF"
    assert L.statement_source(
        bytes.fromhex("2b1f3911f80301f70000"), syms
    ) == "LIST OFF FIELDS X1 NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("2b2812fcf50df7020003fd1f3911f80301f70000"), syms
    ) == "LIST OFF FIELDS X1 TO FILE (m.XF) NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("2b2812fb0a006d7966696c652e747874011f3911f80301f70000"), syms
    ) == "LIST OFF FIELDS X1 TO FILE myfile.txt ADDITIVE NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("2b13fcf70000f8010011fd1f11f80302f7000007f70100"), syms
    ) == "LIST FOR X1 > 0 OFF FIELDS X1, X2"
    assert L.statement_source(
        bytes.fromhex("2b1efcf80105fd1f11f80301f70000"), syms
    ) == "LIST NEXT 5 OFF FIELDS X1"
    assert L.statement_source(
        bytes.fromhex("2b1f11f80302f501f7000007f50df70100"), syms
    ) == "LIST OFF FIELDS A.X1, m.X2"
    # Negative controls: mismatched field count and bare LIST TO FILE without NOCONSOLE
    with pytest.raises(L.Unsupported, match="statement lead 0x2b"):
        L.statement_source(bytes.fromhex("2b1f11f80302f70000"), syms)
    with pytest.raises(L.Unsupported, match="statement lead 0x2b trailing bytes"):
        L.statement_source(bytes.fromhex("2b2812fcf50df7020003fdf80300"), syms)


def test_declare_dll_expression_and_quoted_function_and_alias():
    # Authored VFP9 SP2 controls: DECLARE [ret] <func> IN <lib> [AS <alias>] [params]
    # where <func>, <lib>, and <alias> each accept bare STR (fb) or fc-wrapped
    # name-expressions / quoted strings (statement-final fd stripped on lib/alias).
    syms = ["LCPROC", "LCLIB", "LCALIAS"]
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fb08006b65726e656c3332"), syms
    ) == "DECLARE INTEGER (LCPROC) IN kernel32"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB)"
    assert L.statement_source(
        bytes.fromhex("7cfcf7000003fd16fb08006b65726e656c3332"), syms
    ) == "DECLARE (LCPROC) IN kernel32"
    assert L.statement_source(
        bytes.fromhex("7cfcf7000003fd16fcf7010003"), syms
    ) == "DECLARE (LCPROC) IN (LCLIB)"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf50df7000003fd16fb08006b65726e656c3332"), syms
    ) == "DECLARE INTEGER (m.LCPROC) IN kernel32"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf70000f701000603fd16fb08006b65726e656c3332"),
        ["LCPRE", "LCSUF"],
    ) == "DECLARE INTEGER (LCPRE + LCSUF) IN kernel32"
    assert L.statement_source(
        bytes.fromhex("7cd1fcd90c004765745469636b436f756e74fd16fb08006b65726e656c3332"), []
    ) == 'DECLARE INTEGER "GetTickCount" IN kernel32'
    assert L.statement_source(
        bytes.fromhex("7cd1fcfb0c004765745469636b436f756e74fd16fb08006b65726e656c3332"), []
    ) == "DECLARE INTEGER 'GetTickCount' IN kernel32"
    assert L.statement_source(
        bytes.fromhex("7cfcd90c004765745469636b436f756e74fd16fb08006b65726e656c3332"), []
    ) == 'DECLARE "GetTickCount" IN kernel32'
    assert L.statement_source(
        bytes.fromhex("7c0ffcf7000003fd16fb08006b65726e656c33320f"), syms
    ) == "DECLARE DOUBLE (LCPROC) IN kernel32 DOUBLE"
    assert L.statement_source(
        bytes.fromhex("7c57fcf7000003fd16fb08006b65726e656c33325718"), syms
    ) == "DECLARE SHORT (LCPROC) IN kernel32 SHORT @"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003fdd107d618"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB) INTEGER, STRING @"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003fdd107"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB) INTEGER,"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003fd51fb07004d79416c696173d107d618"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB) AS MyAlias INTEGER, STRING @"
    # AS <alias> fc-wrapped forms (both statement-final stripped fd and followed by params)
    assert L.statement_source(
        bytes.fromhex("7cd1fb0c004765745469636b436f756e7416fb08006b65726e656c333251fcf7020003"),
        syms,
    ) == "DECLARE INTEGER GetTickCount IN kernel32 AS (LCALIAS)"
    assert L.statement_source(
        bytes.fromhex("7cd1fb0c004765745469636b436f756e7416fb08006b65726e656c333251fcf7020003fdd107d618"),
        syms,
    ) == "DECLARE INTEGER GetTickCount IN kernel32 AS (LCALIAS) INTEGER, STRING @"
    assert L.statement_source(
        bytes.fromhex("7cd1fb0c004765745469636b436f756e7416fb08006b65726e656c333251fcd906004d795469636b"),
        [],
    ) == 'DECLARE INTEGER GetTickCount IN kernel32 AS "MyTick"'
    assert L.statement_source(
        bytes.fromhex("7cd1fb0c004765745469636b436f756e7416fb08006b65726e656c333251fcfb06004d795469636b"),
        [],
    ) == "DECLARE INTEGER GetTickCount IN kernel32 AS 'MyTick'"
    assert L.statement_source(
        bytes.fromhex("7cd1fb0c004765745469636b436f756e7416fb08006b65726e656c333251fcd906004d795469636bfdd1"),
        [],
    ) == 'DECLARE INTEGER GetTickCount IN kernel32 AS "MyTick" INTEGER'
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003fd51fcf7020003"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB) AS (LCALIAS)"
    assert L.statement_source(
        bytes.fromhex("7cfcf7000003fd16fcf7010003fd51fcf7020003"), syms
    ) == "DECLARE (LCPROC) IN (LCLIB) AS (LCALIAS)"
    assert L.statement_source(
        bytes.fromhex("7cd1fcf7000003fd16fcf7010003fd51fcf7020003fdd107d618"), syms
    ) == "DECLARE INTEGER (LCPROC) IN (LCLIB) AS (LCALIAS) INTEGER, STRING @"
    assert L.statement_source(
        bytes.fromhex(
            "7cd1fcd90c004765745469636b436f756e74fd16"
            "fcd90c006b65726e656c33322e646c6cfd51fcd906004d795469636b"
        ),
        [],
    ) == 'DECLARE INTEGER "GetTickCount" IN "kernel32.dll" AS "MyTick"'
    # Unparenthesized string concat expressions accepted by VFP9 in all three slots
    assert L.statement_source(
        bytes.fromhex("7cd1fcd9010061d901006206fd16fb08006b65726e656c3332"), []
    ) == 'DECLARE INTEGER "a" + "b" IN kernel32'
    assert L.statement_source(
        bytes.fromhex("7cd1fb0300466f6f16fb08006b65726e656c333251fcd9010061d901006206"), []
    ) == 'DECLARE INTEGER Foo IN kernel32 AS "a" + "b"'

    # Malformed negatives stay loud Unsupported (never IndexError or silent drop)
    with pytest.raises(L.Unsupported, match="DECLARE function name missing"):
        L.statement_source(bytes.fromhex("7cd1fb05"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE function name truncated"):
        L.statement_source(bytes.fromhex("7cd1fb05004142"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE function name unresolved"):
        L.statement_source(bytes.fromhex("7cd1fcf7000003"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE function name unresolved"):
        L.statement_source(bytes.fromhex("7cd1fcfd16fb01004c"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE library truncated"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb05"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE alias missing"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c51fb05"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE alias truncated"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c51fb05004142"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE alias unresolved"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c51fcfd"), syms)
    with pytest.raises(L.Unsupported):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c51fcf7020003d1"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE alias unresolved"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c51fcf7020003f70100fd"), syms)
    with pytest.raises(L.Unsupported, match="DECLARE alias missing"):
        L.statement_source(bytes.fromhex("7cd1fb01004616fb01004c5107"), syms)
