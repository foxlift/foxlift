# ABOUTME: Round-345 clean-room regressions for CLEAR ERROR, DO FORM NAME sys-objects, e1+e0 array members,
# ABOUTME: PROTECTED/HIDDEN typed/mixed declarator lists, and grouped OF library expressions.
"""Authored oracle-verified bytecode regressions (Round 345).

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified byte-equal on round-trip recompilation (44/44 equal).
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


def test_clear_error_and_negative_controls():
    assert L.statement_source(bytes.fromhex("0e10"), []) == "CLEAR ERROR"
    for hx in ("0e1000", "0eff", "0e1003"):
        with pytest.raises(L.Unsupported, match="CLEAR trailing bytes"):
            L.statement_source(bytes.fromhex(hx), [])


def test_do_form_name_system_object_refs_and_negatives():
    syms = ["MYFORM", "QA", "QB"]
    # DO FORM myform NAME _SCREEN.qa
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae139f70100"), syms
    ) == "DO FORM myform NAME _SCREEN.QA"
    # DO FORM myform NAME _SCREEN.qa.qb
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae139f40100f70200"), syms
    ) == "DO FORM myform NAME _SCREEN.QA.QB"
    # DO FORM myform NAME _SCREEN.qa[1]
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae139f60100fcf80101fd16"), syms
    ) == "DO FORM myform NAME _SCREEN.QA[1]"
    # DO FORM myform NAME _SCREEN.qa(1)
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae139f60100fcf80101fd03"), syms
    ) == "DO FORM myform NAME _SCREEN.QA(1)"
    # DO FORM myform NAME _SCREEN.qa.qb[1, 2]
    assert L.statement_source(
        bytes.fromhex(
            "1814fb06006d79666f726d4ae139f40100f60200fcf80101fd07fcf80102fd16"
        ),
        syms,
    ) == "DO FORM myform NAME _SCREEN.QA.QB[1, 2]"
    # DO FORM myform NAME _VFP.qa
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae143f70100"), syms
    ) == "DO FORM myform NAME _VFP.QA"
    # DO FORM myform NAME _SCREEN.qa LINKED NOSHOW
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4ae139f70100bece"), syms
    ) == "DO FORM myform NAME _SCREEN.QA LINKED NOSHOW"
    # DO FORM myform NAME _SCREEN
    assert L.statement_source(
        bytes.fromhex("1814fb06006d79666f726d4aed39"), syms
    ) == "DO FORM myform NAME _SCREEN"
    # Negative controls: unknown system-object id, bare e1 39 without terminal member
    with pytest.raises(L.Unsupported, match="DO FORM NAME"):
        L.statement_source(
            bytes.fromhex("1814fb06006d79666f726d4ae13af70100"), syms
        )
    with pytest.raises(L.Unsupported, match="DO FORM NAME"):
        L.statement_source(
            bytes.fromhex("1814fb06006d79666f726d4ae139"), syms
        )


def test_sysobj_array_member_e0_and_negatives():
    syms = ["X", "QA", "QB", "QC"]
    # x = ALEN(_SCREEN.qa, 1)
    assert L.statement_source(
        bytes.fromhex("54f7000010fc43e139e00100f80101cd"), syms
    ) == "X = ALEN(_SCREEN.QA, 1)"
    # x = ALEN(_SCREEN.qa.qb, 1)
    assert L.statement_source(
        bytes.fromhex("54f7000010fc43e139f40100e00200f80101cd"), syms
    ) == "X = ALEN(_SCREEN.QA.QB, 1)"
    # x = ALEN(_SCREEN.qa.qb.qc, 2)
    assert L.statement_source(
        bytes.fromhex("54f7000010fc43e139f40100f40200e00300f80102cd"), syms
    ) == "X = ALEN(_SCREEN.QA.QB.QC, 2)"
    # x = ALEN(_VFP.qa.qb, 1)
    assert L.statement_source(
        bytes.fromhex("54f7000010fc43e143f40100e00200f80101cd"), syms
    ) == "X = ALEN(_VFP.QA.QB, 1)"
    # Negative control: truncated e0
    with pytest.raises(L.Unsupported, match="system-object reference form"):
        L._dec_expr(bytes.fromhex("e139f40100e002"), 0, 7, syms)


def test_protected_and_hidden_declarator_lists_and_types():
    syms = ["QA", "QB", "QC", "QD"]
    # PROTECTED qa AS Boolean
    assert L.statement_source(
        bytes.fromhex("a1f7000051fb0700424f4f4c45414e"), syms
    ) == "PROTECTED QA AS BOOLEAN"
    # HIDDEN qa AS Boolean
    assert L.statement_source(
        bytes.fromhex("9ff7000051fb0700424f4f4c45414e"), syms
    ) == "HIDDEN QA AS BOOLEAN"
    # PROTECTED qa AS Integer, qb AS Logical
    assert L.statement_source(
        bytes.fromhex(
            "a1f7000051fb0700494e544547455207f7010051fb07004c4f474943414c"
        ),
        syms,
    ) == "PROTECTED QA AS INTEGER, QB AS LOGICAL"
    # PROTECTED qa[1], qb, qc
    assert L.statement_source(
        bytes.fromhex("a1f60000fcf80101fd1607f7010007f70200"), syms
    ) == "PROTECTED QA[1], QB, QC"
    # HIDDEN qa[1], qb, qc
    assert L.statement_source(
        bytes.fromhex("9ff60000fcf80101fd1607f7010007f70200"), syms
    ) == "HIDDEN QA[1], QB, QC"
    # PROTECTED qa(2, 3), qb[4], qc AS String
    assert L.statement_source(
        bytes.fromhex(
            "a1f60000fcf80102fd07fcf80103fd0307"
            "f60100fcf80104fd1607"
            "f7020051fb0600535452494e47"
        ),
        syms,
    ) == "PROTECTED QA(2, 3), QB[4], QC AS STRING"
    # PROTECTED qa[2] AS Integer
    assert L.statement_source(
        bytes.fromhex("a1f60000fcf80102fd1651fb0700494e5445474552"), syms
    ) == "PROTECTED QA[2] AS INTEGER"
    # PROTECTED m.qa, qb
    assert L.statement_source(
        bytes.fromhex("a1f50df7000007f70100"), syms
    ) == "PROTECTED m.QA, QB"
    # PROTECTED qa AS Custom OF mylib.vcx
    assert L.statement_source(
        bytes.fromhex("a1f7000051fb0600435553544f4dc3fb09006d796c69622e766378"),
        syms,
    ) == "PROTECTED QA AS CUSTOM OF mylib.vcx"
    # PROTECTED qa AS Custom OF (HOME() + "a.vcx")
    assert L.statement_source(
        bytes.fromhex(
            "a1f7000051fb0600435553544f4dc3fc43ea51d90500612e7663780603"
        ),
        syms,
    ) == 'PROTECTED QA AS CUSTOM OF (HOME() + "a.vcx")'
    # PROTECTED qa AS (bare mark)
    assert L.statement_source(
        bytes.fromhex("a1f7000051"), syms
    ) == "PROTECTED QA AS"
    # Negative controls: truncated AS, dangling comma, bad tail
    for hx in ("a1f700005100", "a1f7000007", "9ff7000007", "a1f70000c3"):
        with pytest.raises(L.Unsupported, match="statement lead 0x"):
            L.statement_source(bytes.fromhex(hx), syms)


def test_typed_of_expression_across_declarations():
    syms = ["QA", "QB", "QC", "LCLIB"]
    # LPARAMETERS qa AS Custom OF HOME() + "\ffc\a.vcx"
    assert L.statement_source(
        bytes.fromhex(
            "aff7000051fb0600435553544f4dc3fc43ea51d90a005c6666635c612e76637806"
        ),
        syms,
    ) == 'LPARAMETERS QA AS CUSTOM OF HOME() + "\\ffc\\a.vcx"'
    # LPARAMETERS qa AS Custom OF (HOME() + "a.vcx")
    assert L.statement_source(
        bytes.fromhex(
            "aff7000051fb0600435553544f4dc3fc43ea51d90500612e7663780603"
        ),
        syms,
    ) == 'LPARAMETERS QA AS CUSTOM OF (HOME() + "a.vcx")'
    # Multi-parameter with mid-list OF expression
    assert L.statement_source(
        bytes.fromhex(
            "aff7000051fb090043484152414354455207"
            "f7010051fb0600435553544f4dc3fc43ea51d90a005c6666635c612e76637806fd07"
            "f7020051fb0700494e5445474552"
        ),
        syms,
    ) == (
        'LPARAMETERS QA AS CHARACTER, QB AS CUSTOM OF HOME() + "\\ffc\\a.vcx",'
        " QC AS INTEGER"
    )
    # PUBLIC qa AS Custom OF HOME() + "\ffc\a.vcx"
    assert L.statement_source(
        bytes.fromhex(
            "37f7000051fb0600435553544f4dc3fc43ea51d90a005c6666635c612e76637806"
        ),
        syms,
    ) == 'PUBLIC QA AS CUSTOM OF HOME() + "\\ffc\\a.vcx"'
    # PARAMETERS qa AS Custom OF HOME() + "\ffc\a.vcx"
    assert L.statement_source(
        bytes.fromhex(
            "34f7000051fb0600435553544f4dc3fc43ea51d90a005c6666635c612e76637806"
        ),
        syms,
    ) == 'PARAMETERS QA AS CUSTOM OF HOME() + "\\ffc\\a.vcx"'
    # FOR EACH qa AS Custom OF HOME() + "\ffc\a.vcx" IN qb
    fe = L.dec_statement(
        bytes.fromhex(
            "b5f7000051fb0600435553544f4dc3fc43ea51d90a005c6666635c612e76637806"
            "fd16f70100f9052d00"
        ),
        syms,
    )
    assert fe.as_class == "CUSTOM"
    assert fe.of_lib == 'HOME() + "\\ffc\\a.vcx"'
    # Negative controls: unclosed OF fc without expression or bad trailing byte
    with pytest.raises(L.Unsupported, match="LPARAMETERS OF library unresolved"):
        L.statement_source(
            bytes.fromhex("aff7000051fb0600435553544f4dc3fc"), syms
        )
    with pytest.raises(L.Unsupported, match="FOR EACH OF library unresolved"):
        L.dec_statement(
            bytes.fromhex("b5f7000051fb0600435553544f4dc3fc"), syms
        )
