# ABOUTME: Clean-room regressions for SET KEYCOMP, APPEND MEMO alias.field, DO WITH sysvar,
# ABOUTME: DEFINE WINDOW STYLE/RGB/e7 coords, @ e7 coords/COLOR SCHEME pair, and bracket strings with '['.
"""Authored oracle-verified bytecode regressions for legacy Convert-tool syntax.

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified canonically equal on round-trip recompilation (37/37 + 13/13 equal).
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


def test_set_keycomp_modes_and_negatives():
    assert L.statement_source(bytes.fromhex("4768282c"), []) == "SET KEYCOMP TO WINDOWS"
    assert L.statement_source(bytes.fromhex("476828be"), []) == "SET KEYCOMP TO DOS"
    assert L.statement_source(bytes.fromhex("476828bf"), []) == "SET KEYCOMP TO MAC"
    for bad in ("476828", "47682899", "4768282c01"):
        with pytest.raises(L.Unsupported, match="SET variant outside forced subset"):
            L.statement_source(bytes.fromhex(bad), [])


def test_append_memo_qualified_fields_and_negatives():
    syms = ["XA", "XF", "XFN"]
    assert L.statement_source(
        bytes.fromhex("061bf40000f7010015fb0a006d7966696c652e747874"), syms
    ) == "APPEND MEMO XA.XF FROM myfile.txt"
    assert L.statement_source(
        bytes.fromhex("061bf40000f7010015fb0a006d7966696c652e747874c5"), syms
    ) == "APPEND MEMO XA.XF FROM myfile.txt OVERWRITE"
    assert L.statement_source(
        bytes.fromhex("061bf40000f7010015fcf50df7020003fdc5"), syms
    ) == "APPEND MEMO XA.XF FROM (m.XFN) OVERWRITE"
    assert L.statement_source(
        bytes.fromhex("061bf501f7010015fb0a006d7966696c652e747874"), syms
    ) == "APPEND MEMO A.XF FROM myfile.txt"
    for bad in ("061bf40000", "061bf50df7010015fb010061", "061bf50bf7010015fb010061"):
        with pytest.raises(L.Unsupported, match="APPEND MEMO field form"):
            L.statement_source(bytes.fromhex(bad), syms)


def test_do_with_sysvar_and_negatives():
    syms = ["XPROC", "X1", "X2"]
    assert L.statement_source(
        bytes.fromhex("18f70000d1ed33"), syms
    ) == "DO XPROC WITH _MAC"
    assert L.statement_source(
        bytes.fromhex("18f70000d1f7010007f50df7020007ed3307ed35"), syms
    ) == "DO XPROC WITH X1, m.X2, _MAC, _WINDOWS"
    assert L.statement_source(
        bytes.fromhex("1814fb04007866726dd1ed3307f50df70100"), syms
    ) == "DO FORM xfrm WITH _MAC, m.X1"
    with pytest.raises(L.Unsupported, match="DO WITH argument unwrapped"):
        L.statement_source(bytes.fromhex("18f70000d1edff"), syms)


def test_define_window_e7_style_rgb_and_negatives():
    syms = ["XW1", "XW", "XF", "XS", "XST"]
    assert L.statement_source(
        bytes.fromhex("732cf7000005e70000000007e700000000d3e70080050007e700402800"),
        syms,
    ) == "DEFINE WINDOW XW1 AT 0.0, 0.0 SIZE 5.5, 40.25"
    assert L.statement_source(
        bytes.fromhex("732cf7000015e70080010007e70040020028e700c00a0007e700801400"),
        syms,
    ) == "DEFINE WINDOW XW1 FROM 1.5, 2.25 TO 10.75, 20.5"
    assert L.statement_source(
        bytes.fromhex(
            "732cf7000005fcf80100fd07fcf80100fdd3e73313050007fcf50df70100fd"
            "40fcf50df70200fd07fcf50df70300fd41fcf50df70400fd"
            "0d42fcf80100fd07fcf80100fd07fcf80100fd"
            "07fcf803c0fd07fcf803c0fd07fcf803c0fd"
            "bfc327fcd905005469746c65fdbdd4"
        ),
        syms,
    ) == (
        'DEFINE WINDOW XW1 AT 0, 0 SIZE 5.075, m.XW '
        'FONT m.XF, m.XS STYLE m.XST TITLE "Title" '
        "COLOR RGB(0, 0, 0, 192, 192, 192) FLOAT NOCLOSE MINIMIZE SYSTEM"
    )
    assert L.statement_source(
        bytes.fromhex(
            "732cf7000005fcf80100fd07fcf80100fdd3fcf8020afd07fcf80214fd"
            "0d42070707fcf803c0fd07fcf803c0fd07fcf803c0"
        ),
        syms,
    ) == "DEFINE WINDOW XW1 AT 0, 0 SIZE 10, 20 COLOR RGB(, , , 192, 192, 192)"
    # Negative controls: 2-arg RGB, duplicate STYLE
    with pytest.raises(L.Unsupported, match="DEFINE WINDOW clause 0x0d unmeasured"):
        L.statement_source(
            bytes.fromhex(
                "732cf7000005fcf80100fd07fcf80100fdd3fcf8020afd07fcf80214fd"
                "0d42fcf80100fd07fcf80100"
            ),
            syms,
        )
    with pytest.raises(L.Unsupported, match="duplicate DEFINE WINDOW clause"):
        L.statement_source(
            bytes.fromhex(
                "732cf7000005fcf80100fd07fcf80100fdd3fcf8020afd07fcf80214fd"
                "41fcfb010042fd41fcfb01004e"
            ),
            syms,
        )


def test_at_e7_coords_color_scheme_pair_and_bracket_str():
    syms = ["XC", "XP"]
    assert L.statement_source(
        bytes.fromhex("04e70000010007e700800200c4fcd902004869"), []
    ) == '@ 1.0, 2.5 SAY "Hi"'
    assert L.statement_source(
        bytes.fromhex("04e749ec000007e799995d00c4fcd9010078"), []
    ) == '@ 0.923, 93.6 SAY "x"'
    assert L.statement_source(
        bytes.fromhex("04e70080000007e70080010028e70080050007e700800a00"), []
    ) == "@ 0.5, 1.5 TO 5.5, 10.5"
    assert L.statement_source(
        bytes.fromhex(
            "04fcf80108fd07fcf8021dfd0d4efcf80105fd07fcf80106fd"
            "c1f50df70000d3fcf80103fd07fcf80218fdc2fcf50df70100"
        ),
        syms,
    ) == "@ 8, 29 GET m.XC SIZE 3, 24 PICTURE m.XP COLOR SCHEME 5, 6"
    # Bracket string containing '[' (only ']' closes bracket delimiters in VFP)
    assert L.statement_source(
        bytes.fromhex("54f7000010fcfb030022275b"), ["X"]
    ) == "X = [\"'[]"
    assert L.statement_source(
        bytes.fromhex("54f7000010fcfb0300225b27"), ["X"]
    ) == "X = [\"[']"


def test_read_clause_symbol_order_recovery():
    from foxlift import container as C

    # Oracle-verified canonical wire streams for READ clauses in reversed vs forward
    # symbol interning order (6/6 round-trip identical on VFP9 SP2).
    def _lift_single(stream_hex: str, syms: list[str]) -> str:
        raw = bytes.fromhex(stream_hex)
        stmt = C.Statement(offset=0, declared=len(raw) + 2, stream=raw)
        sec = C.Section(offset=0, declared=len(raw) + 4, framing="u16", statements=[stmt], symbols=syms)
        return L.lift_section(sec)[0]

    # DEACTIVATE (sym 1) authored before SHOW (sym 2); wire places SHOW (0xca) before DEACTIVATE (0xc0).
    assert _lift_single(
        "392afc43f60000fd25becafc43f60200fdc0fc43f60100fdd0",
        ["V1", "D1", "S1"],
    ) == "READ VALID V1() SAVE CYCLE DEACTIVATE D1() SHOW S1() MODAL"

    # Forward order stays SHOW before DEACTIVATE.
    assert _lift_single(
        "392afc43f60000fd25becafc43f60100fdc0fc43f60200fdd0",
        ["V1", "S1", "D1"],
    ) == "READ VALID V1() SAVE CYCLE SHOW S1() DEACTIVATE D1() MODAL"

    # Full 9-clause reversed order (WITH, COLOR SCHEME, TIMEOUT, OBJECT, SHOW, DEACTIVATE, ACTIVATE, WHEN, VALID).
    assert _lift_single(
        "392afc43f60900fd0d4efc43f60200fd25cefc43f60300fdbe2efc43f60400fd"
        "cafc43f60500fdbcfc43f60700fdc0fc43f60600fdd2fc43f60800fdd0d1f7000007f70100",
        ["W2", "W1", "F8", "F7", "F6", "F5", "F4", "F3", "F2", "F1"],
    ) == (
        "READ WITH W2, W1 COLOR SCHEME F8() SAVE TIMEOUT F7() CYCLE OBJECT F6() "
        "SHOW F5() DEACTIVATE F4() ACTIVATE F3() WHEN F2() MODAL VALID F1()"
    )

    # Shared newly-introduced argument symbol across clauses still preserves source order.
    assert _lift_single(
        "392afc43f70100f60300fdcafc43f70100f60200fdc0fc43f70100f60000",
        ["D1", "A1", "S1", "V1"],
    ) == "READ DEACTIVATE D1(A1) SHOW S1(A1) VALID V1(A1)"
