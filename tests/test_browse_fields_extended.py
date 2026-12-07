# ABOUTME: Authored VFP9 SP2 tests for extended BROWSE/EDIT FIELDS item heads and attributes:
# ABOUTME: alias.field, work-area A..J.field, calculated fields (= expr), and :W/:R/:V/:E/:F/:B.

import pytest

from foxlift import lifter as L


def _src(stream_hex: str, syms: list[str]) -> str:
    return L.statement_source(bytes.fromhex(stream_hex), list(syms))


# Independently authored BROWSE/EDIT FIELDS frames measured against native VFP9 SP2
# and round-trip verified for canonical bytecode equality.
MEASURED_CASES = [
    ("head_alias", "0911f40000f70100", ["TBL", "F1"],
     "BROWSE FIELDS TBL.F1"),
    ("head_wa_a", "0911f501f70000", ["F1"],
     "BROWSE FIELDS A.F1"),
    ("head_wa_b", "0911f502f70000", ["F1"],
     "BROWSE FIELDS B.F1"),
    ("head_wa_j", "0911f50af70000", ["F1"],
     "BROWSE FIELDS J.F1"),
    ("head_calc_add", "0911f7000010fcf70100f7020006", ["C1", "X1", "X2"],
     "BROWSE FIELDS C1 = X1 + X2"),
    ("head_calc_iif",
     "0911f7000010fc43f70100f8010011f20a00f70200f701000cf30300f8010036",
     ["C1", "A", "B"],
     "BROWSE FIELDS C1 = IIF(A > 0, B / A, 0)"),
    ("head_calc_alias", "0911f40000f7010010fcf70200f7030006",
     ["TBL", "C1", "X1", "X2"],
     "BROWSE FIELDS TBL.C1 = X1 + X2"),
    ("attr_r", "0911f70000c8", ["F1"],
     "BROWSE FIELDS F1 :R"),
    ("attr_w", "0911f70000bd10fc2d", ["F1"],
     "BROWSE FIELDS F1 :W = .F."),
    ("attr_w_expr", "0911f70000bd10fcf70100f8010011", ["F1", "X"],
     "BROWSE FIELDS F1 :W = X > 0"),
    ("attr_v", "0911f70000bc10fcf70100f8010011", ["F1", "X"],
     "BROWSE FIELDS F1 :V = X > 0"),
    ("attr_vf", "0911f70000bc10fcf70100f8010011fdc6", ["F1", "X"],
     "BROWSE FIELDS F1 :V = X > 0 :F"),
    ("attr_ve", "0911f70000bc10fcf70100f8010011fdbe10fcfb0300626164",
     ["F1", "X"],
     "BROWSE FIELDS F1 :V = X > 0 :E = 'bad'"),
    ("attr_vfe", "0911f70000bc10fcf70100f8010011fdc6be10fcfb0300626164",
     ["F1", "X"],
     "BROWSE FIELDS F1 :V = X > 0 :F :E = 'bad'"),
    ("attr_vef", "0911f70000bc10fcf70100f8010011fdbe10fcfb0300626164fdc6",
     ["F1", "X"],
     "BROWSE FIELDS F1 :V = X > 0 :E = 'bad' :F"),
    ("attr_b", "0911f70000c710fcf80101fd07fcf8020a", ["F1"],
     "BROWSE FIELDS F1 :B = 1, 10"),
    ("attr_bf", "0911f70000c710fcf80101fd07fcf8020afdc6", ["F1"],
     "BROWSE FIELDS F1 :B = 1, 10 :F"),
    ("alias_w", "0911f40000f70100bd10fc2d", ["TBL", "F1"],
     "BROWSE FIELDS TBL.F1 :W = .F."),
    ("alias_10_h_p_w_r",
     "0911f40000f70100c9f8010abf10fcfb02006864fdc210fcfb0300393939fdbd10fc2dfdc8",
     ["TBL", "F1"],
     "BROWSE FIELDS TBL.F1:10 :H = 'hd' :P = '999' :W = .F. :R"),
    ("wa_b_w_p", "0911f502f70000bd10fc2dfdc210fcfb0300393939", ["F1"],
     "BROWSE FIELDS B.F1 :W = .F. :P = '999'"),
    ("calc_w", "0911f7000010fcf70100f7020006fdbd10fc2d", ["C1", "X1", "X2"],
     "BROWSE FIELDS C1 = X1 + X2 :W = .F."),
    ("calc_w_p",
     "0911f7000010fcf70100f7020006fdbd10fc2dfdc210fcfb0a00407a203939392e393939",
     ["C1", "X1", "X2"],
     "BROWSE FIELDS C1 = X1 + X2 :W = .F. :P = '@z 999.999'"),
    ("calc_p_w",
     "0911f7000010fcf70100f7020006fdc210fcfb0a00407a203939392e393939fdbd10fc2d",
     ["C1", "X1", "X2"],
     "BROWSE FIELDS C1 = X1 + X2 :P = '@z 999.999' :W = .F."),
    ("calc_h_10_r",
     "0911f7000010fcf70100f7020006fdbf10fcfb0300686472fdc9f8010ac8",
     ["C1", "X1", "X2"],
     "BROWSE FIELDS C1 = X1 + X2 :H = 'hdr':10 :R"),
    ("calc_vfe_b",
     "0911f70000bc10fc43f60100fdc6be10fcfb02006e6ffdc710fcf80100fd07fcf80109"
     "fdbd10fc61fdc8c9f8010cbf10fcfb010048fdc210fcfb02003939",
     ["F1", "CHK"],
     "BROWSE FIELDS F1 :V = CHK() :F :E = 'no' :B = 0, 9 :W = .T. :R:12 :H = 'H' :P = '99'"),
    ("calc_b_v_order",
     "0911f70000c710fcf80100fd07fcf80109fdc6bc10fc43f60100fdbe10fcfb02006e6f",
     ["F1", "CHK"],
     "BROWSE FIELDS F1 :B = 0, 9 :F :V = CHK() :E = 'no'"),
    ("dup_f_on_vb",
     "0911f70000bc10fc61fdc6c710fcf80101fd07fcf80102fdc6",
     ["F1"],
     "BROWSE FIELDS F1 :V = .T. :F :B = 1, 2 :F"),
    ("multi_key_inwin",
     "0911f7000010fcf70100f7020006fdbd10fc2dfd07f40300f70400bd10fc2dfd07"
     "f502f70500c210fcfb02003939fd17fcf70600fb0200303106fd16f70700",
     ["C1", "X1", "X2", "TBL", "F1", "F2", "K1", "W1"],
     "BROWSE FIELDS C1 = X1 + X2 :W = .F., TBL.F1 :W = .F., B.F2 :P = '99'"
     " KEY K1 + '01' IN WINDOW W1"),
    ("multi_key2",
     "0911f70000bd10fc2dfd07f502f7010017fcf70200fd07fcf70300fd16f70400",
     ["F1", "F2", "K1", "K2", "W1"],
     "BROWSE FIELDS F1 :W = .F., B.F2 KEY K1, K2 IN WINDOW W1"),
    ("edit_calc_wa",
     "1911f7000010fcf70100f7020006fdbd10fc2dfd07f502f70300c817fcf70400fd16f70500",
     ["C1", "X1", "X2", "F2", "K1", "W1"],
     "EDIT FIELDS C1 = X1 + X2 :W = .F., B.F2 :R KEY K1 IN WINDOW W1"),
    ("when_nolink", "0911f70000bd10fc2dfdbd", ["F1"],
     "BROWSE FIELDS F1 :W = .F. NOLINK"),
    ("calc_width_first", "0911f7000010fcf70100f8010106fdc9f8010a", ["C1", "X1"],
     "BROWSE FIELDS C1 = X1 + 1 :10"),
    ("calc_width_after_r", "0911f70000c8c9f8010c", ["F1"],
     "BROWSE FIELDS F1 :R:12"),
    ("wa_all_attrs_nolink",
     "0911f501f7000007f50af7010007f40200f70300c9f8010abd10fc2dfdbf10fcfb010068"
     "fdc210fcfb02003939fdc8bc10fc61fdc6be10fcfb010065fdc710fcf80101fd07fcf80109"
     "fd17fcf70400fd07fcf70500fd16f70600bd",
     ["F1", "F2", "TBL", "F3", "K1", "K2", "W1"],
     "BROWSE FIELDS A.F1, J.F2, TBL.F3:10 :W = .F. :H = 'h' :P = '99' :R"
     " :V = .T. :F :E = 'e' :B = 1, 9 KEY K1, K2 IN WINDOW W1 NOLINK"),
    ("edit_all_attrs",
     "1911f7000010fcf70100f7020006fdbd10fc2dfdc210fcfb0300393939fd07f40300f70400"
     "bf10fcfb02006864fdc807f502f70500c710fcf80100fd07fcf80105fdc617fcf70600fd16f70700",
     ["C1", "A", "B", "TBL", "F1", "F2", "K1", "W1"],
     "EDIT FIELDS C1 = A + B :W = .F. :P = '999', TBL.F1 :H = 'hd' :R,"
     " B.F2 :B = 0, 5 :F KEY K1 IN WINDOW W1"),
]


@pytest.mark.parametrize("label,stream_hex,syms,expected", MEASURED_CASES,
                         ids=[c[0] for c in MEASURED_CASES])
def test_extended_browse_and_edit_fields(label, stream_hex, syms, expected):
    assert _src(stream_hex, syms) == expected


def test_bare_nolink_after_fields_not_confused_with_when():
    # Statement-level NOLINK (0xBD without 0x10) still lifts as NOLINK
    assert _src("0911f70000bd", ["F1"]) == "BROWSE FIELDS F1 NOLINK"
    assert _src("0911f70000c210fcfb0300393939fdbd", ["F1"]) == \
        "BROWSE FIELDS F1 :P = '999' NOLINK"


@pytest.mark.parametrize("stream_hex,syms,match", [
    # Work-area out of A..J (0x00, 0x0b, 0x0d = m.) refused
    ("0911f500f70000", ["F1"], "BROWSE FIELDS name form"),
    ("0911f50bf70000", ["F1"], "BROWSE FIELDS name form"),
    ("0911f50df70000", ["F1"], "BROWSE FIELDS name form"),
    # Alias hop not followed by SYM refused
    ("0911f40000f40100f70200", ["A", "B", "C"], "BROWSE FIELDS name form"),
    # Calculated field '=' missing fc or truncated
    ("0911f7000010", ["C1"], "BROWSE FIELDS calculated expression unresolved"),
    ("0911f7000010fc", ["C1"], "BROWSE FIELDS calculated expression unresolved"),
    # Truncated/malformed :W, :V, :E, :B attributes
    ("0911f70000bd10", ["F1"], "BROWSE FIELDS when unresolved"),
    ("0911f70000bd10fc", ["F1"], "BROWSE FIELDS when unresolved"),
    ("0911f70000bc10", ["F1"], "BROWSE FIELDS valid unresolved"),
    ("0911f70000be10", ["F1"], "BROWSE FIELDS error unresolved"),
    ("0911f70000c710", ["F1"], "BROWSE FIELDS bounds unresolved"),
    ("0911f70000c710fcf80101fd", ["F1"], "BROWSE FIELDS bounds unresolved"),
    ("0911f70000c710fcf80101fd07", ["F1"], "BROWSE FIELDS bounds unresolved"),
    # Bare :V / :E / :B / :P bytes without 0x10 refused as unmeasured clause
    ("0911f70000bc", ["F1"], "BROWSE clause 0xbc unmeasured"),
    ("0911f70000be", ["F1"], "BROWSE clause 0xbe unmeasured"),
    ("0911f70000c7", ["F1"], "BROWSE clause 0xc7 unmeasured"),
    ("0911f70000c2", ["F1"], "BROWSE clause 0xc2 unmeasured"),
    # Historical repeated :n / :P / :H still refused even on alias/calc items
    ("0911f40000f70100c9f8010ac9f80114", ["TBL", "F1"],
     "BROWSE FIELDS attribute sequence unmeasured"),
    ("0911f502f70000bf10fcfb010061fdbf10fcfb010062", ["F1"],
     "BROWSE FIELDS attribute sequence unmeasured"),
])
def test_extended_browse_fields_refusals(stream_hex, syms, match):
    with pytest.raises(L.Unsupported, match=match):
        _src(stream_hex, syms)
