# ABOUTME: Round-354 authored VFP9 SP2 regressions for comma-separated HIDE/SHOW/ACTIVATE WINDOW lists
# ABOUTME: and general reduced-rational decimal-division float fold synthesis (positive, negative, unmarked, limits, guards).
from __future__ import annotations

import math
import struct
import sys

import pytest

from foxlift import container, fold_preimages as FP, lifter


def _section(stmts_hex: list[str], syms: list[str]) -> container.Section:
    stmts = []
    for h in stmts_hex:
        b = bytes.fromhex(h)
        stmts.append(container.Statement(0, len(b) + 2, b))
    return container.Section(
        offset=0,
        declared=0,
        framing="short",
        statements=stmts,
        symbols=list(syms),
        symbols_parsed=True,
        codec="cp1252",
    )


def _lift(stmt_hex: str, syms: list[str]) -> str:
    lines = lifter.lift_section(_section([stmt_hex], syms))
    assert len(lines) == 1
    return lines[0]


def _lift_fa(width: int, decimals: int, value: float, marked: bool = True) -> str:
    tail = b"\xcc" if marked else b""
    frame = (
        b"\x54\xf7\x00\x00\x10\xfc\xfa"
        + bytes([width, decimals])
        + struct.pack("<d", float(value))
        + tail
    )
    return _lift(frame.hex(), ["X"])


# ---------------------------------------------------------------------------
# 1. Comma-separated HIDE / SHOW / ACTIVATE WINDOW lists (VFP9 SP2 certified)
# ---------------------------------------------------------------------------

def test_hide_window_comma_lists():
    assert _lift("872cf7000007f70100", ["W1", "W2"]) == "HIDE WINDOW W1, W2"
    assert _lift("872cf7000007f7010007f70200", ["W1", "W2", "W3"]) == (
        "HIDE WINDOW W1, W2, W3"
    )
    assert _lift(
        "872cd9050057696e204107d9050057696e2042", []
    ) == 'HIDE WINDOW "Win A", "Win B"'
    assert _lift(
        "872cfb050057696e204107fb050057696e2042", []
    ) == "HIDE WINDOW 'Win A', 'Win B'"
    assert _lift(
        "872cfcf7000003fd07fcf7010003", ["LCW1", "LCW2"]
    ) == "HIDE WINDOW (LCW1), (LCW2)"
    assert _lift(
        "872cf7000007d9050057696e204207fcf7010003", ["W1", "LCW3"]
    ) == 'HIDE WINDOW W1, "Win B", (LCW3)'
    assert _lift(
        "872c16f70100f7000007d9050057696e2042", ["W1", "WPARENT"]
    ) == 'HIDE WINDOW W1, "Win B" IN WINDOW WPARENT'
    assert _lift(
        "872c16d90800506172656e742041f7000007f70100", ["W1", "W2"]
    ) == 'HIDE WINDOW W1, W2 IN WINDOW "Parent A"'
    assert _lift(
        "872c16fcf7020003fdfcf7000003fd07f70100", ["LCW1", "W2", "LCPARENT"]
    ) == "HIDE WINDOW (LCW1), W2 IN WINDOW (LCPARENT)"
    assert _lift("872c36f7000007f70100", ["W1", "W2"]) == "HIDE WINDOW W1, W2 BOTTOM"
    assert _lift("872c25f7000007f70100", ["W1", "W2"]) == "HIDE WINDOW W1, W2 SAVE"


def test_show_window_comma_lists():
    assert _lift("802cf7000007f70100", ["W1", "W2"]) == "SHOW WINDOW W1, W2"
    assert _lift(
        "802cd9050057696e204107d9050057696e2042", []
    ) == 'SHOW WINDOW "Win A", "Win B"'
    assert _lift(
        "802cf7000007d9050057696e204207fcf7010003", ["W1", "LCW3"]
    ) == 'SHOW WINDOW W1, "Win B", (LCW3)'
    assert _lift("802c29f7000007f70100", ["W1", "W2"]) == "SHOW WINDOW W1, W2 TOP"
    assert _lift("802c36f7000007f70100", ["W1", "W2"]) == "SHOW WINDOW W1, W2 BOTTOM"
    assert _lift("802ccff7000007f70100", ["W1", "W2"]) == "SHOW WINDOW W1, W2 SAME"
    assert _lift("802cc4f7000007f70100", ["W1", "W2"]) == "SHOW WINDOW W1, W2 REFRESH"
    assert _lift(
        "802c2916f70200f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "SHOW WINDOW W1, W2 IN WINDOW WPARENT TOP"
    assert _lift(
        "802c16f70200c4f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "SHOW WINDOW W1, W2 IN WINDOW WPARENT REFRESH"


def test_activate_window_comma_lists():
    assert _lift("742cf7000007f70100", ["W1", "W2"]) == "ACTIVATE WINDOW W1, W2"
    assert _lift("742cf7000007f7010007f70200", ["W1", "W2", "W3"]) == (
        "ACTIVATE WINDOW W1, W2, W3"
    )
    assert _lift(
        "742cd9050057696e204107d9050057696e2042", []
    ) == 'ACTIVATE WINDOW "Win A", "Win B"'
    assert _lift(
        "742cfcf7000003fd07fcf7010003", ["LCW1", "LCW2"]
    ) == "ACTIVATE WINDOW (LCW1), (LCW2)"
    assert _lift(
        "742cf7000007d9050057696e204207fcf7010003", ["W1", "LCW3"]
    ) == 'ACTIVATE WINDOW W1, "Win B", (LCW3)'
    assert _lift("742ccff7000007f70100", ["W1", "W2"]) == "ACTIVATE WINDOW W1, W2 SAME"
    assert _lift("742ccef7000007f70100", ["W1", "W2"]) == "ACTIVATE WINDOW W1, W2 NOSHOW"
    assert _lift("742c29f7000007f70100", ["W1", "W2"]) == "ACTIVATE WINDOW W1, W2 TOP"
    assert _lift("742c36f7000007f70100", ["W1", "W2"]) == "ACTIVATE WINDOW W1, W2 BOTTOM"
    assert _lift(
        "742cce16f70200f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "ACTIVATE WINDOW W1, W2 IN WINDOW WPARENT NOSHOW"
    assert _lift(
        "742ccf16f70200f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "ACTIVATE WINDOW W1, W2 IN WINDOW WPARENT SAME"
    assert _lift(
        "742c2916f70200f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "ACTIVATE WINDOW W1, W2 IN WINDOW WPARENT TOP"
    assert _lift(
        "742c3616f70200f7000007f70100", ["W1", "W2", "WPARENT"]
    ) == "ACTIVATE WINDOW W1, W2 IN WINDOW WPARENT BOTTOM"


def test_window_list_negative_controls():
    # Trailing comma (0x07) with missing operand stays refused on all three leads.
    for hx in ("872cf7000007", "802cf7000007", "742cf7000007"):
        with pytest.raises(lifter.Unsupported):
            _lift(hx, ["W1"])
    # Empty slot / double comma stays refused.
    for hx in ("872cf700000707f70100", "802cf700000707f70100", "742cf700000707f70100"):
        with pytest.raises(lifter.Unsupported):
            _lift(hx, ["W1", "W2"])
    # Unclosed fc-group immediately followed by 0x07 (missing fd) stays refused.
    for hx in ("872cfcf7000007f70100", "802cfcf7000007f70100", "742cfcf7000007f70100"):
        with pytest.raises(lifter.Unsupported):
            _lift(hx, ["LCW1", "W2"])
    # ALL followed by comma list is invalid in VFP9 and stays refused.
    for hx in ("872c0307f70000", "802c0307f70000", "742c0307f70000"):
        with pytest.raises(lifter.Unsupported):
            _lift(hx, ["W1"])
    # Trailing garbage byte after valid list stays refused.
    for hx in ("872cf7000007f7010099", "802cf7000007f7010099", "742cf7000007f7010099"):
        with pytest.raises(lifter.Unsupported):
            _lift(hx, ["W1", "W2"])


# ---------------------------------------------------------------------------
# 2. General reduced-rational decimal-division float synthesis (VFP9 SP2)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "width, decimals, marked, value, expected",
    [
        # Positive marked decimal-numerator divisions across scales 1..6 & leading zeros.
        # Where prior integer-numerator rational synthesis (`.00`/`.000`) matches first,
        # native VFP9 SP2 confirms identical fa <w> <d> <double> [cc] bytes for both forms.
        (6, 3, True, 12.345 / 4, "12.345/4"),
        (6, 3, True, 12.345 / 8, "12.345/8"),
        (6, 3, True, 12.345 / 7, "12.345/7"),
        (8, 3, True, 2083.333 / 2, "2083.333/2"),
        (5, 2, True, 1.85 / 2, "37.00/40"),
        (6, 2, True, 1.85 / 2, "037.00/40"),
        (4, 2, True, 0.50 / 3, "1.00/6"),
        (5, 2, True, 0.50 / 3, "01.00/6"),
        (4, 2, True, 1.44 / 10000, "9.00/62500"),
        (4, 2, True, 1.44 / 100000, "0.09/6250"),
        (5, 1, True, 100.0 / 3, "100.0/3"),
        (6, 1, True, 100.0 / 3, "0100.0/3"),
        (8, 4, True, 100.0000 / 7, "100.0000/7"),
        (8, 6, True, 0.000001 / 2, "0.000001/2"),
        (5, 3, True, 0.001 / 2, "1.000/2000"),
        (5, 3, True, 0.001 / 1000, "0.001/1000"),
        (7, 5, True, 3.14159 / 2, "3.14159/2"),
        (8, 2, True, 1.25 / 3, "00005.00/12"),
        (8, 2, True, 0.25 / 3, "00001.00/12"),
        # Negative marked decimal-numerator divisions
        (5, 2, True, -1.85 / 2, "-1.85/2"),
        (6, 2, True, -1.85 / 2, "-37.00/40"),
        (9, 3, True, -2083.333 / 2, "-2083.333/2"),
        (5, 2, True, -0.50 / 3, "-1.00/6"),
        # Negative unmarked decimal-numerator divisions `-(N/Q)`
        (5, 2, False, -1.85 / 2, "-(1.85/2)"),
        (6, 2, False, -1.85 / 2, "-(37.00/40)"),
        (9, 3, False, -2083.333 / 2, "-(2083.333/2)"),
        (5, 2, False, -0.50 / 3, "-(1.00/6)"),
    ],
)
def test_decimal_division_synthesis_positive_and_negative(
    width: int, decimals: int, marked: bool, value: float, expected: str
):
    got = FP.synthesize_float(width, decimals, marked, value)
    assert got == expected
    assert _lift_fa(width, decimals, value, marked) == f"X = {expected}"


def test_decimal_division_negative_guards_limits_and_historical_controls():
    # Width too narrow for the numerator decimal token (+ sign when negative).
    assert FP.synthesize_float(3, 2, True, 1.85 / 2) is None
    assert FP.synthesize_float(4, 2, True, -1.85 / 2) is None
    assert FP.synthesize_float(4, 2, False, -1.85 / 2) is None
    assert FP.synthesize_float(7, 3, True, 2083.333 / 2) is None
    assert FP.synthesize_float(8, 3, True, -2083.333 / 2) is None
    # Positive unmarked rational is never valid (`N/Q` always sets 0xCC).
    assert FP.synthesize_float(6, 3, False, 12.345 / 4) is None
    assert FP.synthesize_float(8, 3, False, 2083.333 / 2) is None
    # Irrational / non-exact-bit / out-of-denominator-bound values refuse cleanly.
    assert FP.synthesize_float(8, 3, True, math.pi) is None
    assert FP.synthesize_float(8, 3, True, math.sqrt(2)) is None
    assert FP.synthesize_float(8, 3, True, math.nextafter(2083.333 / 2, 0.0)) is None
    assert FP.synthesize_float(8, 2, True, 1.25 / 100003) is None
    # VFP9 decimal-parser drift guard: 5.94 parses 1 ULP off strtod in VFP9,
    # so a rational whose numerator token is 5.94 must refuse rather than drift.
    vfp_594 = 5.0 + 94.0 / 100.0
    assert FP.synthesize_float(4, 2, True, vfp_594 / 7.0) is None
    assert FP.synthesize_float(4, 2, True, float("5.94") / 7.0) is None
    # Extreme finite, subnormal, zero, and non-finite inputs refuse without OverflowError.
    for val in (
        0.0, -0.0, 1e308, -1e308, 1e307, -1e307, 1e-308, -1e-308,
        sys.float_info.max, -sys.float_info.max,
        float("inf"), float("-inf"), float("nan"),
    ):
        assert FP.synthesize_float(20, 6, True, val) is None
        assert FP.synthesize_float(20, 6, False, val) is None
    # Out-of-range widths / decimals refuse cleanly.
    assert FP.synthesize_float(21, 3, True, 2083.333 / 2) is None
    assert FP.synthesize_float(18, 13, True, 0.5 / 3) is None
    # Historical TABLE entries and r348 ULP synthesis remain completely unchanged.
    assert FP.for_float(4, 2, True, 0.925) == "1.85/2"
    assert FP.for_float(5, 2, True, 1.44 / 508) == "01.44/508"
    assert FP.for_float(6, 2, True, 139.93 / 140) == "139.93/140"
    assert FP.for_float(9, 3, True, 7916.1669999999995) == "2010.167+5906"
    assert _lift_fa(9, 1, 0.7000000000000001, True) == "X = 000000.8-0.1"
    assert _lift_fa(9, 1, -0.7000000000000001, True) == "X = -00000.8+0.1"


@pytest.mark.parametrize(
    "width, decimals, marked, value, expected",
    [
        # Authored VFP9 SP2 integer-over-decimal divisions A / B.dddd:
        # w = max(len(A), len(str(int(mag)))) + d + 1 (+1 if neg).
        # Cases where prior decimal-numerator synthesis does not fit need_len
        # fall through cleanly to _synthesize_int_over_decimal_div.
        (8, 4, True, 1 / 0.0035 / 3, "100/1.0500"),
        (8, 4, True, 1 / 0.0105, "001/0.0105"),
        (7, 4, True, 1 / 0.0105, "16/0.1680"),
        (9, 4, True, -100 / 1.0500, "-100/1.0500"),
        (9, 4, False, -100 / 1.0500, "-(100/1.0500)"),
        (8, 4, True, -100 / 1.0500, "-10/0.1050"),
        (8, 4, False, -100 / 1.0500, "-(10/0.1050)"),
        (5, 1, True, 229 / 25.4, "229/25.4"),
        (5, 3, True, 1 / 123.456, "1/123.456"),
        (3, 1, True, 1 / 1.5, "2.0/3"),
        (4, 1, True, 1 / 1.5, "02.0/3"),
    ],
)
def test_int_over_decimal_division_synthesis(
    width: int, decimals: int, marked: bool, value: float, expected: str
):
    got = FP.synthesize_float(width, decimals, marked, value)
    assert got == expected
    assert _lift_fa(width, decimals, value, marked) == f"X = {expected}"


def test_int_over_decimal_division_negative_guards():
    # Direct exact decimal literal or exact integer must not be rewritten to A / B.dddd.
    assert FP.synthesize_float(6, 3, True, 0.168) is None
    assert FP.synthesize_float(10, 4, True, 10000.0) is None
    # Width too narrow for integer part of quotient (95 -> 2 digits) + decimals (4) + dot (+ sign).
    assert FP.synthesize_float(6, 4, True, 1 / 0.0035 / 3) is None
    assert FP.synthesize_float(7, 4, True, -100 / 1.0500) is None
    assert FP.synthesize_float(7, 4, False, -100 / 1.0500) is None
    # Positive unmarked rational stays refused.
    assert FP.synthesize_float(8, 4, False, 1 / 0.0035 / 3) is None
    # Non-finite / irrational / zero inputs stay refused cleanly.
    assert FP.synthesize_float(8, 4, True, math.pi) is None
    assert FP.synthesize_float(8, 4, True, 0.0) is None
    assert FP.synthesize_float(8, 4, True, float("nan")) is None


def test_r355_decimal_over_decimal_division():
    # Oracle: `x = 1.155/1.21` compiles to fa 07 05 <21/22> cc, and
    # `x = 1.05/1.1` to fa 05 03 <one ulp below> cc.
    assert FP.synthesize_float(7, 5, True, 21 / 22) == "1.155/1.21"
    assert FP.synthesize_float(5, 3, True, 1.05 / 1.1) == "1.05/1.1"
    assert _lift_fa(7, 5, 21 / 22, True) == "X = 1.155/1.21"
