# ABOUTME: Tests Round 342 general algebraic preimage synthesis for marked fa <w> 00 <double> cc folds.
# ABOUTME: Verifies rational N/D, power-offset B^E+/-K, power-mul, precedence wrapping, and negative guards.

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from foxlift import fold_preimages as FP  # noqa: E402
from foxlift import lifter as L  # noqa: E402


def _lift_fa(width: int, decimals: int, value: float, marked: bool = True) -> str:
    stream = (
        bytes.fromhex("54f7000010fc")
        + bytes([0xFA, width, decimals])
        + struct.pack("<d", value)
        + (b"\xcc" if marked else b"")
    )
    return L.statement_source(stream, ["X"])


def test_authored_population_div_fold_residuals_recover():
    # Previously the 3 remaining frames_differ rows in the 1,917 authored population:
    # fd_div / fm_51_div (fa 02 00 5.1 cc) and fm_143_div (fa 04 00 143.25 cc).
    assert _lift_fa(2, 0, 5.1, True) == "X = 51/10"
    assert _lift_fa(4, 0, 143.25, True) == "X = 0573/4"


def test_general_rational_folds_positive_negative_and_padded():
    assert _lift_fa(1, 0, 1 / 3, True) == "X = 1/3"
    assert _lift_fa(1, 0, 2 / 3, True) == "X = 2/3"
    assert _lift_fa(3, 0, 1.05, True) == "X = 021/20"
    assert _lift_fa(2, 0, 0.7, True) == "X = 07/10"
    assert _lift_fa(2, 0, 6 / 31, True) == "X = 06/31"
    assert _lift_fa(3, 0, 100 / 3, True) == "X = 100/3"
    assert _lift_fa(3, 0, 200 / 3, True) == "X = 200/3"
    assert _lift_fa(2, 0, -1 / 7, True) == "X = -1/7"
    assert _lift_fa(3, 0, -1 / 7, True) == "X = -01/7"


def test_general_power_offset_and_power_mul_folds():
    # Width 11 near a power chooses shortest B^E+/-K
    assert _lift_fa(11, 0, 32766.0, True) == "X = 8^5-2"
    assert _lift_fa(11, 0, 65543.0, True) == "X = 4^8+7"
    # Width 11 far from small powers uses universal N^1+0 / (N)^1+0
    assert _lift_fa(11, 0, 123456789.0, True) == "X = 123456789^1+0"
    assert _lift_fa(11, 0, -123456.0, True) == "X = (-123456)^1+0"
    # Width 12..20 uses 0..1*N^1 / 0..1*(N)^1
    assert _lift_fa(12, 0, 99.0, True) == "X = 1*99^1"
    assert _lift_fa(13, 0, 99.0, True) == "X = 01*99^1"
    assert _lift_fa(14, 0, -99.0, True) == "X = 001*(-99)^1"
    # Unmarked negative non-integral rational fold `-(N/D)`
    assert _lift_fa(2, 0, -1 / 3, False) == "X = -(1/3)"
    assert _lift_fa(3, 0, -1 / 3, False) == "X = -(01/3)"


def test_synthesised_precedence_wraps_inside_expressions():
    third = L.Flt(repr(1 / 3), 1, 0, marked=True)
    assert L._own_prec(third) == 6
    assert L._emit(L.Bin("*", L.Sym("A"), third)) == "A * (1/3)"
    assert L._emit(L.Neg(third)) == "-(1/3)"
    assert L._emit(L.Bin("^", third, L.Num("2", 1))) == "(1/3) ^ 2"

    pow_off = L.Flt("32766.0", 11, 0, marked=True)
    assert L._own_prec(pow_off) == 5
    assert L._emit(L.Bin("-", L.Sym("A"), pow_off)) == "A - (8^5-2)"
    assert L._emit(L.Bin("*", L.Sym("A"), pow_off)) == "A * (8^5-2)"


def test_negative_guards_and_table_priority():
    # Static Round-81 TABLE still takes priority (e.g. 4^8-1, 00625/6, 102/20).
    assert _lift_fa(11, 0, 65535.0, True) == "X = 4^8-1"
    assert _lift_fa(5, 0, 104.16666666666667, True) == "X = 00625/6"
    assert _lift_fa(3, 0, 5.1, True) == "X = 102/20"
    # Exact 1-ULP-shifted rational `(625/18)*3` matches 104.16666666666666 bit-exact;
    # non-rational double (math.pi) stays capped with no inexact rational synthesis.
    assert FP.synthesize_float(5, 0, True, 104.16666666666666) == "(625/18)*3"
    assert FP.synthesize_float(5, 0, True, 3.141592653589793) is None
    assert _lift_fa(5, 0, 3.141592653589793, True) == "X = 3.141592653589793"
    # Negative zero, unmarked positive, too-narrow decimal rational, out-of-range widths, non-finite return None.
    assert FP.synthesize_float(11, 0, True, -0.0) is None
    assert FP.synthesize_float(1, 0, False, 1 / 3) is None
    assert FP.synthesize_float(4, 1, False, 1 / 3) is None
    assert FP.synthesize_float(4, 1, True, 1 / 3) == "01.0/3"
    assert FP.synthesize_float(2, 1, True, 1 / 3) is None
    assert FP.synthesize_float(0, 0, True, 1 / 3) is None
    assert FP.synthesize_float(21, 0, True, 99.0) is None
    assert FP.synthesize_float(11, 0, True, float("inf")) is None


def test_decimal_rational_shifted_rational_scaled_ulp_and_small_width_ints():
    # Decimal-numerator rationals (`0 <= d <= 6`, marked pos/neg and unmarked neg)
    assert _lift_fa(4, 1, 1 / 3, True) == "X = 01.0/3"
    assert _lift_fa(11, 1, 3500 / 3, True) == "X = 000003500.0/3"
    assert _lift_fa(11, 1, -3500 / 3, True) == "X = -00003500.0/3"
    assert _lift_fa(11, 1, -3500 / 3, False) == "X = -(00003500.0/3)"
    assert _lift_fa(11, 2, 3500 / 3, True) == "X = 00003500.00/3"
    # Direct exact decimal literal must NOT be rewritten to a fraction
    assert FP.synthesize_float(6, 3, True, 0.168) is None
    # 1-ULP-shifted rationals `(A/B)*C`
    assert _lift_fa(8, 0, struct.unpack("<d", bytes.fromhex("1dc7711cc7619e40"))[0], True) == "X = (003500/9)*5"
    assert _lift_fa(8, 0, struct.unpack("<d", bytes.fromhex("aaaaaaaaaaec9e40"))[0], True) == "X = (011875/18)*3"
    assert _lift_fa(8, 0, struct.unpack("<d", bytes.fromhex("e3388ee338369c40"))[0], True) == "X = (003250/9)*5"
    # Integer-scaled decimal ULP (`20.0 - 1 ULP` at width 10, decimals 2)
    v20 = struct.unpack("<d", bytes.fromhex("ffffffffffff3340"))[0]
    assert _lift_fa(10, 2, v20, True) == "X = (4.02-2.02)*010"
    # Small-width marked exact integers (`1 <= width <= 9`) via `N/(1/2+1/2)`
    assert _lift_fa(1, 0, 0.0, True) == "X = 0/(1/2+1/2)"
    assert _lift_fa(1, 0, 5.0, True) == "X = 5/(1/2+1/2)"
    assert _lift_fa(8, 0, 9375.0, True) == "X = 00009375/(1/2+1/2)"
    assert _lift_fa(8, 0, -9375.0, True) == "X = -0009375/(1/2+1/2)"
    # Width too narrow for integer digits returns None
    assert FP.synthesize_float(3, 0, True, 9375.0) is None
    assert FP.synthesize_float(4, 0, True, -9375.0) is None


def test_marked_decimal_recovery_preserves_signed_width_and_bounds_extreme_values():
    # Independently authored subtraction controls whose double lies above or below 0.7 in magnitude.
    assert _lift_fa(9, 1, 0.7000000000000001) == "X = 000000.8-0.1"
    assert _lift_fa(9, 1, -0.7000000000000001) == "X = -00000.8+0.1"
    for value in (sys.float_info.max, -sys.float_info.max):
        assert FP.synthesize_float(20, 6, True, value) is None
