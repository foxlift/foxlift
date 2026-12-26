# ABOUTME: The emitter's table of oracle-confirmed preimages for folded numeric literals.
# ABOUTME: A lookup, never a rule — a frame with no entry keeps the emitter's old spelling.

"""Source expressions that compile back to a stored constant-fold frame.

A constant fold throws its source away. `fa <w> <d> <double> cc` records the
value and the width the ARITHMETIC produced, and `f8|f9|e9 <w> <value>` records
an integer fold only by an opcode wider than the value needs. Round 48 measured
that no written TOKEN reaches either frame and capped both.

Round 81 measured what a fold's header actually is
(`probes/oracle_harvest/round81_foldwidth_batch.py`) and inverted it: for each
frame the corpora store, the shortest source expression that compiles to
exactly those bytes, confirmed on the oracle one row at a time
(`round81_cc_batch.py`, `round81_intfold_batch.py`). Those confirmations are
this table.

The table is a LOOKUP and nothing more. A frame that is not in it is not
guessed at — the emitter keeps the spelling it had, and the frame stays capped.
Every entry is keyed by the whole frame, value bits included, so an entry can
only ever answer for the exact bytes it was measured against.

Ties are broken the same way every time: shortest source first, then the
spelling carrying the fewest zeros written only to reach the header's width,
then alphabetical order.
"""

from __future__ import annotations

import math
import struct
from fractions import Fraction

_PREC = {"+": 5, "-": 5, "*": 6, "/": 6, "^": 7}

# (width, decimals, marked, value bits) -> source expression.
# Round 81 law 1: every entry compiled on the oracle as `round81_cc_streams`
# and confirmed byte-for-byte against the frame it answers for.
TABLE: dict = {
    # fa 01 00 cc  0.00390625  x2
    (1, 0, True, "000000000000703f"): "1/256",
    # fa 01 00 cc  0.5  x5
    (1, 0, True, "000000000000e03f"): "1/2",
    # fa 01 00 cc  0.3  x6
    (1, 0, True, "333333333333d33f"): "3/10",
    # fa 01 00 cc  0.6  x3
    (1, 0, True, "333333333333e33f"): "3/5",
    # fa 01 00 cc  0.2857142857142857  x1
    (1, 0, True, "922449922449d23f"): "2/7",
    # fa 01 00 cc  0.5714285714285714  x1
    (1, 0, True, "922449922449e23f"): "4/7",
    # fa 01 00 cc  0.2  x2
    (1, 0, True, "9a9999999999c93f"): "1/5",
    # fa 01 00 cc  0.4  x1
    (1, 0, True, "9a9999999999d93f"): "2/5",
    # fa 01 00 cc  0.45  x1
    (1, 0, True, "cdccccccccccdc3f"): "9/20",
    # fa 02 00 cc  0.5  x2
    (2, 0, True, "000000000000e03f"): "01/2",
    # fa 02 00 cc  0.75  x1
    (2, 0, True, "000000000000e83f"): "03/4",
    # fa 02 00 cc  0.3  x1
    (2, 0, True, "333333333333d33f"): "12/40",
    # fa 02 00 cc  1.7  x4
    (2, 0, True, "333333333333fb3f"): "17/10",
    # fa 02 00 cc  1.3333333333333333  x2
    (2, 0, True, "555555555555f53f"): "12/9",
    # fa 02 00 cc  0.32  x1
    (2, 0, True, "7b14ae47e17ad43f"): "16/50",
    # fa 02 00 cc  0.0072  x4
    (2, 0, True, "92cb7f48bf7d7d3f"): "18/2500",
    # fa 02 00 cc  -0.2  x2
    (2, 0, True, "9a9999999999c9bf"): "-1/5",
    # fa 02 00 cc  1.6  x2
    (2, 0, True, "9a9999999999f93f"): "08/5",
    # fa 03 00 cc  5.833333333333333  x2
    (3, 0, True, "5555555555551740"): "035/6",
    # fa 03 00 cc  5.1  x2
    (3, 0, True, "6666666666661440"): "102/20",
    # fa 04 00 cc  0.95  x2
    (4, 0, True, "666666666666ee3f"): "0019/20",
    # fa 04 02 cc  0.925  x1
    (4, 2, True, "9a9999999999ed3f"): "1.85/2",
    # fa 05 00 cc  104.16666666666667  x65
    (5, 0, True, "abaaaaaaaa0a5a40"): "00625/6",
    # fa 05 01 cc  9.015748031496063  x3
    (5, 1, True, "0281402010082240"): "229/25.4",
    # fa 05 01 cc  18.031496062992126  x1
    (5, 1, True, "0281402010083240"): "229/12.7",
    # fa 05 01 cc  8.267716535433072  x1
    (5, 1, True, "2391482412892040"): "105/12.7",
    # fa 05 01 cc  16.535433070866144  x3
    (5, 1, True, "2391482412893040"): "210/12.7",
    # fa 05 01 cc  7.165354330708662  x1
    (5, 1, True, "2b954aa552a91c40"): "182/25.4",
    # fa 05 01 cc  4.330708661417323  x2
    (5, 1, True, "552a954aa5521140"): "110/25.4",
    # fa 05 01 cc  8.661417322834646  x1
    (5, 1, True, "552a954aa5522140"): "110/12.7",
    # fa 05 01 cc  11.692913385826772  x2
    (5, 1, True, "592c168bc5622740"): "297/25.4",
    # fa 05 01 cc  23.385826771653544  x3
    (5, 1, True, "592c168bc5623740"): "297/12.7",
    # fa 05 01 cc  6.377952755905512  x2
    (5, 1, True, "6130180c06831940"): "162/25.4",
    # fa 05 01 cc  12.755905511811024  x2
    (5, 1, True, "6130180c06832940"): "162/12.7",
    # fa 05 01 cc  13.89763779527559  x1
    (5, 1, True, "73b95c2e97cb2b40"): "353/25.4",
    # fa 05 01 cc  4.488188976377953  x2
    (5, 1, True, "7d3e9fcfe7f31140"): "114/25.4",
    # fa 05 01 cc  9.05511811023622  x1
    (5, 1, True, "87c3e170381c2240"): "115/12.7",
    # fa 05 01 cc  10.118110236220472  x1
    (5, 1, True, "8fc7e3f1783c2440"): "257/25.4",
    # fa 05 01 cc  8.46456692913386  x1
    (5, 1, True, "bcdd6eb7dbed2040"): "215/25.4",
    # fa 05 01 cc  33.110236220472444  x2
    (5, 1, True, "c4e170381c8e4040"): "841/25.4",
    # fa 05 01 cc  10.826771653543307  x1
    (5, 1, True, "ea743a9d4ea72540"): "275/25.4",
    # fa 05 01 cc  4.921259842519685  x1
    (5, 1, True, "ecf57abd5eaf1340"): "125/25.4",
    # fa 05 01 cc  9.84251968503937  x3
    (5, 1, True, "ecf57abd5eaf2340"): "125/12.7",
    # fa 05 01 cc  6.929133858267717  x2
    (5, 1, True, "ee76bbdd6eb71b40"): "176/25.4",
    # fa 05 01 cc  13.937007874015748  x1
    (5, 1, True, "f8fbfd7ebfdf2b40"): "177/12.7",
    # fa 05 02 cc  0.0028346456692913383  x2
    (5, 2, True, "b95740ceae38673f"): "01.44/508",
    # fa 06 01 cc  46.811023622047244  x1
    (6, 1, True, "fa7c3e9fcf674740"): "1189/25.4",
    # fa 06 02 cc  0.9995  x2
    (6, 2, True, "96438b6ce7fbef3f"): "139.93/140",
    # fa 08 04 cc  57.142857142857146  x2
    (8, 4, True, "2549922449924c40"): "100/1.7500",
    # fa 08 04 cc  25.974025974025974  x2
    (8, 4, True, "67e527c459f93940"): "100/3.8500",
    # fa 08 04 cc  71.42857142857143  x1
    (8, 4, True, "b76ddbb66ddb5140"): "100/1.4000",
    # fa 08 04 cc  47.61904761904762  x1
    (8, 4, True, "f43ccff33ccf4740"): "100/2.1000",
    # fa 09 00 cc  208.33333333333331  x2
    (9, 0, True, "aaaaaaaaaa0a6a40"): "000125/6*10",
    # fa 0a 00 cc  4.0  x3
    (10, 0, True, "0000000000001040"): "2^2",
    # fa 0a 00 cc  262144.0  x2
    (10, 0, True, "0000000000001041"): "4^9",
    # fa 0a 00 cc  16.0  x5
    (10, 0, True, "0000000000003040"): "2^4",
    # fa 0a 00 cc  1048576.0  x8
    (10, 0, True, "0000000000003041"): "16^5",
    # fa 0a 00 cc  32.0  x9
    (10, 0, True, "0000000000004040"): "2^5",
    # fa 0a 00 cc  64.0  x21
    (10, 0, True, "0000000000005040"): "2^6",
    # fa 0a 00 cc  256.0  x6
    (10, 0, True, "0000000000007040"): "2^8",
    # fa 0a 00 cc  16777216.0  x4
    (10, 0, True, "0000000000007041"): "8^8",
    # fa 0a 00 cc  1099511627776.0  x2
    (10, 0, True, "0000000000007042"): "2^40",
    # fa 0a 00 cc  1024.0  x2
    (10, 0, True, "0000000000009040"): "4^5",
    # fa 0a 00 cc  4096.0  x4
    (10, 0, True, "000000000000b040"): "4^6",
    # fa 0a 00 cc  1073741824.0  x2
    (10, 0, True, "000000000000d041"): "2^30",
    # fa 0a 00 cc  65536.0  x7
    (10, 0, True, "000000000000f040"): "4^8",
    # fa 0a 00 cc  100000000.0  x6
    (10, 0, True, "0000000084d79741"): "10^8",
    # fa 0a 00 cc  214748364.7  x2
    (10, 0, True, "666666999999a941"): "2147483647/10",
    # fa 09 03 cc  7916.1669999999995  x2
    # shortest confirmed expression; the header token 07916.167 is the other ulp
    (9, 3, True, "6e1283c02aecbe40"): "2010.167+5906",
    # fa 0a 03 cc  -5728.6669999999995  x2
    # shortest confirmed expression; the header token -05728.667 is the other ulp
    (10, 3, True, "6e1283c0aa60b6c0"): "-3718.5-2010.167",
    # fa 0b 00 cc  65535.0  x1
    (11, 0, True, "00000000e0ffef40"): "4^8-1",
    # fa 0b 00 cc  16777215.0  x1
    (11, 0, True, "000000e0ffff6f41"): "8^8-1",
    # fa 0b 00 cc  2147483647.0  x2
    (11, 0, True, "0000c0ffffffdf41"): "2^31-1",
    # fa 0e 00 cc  1022976.0  x2
    (14, 0, True, "0000000000382f41"): "4^5*999",
    # fa 0e 00 cc  1047527424.0  x2
    (14, 0, True, "000000000038cf41"): "16^5*999",
}

# (opcode, width, value) -> source expression.
# Round 81 law 2: every entry compiled on the oracle as `round81_intfold_
# streams` and confirmed byte-for-byte against the frame it answers for.
INT_TABLE: dict = {
    # f9 04 00  128  x1
    ("f9", 4, 128): "16*8",
    # f9 04 00  132  x1
    ("f9", 4, 132): "2*66",
    # f9 04 00  135  x1
    ("f9", 4, 135): "15*9",
    # f9 04 00  136  x1
    ("f9", 4, 136): "17*8",
    # f9 04 00  138  x1
    ("f9", 4, 138): "2*69",
    # f9 04 00  194  x1
    ("f9", 4, 194): "2*97",
    # f9 04 00  195  x1
    ("f9", 4, 195): "3*65",
    # f9 04 00  201  x1
    ("f9", 4, 201): "3*67",
    # f9 04 00  254  x1
    ("f9", 4, 254): "0+254",
    # f9 05 00  132  x4
    ("f9", 5, 132): "1*132",
    # f9 05 00  135  x1
    ("f9", 5, 135): "1*135",
    # f9 05 00  160  x6
    ("f9", 5, 160): "1*160",
    # f9 0b 00  144  x1
    ("f9", 11, 144): "0000001*144",
}


def bits_of(value: float) -> str:
    return struct.pack("<d", float(value)).hex()


def _shortest_pow_offset(iv: int, value: float) -> str | None:
    """Shortest `B^E+K` or `B^E-K` (width 11, decimals 0) equal to exact integer ``iv``."""
    best: str | None = None
    for b in range(2, 17):
        p = b
        for e in range(2, 53):
            p *= b
            if p > (1 << 53):
                break
            delta = iv - p
            if delta == 0 or abs(delta) > 9999:
                continue
            if float(p + delta) != value:
                continue
            cand = "%d^%d%s%d" % (b, e, "+" if delta > 0 else "-", abs(delta))
            if best is None or (len(cand), cand) < (len(best), best):
                best = cand
    return best


def _vfp_decimal_parser_invariant(s: str, scale: int, scaled_int: int) -> bool:
    """True when ``s`` parses to the same IEEE-754 double across exact strtod,
    ``scaled_int / scale``, integer+fraction split, and digit-by-digit scaling.

    VFP9's decimal literal parser can land 1 ULP off David Gay's ``strtod`` on
    certain literals (e.g. ``5.94``). Restricting synthesized operands to
    parser-invariant tokens guarantees VFP9 evaluates both operands identically
    to Python's ``float(s)``.
    """
    py_val = float(s)
    if float(scaled_int) / float(scale) != py_val:
        return False
    ip, fp = divmod(scaled_int, scale)
    if float(ip) + float(fp) / float(scale) != py_val:
        return False
    # Digit-by-digit decimal accumulation check (catches 5.94-style drift).
    acc = float(ip)
    frac_str = s.split(".", 1)[1]
    pow10 = 10.0
    for ch in frac_str:
        acc += int(ch) / pow10
        pow10 *= 10.0
    return acc == py_val


def _vfp_aligned_decimal_width(op: str, left_neg: bool, sa: str, sb: str) -> int:
    """Exact VFP9 SP2 constant-fold display width for aligned-decimal `+`/`-`.

    Measured across 54 native VFP9 SP2 probes (signs, leading zeros, carry,
    widths up to 21):
      - unsigned token width is ``len(s)`` (for ``ip.fp`` with >= 1 integer digit)
      - unary minus on the left adds ``+1``
      - binary ``-`` adds ``+1`` to the right operand
      - result width is ``max(w_left, w_right) + 1``
    """
    w_left = len(sa) + (1 if left_neg else 0)
    w_right = len(sb) + (1 if op == "-" else 0)
    return max(w_left, w_right) + 1


def _synthesize_decimal_ulp(
    width: int,
    decimals: int,
    value: float,
    want_bits: str,
    *,
    _allow_scale: bool = True,
) -> str | None:
    """General preimage for marked `fa <w> <d> <double> cc` (`d > 0`) 1..2 ULP folds (r348/r350).

    When a constant-folded decimal expression lands ±1..2 ULP off the rounded
    `d`-decimal literal, emitting `(<literal>)` recompiles to the wrong ULP.
    Using VFP9 SP2's exact aligned-decimal width law::

        w(L + R) = max(w(L), w(R)) + 1
        w(L - R) = max(w(L), w(R) + 1) + 1
        w(-s)    = len(s) + 1,  w(s) = len(s)

    we search parser-invariant `d`-decimal operand pairs (`sa+sb`, `sa-sb` for
    ``value > 0``; `-sa-sb`, `-sa+sb` for ``value < 0``) that evaluate to the
    exact 64-bit IEEE-754 double and whose exact VFP9 width equals ``width``.
    Returns ``None`` if no sound preimage can be established.
    """
    if not (1 <= decimals <= 6 and decimals + 3 <= width <= 20):
        return None
    if value == 0.0:
        return None
    neg = value < 0.0
    mag = -value if neg else value
    scale = 10 ** decimals
    # Bound magnitude BEFORE scaling so large finite floats (e.g. 1e307, 1e308,
    # sys.float_info.max) cannot overflow `mag * scale` to inf in `round()`.
    if mag > 10 ** 12 / scale + 1.0:
        return None
    scaled_f = mag * scale
    if not math.isfinite(scaled_f):
        return None
    scaled = round(scaled_f)
    if scaled < 1 or scaled > 10 ** 12:
        return None
    # Only engage when the direct `decimals`-place decimal literal does NOT match `value`.
    direct = float(f"{mag:.{decimals}f}")
    if bits_of(-direct if neg else direct) == want_bits:
        return None
    if abs(mag - direct) > 4.0 * math.ulp(mag):
        return None

    def _fmt(n: int) -> str:
        ip, fp = divmod(n, scale)
        return f"{ip}.{fp:0{decimals}d}"

    def _build(op: str, left_neg: bool, a_int: int, b_int: int) -> str | None:
        if a_int <= 0 or b_int <= 0:
            return None
        sa = _fmt(a_int)
        sb = _fmt(b_int)
        # Max unpadded token lengths allowed by VFP9's exact width law:
        #   w_left = len(sa) + left_neg <= width - 1
        #   w_right = len(sb) + (op == "-") <= width - 1
        max_sa = width - 1 - (1 if left_neg else 0)
        max_sb = width - 1 - (1 if op == "-" else 0)
        if len(sa) > max_sa or len(sb) > max_sb:
            return None
        if not (_vfp_decimal_parser_invariant(sa, scale, a_int)
                and _vfp_decimal_parser_invariant(sb, scale, b_int)):
            return None
        fa, fb = float(sa), float(sb)
        lhs = -fa if left_neg else fa
        got = (lhs + fb) if op == "+" else (lhs - fb)
        if bits_of(got) != want_bits:
            return None
        # Zero-pad sa on the left only when needed to reach exact target width.
        if _vfp_aligned_decimal_width(op, left_neg, sa, sb) < width:
            sa = ("0" * (max_sa - len(sa))) + sa
        if _vfp_aligned_decimal_width(op, left_neg, sa, sb) != width:
            return None
        prefix = "-" if left_neg else ""
        return f"{prefix}{sa}{op}{sb}"

    sum_op = "-" if neg else "+"
    # 1. Small same-sign split: sa+sb (pos) or -sa-sb (neg).
    if scaled >= 2:
        lim = min(scaled // 2, 4096)
        for a_int in range(1, lim + 1):
            cand = _build(sum_op, neg, a_int, scaled - a_int)
            if cand is not None:
                return cand

        # 2. Integer-part splits for large magnitudes (e.g. 2010.167+5906.000).
        ip_total, fp_total = divmod(scaled, scale)
        if ip_total >= 2:
            step = max(1, ip_total // 2048)
            for ip_a in range(1, ip_total, step):
                a_int = ip_a * scale + fp_total
                b_int = (ip_total - ip_a) * scale
                cand = _build(sum_op, neg, a_int, b_int)
                if cand is not None:
                    return cand

    # 3. Opposite-sign difference: sa-sb (pos) or -sa+sb (neg) when no same-sign
    # sum lands on the target ULP (e.g. -1 ULP below a rounded value).
    diff_op = "+" if neg else "-"
    if width >= decimals + 4:
        for b_int in range(1, min(scale * 4, 2048) + 1):
            a_int = scaled + b_int
            cand = _build(diff_op, neg, a_int, b_int)
            if cand is not None:
                return cand

    # 4. Integer-scaled decimal ULP: `(sa±sb)*k` for positive marked folds when
    # no aligned sum/difference lands on `want_bits` directly (e.g. `20.0 - 1 ULP`
    # via `(0.58-0.38)*100`). VFP9 SP2 multiplication width law:
    #   w(L * R) = w(L) + len(R) + 1,  d(L * R) = d(L) + 0.
    if _allow_scale and not neg:
        factors = [10, 100, 1000, 10000, 2, 4, 5, 8, 20, 25, 50, 200, 250, 500]
        for k in factors:
            if scaled % k != 0:
                continue
            k_min_len = len(str(k))
            max_sub_w = width - k_min_len - 1
            if max_sub_w < decimals + 3:
                continue
            base_sub = value / float(k)
            cands = (
                base_sub,
                math.nextafter(base_sub, -math.inf),
                math.nextafter(base_sub, math.inf),
            )
            for sub_v in cands:
                if not math.isfinite(sub_v) or sub_v <= 0.0:
                    continue
                if bits_of(sub_v * float(k)) != want_bits:
                    continue
                sub_bits = bits_of(sub_v)
                for sub_w in range(decimals + 3, max_sub_w + 1):
                    sub_expr = _synthesize_decimal_ulp(
                        sub_w, decimals, sub_v, sub_bits, _allow_scale=False
                    )
                    if sub_expr is not None:
                        k_len = width - sub_w - 1
                        if k_len >= k_min_len:
                            return f"({sub_expr})*{k:0{k_len}d}"
    return None


def _fmt_int_with_decimals(n: int, decimals: int) -> str:
    """Format non-negative integer ``n`` with ``decimals`` trailing zero places."""
    if decimals == 0:
        return str(n)
    return f"{n}.{'0' * decimals}"


def _synthesize_rational_fold(
    width: int, decimals: int, marked: bool, value: float, want_bits: str
) -> str | None:
    """Algebraic rational preimage for `fa <w> <d> <double> [cc]` (`0 <= d <= 6`).

    Covers VFP9 SP2 exact division and chained rational-product/quotient folds:
      - Direct `N/D` (marked, `0 <= d <= 6`): `w = len(N)` (+1 for leading `-`), `d = d(N)`.
      - Unmarked negative `-(N/D)` (`0 <= d <= 6`): `w = len(N) + 1`, `d = d(N)`.
      - Marked positive 1-ULP-shifted `(A/B)*C` (`d == 0`): `w = len(A) + len(C) + 1`.
      - Marked positive 1-ULP-shifted `(A/B)/C` (`d == 0`): `w = len(A)`.
    """
    if not (0 <= decimals <= 6):
        return None
    if value == int(value):
        return None
    neg = value < 0.0
    mag = -value if neg else value
    # When the direct `decimals`-place decimal literal already matches `want_bits`,
    # leave it to plain `(<literal>)` emission rather than rewriting to a fraction.
    if decimals > 0 and mag <= 10 ** 12 / (10 ** decimals) + 1.0:
        direct_dec = float(f"{mag:.{decimals}f}")
        if bits_of(-direct_dec if neg else direct_dec) == want_bits:
            return None
    frac = Fraction(mag).limit_denominator(100_000)
    if decimals == 0 and float(frac) != mag:
        # `389/8388608` (r355-decimaldiv): small quotients need a longer divisor
        frac = Fraction(mag).limit_denominator(10_000_000)
        if float(frac) != mag:
            frac = Fraction(mag).limit_denominator(100_000)
    p, q = frac.numerator, frac.denominator
    if q < 2 or p >= (1 << 53):
        return None

    # 1. Exact direct rational `N / D` (or `-(N / D)` when unmarked negative).
    direct = -(float(p) / float(q)) if neg else (float(p) / float(q))
    if bits_of(direct) == want_bits:
        num_s = _fmt_int_with_decimals(p, decimals)
        if not marked:
            if neg and len(num_s) + 1 <= width:
                pad = width - 1 - len(num_s)
                return f"-({'0' * pad}{num_s}/{q})"
            return None
        if not neg:
            if len(num_s) <= width:
                pad = width - len(num_s)
                return f"{'0' * pad}{num_s}/{q}"
        else:
            if len(num_s) + 1 <= width:
                pad = width - 1 - len(num_s)
                return f"-{'0' * pad}{num_s}/{q}"
        return None

    # 2. Marked positive 1-ULP-shifted rational `(A/B)*C` or `(A/B)/C` (`d == 0`).
    if not marked or neg or decimals != 0:
        return None
    if abs(mag - (float(p) / float(q))) > 4.0 * math.ulp(mag):
        return None
    factors = list(range(2, 101)) + [125, 200, 250, 500, 1000, 10000]
    for c in factors:
        f2 = Fraction(p, q * c)
        a, b = f2.numerator, f2.denominator
        if b >= 2 and a < (1 << 53):
            if bits_of((float(a) / float(b)) * float(c)) == want_bits:
                a_s = str(a)
                c_s = str(c)
                if len(a_s) + len(c_s) + 1 <= width:
                    pad = width - len(c_s) - 1 - len(a_s)
                    return f"({'0' * pad}{a_s}/{b})*{c_s}"
    for c in factors:
        f3 = Fraction(p * c, q)
        a, b = f3.numerator, f3.denominator
        if b >= 2 and a < (1 << 53):
            if bits_of((float(a) / float(b)) / float(c)) == want_bits:
                a_s = str(a)
                if len(a_s) <= width:
                    pad = width - len(a_s)
                    return f"({'0' * pad}{a_s}/{b})/{c}"
    return None


def _synthesize_decimal_div(
    width: int, decimals: int, marked: bool, value: float, want_bits: str
) -> str | None:
    """General reduced-rational decimal-division preimage for `fa <w> <d> <double> [cc]` (r354).

    Measured across 48 native VFP9 SP2 decimal-numerator divisions:
      - Positive marked `N / Q` (`Q >= 2`, `d >= 1`): `fa <len(N)> <d> <double> cc`
        regardless of `len(Q)` (e.g. `2083.333/2` -> `fa 08 03`, `01.44/508` ->
        `fa 05 02`, `1.44/100000` -> `fa 04 02`).
      - Negative marked `-N / Q`: `fa <len(N) + 1> <d> <double> cc`.
      - Negative unmarked `-(N / Q)`: `fa <len(N) + 1> <d> <double>` (no `cc`).

    Derives the reduced rational `p / q` of `abs(value) * 10**decimals` (bounded
    to `q in [2, 100_000]`), formats `p` as a `decimals`-place token zero-padded
    to the exact required width, and verifies both VFP9 decimal-parser invariance
    (`float(s) == float(p) / scale == float(ip) + float(fp) / scale`) and exact
    64-bit IEEE-754 bit equality before accepting.
    """
    if not (1 <= decimals <= 12 and 1 <= width <= 20):
        return None
    if value == 0.0:
        return None
    neg = value < 0.0
    if not marked and not neg:
        return None
    need_len = width - (1 if neg else 0)
    if need_len < decimals + 2:
        return None
    mag = -value if neg else value
    scale = 10 ** decimals
    int_digits_max = need_len - decimals - 1
    # Bound magnitude BEFORE Fraction(mag) * scale so huge/tiny finite floats
    # (1e308, 1e-308, sys.float_info.max) return None in O(1) without overflow.
    if mag >= 10 ** int_digits_max or mag < 0.5 / (100_000 * scale):
        return None
    frac = (Fraction(mag) * scale).limit_denominator(100_000)
    p, q = frac.numerator, frac.denominator
    if q < 2 or p < 1 or p >= (1 << 53):
        return None
    ip, fp = divmod(p, scale)
    raw_num = f"{ip}.{fp:0{decimals}d}"
    if len(raw_num) > need_len:
        return None
    s_num = ("0" * (need_len - len(raw_num))) + raw_num
    py_num = float(s_num)
    if (float(p) / float(scale) != py_num
            or (float(ip) + float(fp) / float(scale)) != py_num):
        return None
    num = -py_num if neg else py_num
    by = str(q)
    if bits_of(num / float(q)) != want_bits:
        # `12.84/360/100` keeps the header of `12.84/36000`, one ulp away
        for c in (100, 10, 1000, 12, 30, 360, 365):
            if q % c == 0 and q > c and bits_of(num / float(q // c) / float(c)) == want_bits:
                by = f"{q // c}/{c}"
                break
        else:
            return None
    if not marked:
        return f"-({s_num}/{by})"
    return f"-{s_num}/{by}" if neg else f"{s_num}/{by}"


def _synthesize_int_over_decimal_div(
    width: int, decimals: int, marked: bool, value: float, want_bits: str
) -> str | None:
    """General integer-numerator / decimal-denominator preimage `A / B.dddd` (r357).

    Measured across 18 native VFP9 SP2 integer/decimal divisions (`100/1.0500`,
    `001/0.0105`, `1/0.0105`, `12/3.456`, `12/123.456`, `229/25.4`, `-100/1.0500`,
    `-(100/1.0500)`):
      - Positive marked `A / B` (`A >= 1`, `d(B) = d >= 1`):
        `fa <max(len(A), len(str(int(mag)))) + d + 1> <d> <double> cc`.
      - Negative marked `-A / B`: width increases by 1 (`cc` present).
      - Negative unmarked `-(A / B)`: width increases by 1 (no `cc`).

    Given reduced rational `p / q` of `abs(value)`, every representation
    `A / (B_int / 10^d) = p / q` has `A = r * (p / gcd(p, 10^d))` and
    `B_int = r * q * (10^d / gcd(p, 10^d))`. Tries bounded multipliers `r`
    (preferring unpadded `A` first, then small multipliers) and verifies both
    VFP9 decimal-parser invariance and exact 64-bit IEEE-754 bit equality.
    """
    if not (1 <= decimals <= 12 and 1 <= width <= 20):
        return None
    if value == 0.0 or value == int(value):
        return None
    neg = value < 0.0
    if not marked and not neg:
        return None
    need_a_len = width - decimals - 1 - (1 if neg else 0)
    if need_a_len < 1:
        return None
    mag = -value if neg else value
    scale = 10 ** decimals
    if mag >= 10 ** need_a_len or mag < 0.5 / (100_000 * scale):
        return None
    # When the direct `decimals`-place decimal literal already matches `want_bits`,
    # leave it to plain `(<literal>)` emission rather than rewriting to a fraction.
    if mag <= 10 ** 12 / scale + 1.0:
        direct_dec = float(f"{mag:.{decimals}f}")
        if bits_of(-direct_dec if neg else direct_dec) == want_bits:
            return None
    frac = Fraction(mag).limit_denominator(100_000)
    p, q = frac.numerator, frac.denominator
    if p < 1 or q < 1 or p >= (1 << 53):
        return None
    g = math.gcd(p, scale)
    p_base = p // g
    m_base = scale // g
    max_a = (10 ** need_a_len) - 1
    if p_base > max_a:
        return None
    max_r = max_a // p_base
    cands: list[int] = []
    seen: set[int] = set()
    for r in (1, 2, 3, 4, 5, 8, 10, 16, 20, 25, 40, 50, 100, 125, 200, 250, 500, 1000):
        if 1 <= r <= max_r and r not in seen:
            seen.add(r)
            cands.append(r)
    for r in range(1, min(max_r, 32) + 1):
        if r not in seen:
            seen.add(r)
            cands.append(r)
    best_padded: str | None = None
    for r in cands:
        a = r * p_base
        b_int = r * q * m_base
        if b_int >= (1 << 53):
            continue
        b_ip, b_fp = divmod(b_int, scale)
        s_den = f"{b_ip}.{b_fp:0{decimals}d}"
        py_den = float(s_den)
        if py_den == 0.0:
            continue
        if (float(b_int) / float(scale) != py_den
                or (float(b_ip) + float(b_fp) / float(scale)) != py_den):
            continue
        got = (-float(a) if neg else float(a)) / py_den
        if bits_of(got) != want_bits:
            continue
        s_a = f"{a:0{need_a_len}d}"
        if not marked:
            expr = f"-({s_a}/{s_den})"
        else:
            expr = f"-{s_a}/{s_den}" if neg else f"{s_a}/{s_den}"
        if not s_a.startswith("0"):
            return expr
        if best_padded is None:
            best_padded = expr
    return best_padded


def _synthesize_decimal_over_decimal(
    width: int, decimals: int, marked: bool, value: float, want_bits: str
) -> str | None:
    """Preimage `A.aa / B.bb` for `fa <w> <d> <double> [cc]` (r355-decimaldiv).

    Measured on 19 authored divisions (`1.05/1.100` -> `fa 07 05`,
    `254.0/0.007` -> `fa 0a 04`): with `a` and `b` decimals,
    d = a + b and w = max(len(A), integer digits of the quotient + a + 1) + b;
    a minus adds 1, and one ahead of a parenthesis drops the `cc`.
    """
    neg = value < 0.0
    if not (2 <= decimals <= 12 and width <= 20) or not (marked or neg):
        return None
    mag = -value if neg else value
    if not 1e-6 < mag < 1e12:
        return None
    # The written literal answers for its own bits, and an unmarked one also
    # for the neighbour VFP9's parser can land on.
    direct = float(f"{mag:.{decimals}f}")
    if abs(mag - direct) <= (0.0 if marked else math.ulp(mag)):
        return None
    frac = Fraction(mag).limit_denominator(100_000)
    best: str | None = None
    for b in range(1, decimals):
        a = decimals - b
        length = width - b - (1 if neg else 0)
        if length < a + 2 or len(str(int(mag))) + a + 1 > length:
            continue
        # A/10^a / (B/10^b) = p/q, so A : B = p*10^a : q*10^b
        ratio = Fraction(frac.numerator * 10 ** a, frac.denominator * 10 ** b)
        for r in range(1, 1001):
            num, den = r * ratio.numerator, r * ratio.denominator
            if num >= 10 ** (length - 1) or den >= 1 << 53:
                break
            tokens = []
            for n, places in ((num, a), (den, b)):
                ip, fp = divmod(n, 10 ** places)
                token = f"{ip}.{fp:0{places}d}"
                if not _vfp_decimal_parser_invariant(token, 10 ** places, n):
                    break
                tokens.append(token)
            if len(tokens) != 2:
                continue
            top, bottom = tokens[0].rjust(length, "0"), tokens[1]
            if len(top) > length or bits_of(float(top) / float(bottom)) != bits_of(mag):
                continue
            text = f"{top}/{bottom}"
            if neg:
                text = f"-{text}" if marked else f"-({text})"
            if best is None or (len(text), text) < (len(best), best):
                best = text
            break
    return best


def synthesize_float(width: int, decimals: int, marked: bool, value: float) -> str | None:
    """General algebraic preimage for constant-folded `fa <w> <d> <double> [cc]` literals (r342, r348).

    Uses exact integer-token arithmetic and VFP9 SP2 fold-width laws:
      - Non-integral `N/D` (`D >= 2`, `0 <= d <= 6`): `fa <len(N)> <d> <N/D> cc`.
      - Unmarked negative `-(N/D)` (`D >= 2`, `0 <= d <= 6`): `fa <len(N)+1> <d> <-N/D>`.
      - 1-ULP-shifted `(A/B)*C` / `(A/B)/C` (`d == 0`, marked): `w = len(A)+len(C)+1` / `len(A)`.
      - Exact integer at `1 <= width <= 9, d == 0`: `N/(1/2+1/2)` / `-N/(1/2+1/2)`.
      - Exact integer at `width == 11, d == 0`: `B^E±K` or `N^1+0` / `(N)^1+0`.
      - Exact integer at `12 <= width <= 20, d == 0`: `0..1*N^1` / `0..1*(N)^1`.
      - Marked decimal `1 <= d <= 6` off by 1..2 ULP: `s_a±s_b` or `(s_a±s_b)*k`.
    Returns None when no exact IEEE-754 bit-matching preimage exists within bounds.
    """
    if not (1 <= width <= 20):
        return None
    v = float(value)
    if not math.isfinite(v):
        return None
    # Guard negative zero (-0.0): integer-operand arithmetic yields +0.0.
    if v == 0.0 and math.copysign(1.0, v) < 0:
        return None
    want_bits = bits_of(v)

    if decimals != 0:
        if marked:
            hit = _synthesize_decimal_ulp(width, decimals, v, want_bits)
            if hit is not None:
                return hit
        rational = _synthesize_rational_fold(width, decimals, marked, v, want_bits)
        if rational is not None:
            return rational
        dec_div = _synthesize_decimal_div(width, decimals, marked, v, want_bits)
        if dec_div is not None:
            return dec_div
        int_div = _synthesize_int_over_decimal_div(width, decimals, marked, v, want_bits)
        if int_div is not None:
            return int_div
        return _synthesize_decimal_over_decimal(width, decimals, marked, v, want_bits)

    if not marked:
        return _synthesize_rational_fold(width, 0, False, v, want_bits)

    # 1. Exact integer value: width 1..9 via `N/(1/2+1/2)` (dividing by float `1.0`
    # preserves `fa <len(N)> 00 <N> cc` for any sign and width), width 11..20 via
    # power folds (width 10 is handled by lifter's `v^1` rule).
    if v == int(v) and abs(v) < (1 << 53):
        iv = int(v)
        if 1 <= width <= 9:
            if iv >= 0 and len(str(iv)) <= width:
                return f"{iv:0{width}d}/(1/2+1/2)"
            if iv < 0 and len(str(-iv)) + 1 <= width:
                return f"-{-iv:0{width - 1}d}/(1/2+1/2)"
            return None
        if width == 11:
            short = _shortest_pow_offset(iv, v)
            if short is not None:
                return short
            return ("%d^1+0" % iv) if iv >= 0 else ("(%d)^1+0" % iv)
        if 12 <= width <= 20:
            pad = width - 11
            base = ("%d^1" % iv) if iv >= 0 else ("(%d)^1" % iv)
            return "%0*d*%s" % (pad, 1, base)
        return None

    # 2. Non-integral rational `N / D` or 1-ULP-shifted `(A/B)*C` / `(A/B)/C`.
    return _synthesize_rational_fold(width, 0, True, v, want_bits)


def for_float(width, decimals, marked, value):
    """The confirmed or algebraically exact preimage of `fa <w> <d> <double> [cc]`, or None."""
    if width is None:
        return None
    hit = TABLE.get((width, decimals, bool(marked), bits_of(value)))
    if hit is not None:
        return hit
    return synthesize_float(width, decimals, bool(marked), value)


def for_int(opcode, width, value):
    """The confirmed preimage of a widened integer frame, or None."""
    if width is None:
        return None
    return INT_TABLE.get((opcode, width, int(value)))


def precedence_of(source: str) -> int:
    """The precedence of a preimage's own top-level operator.

    The emitter's `_side` parenthesises a child whose precedence is below what
    its slot demands, so a synthesised expression has to report the operator it
    is rooted at — `2^6` may stand bare under a `/`, `20*08` may not. A leading
    unary minus is part of the first operand, not a top-level operator.
    """
    depth = 0
    best = 9
    prev = ""
    for i, ch in enumerate(source):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch in _PREC:
            exponent = prev in "eE" and source[i - 2:i - 1].isdigit()     # the sign in 1e-7
            if ch == "-" and (i == 0 or prev in _PREC or exponent):
                prev = ch
                continue
            best = min(best, _PREC[ch])
        prev = ch
    return best
