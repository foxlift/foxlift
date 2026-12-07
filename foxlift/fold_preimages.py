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


def synthesize_float(width: int, decimals: int, marked: bool, value: float) -> str | None:
    """General algebraic preimage for marked `fa <w> 00 <double> cc` constant folds (r342).

    Uses only exact integer-token arithmetic (immune to VFP9's 1-ULP decimal-parser
    quirk) following the VFP9 SP2 fold-width laws measured in Round 81 and verified
    on the oracle in Round 342:
      - Non-integral `N/D` (`D >= 2`): compiles to `fa <len(N)> 00 <N/D> cc` where
        `len(N)` includes `-` for negative numerators and leading zero-padding.
      - Exact integer at `width == 11`: `B^E±K` (shortest when near a small power)
        or `N^1+0` / `(N)^1+0` (`fa 0b 00 <N> cc`).
      - Exact integer at `12 <= width <= 20`: `0..1*N^1` / `0..1*(N)^1`
        (`i1 + 10 + 1 == width`, `fa <width> 00 <N> cc`).
    Returns None when no exact IEEE-754 bit-matching preimage exists within bounds.
    """
    if decimals != 0 or not (1 <= width <= 20):
        return None
    v = float(value)
    if not math.isfinite(v):
        return None
    # Guard negative zero (-0.0): integer-operand arithmetic yields +0.0.
    if v == 0.0 and math.copysign(1.0, v) < 0:
        return None
    want_bits = bits_of(v)

    if not marked:
        # Unary negation of a positive marked rational fold `-(N/D)` strips `cc`
        # and adds 1 to the width byte (oracle r342: `-(1/3)` -> `fa 02 00 <-1/3>`).
        if v >= 0 or v == int(v):
            return None
        frac = Fraction(-v).limit_denominator(100_000)
        p, q = frac.numerator, frac.denominator
        if q < 2 or p >= (1 << 53):
            return None
        if bits_of(-(float(p) / float(q))) != want_bits:
            return None
        if len(str(p)) + 1 <= width:
            return "-(%0*d/%d)" % (width - 1, p, q)
        return None

    # 1. Exact integer value at width >= 11 (width 10 is handled by lifter's `v^1` rule).
    if v == int(v) and abs(v) < (1 << 53):
        iv = int(v)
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

    # 2. Non-integral rational `N / D` with exact IEEE-754 bit match.
    frac = Fraction(v).limit_denominator(100_000)
    p, q = frac.numerator, frac.denominator
    if q < 2 or abs(p) >= (1 << 53):
        return None
    if bits_of(float(p) / float(q)) != want_bits:
        return None
    if p > 0:
        if len(str(p)) <= width:
            return "%0*d/%d" % (width, p, q)
    elif p < 0:
        if len(str(-p)) + 1 <= width:
            return "-%0*d/%d" % (width - 1, -p, q)
    return None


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
            if ch == "-" and (i == 0 or prev in _PREC):
                prev = ch
                continue
            best = min(best, _PREC[ch])
        prev = ch
    return best
