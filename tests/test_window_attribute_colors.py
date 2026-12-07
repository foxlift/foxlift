# ABOUTME: Authored VFP9 SP2 tests for DEFINE WINDOW COLOR pair lists and FOOTER (0xc0).
# ABOUTME: Public-safe neutral controls with zero private corpus or probe dependencies.

"""DEFINE WINDOW COLOR (`0x0d`) attribute-pair lists and FOOTER (`0xc0`) clauses.

Every bytecode stream below comes from an authored neutral VFP9 SP2 control
program compiled and strictly round-tripped (`compare_compiled`, `equal=True`).
"""

import pytest

from foxlift import lifter as L

_POS = "732cf7000015fcf80101fd07fcf80101fd28fcf8020afd07fcf80228fd"


@pytest.mark.parametrize(
    "tail_hex, expected_tail",
    [
        # 1..11 DOS attribute pairs (`f8 03 <attr>` joined by `0x07`)
        ("0df8031f", "COLOR W+/B"),
        ("0df8031f07f8033f", "COLOR W+/B,W+/BG"),
        ("0df8031f07f8031e", "COLOR W+/B,GR+/B"),
        ("0df8031f07f80339", "COLOR W+/B,B+/BG"),
        ("0df8031f07f8033f07f8037f", "COLOR W+/B,W+/BG,W+/W"),
        ("0df8031f07f8033f07f8034f07f80370", "COLOR W+/B,W+/BG,W+/R,N/W"),
        (
            "0df8031f07f8033f07f8031f07f8031f07f8031f07f8031f07f8031f07f8031f",
            "COLOR W+/B,W+/BG,W+/B,W+/B,W+/B,W+/B,W+/B,W+/B",
        ),
        (
            "0df8031f07f8033f07f8030407f8030207f8030107f8030607f8030507f8030307f8030707f80378",
            "COLOR W+/B,W+/BG,R/N,G/N,B/N,GR/N,RB/N,BG/N,W/N,N+/W",
        ),
        (
            "0df8031f07f8033f07f8030407f8030207f8030107f8030607f8030507f8030307f8030707f8037807f8034f",
            "COLOR W+/B,W+/BG,R/N,G/N,B/N,GR/N,RB/N,BG/N,W/N,N+/W,W+/R",
        ),
        # Bright / blinking background bit (0x80 -> `*`)
        ("0df8039f07f803f0", "COLOR W+/B*,N/W*"),
        # Skipped slots: leading, middle, trailing
        ("0d07f8033f", "COLOR ,W+/BG"),
        ("0df8031f0707f8034f", "COLOR W+/B,,W+/R"),
        ("0df8031f07", "COLOR W+/B,"),
        # Mixed DOS pairs, skipped slots, and RGB(...) groups
        (
            "0df8031f0742fcf803fffd07fcf803fffd07fcf803fffd"
            "07fcf80100fd07fcf80100fd07fcf80380",
            "COLOR W+/B,RGB(255, 255, 255, 0, 0, 128)",
        ),
        (
            "0d42fcf80100fd07fcf80100fd07fcf80100fd"
            "07fcf803fffd07fcf803fffd07fcf803fffd07f8031f",
            "COLOR RGB(0, 0, 0, 255, 255, 255),W+/B",
        ),
        (
            "0d0742fcf803fffd07fcf803fffd07fcf803fffd"
            "07fcf80100fd07fcf80100fd07fcf80380",
            "COLOR ,RGB(255, 255, 255, 0, 0, 128)",
        ),
        # Trailing attribute flags and TITLE compositions
        ("0df8031f07f8031fcb", "COLOR W+/B,W+/B NONE"),
        ("0df8031f07f8031ecf27fcfb0300546f70", "TITLE 'Top' COLOR W+/B,GR+/B SHADOW"),
    ],
)
def test_define_window_color_pair_lists(tail_hex: str, expected_tail: str):
    got = L.statement_source(bytes.fromhex(_POS + tail_hex), ["W1"])
    assert got == f"DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 {expected_tail}"


def test_define_window_footer_clause_and_compositions():
    # Single-quoted, double-quoted, and expression FOOTER (0xc0)
    assert L.statement_source(
        bytes.fromhex(_POS + "c0fcfb0600537461747573"), ["W1"]
    ) == "DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 FOOTER 'Status'"
    assert L.statement_source(
        bytes.fromhex(_POS + "c0fcd90600537461747573"), ["W1"]
    ) == 'DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 FOOTER "Status"'
    assert L.statement_source(
        bytes.fromhex(
            "732cf7010015fcf80101fd07fcf80101fd28fcf8020afd07fcf80228fd"
            "c0fcfb05004b65793a20f7000006"
        ),
        ["CTAG", "W1"],
    ) == "DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 FOOTER 'Key: ' + CTAG"
    # Canonical TITLE + FOOTER + COLOR order (independent of source order)
    assert L.statement_source(
        bytes.fromhex(_POS + "27fcfb0300546f70fdc0fcfb0300426f74"), ["W1"]
    ) == "DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 TITLE 'Top' FOOTER 'Bot'"
    assert L.statement_source(
        bytes.fromhex(
            _POS + "0df8031f07f8033927fcfb0300546f70fdc0fcfb0300426f74"
        ),
        ["W1"],
    ) == "DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 TITLE 'Top' FOOTER 'Bot' COLOR W+/B,B+/BG"
    assert L.statement_source(
        bytes.fromhex(
            _POS
            + "0df8031f07f8033f07f8031f07f8031f07f8031f07f8031f07f8031f07f8031f"
            + "c0fcd90400446f6e65"
        ),
        ["W1"],
    ) == (
        'DEFINE WINDOW W1 FROM 1, 1 TO 10, 40 FOOTER "Done" '
        "COLOR W+/B,W+/BG,W+/B,W+/B,W+/B,W+/B,W+/B,W+/B"
    )
    # AT/SIZE + FONT + TITLE + FOOTER + ICON FILE
    assert L.statement_source(
        bytes.fromhex(
            "732cf7000005fcf80101fd07fcf80101fdd3fcf8020afd07fcf80228fd"
            "40fcfb0500417269616cfd07fcf80109fd"
            "27fcfb0300546f70fdc0fcfb0300426f74fdc412fcfb07006170702e69636f"
        ),
        ["W1"],
    ) == (
        "DEFINE WINDOW W1 AT 1, 1 SIZE 10, 40 FONT 'Arial', 9 "
        "TITLE 'Top' FOOTER 'Bot' ICON FILE 'app.ico'"
    )


@pytest.mark.parametrize(
    "bad_tail, pat",
    [
        # Bare 0x0d or comma-only 0x0d 0x07
        ("0d", "DEFINE WINDOW clause 0x0d unmeasured"),
        ("0d07", "DEFINE WINDOW clause 0x0d unmeasured"),
        # Wrong INT8 width (0x02 instead of 0x03) alone or after a comma
        ("0df8021f", "DEFINE WINDOW clause 0x0d unmeasured"),
        ("0df8031f07f8021f", "DEFINE WINDOW clause 0xf8 unmeasured"),
        # Invalid RGB arities (2-arg and 4-arg) and parenthesized COLOR expressions
        ("0d42fcf80101fd07fcf80102", "DEFINE WINDOW clause 0x0d unmeasured"),
        ("0d42fcf80101fd07fcf80102fd07fcf80103fd07fcf80104", "DEFINE WINDOW clause 0x0d unmeasured"),
        ("0dfcf8021ffd07fcf8023f", "DEFINE WINDOW clause 0x0d unmeasured"),
        # Duplicate COLOR or duplicate FOOTER
        ("0df8031f0df8033f", "duplicate DEFINE WINDOW clause"),
        ("c0fcfb010041fdc0fcfb010042", "duplicate DEFINE WINDOW clause"),
        # Bare FOOTER without an expression group
        ("c0", None),
    ],
)
def test_define_window_color_and_footer_malformed_negatives(bad_tail: str, pat: str | None):
    with pytest.raises(L.Unsupported, match=pat):
        L.statement_source(bytes.fromhex(_POS + bad_tail), ["W1"])
