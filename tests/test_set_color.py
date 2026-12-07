# ABOUTME: Authored VFP9 SP2 tests for the SET COLOR family (SET COLOR TO, SET COLOR OF
# ABOUTME: SCHEME, SET COLOR OF <area>, SET COLOR SET TO) and negative refusal boundaries.

import pytest

from foxlift import lifter as L


def _src(stream_hex: str, syms: list[str] = ()) -> str:
    return L.statement_source(bytes.fromhex(stream_hex), list(syms))


# Independently authored SET COLOR frames measured against native VFP9 SP2
# and round-trip verified for canonical bytecode equality.
MEASURED_CASES = [
    ("sc_on", "470720", [], "SET COLOR ON"),
    ("sc_off", "47071f", [], "SET COLOR OFF"),
    ("sc_to_bare", "470728", [], "SET COLOR TO"),
    ("sc_to_one", "470728f8031f", [], "SET COLOR TO W+/B"),
    ("sc_to_multi", "470728f8031f07f8033f07f8031e07", [],
     "SET COLOR TO W+/B,W+/BG,GR+/B,"),
    ("sc_to_skip_lead", "47072807f8033f", [], "SET COLOR TO ,W+/BG"),
    ("sc_to_skip_mid", "470728f8031f0707f8031c", [], "SET COLOR TO W+/B,,R+/B"),
    ("sc_to_trail_comma", "470728f8031f07", [], "SET COLOR TO W+/B,"),
    ("sc_to_only_comma", "47072807", [], "SET COLOR TO ,"),
    ("sc_to_star", "470728f8039f07f803de", [], "SET COLOR TO W+/B*,GR+/RB*"),
    ("sc_to_rgb6",
     "47072842fcf803fffd07fcf80100fd07fcf80100fd07fcf80100fd07fcf80100fd07fcf803ff",
     [], "SET COLOR TO RGB(255, 0, 0, 0, 0, 255)"),
    ("sc_to_rgb3", "47072842fcf803fffd07fcf80100fd07fcf80100", [],
     "SET COLOR TO RGB(255, 0, 0)"),
    ("sc_to_rgb_skip", "47072842070707fcf80100fd07fcf80100fd07fcf803ff", [],
     "SET COLOR TO RGB(, , , 0, 0, 255)"),
    ("sc_to_mix_rgb",
     "470728f8031f0742fcf80100fd07fcf803fffd07fcf80100fd07fcf80100fd07fcf80100fd07fcf80100",
     [], "SET COLOR TO W+/B,RGB(0, 255, 0, 0, 0, 0)"),
    ("sc_to_expr", "470728fcf7000003", ["LCCOL"], "SET COLOR TO (LCCOL)"),
    ("sc_to_str", "470728fb0400572b2f42", [], "SET COLOR TO 'W+/B'"),
    ("sc_to_dq", "470728d90400572b2f42", [], 'SET COLOR TO "W+/B"'),
    ("sch_bare", "4707c34efcf80214fd28", [], "SET COLOR OF SCHEME 20 TO"),
    ("sch_one", "4707c34efcf80214fd28f8031f", [],
     "SET COLOR OF SCHEME 20 TO W+/B"),
    ("sch_10",
     "4707c34efcf80214fd28f8031f07f8033f07f8031e07f8031e07f8031c"
     "07f8036f07f8035e07f8030807f8031e07f8031c",
     [],
     "SET COLOR OF SCHEME 20 TO W+/B,W+/BG,GR+/B,GR+/B,R+/B,W+/GR,GR+/RB,N+,GR+/B,R+/B"),
    ("sch_11",
     "4707c34efcf80214fd28f8031f07f8031f07f8031f07f8031f07f8031f"
     "07f8033f07f8031f07f8031f07f8031f07f8031f07f8031f",
     [],
     "SET COLOR OF SCHEME 20 TO W+/B,W+/B,W+/B,W+/B,W+/B,W+/BG,W+/B,W+/B,W+/B,W+/B,W+/B"),
    ("sch_skip", "4707c34efcf80214fd2807f8033f0707f8031c", [],
     "SET COLOR OF SCHEME 20 TO ,W+/BG,,R+/B"),
    ("sch_trail_comma", "4707c34efcf80214fd28f8031f07", [],
     "SET COLOR OF SCHEME 20 TO W+/B,"),
    ("sch_only_comma", "4707c34efcf80214fd2807", [],
     "SET COLOR OF SCHEME 20 TO ,"),
    ("sch_star", "4707c34efcf80214fd28f8039f07f8039e", [],
     "SET COLOR OF SCHEME 20 TO W+/B*,GR+/B*"),
    ("sch_rgb_mix",
     "4707c34efcf80214fd2842fcf803fffd07fcf80100fd07fcf80100fd07fcf80100"
     "fd07fcf80100fd07fcf803fffd07f8031f0742fcf80100fd07fcf80380fd07fcf80100",
     [],
     "SET COLOR OF SCHEME 20 TO RGB(255, 0, 0, 0, 0, 255),W+/B,RGB(0, 128, 0)"),
    ("sch_rgb_skip",
     "4707c34efcf80214fd2842070707fcf80100fd07fcf80100fd07fcf803ff",
     [], "SET COLOR OF SCHEME 20 TO RGB(, , , 0, 0, 255)"),
    ("sch_rgb3_rgb3",
     "4707c34efcf80214fd2842fcf803fffd07fcf80100fd07fcf80100fd07"
     "42fcf80100fd07fcf803fffd07fcf80100",
     [], "SET COLOR OF SCHEME 20 TO RGB(255, 0, 0),RGB(0, 255, 0)"),
    ("sch_rgb3_skip",
     "4707c34efcf80214fd2842fcf803fffd07fcf80100fd07fcf80100fd0707f8031f",
     [], "SET COLOR OF SCHEME 20 TO RGB(255, 0, 0),,W+/B"),
    ("sch_to_sch", "4707c34efcf80214fd284efcf80101", [],
     "SET COLOR OF SCHEME 20 TO SCHEME 1"),
    ("sch_var_to_var", "4707c34efcf70000fd284efcf70100", ["NSCH", "NSRC"],
     "SET COLOR OF SCHEME NSCH TO SCHEME NSRC"),
    ("sch_expr_num", "4707c34efcf70000f801010603fd28f8031f07f8030c", ["NSCH"],
     "SET COLOR OF SCHEME (NSCH + 1) TO W+/B,R+"),
    ("sch_to_expr", "4707c34efcf80214fd28fcf7000003", ["LCCOL"],
     "SET COLOR OF SCHEME 20 TO (LCCOL)"),
    ("sch_to_str", "4707c34efcf80214fd28fb0400572b2f42", [],
     "SET COLOR OF SCHEME 20 TO 'W+/B'"),
    ("sch_to_dq", "4707c34efcf80214fd28d90400572b2f42", [],
     'SET COLOR OF SCHEME 20 TO "W+/B"'),
    ("sch_n_plus", "4707c34efcf80214fd28f80308", [],
     "SET COLOR OF SCHEME 20 TO N+"),
    ("sch_n_slash_n", "4707c34efcf80214fd28f80300", [],
     "SET COLOR OF SCHEME 20 TO N"),
    ("of_normal", "4707c3d628f8031f", [], "SET COLOR OF NORMAL TO W+/B"),
    ("of_normal_bare", "4707c3d628", [], "SET COLOR OF NORMAL TO"),
    ("of_normal_rgb",
     "4707c3d62842fcf803fffd07fcf80100fd07fcf80100fd07fcf80100fd07fcf80100fd07fcf803ff",
     [], "SET COLOR OF NORMAL TO RGB(255, 0, 0, 0, 0, 255)"),
    ("of_normal_expr", "4707c3d628fcf7000003", ["LCCOL"],
     "SET COLOR OF NORMAL TO (LCCOL)"),
    ("of_messages", "4707c31d28f8031f", [], "SET COLOR OF MESSAGES TO W+/B"),
    ("of_titles", "4707c32728f8031f", [], "SET COLOR OF TITLES TO W+/B"),
    ("of_box", "4707c33728f8031f", [], "SET COLOR OF BOX TO W+/B"),
    ("of_highlight", "4707c3c028f8031f", [], "SET COLOR OF HIGHLIGHT TO W+/B"),
    ("of_information", "4707c3c128f8031f", [],
     "SET COLOR OF INFORMATION TO W+/B"),
    ("of_fields", "4707c31128f8031f", [], "SET COLOR OF FIELDS TO W+/B"),
    ("of_fields_str", "4707c31128fb0400572b2f42", [],
     "SET COLOR OF FIELDS TO 'W+/B'"),
    ("set_bare", "4707ca28", [], "SET COLOR SET TO"),
    ("set_name", "4707ca28f70000", ["MYCOLORSET"],
     "SET COLOR SET TO MYCOLORSET"),
    ("set_expr", "4707ca28fcf7000003", ["LCSET"], "SET COLOR SET TO (LCSET)"),
    ("set_str", "4707ca28fb0a006d79636f6c6f72736574", [],
     "SET COLOR SET TO 'mycolorset'"),
    ("set_dq", "4707ca28d90a006d79636f6c6f72736574", [],
     'SET COLOR SET TO "mycolorset"'),
]


@pytest.mark.parametrize("label,stream_hex,syms,expected", MEASURED_CASES,
                         ids=[c[0] for c in MEASURED_CASES])
def test_set_color_measured_forms(label, stream_hex, syms, expected):
    assert _src(stream_hex, syms) == expected


@pytest.mark.parametrize("stream_hex,syms,match", [
    # Unknown SET COLOR sub-opcodes
    ("470799", [], "SET variant outside forced subset"),
    ("47079928", [], "SET variant outside forced subset"),
    # Unknown SET COLOR OF target or missing TO
    ("4707c39928f8031f", [], "SET variant outside forced subset"),
    ("4707c34efcf80214fd", [], "SET variant outside forced subset"),
    ("4707c34e28", [], "SET variant outside forced subset"),
    ("4707c3d6", [], "SET variant outside forced subset"),
    # Invalid SCHEME after SET COLOR OF <area> TO
    ("4707c3d6284efcf80101", [], "SET variant outside forced subset"),
    # Missing fc or trailing bytes on TO SCHEME <m>
    ("4707c34efcf80214fd284e", [], "SET variant outside forced subset"),
    ("4707c34efcf80214fd284efcf80101fd99", [], "SET trailing bytes"),
    # Truncated color code, malformed RGB, or trailing garbage in pair list
    ("470728f803", [], "SET variant outside forced subset"),
    ("470728420707", [], "SET variant outside forced subset"),
    ("470728f8031f99", [], "SET trailing bytes"),
    ("4707c34efcf80214fd28f8031f99", [], "SET trailing bytes"),
    # Truncated or trailing string literal
    ("470728fb05004142", [], "SET variant outside forced subset"),
    ("470728fb01004199", [], "SET trailing bytes"),
    ("4707ca28fb05004142", [], "SET variant outside forced subset"),
    ("4707ca28fb01004199", [], "SET trailing bytes"),
    # SET COLOR SET missing TO, invalid operand, or trailing byte
    ("4707ca", [], "SET variant outside forced subset"),
    ("4707ca28f8031f", [], "SET variant outside forced subset"),
    ("4707ca28f7000099", ["MYSET"], "SET trailing bytes"),
])
def test_set_color_refusals(stream_hex, syms, match):
    with pytest.raises(L.Unsupported, match=match):
        _src(stream_hex, syms)
