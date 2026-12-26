# ABOUTME: Screen and menu commands FoxPro 2.x programs spend, read from the VFP9 oracle's streams.
# ABOUTME: Each row is an authored statement and the stream VFP9 compiled it to (final fd stripped).

import pytest

from foxlift import container, lifter

SYMS = ["A", "B", "C"]

CASES = [
    ('BROWSE COLOR "W/B"', "09 0d d9 03 00 57 2f 42"),
    ("BROWSE COLOR ,,W/B", "09 0d 07 07 f8 03 17"),
    ("BROWSE NOWAIT SAVE COLOR SCHEME 8 NORMAL", "09 3a 25 0d 4e fc f8 01 08 fd d6"),
    ("BROWSE FREEZE A.B", "09 c0 f5 01 f7 01 00"),
    ("HIDE MENU A, B", "87 1c f7 00 00 07 f7 01 00"),
    ("SHOW MENU (A)", "80 1c fc f7 00 00 03"),
    ("HIDE POPUP ALL", "87 c6 03"),
    ("SHOW POPUP A SAVE", "80 c6 25 f7 00 00"),
    ("SHOW GETS LEVEL 1 DISABLE", "80 c2 c3 fc f8 01 01 fd bf"),
    ("SHOW GETS DISABLE WINDOW A", "80 c2 bf 2c f7 00 00"),
    ("SHOW GET A, 2 LEVEL 1 ENABLE", "80 c1 f7 00 00 07 fc f8 01 02 fd c3 fc f8 01 01 fd d6"),
    ("ON KEY LABEL CHR(A) DO X", "31 17 32 fc 43 f7 00 00 20 fd fb 04 00 44 4f 20 58"),
    ("SET FUNCTION 1 TO A", "47 1d fc f8 01 01 fd 28 fc f7 00 00"),
    ("SET FUNCTION 1 TO", "47 1d fc f8 01 01 fd 28"),
    ("SET MESSAGE WINDOW A", "47 26 2c f7 00 00"),
    ("SET MESSAGE TO 24 CENTER", "47 26 28 fc f8 02 18 fd bd"),
    ("SET MESSAGE TO 24 LEFT", "47 26 28 fc f8 02 18 fd 58"),
    ("SET BLINK OFF", "47 56 1f"),
    ("SET SHADOWS ON", "47 52 20"),
    ("SET RELATION OFF INTO 3", "47 2d 1f bc f9 01 03 00"),
    ("SET RELATION OFF INTO C", "47 2d 1f bc f8 01 03"),
    ('@ $, $ + 1 SAY "a"',
     "04 fc 43 15 fd 07 fc 43 13 f8 01 01 06 fd c4 fc d9 01 00 61"),
    ("? 'a',", "02 f8 03 01 fc fb 01 00 61 fd 07"),
    ("LIST OFF A TO PRINTER NOCONSOLE", "2b 28 21 1f 39 f8 03 01 f7 00 00"),
    ("SUM A, B", "4b fc f7 00 00 fd 07 fc f7 01 00"),
    ("ON KEY DO X", "31 17 fb 04 00 44 4f 20 58"),
    ("BROWSE FIELDS 'A' = B", "09 11 fb 01 00 41 10 fc f7 01 00"),
    ('@ 1, 2 EDIT A SIZE 3, 35 PICTURE "K" SCROLL',
     "04 fc f8 01 01 fd 07 fc f8 01 02 fd 34 f7 00 00 d3 fc f8 01 03 fd 07 fc f8 02 23 fd "
     "c2 fc d9 01 00 4b fd ce"),
    ("DEFINE WINDOW A FROM 1, 0 TO 2, 9 'x', 'y'",
     "73 2c f7 00 00 15 fc f8 01 01 fd 07 fc f8 01 00 fd 28 fc f8 01 02 fd 07 fc f8 01 09 fd "
     "fc fb 01 00 78 fd 07 fc fb 01 00 79"),
    ("SELECT 07", "46 f9 02 07 00"),
    ("USE caf\xe9", "51 fb 04 00 63 61 66 e9"),
    ("MOVE WINDOW A BY 0.5, 1", "7a 2c f7 00 00 38 e7 00 80 00 00 07 fc f8 01 01"),
]


@pytest.mark.parametrize("source,stream", CASES, ids=[c[0] for c in CASES])
def test_statement_reads_back(source, stream):
    statement = container.Statement(0, 0, bytes.fromhex(stream), None, True)
    section = container.Section(0, 0, "u16", [statement], SYMS, True)
    assert lifter.lift_section(section) == [source]
