# ABOUTME: Round-348 clean-room regressions for DEFINE MENU FONT/STYLE, DEFINE WINDOW ICON FILE,
# ABOUTME: DEFINE PAD OF <sym> and NEGOTIATE pairs, bare ON [SELECTION] PAD, and system popup IDs.
"""Authored oracle-verified bytecode regressions (Round 348).

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified canonically equal on round-trip recompilation (62/62 equal).
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L
from foxlift import schemas as S


def test_define_menu_font_style_and_negatives():
    syms = ["XM1", "XW1"]
    assert L.statement_source(
        bytes.fromhex("731cf7000040fcfb0700436f7572696572"), syms
    ) == "DEFINE MENU XM1 FONT 'Courier'"
    assert L.statement_source(
        bytes.fromhex("731cf7000040fcfb0700436f7572696572fd07fcf8020c"), syms
    ) == "DEFINE MENU XM1 FONT 'Courier', 12"
    assert L.statement_source(
        bytes.fromhex(
            "731cf7000040fcfb0700436f7572696572fd07fcf8020cfd07fcf80101"
        ),
        syms,
    ) == "DEFINE MENU XM1 FONT 'Courier', 12, 1"
    assert L.statement_source(
        bytes.fromhex("731cf7000040fcd90500417269616cfd07fcf8020a"), syms
    ) == 'DEFINE MENU XM1 FONT "Arial", 10'
    assert L.statement_source(
        bytes.fromhex("731cf7000041fcfb01004e"), syms
    ) == "DEFINE MENU XM1 STYLE 'N'"
    assert L.statement_source(
        bytes.fromhex("731cf7000041fcd902004249"), syms
    ) == 'DEFINE MENU XM1 STYLE "BI"'
    # Full canonical combination (forward and reversed source compile identically)
    assert L.statement_source(
        bytes.fromhex(
            "731cf700000605c1fcf80102fd"
            "40fcfb0700436f7572696572fd07fcf8020afd"
            "41fcfb010042fd"
            "1dfcfb03006d7367fd"
            "0d4efcf80103fd"
            "c7fcfb010078fd"
            "17fb0600414c542b463107fcfb03006c626cfd"
            "16fcf7010003fdd2"
        ),
        syms,
    ) == (
        "DEFINE MENU XM1 BAR AT LINE 2 FONT 'Courier', 10 STYLE 'B' "
        "MESSAGE 'msg' COLOR SCHEME 3 MARK 'x' KEY ALT+F1, 'lbl' "
        "IN WINDOW (XW1) NOMARGIN"
    )
    # Negative controls: dangling FONT, 4th FONT arg, out-of-order STYLE before FONT
    with pytest.raises(L.Unsupported, match="DEFINE MENU FONT form"):
        L.statement_source(bytes.fromhex("731cf7000040"), syms)
    with pytest.raises(L.Unsupported, match="DEFINE MENU clause 0x07 unmeasured"):
        L.statement_source(
            bytes.fromhex(
                "731cf7000040fcfb0500417269616cfd07fcf8020afd"
                "07fcf80101fd07fcf80102"
            ),
            syms,
        )
    with pytest.raises(L.Unsupported, match="DEFINE MENU clause 0x40 unmeasured"):
        L.statement_source(
            bytes.fromhex("731cf7000041fcfb01004efd40fcfb0500417269616c"), syms
        )


def test_define_window_icon_file_font_charset_and_negatives():
    syms = ["XW1", "XPARENT", "MYICON", "ICO", "LCICON"]
    pos = "732cf7000015fcf80101fd07fcf80101fd28fcf8020afd07fcf8020afd"
    # Bare filename, subdirectory path, single-quoted, double-quoted, paren var, paren str
    assert L.statement_source(
        bytes.fromhex(pos + "c412fb0a006d7969636f6e2e69636f"), syms
    ) == "DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE myicon.ico"
    assert L.statement_source(
        bytes.fromhex(pos + "c412fb0e007375625c6d7969636f6e2e69636f"), syms
    ) == "DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE sub\\myicon.ico"
    assert L.statement_source(
        bytes.fromhex(pos + "c412fcfb0a006d7969636f6e2e69636f"), syms
    ) == "DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE 'myicon.ico'"
    assert L.statement_source(
        bytes.fromhex(pos + "c412fcd90a006d7969636f6e2e69636f"), syms
    ) == 'DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE "myicon.ico"'
    assert L.statement_source(
        bytes.fromhex(pos + "c412fcf7040003"), syms
    ) == "DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE (LCICON)"
    assert L.statement_source(
        bytes.fromhex(pos + "c412fcd90a006d7969636f6e2e69636f03"), syms
    ) == 'DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 ICON FILE ("myicon.ico")'
    # Combined with NAME, flags, TITLE, IN WINDOW, HALFHEIGHT
    assert L.statement_source(
        bytes.fromhex(
            "732cf700004af7000015fcf80100fd07fcf80100fd"
            "28fcf80214fd07fcf8023cfdc1bfbed5"
            "27fcfb070050726576696577fd16f70100c2"
            "c412fb0a006d7969636f6e2e69636f"
        ),
        syms,
    ) == (
        "DEFINE WINDOW XW1 FROM 0, 0 TO 20, 60 IN WINDOW XPARENT "
        "TITLE 'Preview' GROW FLOAT CLOSE ZOOM HALFHEIGHT NAME XW1 "
        "ICON FILE myicon.ico"
    )
    # 3-arg FONT (face, size, charset)
    assert L.statement_source(
        bytes.fromhex(
            pos + "40fcfb0500417269616cfd07fcf8020afd07fcf80101"
        ),
        syms,
    ) == "DEFINE WINDOW XW1 FROM 1, 1 TO 10, 10 FONT 'Arial', 10, 1"
    # Negative controls: missing FILE mark, truncated c4 12, unsafe bare path, duplicate ICON FILE
    for bad in (
        pos + "c4fce2f70300",
        pos + "c412",
        pos + "c412fb05006120622e69",
        pos + "c412fb0000",
    ):
        with pytest.raises(L.Unsupported, match="DEFINE WINDOW ICON form"):
            L.statement_source(bytes.fromhex(bad), syms)
    with pytest.raises(L.Unsupported, match="duplicate DEFINE WINDOW clause"):
        L.statement_source(
            bytes.fromhex(pos + "c412fb010061c412fb010062"), syms
        )


def test_define_pad_of_sym_and_negotiate_pairs_and_negatives():
    syms = ["XP1", "XM1"]
    # Bare user-menu symbol behind OF (c3 f7 <sym>)
    assert L.statement_source(
        bytes.fromhex("73bcf70000c3f7010022fcfb04004974656d"), syms
    ) == "DEFINE PAD XP1 OF XM1 PROMPT 'Item'"
    assert L.statement_source(
        bytes.fromhex(
            "73bcf70000c3f7010022fcd904004974656dfd"
            "1dfcd903004d7367fd0d4efcf80103fd"
            "17fb0500414c542b4907fcd90000"
        ),
        syms,
    ) == 'DEFINE PAD XP1 OF XM1 PROMPT "Item" MESSAGE "Msg" COLOR SCHEME 3 KEY ALT+I, ""'

    # NEGOTIATE single positions (all 4) and representative pairs across all 4x4 positions
    head = "73bcf70000c3ec0222fcfb04004974656dfd"
    for hx, want in (
        ("54cb", "NONE"),
        ("5458", "LEFT"),
        ("5455", "MIDDLE"),
        ("5459", "RIGHT"),
        ("54cb07cb", "NONE, NONE"),
        ("54cb0758", "NONE, LEFT"),
        ("54cb0755", "NONE, MIDDLE"),
        ("54cb0759", "NONE, RIGHT"),
        ("545807cb", "LEFT, NONE"),
        ("54580758", "LEFT, LEFT"),
        ("54550759", "MIDDLE, RIGHT"),
        ("54590755", "RIGHT, MIDDLE"),
    ):
        assert L.statement_source(bytes.fromhex(head + hx), syms) == (
            f"DEFINE PAD XP1 OF _MSYSMENU PROMPT 'Item' NEGOTIATE {want}"
        )

    # Combined system pad + MESSAGE + COLOR SCHEME + KEY + NEGOTIATE pair
    assert L.statement_source(
        bytes.fromhex(
            "73bcec04c3ec0222fcd906005c3c46696c65fd"
            "1dfcd9080046696c65206f7073fd"
            "0d4efcf80103fd"
            "17fb0500414c542b4607fcd90000fd"
            "545807cb"
        ),
        [],
    ) == (
        'DEFINE PAD _MSM_FILE OF _MSYSMENU PROMPT "\\<File" '
        'MESSAGE "File ops" NEGOTIATE LEFT, NONE COLOR SCHEME 3 KEY ALT+F, ""'
    )

    # Negative controls: bad/truncated NEGOTIATE, 3rd position, duplicate NEGOTIATE
    for bad in ("54", "5499", "545807", "54580799"):
        with pytest.raises(L.Unsupported, match="DEFINE PAD NEGOTIATE form"):
            L.statement_source(bytes.fromhex(head + bad), syms)
    with pytest.raises(L.Unsupported, match="DEFINE PAD clause 0x07 unmeasured"):
        L.statement_source(bytes.fromhex(head + "545807cb0759"), syms)
    with pytest.raises(L.Unsupported, match="duplicate DEFINE PAD clause"):
        L.statement_source(bytes.fromhex(head + "545854cb"), syms)


def test_bare_on_selection_pad_and_on_pad_and_negatives():
    syms = ["XP1", "XM1"]
    assert L.statement_source(
        bytes.fromhex("7bd0bcf70000c3f70100fb0000"), syms
    ) == "ON SELECTION PAD XP1 OF XM1"
    assert L.statement_source(
        bytes.fromhex("7bd0bcf70000c3ec02fb0000"), syms
    ) == "ON SELECTION PAD XP1 OF _MSYSMENU"
    assert L.statement_source(
        bytes.fromhex("7bd0bcec04c3ec02fb0000"), []
    ) == "ON SELECTION PAD _MSM_FILE OF _MSYSMENU"
    assert L.statement_source(
        bytes.fromhex("7bd0bcf70000c3fcf7010003fdfb0000"), syms
    ) == "ON SELECTION PAD XP1 OF (XM1)"
    assert L.statement_source(
        bytes.fromhex("7bbcf70000c3f70100fb0000"), syms
    ) == "ON PAD XP1 OF XM1"
    assert L.statement_source(
        bytes.fromhex("7bbcec04c3ec02fb0000"), []
    ) == "ON PAD _MSM_FILE OF _MSYSMENU"
    assert L.statement_source(
        bytes.fromhex("7bbcf70000c3fcf7010003fdfb0000"), syms
    ) == "ON PAD XP1 OF (XM1)"

    # Negative controls: non-empty handler, missing OF, unknown id, unparenthesised FC, unadopted MENU/POPUP
    for bad in (
        "7bd0bcf70000c3f70100fb0200444f",
        "7bd0bcf70000fb0000",
        "7bd0bcecfe00c3ec02fb0000",
        "7bd0bcf70000c3fcf70100fdfb0000",
        "7bd01cf70100fb0000",
        "7bd0c6f70100fb0000",
    ):
        with pytest.raises(L.Unsupported, match="ON 0x7b form unmeasured"):
            L.statement_source(bytes.fromhex(bad), syms)


def test_system_menu_popup_ids_and_negatives():
    syms = ["XP1"]
    assert S.MENU_POPUP_IDS[0x0D] == "_MSYSTEM"
    assert L.statement_source(
        bytes.fromhex("73c6ec0d0d4efcf80104fdcfc8cc"), []
    ) == "DEFINE POPUP _MSYSTEM COLOR SCHEME 4 SHADOW MARGIN RELATIVE"
    assert L.statement_source(
        bytes.fromhex(
            "7306fcf80101fdc3ec0d22fcd9040048656c70fd"
            "17fb0200463107fcd902004631"
        ),
        [],
    ) == 'DEFINE BAR 1 OF _MSYSTEM PROMPT "Help" KEY F1, "F1"'
    assert L.statement_source(
        bytes.fromhex("31bcf70000c3ec02bcc6ec0d"), syms
    ) == "ON PAD XP1 OF _MSYSMENU ACTIVATE POPUP _MSYSTEM"
    assert L.statement_source(
        bytes.fromhex("31d006fcf80101fdc3ec0dfb0800444f207868656c70"), []
    ) == "ON SELECTION BAR 1 OF _MSYSTEM DO xhelp"

    # All newly measured VFP9 system popup IDs lift in DEFINE BAR ... OF <syspopup>
    for pid, expected in (
        (0x0D, "_MSYSTEM"),
        (0x52, "_MDATA"),
        (0x64, "_MRECORD"),
        (0xA1, "_MREPORT"),
        (0xA2, "_MLABEL"),
        (0xA3, "_MBROWSE"),
        (0xB5, "_MSCREEN"),
        (0xC5, "_MWIZARDS"),
        (0xD1, "_MTABLE"),
    ):
        hx = f"7306fcf80101fdc3ec{pid:02x}22fcd9010078"
        assert L.statement_source(bytes.fromhex(hx), []) == (
            f'DEFINE BAR 1 OF {expected} PROMPT "x"'
        )

    # Negative control: unmeasured popup id still refused
    with pytest.raises(L.Unsupported, match="system-menu popup id 0xfe unmeasured"):
        L.statement_source(
            bytes.fromhex("7306fcf80101fdc3ecfe22fcd9010078"), []
        )
