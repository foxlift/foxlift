# ABOUTME: Round-352 clean-room regressions for @ GET WINDOW (0x2c) without OPEN and
# ABOUTME: @ GET SPINNER omitted operand slots (e.g. SPINNER 1, , 100 / SPINNER , 0, 100).
"""Authored oracle-verified bytecode regressions (Round 352).

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and verified for exact symbol-order preservation and round-trip parity.
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


@pytest.mark.parametrize(
    "hx, syms, expected",
    [
        (
            "04fcf80101fd07fcf80101fdc1f700002cf70100",
            ["MMEMO", "WMEMO"],
            "@ 1, 1 GET MMEMO WINDOW WMEMO",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f700002cfcf7010003",
            ["MMEMO", "LCWIN"],
            "@ 1, 1 GET MMEMO WINDOW (LCWIN)",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f700002afcf70200fdd2fcf70300fd2cf70100",
            ["MMEMO", "WMEMO", "LOK", "LW"],
            "@ 1, 1 GET MMEMO WINDOW WMEMO VALID LOK WHEN LW",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f700002afcf70200fdd2fcf70100fd2cf70300",
            ["MMEMO", "LW", "LOK", "WMEMO"],
            "@ 1, 1 GET MMEMO WHEN LW VALID LOK WINDOW WMEMO",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f700001dfcf70200fd10fcf70100fd2cfcf7030003",
            ["MMEMO", "CE", "CM", "LCWIN"],
            "@ 1, 1 GET MMEMO ERROR CE MESSAGE CM WINDOW (LCWIN)",
        ),
    ],
)
def test_at_get_window_without_open(hx: str, syms: list[str], expected: str) -> None:
    assert L.statement_source(bytes.fromhex(hx), syms) == expected


@pytest.mark.parametrize(
    "hx, syms, expected",
    [
        (
            "04fcf80101fd07fcf80101fdc1f70000be07fcf80100fd07fcf80364",
            ["NVAL"],
            "@ 1, 1 GET NVAL SPINNER , 0, 100",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f70000be0707fcf80364",
            ["NVAL"],
            "@ 1, 1 GET NVAL SPINNER , , 100",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f70000befcf80101fd0707fcf80364",
            ["NVAL"],
            "@ 1, 1 GET NVAL SPINNER 1, , 100",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f70000befcf80101fd0707fcf80364fd2afcf70100",
            ["NVAL", "LOK"],
            "@ 1, 1 GET NVAL SPINNER 1, , 100 VALID LOK",
        ),
    ],
)
def test_at_get_spinner_omitted_slots(hx: str, syms: list[str], expected: str) -> None:
    assert L.statement_source(bytes.fromhex(hx), syms) == expected


def test_at_window_and_spinner_negatives() -> None:
    syms = ["X", "W"]
    # Truncated WINDOW (0x2c with no operand)
    with pytest.raises(L.Unsupported, match="@ GET WINDOW form"):
        L.statement_source(bytes.fromhex("04fcf80101fd07fcf80101fdc1f700002c"), syms)
    # @ EDIT does not accept WINDOW (0x2c)
    with pytest.raises(L.Unsupported, match="@ clause 0x2c unmeasured"):
        L.statement_source(bytes.fromhex("04fcf80101fd07fcf80101fd34f700002cf70100"), syms)
    # SPINNER with 3 consecutive commas / trailing empty 3rd slot refuses cleanly
    with pytest.raises(L.Unsupported, match="expected fc-wrapped expression"):
        L.statement_source(bytes.fromhex("04fcf80101fd07fcf80101fdc1f70000be0707"), syms)
    with pytest.raises(L.Unsupported, match="expected fc-wrapped expression"):
        L.statement_source(bytes.fromhex("04fcf80101fd07fcf80101fdc1f70000be070707"), syms)
