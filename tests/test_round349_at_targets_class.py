# ABOUTME: Round-349 clean-room regressions for unified @ GET/EDIT lvalue targets
# ABOUTME: (memvar/workarea/WITH/system-object/member/subscript) and @ CLASS [NAME].
"""Authored oracle-verified bytecode regressions (Round 349).

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified byte-equal on round-trip recompilation.
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


@pytest.mark.parametrize(
    "hx, syms, expected",
    [
        (
            "04fcf80101fd07fcf80101fdc1f50df60000fcf80101fd16",
            ["AARR"],
            "@ 1, 1 GET m.AARR[1]",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f50df60000fcf80101fd07fcf80102fd03",
            ["AARR"],
            "@ 1, 1 GET m.AARR(1, 2)",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f50df40000f70100",
            ["O", "PROP"],
            "@ 1, 1 GET m.O.PROP",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f50df40000f60100fcf80101fd16",
            ["O", "AARR"],
            "@ 1, 1 GET m.O.AARR[1]",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f40000f60100fcf80101fd16",
            ["O", "AARR"],
            "@ 1, 1 GET O.AARR[1]",
        ),
        (
            "04fcf80101fd07fcf80101fdc1e2f70000",
            ["PROP"],
            "@ 1, 1 GET .PROP",
        ),
        (
            "04fcf80101fd07fcf80101fdc1e2f60000fcf80101fd16",
            ["AARR"],
            "@ 1, 1 GET .AARR[1]",
        ),
        (
            "04fcf80101fd07fcf80101fdc1e139f70000",
            ["PROP"],
            "@ 1, 1 GET _SCREEN.PROP",
        ),
        (
            "04fcf80101fd07fcf80101fdc1e139f60000fcf80101fd16",
            ["AARR"],
            "@ 1, 1 GET _SCREEN.AARR[1]",
        ),
        (
            "04fcf80101fd07fcf80101fdc1f501f70000",
            ["FLD"],
            "@ 1, 1 GET a.FLD",
        ),
        (
            "04fcf80101fd07fcf80101fd34f50df60000fcf80101fd16d3fcf80103fd07fcf80214",
            ["AARR"],
            "@ 1, 1 EDIT m.AARR[1] SIZE 3, 20",
        ),
    ],
)
def test_at_get_edit_unified_targets(hx: str, syms: list[str], expected: str) -> None:
    assert L.statement_source(bytes.fromhex(hx), syms) == expected


@pytest.mark.parametrize(
    "hx, syms, expected",
    [
        (
            "04fcf80101fd07fcf80101fd4ffb05006d79636c73",
            ["MYCLS"],
            "@ 1, 1 CLASS mycls",
        ),
        (
            "04fcf80101fd07fcf80101fd4ffb05006d79636c734af70100",
            ["MYCLS", "OOBJ"],
            "@ 1, 1 CLASS mycls NAME OOBJ",
        ),
        (
            "04fcf80101fd07fcf80101fd4ffcf7000003fd4afcf7010003",
            ["LCCLS", "LCNAME"],
            "@ 1, 1 CLASS (LCCLS) NAME (LCNAME)",
        ),
        (
            "04fcf80101fd07fcf80101fd4ffb05006d79636c734af40100f70200",
            ["MYCLS", "O", "SUB"],
            "@ 1, 1 CLASS mycls NAME O.SUB",
        ),
    ],
)
def test_at_class_command(hx: str, syms: list[str], expected: str) -> None:
    assert L.statement_source(bytes.fromhex(hx), syms) == expected


def test_at_target_and_class_negatives() -> None:
    syms = ["O", "PROP", "AARR"]
    # Truncated target, unmapped workarea byte (0x0e), unmapped sysobj (0xff),
    # dangling member hop, and invalid subscript closer (0x99).
    for hx in (
        "04fcf80101fd07fcf80101fdc1",
        "04fcf80101fd07fcf80101fdc1f50d",
        "04fcf80101fd07fcf80101fdc1f50ef70000",
        "04fcf80101fd07fcf80101fdc1e1fff70000",
        "04fcf80101fd07fcf80101fdc1e2",
        "04fcf80101fd07fcf80101fdc1f50df40000",
        "04fcf80101fd07fcf80101fdc1f50df60200fcf80101fd99",
    ):
        with pytest.raises(L.Unsupported, match="@ GET var form"):
            L.statement_source(bytes.fromhex(hx), syms)

    # @ CLASS missing operand
    with pytest.raises(L.Unsupported, match="@ CLASS operand missing"):
        L.statement_source(bytes.fromhex("04fcf80101fd07fcf80101fd4f"), syms)

    # @ CLASS with unmeasured trailing clause
    with pytest.raises(L.Unsupported, match="@ clause 0x99 unmeasured"):
        L.statement_source(
            bytes.fromhex("04fcf80101fd07fcf80101fd4ffb05006d79636c7399"),
            ["MYCLS"],
        )
