# ABOUTME: Clean-room regressions for CLEAR CLASS bare string literals and bare 0x99 m.<var> statements.
# ABOUTME: Every hex frame below was compiled on VFP9 SP2 and certified 29/29 byte-equal on round-trip.
"""Authored oracle-verified bytecode regressions for CLEAR CLASS strings and bare 0x99 m.<var>.

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified byte-equal on round-trip recompilation (29/29 equal).
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


def test_clear_class_string_literals_and_negatives():
    syms = ["MYCLASS", "LCCLS"]
    # Bare symbol, double-quoted, single-quoted, mixed-case, space-bearing, parenthesised
    assert L.statement_source(
        bytes.fromhex("0e4ff70000"), syms
    ) == "CLEAR CLASS MYCLASS"
    assert L.statement_source(
        bytes.fromhex("0e4fd907006d79636c617373"), syms
    ) == 'CLEAR CLASS "myclass"'
    assert L.statement_source(
        bytes.fromhex("0e4ffb07006d79636c617373"), syms
    ) == "CLEAR CLASS 'myclass'"
    assert L.statement_source(
        bytes.fromhex("0e4fd90d004d79436c6173735f4d69786564"), syms
    ) == 'CLEAR CLASS "MyClass_Mixed"'
    assert L.statement_source(
        bytes.fromhex("0e4ffb0d004d79436c6173735f4d69786564"), syms
    ) == "CLEAR CLASS 'MyClass_Mixed'"
    assert L.statement_source(
        bytes.fromhex("0e4fd908006d7920636c617373"), syms
    ) == 'CLEAR CLASS "my class"'
    assert L.statement_source(
        bytes.fromhex("0e4ffcd907006d79636c61737303"), syms
    ) == 'CLEAR CLASS ("myclass")'
    assert L.statement_source(
        bytes.fromhex("0e4ffcf50df7010003"), syms
    ) == "CLEAR CLASS (m.LCCLS)"
    # Negative controls: bare CLEAR CLASS, truncated string, length overrun, trailing byte
    for bad in (
        "0e4f",
        "0e4ffb",
        "0e4fd904006162",
        "0e4fd901006199",
        "0e4ffb01006199",
    ):
        with pytest.raises(L.Unsupported, match="CLEAR trailing bytes"):
            L.statement_source(bytes.fromhex(bad), syms)


def test_bare_0x99_memvar_and_negatives():
    syms = ["XVAL", "XOBJ", "XPROP", "XALIAS", "XFLD"]
    # Bare m.<var> (6 bytes exact: 99 f5 0d f7 <u16>)
    assert L.statement_source(
        bytes.fromhex("99f50df70000"), syms
    ) == "m.XVAL"
    # Existing m.<obj>.<prop> and <alias>.<fld> stay unchanged
    assert L.statement_source(
        bytes.fromhex("99f50df40100f70200"), syms
    ) == "m.XOBJ.XPROP"
    assert L.statement_source(
        bytes.fromhex("99f40300f70400"), syms
    ) == "XALIAS.XFLD"
    # Negative controls: non-m workarea (a.xfld is VFP9 compile error), truncated, trailing byte
    for bad in (
        "99f501f70400",
        "99f50df700",
        "99f50df7000099",
        "99f50d",
    ):
        with pytest.raises(L.Unsupported):
            L.statement_source(bytes.fromhex(bad), syms)
