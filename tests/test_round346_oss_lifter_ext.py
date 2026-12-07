# ABOUTME: Round-346 clean-room regressions for SHOW GET m.<var>, SQL INTO ARRAY path targets,
# ABOUTME: FLUSH IN <alias> [FORCE], and DISPLAY/LIST TABLES TO [FILE] [ADDITIVE] [NOCONSOLE].
"""Authored oracle-verified bytecode regressions (Round 346).

Every hex frame below was compiled from clean-room synthetic VFP9 SP2 inputs
and certified byte-equal on round-trip recompilation (29/29 equal).
"""
from __future__ import annotations

import pytest

from foxlift import lifter as L


def test_show_get_memvar_and_negatives():
    syms = ["QA"]
    assert L.statement_source(
        bytes.fromhex("80c1f50df70000"), syms
    ) == "SHOW GET m.QA"
    assert L.statement_source(
        bytes.fromhex("80c1f50df70000bf"), syms
    ) == "SHOW GET m.QA DISABLE"
    assert L.statement_source(
        bytes.fromhex("80c1f50df70000d6"), syms
    ) == "SHOW GET m.QA ENABLE"
    assert L.statement_source(
        bytes.fromhex("80c1f50df7000007fcf80102fdd622fcd902004869"), syms
    ) == 'SHOW GET m.QA, 2 PROMPT "Hi" ENABLE'
    # Negative controls: truncated memvar, wrong workarea byte, duplicate flag
    for hx in ("80c1f50d", "80c1f50ef70000"):
        with pytest.raises(L.Unsupported, match="SHOW GET name form"):
            L.statement_source(bytes.fromhex(hx), syms)
    with pytest.raises(L.Unsupported, match="statement lead 0x80 trailing bytes"):
        L.statement_source(bytes.fromhex("80c1f50df70000bfd6"), syms)


def test_sql_into_array_path_targets_and_negatives():
    syms = ["F1", "T1", "O1", "QA", "QB"]
    # SELECT f1 FROM t1 INTO ARRAY .qa
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04e2f70300"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY .QA"
    # SELECT f1 FROM t1 INTO ARRAY .qa NOFILTER
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04e2f70300cd"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY .QA NOFILTER"
    # SELECT f1 FROM t1 INTO ARRAY .qa.qb NOFILTER
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04e2f40300f70400cd"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY .QA.QB NOFILTER"
    # SELECT f1 FROM t1 INTO ARRAY o1.qa.qb
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04f40200f40300f70400"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY O1.QA.QB"
    # SELECT f1 FROM t1 INTO ARRAY _SCREEN.qa
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04e139f70300"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY _SCREEN.QA"
    # SELECT f1 FROM t1 INTO ARRAY _SCREEN.qa.qb
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04e139f40300f70400"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY _SCREEN.QA.QB"
    # SELECT f1 FROM t1 INTO ARRAY m.o1.qa
    assert L.statement_source(
        bytes.fromhex("6f15fb02007431fcf70000fdbc04f50df40200f70300"), syms
    ) == "SELECT F1 FROM t1 INTO ARRAY m.O1.QA"
    # Negative controls: truncated WITH or system-object INTO ARRAY
    for hx in (
        "6f15fb02007431fcf70000fdbc04e2",
        "6f15fb02007431fcf70000fdbc04e13a",
        "6f15fb02007431fcf70000fdbc04e139",
    ):
        with pytest.raises(L.Unsupported):
            L.statement_source(bytes.fromhex(hx), syms)


def test_flush_in_alias_and_negatives():
    syms = ["QA", "LCALIAS"]
    assert L.statement_source(bytes.fromhex("5b16f70000"), syms) == "FLUSH IN QA"
    assert L.statement_source(
        bytes.fromhex("5b16f70000ca"), syms
    ) == "FLUSH IN QA FORCE"
    assert L.statement_source(
        bytes.fromhex("5b16fcf7010003"), syms
    ) == "FLUSH IN (LCALIAS)"
    assert L.statement_source(
        bytes.fromhex("5b16fcf7010003fdca"), syms
    ) == "FLUSH IN (LCALIAS) FORCE"
    assert L.statement_source(bytes.fromhex("5b16f9010100"), syms) == "FLUSH IN 1"
    assert L.statement_source(
        bytes.fromhex("5b16f9010100ca"), syms
    ) == "FLUSH IN 1 FORCE"
    assert L.statement_source(
        bytes.fromhex("5b16fcd902007161fdca"), syms
    ) == 'FLUSH IN "qa" FORCE'
    # Negative controls: dangling IN, double FORCE, bad trailing byte
    for hx in ("5b16", "5b16f70000caca", "5b16f7000001"):
        with pytest.raises(L.Unsupported, match="statement lead 0x5b trailing bytes"):
            L.statement_source(bytes.fromhex(hx), syms)


def test_display_and_list_tables_and_negatives():
    syms = ["LCFILE"]
    assert L.statement_source(bytes.fromhex("1731"), syms) == "DISPLAY TABLES"
    assert L.statement_source(
        bytes.fromhex("17312812fb02007161"), syms
    ) == "DISPLAY TABLES TO qa"
    assert L.statement_source(
        bytes.fromhex("17312812fb0200716139"), syms
    ) == "DISPLAY TABLES TO qa NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("17312812fb0200716101"), syms
    ) == "DISPLAY TABLES TO qa ADDITIVE"
    assert L.statement_source(
        bytes.fromhex("17312812fb020071610139"), syms
    ) == "DISPLAY TABLES TO qa ADDITIVE NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("17312812fcd902007161fd39"), syms
    ) == 'DISPLAY TABLES TO "qa" NOCONSOLE'
    assert L.statement_source(
        bytes.fromhex("17312812fcf7000003fd39"), syms
    ) == "DISPLAY TABLES TO (LCFILE) NOCONSOLE"
    assert L.statement_source(
        bytes.fromhex("2b312812fb0200716139"), syms
    ) == "LIST TABLES TO qa NOCONSOLE"
    # Negative controls: bare LIST TABLES stays refused, unsafe bare target, doubled tail
    with pytest.raises(L.Unsupported, match="statement lead 0x2b"):
        L.statement_source(bytes.fromhex("2b31"), syms)
    for hx in ("17312812fb030061206239", "17312812fb020071613901", "17312812fb020071610101"):
        with pytest.raises(L.Unsupported, match="statement lead 0x17 trailing bytes"):
            L.statement_source(bytes.fromhex(hx), syms)
