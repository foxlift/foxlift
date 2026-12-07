#!/usr/bin/env python3
# ABOUTME: Round-352 SQL fidelity tests for bare/designer CREATE [SQL] VIEW and VFP9 WITH (BUFFERING = ...).
# ABOUTME: Uses authored VFP9 SP2 bytecode streams only; safe for the public test allowlist.

"""SQL statement lifting regressions (r352):

1. `CREATE VIEW` / `CREATE SQL VIEW` bare (`13 c4`), prompt (`13 c4 cc`),
   designer (`13 c4 fb<view> [d2] [d1 fb<conn> [c2]]`), and
   `REMOTE AS <query>` (`13 c4 fb<view> d2 51 fb<query>`).
2. VFP9 `SELECT ... FROM/JOIN <table> [alias] WITH (BUFFERING = <lExpr>)`
   (`bb fc <expr> fd`) across single-table, multi-table comma, aliased,
   JOIN, name-expression, UNION, subquery, FORCE, and no-INTO SELECT forms.
"""

from __future__ import annotations

import pytest

from foxlift import lifter as L
from foxlift import schemas as S


def test_create_sql_view_bare_prompt_and_designer_forms() -> None:
    cases = [
        ("13c4", [], "CREATE SQL VIEW"),
        ("13c4cc", [], "CREATE SQL VIEW ?"),
        ("13c4fb06006d7976696577", ["MYVIEW"], "CREATE SQL VIEW myview"),
        ("13c4fb06006d7976696577d2", ["MYVIEW"], "CREATE SQL VIEW myview REMOTE"),
        (
            "13c4fb06006d7976696577d1fb06006d79636f6e6e",
            ["MYVIEW", "MYCONN"],
            "CREATE SQL VIEW myview CONNECTION myconn",
        ),
        (
            "13c4fb06006d7976696577d2d1fb06006d79636f6e6e",
            ["MYVIEW", "MYCONN"],
            "CREATE SQL VIEW myview REMOTE CONNECTION myconn",
        ),
        (
            "13c4fb06006d7976696577d2d1fb06006d79636f6e6ec2",
            ["MYVIEW", "MYCONN"],
            "CREATE SQL VIEW myview REMOTE CONNECTION myconn SHARE",
        ),
        (
            "13c4fb06006d7976696577d251fb100053454c454354202a2046524f4d207431",
            ["MYVIEW"],
            "CREATE SQL VIEW myview REMOTE AS SELECT * FROM t1",
        ),
        (
            "13c4fb06006d797669657751fb100053454c454354202a2046524f4d207431",
            ["MYVIEW"],
            "CREATE SQL VIEW myview AS SELECT * FROM t1",
        ),
    ]
    for hx, syms, want in cases:
        assert L.statement_source(bytes.fromhex(hx), syms) == want


def test_create_sql_view_invalid_forms_stay_refused() -> None:
    # Trailing garbage behind bare `13 c4`, SHARE without CONNECTION,
    # fc-group quoted/variable SQL VIEW designer names (`13 c4 fc ...`),
    # and `.vue` CREATE VIEW <name> (`13 d6 ...`) stay loudly refused.
    for hx, syms in [
        ("13c4c2", []),
        ("13c4fb06006d7976696577c2", ["MYVIEW"]),
        # CREATE SQL VIEW "v_q" / 'v_sq' / (lc_v) [REMOTE] [AS ...]
        ("13c4fcd90300765f71", []),
        ("13c4fcfb0400765f7371", []),
        ("13c4fcf7000003", ["LC_V"]),
        ("13c4fcd90300765f71fdd2", []),
        ("13c4fcf7000003fdd2", ["LC_V"]),
        ("13c4fcf7000003fd51fb100053454c454354202a2046524f4d207431", ["LC_V"]),
        # CREATE VIEW "v_q" / (lc_v) compiles to distinct 0xd6 (.vue) subcode
        ("13d6fcd90300765f71", []),
        ("13d6fcf7000003", ["LC_V"]),
    ]:
        with pytest.raises(L.Unsupported):
            L.statement_source(bytes.fromhex(hx), syms)


def test_sql_select_from_and_join_with_buffering() -> None:
    assert S.SQLSEL_FROM_WITH_BUFFERING == 0xBB
    cases = [
        (
            # SELECT col_a FROM tbl_buf WITH (BUFFERING = .T.) WHERE kind == "K" INTO ARRAY a_out
            "6f15fb070074626c5f627566bbfc61fdfcf70000fdc6fcf70200d901004b14fdbc04f70300",
            ["COL_A", "TBL_BUF", "KIND", "A_OUT"],
            'SELECT COL_A FROM tbl_buf WITH (BUFFERING = .T.) WHERE KIND == "K" INTO ARRAY A_OUT',
        ),
        (
            # SELECT col_a FROM tbl_buf WITH (BUFFERING = .F.) INTO CURSOR c_out
            "6f15fb070074626c5f627566bbfc2dfdfcf70000fdbcbdfb0500635f6f7574",
            ["COL_A", "TBL_BUF", "C_OUT"],
            "SELECT COL_A FROM tbl_buf WITH (BUFFERING = .F.) INTO CURSOR c_out",
        ),
        (
            # SELECT * FROM tbl_buf WITH (BUFFERING = l_flag) INTO CURSOR c_out
            "6f15fb070074626c5f627566bbfcf70100fdc7bcbdfb0500635f6f7574",
            ["TBL_BUF", "L_FLAG", "C_OUT"],
            "SELECT * FROM tbl_buf WITH (BUFFERING = L_FLAG) INTO CURSOR c_out",
        ),
        (
            # SELECT a.x FROM t1 a WITH (Buffering = .T.) INTO CURSOR c1
            "6f15fb0200743151f70100bbfc61fdfcf501f70000fdbcbdfb02006331",
            ["X", "A", "T1", "C1"],
            "SELECT A.X FROM t1 A WITH (BUFFERING = .T.) INTO CURSOR c1",
        ),
        (
            # JOIN with WITH (BUFFERING = ...) on both tables
            "6f15fb0200743151f70100bbfc61fdd4d2fb0200743251f70200bbfc2dfd20fcf501f70600f502f7060010fdfcf501f70000fd07fcf502f70300fdbcbdfb02006331",
            ["X", "A", "B", "Y", "T1", "T2", "ID", "C1"],
            "SELECT A.X, B.Y FROM t1 A WITH (BUFFERING = .T.) INNER JOIN t2 B WITH (BUFFERING = .F.) ON A.ID = B.ID INTO CURSOR c1",
        ),
        (
            # Comma-separated FROM list with WITH (BUFFERING = ...) on both tables
            "6f15fb02007431bbfc61fd07fb02007432bbfc2dfdfcf40000f70100fd07fcf40200f70300fdbcbdfb02006331",
            ["T1", "X", "T2", "Y", "C1"],
            "SELECT T1.X, T2.Y FROM t1 WITH (BUFFERING = .T.), t2 WITH (BUFFERING = .F.) INTO CURSOR c1",
        ),
        (
            # Name-expression FROM (lcTab) WITH (BUFFERING = .T.)
            "6f15fcf7010003fdbbfc61fdfcf70000fdbcbdfb02006331",
            ["X", "LCTAB", "C1"],
            "SELECT X FROM (LCTAB) WITH (BUFFERING = .T.) INTO CURSOR c1",
        ),
        (
            # UNION with WITH (BUFFERING = ...) in both arms
            "6fc4e810000015fb02007432bbfc2dfdfcf70000fd15fb02007431bbfc61fdfcf70000fdbcbdfb02006331",
            ["X", "T1", "T2", "C1"],
            "SELECT X FROM t1 WITH (BUFFERING = .T.) UNION SELECT X FROM t2 WITH (BUFFERING = .F.) INTO CURSOR c1",
        ),
        (
            # Subquery FROM WITH (BUFFERING = .T.)
            "6f15fb02007431fcf70000fdc6fcf70200e810000015fb02007432bbfc61fdfcf70200fdeaf8fdbcbdfb02006331",
            ["X", "T1", "ID", "T2", "C1"],
            "SELECT X FROM t1 WHERE ID IN (SELECT ID FROM t2 WITH (BUFFERING = .T.)) INTO CURSOR c1",
        ),
        (
            # No-INTO SELECT with WITH (BUFFERING = .T.)
            "6f15fb02007431bbfc61fdfcf70000",
            ["X", "T1"],
            "SELECT X FROM t1 WITH (BUFFERING = .T.)",
        ),
        (
            # FROM FORCE t1 WITH (BUFFERING = .T.)
            "6f15cafb02007431bbfc61fdfcf70000fdbcbdfb02006331",
            ["X", "T1", "C1"],
            "SELECT X FROM FORCE t1 WITH (BUFFERING = .T.) INTO CURSOR c1",
        ),
        (
            # LEFT JOIN without aliases
            "6f15fb02007431bbfc61fd58d2fb02007432bbfc2dfd20fcf40000f70300f40200f7030010fdfcf40000f70100fdbcbdfb02006331",
            ["T1", "X", "T2", "ID", "C1"],
            "SELECT T1.X FROM t1 WITH (BUFFERING = .T.) LEFT JOIN t2 WITH (BUFFERING = .F.) ON T1.ID = T2.ID INTO CURSOR c1",
        ),
    ]
    for hx, syms, want in cases:
        assert L.statement_source(bytes.fromhex(hx), syms) == want
