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
        ("13c4d2", [], "CREATE SQL VIEW REMOTE"),
        ("13c4ccd2", [], "CREATE SQL VIEW ? REMOTE"),
        ("13c4d1fb06006d79636f6e6e", ["MYCONN"], "CREATE SQL VIEW CONNECTION myconn"),
        ("13c4d2d1fb06006d79636f6e6e", ["MYCONN"], "CREATE SQL VIEW REMOTE CONNECTION myconn"),
        ("13c4ccd1fb06006d79636f6e6e", ["MYCONN"], "CREATE SQL VIEW ? CONNECTION myconn"),
        (
            "13c4ccd2d1fb06006d79636f6e6ec2",
            ["MYCONN"],
            "CREATE SQL VIEW ? REMOTE CONNECTION myconn SHARE",
        ),
        ("13c4fb06006d7976696577", ["MYVIEW"], "CREATE SQL VIEW myview"),
        ("13c4fb06006d7976696577d2", ["MYVIEW"], "CREATE SQL VIEW myview REMOTE"),
        (
            "13c4fb06006d7976696577d1fb06006d79636f6e6e",
            ["MYVIEW", "MYCONN"],
            "CREATE SQL VIEW myview CONNECTION myconn",
        ),
        (
            "13c4fb06006d7976696577d1fb01003fc2",
            ["MYVIEW"],
            "CREATE SQL VIEW myview CONNECTION ? SHARE",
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


def test_create_sql_view_quoted_and_expression_names() -> None:
    cases = [
        ("13c4fcd90300765f71", [], 'CREATE SQL VIEW "v_q"'),
        ("13c4fcfb0400765f7371", [], "CREATE SQL VIEW 'v_sq'"),
        ("13c4fcf7000003", ["LC_V"], "CREATE SQL VIEW (LC_V)"),
        ("13c4fcf50df7000003", ["LC_V"], "CREATE SQL VIEW (m.LC_V)"),
        ("13c4fcf40000f7010003", ["THIS", "CV"], "CREATE SQL VIEW (THIS.CV)"),
        ("13c4fcf70000d9020076310603", ["LC_P"], 'CREATE SQL VIEW (LC_P + "v1")'),
        ("13c4fcd9010061d901006206", [], 'CREATE SQL VIEW "a" + "b"'),
        ("13c4fc43f700009b", ["LC_V"], "CREATE SQL VIEW ALLTRIM(LC_V)"),
        ("13c4fcd90300765f71fdd2", [], 'CREATE SQL VIEW "v_q" REMOTE'),
        ("13c4fcf7000003fdd2", ["LC_V"], "CREATE SQL VIEW (LC_V) REMOTE"),
        (
            "13c4fcd90300765f71fdd1fcd90300635f71",
            [],
            'CREATE SQL VIEW "v_q" CONNECTION "c_q"',
        ),
        (
            "13c4fcfb0400765f7371fdd1fcfb0400635f7371",
            [],
            "CREATE SQL VIEW 'v_sq' CONNECTION 'c_sq'",
        ),
        (
            "13c4fcf7000003fdd2d1fcf7010003fdc2",
            ["LC_V", "LC_C"],
            "CREATE SQL VIEW (LC_V) REMOTE CONNECTION (LC_C) SHARE",
        ),
        (
            "13c4fcf7000003fd51fb100053454c454354202a2046524f4d207431",
            ["LC_V"],
            "CREATE SQL VIEW (LC_V) AS SELECT * FROM t1",
        ),
        (
            "13c4fcd90300765f71fdd2d1fcd90300635f71fdc251fb100053454c454354202a2046524f4d207431",
            [],
            'CREATE SQL VIEW "v_q" REMOTE CONNECTION "c_q" SHARE AS SELECT * FROM t1',
        ),
        (
            "13c4fb06006d7976696577d1fcf7010003fdc2",
            ["MYVIEW", "LC_C"],
            "CREATE SQL VIEW myview CONNECTION (LC_C) SHARE",
        ),
    ]
    for hx, syms, want in cases:
        assert L.statement_source(bytes.fromhex(hx), syms) == want


def test_create_vue_view_native_forms() -> None:
    cases = [
        ("13d6cc", [], "CREATE VIEW ?"),
        ("13d6fb05006d79767565", ["MYVUE"], "CREATE VIEW myvue"),
        ("13d6fb09006d797675652e767565", ["MYVUE", "VUE"], "CREATE VIEW myvue.vue"),
        ("13d6fb0e00646972315c6d797675652e767565", ["DIR1"], "CREATE VIEW dir1\\myvue.vue"),
        ("13d6fcd90300765f71", [], 'CREATE VIEW "v_q"'),
        ("13d6fcd90700765f712e767565", [], 'CREATE VIEW "v_q.vue"'),
        ("13d6fcfb0400765f7371", [], "CREATE VIEW 'v_sq'"),
        ("13d6fcf7000003", ["LC_V"], "CREATE VIEW (LC_V)"),
        ("13d6fcf50df7000003", ["LC_V"], "CREATE VIEW (m.LC_V)"),
        ("13d6fcf40000f7010003", ["THIS", "CV"], "CREATE VIEW (THIS.CV)"),
        ("13d6fcf70000d904002e7675650603", ["LC_P"], 'CREATE VIEW (LC_P + ".vue")'),
        ("13d6fcd9010061d904002e76756506", [], 'CREATE VIEW "a" + ".vue"'),
        ("13d6fc43f700009b", ["LC_V"], "CREATE VIEW ALLTRIM(LC_V)"),
    ]
    for hx, syms, want in cases:
        assert L.statement_source(bytes.fromhex(hx), syms) == want


def test_create_sql_view_and_vue_invalid_forms_stay_refused() -> None:
    # Malformed CREATE SQL VIEW (`13 c4`) and CREATE VIEW (`13 d6`) streams stay loudly refused.
    for hx, syms in [
        # SHARE without CONNECTION
        ("13c4c2", []),
        ("13c4fb06006d7976696577c2", ["MYVIEW"]),
        ("13c4fcd90300765f71fdc2", []),
        ("13c4fcf7000003fdc2", ["LC_V"]),
        # Ungrouped d9 name, empty bare fb name, bare unparenthesised Sym inside fc, truncated fc
        ("13c4d90300765f71", []),
        ("13c4fb0000", []),
        ("13c4fb0300612062", []),
        ("13c4fcf70000", ["LC_V"]),
        ("13c4fc", []),
        # Missing / malformed CONNECTION name, AS without view name, AS with missing query
        ("13c4fb06006d7976696577d1", ["MYVIEW"]),
        ("13c4fb06006d7976696577d1d90300635f71", ["MYVIEW"]),
        ("13c4fb06006d7976696577d1fcf70100", ["MYVIEW", "LC_C"]),
        ("13c451fb100053454c454354202a2046524f4d207431", []),
        ("13c4cc51fb100053454c454354202a2046524f4d207431", []),
        ("13c4fb06006d797669657751", ["MYVIEW"]),
        # Malformed `.vue` CREATE VIEW (`13 d6`): bare 13 d6, ungrouped d9, empty/space fb,
        # bare Sym inside fc, truncated fc, and any trailing bytes
        ("13d6", []),
        ("13d6d90300765f71", []),
        ("13d6fb0000", []),
        ("13d6fb0300612062", []),
        ("13d6fcf70000", ["LC_V"]),
        ("13d6fc", []),
        ("13d6cc01", []),
        ("13d6fb05006d79767565d2", ["MYVUE"]),
        ("13d6fcd90300765f71fdd2", []),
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
