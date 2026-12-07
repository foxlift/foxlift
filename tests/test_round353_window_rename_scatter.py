# ABOUTME: Round-353 authored VFP9 SP2 syntax laws: quoted window names, SET COMPATIBLE PROMPT/NOPROMPT,
# ABOUTME: SCATTER/GATHER NAME (expr)/m.o.p/ADDITIVE order, RENAME TABLE/VIEW/CONNECTION, DELETE CONNECTION, ALTER REFERENCES, REPLACE per-pair ADDITIVE.
from __future__ import annotations

import pytest

from foxlift import container, lifter


def _section(stmts_hex: list[str], syms: list[str]) -> container.Section:
    stmts = []
    for h in stmts_hex:
        b = bytes.fromhex(h)
        stmts.append(container.Statement(0, len(b) + 2, b))
    return container.Section(
        offset=0,
        declared=0,
        framing="short",
        statements=stmts,
        symbols=list(syms),
        symbols_parsed=True,
        codec="cp1252",
    )


def _lift(stmt_hex: str, syms: list[str]) -> str:
    lines = lifter.lift_section(_section([stmt_hex], syms))
    assert len(lines) == 1
    return lines[0]


def _lift_many(stmts_hex: list[str], syms: list[str]) -> list[str]:
    return lifter.lift_section(_section(stmts_hex, syms))


# ---------------------------------------------------------------------------
# 1. HIDE WINDOW / SHOW WINDOW / ACTIVATE WINDOW with quoted window names
# ---------------------------------------------------------------------------

def test_hide_show_window_quoted_names():
    assert _lift("872cd9050057696e2041", []) == 'HIDE WINDOW "Win A"'
    assert _lift("872cfb050057696e2041", []) == "HIDE WINDOW 'Win A'"
    assert _lift("872c16d90800506172656e742041d9050057696e2041", []) == (
        'HIDE WINDOW "Win A" IN WINDOW "Parent A"'
    )
    assert _lift("872c16f70000d9050057696e2041", ["SCREEN"]) == (
        'HIDE WINDOW "Win A" IN WINDOW SCREEN'
    )
    assert _lift("802cd9050057696e2041", []) == 'SHOW WINDOW "Win A"'
    assert _lift("802cfb050057696e2041", []) == "SHOW WINDOW 'Win A'"
    assert _lift("802c29d9050057696e2041", []) == 'SHOW WINDOW "Win A" TOP'
    assert _lift("802c36d9050057696e2041", []) == 'SHOW WINDOW "Win A" BOTTOM'
    assert _lift("802cc4d9050057696e2041", []) == 'SHOW WINDOW "Win A" REFRESH'
    assert _lift("802ccfd9050057696e2041", []) == 'SHOW WINDOW "Win A" SAME'
    assert _lift("802c16d90800506172656e742041d9050057696e2041", []) == (
        'SHOW WINDOW "Win A" IN WINDOW "Parent A"'
    )


def test_activate_window_quoted_names():
    assert _lift("742cd90a0043616c6c20537461636b", []) == (
        'ACTIVATE WINDOW "Call Stack"'
    )
    assert _lift("742cfb0a0043616c6c20537461636b", []) == (
        "ACTIVATE WINDOW 'Call Stack'"
    )
    assert _lift("742ccfd9050057696e2041", []) == 'ACTIVATE WINDOW "Win A" SAME'
    assert _lift("742cced9050057696e2041", []) == 'ACTIVATE WINDOW "Win A" NOSHOW'
    assert _lift("742c29d9050057696e2041", []) == 'ACTIVATE WINDOW "Win A" TOP'
    assert _lift("742c36d9050057696e2041", []) == 'ACTIVATE WINDOW "Win A" BOTTOM'
    assert _lift("742c16d90800506172656e742041d9050057696e2041", []) == (
        'ACTIVATE WINDOW "Win A" IN WINDOW "Parent A"'
    )
    assert _lift("742c16f70000d9050057696e2041", ["SCREEN"]) == (
        'ACTIVATE WINDOW "Win A" IN WINDOW SCREEN'
    )


def test_window_quoted_name_negative_controls():
    # Comma-separated window lists stay refused (unadopted).
    with pytest.raises(lifter.Unsupported):
        _lift("872cd9050057696e204107d9050057696e2042", [])
    with pytest.raises(lifter.Unsupported):
        _lift("742cd9050057696e204107d9050057696e2042", [])
    # Truncated string operand in HIDE/ACTIVATE WINDOW stays refused.
    with pytest.raises(lifter.Unsupported):
        _lift("872cd905005769", [])
    with pytest.raises(lifter.Unsupported):
        _lift("742cd905005769", [])


# ---------------------------------------------------------------------------
# 2. SET COMPATIBLE ON|OFF [PROMPT|NOPROMPT]
# ---------------------------------------------------------------------------

def test_set_compatible_prompt_noprompt():
    assert _lift("474120", []) == "SET COMPATIBLE ON"
    assert _lift("47411f", []) == "SET COMPATIBLE OFF"
    assert _lift("47412022", []) == "SET COMPATIBLE ON PROMPT"
    assert _lift("4741204d", []) == "SET COMPATIBLE ON NOPROMPT"
    assert _lift("47411f22", []) == "SET COMPATIBLE OFF PROMPT"
    assert _lift("47411f4d", []) == "SET COMPATIBLE OFF NOPROMPT"
    # Unknown trailing byte stays refused.
    with pytest.raises(lifter.Unsupported):
        _lift("47411f99", [])
    with pytest.raises(lifter.Unsupported):
        _lift("47411f4d00", [])


# ---------------------------------------------------------------------------
# 3. SCATTER / GATHER NAME (<expr>), NAME m.o.sub, and ADDITIVE clause order
# ---------------------------------------------------------------------------

def test_scatter_gather_name_expr_and_mdot():
    assert _lift("5e4afcf50df7000003", ["OOBJ"]) == "SCATTER NAME (m.OOBJ)"
    assert _lift("5e1b4afcf50df7000003", ["OOBJ"]) == "SCATTER MEMO NAME (m.OOBJ)"
    assert _lift("5e081b4afcf50df7000003", ["OOBJ"]) == (
        "SCATTER MEMO BLANK NAME (m.OOBJ)"
    )
    assert _lift(
        "5e1b4afcf50df7000003fd11f7010007f7020007f70300",
        ["OOBJ", "F1", "F2", "F3"],
    ) == "SCATTER MEMO NAME (m.OOBJ) FIELDS F1, F2, F3"
    assert _lift(
        "5e4afcf50df7000003fd11bcfb0200663107fb02006632",
        ["OOBJ", "F1", "F2"],
    ) == "SCATTER NAME (m.OOBJ) FIELDS EXCEPT f1, f2"
    assert _lift(
        "5e4afcf50df7000003fd1118fb0200612a",
        ["OOBJ", "A"],
    ) == "SCATTER NAME (m.OOBJ) FIELDS LIKE a*"
    assert _lift("5e4afcf50df7000003fd01", ["OOBJ"]) == (
        "SCATTER NAME (m.OOBJ) ADDITIVE"
    )
    assert _lift("5f4afcf50df7000003", ["OOBJ"]) == "GATHER NAME (m.OOBJ)"
    assert _lift("5f1b4afcf50df7000003", ["OOBJ"]) == "GATHER MEMO NAME (m.OOBJ)"
    assert _lift(
        "5f1b4afcf50df7000003fd11f7010007f70200",
        ["OOBJ", "F1", "F2"],
    ) == "GATHER MEMO NAME (m.OOBJ) FIELDS F1, F2"
    assert _lift("5e4af50df40000f70100", ["O", "SUB"]) == "SCATTER NAME m.O.SUB"
    assert _lift("5f4af50df40000f70100", ["O", "SUB"]) == "GATHER NAME m.O.SUB"


def test_scatter_name_additive_fields_symbol_order():
    # Symbol order distinguishes NAME ... ADDITIVE FIELDS ... vs FIELDS ... NAME ... ADDITIVE.
    assert _lift(
        "5e1b4afcf50df7000003fd0111f7010007f70200",
        ["OOBJ", "F1", "F2"],
    ) == "SCATTER MEMO NAME (m.OOBJ) ADDITIVE FIELDS F1, F2"
    assert _lift(
        "5e1b4afcf50df7020003fd0111f7000007f70100",
        ["F1", "F2", "OOBJ"],
    ) == "SCATTER MEMO FIELDS F1, F2 NAME (m.OOBJ) ADDITIVE"


# ---------------------------------------------------------------------------
# 4. RENAME TABLE / VIEW / CONNECTION
# ---------------------------------------------------------------------------

def test_rename_table_view_connection():
    assert _lift("3d31fb040074626c3128fb040074626c32", ["TBL1", "TBL2"]) == (
        "RENAME TABLE tbl1 TO tbl2"
    )
    assert _lift(
        "3d31fcd9040074626c31fd28fcd9040074626c32", []
    ) == 'RENAME TABLE "tbl1" TO "tbl2"'
    assert _lift(
        "3d31fcfb040074626c31fd28fcfb040074626c32", []
    ) == "RENAME TABLE 'tbl1' TO 'tbl2'"
    assert _lift(
        "3d31fcf7000003fd28fcf7010003", ["LCOLD", "LCNEW"]
    ) == "RENAME TABLE (LCOLD) TO (LCNEW)"
    assert _lift(
        "3d31fc43f80101f6000003fd28fcf7010003", ["ATBLS", "LCNEW"]
    ) == "RENAME TABLE (ATBLS(1)) TO (LCNEW)"
    assert _lift("3dc4fb030076773128fb0300767732", ["VW1", "VW2"]) == (
        "RENAME VIEW vw1 TO vw2"
    )
    assert _lift(
        "3dc4fcd90300767731fd28fcd90300767732", []
    ) == 'RENAME VIEW "vw1" TO "vw2"'
    assert _lift(
        "3dc4fcf40000f7010003fd28fcf7020003", ["O", "V1", "LCNEW"]
    ) == "RENAME VIEW (O.V1) TO (LCNEW)"
    assert _lift("3dd1fb0300636e3128fb0300636e32", ["CN1", "CN2"]) == (
        "RENAME CONNECTION cn1 TO cn2"
    )
    assert _lift(
        "3dd1fcd90300636e31fd28fcd90300636e32", []
    ) == 'RENAME CONNECTION "cn1" TO "cn2"'
    assert _lift(
        "3dd1fcf40000f7010003fd28fcf40000f7020003", ["O", "C1", "C2"]
    ) == "RENAME CONNECTION (O.C1) TO (O.C2)"
    # Malformed RENAME TABLE missing TO stays refused.
    with pytest.raises(lifter.Unsupported):
        _lift("3d31fb040074626c31", ["TBL1"])


# ---------------------------------------------------------------------------
# 5. DELETE CONNECTION
# ---------------------------------------------------------------------------

def test_delete_connection():
    assert _lift("14d1fb0300636e31", ["CN1"]) == "DELETE CONNECTION cn1"
    assert _lift("14d1fcd90300636e31", []) == 'DELETE CONNECTION "cn1"'
    assert _lift("14d1fcfb0300636e31", []) == "DELETE CONNECTION 'cn1'"
    assert _lift("14d1fcf7000003", ["LCCONN"]) == "DELETE CONNECTION (LCCONN)"
    assert _lift("14d1fcf40000f7010003", ["O", "CNAME"]) == (
        "DELETE CONNECTION (O.CNAME)"
    )
    # Trailing garbage stays refused.
    with pytest.raises(lifter.Unsupported):
        _lift("14d1fb0300636e3199", ["CN1"])


# ---------------------------------------------------------------------------
# 6. ALTER TABLE ... REFERENCES with quoted table / tag names
# ---------------------------------------------------------------------------

def test_alter_table_references_quoted_names():
    assert _lift(
        "6931fcd9050074626c5f61fdc0d5f70000fb010049c9d9050074626c5f62caf70000",
        ["COL_ID"],
    ) == 'ALTER TABLE "tbl_a" ADD COLUMN COL_ID I REFERENCES "tbl_b" TAG COL_ID'
    assert _lift(
        "6931fcfb050074626c5f61fdc0d5f70000fb010049c9fb050074626c5f62cafb0600636f6c5f6964",
        ["COL_ID"],
    ) == "ALTER TABLE 'tbl_a' ADD COLUMN COL_ID I REFERENCES 'tbl_b' TAG 'col_id'"
    assert _lift(
        "6931fcd9050074626c5f61fdc0d5f70000fb010049c9d9050074626c5f62",
        ["COL_ID"],
    ) == 'ALTER TABLE "tbl_a" ADD COLUMN COL_ID I REFERENCES "tbl_b"'
    assert _lift(
        "6931fcd9050074626c5f61fdbcd5f70000fb010049c9d9050074626c5f62caf70000",
        ["COL_ID"],
    ) == 'ALTER TABLE "tbl_a" ALTER COLUMN COL_ID I REFERENCES "tbl_b" TAG COL_ID'


# ---------------------------------------------------------------------------
# 7. REPLACE per-assignment ADDITIVE
# ---------------------------------------------------------------------------

def test_replace_per_pair_additive():
    # Mid-list ADDITIVE stays attached to M1, never shifted onto trailing F2.
    assert _lift(
        "3ef70000d1fc2dfd07f70100d1fcd9010061fd0107f70200d1fcf80101",
        ["F1", "M1", "F2"],
    ) == 'REPLACE F1 WITH .F., M1 WITH "a" ADDITIVE, F2 WITH 1'
    # Multiple pairs with ADDITIVE.
    assert _lift(
        "3ef70000d1fcd9010061fd0107f70100d1fcd9010062fd01",
        ["M1", "M2"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE, M2 WITH "b" ADDITIVE'
    # Mid-list ADDITIVE combined with trailing ALL, FOR, and NOOPTIMIZE.
    assert _lift(
        "3ef70000d1fcd9010061fd0107f70100d1fcf80101fd03",
        ["M1", "F2", "ALL"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE, F2 WITH 1 ALL'
    assert _lift(
        "3ef70000d1fcd9010061fd0107f70100d1fcf80101fd13fcf70300f8010110",
        ["M1", "F2", "FOR", "X"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE, F2 WITH 1 FOR X = 1'
    assert _lift(
        "3ef70000d1fcd9010061fd0107f70100d1fcf80101fd30",
        ["M1", "F2", "NOOPTIMIZE"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE, F2 WITH 1 NOOPTIMIZE'
    # Final-pair ADDITIVE ahead of ALL and NOOPTIMIZE.
    assert _lift(
        "3ef70000d1fcd9010061fd0103",
        ["M1", "ALL"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE ALL'
    assert _lift(
        "3ef70000d1fcd9010061fd013003",
        ["M1", "NOOPTIMIZE"],
    ) == 'REPLACE M1 WITH "a" ADDITIVE NOOPTIMIZE ALL'
