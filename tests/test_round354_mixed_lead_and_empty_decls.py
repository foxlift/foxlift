# ABOUTME: Round-354 regressions for empty first class methods with trailing free procedures,
# ABOUTME: named empty-body declaration parity, and NODEBUG-vs-DEBUG empty program provenance.

from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from foxlift import compare, container, lifter, project  # noqa: E402
from test_appcontainer import build_container  # noqa: E402


# Independently authored VFP9 SP2 compiled controls (zero corpus identifiers).
_M01_EMPTY_FIRST_AND_FREE = bytes.fromhex(
    "fef2ff200201000000cf010000620100006d00000000000000000000000000000000000000000084830400010025000000"
    "51000000af000000d900000009000000c70000006ab1875d370000008503000300550000030003005500000c00090042fc"
    "f80107fdfe0300550000030003005500000300030055000007006d5f656d7074792c0000000100000006006d5f7265616c"
    "33000000010000000700665f7374756231430000000000ffff0700665f73747562324a0000000000ffff17000a00a2e900"
    "01000000fe0a00a2e90002000000fe03005500000800635f686f6c6465720600437573746f6d9400000000003200320091"
    "00330032003100a100a2003300000000000000000000000000000000000100000034000000320000000200000002000000"
    "4f000000570000000400000004000000800000007e00000008000000050000009c0000009a0000000a0000000600000021"
    "0000006000000001000000633a5c7075626c69635c6374726c5f3030303030303030305c006d30315f656d7074795f6669"
    "7273745f616e645f667265652e66787000633a5c7075626c69635c6374726c5f3030303030303030305c6d30315f656d70"
    "74795f66697273745f616e645f667265652e70726700002900000062010000000000001a0000000000000000000000"
)
_M01_NEG_DROP_LAST = bytes.fromhex(
    "fef2ff20020100000097010000380100005f000000000000000000000000000000000000000000bc2b0300010025000000"
    "4a00000097000000bf00000008000000af0000006ab1875d300000008503000300550000030003005500000c00090042fc"
    "f80107fdfe03005500000300030055000007006d5f656d7074792c0000000100000006006d5f7265616c33000000010000"
    "000700665f7374756231430000000000ffff17000a00a2e90001000000fe0a00a2e90002000000fe03005500000800635f"
    "686f6c6465720600437573746f6d7c000000000032003200910033003100a100a200330000000000000000000000000000"
    "00000001000000340000003200000002000000020000004f000000570000000400000004000000800000007e0000000800"
    "000005000000210000006000000001000000633a5c7075626c69635c6374726c5f3030303030303030305c006d30315f6e"
    "65675f64726f705f6c6173742e66787000633a5c7075626c69635c6374726c5f3030303030303030305c6d30315f6e6567"
    "5f64726f705f6c6173742e70726700002900000038010000000000001a0000000000000000000000"
)
_M02_TOP_EMPTY_FIRST_AND_FREE = bytes.fromhex(
    "fef2ff200201000000fb010000860100007500000000000000000000000000000000000000000025130400010025000000"
    "6a000000d2000000fd0000000b000000e7000000c8b1875d3b0000008517000700aef70000fe0d0054f7000010fcf80101"
    "fdfe030055010003004e5f58030003005500000c00090042fcf80109fdfe03005500000300030055000003000300550000"
    "0d006d5f66697273745f656d707479450000000100000008006d5f7365636f6e644c000000010000000800665f61667465"
    "72315c0000000000ffff0800665f616674657232630000000000ffff17000a00a2e90001000000fe0a00a2e90002000000"
    "fe03005500000500635f626f780600437573746f6db700000000007100d100320032009100330032003100a100a2003300"
    "00000000000000000000000000000000030000004b00000049000000040000000400000068000000700000000600000006"
    "0000009a000000980000000a00000007000000b7000000b50000000c00000008000000320000007900000003000000633a"
    "5c7075626c69635c6374726c5f3030303030303030305c006d30325f746f705f656d7074795f66697273745f616e645f66"
    "7265652e66787000633a5c7075626c69635c6374726c5f3030303030303030305c6d30325f746f705f656d7074795f6669"
    "7273745f616e645f667265652e70726700002900000086010000000000001a0000000000000000000000"
)
_E01_EMPTY_PROCS = bytes.fromhex(
    "fef2ff20020100000014010000b90000005b0000000000000000000000000000000000000000006d980200000025000000"
    "3a0000000000000060000000030000005a0000006ab1875d2e000000850300030055000003000300550000030003005500"
    "000600737475625f612c0000000000ffff0600737475625f62330000000000ffff31003200310000000000000000000000"
    "00000000000001000000120000001000000001000000020000002d0000002b00000003000000633a5c7075626c69635c63"
    "74726c5f3030303030303030305c006530315f656d7074795f70726f63732e66787000633a5c7075626c69635c6374726c"
    "5f3030303030303030305c6530315f656d7074795f70726f63732e707267000029000000b9000000000000001a00000000"
    "00000000000000"
)
_E01_NEG_WRONG_NAME = bytes.fromhex(
    "fef2ff2002010000001a010000b900000061000000000000000000000000000000000000000000be1c0200000025000000"
    "3a0000000000000060000000030000005a0000006ab1875d31000000850300030055000003000300550000030003005500"
    "000600737475625f612c0000000000ffff0600737475625f63330000000000ffff31003200310000000000000000000000"
    "00000000000001000000120000001000000001000000020000002d0000002b00000003000000633a5c7075626c69635c63"
    "74726c5f3030303030303030305c006530315f6e65675f77726f6e675f6e616d652e66787000633a5c7075626c69635c63"
    "74726c5f3030303030303030305c6530315f6e65675f77726f6e675f6e616d652e707267000029000000b9000000000000"
    "001a0000000000000000000000"
)
_E01_NEG_REORDERED = bytes.fromhex(
    "fef2ff20020100000018010000b90000005f00000000000000000000000000000000000000000070e80200000025000000"
    "3a0000000000000060000000030000005a000000c8b1875d30000000850300030055000003000300550000030003005500"
    "000600737475625f622c0000000000ffff0600737475625f61330000000000ffff31003200310000000000000000000000"
    "00000000000001000000120000001000000001000000020000002d0000002b00000003000000633a5c7075626c69635c63"
    "74726c5f3030303030303030305c006530315f6e65675f72656f7264657265642e66787000633a5c7075626c69635c6374"
    "726c5f3030303030303030305c6530315f6e65675f72656f7264657265642e707267000029000000b9000000000000001a"
    "0000000000000000000000"
)
_E01_NEG_MISSING = bytes.fromhex(
    "fef2ff200201000000eb000000900000005b000000000000000000000000000000000000000000a62e0100000025000000"
    "33000000000000004700000002000000430000006ab1875d2e000000850300030055000003000300550000060073747562"
    "5f612c0000000000ffff310031000000000000000000000000000000000001000000120000001000000001000000633a5c"
    "7075626c69635c6374726c5f3030303030303030305c006530315f6e65675f6d697373696e672e66787000633a5c707562"
    "6c69635c6374726c5f3030303030303030305c6530315f6e65675f6d697373696e672e7072670000290000009000000000"
    "0000001a0000000000000000000000"
)
_E01_NEG_EXTRA_CODE = bytes.fromhex(
    "fef2ff20020100000025010000c4000000610000000000000000000000000000000000000000007bfe0200000025000000"
    "43000000000000006b00000004000000630000006ab1875d310000008503000300550000030003005500000c00090042fc"
    "f80101fdfe03005500000600737475625f612c0000000000ffff0600737475625f62330000000000ffff31003200910031"
    "00000000000000000000000000000000000001000000120000001000000001000000020000002d00000035000000030000"
    "00633a5c7075626c69635c6374726c5f3030303030303030305c006530315f6e65675f65787472615f636f64652e667870"
    "00633a5c7075626c69635c6374726c5f3030303030303030305c6530315f6e65675f65787472615f636f64652e70726700"
    "0029000000c4000000000000001a0000000000000000000000"
)
_E02_BLANK_COMMENT = bytes.fromhex(
    "fef2ff200201000000c6000000670000005f00000000000000000000000000000000000000000060de0000000025000000"
    "00000000000000002e000000010000002c000000c8b1875d30000000850300030055000031000000000000000000000000"
    "0000000000633a5c7075626c69635c6374726c5f3030303030303030305c006530325f626c616e6b5f636f6d6d656e742e"
    "66787000633a5c7075626c69635c6374726c5f3030303030303030305c6530325f626c616e6b5f636f6d6d656e742e7072"
    "6700002900000067000000000000001a0000000000000000000000"
)


def _make_minimal_app(path: Path, entries: list[tuple[str, bytes]], word_b: int = 0) -> Path:
    buf, _ = build_container([(name, payload, 0) for name, payload in entries])
    data = bytearray(buf)
    data[7:9] = int(word_b).to_bytes(2, "little")
    path.write_bytes(bytes(data))
    return path


def test_lift_class_with_empty_first_method_and_trailing_free_procedures():
    m01 = container.parse(_M01_EMPTY_FIRST_AND_FREE)
    src1 = lifter.lift_program(m01)
    assert "DEFINE CLASS c_holder AS Custom" in src1
    assert "PROCEDURE m_empty" in src1
    assert "PROCEDURE m_real" in src1
    assert "RETURN 7" in src1
    assert "PROCEDURE f_stub1" in src1
    assert "PROCEDURE f_stub2" in src1
    assert src1.index("ENDDEFINE") < src1.index("PROCEDURE f_stub1") < src1.index("PROCEDURE f_stub2")
    assert src1.index("PROCEDURE m_empty") < src1.index("PROCEDURE m_real") < src1.index("RETURN 7")

    m02 = container.parse(_M02_TOP_EMPTY_FIRST_AND_FREE)
    src2 = lifter.lift_program(m02)
    assert "LOCAL N_X" in src2
    assert "N_X = 1" in src2
    assert "DEFINE CLASS c_box AS Custom" in src2
    assert "PROCEDURE m_first_empty" in src2
    assert "PROCEDURE m_second" in src2
    assert "RETURN 9" in src2
    assert "PROCEDURE f_after1" in src2
    assert "PROCEDURE f_after2" in src2
    assert src2.index("ENDDEFINE") < src2.index("PROCEDURE f_after1") < src2.index("PROCEDURE f_after2")

    # Negative control: dropping the final trailing free procedure must fail strict native comparison.
    cmp_drop = compare.compare_native_member(_M01_EMPTY_FIRST_AND_FREE, _M01_NEG_DROP_LAST)
    assert not cmp_drop.equal
    assert "section count" in cmp_drop.reason


def test_compare_native_member_named_empty_declarations_and_negatives():
    same = compare.compare_native_member(_E01_EMPTY_PROCS, _E01_EMPTY_PROCS)
    assert same.equal
    assert same.reason == "native empty-body declarations match"
    assert same.detail == {
        "empty_body_declarations": True,
        "procedures": 2,
        "classes": 0,
    }

    lifted = lifter.lift_program(container.parse(_E01_EMPTY_PROCS))
    assert "PROCEDURE stub_a" in lifted
    assert "PROCEDURE stub_b" in lifted

    # Negative controls: renamed, reordered, missing, extra executable code, and no-directory blank.
    for negative in (
        _E01_NEG_WRONG_NAME,
        _E01_NEG_REORDERED,
        _E01_NEG_MISSING,
        _E01_NEG_EXTRA_CODE,
        _E02_BLANK_COMMENT,
    ):
        result = compare.compare_native_member(_E01_EMPTY_PROCS, negative)
        assert not result.equal

    # Blank unnamed one-section program must still be refused by compare_native_member.
    blank = compare.compare_native_member(_E02_BLANK_COMMENT, _E02_BLANK_COMMENT)
    assert not blank.equal
    assert blank.reason == "only empty sections"
    assert blank.detail == {"empty_only": True}


def test_compare_apps_nodebug_empty_program_and_counterfeit_negatives(tmp_path: Path):
    nodebug_base = bytes.fromhex(
        "fef2ff2000000000250000000000000000000000000000000000000000000000"
        "6580225d00000000ff03000300550000"
    )
    debug_base = bytes.fromhex(
        "fef2ff20000000002500000000000000000000002e000000010000002c000000"
        "0531442a36000000fc03000300550000310000000000000000000000000000000000"
    )
    paths = ["specimen.fxp", "first/specimen.prg", "second/specimen.prg", "other.prg"]
    offsets = {path: sum(len(name) + 1 for name in paths[:i]) for i, path in enumerate(paths)}

    def make_app(label: str, restored_blob: bytes) -> Path:
        members = [(paths[0], restored_blob[4:])] + [(p, b"text") for p in paths[1:]]
        return _make_minimal_app(tmp_path / f"{label}.app", members)

    def make_nodebug(label: str, *, ts: int = 1, flag: int = 0xFF, mutate=None) -> Path:
        blob = bytearray(nodebug_base)
        blob[32:36] = ts.to_bytes(4, "little")
        blob[40] = flag
        if mutate:
            blob = bytearray(mutate(blob))
        return make_app(label, bytes(blob))

    def make_debug(label: str, *, ts: int = 2, offset: int = offsets[paths[2]], flag: int = 0xFC, mutate=None) -> Path:
        blob = bytearray(debug_base)
        blob[32:36] = ts.to_bytes(4, "little")
        blob[36:40] = offset.to_bytes(4, "little")
        blob[40] = flag
        if mutate:
            blob = bytearray(mutate(blob))
        return make_app(label, bytes(blob))

    orig_ff = make_nodebug("orig_ff", ts=10, flag=0xFF)
    orig_fc = make_nodebug("orig_fc", ts=11, flag=0xFC)
    reb_dbg = make_debug("reb_dbg", ts=20, offset=offsets[paths[2]], flag=0xFC)
    reb_nd = make_nodebug("reb_nd", ts=21, flag=0xFF)

    # Positive controls: NODEBUG orig paired with bound DEBUG rebuilt or matching NODEBUG rebuilt.
    for left, right in ((orig_ff, reb_dbg), (orig_fc, reb_dbg), (orig_ff, reb_nd)):
        report = project.compare_apps(left, right)
        assert report["full_parity"]
        assert report["prg_empty_only"] == 1
        assert report["prg_eq"] == 0 and report["prg_diff"] == 0

    # Negative controls: truncated, counterfeit header/flag/tail, wrong source path, extra code, reverse counterfeit.
    negatives = [
        (make_nodebug("trunc_nd", mutate=lambda b: b[:-1]), reb_dbg),
        (orig_ff, make_debug("trunc_dbg", mutate=lambda b: b[:-1])),
        (make_nodebug("bad_hdr_nd", mutate=lambda b: b[:4] + bytes([b[4] ^ 1]) + b[5:]), reb_dbg),
        (make_nodebug("nonzero_src_nd", mutate=lambda b: b[:36] + b"\x01\x00\x00\x00" + b[40:]), reb_dbg),
        (make_nodebug("bad_flag_nd", flag=0xAA), reb_dbg),
        (make_nodebug("bad_sec_nd", mutate=lambda b: b[:-1] + bytes([b[-1] ^ 1])), reb_dbg),
        (orig_ff, make_debug("wrong_path_dbg", offset=offsets["other.prg"])),
        (orig_ff, make_debug("oob_path_dbg", offset=0xFFFFFFFF)),
        (orig_ff, make_debug("bad_flag_dbg", flag=0xAA)),
        (orig_ff, make_debug("bad_tail_dbg", mutate=lambda b: b[:-1] + bytes([b[-1] ^ 1]))),
        (orig_ff, make_app("extra_code", _E01_NEG_EXTRA_CODE)),
        (make_debug("orig_wrong_path_dbg", offset=offsets["other.prg"]), reb_nd),
    ]
    for left, right in negatives:
        report = project.compare_apps(left, right)
        assert not report["full_parity"], f"Expected rejection for {left.name} vs {right.name}"
        assert report["prg_empty_only"] == 0 and report["prg_diff"] == 1
