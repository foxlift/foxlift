# ABOUTME: Authored regression tests for FoxPro 2.x (0xF5) 10-byte ASCII memo pointers in foxlift/dbf.py.
# ABOUTME: Covers read, write, clear, clone, reconstruct, inspect CLI, format gating, and malformed/out-of-range guards.
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from foxlift.dbf import (  # noqa: E402
    FOX2X_MEMO_VERSION,
    Table,
    changed_ranges,
    write_table,
)


def _slot_2x(name: str, typ: str, length: int) -> bytes:
    slot = bytearray(32)
    nb = name.encode("ascii")[:11]
    slot[:len(nb)] = nb
    slot[11] = ord(typ)
    slot[16] = length
    return bytes(slot)


def _build_fpt(blocks: list[tuple[bytes, int]], bs: int = 33) -> tuple[bytes, list[int]]:
    """Build a standard 512-byte-header FPT sidecar; returns (fpt_bytes, block_numbers)."""
    first_block = max(1, (512 + bs - 1) // bs)
    buf = bytearray(first_block * bs)
    struct.pack_into(">H", buf, 6, bs)
    cur = first_block
    ptrs: list[int] = []
    for payload, typ in blocks:
        ptrs.append(cur)
        nblocks = max(1, (8 + len(payload) + bs - 1) // bs)
        blk = bytearray(nblocks * bs)
        struct.pack_into(">I", blk, 0, typ)
        struct.pack_into(">I", blk, 4, len(payload))
        blk[8:8 + len(payload)] = payload
        buf.extend(blk)
        cur += nblocks
    struct.pack_into(">I", buf, 0, cur)
    return bytes(buf), ptrs


def _ascii_ptr(block: int, width: int = 10) -> bytes:
    return (b" " * width) if block == 0 else str(block).encode("ascii").rjust(width, b" ")


def _authored_f5_pjx(
    tmp: Path,
    *,
    bs: int = 33,
    codepage: int = 0x01,
    trailer: bytes = b"\x1a",
) -> tuple[Path, bytes, bytes, list[int]]:
    """Authored FoxPro 2.x (0xF5) PJX/PJT pair with 10-byte ASCII M pointers and mixed memo types."""
    slots = [
        _slot_2x("NAME", "M", 10),
        _slot_2x("TYPE", "C", 1),
        _slot_2x("MAINPROG", "L", 1),
        _slot_2x("HOMEDIR", "M", 10),
        _slot_2x("OBJECT", "M", 10),
        _slot_2x("SYMBOLS", "M", 10),
    ]
    rec_len = 1 + sum(s[16] for s in slots)  # 43 bytes
    header_len = 32 + 32 * len(slots) + 1
    header32 = bytearray(32)
    header32[0] = FOX2X_MEMO_VERSION
    header32[1:4] = bytes((95, 6, 15))
    struct.pack_into("<I", header32, 4, 2)
    struct.pack_into("<H", header32, 8, header_len)
    struct.pack_into("<H", header32, 10, rec_len)
    header32[29] = codepage
    header = bytes(header32) + b"".join(slots) + b"\x0d"

    fpt, ptrs = _build_fpt(
        [
            (b"C:\\DEMO\\SAMPLE.PJX\x00", 1),   # ptrs[0]: header NAME (typ=1)
            (b"C:\\DEMO\x00", 1),               # ptrs[1]: header HOMEDIR (typ=1)
            (b"MAIN.PRG\x00", 1),               # ptrs[2]: member NAME (typ=1)
            (b"\xfe\xf2\xff\xfeBINARYOBJ", 0),  # ptrs[3]: member OBJECT (typ=0 binary)
            (b"SYM_BLOB_V2", 2),                # ptrs[4]: member SYMBOLS (typ=2 object)
        ],
        bs=bs,
    )
    rec0 = (
        b" "
        + _ascii_ptr(ptrs[0])
        + b"H"
        + b" "
        + _ascii_ptr(ptrs[1])
        + _ascii_ptr(0)
        + _ascii_ptr(0)
    )
    rec1 = (
        b" "
        + _ascii_ptr(ptrs[2])
        + b"P"
        + b"T"
        + _ascii_ptr(0)
        + _ascii_ptr(ptrs[3])
        + _ascii_ptr(ptrs[4])
    )
    assert len(rec0) == rec_len and len(rec1) == rec_len
    pjx_bytes = header + rec0 + rec1 + trailer
    pjx_path = tmp / "sample.pjx"
    pjx_path.write_bytes(pjx_bytes)
    pjx_path.with_suffix(".pjt").write_bytes(fpt)
    return pjx_path, pjx_bytes, fpt, ptrs


def test_f5_pjx_read_and_byte_identical_roundtrip(tmp_path):
    pjx_path, pjx_bytes, fpt_bytes, ptrs = _authored_f5_pjx(tmp_path)
    t = Table(pjx_path)
    assert t.version == 0xF5
    assert t.uses_ascii_memo_pointers is True
    assert t.memo_block_size == 33

    rows = list(t.records())
    assert len(rows) == 2
    assert rows[0]["TYPE"] == b"H"
    assert rows[0]["NAME"] == b"C:\\DEMO\\SAMPLE.PJX\x00"
    assert rows[0]["HOMEDIR"] == b"C:\\DEMO\x00"
    assert rows[0]["OBJECT"] == b""
    assert rows[1]["TYPE"] == b"P"
    assert rows[1]["MAINPROG"] == b"T"
    assert rows[1]["NAME"] == b"MAIN.PRG\x00"
    assert rows[1]["OBJECT"] == b"\xfe\xf2\xff\xfeBINARYOBJ"
    assert rows[1]["SYMBOLS"] == b"SYM_BLOB_V2"

    assert t._memo_ptr_in(t.record_bytes[1], "NAME") == ptrs[2]
    assert t._memo_type(ptrs[3]) == 0
    assert t._memo_type(ptrs[4]) == 2

    out = tmp_path / "copy" / "sample.pjx"
    write_table(t, out)
    assert out.read_bytes() == pjx_bytes
    assert out.with_suffix(".pjt").read_bytes() == fpt_bytes


def test_f5_set_field_write_clear_preserves_widths_and_block_types(tmp_path):
    pjx_path, _, _, ptrs = _authored_f5_pjx(tmp_path)
    t = Table(pjx_path)
    orig_rec_len = len(t.record_bytes[1])

    # Overwrite binary typ=0 memo: preserves typ=0 and 10-byte right-aligned ASCII pointer.
    t.set_field(1, "OBJECT", b"\xfe\xf2\xff\xfeUPDATED_BIN")
    new_obj_ptr = t._memo_ptr_in(t.record_bytes[1], "OBJECT")
    assert new_obj_ptr > ptrs[4]
    assert t._memo_type(new_obj_ptr) == 0
    off_obj, ln_obj = t.field_offset("OBJECT")
    assert ln_obj == 10
    assert t.record_bytes[1][off_obj:off_obj + 10] == str(new_obj_ptr).encode("ascii").rjust(10, b" ")

    # Overwrite typ=2 memo: preserves typ=2.
    t.set_field(1, "SYMBOLS", b"NEW_SYM_BLOB")
    new_sym_ptr = t._memo_ptr_in(t.record_bytes[1], "SYMBOLS")
    assert t._memo_type(new_sym_ptr) == 2

    # Populate previously empty memo: defaults to typ=1.
    t.set_field(1, "HOMEDIR", b"C:\\UPDATED\x00")
    new_home_ptr = t._memo_ptr_in(t.record_bytes[1], "HOMEDIR")
    assert t._memo_type(new_home_ptr) == 1

    # Clear memo field: writes 10 ASCII spaces and reads back empty without disturbing neighbors.
    t.set_field(1, "NAME", b"")
    off_name, ln_name = t.field_offset("NAME")
    assert t.record_bytes[1][off_name:off_name + ln_name] == b" " * 10
    assert len(t.record_bytes[1]) == orig_rec_len

    out = tmp_path / "mutated.pjx"
    write_table(t, out)
    reloaded = Table(out)
    rows = list(reloaded.records())
    assert rows[1]["TYPE"] == b"P"
    assert rows[1]["MAINPROG"] == b"T"
    assert rows[1]["NAME"] == b""
    assert rows[1]["HOMEDIR"] == b"C:\\UPDATED\x00"
    assert rows[1]["OBJECT"] == b"\xfe\xf2\xff\xfeUPDATED_BIN"
    assert rows[1]["SYMBOLS"] == b"NEW_SYM_BLOB"


def test_f5_append_clone_and_reconstruct_code_field(tmp_path):
    pjx_path, before_dbf, _, _ = _authored_f5_pjx(tmp_path)
    t = Table(pjx_path)

    # Clone record 1: distinct memo blocks, preserved block types, empty HOMEDIR stays blank.
    idx = t.append_clone(1)
    assert idx == 2
    for fld, expected_typ in (("NAME", 1), ("OBJECT", 0), ("SYMBOLS", 2)):
        p_src = t._memo_ptr_in(t.record_bytes[1], fld)
        p_dst = t._memo_ptr_in(t.record_bytes[2], fld)
        assert p_dst and p_dst != p_src
        assert t._memo(p_dst) == t._memo(p_src)
        assert t._memo_type(p_dst) == expected_typ
    assert t._memo_ptr_in(t.record_bytes[2], "HOMEDIR") == 0

    # reconstruct_code_field: same-length overwrite keeps pointer & type, clears code_field to 10 spaces.
    before_mut, _ = t.serialize()
    intents = t.reconstruct_code_field(2, "SYMBOLS", b"SYM_BLOB_V3", code_field="OBJECT")
    after_mut, _ = t.serialize()
    off_obj, ln_obj = t.field_offset("OBJECT")
    assert t.record_bytes[2][off_obj:off_obj + ln_obj] == b" " * 10
    assert list(t.records())[2]["SYMBOLS"] == b"SYM_BLOB_V3"
    assert list(t.records())[2]["OBJECT"] == b""
    assert t._memo_type(t._memo_ptr_in(t.record_bytes[2], "SYMBOLS")) == 2
    rec2_start = t.header_len + 2 * t.record_len
    dbf_diffs = changed_ranges(before_mut, after_mut)
    assert dbf_diffs and all(
        rec2_start + off_obj <= a and b <= rec2_start + off_obj + ln_obj
        for a, b in dbf_diffs
    )
    assert any(i["file"] == "memo" for i in intents)

    # Longer payload reallocates memo block and preserves typ=2 in 10-byte ASCII pointer.
    t.reconstruct_code_field(2, "SYMBOLS", b"LONGER_SYMBOL_PAYLOAD_FOR_REALLOC")
    p_long = t._memo_ptr_in(t.record_bytes[2], "SYMBOLS")
    assert t._memo_type(p_long) == 2
    assert list(t.records())[2]["SYMBOLS"] == b"LONGER_SYMBOL_PAYLOAD_FOR_REALLOC"


def test_f5_malformed_out_of_range_and_format_gating_negatives(tmp_path):
    pjx_path, _, _, ptrs = _authored_f5_pjx(tmp_path)
    t = Table(pjx_path)

    # Malformed / negative / non-ASCII / embedded-space / zero ASCII pointers decode safely to 0.
    for bad in (
        b"          ",
        b"\x00" * 10,
        b"         0",
        b"       -16",
        b"       +16",
        b"     1 6  ",
        b"    16ABC ",
        b"\xff\xfe\x80\x81      ",
        b"",
    ):
        assert t._decode_memo_ptr(bad) == 0

    # Left-aligned valid ASCII digits still decode cleanly.
    assert t._decode_memo_ptr(b"16        ") == 16

    # Out-of-range valid ASCII pointer reads empty safely and clears cleanly on append_clone.
    off_name, ln_name = t.field_offset("NAME")
    t._patch_record(1, off_name, b"9999999999")
    assert list(t.records())[1]["NAME"] == b""
    cloned = t.append_clone(1)
    assert t.record_bytes[cloned][off_name:off_name + ln_name] == b" " * 10

    # Encoding overflow or negative block raises ValueError instead of corrupting width.
    with pytest.raises(ValueError, match="exceeds 10-byte ASCII"):
        t._encode_memo_ptr(10 ** 10, 10)
    with pytest.raises(ValueError, match="non-negative"):
        t._encode_memo_ptr(-1, 10)

    # Truncated FPT (< 8 bytes) is ignored safely without raising.
    trunc_pjx = tmp_path / "trunc.pjx"
    trunc_pjx.write_bytes(pjx_path.read_bytes())
    trunc_pjx.with_suffix(".pjt").write_bytes(b"\x00\x01\x02")
    t_trunc = Table(trunc_pjx)
    assert t_trunc.memo_bytes is None
    assert list(t_trunc.records())[1]["NAME"] == b""

    # Format gating: a VFP 0x30 table NEVER decodes 4-byte ASCII as block 1.
    vfp_bytes = bytearray(pjx_path.read_bytes())
    vfp_bytes[0] = 0x30
    vfp_path = tmp_path / "vfp30.pjx"
    vfp_path.write_bytes(bytes(vfp_bytes))
    vfp_path.with_suffix(".pjt").write_bytes(pjx_path.with_suffix(".pjt").read_bytes())
    t30 = Table(vfp_path)
    assert t30.uses_ascii_memo_pointers is False
    assert t30._decode_memo_ptr(b"   1") == struct.unpack("<I", b"   1")[0]
    assert t30._encode_memo_ptr(0, 4) == b"\x00\x00\x00\x00"
    assert t30._encode_memo_ptr(ptrs[0], 4) == struct.pack("<I", ptrs[0])


def test_f5_frx_cli_inspect_reads_ascii_memo_encoding_diagnostics(tmp_path):
    """CLI `inspect` on a supported 0xF5 .frx table reads real ASCII-pointer memo bytes."""
    slots = [
        _slot_2x("PLATFORM", "C", 8),
        _slot_2x("EXPR", "M", 10),
        _slot_2x("NAME", "M", 10),
    ]
    rec_len = 1 + 8 + 10 + 10
    header_len = 32 + 32 * len(slots) + 1
    header32 = bytearray(32)
    header32[0] = FOX2X_MEMO_VERSION
    struct.pack_into("<I", header32, 4, 1)
    struct.pack_into("<H", header32, 8, header_len)
    struct.pack_into("<H", header32, 10, rec_len)
    header32[29] = 0x03  # cp1252
    header = bytes(header32) + b"".join(slots) + b"\x0d"

    # Spanish cp1252 accented text inside the EXPR memo (0xF3 = ó).
    fpt, ptrs = _build_fpt([(b'"Descripci\xf3n"', 1), (b"lbl_desc", 1)], bs=64)
    rec = b" " + b"WINDOWS " + _ascii_ptr(ptrs[0]) + _ascii_ptr(ptrs[1])
    frx = tmp_path / "legacy_rpt.frx"
    frx.write_bytes(header + rec + b"\x1a")
    frx.with_suffix(".frt").write_bytes(fpt)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    r = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", str(frx), "--json"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["format"] == "table"
    assert d["record_count"] == 1
    assert d["code_page_mark"] == "0x3"
    assert d["code_page_codec"] == "cp1252"
    assert d["encoding_diagnostics"]["has_non_ascii"] is True
    assert d["encoding_diagnostics"]["declared_valid"] is True
