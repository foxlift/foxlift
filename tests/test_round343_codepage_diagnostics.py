# ABOUTME: Tests Round 343 advisory code-page ambiguity diagnostics and Romanian/Polish byte preservation.
# ABOUTME: Covers CP-1250, CP-852, CP-1252, CP-936, unmarked 0x00, and mis-marked 0x03 tables in inspect/reconstruct.

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from foxlift import codepage, dbf  # noqa: E402


def _make_minimal_scx(path: Path, cpm: int, props: bytes, methods: bytes = b"") -> None:
    """Write a minimal valid VFP9 SCX/SCT pair with a single live record."""
    fpt_hdr = bytearray(512)
    fpt_hdr[0:4] = (8).to_bytes(4, "big")  # next free block
    fpt_hdr[6:8] = (64).to_bytes(2, "big")  # block size

    def _add_memo(blob: bytes) -> int:
        if not blob:
            return 0
        blk = len(fpt_hdr) // 64
        rec = (1).to_bytes(4, "big") + len(blob).to_bytes(4, "big") + blob
        pad = (-len(rec)) % 64
        fpt_hdr.extend(rec + b"\x00" * pad)
        fpt_hdr[0:4] = (len(fpt_hdr) // 64).to_bytes(4, "big")
        return blk

    b_props = _add_memo(props)
    b_methods = _add_memo(methods)

    # 3 memo fields + OBJNAME char(10)
    fields = [
        (b"OBJNAME", b"C", 10),
        (b"PROPERTIES", b"M", 4),
        (b"METHODS", b"M", 4),
        (b"OBJCODE", b"M", 4),
    ]
    rec_len = 1 + sum(ln for _, _, ln in fields)
    hdr_len = 32 + 32 * len(fields) + 1 + 263  # VFP backlink
    hdr = bytearray(hdr_len)
    hdr[0] = 0x30  # Visual FoxPro
    hdr[4:8] = (1).to_bytes(4, "little")
    hdr[8:10] = hdr_len.to_bytes(2, "little")
    hdr[10:12] = rec_len.to_bytes(2, "little")
    hdr[28] = 0x02  # has memo
    hdr[29] = cpm
    off = 1
    for i, (nm, typ, ln) in enumerate(fields):
        slot = 32 + i * 32
        hdr[slot:slot + len(nm)] = nm
        hdr[slot + 11] = typ[0]
        hdr[slot + 12:slot + 16] = off.to_bytes(4, "little")
        hdr[slot + 16] = ln
        off += ln
    hdr[32 + 32 * len(fields)] = 0x0D

    row = bytearray(rec_len)
    row[0] = 0x20  # live record
    row[1:11] = b"form1".ljust(10)
    row[11:15] = b_props.to_bytes(4, "little")
    row[15:19] = b_methods.to_bytes(4, "little")
    row[19:23] = (0).to_bytes(4, "little")

    path.write_bytes(bytes(hdr) + bytes(row) + b"\x1A")
    path.with_suffix(".sct").write_bytes(bytes(fpt_hdr))


def test_encoding_diagnostics_ascii_clean():
    d = codepage.encoding_diagnostics([b"Caption = 'Hello'\r\n"], "cp1252")
    assert d["has_non_ascii"] is False
    assert d["declared_valid"] is True
    assert d["ambiguous"] is False
    assert d["warnings"] == []


def test_encoding_diagnostics_romanian_and_polish_cp1250_declared_clean():
    ro = "Afi\u015fare c\u0103utare \u0163ar\u0103 \u00eentrare".encode("cp1250")
    pl = "\u0179r\u00f3d\u0142o \u015bwi\u0105teczne \u017c\u00f3\u0142\u0107".encode("cp1250")
    d = codepage.encoding_diagnostics([ro, pl], "cp1250")
    assert d["has_non_ascii"] is True
    assert d["declared_valid"] is True
    assert d["ambiguous"] is False
    assert "cp1250" in d["candidate_codecs"]
    assert d["warnings"] == []
    # Display text round-trips cleanly under cp1250.
    assert codepage.display_text(ro, codec="cp1250") == "Afi\u015fare c\u0103utare \u0163ar\u0103 \u00eentrare"
    assert codepage.display_text(pl, codec="cp1250") == "\u0179r\u00f3d\u0142o \u015bwi\u0105teczne \u017c\u00f3\u0142\u0107"


def test_encoding_diagnostics_cp1250_in_0x03_table_flags_ambiguity_and_invalid_bytes():
    # Polish 'Ź' (0x8F in cp1250) is UNDEFINED in cp1252!
    pl_undef = "\u0179r\u00f3d\u0142o".encode("cp1250")
    d_bad = codepage.encoding_diagnostics([pl_undef], "cp1252")
    assert d_bad["has_non_ascii"] is True
    assert d_bad["declared_valid"] is False
    assert d_bad["ambiguous"] is True
    assert "cp1250" in d_bad["candidate_codecs"]
    assert any("invalid under declared codec cp1252" in w for w in d_bad["warnings"])

    # Romanian 'ă/ş/ţ' (0xE3/0xBA/0xFE) are valid bytes in cp1252 too -> flagged as ambiguous overlap!
    ro_overlap = "Afi\u015fare c\u0103utare \u0163ar\u0103".encode("cp1250")
    d_amb = codepage.encoding_diagnostics([ro_overlap], "cp1252")
    assert d_amb["has_non_ascii"] is True
    assert d_amb["declared_valid"] is True
    assert d_amb["ambiguous"] is True
    assert any("cp1250" in w for w in d_amb["warnings"])

    # GBK stored in a 0x03/cp1252 table -> flagged as cp936 ambiguity!
    gbk = "\u6d4b\u8bd5".encode("cp936")
    d_gbk = codepage.encoding_diagnostics([gbk], "cp1252")
    assert d_gbk["ambiguous"] is True
    assert "cp936" in d_gbk["candidate_codecs"]
    assert any("cp936" in w for w in d_gbk["warnings"])

    # Unmarked 0x00 table with non-ASCII -> flagged as unmarked ambiguity!
    d_none = codepage.encoding_diagnostics([ro_overlap], None)
    assert d_none["declared_valid"] is False
    assert d_none["ambiguous"] is True
    assert any("no mapped DBF code-page mark" in w for w in d_none["warnings"])


def test_polish_cp1250_0x8f_roundtrips_byte_exact_through_cp1252_preserve_raw():
    # Even when declared cp1252 (0x03), raw CP-1250 bytes undefined in cp1252 (0x8D/0x8F/0x9D)
    # survive decode_source_bytes(..., preserve_raw=True) -> table_prg_bytes without corruption.
    raw = b'cMsg = "\x8fr\xf3d\xb3o \x8d\x9d"\r\n'
    decoded = codepage.decode_source_bytes(raw, "cp1252", preserve_raw=True)
    re_encoded = codepage.table_prg_bytes([decoded.rstrip("\r\n")], "cp1252")
    assert re_encoded == raw.rstrip(b"\r\n") + b"\n"
    # UTF-8 metadata display never raises UnicodeEncodeError on surrogates.
    meta_txt = codepage.display_surrogate_text(decoded)
    meta_txt.encode("utf-8")


def test_cli_inspect_reports_encoding_diagnostics_on_tables(tmp_path):
    scx_ro_03 = tmp_path / "ro_mismarked.scx"
    ro_bytes = "Caption = \"Afi\u015fare c\u0103utare \u0163ar\u0103\"\r\n".encode("cp1250")
    _make_minimal_scx(scx_ro_03, 0x03, props=ro_bytes)

    r = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", "--json", str(scx_ro_03)],
        capture_output=True, text=True, check=True,
    )
    out = json.loads(r.stdout)
    assert out["code_page_mark"] == "0x3"
    assert out["code_page_codec"] == "cp1252"
    diag = out["encoding_diagnostics"]
    assert diag["has_non_ascii"] is True
    assert diag["ambiguous"] is True
    assert any("cp1250" in w for w in diag["warnings"])

    # Same bytes in properly marked 0xC8 (cp1250) table -> NOT ambiguous!
    scx_ro_c8 = tmp_path / "ro_cp1250.scx"
    _make_minimal_scx(scx_ro_c8, 0xC8, props=ro_bytes)
    r2 = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", "--json", str(scx_ro_c8)],
        capture_output=True, text=True, check=True,
    )
    out2 = json.loads(r2.stdout)
    assert out2["code_page_mark"] == "0xc8"
    assert out2["code_page_codec"] == "cp1250"
    assert out2["encoding_diagnostics"]["ambiguous"] is False
    assert out2["encoding_diagnostics"]["declared_valid"] is True
    # Underlying raw memo bytes untouched.
    tbl = dbf.Table(scx_ro_03)
    assert list(tbl.records())[0]["PROPERTIES"] == ro_bytes
