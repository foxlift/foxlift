# ABOUTME: Tests Round 341 per-codepage Windows DBCS lead-byte ranges and VFP9 pre-lexer quarantine rules.
# ABOUTME: Covers CP-932 half-width katakana, quoted && comment stripping, fast-fail vs bounded quarantine.

from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from foxlift import oracle, oracle_cache, vmlock  # noqa: E402
from foxlift.oracle import CompileResult  # noqa: E402

GUEST_932 = ("a" * 64) + " 5750784 U0NSRUVOPU9GRg== 932"
GUEST_936 = ("a" * 64) + " 5750784 U0NSRUVOPU9GRg== 936"
GUEST_1250 = ("a" * 64) + " 5750784 U0NSRUVOPU9GRg== 1250"
FXP = b"\xfe\xf2\xff\x20" + b"\x00" * 16


@contextmanager
def _no_slot(label="", **kw):
    yield


def _setup_guest(tmp_path: Path, monkeypatch, guest_line: str):
    monkeypatch.setenv("FOXLIFT_ORACLE_CACHE", str(tmp_path / "store"))
    monkeypatch.delenv("FOXLIFT_ORACLE_NOCACHE", raising=False)
    monkeypatch.delenv("FOXLIFT_ORACLE_TIMEOUT", raising=False)
    monkeypatch.setattr(vmlock, "hold", _no_slot)
    monkeypatch.setattr(oracle, "powershell", lambda script: guest_line + "\n")
    oracle_cache.forget_identity()


def test_is_dbcs_lead_byte_matches_windows_tables():
    # CP-932 (Shift-JIS): 0x81..0x9F and 0xE0..0xFC only; excludes 0xA0..0xDF (half-width katakana) & 0xFD..0xFE.
    cp932 = {b for b in range(256) if oracle.is_dbcs_lead_byte(b, 932)}
    expected_932 = set(range(0x81, 0xA0)) | set(range(0xE0, 0xFD))
    assert cp932 == expected_932
    assert not oracle.is_dbcs_lead_byte(0xA0, 932)
    assert not oracle.is_dbcs_lead_byte(0xB1, 932)  # half-width katakana 'a'
    assert not oracle.is_dbcs_lead_byte(0xDF, 932)
    assert not oracle.is_dbcs_lead_byte(0xFD, 932)
    assert not oracle.is_dbcs_lead_byte(0xFE, 932)

    # CP-936 / 949 / 950: 0x81..0xFE.
    expected_cjk = set(range(0x81, 0xFF))
    for cp in (936, 949, 950):
        got = {b for b in range(256) if oracle.is_dbcs_lead_byte(b, cp)}
        assert got == expected_cjk

    # Single-byte code pages and None: never DBCS.
    for cp in (1250, 1252, 852, None):
        assert not any(oracle.is_dbcs_lead_byte(b, cp) for b in range(256))


def test_dangling_dbcs_lead_lines_respects_acp_comments_and_trails():
    # CP-932 half-width katakana at EOL is single-byte, NOT a dangling DBCS lead.
    assert oracle.dangling_dbcs_lead_lines(b"x = \xb1\r\n", acp=932) == []
    assert oracle.dangling_dbcs_lead_lines(b"x = \xdf\r\n", acp=932) == []
    assert oracle.dangling_dbcs_lead_lines(b"x = \xfd\r\n", acp=932) == []
    # CP-932 true lead bytes ARE detected.
    assert oracle.dangling_dbcs_lead_lines(b"x = \x81\r\n", acp=932) == [1]
    assert oracle.dangling_dbcs_lead_lines(b"x = \xe0\r\n", acp=932) == [1]
    assert oracle.dangling_dbcs_lead_lines(b"x = \xfc\r\n", acp=932) == [1]

    # Single-byte code pages never flag any line.
    assert oracle.dangling_dbcs_lead_lines(b"\xd0\r\nx = \xe1\r\n", acp=1250) == []
    assert oracle.dangling_dbcs_lead_lines(b"\xd0\r\nx = \xe1\r\n", acp=1252) == []

    # VFP9 strips && even inside quotes, so a trailing lead byte after && is ignored.
    assert oracle.dangling_dbcs_lead_lines(b'x = "a&&b" + \xe1\r\n', acp=936) == []
    assert oracle.dangling_dbcs_lead_lines(b"x = 1 && comment \xe1\r\n", acp=936) == []

    # Any non-EOL trail byte (including space or tab) consumes the lead byte.
    assert oracle.dangling_dbcs_lead_lines(b"x = \xe1 \r\n", acp=936) == []
    assert oracle.dangling_dbcs_lead_lines(b"x = \xe1\t\r\n", acp=936) == []

    # Full-line comments are skipped.
    assert oracle.dangling_dbcs_lead_lines(b"* \xe1\r\nNOTE \xe1\r\n&& \xe1\r\n", acp=936) == []


def test_compile_dir_quarantines_ambiguous_dbcs_and_fast_fails_certain_hangs(tmp_path, monkeypatch):
    _setup_guest(tmp_path, monkeypatch, GUEST_936)
    src = tmp_path / "src"
    src.mkdir()
    (src / "good.prg").write_bytes(b"RETURN 1\r\n")
    (src / "certain_bare.prg").write_bytes(b"\xd0\r\n")
    (src / "certain_quote.prg").write_bytes(b'x = "a\xe1\r\n')
    (src / "valid_expr.prg").write_bytes(b"x = \xe1\r\n")
    (src / "bad_stmt.prg").write_bytes(b"FOOBAR \xe1\r\n")

    calls: list[tuple[list[str], int | None]] = []

    def fake_guest(src_dir, prgs, compile_as, timeout_seconds=None):
        names = [p.name for p in prgs]
        calls.append((names, timeout_seconds))
        out = {}
        for p in prgs:
            if p.stem == "bad_stmt":
                out[p.stem] = CompileResult(p.stem, None, "")
                return out, True
            out[p.stem] = CompileResult(p.stem, FXP, "")
        return out, False

    monkeypatch.setattr(oracle, "_run_guest_batch", fake_guest)
    res = oracle.compile_dir(src)

    # Main batch received only good.prg; certain hangs never hit the VM; ambiguous lines were
    # isolated one-by-one with DEFAULT_QUARANTINE_TIMEOUT.
    assert calls == [
        (["good.prg"], oracle.DEFAULT_BATCH_TIMEOUT),
        (["bad_stmt.prg"], oracle.DEFAULT_QUARANTINE_TIMEOUT),
        (["valid_expr.prg"], oracle.DEFAULT_QUARANTINE_TIMEOUT),
    ]
    assert res["good"].ok is True
    assert res["valid_expr"].ok is True and not res["valid_expr"].timed_out
    assert res["certain_bare"].timed_out is True and "PREFLIGHT" in res["certain_bare"].err
    assert res["certain_quote"].timed_out is True and "PREFLIGHT" in res["certain_quote"].err
    assert res["bad_stmt"].timed_out is True and "TIMEOUT" in res["bad_stmt"].err

    # Second run: good.prg and valid_expr.prg hit cache; bad_stmt.prg was NOT cached.
    calls.clear()
    res2 = oracle.compile_dir(src)
    assert calls == [(["bad_stmt.prg"], oracle.DEFAULT_QUARANTINE_TIMEOUT)]
    assert res2["good"].ok is True and res2["valid_expr"].ok is True
    oracle_cache.forget_identity()


def test_compile_dir_cp932_halfwidth_katakana_skips_quarantine(tmp_path, monkeypatch):
    _setup_guest(tmp_path, monkeypatch, GUEST_932)
    src = tmp_path / "src"
    src.mkdir()
    (src / "kana.prg").write_bytes(b"x = \xb1\r\n")
    (src / "sjis_lead.prg").write_bytes(b"x = \x81\r\n")

    calls: list[tuple[list[str], int | None]] = []

    def fake_guest(src_dir, prgs, compile_as, timeout_seconds=None):
        calls.append(([p.name for p in prgs], timeout_seconds))
        return {p.stem: CompileResult(p.stem, FXP, "") for p in prgs}, False

    monkeypatch.setattr(oracle, "_run_guest_batch", fake_guest)
    res = oracle.compile_dir(src)

    assert calls == [
        (["kana.prg"], oracle.DEFAULT_BATCH_TIMEOUT),
        (["sjis_lead.prg"], oracle.DEFAULT_QUARANTINE_TIMEOUT),
    ]
    assert res["kana"].ok is True and res["sjis_lead"].ok is True
    oracle_cache.forget_identity()


def test_explicit_preflight_dbcs_true_still_fast_fails_all_dangling(tmp_path, monkeypatch):
    _setup_guest(tmp_path, monkeypatch, GUEST_1250)
    src = tmp_path / "src"
    src.mkdir()
    (src / "valid_expr.prg").write_bytes(b"x = \xe1\r\n")

    calls = []
    monkeypatch.setattr(oracle, "_run_guest_batch", lambda *a, **k: calls.append(a))
    res = oracle.compile_dir(src, preflight_dbcs=True)
    assert calls == []
    assert res["valid_expr"].timed_out is True and "PREFLIGHT" in res["valid_expr"].err
    oracle_cache.forget_identity()
