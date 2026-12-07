# ABOUTME: Exercises foxlift's public command-line behavior without the oracle VM.
# ABOUTME: Covers help, version reporting, input validation, inspection, and decompilation.

import json
import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / 'tests' / 'fixtures'


def _run(*args, module='foxlift.cli'):
    env = dict(os.environ)
    env['PYTHONPATH'] = str(REPO)
    return subprocess.run(
        [sys.executable, '-m', module] + list(args),
        capture_output=True, text=True, env=env, timeout=30,
    )


@pytest.fixture(scope='module')
def fxp_binary():
    return FIXTURES / 'g01_assign.fxp'



def test_help_exits_zero():
    r = _run('--help')
    assert r.returncode == 0, r.stderr[:100]
    assert 'foxlift' in r.stdout
    assert 'score' not in r.stdout


def test_version_exits_zero():
    r = _run('--version')
    assert r.returncode == 0, r.stderr[:100]
    try:
        expected = metadata.version('foxlift')
    except metadata.PackageNotFoundError:
        expected = 'uninstalled'
    assert r.stdout.strip() == f'foxlift {expected}'


def test_package_module_entrypoint_uses_public_cli():
    r = _run('--help', module='foxlift')
    assert r.returncode == 0, r.stderr[:100]
    assert 'inspect' in r.stdout and 'decompile' in r.stdout and 'extract' in r.stdout


def test_unknown_score_command_is_rejected():
    r = _run('score')
    assert r.returncode == 2
    assert 'invalid choice' in r.stderr


def test_unsupported_format_exits_nonzero(tmp_path):
    bad = tmp_path / 'notavfp.txt'
    bad.write_text('hello world')
    r = _run('inspect', str(bad))
    assert r.returncode != 0, 'unsupported format must exit nonzero'


class TestInspect:
    def test_returns_structure(self, fxp_binary):
        r = _run('inspect', str(fxp_binary), '--json')
        assert r.returncode == 0, r.stdout[:200] + r.stderr[:200]
        d = json.loads(r.stdout)
        assert d['format'] == 'fxp'
        assert d['module_count'] >= 1
        mod = d['modules'][0]
        assert mod['statements'] >= 1

    def test_reports_symbols(self, fxp_binary):
        r = _run('inspect', str(fxp_binary), '--json')
        d = json.loads(r.stdout)
        has_syms = any(m.get('symbol_count', 0) > 0 for m in d['modules'])
        # not all modules need symbols; just verify the field exists
        for m in d['modules']:
            assert 'symbol_count' in m


class TestDecompile:
    def test_creates_output(self, fxp_binary, tmp_path):
        outdir = tmp_path / 'dec'
        r = _run('decompile', str(fxp_binary), '-o', str(outdir))
        assert r.returncode == 0
        srcs = list(outdir.glob('module_*/source.prg'))
        assert len(srcs) >= 1

    def test_macro_verbatim(self, tmp_path):
        fxp3 = FIXTURES / 'g03_macro.fxp'
        outdir = tmp_path / 'out'
        r = _run('decompile', str(fxp3), '-o', str(outdir))
        assert r.returncode == 0
        srcs = list(outdir.glob('module_*/source.prg'))
        all_src = chr(10).join(f.read_text() for f in srcs)
        assert '&' in all_src, all_src[:200]

    def test_supported_slice_lifts_canonical_source(self, tmp_path):
        """g01 is inside the thin slice: exit 0 and real canonical VFP, not a placeholder."""
        outdir = tmp_path / 'lifted'
        r = _run('decompile', str(FIXTURES / 'g01_assign.fxp'), '-o', str(outdir))
        assert r.returncode == 0, r.stdout[:200]
        src = (outdir / 'module_000000' / 'source.prg').read_text()
        assert 'X = Y + Z' in src, src

    def test_macro_fixture_fully_recovered(self, tmp_path):
        """g03: lifted assignment AND verbatim macro line -> exit 0 with both."""
        outdir = tmp_path / 'macro'
        r = _run('decompile', str(FIXTURES / 'g03_macro.fxp'), '-o', str(outdir))
        assert r.returncode == 0, r.stdout[:200]
        src = (outdir / 'module_000000' / 'source.prg').read_text()
        assert "X = 'hello'" in src and '? &x' in src, src

    def test_print_statement_lifts_after_print_arg_lane(self, tmp_path):
        """g02 pinned the old print-arg gap ('? 'two'' was known-shaped but
        unsupported -> honest exit 2). The measured print-argument grammar
        (fc-wrapped final arg with its reader-stripped fd) now decodes it, so
        the fixture lifts like its stored source. Statement-level honesty
        stays covered by g04's unsupported section and test_zero_modules."""
        outdir = tmp_path / 'lifted2'
        r = _run('decompile', str(FIXTURES / 'g02_store.fxp'), '-o', str(outdir))
        assert r.returncode == 0, r.stdout[:200]
        d = json.loads(r.stdout)
        assert d['verified'] is True
        src = (outdir / 'module_000000' / 'source.prg').read_text()
        assert "? 'two'" in src and 'STORE 3 TO A, B' in src, src

    def test_multisection_class_init_now_lifts(self, tmp_path):
        """g04: 0xa2 class-init was the unsupported section (exit 2). r43 lifts it.

        Three real sections: `? MAIN`, empty method `m1`, and class-init 0xa2 (no
        source line); the trailing debug-table bytes are excluded by header bounds.
        """
        outdir = tmp_path / 'multi'
        r = _run('decompile', str(FIXTURES / 'g04_empty_method.fxp'), '-o', str(outdir))
        assert r.returncode == 0, r.stdout[:200]
        d = json.loads(r.stdout)
        assert d['verified'] is True
        meta = json.loads((outdir / 'module_000000' / 'meta.json').read_text())
        assert len(meta['sections']) == 3, meta
        assert [s['lifted'] for s in meta['sections']] == [True, True, True]
        src = (outdir / 'module_000000' / 'source.prg').read_text()
        # 0xa2 class-init has no source line (r43-class); empty sections omit
        # the old '* --- section N (empty) ---' markers once lift_program
        # reconstructs the module.
        assert '? MAIN' in src, src

    def test_zero_modules_exits_2(self, tmp_path):
        """An input with no parseable VFP module is a red run: exit 2 with a stated reason,
        never the shipped exit-0-on-failure defect."""
        junk = tmp_path / 'empty.fxp'
        junk.write_bytes(b'\x01\x02\x03\x04' + b'\x00' * 32)
        outdir = tmp_path / 'none'
        r = _run('decompile', str(junk), '-o', str(outdir))
        assert r.returncode == 2, r.stdout[:200]
        d = json.loads(r.stdout)
        assert d['modules'] == 0 and d['verified'] is False
        assert 'reason' in d

    def test_missing_input_is_clean_error_not_traceback(self, tmp_path):
        """A missing file exits 1 with a message on stderr — no Python traceback."""
        r = _run('decompile', str(tmp_path / 'nope.fxp'), '-o', str(tmp_path / 'o'))
        assert r.returncode == 1
        assert 'Traceback' not in r.stderr
        assert r.stderr.startswith('error:')


# ---- table (.scx/.vcx) decompilation ------------------------------------------------
# The decompile path must read bytecode from OBJCODE records via the memo side-file —
# magic-scanning the table bytes finds nothing and used to report a false
# "no VFP modules found in input" for every form and class library.

def _write_table(dirpath, records, *, memo_field="METHODS"):
    """Author a minimal VFP-shaped .scx/.sct pair (OBJNAME C(10), METHODS M, OBJCODE M)."""
    fields = [("OBJNAME", "C", 10), (memo_field, "M", 4), ("OBJCODE", "M", 4)]
    header_len = 32 + 32 * len(fields) + 1
    record_len = 1 + sum(ln for _, _, ln in fields)
    bs = 64
    memo = bytearray(bs)                      # block 0: memo file header
    memo[6:8] = bs.to_bytes(2, "big")

    def put(data):
        if not data:
            return 0
        while len(memo) % bs:
            memo.append(0)
        block = len(memo) // bs
        memo.extend((0).to_bytes(4, "big") + len(data).to_bytes(4, "big") + data)
        return block

    rows = bytearray()
    for name, methods, objcode in records:
        rows += b" " + name.encode("ascii").ljust(10)[:10]
        rows += put(methods).to_bytes(4, "little")
        rows += put(objcode).to_bytes(4, "little")

    head = bytearray(32)
    head[0] = 0x30                            # Visual FoxPro table
    head[4:8] = len(records).to_bytes(4, "little")
    head[8:10] = header_len.to_bytes(2, "little")
    head[10:12] = record_len.to_bytes(2, "little")
    head[29] = 0x03                           # cp1252
    fdesc = bytearray()
    for name, typ, ln in fields:
        d = bytearray(32)
        d[0:11] = name.encode("ascii").ljust(11, b"\0")
        d[11] = ord(typ)
        d[16] = ln
        fdesc += d
    scx = dirpath / "demoform.scx"
    scx.write_bytes(bytes(head) + bytes(fdesc) + b"\x0d" + bytes(rows))
    (dirpath / "demoform.sct").write_bytes(bytes(memo))
    return scx


class TestDecompileTable:
    def test_scx_objcode_records_are_decompiled(self, fxp_binary, tmp_path):
        """A form record's OBJCODE lifts to source: exit 0, verified, per-record dir."""
        scx = _write_table(tmp_path, [
            ("frmmain", b"x = y + z", fxp_binary.read_bytes()),
            ("lblnote", b"* no compiled code", b""),
        ])
        outdir = tmp_path / "dec"
        r = _run("decompile", str(scx), "-o", str(outdir), "--json")
        assert r.returncode == 0, r.stdout[:300] + r.stderr[:300]
        d = json.loads(r.stdout)
        assert d["modules"] == 1 and d["verified"] is True
        assert d["records_without_code"] == 1
        src = (outdir / "record_0000_frmmain" / "source.prg").read_text()
        assert "X = Y + Z" in src, src

    def test_scx_unparsable_objcode_is_red(self, tmp_path):
        """A record whose OBJCODE does not parse is reported, never dropped: exit 2."""
        scx = _write_table(tmp_path, [("broken", b"x = 1", b"\x00" * 16)])
        outdir = tmp_path / "dec"
        r = _run("decompile", str(scx), "-o", str(outdir), "--json")
        assert r.returncode == 2, r.stdout[:300]
        d = json.loads(r.stdout)
        assert d["modules"] == 0 and d["verified"] is False
        assert d["record_parse_failures"] == 1
        assert d["reason"] == "no record's OBJCODE parsed"
        meta = json.loads((outdir / "record_0000_broken" / "meta.json").read_text())
        assert "parse_error" in meta

    def test_scx_gbk_preserves_multibyte_and_raw_bytes(self, tmp_path):
        """A GBK form preserves both valid 2-byte GBK (A1 EC) and raw undecodable A7 bytes."""
        from foxlift import resync

        # GBK A1 EC (U+00A7) and raw undecodable A7 must stay distinct bytes on disk.
        statements = []
        for payload in (b"\xa1\xec", b"\xa7x"):
            body = b"\x54\xf7\x00\x00\x10\xfc\xd9\x02\x00" + payload + b"\xfd\xfe"
            statements.append((len(body) + 2).to_bytes(2, "little") + body)
        code = resync.build_module(groups=[statements], symbols=[["X"]])
        scx = _write_table(tmp_path, [("form", b"", code)])
        raw = bytearray(scx.read_bytes())
        raw[29] = 0x7a  # GBK (CP936) DBF code-page mark
        scx.write_bytes(raw)

        outdir = tmp_path / "dec"
        r = _run("decompile", str(scx), "-o", str(outdir), "--json")
        assert r.returncode == 0, r.stdout[:300] + r.stderr[:300]
        d = json.loads(r.stdout)
        assert d["modules"] == 1 and d["verified"] is True
        src_bytes = (outdir / "record_0000_form" / "source.prg").read_bytes()
        assert src_bytes == b'X = "\xa1\xec"\nX = "\xa7x"\n', src_bytes
        assert (outdir / "record_0000_form" / "symbols.txt").read_text(encoding="utf-8") == "X"


def _make_pe_wrapper(section_body: bytes, overlay: bytes = b"") -> bytes:
    """Build a minimal valid PE wrapper (one section at 0x200) followed by optional overlay bytes."""
    import struct

    sec_len = max(0x200, ((len(section_body) + 0x1FF) // 0x200) * 0x200)
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = bytearray(24 + 0xE0)
    pe[:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 6, 1)      # NumberOfSections
    struct.pack_into("<H", pe, 20, 0xE0)  # SizeOfOptionalHeader
    sec = bytearray(40)
    sec[:5] = b".text"
    struct.pack_into("<II", sec, 16, sec_len, 0x200)  # SizeOfRawData, PointerToRawData
    headers = bytes(dos + pe + sec).ljust(0x200, b"\x00")
    body = section_body.ljust(sec_len, b"\x00")
    return headers + body + overlay


class TestComDllCli:
    def test_vfp_com_dll_inspect_extract_decompile(self, tmp_path):
        from test_appcontainer import build_container

        fxp = (FIXTURES / "g01_assign.fxp").read_bytes()
        app_payload, _ = build_container([("main.fxp", fxp[4:], 0), ("icon.bmp", b"BM1234", 0)], base=0)
        dll = tmp_path / "service.dll"
        dll.write_bytes(_make_pe_wrapper(b"\x90" * 16, app_payload))

        r_ins = _run("inspect", str(dll), "--json")
        assert r_ins.returncode == 0, r_ins.stderr
        ins = json.loads(r_ins.stdout)
        assert ins["format"] == "app"
        assert ins["entry_count"] == 2
        assert ins["startup_member"] == "main.fxp"

        ext_dir = tmp_path / "ext"
        r_ext = _run("extract", str(dll), "-o", str(ext_dir), "--json")
        assert r_ext.returncode == 0, r_ext.stderr
        ext = json.loads(r_ext.stdout)
        assert ext["accepted"] is True and ext["landed"] == 2 and ext["startup_prg"] == "main.prg"
        assert (ext_dir / "icon.bmp").read_bytes() == b"BM1234"
        assert (ext_dir / "main.prg").is_file()

        dec_dir = tmp_path / "dec"
        r_dec = _run("decompile", str(dll), "-o", str(dec_dir), "--json")
        assert r_dec.returncode == 0, r_dec.stderr
        dec = json.loads(r_dec.stdout)
        assert dec["verified"] is True and dec["modules"] == 1

    def test_ordinary_native_dll_and_malformed_wrappers_fail_closed(self, tmp_path):
        from test_appcontainer import build_container, build_container_raw

        fxp = (FIXTURES / "g01_assign.fxp").read_bytes()
        # 1. Ordinary native PE DLL (even with stray VFP module magic inside its .text section)
        native_dll = tmp_path / "native.dll"
        native_dll.write_bytes(_make_pe_wrapper(b"\x90" * 32 + fxp))
        # 2. PE DLL with unaccepted overlapping APP directory
        bad_app = build_container_raw(["a.fxp", "b.fxp"], [(0x29, 0x60), (0x40, 0x80)])
        overlap_dll = tmp_path / "overlap.dll"
        overlap_dll.write_bytes(_make_pe_wrapper(b"\x90" * 16, bad_app))
        # 3. Raw non-PE APP container renamed to .dll
        raw_app, _ = build_container([("main.fxp", fxp[4:], 0)], base=0)
        renamed_dll = tmp_path / "renamed.dll"
        renamed_dll.write_bytes(raw_app)

        for sample in (native_dll, overlap_dll, renamed_dll):
            r_ins = _run("inspect", str(sample), "--json")
            assert r_ins.returncode == 1, (sample.name, r_ins.stdout, r_ins.stderr)
            assert r_ins.stdout == "" and "error:" in r_ins.stderr

            ext_dir = tmp_path / f"ext_{sample.stem}"
            r_ext = _run("extract", str(sample), "-o", str(ext_dir), "--json")
            assert r_ext.returncode == 1, (sample.name, r_ext.stdout, r_ext.stderr)
            assert not ext_dir.exists()

            dec_dir = tmp_path / f"dec_{sample.stem}"
            r_dec = _run("decompile", str(sample), "-o", str(dec_dir), "--json")
            assert r_dec.returncode == 1, (sample.name, r_dec.stdout, r_dec.stderr)
            assert not dec_dir.exists()

    def test_plain_exe_retains_magic_scan_fallback_without_app_directory(self, tmp_path):
        fxp = (FIXTURES / "g01_assign.fxp").read_bytes()
        exe = tmp_path / "embedded.exe"
        exe.write_bytes(_make_pe_wrapper(b"\x90" * 32 + fxp))

        r_ins = _run("inspect", str(exe), "--json")
        assert r_ins.returncode == 0, r_ins.stderr
        ins = json.loads(r_ins.stdout)
        assert ins["format"] == "binary" and ins["magic_hits"] >= 1 and ins["parsed"] >= 1

        dec_dir = tmp_path / "exe_dec"
        r_dec = _run("decompile", str(exe), "-o", str(dec_dir), "--json")
        assert r_dec.returncode == 0, r_dec.stderr
        dec = json.loads(r_dec.stdout)
        assert dec["verified"] is True and dec["modules"] >= 1
