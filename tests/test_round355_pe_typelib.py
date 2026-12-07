# ABOUTME: Round-355 authored tests for static PE TYPELIB extraction, MSFT type library parsing,
# ABOUTME: bounds validation against corrupt/cyclic PE/MSFT inputs, and CLI inspect/extract --typelib-out.

from __future__ import annotations

import json
import struct
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from foxlift import typelib  # noqa: E402
from test_appcontainer import build_container  # noqa: E402


def _build_synthetic_msft(
    *,
    lib_name: str = "synth_lib",
    lib_guid: str = "{11111111-2222-3333-4444-555555555555}",
    helpstring: str = "Synthetic Type Library",
    iface_name: str = "Isynth_demo",
    iface_guid: str = "{66666666-7777-8888-9999-AAAAAAAAAAAA}",
    coclass_name: str = "synth_demo",
    coclass_guid: str = "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}",
    methods: tuple[str, ...] = ("ping", "compute"),
) -> bytes:
    """Build a minimal, bounds-valid MSFT binary with 1 Dispatch interface and 1 CoClass."""
    # Name table (seg 7): each entry is u32 hash, u32 next, u8 len, u8 flags, u16 flags2, bytes + pad to 4B
    name_seg = bytearray()
    name_offs: dict[str, int] = {}
    for nm in (lib_name, iface_name, coclass_name, *methods):
        name_offs[nm] = len(name_seg)
        raw = nm.encode("ascii")
        name_seg += struct.pack("<IIBBH", 0, 0xFFFFFFFF, len(raw), 0, 0) + raw
        while len(name_seg) % 4:
            name_seg.append(0)

    # String table (seg 8): u16 len + bytes + pad to 4B
    str_seg = bytearray()
    hs_raw = helpstring.encode("ascii")
    str_seg += struct.pack("<H", len(hs_raw)) + hs_raw
    while len(str_seg) % 4:
        str_seg.append(0)

    # GUID table (seg 5): 24 bytes per entry (16B GUID + 4B hreftype + 4B next)
    guid_seg = bytearray()
    g_lib_off = len(guid_seg)
    guid_seg += uuid.UUID(lib_guid.strip("{}")).bytes_le + struct.pack("<ii", -2, -1)
    g_if_off = len(guid_seg)
    guid_seg += uuid.UUID(iface_guid.strip("{}")).bytes_le + struct.pack("<ii", 0, -1)
    g_co_off = len(guid_seg)
    guid_seg += uuid.UUID(coclass_guid.strip("{}")).bytes_le + struct.pack("<ii", 100, -1)

    # RefTab (seg 3): CoClass implements internal TypeInfo[0] (reftype=0) + 1 external ref (reftype=1)
    ref_seg = bytearray()
    ref_seg += struct.pack("<iiii", 0, 1, -1, 16)
    ref_seg += struct.pack("<iiii", 1, 0, -1, -1)

    # Compute fixed offsets: 84B header + 2*4B ti_offsets + 15*16B seg dir = 332 bytes
    nrtypeinfos = 2
    hdr_total = 84 + 4 * nrtypeinfos + 15 * 16
    ti_seg_off = hdr_total
    ti_seg_len = 2 * 100
    ref_seg_off = ti_seg_off + ti_seg_len
    guid_seg_off = ref_seg_off + len(ref_seg)
    name_seg_off = guid_seg_off + len(guid_seg)
    str_seg_off = name_seg_off + len(name_seg)
    mem_off = str_seg_off + len(str_seg)

    # Member block for Dispatch interface: u32 block_size (0), memids, name_offs, rec_offs
    n_m = len(methods)
    mem_block = bytearray()
    mem_block += struct.pack("<I", 0)
    for idx in range(n_m):
        mem_block += struct.pack("<I", idx + 1)
    for nm in methods:
        mem_block += struct.pack("<i", name_offs[nm])
    for _ in range(n_m):
        mem_block += struct.pack("<I", 0)

    # TypeInfo[0]: TKIND_DISPATCH (4)
    ti0 = [0] * 25
    ti0[0] = 4
    ti0[1] = mem_off
    ti0[6] = n_m  # c_func = n_m, c_var = 0
    ti0[11] = g_if_off
    ti0[13] = name_offs[iface_name]
    ti0[15] = -1
    # TypeInfo[1]: TKIND_COCLASS (5)
    ti1 = [0] * 25
    ti1[0] = 5
    ti1[1] = -1
    ti1[11] = g_co_off
    ti1[13] = name_offs[coclass_name]
    ti1[15] = -1
    ti1[19] = 2  # c_impl = 2 (1 internal + 1 external)
    ti1[21] = 0  # RefTab offset 0
    ti_seg = struct.pack("<25i", *ti0) + struct.pack("<25i", *ti1)

    header = b"MSFT" + struct.pack(
        "<HHiiiiiiiiiiiiiiiiiii",
        2, 1, g_lib_off, 1033, 0, 0x41, 0x00010000, 0, nrtypeinfos,
        0, 0, 0, len(name_offs), len(name_seg), name_offs[lib_name],
        -1, -1, 0, 0, -1, 0,
    )
    ti_offsets = struct.pack("<2I", 0, 100)
    segs = [(-1, 0)] * 15
    segs[0] = (ti_seg_off, len(ti_seg))
    segs[3] = (ref_seg_off, len(ref_seg))
    segs[5] = (guid_seg_off, len(guid_seg))
    segs[7] = (name_seg_off, len(name_seg))
    segs[8] = (str_seg_off, len(str_seg))
    seg_dir = b"".join(struct.pack("<iiii", o, l, -1, 15) for o, l in segs)
    return bytes(header + ti_offsets + seg_dir + ti_seg + ref_seg + guid_seg + name_seg + str_seg + mem_block)


def _build_synthetic_pe_with_typelib(
    tlb_bytes: bytes,
    *,
    pe64: bool = False,
    overlay: bytes = b"",
    type_name: str = "TYPELIB",
    res_id: int = 1,
    lang_id: int = 1033,
    cyclic_rsrc: bool = False,
) -> bytes:
    """Build a minimal valid PE32 or PE32+ image containing a .rsrc section with TYPELIB."""
    rsrc_rva = 0x2000
    rsrc_raw = 0x200
    # Layout inside .rsrc:
    #   0x000: root dir (16 + 8 = 24B)
    #   0x018: name string (2 + 2*len(type_name))
    #   0x040: level-2 dir (16 + 8 = 24B)
    #   0x060: level-3 dir (16 + 8 = 24B)
    #   0x080: data entry (16B)
    #   0x0A0: tlb_bytes
    rsrc = bytearray(0xA0 + len(tlb_bytes))
    t_utf16 = type_name.encode("utf-16-le")
    struct.pack_into("<H", rsrc, 0x18, len(type_name))
    rsrc[0x1A : 0x1A + len(t_utf16)] = t_utf16
    # Root dir: 1 named entry -> 0x40 (or 0 if cyclic)
    struct.pack_into("<HH", rsrc, 12, 1, 0)
    struct.pack_into("<II", rsrc, 16, 0x80000000 | 0x18, 0x80000000 | (0x00 if cyclic_rsrc else 0x40))
    # Level-2 dir: 1 ID entry -> 0x60
    struct.pack_into("<HH", rsrc, 0x40 + 12, 0, 1)
    struct.pack_into("<II", rsrc, 0x40 + 16, res_id, 0x80000000 | 0x60)
    # Level-3 dir: 1 lang entry -> data @ 0x80
    struct.pack_into("<HH", rsrc, 0x60 + 12, 0, 1)
    struct.pack_into("<II", rsrc, 0x60 + 16, lang_id, 0x80)
    # Data entry: RVA = rsrc_rva + 0xA0, size = len(tlb_bytes)
    struct.pack_into("<IIII", rsrc, 0x80, rsrc_rva + 0xA0, len(tlb_bytes), 0, 0)
    rsrc[0xA0 : 0xA0 + len(tlb_bytes)] = tlb_bytes
    while len(rsrc) % 0x200:
        rsrc.append(0)

    e_lfanew = 0x80
    opt_size = 240 if pe64 else 224
    pe = bytearray(rsrc_raw)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, e_lfanew)
    pe[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, e_lfanew + 6, 1)  # 1 section
    struct.pack_into("<H", pe, e_lfanew + 20, opt_size)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", pe, opt_off, 0x20B if pe64 else 0x10B)
    num_dd_off = opt_off + (108 if pe64 else 92)
    dd_off = opt_off + (112 if pe64 else 96)
    struct.pack_into("<I", pe, num_dd_off, 16)
    struct.pack_into("<II", pe, dd_off + 16, rsrc_rva, len(rsrc))
    # Section header for .rsrc
    sec_off = opt_off + opt_size
    pe[sec_off : sec_off + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIII", pe, sec_off + 8, len(rsrc), rsrc_rva, len(rsrc), rsrc_raw)
    return bytes(pe) + bytes(rsrc) + overlay


def test_extract_and_parse_pe32_and_pe64_typelib():
    tlb = _build_synthetic_msft()
    for pe64 in (False, True):
        pe_buf = _build_synthetic_pe_with_typelib(tlb, pe64=pe64)
        found = typelib.extract_pe_typelibs(pe_buf)
        assert len(found) == 1
        assert found[0].resource_id == 1
        assert found[0].language_id == 1033
        assert found[0].data == tlb

        parsed = typelib.parse_msft_typelib(found[0].data)
        assert parsed.library_name == "synth_lib"
        assert parsed.library_guid == "{11111111-2222-3333-4444-555555555555}"
        assert parsed.helpstring == "Synthetic Type Library"
        assert parsed.lcid == 1033
        coclasses = parsed.coclasses()
        assert len(coclasses) == 1
        assert coclasses[0]["name"] == "synth_demo"
        assert coclasses[0]["clsid"] == "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}"
        assert coclasses[0]["interface"] == "Isynth_demo"
        assert coclasses[0]["iid"] == "{66666666-7777-8888-9999-AAAAAAAAAAAA}"
        assert coclasses[0]["methods"] == ["ping", "compute"]
        assert coclasses[0]["external_impl_count"] == 1


def test_bounds_validation_on_corrupt_pe_and_msft_inputs():
    tlb = _build_synthetic_msft()
    # Non-PE, truncated PE, cyclic .rsrc, non-TYPELIB resource name all safely return []
    assert typelib.extract_pe_typelibs(b"") == []
    assert typelib.extract_pe_typelibs(b"\xfe\xf2\xff\x20" + b"\x00" * 128) == []
    assert typelib.extract_pe_typelibs(b"MZ" + b"\x00" * 60) == []
    assert typelib.extract_pe_typelibs(_build_synthetic_pe_with_typelib(tlb, type_name="OTHER")) == []
    assert typelib.extract_pe_typelibs(_build_synthetic_pe_with_typelib(tlb, cyclic_rsrc=True)) == []
    pe = _build_synthetic_pe_with_typelib(tlb)
    assert typelib.extract_pe_typelibs(pe[:0x240]) == []

    # Invalid / truncated / corrupted MSFT raises ValueError cleanly
    with pytest.raises(ValueError, match="not an MSFT"):
        typelib.parse_msft_typelib(b"NOPE" + b"\x00" * 100)
    with pytest.raises(ValueError, match="truncated"):
        typelib.parse_msft_typelib(tlb[:100])
    bad_count = bytearray(tlb)
    struct.pack_into("<i", bad_count, 32, 999999)
    with pytest.raises(ValueError, match="invalid MSFT TypeInfo count"):
        typelib.parse_msft_typelib(bytes(bad_count))
    bad_seg = bytearray(tlb)
    struct.pack_into("<i", bad_seg, 84 + 8, 0x7FFFFFF0)
    with pytest.raises(ValueError, match="out-of-bounds MSFT segment"):
        typelib.parse_msft_typelib(bytes(bad_seg))


def test_cli_inspect_and_extract_typelib_preserves_member_counts(tmp_path: Path):
    tlb = _build_synthetic_msft()
    # Build a synthetic APP overlay and attach it after a valid PE32 with embedded TYPELIB
    app_buf, _ = build_container([("readme.txt", b"hello", 0)])
    plain_app = tmp_path / "plain.app"
    plain_app.write_bytes(app_buf)

    pe_prefix = _build_synthetic_pe_with_typelib(tlb)
    shifted_app, _ = build_container([("readme.txt", b"hello", 0)], base=len(pe_prefix))

    com_dll = tmp_path / "synth.dll"
    com_dll.write_bytes(pe_prefix + shifted_app[len(pe_prefix):])

    # Plain .app inspect must NOT gain a "typelibs" key
    r_plain = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", str(plain_app), "--json"],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_plain.returncode == 0, r_plain.stderr
    plain_ins = json.loads(r_plain.stdout)
    assert "typelibs" not in plain_ins
    assert plain_ins["entry_count"] == 1

    # PE+TYPELIB DLL inspect reports static typelib metadata alongside existing entry_count
    r_dll = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", str(com_dll), "--json"],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_dll.returncode == 0, r_dll.stderr
    dll_ins = json.loads(r_dll.stdout)
    assert dll_ins["entry_count"] == 1
    assert len(dll_ins["typelibs"]) == 1
    assert dll_ins["typelibs"][0]["parsed"]["library_guid"] == "{11111111-2222-3333-4444-555555555555}"

    # Default extract leaves member count & output tree untouched (no .tlb dropped into outdir)
    out_default = tmp_path / "ext_default"
    r_ed = subprocess.run(
        [sys.executable, "-m", "foxlift", "extract", str(com_dll), "-o", str(out_default), "--json"],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_ed.returncode == 0, r_ed.stderr
    ed = json.loads(r_ed.stdout)
    assert ed["n_entries"] == 1 and ed["landed"] == 1
    assert "typelibs" not in ed
    assert sorted(p.name for p in out_default.rglob("*") if p.is_file()) == ["readme.txt"]

    # Explicit --typelib-out writes exact .tlb bytes separately while preserving extract member counts
    out_with_tlb = tmp_path / "ext_with_tlb"
    tlb_sep = tmp_path / "meta" / "synth.tlb"
    r_et = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "extract", str(com_dll),
            "-o", str(out_with_tlb), "--typelib-out", str(tlb_sep), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_et.returncode == 0, r_et.stderr
    et = json.loads(r_et.stdout)
    assert et["n_entries"] == 1 and et["landed"] == 1
    assert sorted(p.name for p in out_with_tlb.rglob("*") if p.is_file()) == ["readme.txt"]
    assert tlb_sep.read_bytes() == tlb
    assert len(et["typelibs"]) == 1
    assert et["typelibs"][0]["parsed"]["coclasses"][0]["clsid"] == "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}"

    # Refuses to overwrite existing --typelib-out unless --overwrite is passed
    r_dup = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "extract", str(com_dll),
            "-o", str(tmp_path / "ext_dup"), "--typelib-out", str(tlb_sep), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_dup.returncode != 0


def test_separate_library_outputs_preserve_order_and_protected_paths(tmp_path, monkeypatch):
    libs = [typelib.EmbeddedTypeLib("French/Canada", 3084, 10, 3, b"one"),
            typelib.EmbeddedTypeLib("English", 1033, 13, 3, b"two")]
    monkeypatch.setattr(typelib, "extract_pe_typelibs", lambda _data: libs)
    dest = tmp_path / "libraries"
    dest.mkdir()
    existing = dest / "server_2.tlb"
    existing.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        typelib.write_pe_typelibs(b"", dest, stem="server")
    assert list(dest.iterdir()) == [existing]
    with pytest.raises(ValueError):
        typelib.write_pe_typelibs(b"", dest, stem="server", overwrite=True, protected_paths=(existing,))
    assert existing.read_bytes() == b"existing"
    outputs = typelib.write_pe_typelibs(b"", dest, stem="server", overwrite=True)
    assert [row["resource_id"] for row in outputs] == ["French/Canada", "English"]
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == {"server_1.tlb": b"one", "server_2.tlb": b"two"}
