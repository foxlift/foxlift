# ABOUTME: Round-356 authored public tests for opt-in COM MTDLL CLI assembly, static MSFT FuncDesc
# ABOUTME: signature recovery, TEXT/ENDTEXT and PUBLIC/PROTECTED/HIDDEN guards, idempotency, and safety.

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

from foxlift import dbf, project, typelib  # noqa: E402
from test_appcontainer import build_container  # noqa: E402
from test_round355_pe_typelib import _build_synthetic_pe_with_typelib  # noqa: E402


def _build_typed_msft(
    *,
    lib_name: str = "acme_srv",
    lib_guid: str = "{10203040-5060-7080-90A0-B0C0D0E0F001}",
    helpstring: str = "AcmeSrv Type Library",
    iface_name: str = "Iacme_worker",
    iface_guid: str = "{10203040-5060-7080-90A0-B0C0D0E0F002}",
    coclass_name: str = "acme_worker",
    coclass_guid: str = "{10203040-5060-7080-90A0-B0C0D0E0F003}",
    funcs: list[tuple[int, str, list[tuple[str, int, int]]]] | None = None,
) -> bytes:
    """Build a bounds-valid MSFT Type Library containing real MSFT FuncDesc & TypeDesc records.

    Each entry in `funcs` is `(dispid, name, [(param_name, raw_type_code, param_flags), ...])`.
    TypeDesc entries are encoded as:
      - `0x80000000 | vt` for direct scalar VT_*
      - `0` = `*VT_VARIANT` (TypeDesc offset 0)
      - `8` = `*VT_BOOL` (TypeDesc offset 8)
    """
    if funcs is None:
        funcs = [
            # run_cmd(c_cmd AS STRING) AS VOID
            (0, "run_cmd", [("c_cmd", 0x80000008, 1)]),
            # eval_expr(c_expr AS STRING) AS VARIANT
            (1, "eval_expr", [("c_expr", 0x80000008, 1), ("RetVal", 0, 2 | 8)]),
            # touch_item(c_item) -> untyped *VT_VARIANT[in,out] + *VT_VARIANT[out,retval]
            (2, "touch_item", [("c_item", 0, 1 | 2), ("RetVal", 0, 2 | 8)]),
            # check_flag(l_flag AS LOGICAL) AS LOGICAL
            (3, "check_flag", [("l_flag", 0x8000000B, 1), ("RetVal", 8, 2 | 8)]),
        ]

    all_names = [lib_name, iface_name, coclass_name]
    for _dispid, fn_name, params in funcs:
        if fn_name not in all_names:
            all_names.append(fn_name)
        for pn, _pt, _pf in params:
            if pn not in all_names:
                all_names.append(pn)

    name_seg = bytearray()
    name_offs: dict[str, int] = {}
    for nm in all_names:
        name_offs[nm] = len(name_seg)
        raw = nm.encode("ascii")
        name_seg += struct.pack("<IIBBH", 0, 0xFFFFFFFF, len(raw), 0, 0) + raw
        while len(name_seg) % 4:
            name_seg.append(0)

    str_seg = bytearray()
    hs_raw = helpstring.encode("ascii")
    str_seg += struct.pack("<H", len(hs_raw)) + hs_raw
    while len(str_seg) % 4:
        str_seg.append(0)

    guid_seg = bytearray()
    g_lib_off = len(guid_seg)
    guid_seg += uuid.UUID(lib_guid.strip("{}")).bytes_le + struct.pack("<ii", -2, -1)
    g_if_off = len(guid_seg)
    guid_seg += uuid.UUID(iface_guid.strip("{}")).bytes_le + struct.pack("<ii", 0, -1)
    g_co_off = len(guid_seg)
    guid_seg += uuid.UUID(coclass_guid.strip("{}")).bytes_le + struct.pack("<ii", 100, -1)

    ref_seg = struct.pack("<iiii", 0, 1, -1, -1)
    td_seg = struct.pack("<HHI", 26, 0, 0x8000000C) + struct.pack("<HHI", 26, 0, 0x8000000B)

    recs_buf = bytearray()
    rec_offs: list[int] = []
    memids: list[int] = []
    fn_name_offs: list[int] = []
    for dispid, fn_name, params in funcs:
        rec_offs.append(len(recs_buf))
        memids.append(dispid)
        fn_name_offs.append(name_offs[fn_name])
        nrargs = len(params)
        rec_sz = 24 + 12 * nrargs
        fkccic = 1 << 3
        recs_buf += struct.pack("<HHiIHHIHH", rec_sz, 0, -0x7FFFFFE7, 0, 0, 24, fkccic, nrargs, 0)
        for pn, pt, pf in params:
            pt_signed = pt - 0x100000000 if pt >= 0x80000000 else pt
            recs_buf += struct.pack("<iiI", pt_signed, name_offs[pn], pf)

    mem_block = bytearray()
    mem_block += struct.pack("<I", len(recs_buf))
    mem_block += recs_buf
    mem_block += struct.pack(f"<{len(memids)}i", *memids)
    mem_block += struct.pack(f"<{len(fn_name_offs)}i", *fn_name_offs)
    mem_block += struct.pack(f"<{len(rec_offs)}I", *rec_offs)

    nrtypeinfos = 2
    hdr_total = 84 + 4 * nrtypeinfos + 15 * 16
    ti_seg_off = hdr_total
    ti_seg_len = 2 * 100
    ref_seg_off = ti_seg_off + ti_seg_len
    guid_seg_off = ref_seg_off + len(ref_seg)
    name_seg_off = guid_seg_off + len(guid_seg)
    str_seg_off = name_seg_off + len(name_seg)
    td_seg_off = str_seg_off + len(str_seg)
    mem_off = td_seg_off + len(td_seg)

    ti0 = [0] * 25
    ti0[0] = 4
    ti0[1] = mem_off
    ti0[6] = len(funcs)
    ti0[11] = g_if_off
    ti0[13] = name_offs[iface_name]
    ti0[15] = -1
    ti1 = [0] * 25
    ti1[0] = 5
    ti1[1] = -1
    ti1[11] = g_co_off
    ti1[13] = name_offs[coclass_name]
    ti1[15] = -1
    ti1[19] = 1
    ti1[21] = 0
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
    segs[9] = (td_seg_off, len(td_seg))
    seg_dir = b"".join(struct.pack("<iiii", o, l, -1, 15) for o, l in segs)
    return bytes(
        header + ti_offsets + seg_dir + ti_seg + ref_seg + guid_seg + name_seg + str_seg + td_seg + mem_block
    )


def test_parse_msft_funcdescs_and_vfp_method_declarations():
    tlb = _build_typed_msft()
    info = typelib.parse_msft_typelib(tlb)
    coclasses = info.coclasses()
    assert len(coclasses) == 1
    details = coclasses[0]["methods_detail"]
    assert [(m["dispid"], m["name"], m["invkind"]) for m in details] == [
        (0, "run_cmd", "FUNC"),
        (1, "eval_expr", "FUNC"),
        (2, "touch_item", "FUNC"),
        (3, "check_flag", "FUNC"),
    ]

    ti_iface = info.typeinfos[0]
    decls = [typelib.vfp_method_declaration(m) for m in ti_iface.methods_detail]
    assert decls == [
        "PROCEDURE run_cmd(c_cmd AS STRING) AS VOID",
        "PROCEDURE eval_expr(c_expr AS STRING) AS VARIANT",
        "PROCEDURE touch_item(c_item)",
        "PROCEDURE check_flag(l_flag AS LOGICAL) AS LOGICAL",
    ]

    bad_safearray = typelib.MethodSignature(
        dispid=10, invkind="FUNC", name="bad_arr", ret_type="VT_HRESULT",
        params=(typelib.ParamSignature("a_vals", "VT_SAFEARRAY", ("in",)),),
    )
    with pytest.raises(ValueError, match="unsupported COM \\[in\\] parameter type"):
        typelib.vfp_method_declaration(bad_safearray)

    bad_ret = typelib.MethodSignature(
        dispid=11, invkind="FUNC", name="bad_udt", ret_type="VT_HRESULT",
        params=(typelib.ParamSignature("RetVal", "*VT_USERDEFINED", ("out", "retval")),),
    )
    with pytest.raises(ValueError, match="unsupported COM return type"):
        typelib.vfp_method_declaration(bad_ret)

    bad_prop = typelib.MethodSignature(
        dispid=12, invkind="PROPGET", name="prop_x", ret_type="VT_HRESULT", params=(),
    )
    with pytest.raises(ValueError, match="unsupported COM member invoke kind"):
        typelib.vfp_method_declaration(bad_prop)


def test_unsupported_com_type_does_not_break_exact_typelib_export_or_inspect(tmp_path: Path):
    """Exact PE TYPELIB extraction and static inspect must succeed even when a method uses an unsupported VT_*."""
    tlb_bytes = _build_typed_msft(funcs=[(0, "run_cmd", [("c_arr", 0x8000001B, 1)])])  # VT_SAFEARRAY
    pe_prefix = _build_synthetic_pe_with_typelib(tlb_bytes)
    shifted_app, _ = build_container([("readme.txt", b"ok", 0)], base=len(pe_prefix))
    dll_path = tmp_path / "unsupported_vt.dll"
    dll_path.write_bytes(pe_prefix + shifted_app[len(pe_prefix):])

    r_ins = subprocess.run(
        [sys.executable, "-m", "foxlift", "inspect", str(dll_path), "--json"],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_ins.returncode == 0, r_ins.stderr
    ins = json.loads(r_ins.stdout)
    assert ins["typelibs"][0]["parsed"]["coclasses"][0]["methods_detail"][0]["params"][0]["type"] == "VT_SAFEARRAY"

    tlb_out = tmp_path / "exported" / "exact.tlb"
    r_ext = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "extract", str(dll_path),
            "-o", str(tmp_path / "ext"), "--typelib-out", str(tlb_out), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_ext.returncode == 0, r_ext.stderr
    assert tlb_out.read_bytes() == tlb_bytes


def test_apply_typelib_signatures_ignores_text_blocks_distinguishes_public_and_is_idempotent():
    info = typelib.parse_msft_typelib(_build_typed_msft())
    recovered_src = "\n".join([
        "DEFINE CLASS acme_worker AS session OLEPUBLIC",
        "PUBLIC PROCEDURE run_cmd",
        "LPARAMETERS C_CMD AS STRING",
        "LOCAL lcDoc",
        "TEXT TO lcDoc NOSHOW",
        "PROCEDURE run_cmd",
        "LPARAMETERS WRONG_INSIDE_TEXT",
        "DEFINE CLASS fake_class AS session OLEPUBLIC",
        "ENDTEXT",
        "RETURN",
        "ENDPROC",
        "PROTECTED PROCEDURE eval_expr",
        "LPARAMETERS C_EXPR AS STRING",
        "RETURN C_EXPR",
        "ENDPROC",
        "HIDDEN PROCEDURE touch_item",
        "LPARAMETERS C_ITEM",
        "RETURN C_ITEM",
        "ENDPROC",
        "PROCEDURE check_flag",
        "LPARAMETERS L_FLAG AS LOGICAL",
        "RETURN L_FLAG",
        "ENDPROC",
        "ENDDEFINE",
        "PROCEDURE eval_expr",
        "LPARAMETERS C_FREE",
        "RETURN C_FREE",
        "ENDPROC",
    ])
    rewritten, applied = typelib.apply_typelib_signatures_to_prg(recovered_src, info)
    assert "\r\n" in rewritten and "\n" not in rewritten.replace("\r\n", "")
    # Only PUBLIC run_cmd and unqualified check_flag inside OLEPUBLIC class are rewritten
    assert [(a["method"], a["declaration"]) for a in applied] == [
        ("run_cmd", "PUBLIC PROCEDURE run_cmd(c_cmd AS STRING) AS VOID"),
        ("check_flag", "PROCEDURE check_flag(l_flag AS LOGICAL) AS LOGICAL"),
    ]
    # Literal TEXT...ENDTEXT content, PROTECTED/HIDDEN methods, and trailing free proc remain intact
    assert "TEXT TO lcDoc NOSHOW\r\nPROCEDURE run_cmd\r\nLPARAMETERS WRONG_INSIDE_TEXT\r\n" in rewritten
    assert "PROTECTED PROCEDURE eval_expr\r\nLPARAMETERS C_EXPR AS STRING\r\n" in rewritten
    assert "HIDDEN PROCEDURE touch_item\r\nLPARAMETERS C_ITEM\r\n" in rewritten
    assert "ENDDEFINE\r\nPROCEDURE eval_expr\r\nLPARAMETERS C_FREE\r\n" in rewritten

    # Idempotent retry on already-rewritten source produces exact identical bytes
    rewritten2, applied2 = typelib.apply_typelib_signatures_to_prg(rewritten, info)
    assert rewritten2 == rewritten
    assert applied2 == applied

    # Inline parameter mismatch must fail clearly
    bad_inline = rewritten.replace(
        "PUBLIC PROCEDURE run_cmd(c_cmd AS STRING) AS VOID",
        "PUBLIC PROCEDURE run_cmd(c_wrong AS STRING) AS VOID",
    )
    with pytest.raises(ValueError, match="parameter mismatch"):
        typelib.apply_typelib_signatures_to_prg(bad_inline, info)

    # LPARAMETERS mismatch must fail clearly
    bad_lp = recovered_src.replace("LPARAMETERS C_CMD AS STRING", "LPARAMETERS C_OTHER AS STRING")
    with pytest.raises(ValueError, match="parameter mismatch"):
        typelib.apply_typelib_signatures_to_prg(bad_lp, info)


def test_cli_assemble_com_mtdll_idempotent_case_insensitive_prg_and_failure_guards(tmp_path: Path):
    tlb_bytes = _build_typed_msft()
    tlb_file = tmp_path / "meta" / "explicit.tlb"
    tlb_file.parent.mkdir(parents=True)
    tlb_file.write_bytes(tlb_bytes)

    pe_dll = tmp_path / "meta" / "origin.dll"
    pe_dll.write_bytes(_build_synthetic_pe_with_typelib(tlb_bytes))

    prg_text = (
        "DEFINE CLASS acme_worker AS session OLEPUBLIC\n"
        "PROCEDURE run_cmd\nLPARAMETERS C_CMD AS STRING\nRETURN\nENDPROC\n"
        "PROCEDURE eval_expr\nLPARAMETERS C_EXPR AS STRING\nRETURN C_EXPR\nENDPROC\n"
        "PROCEDURE touch_item\nLPARAMETERS C_ITEM\nRETURN C_ITEM\nENDPROC\n"
        "PROCEDURE check_flag\nLPARAMETERS L_FLAG AS LOGICAL\nRETURN L_FLAG\nENDPROC\n"
        "ENDDEFINE\n"
    )
    helper_text = "* untouched helper\nRETURN 0\n"

    for label, tlb_arg in (("from_tlb", tlb_file), ("from_dll", pe_dll)):
        tree = tmp_path / label
        (tree / "SubDir").mkdir(parents=True)
        # Case-insensitive uppercase .PRG path + untouched sibling source file
        prg = tree / "SubDir" / "WORKER.PRG"
        helper = tree / "helper.prg"
        prg.write_text(prg_text, encoding="cp1252")
        helper.write_text(helper_text, encoding="cp1252")
        pjx = tree / "acme_srv.pjx"
        drv = tree / "build_mtdll.prg"

        cmd = [
            sys.executable, "-m", "foxlift", "assemble", str(tree),
            "-o", str(pjx), "--code-page", "1252",
            "--com-target", "mtdll", "--com-typelib", str(tlb_arg),
            "--apply-com-signatures", "--build-script", str(drv), "--json",
        ]
        res1 = subprocess.run(cmd, capture_output=True, text=True, cwd=TESTS_DIR.parent)
        assert res1.returncode == 0, res1.stderr
        report1 = json.loads(res1.stdout)
        cs = report1["com_server"]
        assert cs["target"] == "mtdll"
        assert cs["library_guid"] == "{10203040-5060-7080-90A0-B0C0D0E0F001}"
        assert cs["server_project"] == "AcmeSrv"
        assert cs["reserved2_written"] is True
        assert len(cs["signatures_applied"]) == 4

        first_prg_bytes = prg.read_bytes()
        assert b"\r\n" in first_prg_bytes and b"\n" not in first_prg_bytes.replace(b"\r\n", b"")
        assert b"PROCEDURE run_cmd(c_cmd AS STRING) AS VOID\r\n" in first_prg_bytes
        assert helper.read_text(encoding="cp1252") == helper_text

        # Idempotent retry on the exact same tree must succeed and leave WORKER.PRG byte-identical
        res2 = subprocess.run(cmd, capture_output=True, text=True, cwd=TESTS_DIR.parent)
        assert res2.returncode == 0, res2.stderr
        assert prg.read_bytes() == first_prg_bytes
        assert helper.read_text(encoding="cp1252") == helper_text

        # PJX header RESERVED2 contains LIBID, CLSID, IID, and uppercase relative path
        t = dbf.Table(pjx)
        r0 = next(iter(t.records()))
        r2 = (r0.get("RESERVED2") or b"").decode("cp1252")
        assert "{10203040-5060-7080-90A0-B0C0D0E0F001}" in r2
        assert "{10203040-5060-7080-90A0-B0C0D0E0F003}" in r2
        assert "{10203040-5060-7080-90A0-B0C0D0E0F002}" in r2
        assert "SubDir\\WORKER.PRG" in r2

        # Generated MTDLL script verifies sidecar collisions, backs up & restores DLL/TLB/VBR on failure
        drv_raw = drv.read_bytes()
        assert b"\r\n" in drv_raw and b"\n" not in drv_raw.replace(b"\r\n", b"")
        code_txt = "\n".join(
            ln for ln in drv_raw.decode("cp1252").splitlines() if not ln.lstrip().startswith("*")
        )
        assert "loProj.Build(lcOutDll, 5, .T., .F., .F.)" in code_txt
        assert "LOWER(FULLPATH(\"SubDir\\WORKER.PRG\", lcProjDir))" in code_txt
        assert "_FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp," in code_txt
        assert "COPY FILE (lcOutDll) TO (lcBakDll)" in code_txt
        assert "IF plFailed AND llBuildStarted" in code_txt
        assert "IF NOT llKeepBackups AND FILE(lcBakDll)" in code_txt
        assert "COPY FILE (lcBakDll) TO (lcOutDll)" in code_txt
        assert "COPY FILE (lcBakTlb) TO (lcOutTlb)" in code_txt
        assert "COPY FILE (lcBakVbr) TO (lcOutVbr)" in code_txt
        assert "regsvr32" not in code_txt.lower()
        assert "CREATEOBJECT" not in code_txt.upper()

    # Plain APP assemble (no --com-* flags) preserves existing behavior untouched
    app_tree = tmp_path / "plain_app"
    app_tree.mkdir()
    (app_tree / "main.prg").write_text("RETURN 1\n", encoding="ascii")
    app_pjx = app_tree / "plain.pjx"
    app_drv = app_tree / "build_app.prg"
    r_app = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(app_tree),
            "-o", str(app_pjx), "--startup", "main.prg",
            "--build-script", str(app_drv), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_app.returncode == 0, r_app.stderr
    assert "com_server" not in json.loads(r_app.stdout)
    assert b"BUILD APP (lcTmpApp) FROM (lcPjx)" in app_drv.read_bytes()

    # Failure 1: --com-target mtdll without --build-script is refused clearly
    f_tree = tmp_path / "fail_guards"
    f_tree.mkdir()
    f_prg = f_tree / "worker.prg"
    f_prg.write_text(prg_text, encoding="cp1252")
    r_no_bs = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(f_tree),
            "-o", str(f_tree / "out.pjx"), "--com-target", "mtdll", "--com-typelib", str(tlb_file), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_no_bs.returncode != 0
    assert "--com-target requires --build-script" in r_no_bs.stderr

    # Failure 2: unproven --com-target dll is rejected by CLI and API
    r_dll = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(f_tree),
            "-o", str(f_tree / "out.pjx"), "--com-target", "dll",
            "--build-script", str(f_tree / "b.prg"), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_dll.returncode != 0
    with pytest.raises(ValueError, match="only proven 'mtdll'"):
        project.assemble_project(
            f_tree, f_tree / "out.pjx", com_target="dll", build_script=f_tree / "b.prg"
        )

    # Failure 3: bad --startup aborts BEFORE writing staged signature edits (worker.prg remains untouched)
    r_bad_start = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(f_tree),
            "-o", str(f_tree / "out.pjx"), "--startup", "missing.prg",
            "--com-target", "mtdll", "--com-typelib", str(tlb_file),
            "--apply-com-signatures", "--build-script", str(f_tree / "b.prg"), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_bad_start.returncode != 0
    assert f_prg.read_text(encoding="cp1252") == prg_text

    # Failure 4: unsupported VT_SAFEARRAY aborts cleanly without touching worker.prg
    bad_tlb = tmp_path / "meta" / "unsupported.tlb"
    bad_tlb.write_bytes(_build_typed_msft(funcs=[(0, "run_cmd", [("c_cmd", 0x8000001B, 1)])]))
    r_bad_vt = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(f_tree),
            "-o", str(f_tree / "out.pjx"), "--com-target", "mtdll",
            "--com-typelib", str(bad_tlb), "--apply-com-signatures",
            "--build-script", str(f_tree / "b.prg"), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_bad_vt.returncode != 0
    assert "unsupported COM" in r_bad_vt.stderr
    assert f_prg.read_text(encoding="cp1252") == prg_text

    # Failure 5: --apply-com-signatures without --com-typelib is refused
    r_no_tlb = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(f_tree),
            "-o", str(f_tree / "out2.pjx"), "--apply-com-signatures", "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_no_tlb.returncode != 0
    assert "--apply-com-signatures requires --com-typelib" in r_no_tlb.stderr

    # Failure 6: symlinked .prg pointing outside recovery tree is refused and outside target is untouched
    outside_prg = tmp_path / "outside_target.prg"
    outside_prg.write_text(prg_text, encoding="cp1252")
    sym_tree = tmp_path / "sym_tree"
    sym_tree.mkdir()
    (sym_tree / "worker.prg").symlink_to(outside_prg)
    r_sym = subprocess.run(
        [
            sys.executable, "-m", "foxlift", "assemble", str(sym_tree),
            "-o", str(sym_tree / "out.pjx"), "--com-target", "mtdll",
            "--com-typelib", str(tlb_file), "--apply-com-signatures",
            "--build-script", str(sym_tree / "b.prg"), "--json",
        ],
        capture_output=True, text=True, cwd=TESTS_DIR.parent,
    )
    assert r_sym.returncode != 0
    assert "symlink" in r_sym.stderr.lower()
    assert outside_prg.read_text(encoding="cp1252") == prg_text


def _build_multiclass_helpstring_prop_msft() -> bytes:
    """Build a 2-CoClass MSFT TLB with non-alphabetical class order (z_first, a_second),
    a method HELPSTRING on z_first.run_step, and mixed-case PROPGET/PROPPUT `nLimit` on a_second."""
    lib_name = "dual_srv"
    lib_guid = "{20304050-6070-8090-A0B0-C0D0E0F00001}"
    helpstring = "DualSrv Type Library"
    if1, g_if1 = "Iz_first", "{20304050-6070-8090-A0B0-C0D0E0F00002}"
    co1, g_co1 = "z_first", "{20304050-6070-8090-A0B0-C0D0E0F00003}"
    if2, g_if2 = "Ia_second", "{20304050-6070-8090-A0B0-C0D0E0F00004}"
    co2, g_co2 = "a_second", "{20304050-6070-8090-A0B0-C0D0E0F00005}"
    m_help = "method run_step doc"

    all_names = [lib_name, if1, if2, co1, co2, "run_step", "c_arg", "nLimit", "RetVal"]
    name_seg = bytearray()
    name_offs: dict[str, int] = {}
    for nm in all_names:
        name_offs[nm] = len(name_seg)
        raw = nm.encode("ascii")
        name_seg += struct.pack("<IIBBH", 0, 0xFFFFFFFF, len(raw), 0, 0) + raw
        while len(name_seg) % 4:
            name_seg.append(0)

    str_seg = bytearray()
    hs_off = len(str_seg)
    str_seg += struct.pack("<H", len(helpstring)) + helpstring.encode("ascii")
    while len(str_seg) % 4:
        str_seg.append(0)
    m_help_off = len(str_seg)
    str_seg += struct.pack("<H", len(m_help)) + m_help.encode("ascii")
    while len(str_seg) % 4:
        str_seg.append(0)

    guid_seg = bytearray()
    def add_g(g: str, h: int) -> int:
        o = len(guid_seg)
        guid_seg.extend(uuid.UUID(g.strip("{}")).bytes_le + struct.pack("<ii", h, -1))
        return o
    g_lib_o = add_g(lib_guid, -2)
    g_if1_o = add_g(g_if1, 0)
    g_if2_o = add_g(g_if2, 100)
    g_co1_o = add_g(g_co1, 200)
    g_co2_o = add_g(g_co2, 300)

    # RefTab: offset 0 -> TI[0] (if1), offset 16 -> TI[1] (if2)
    ref_seg = struct.pack("<iiii", 0, 1, -1, -1) + struct.pack("<iiii", 100, 1, -1, -1)
    # TypeDesc: offset 0 = *VT_VARIANT
    td_seg = struct.pack("<HHI", 26, 0, 0x8000000C)

    # Member block 1 (if1): 1 FUNC `run_step(c_arg AS STRING) AS VOID` with opt_bytes=8 (oHelpCtx=0, oHelpStr=m_help_off)
    rec1 = (
        struct.pack("<HHiIHHIHH", 24 + 8 + 12, 0, -0x7FFFFFE7, 0, 0, 24, 1 << 3, 1, 0)
        + struct.pack("<ii", 0, m_help_off)
        + struct.pack("<iiI", 0x80000008 - 0x100000000, name_offs["c_arg"], 1)
    )
    mem1 = struct.pack("<I", len(rec1)) + rec1 + struct.pack("<iiI", 0, name_offs["run_step"], 0)

    # Member block 2 (if2): PROPGET `nLimit` (invkind=2) + PROPPUT `nLimit` (invkind=4)
    rec2a = (
        struct.pack("<HHiIHHIHH", 24 + 12, 0, -0x7FFFFFE7, 0, 0, 24, 2 << 3, 1, 0)
        + struct.pack("<iiI", 0, name_offs["nLimit"], 2 | 8)
    )
    rec2b = (
        struct.pack("<HHiIHHIHH", 24 + 12, 0, -0x7FFFFFE7, 0, 0, 24, 4 << 3, 1, 0)
        + struct.pack("<iiI", 0x8000000C - 0x100000000, -1, 1)
    )
    mem2 = (
        struct.pack("<I", len(rec2a) + len(rec2b))
        + rec2a + rec2b
        + struct.pack("<ii", 0, 0)
        + struct.pack("<ii", name_offs["nLimit"], name_offs["nLimit"])
        + struct.pack("<II", 0, len(rec2a))
    )

    nr = 4
    hdr_total = 84 + 4 * nr + 15 * 16
    ti_off = hdr_total
    ref_off = ti_off + nr * 100
    guid_off = ref_off + len(ref_seg)
    name_off = guid_off + len(guid_seg)
    str_off = name_off + len(name_seg)
    td_off = str_off + len(str_seg)
    mem1_off = td_off + len(td_seg)
    mem2_off = mem1_off + len(mem1)

    def make_ti(tk, mem, nfn, go, no, cimpl=0, dt1=0):
        f = [0] * 25
        f[0], f[1], f[6], f[11], f[13], f[15], f[19], f[21] = tk, mem, nfn, go, no, -1, cimpl, dt1
        return struct.pack("<25i", *f)

    ti_seg = (
        make_ti(4, mem1_off, 1, g_if1_o, name_offs[if1])
        + make_ti(4, mem2_off, 2, g_if2_o, name_offs[if2])
        + make_ti(5, -1, 0, g_co1_o, name_offs[co1], 1, 0)
        + make_ti(5, -1, 0, g_co2_o, name_offs[co2], 1, 16)
    )
    header = b"MSFT" + struct.pack(
        "<HHiiiiiiiiiiiiiiiiiii",
        2, 1, g_lib_o, 1033, 0, 0x41, 0x00010000, 0, nr,
        hs_off, 0, 0, len(all_names), len(name_seg), name_offs[lib_name],
        -1, -1, 0, 0, -1, 0,
    )
    ti_offsets = struct.pack("<4I", 0, 100, 200, 300)
    segs = [(-1, 0)] * 15
    segs[0] = (ti_off, len(ti_seg))
    segs[3] = (ref_off, len(ref_seg))
    segs[5] = (guid_off, len(guid_seg))
    segs[7] = (name_off, len(name_seg))
    segs[8] = (str_off, len(str_seg))
    segs[9] = (td_off, len(td_seg))
    seg_dir = b"".join(struct.pack("<iiii", o, l, -1, 15) for o, l in segs)
    return bytes(header + ti_offsets + seg_dir + ti_seg + ref_seg + guid_seg + name_seg + str_seg + td_seg + mem1 + mem2)


def test_helpstring_property_casing_and_coclass_order_preservation(tmp_path: Path):
    tlb_bytes = _build_multiclass_helpstring_prop_msft()
    info = typelib.parse_msft_typelib(tlb_bytes)
    assert info.typeinfos[0].methods_detail[0].helpstring == "method run_step doc"
    assert typelib.vfp_method_declaration(info.typeinfos[0].methods_detail[0]) == (
        'PROCEDURE run_step(c_arg AS STRING) AS VOID HELPSTRING "method run_step doc"'
    )

    # Unsafe control char in HELPSTRING must raise ValueError
    bad_hs = typelib.MethodSignature(
        dispid=0, invkind="FUNC", name="run_step", ret_type="VT_HRESULT", params=(), helpstring="bad\nline"
    )
    with pytest.raises(ValueError, match="unsupported COM HELPSTRING"):
        typelib.vfp_method_declaration(bad_hs)

    # Assemble 2-CoClass tree with non-alphabetical CoClass order (z_first before a_second)
    tlb_file = tmp_path / "dual.tlb"
    tlb_file.write_bytes(tlb_bytes)
    tree = tmp_path / "dual_tree"
    tree.mkdir()
    z_prg = tree / "z_first.prg"
    a_prg = tree / "a_second.prg"
    z_prg.write_text(
        "DEFINE CLASS z_first AS session OLEPUBLIC\n"
        "PROCEDURE run_step\nLPARAMETERS C_ARG AS STRING\nRETURN\nENDPROC\n"
        "ENDDEFINE\n",
        encoding="cp1252",
    )
    a_prg.write_text(
        "DEFINE CLASS a_second AS session OLEPUBLIC\n"
        "NLIMIT = 5\n"
        "PROCEDURE Init\nNLIMIT = 9\nENDPROC\n"
        "ENDDEFINE\n",
        encoding="cp1252",
    )
    pjx = tree / "dual_srv.pjx"
    drv = tree / "build_mtdll.prg"
    rep = project.assemble_project(
        tree, pjx, startup_prg="z_first.prg", filename_code_page=1252,
        build_script=drv, com_target="mtdll", com_typelib=tlb_file, apply_com_signatures=True,
    )
    # 1. Method HELPSTRING restored on z_first.prg
    z_out = z_prg.read_text(encoding="cp1252")
    assert 'PROCEDURE run_step(c_arg AS STRING) AS VOID HELPSTRING "method run_step doc"' in z_out
    # 2. Class-level property casing restored on a_second.prg, while method body assignment stays untouched
    a_out = a_prg.read_text(encoding="cp1252")
    assert "nLimit = 5\n" in a_out
    assert "PROCEDURE Init\nNLIMIT = 9\n" in a_out
    # 3. PJX member order matches TypeInfo CoClass order (z_first.prg BEFORE a_second.prg, overriding alphabetical)
    member_names = [
        project._row_name(r, "cp1252").lower()
        for r in dbf.Table(pjx).records()
        if project._row_type(r) != "H"
    ]
    assert member_names == ["z_first.prg", "a_second.prg"]
    # 4. Idempotent retry produces byte-identical PRGs
    z_b1, a_b1 = z_prg.read_bytes(), a_prg.read_bytes()
    project.assemble_project(
        tree, pjx, startup_prg="z_first.prg", filename_code_page=1252,
        build_script=drv, com_target="mtdll", com_typelib=tlb_file, apply_com_signatures=True,
    )
    assert z_prg.read_bytes() == z_b1 and a_prg.read_bytes() == a_b1
    assert rep["com_server"]["reserved2_written"] is True



def test_com_project_metadata_counts_encoded_path_bytes():
    info = typelib.parse_msft_typelib(_build_typed_msft())
    paths = {cls["name"].lower(): "表.prg" for cls in info.coclasses()}
    record = typelib.format_pjx_com_reserved2(info, dll_path="服务.dll", class_to_srcpath=paths, codec="gbk")
    assert record[16:].startswith("   8服务.dll")
    assert "   6表.prg" in record
