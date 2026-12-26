# ABOUTME: CLI entry point for foxlift — inspect and decompile VFP binaries.
# ABOUTME: Oracle strictly optional; inspect and decompile work entirely offline.

import argparse
import json
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

from foxlift import appcontainer
from foxlift import container
from foxlift import dbf as foxdbf
from foxlift import fox2x
from foxlift import lifter
from foxlift import codepage
from foxlift import typelib
from foxlift.extract import COMPILED_SUFFIX, payload_kind, restore_compiled

MAGICS = {*container.ACCEPTED_MAGICS, *fox2x.MAGICS}


def _package_version():
    try:
        return metadata.version("foxlift")
    except metadata.PackageNotFoundError:
        return "uninstalled"


# --- input dispatch -------------------------------------------------------------------

def _detect_format(path):
    ext = path.suffix.lower()
    buf = path.read_bytes()
    if ext == ".dll":
        return "dll", buf
    if ext in (".fxp", ".mpx", ".qpx", ".spx") or buf[:4] in MAGICS:
        if container.is_encrypted(buf):
            raise ValueError(f"{path}: encrypted program. FoxLift does not decrypt it.")
        if buf[:4] not in MAGICS and buf[4:8] == b"\x25\0\0\0":
            try:
                buf = restore_compiled(buf)     # a program saved as an application stores it
            except ValueError:
                pass
        return "fxp", buf
    if ext in (".scx", ".vcx", ".frx", ".lbx"):
        return "table", buf
    if ext in (".exe", ".app"):
        return "binary", buf
    raise ValueError(f"unsupported input format: {path} (extension={ext})")


def _iter_modules(buf):
    """Yield (offset, parsed_module) for every recognised magic hit."""
    if fox2x.is_module(buf):
        yield 0, container.parse(buf)       # one program per file; why it does not read is the error
        return
    for off in container.find_modules(buf):
        try:
            yield off, container.parse(buf, off)
        except ValueError:
            pass


# --- shared helpers -----------------------------------------------------------------

def _module_summary(off, m):
    return {
        "offset": off,
        "statements": len(m.statements),
        "known": sum(1 for s in m.statements if s.known),
        "verbatim_text": sum(1 for s in m.statements if s.text is not None),
        "symbols_parsed": m.symbols_parsed,
        "symbol_count": len(m.symbols),
    }


def _emit(data, as_json):
    if as_json:
        print(json.dumps(data, indent=2, default=str))
    else:
        print(json.dumps(data, indent=2, default=str))  # human-readable is JSON for now


# --- inspect -------------------------------------------------------------------------

def _filename_codec(args):
    page = getattr(args, "code_page", None)
    return foxdbf.code_page_for_id(page)[1] if page is not None else "latin1"


def cmd_inspect(args):
    path = Path(args.input)
    fmt, buf = _detect_format(path)
    result = {"file": str(path), "format": fmt, "size": len(buf)}

    app = _app_directory(path, buf)
    if app is not None:
        # A plain APP and a standalone FXP share their first four bytes. Only
        # the accepted directory identifies the members of an application.
        codec = _filename_codec(args)
        result.update(format="app", entry_count=len(app.entries),
                      startup_member=(app.entries[app.word_b].filename(codec)
                                      if 0 <= app.word_b < len(app.entries) else None),
                      entries=[{"order": e.order, "name": e.filename(codec), "size": e.end - e.start}
                               for e in app.entries])
        tls = typelib.inspect_pe_typelibs(buf)
        if tls:
            result["typelibs"] = tls
    elif fmt == "fxp":
        mods = list(_iter_modules(buf))
        if fox2x.is_module(buf):
            lay = fox2x.layout(buf)
            result.update(format="foxpro2x",
                          source_path=lay.source_path.decode("latin1"),
                          procedures=container.procedure_names(buf))
        result["module_count"] = len(mods)
        result["modules"] = [_module_summary(off, m) for off, m in mods]

    elif fmt == "table":
        t = foxdbf.Table(path)
        cpm = t.data[29] if len(t.data) > 29 else 0
        result["record_count"] = t.record_count
        result["code_page_mark"] = hex(cpm)
        codec = foxdbf.CODE_PAGE_MARKS.get(cpm)
        result["code_page_codec"] = codec
        diag_blobs = []
        for row in t.records():
            if row.get("_deleted"):
                continue
            for fld in ("OBJNAME", "NAME", "PROPERTIES", "METHODS", "EXPR", "TAG"):
                val = row.get(fld)
                if isinstance(val, bytes) and val and not val.isascii():
                    diag_blobs.append(val)
        recs = []
        for name, code, deleted in foxdbf.code_records(path):
            if deleted:
                continue
            r = {"name": name, "objcode_size": len(code) if code else 0}
            if code and len(code) >= 8:
                try:
                    m = container.parse(code, codec=codec, preserve_raw=bool(codec))
                    r["statements"] = len(m.statements)
                    r["known"] = sum(1 for s in m.statements if s.known)
                    r["verbatim"] = sum(1 for s in m.statements if s.text is not None)
                    for sec in m.sections:
                        if sec.symbols:
                            raw_syms = codepage.table_prg_bytes(sec.symbols, codec)
                            if not raw_syms.isascii():
                                diag_blobs.append(raw_syms)
                        for st in sec.statements:
                            if st.raw_text and not st.raw_text.isascii():
                                diag_blobs.append(st.raw_text)
                except ValueError:
                    r["parse_error"] = True
            recs.append(r)
        result["encoding_diagnostics"] = codepage.encoding_diagnostics(diag_blobs, codec)
        result["records"] = recs

    elif fmt == "dll":
        raise ValueError(f"{path}: not a VFP COM DLL (no accepted APP directory)")

    elif fmt == "binary":
        hits = container.find_modules(buf)
        result["magic_hits"] = len(hits)
        parsed, total_stmts = 0, 0
        for off in hits:
            try:
                m = container.parse(buf, off)
                parsed += 1
                total_stmts += len(m.statements)
            except ValueError:
                pass
        result["parsed"] = parsed
        result["total_statements"] = total_stmts

    _emit(result, args.json)


# --- decompile ------------------------------------------------------------------------

def _lift_module(m, mod_dir, meta, codec: str | None = None) -> tuple[bool, list[str]]:
    """Write one parsed module's source tree into mod_dir. True iff every section lifted.

    ``codec`` is the table code page the module was parsed with (None for .fxp and
    compiled members); source.prg goes back through it when CARRIER cannot hold a line.
    """
    mod_dir.mkdir(parents=True, exist_ok=True)
    ok = True
    reasons: list[str] = []

    meta = dict(meta)
    meta["statement_count"] = len(m.statements)
    src_lines = []
    sections_meta = []

    # Per-section lifting: a section inside the supported slice returns canonical VFP
    # lines; one outside falls back to per-statement accounting (verbatim text kept,
    # compiled statements as placeholders) and fails verification for the run. A
    # section that cannot be lifted is REPORTED, never dropped silently.
    if not m.sections:
        ok = False
    for si, sec in enumerate(m.sections):
        smeta = {"index": si, "statements": len(sec.statements)}
        try:
            lines = lifter.lift_section(sec)
        except lifter.Unsupported as e:
            smeta["lifted"] = False
            smeta["reason"] = str(e)
            reasons.append(str(e).split("\n", 1)[0])
            ok = False
            label = "section %d (%d statement(s) beyond the supported slice: %s)" % (
                si, len(sec.statements), e)
            src_lines.append("* --- %s ---" % label)
            detail = []
            for i, stmt in enumerate(sec.statements):
                dsi = {"index": i, "known": stmt.known}
                if stmt.text is not None:
                    dsi["kind"] = "verbatim"
                    dsi["text_len"] = len(stmt.text)
                    if stmt.raw_text is not None:
                        src_lines.append(codepage.decode_source_bytes(
                            stmt.raw_text, codec, preserve_raw=bool(codec)))
                    else:
                        src_lines.append(stmt.text)
                else:
                    dsi["kind"] = "compiled"
                    dsi["stream_len"] = len(stmt.stream)
                    if not stmt.known:
                        dsi["warning"] = "unknown statement shape"
                    src_lines.append("* [compiled statement %d, %d bytes]" % (i, len(stmt.stream)))
                detail.append(dsi)
            smeta["statements_detail"] = detail
        else:
            smeta["lifted"] = True
            src_lines.append("* --- section %d%s ---" % (si, " (empty)" if sec.is_empty else ""))
            src_lines.extend(lines)
        sections_meta.append(smeta)

    if ok:
        try:
            src_lines = lifter.lift_program(m)
        except lifter.Unsupported as e:
            ok = False
            why = str(e).split("\n", 1)[0]
            reasons.append(why)
            meta["program_refused"] = why

    meta["lifted_sections"] = sum(1 for s in sections_meta if s.get("lifted"))
    meta["sections"] = sections_meta

    if m.symbols:
        disp_syms = [codepage.display_surrogate_text(s) for s in m.symbols]
        meta["symbols"] = disp_syms
        (mod_dir / "symbols.txt").write_text(
            chr(10).join(disp_syms), encoding="utf-8")

    # VFP-facing artifact: written through the ONE explicit byte-producing path so
    # stored GBK bytes reach disk unchanged regardless of any input code-page mark
    # (docs/VERBATIM.md Option A). Never a default-encoding write_text. Source that no
    # single code page carries is a named refusal for this module, not a crash.
    try:
        raw = codepage.table_prg_bytes(src_lines, codec)
    except UnicodeEncodeError as e:
        raw = None
        ok = False
        why = "source not encodable in one codepage (%s)" % e.reason
        reasons.append(why)
        meta["source_refused"] = why
    (mod_dir / "meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8")
    if raw is not None:
        (mod_dir / "source.prg").write_bytes(raw)
    return ok, reasons


def _safe_name(name: str) -> str:
    return "".join(c if c.isalnum() or c in "_-." else "_" for c in name)[:40]


def _record_dirname(index: int, name: str) -> str:
    safe = _safe_name(name)
    return "record_%04d_%s" % (index, safe) if safe else "record_%04d" % index


@dataclass
class _Tally:
    """What one table or one compiled member contributed to a decompile run."""
    modules: int = 0
    lifted: int = 0
    records_without_code: int = 0
    records_deleted_with_code: int = 0
    parse_failures: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def _decompile_table(path: Path, outdir: Path) -> _Tally:
    """Lift every code record of a .scx/.vcx/.frx/.lbx into outdir/record_NNNN_<name>/."""
    # These tables carry bytecode per record in the memo side-file: modules come from
    # code records (OBJCODE, or a report's DataEnvironment TAG2), never from magic-scanning
    # the table bytes (which hold no modules and would report a false "nothing here").
    # A deleted record is not part of the program; its code is counted, not lifted.
    tally = _Tally()
    codec = foxdbf.table_codec(path)
    records = list(foxdbf.code_records(path))
    tally.records_deleted_with_code = sum(1 for _n, code, deleted in records if deleted and code)
    live = [(name, code) for name, code, deleted in records if not deleted]
    for ri, (name, code) in enumerate(live):
        if not code:
            tally.records_without_code += 1
            continue
        mod_dir = outdir / _record_dirname(ri, name)
        try:
            m = container.parse(code, codec=codec, preserve_raw=bool(codec))
        except ValueError as e:
            # A record whose OBJCODE does not parse is REPORTED, never dropped.
            mod_dir.mkdir(parents=True, exist_ok=True)
            (mod_dir / "meta.json").write_text(
                json.dumps({"record": name, "parse_error": str(e)}, indent=2),
                encoding="utf-8")
            tally.parse_failures.append("record %s: %s" % (name, e))
            continue
        tally.modules += 1
        ok, why = _lift_module(m, mod_dir, {"record": name}, codec)
        if ok:
            tally.lifted += 1
        tally.reasons.extend(why)
    return tally


# --- r291-decompiledir: an APP or EXE read through its directory -----------------------

_COMPILED_KINDS = ("compiled_without_module_magic", "standalone_module_magic")
_TABLE_SUFFIX = (".scx", ".vcx", ".frx", ".lbx")


def _app_directory(path: Path, buf: bytes):
    """The APP directory of an .exe, .app, or PE-wrapped .dll that loads and is accepted, else None.

    Any other input, and any .exe/.app whose container does not load, keeps the magic scan.
    """
    ext = path.suffix.lower()
    if ext not in (".exe", ".app", ".dll"):
        return None
    if ext == ".dll" and appcontainer.pe_raw_end(buf) is None:
        return None
    try:
        app = appcontainer.load(buf, path=str(path))
    except appcontainer.EncryptedError:
        raise
    except (ValueError, struct.error):
        return None
    return app if app.accepted else None


def _basename(name: str) -> str:
    return name.replace("\\", "/").split("/")[-1]


def _split_name(name: str) -> tuple[str, str]:
    """(stem, suffix) of a directory entry's base name, both lower case."""
    stem, dot, ext = _basename(name).rpartition(".")
    return (stem.lower(), "." + ext.lower()) if dot else (_basename(name).lower(), "")


def _split_rel_path(name: str) -> tuple[str, str, str]:
    """(dir_lower, stem_lower, suffix_lower) of a directory entry's normalized path."""
    norm = name.replace("\\", "/")
    if "/" in norm:
        parent, base = norm.rsplit("/", 1)
    else:
        parent, base = "", norm
    stem, dot, ext = base.rpartition(".")
    if dot:
        return parent.lower(), stem.lower(), "." + ext.lower()
    return parent.lower(), base.lower(), ""


def _sidecar_of(app, entry):
    """The memo entries that pair with table entry: same stem and memo suffix.

    Matches by normalized directory + stem first so nested tables with the same
    basename (e.g. forms/a/frm.scx and forms/b/frm.scx) pair uniquely with their
    own sidecars; falls back to basename-only matching when no same-directory
    sidecar exists.
    """
    parent, stem, suffix = _split_rel_path(entry.name)
    want = foxdbf.MEMO_EXT[suffix]
    exact = [
        f for f in app.entries
        if f is not entry and _split_rel_path(f.name) == (parent, stem, want)
    ]
    if exact:
        return exact
    return [f for f in app.entries if f is not entry and _split_name(f.name) == (stem, want)]


def _entry_dirname(index: int, name: str) -> str:
    safe = _safe_name(name)
    return "%04d_%s" % (index, safe) if safe else "%04d" % index


def _decompile_entry(app, buf, entry, outdir: Path) -> dict:
    """One directory entry: a row for every entry, lifted output for code-bearing ones."""
    payload = app.extract(buf, entry)
    suffix = _split_name(entry.name)[1]
    kind = payload_kind(payload, entry.name)
    if suffix in _TABLE_SUFFIX and kind != "encrypted":
        kind = "table"
    row = {"order": entry.order, "name": entry.name, "kind": kind}
    code_bearing = kind in _COMPILED_KINDS or kind == "table" or (
        kind == "encrypted" and (suffix in COMPILED_SUFFIX or suffix in _TABLE_SUFFIX))
    if not code_bearing:
        return row
    entry_dir = outdir / _entry_dirname(entry.order, entry.name)
    row.update(dir=entry_dir.name, modules=0, lifted=0)
    if kind == "encrypted":
        row["miss"] = ["encrypted %s payload refused" % payload[:3].hex(" ")]
    elif kind in _COMPILED_KINDS:
        try:
            blob = payload if kind == "standalone_module_magic" else restore_compiled(payload)
            m = container.parse(blob)
        except ValueError as e:
            row["miss"] = ["compiled member did not parse: %s" % e]
            return row
        row["modules"] = 1
        ok, why = _lift_module(m, entry_dir / "module_000000", {"offset": 0})
        row["lifted"] = int(ok)
        if why:
            row["reasons"] = why
    else:
        side = _sidecar_of(app, entry)
        if len(side) != 1:
            row["miss"] = ["no unique memo sidecar (%d found)" % len(side)]
            return row
        row["sidecar"] = side[0].name
        with tempfile.TemporaryDirectory(prefix="foxlift-table-") as tmp:
            table = Path(tmp) / _basename(entry.name)
            table.write_bytes(payload)
            table.with_suffix(foxdbf.MEMO_EXT[suffix]).write_bytes(app.extract(buf, side[0]))
            try:
                tally = _decompile_table(table, entry_dir)
            except (ValueError, OSError) as e:
                row["miss"] = ["table did not read: %s" % e]
                return row
        row["modules"], row["lifted"] = tally.modules, tally.lifted
        if tally.records_deleted_with_code:
            row["records_deleted_with_code"] = tally.records_deleted_with_code
        if tally.parse_failures:
            row["miss"] = tally.parse_failures
        if tally.reasons:
            row["reasons"] = tally.reasons
    return row


def _decompile_directory(app, buf, outdir: Path) -> dict:
    """r291-decompiledir: walk the APP directory; no magic scan of the container bytes."""
    rows = [_decompile_entry(app, buf, e, outdir) for e in app.entries]
    modules = sum(r.get("modules", 0) for r in rows)
    lifted = sum(r.get("lifted", 0) for r in rows)
    problems = [f"{r['name']}: {p}" for r in rows
                for p in r.get("miss", []) + r.get("reasons", [])]
    verified = modules > 0 and lifted == modules and not any(r.get("miss") for r in rows)
    result = {"outdir": str(outdir), "modules": modules, "verified": verified, "entries": rows}
    if problems:
        result["reasons"] = problems
        result["reason"] = problems[0]
    if modules == 0:
        result["reason"] = "no compiled members or OBJCODE records in the directory"
    return result


def cmd_decompile(args):
    path = Path(args.input)
    outdir = Path(args.outdir)

    fmt, buf = _detect_format(path)
    app = _app_directory(path, buf)
    if fmt == "dll" and app is None:
        raise ValueError(f"{path}: not a VFP COM DLL (no accepted APP directory)")
    outdir.mkdir(parents=True, exist_ok=True)
    if app is not None:
        result = _decompile_directory(app, buf, outdir)
        _emit(result, args.json)
        sys.exit(0 if result["verified"] else 2)

    verified = True
    module_count = 0
    records_without_code = 0
    records_deleted_with_code = 0
    record_parse_failures = 0
    reasons: list[str] = []

    if fmt == "table":
        tally = _decompile_table(path, outdir)
        module_count = tally.modules
        records_without_code = tally.records_without_code
        records_deleted_with_code = tally.records_deleted_with_code
        record_parse_failures = len(tally.parse_failures)
        reasons = tally.reasons
        verified = record_parse_failures == 0 and tally.lifted == tally.modules
    else:
        for off, m in _iter_modules(buf):
            module_count += 1
            ok, why = _lift_module(m, outdir / ("module_%06x" % off), {"offset": off})
            if not ok:
                verified = False
                reasons.extend(why)

    # Zero modules is a RED result, not a quiet success: an input with no parseable VFP
    # module must not ship as exit 0 + verified=True (the shipped "exit 0 on a red run"
    # defect class).
    if module_count == 0:
        verified = False
    result = {"outdir": str(outdir), "modules": module_count, "verified": verified}
    if records_without_code:
        result["records_without_code"] = records_without_code
    if records_deleted_with_code:
        result["records_deleted_with_code"] = records_deleted_with_code
    if record_parse_failures:
        result["record_parse_failures"] = record_parse_failures
    if reasons:
        result["reasons"] = reasons
        result["reason"] = reasons[0]
    if module_count == 0:
        result["reason"] = ("no record's OBJCODE parsed" if record_parse_failures
                            else "no VFP modules found in input")
    _emit(result, args.json)
    sys.exit(0 if verified else 2)


def cmd_extract(args):
    from foxlift.extract import extract_container

    path = Path(args.input)
    outdir = Path(args.outdir)
    overwrite = bool(getattr(args, "overwrite", False))
    result = extract_container(path, outdir, overwrite=overwrite,
                               name_codec=_filename_codec(args))
    typelib_out = getattr(args, "typelib_out", None)
    if typelib_out:
        result["typelibs"] = typelib.write_pe_typelibs(
            path.read_bytes(),
            Path(typelib_out),
            stem=path.stem,
            overwrite=overwrite,
            protected_paths=(path, *(outdir / row["out_name"] for row in result["entries"] if row.get("out_name"))),
        )
    _emit(result, args.json)
    sys.exit(0 if result["landed"] == result["n_entries"] and not result["misses"] else 2)


def cmd_assemble(args):
    from foxlift.project import VFP_DEFAULT_TIMESTAMP, assemble_project

    result = assemble_project(
        Path(args.tree),
        Path(args.out),
        startup_prg=args.startup,
        filename_code_page=getattr(args, "code_page", None),
        timestamp=args.timestamp if args.timestamp is not None else VFP_DEFAULT_TIMESTAMP,
        build_script=Path(args.build_script) if getattr(args, "build_script", None) else None,
        com_target=getattr(args, "com_target", None),
        com_typelib=Path(args.com_typelib) if getattr(args, "com_typelib", None) else None,
        apply_com_signatures=bool(getattr(args, "apply_com_signatures", False)),
    )
    _emit(result, args.json)
    ok = bool(result["member_count"]) and (
        not args.startup or result["startup_matched"] is not None
    )
    sys.exit(0 if ok else 2)


def cmd_verify(args):
    from foxlift.project import compare_apps

    result = compare_apps(Path(args.orig), Path(args.rebuilt), name_codec=_filename_codec(args))
    _emit(result, args.json)
    sys.exit(0 if result["full_parity"] else 2)


# --- main --------------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="foxlift",
        description="Visual FoxPro decompiler — compiled binary in, buildable project out"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_package_version()}",
    )
    sub = parser.add_subparsers(dest="command")

    p_i = sub.add_parser("inspect", help="structural dump of a VFP binary")
    p_i.add_argument("input", help="input file (.fxp, .scx, .vcx, .frx, .lbx, .exe, .app, .dll)")
    p_i.add_argument("--json", action="store_true", help="machine-readable JSON output")

    p_d = sub.add_parser("decompile", help="decompile binary to source tree")
    p_d.add_argument("input", help="input file")
    p_d.add_argument("-o", "--outdir", required=True, help="output directory")
    p_d.add_argument("--json", action="store_true", help="JSON output")

    p_e = sub.add_parser(
        "extract",
        help="extract an APP/EXE/VFP COM DLL container to a named project tree",
    )
    p_e.add_argument("input", help="input .app, .exe, or VFP COM .dll")
    p_e.add_argument("-o", "--outdir", required=True, help="output directory")
    p_e.add_argument("--overwrite", action="store_true",
                     help="replace pre-existing files in output directory")
    p_e.add_argument("--typelib-out", default=None,
                     help="optional separate file or directory for embedded PE TYPELIB resource(s)")
    p_e.add_argument("--json", action="store_true", help="JSON output")

    p_a = sub.add_parser(
        "assemble",
        help="assemble a VFP9 .pjx/.pjt project from an extracted tree",
    )
    p_a.add_argument("tree", help="extracted project directory")
    p_a.add_argument("-o", "--out", required=True, help="output .pjx path")
    p_a.add_argument("--startup", default=None, help="relative path of startup program, form, query, or menu")
    p_a.add_argument("--timestamp", type=int, default=None, help="VFP packed PJX timestamp pin")
    p_a.add_argument("--build-script", default=None, help="optional VFP9 two-stage native build script output path (.prg)")
    p_a.add_argument("--com-target", choices=("mtdll",), default=None,
                     help="optional proven COM server build script target (mtdll=action 5; requires --build-script)")
    p_a.add_argument("--com-typelib", default=None,
                     help="optional explicit .tlb or COM PE binary path to seed PJX RESERVED2 identities")
    p_a.add_argument("--apply-com-signatures", action="store_true",
                     help="opt-in rewrite of COM-visible OLEPUBLIC method signatures from --com-typelib")
    p_a.add_argument("--json", action="store_true", help="JSON output")

    p_v = sub.add_parser(
        "verify",
        help="strict path-preserving comparison of an original and rebuilt APP/EXE",
    )
    p_v.add_argument("orig", help="original .exe or .app")
    p_v.add_argument("rebuilt", help="rebuilt .app or .exe")
    p_v.add_argument("--json", action="store_true", help="JSON output")

    for subparser in (p_i, p_e, p_a, p_v):
        subparser.add_argument("--code-page", type=int, metavar="ID",
                               help="VFP code page for application filenames and assembled project metadata")

    args = parser.parse_args()
    dispatch = {
        "inspect": cmd_inspect,
        "decompile": cmd_decompile,
        "extract": cmd_extract,
        "assemble": cmd_assemble,
        "verify": cmd_verify,
    }
    fn = dispatch.get(args.command)
    if fn is None:
        parser.print_help()
        sys.exit(1)
    try:
        fn(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        # missing/unreadable input, unwritable outdir — a clean message, not a traceback
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
