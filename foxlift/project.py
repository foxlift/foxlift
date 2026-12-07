#!/usr/bin/env python3
# ABOUTME: Assemble a VFP project table from an extracted tree (standalone or from template).
# ABOUTME: Preserves nested paths, matches startup by relative path, and verifies rebuilt APP containers.

from __future__ import annotations

from collections import Counter
from itertools import zip_longest
import struct
import tempfile
import unicodedata
from pathlib import Path

from foxlift import appcontainer, compare, dbf, extract
from foxlift.dbf import Table, refuse_corpus_dest, write_table

# TYPE codes from docs/FORMAT.md plus D-family native APPEND (M menu, D table, B label).
SUFFIX_TYPE = {
    ".prg": "P",
    ".mpr": "P",
    ".spr": "P",
    ".qpr": "Q",
    ".scx": "K",
    ".vcx": "V",
    ".mnx": "M",
    ".frx": "R",
    ".lbx": "B",
    ".h": "T",
    ".dbf": "D",
    ".bmp": "x",
    ".dll": "x",
    ".shs": "x",
    ".ico": "x",
    ".jpg": "x",
    ".jpeg": "x",
    ".png": "x",
    ".gif": "x",
    ".cur": "x",
    ".crm": "x",
    ".ani": "x",
    ".msk": "x",
    ".tif": "x",
    ".tiff": "x",
    ".fpw": "x",
    ".xml": "x",
    ".xsl": "x",
    ".txt": "x",
    ".ini": "x",
    ".wav": "x",
    ".css": "x",
    ".htm": "x",
    ".html": "x",
}
SKIP_SUFFIX = {
    ".pjx", ".pjt", ".app", ".exe", ".fxp", ".mpx", ".qpx", ".spx", ".err",
    ".sct", ".vct", ".frt", ".lbt", ".mnt", ".fpt", ".cdx",
}
_COMPILED_OBJ_EXT = {".prg": ".fxp", ".mpr": ".mpx", ".spr": ".spx", ".qpr": ".qpx"}

# Native VFP9 project manager startup types (empirically verified via Project.SetMain and BUILD APP):
# P = program / generated menu (.prg, .mpr, .spr), Q = query (.qpr), K = form (.scx), M = menu (.mnx).
STARTUP_TYPES = frozenset({"P", "Q", "K", "M"})
_STARTUP_SUFFIX_TYPE = {
    ".prg": "P",
    ".mpr": "P",
    ".spr": "P",
    ".qpr": "Q",
    ".scx": "K",
    ".mnx": "M",
}
_SUPPORTED_STARTUP_EXTS = ", ".join(sorted(_STARTUP_SUFFIX_TYPE))

# Documented 28-field VFP9 PJX table layout (header_len=1192, record_len=130).
PJX_FIELDS = (
    ("NAME", "M", 4, 0),
    ("TYPE", "C", 1, 0),
    ("ID", "N", 10, 0),
    ("TIMESTAMP", "N", 10, 0),
    ("OUTFILE", "M", 4, 0),
    ("HOMEDIR", "M", 4, 0),
    ("EXCLUDE", "L", 1, 0),
    ("MAINPROG", "L", 1, 0),
    ("SAVECODE", "L", 1, 0),
    ("DEBUG", "L", 1, 0),
    ("ENCRYPT", "L", 1, 0),
    ("NOLOGO", "L", 1, 0),
    ("CMNTSTYLE", "N", 1, 0),
    ("OBJREV", "N", 5, 0),
    ("DEVINFO", "M", 4, 0),
    ("SYMBOLS", "M", 4, 0),
    ("OBJECT", "M", 4, 0),
    ("CKVAL", "N", 6, 0),
    ("CPID", "N", 5, 0),
    ("OSTYPE", "C", 4, 0),
    ("OSCREATOR", "C", 4, 0),
    ("COMMENTS", "M", 4, 0),
    ("RESERVED1", "M", 4, 0),
    ("RESERVED2", "M", 4, 0),
    ("SCCDATA", "M", 4, 0),
    ("LOCAL", "L", 1, 0),
    ("KEY", "C", 32, 0),
    ("USER", "M", 4, 0),
)

# Default packed DOS/VFP timestamp (2026-08-29 12:00:00, verified against VFP9 SP2).
VFP_DEFAULT_TIMESTAMP = 1562204160


def vfp_timestamp(
    year: int, month: int, day: int, hour: int = 12, minute: int = 0, second: int = 0
) -> int:
    """Pack a calendar datetime into VFP's PJX TIMESTAMP integer."""
    return (
        ((year - 1980) << 25)
        | (month << 21)
        | (day << 16)
        | (hour << 11)
        | (minute << 5)
        | (second >> 1)
    )


def _row_name(row: dict, name_codec: str = "latin1") -> str:
    raw = row.get("NAME") or b""
    if isinstance(raw, bytes):
        return raw.split(b"\x00")[0].decode(name_codec, "surrogateescape")
    return str(raw).split("\x00")[0]


def _row_type(row: dict) -> str:
    raw = row.get("TYPE") or b""
    if isinstance(raw, bytes):
        return raw.decode("latin1").strip(" \0")
    return str(raw).strip()


def _row_key(row: dict) -> str:
    raw = row.get("KEY") or b""
    if isinstance(raw, bytes):
        return raw.decode("latin1").strip(" \0")
    return str(raw).strip()


def _project_key(stem: str, cpm: int, name_codec: str = "latin1") -> str:
    """Uppercase an extracted name in the PJX code page, within the 32-byte KEY field."""
    if stem.isascii():
        return stem.upper()[:32]
    try:
        raw = stem.encode(name_codec)
    except UnicodeEncodeError:
        if name_codec != "latin1":
            raise
        # A caller inventorying a native Unicode source tree has no carried APP bytes.
        return stem.upper()[:32]
    codec = dbf.CODE_PAGE_MARKS.get(cpm)
    if not codec:
        return raw.upper()[:32].decode("latin1")
    key = bytearray()
    for char in raw.decode(codec, "surrogateescape"):
        original = char.encode(codec, "surrogateescape")
        try:
            upper = char.upper().encode(codec, "surrogateescape")
        except UnicodeEncodeError:
            upper = original
        # VFP's fixed-width key retains bytes without a same-width uppercase mapping.
        part = upper if len(upper) == len(original) else original
        if len(key) + len(part) > 32:
            break
        key.extend(part)
    return key.decode("latin1")


def members_from_tree(tree: Path, *, cpm: int = 0x03, name_codec: str = "latin1") -> list[dict]:
    """Project members in the extracted tree, including standalone memo and index resources."""
    tree = Path(tree)
    rows = []
    paths = sorted(p for p in tree.rglob("*") if p.is_file())
    names = {p.as_posix().lower() for p in paths}
    memo_owners = {sidecar: owner for owner, sidecar in dbf.MEMO_EXT.items() if owner != ".pjx"}
    memo_owners[".cdx"] = ".dbf"
    for p in paths:
        ext = p.suffix.lower()
        member_type = SUFFIX_TYPE.get(ext)
        if ext in memo_owners:
            # VFP includes a table's own memo/index automatically. A standalone
            # memo or index in the APP is an ordinary embedded project file.
            if p.with_suffix(memo_owners[ext]).as_posix().lower() in names:
                continue
            member_type = "x"
        if member_type is None:
            continue
        rel = p.relative_to(tree).as_posix()
        if name_codec != "latin1":
            rel = unicodedata.normalize("NFC", rel)
        rows.append({
            "filename": rel.replace("/", "\\"),
            "type": member_type,
            "key": _project_key(Path(rel).stem, cpm, name_codec),
            "path": p,
        })
    return rows


def _norm_rel(name: str) -> str:
    s = name.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/").lower()


def _norm_base(name: str) -> str:
    return name.replace("\\", "/").split("/")[-1].lower()


def _find_sibling_object(src_path: Path) -> bytes:
    """Read a compiled .fxp/.mpx/.spx sibling (case-insensitively) if non-empty."""
    ext = _COMPILED_OBJ_EXT.get(src_path.suffix.lower())
    if not ext:
        return b""
    want = src_path.with_suffix(ext)
    if want.is_file():
        data = want.read_bytes()
        return data if data else b""
    want_l = want.name.lower()
    if want.parent.is_dir():
        for cand in want.parent.iterdir():
            if cand.name.lower() == want_l and cand.is_file():
                data = cand.read_bytes()
                return data if data else b""
    return b""


def _row_deleted(row: dict) -> bool:
    return bool(row.get("_deleted"))


def _row_excluded(row: dict) -> bool:
    val = row.get("EXCLUDE")
    if isinstance(val, bytes):
        return val[:1] in (b"T", b"Y")
    return bool(val)


def _row_rel(row: dict, homedir: str = "", name_codec: str = "latin1") -> str:
    n = _row_name(row, name_codec).replace("\\", "/")
    if homedir and n.lower().startswith(homedir + "/"):
        n = n[len(homedir) + 1:]
    return _norm_rel(n)


def _template_has_non_ascii_metadata(rows: list[dict]) -> bool:
    for r in rows:
        fields = ("NAME", "HOMEDIR", "KEY", "OBJECT") if _row_type(r) == "H" else ("NAME", "KEY")
        for f in fields:
            val = r.get(f)
            if isinstance(val, bytes) and not val.split(b"\x00")[0].isascii():
                return True
            if isinstance(val, str) and not val.split("\x00")[0].isascii():
                return True
    return False


def _resolve_startup_index(
    rows: list[dict],
    startup_prg: str,
    cpm: int,
    name_codec: str = "latin1",
    homedir: str = "",
) -> tuple[int | None, str | None]:
    """Match a live, included startup member; return (row_index, error_message)."""
    if not startup_prg:
        return None, None
    if not startup_prg.strip():
        return None, f"startup {startup_prg!r} is blank; pass a member path or omit --startup"
    target_rel = _norm_rel(startup_prg)
    target_suffix = Path(target_rel).suffix
    live = [(i, r) for i, r in enumerate(rows) if _row_type(r) != "H" and not _row_deleted(r)]
    included = [(i, r) for i, r in live if not _row_excluded(r)]
    excluded = [(i, r) for i, r in live if _row_excluded(r)]
    all_startup = [(i, r) for i, r in included if _row_type(r) in STARTUP_TYPES]

    def _matches_path(pool: list[tuple[int, dict]]) -> list[tuple[int, dict]]:
        hits = [(i, r) for i, r in pool if _row_rel(r, homedir, name_codec) == target_rel]
        if not hits and "/" not in target_rel:
            tb = _norm_base(startup_prg)
            hits = [(i, r) for i, r in pool if _norm_base(_row_name(r, name_codec)) == tb]
        return hits

    def _stem_hints() -> str:
        stem = Path(target_rel).stem
        hints = sorted(
            _row_name(r, name_codec)
            for _, r in all_startup
            if Path(_row_rel(r, homedir, name_codec)).stem == stem
        )
        return f" (candidates: {', '.join(hints)})" if hints else ""

    if target_suffix and target_suffix not in _STARTUP_SUFFIX_TYPE:
        other = _matches_path(included)
        if other:
            ft = _row_type(other[0][1])
            return None, f"startup {startup_prg!r} has unsupported type {ft!r} ({target_suffix}); supported: {_SUPPORTED_STARTUP_EXTS}"
        return None, f"startup {startup_prg!r} has unsupported extension {target_suffix!r}; supported: {_SUPPORTED_STARTUP_EXTS}{_stem_hints()}"

    if target_suffix:
        want = _STARTUP_SUFFIX_TYPE[target_suffix]
        candidates = [
            (i, r) for i, r in all_startup
            if _row_type(r) == want and Path(_row_rel(r, homedir, name_codec)).suffix == target_suffix
        ]
    else:
        candidates = all_startup

    # 1. Exact normalized relative path match.
    exact = [i for i, r in candidates if _row_rel(r, homedir, name_codec) == target_rel]
    if len(exact) == 1:
        return exact[0], None
    if len(exact) > 1:
        return None, f"startup {startup_prg!r} matched multiple members: {', '.join(sorted(_row_name(rows[i], name_codec) for i in exact))}"

    # 2. Bare basename match (when startup_prg gave no directory).
    if "/" not in target_rel:
        tb = _norm_base(startup_prg)
        base = [i for i, r in candidates if _norm_base(_row_name(r, name_codec)) == tb]
        if len(base) == 1:
            return base[0], None
        if len(base) > 1:
            return None, f"startup {startup_prg!r} is ambiguous: {', '.join(sorted(_row_name(rows[i], name_codec) for i in base))}; specify a relative path"

    # 3. Bare stem/key fallback only when caller gave a bare stem with no directory or extension.
    if "/" not in target_rel and not target_suffix:
        ts = _project_key(Path(startup_prg.replace("\\", "/")).stem, cpm, name_codec)
        stems = [
            i for i, r in candidates
            if _project_key(Path(_row_name(r, name_codec).replace("\\", "/")).stem, cpm, name_codec) == ts
            or _project_key(_row_key(r), cpm) == ts
        ]
        if len(stems) == 1:
            return stems[0], None
        if len(stems) > 1:
            return None, f"startup stem {startup_prg!r} is ambiguous: {', '.join(sorted(_row_name(rows[i], name_codec) for i in stems))}; include extension"

    if _matches_path(excluded):
        return None, f"startup {startup_prg!r} is excluded from the project"
    if not all_startup:
        return None, f"startup {startup_prg!r} not found (no startup-eligible members; supported: {_SUPPORTED_STARTUP_EXTS})"
    return None, f"startup {startup_prg!r} not found{_stem_hints()}"


def write_generated_pjx(
    dest: Path,
    template: Path,
    tree: Path,
    timestamp: int,
    startup_prg: str,
    *,
    filename_code_page: int | None = None,
) -> Path:
    """Copy a builder PJX template and append all tree members not already present at that path.

    Deduplicates strictly by normalized relative path (ignoring deleted template rows while
    preserving live excluded rows), attaches compiled .fxp/.mpx/.spx/.qpx siblings into OBJECT
    when present, sets TIMESTAMP on every live non-H row, and pins MAINPROG on the exact live
    included startup_prg row.
    """
    refuse_corpus_dest(dest)
    t = Table(template)
    recs = list(t.records())
    cpm = t.code_page_mark
    name_codec = "latin1"
    cpid_override: int | None = None
    if filename_code_page is not None:
        cpid_override = filename_code_page
        target_cpm, name_codec = dbf.code_page_for_id(cpid_override)
        if t.code_page_mark != target_cpm:
            if _template_has_non_ascii_metadata(recs):
                tmpl_codec = dbf.CODE_PAGE_MARKS.get(t.code_page_mark, f"mark 0x{t.code_page_mark:02x}")
                raise ValueError(
                    f"template encoding ({tmpl_codec}) has non-ASCII metadata and cannot be safely "
                    f"reinterpreted as code page {cpid_override}"
                )
            if len(t.header) > 29:
                t.code_page_mark = target_cpm
                t.header = t.header[:29] + bytes([target_cpm]) + t.header[30:]
        cpm = target_cpm
        if startup_prg:
            startup_prg = unicodedata.normalize("NFC", startup_prg)
    live_members = [(i, r) for i, r in enumerate(recs) if _row_type(r) != "H" and not _row_deleted(r)]
    included_members = [(i, r) for i, r in live_members if not _row_excluded(r)]
    p_idx = next(
        (i for i, r in included_members if _row_type(r) == "P"),
        next((i for i, _ in included_members), next((i for i, _ in live_members), None)),
    )
    if p_idx is None:
        raise ValueError(f"template project {template} has no live member row to clone")
    # Normalize template paths relative to HOMEDIR when present so exact relative matching works.
    homedir = ""
    for r in recs:
        if _row_type(r) == "H" and not _row_deleted(r):
            hd = r.get("HOMEDIR") or b""
            homedir = (hd.split(b"\x00")[0].decode(name_codec, "surrogateescape") if isinstance(hd, bytes)
                       else str(hd).split("\x00")[0]).replace("\\", "/").rstrip("/").lower()
            break

    present_rel = {_row_rel(r, homedir, name_codec) for _, r in live_members}
    for mem in members_from_tree(tree, cpm=cpm, name_codec=name_codec):
        rel_l = _norm_rel(mem["filename"])
        if rel_l in present_rel:
            continue
        present_rel.add(rel_l)
        obj = _find_sibling_object(mem["path"])
        extra_fields = {"CPID": cpid_override} if cpid_override is not None else {}
        t.append_clone(
            p_idx,
            NAME=(mem["filename"] + "\x00").encode(name_codec),
            TYPE=mem["type"],
            KEY=mem["key"],
            EXCLUDE=False,
            MAINPROG=False,
            OBJECT=obj,
            TIMESTAMP=timestamp,
            **extra_fields,
        )
    final_recs = list(t.records())
    startup_idx, startup_err = _resolve_startup_index(
        final_recs, startup_prg, cpm, name_codec=name_codec, homedir=homedir
    )
    if startup_prg and startup_err is not None:
        raise ValueError(startup_err)
    for i, row in enumerate(final_recs):
        if _row_type(row) == "H" or _row_deleted(row):
            continue
        t.set_field(i, "TIMESTAMP", timestamp)
        if cpid_override is not None:
            t.set_field(i, "CPID", cpid_override)
        if _row_type(row) in STARTUP_TYPES or row.get("MAINPROG", b"")[:1] in (b"T", b"Y"):
            t.set_field(i, "MAINPROG", i == startup_idx)
    write_table(t, dest)
    return dest


def _write_synth_pjx(dest: Path, rows: list[dict], cpm: int = 0x03) -> None:
    """Serialize a VFP9-compatible .pjx/.pjt pair directly from row dicts."""
    refuse_corpus_dest(dest)
    block_size = 64
    fpt = bytearray(512)
    struct.pack_into(">I", fpt, 0, 8)
    struct.pack_into(">H", fpt, 6, block_size)

    def add_memo(data: bytes) -> int:
        if not data:
            return 0
        blk = len(fpt) // block_size
        fpt.extend(struct.pack(">II", 1, len(data)))
        fpt.extend(data)
        rem = len(fpt) % block_size
        if rem:
            fpt.extend(b"\x00" * (block_size - rem))
        struct.pack_into(">I", fpt, 0, len(fpt) // block_size)
        return blk

    rec_len = 1 + sum(fl for _, _, fl, _ in PJX_FIELDS)
    hdr_len = 32 + 32 * len(PJX_FIELDS) + 1 + 263
    hdr = bytearray(hdr_len)
    hdr[0] = 0x30
    hdr[1], hdr[2], hdr[3] = 26, 8, 29
    struct.pack_into("<I", hdr, 4, len(rows))
    struct.pack_into("<H", hdr, 8, hdr_len)
    struct.pack_into("<H", hdr, 10, rec_len)
    hdr[28] = 0x02
    hdr[29] = cpm
    off = 1
    offsets = {}
    for fi, (fn, ft, fl, fd) in enumerate(PJX_FIELDS):
        p = 32 + 32 * fi
        hdr[p:p + len(fn)] = fn.encode("ascii")
        hdr[p + 11] = ord(ft)
        struct.pack_into("<I", hdr, p + 12, off)
        hdr[p + 16] = fl
        hdr[p + 17] = fd
        offsets[fn] = (ft, off, fl)
        off += fl
    hdr[32 + 32 * len(PJX_FIELDS)] = 0x0D

    body = bytearray()
    for row in rows:
        rec = bytearray(b" " * rec_len)
        for fn, (ft, foff, fl) in offsets.items():
            val = row.get(fn)
            if ft == "M":
                blk = add_memo(val if isinstance(val, (bytes, bytearray)) else b"")
                struct.pack_into("<I", rec, foff, blk)
            elif ft == "L":
                rec[foff] = ord("T") if val else (ord("F") if val is False else 0x20)
            elif ft == "N":
                if val is not None:
                    s = str(int(val)).rjust(fl, " ")[-fl:].encode("ascii")
                    rec[foff:foff + fl] = s
            elif ft == "C":
                if val:
                    b = val.encode("latin1") if isinstance(val, str) else bytes(val)
                    rec[foff:foff + fl] = b[:fl].ljust(fl, b" ")
        body.extend(rec)
    body.append(0x1A)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(bytes(hdr) + bytes(body))
    pjt = dest.with_suffix(".pjt")
    refuse_corpus_dest(pjt)
    pjt.write_bytes(bytes(fpt))


# Clean-room VFP9 SP2-measured minimal SYMBOLS memo and matching CKVAL for an
# already-compiled member row (from authored 1-line `m.prg` `RETURN 1`: SYMLEN=14,
# CKVAL=22339, OBJREV=544). Setting this pair alongside TIMESTAMP + OBJECT lets
# VFP9 BUILD APP pack precompiled member objects directly without forcing an
# unnecessary recompile (and avoids ERR:1685 from mismatched SYMBOLS/CKVAL).
_PRECOMPILED_SYMBOLS = bytes.fromhex("02000000014d660300014d500300")
_PRECOMPILED_CKVAL = 22339


def assemble_project(
    tree: Path,
    dest: Path,
    *,
    startup_prg: str | None = None,
    timestamp: int = VFP_DEFAULT_TIMESTAMP,
    cpm: int = 0x03,
    cpid: int = 1252,
    homedir: str = ".",
    filename_code_page: int | None = None,
) -> dict:
    """Build a standalone VFP9 .pjx/.pjt directly from an extracted tree (no template required).

    Preserves every member's relative path, attaches precompiled .fxp/.mpx/.spx siblings into
    OBJECT when present, marks MAINPROG on the exact startup_prg row, and reports duplicate
    basenames that VFP9 BUILD APP may collide or reject (ERR:2001).
    """
    tree = Path(tree)
    dest = Path(dest)
    refuse_corpus_dest(dest)
    name_codec = "latin1"
    project_name = dest.name
    if filename_code_page is not None:
        cpid = filename_code_page
        cpm, name_codec = dbf.code_page_for_id(cpid)
        project_name = unicodedata.normalize("NFC", project_name)
        homedir = unicodedata.normalize("NFC", homedir)
        if startup_prg:
            startup_prg = unicodedata.normalize("NFC", startup_prg)
    members = members_from_tree(tree, cpm=cpm, name_codec=name_codec)
    if not members:
        raise ValueError(f"no project members found under {tree}")

    explicit_startup = startup_prg is not None and startup_prg != ""
    if startup_prg is None:
        programs = [m for m in members if m["type"] == "P"]
        other_startup = [m for m in members if m["type"] in ("K", "Q", "M")]
        if programs:
            startup_prg = programs[0]["filename"]
        elif len(other_startup) == 1:
            startup_prg = other_startup[0]["filename"]
        else:
            startup_prg = ""

    rows: list[dict] = [
        {
            "NAME": project_name,
            "TYPE": "H",
            "TIMESTAMP": timestamp,
            "OUTFILE": b"<Source>\x00",
            "HOMEDIR": (homedir + "\x00").encode(name_codec),
            "SAVECODE": True,
            "DEBUG": True,
            "ENCRYPT": False,
            "NOLOGO": False,
            "CMNTSTYLE": 1,
            "OBJREV": 260,
            "OBJECT": (homedir + "\x00").encode(name_codec),
            "KEY": _project_key(Path(project_name).stem, cpm, name_codec),
        }
    ]
    by_base: dict[str, list[str]] = {}
    attached_objects = 0
    for mem in members:
        fn = mem["filename"]
        by_base.setdefault(_norm_base(fn), []).append(fn)
        obj = _find_sibling_object(mem["path"])
        if obj:
            attached_objects += 1
        has_precompiled = bool(obj) or mem["type"] not in ("P", "Q")
        rows.append({
            "NAME": fn,
            "TYPE": mem["type"],
            "ID": timestamp,
            "TIMESTAMP": timestamp if has_precompiled else 0,
            "SYMBOLS": _PRECOMPILED_SYMBOLS if has_precompiled else b"",
            "EXCLUDE": False,
            "MAINPROG": False,
            "ENCRYPT": False,
            "OBJREV": 544,
            "OBJECT": obj,
            "CKVAL": _PRECOMPILED_CKVAL if has_precompiled else None,
            "CPID": cpid,
            "LOCAL": False,
            "KEY": mem["key"],
        })

    startup_idx, startup_err = _resolve_startup_index(rows, startup_prg, cpm, name_codec)
    if explicit_startup and startup_err is not None:
        raise ValueError(startup_err)
    matched_startup = None
    if startup_idx is not None:
        rows[startup_idx]["MAINPROG"] = True
        matched_startup = _row_name(rows[startup_idx], name_codec)

    for row in rows:
        row["NAME"] = (_row_name(row, name_codec) + "\x00").encode(name_codec)
    _write_synth_pjx(dest, rows, cpm=cpm)

    dup_basenames = {b: paths for b, paths in sorted(by_base.items()) if len(paths) > 1}
    type_counts = dict(Counter(m["type"] for m in members))
    return {
        "pjx": str(dest),
        "pjt": str(dest.with_suffix(".pjt")),
        "tree": str(tree),
        "member_count": len(members),
        "type_counts": type_counts,
        "attached_objects": attached_objects,
        "startup_requested": startup_prg,
        "startup_matched": matched_startup,
        "duplicate_basenames": dup_basenames,
        "timestamp": timestamp,
    }


def _index_app_entries(app: appcontainer.AppContainer, buf: bytes, name_codec: str = "latin1"):
    """Index entries by normalized relative path, preserving multiplicity."""
    by_path: dict[str, list[tuple[appcontainer.Entry, bytes]]] = {}
    for e in app.entries:
        p = _norm_rel(e.filename(name_codec))
        by_path.setdefault(p, []).append((e, app.extract(buf, e)))
    return by_path


def _parse_frx_include_cache(blob: bytes) -> list[bytes] | None:
    """Parse a VFP9 FRX/LBX OBJTYPE=25 #INCLUDE dependency cache into ordered header names.

    VFP9 stores `#INCLUDE` header filenames and 6-byte file metadata inside the
    `FONTFACE` memo column of a report/label DataEnvironment record (`OBJTYPE = 25`),
    encoded as `<u16 count>` followed by `count` entries of `<u16 name_len><name><6 bytes>`.
    Returns `[]` for empty `blob`, the ordered list of header filename bytes when
    well-formed, or `None` when `blob` is not a valid dependency cache. Visual layout
    records (`OBJTYPE != 25`) carry real font family names and never use this parser.
    """
    if not blob:
        return []
    if len(blob) < 2:
        return None
    count = int.from_bytes(blob[0:2], "little")
    if count == 0:
        return None
    names: list[bytes] = []
    pos = 2
    for _ in range(count):
        if pos + 2 > len(blob):
            return None
        name_len = int.from_bytes(blob[pos:pos + 2], "little")
        pos += 2
        if name_len == 0 or pos + name_len + 6 > len(blob):
            return None
        name = blob[pos:pos + name_len]
        if any(b < 0x20 or b == 0x7F for b in name):
            return None
        names.append(name)
        pos += name_len + 6
    if pos != len(blob):
        return None
    return names


def _same_frx_include_cache(original_blob: bytes, rebuilt_blob: bytes) -> bool:
    """Compare DataEnvironment FONTFACE #INCLUDE caches strictly.

    - Both blobs must parse as valid caches (or empty).
    - If both are populated, their ordered dependency filename lists must match
      (only the 6-byte native file metadata/timestamps may vary).
    - An original non-empty cache cleared to empty on rebuild is accepted
      (reconstructed macro-expanded TAG carries no #INCLUDE directives).
    - The reverse (an empty original gaining an unexpected cache on rebuild) is rejected.
    """
    orig_names = _parse_frx_include_cache(original_blob)
    reb_names = _parse_frx_include_cache(rebuilt_blob)
    if orig_names is None or reb_names is None:
        return False
    if orig_names and reb_names:
        return orig_names == reb_names
    return bool(orig_names) and not reb_names


def _same_table_design(original: Table, rebuilt: Table) -> bool:
    """Compare stored form, class and report design independently of compiled methods."""
    def schema(table):
        return [(f.name, f.type, f.descriptor[16:19]) for f in table.fields]

    if original.code_page_mark != rebuilt.code_page_mark or schema(original) != schema(rebuilt):
        return False

    suffix = original.path.suffix.lower()
    if suffix in (".scx", ".vcx"):
        # VFP stores hierarchy, class references, control properties and embedded objects here.
        names = {"PLATFORM", "OBJNAME", "CLASS", "CLASSLOC", "BASECLASS", "PARENT",
                 "PROPERTIES", "OLE", "OLE2"}
        fields = [f for f in original.fields if f.name in names]
    else:
        fields = [f for f in original.fields if f.name != "TIMESTAMP"]
    # VFP may pack deleted design records while recompiling. Order and count
    # of the live records still define the active design.
    original_rows = (r for r in original.records() if not r["_deleted"])
    rebuilt_rows = (r for r in rebuilt.records() if not r["_deleted"])
    for left, right in zip_longest(original_rows, rebuilt_rows):
        if left is None or right is None:
            return False
        left_has_code = left.get("TAG2", b"")[:4] in dbf.ACCEPTED_MAGICS
        right_has_code = right.get("TAG2", b"")[:4] in dbf.ACCEPTED_MAGICS
        code_tag = left_has_code or right_has_code
        de_row = (suffix in (".frx", ".lbx")
                  and left_has_code and right_has_code
                  and left.get("OBJTYPE", b"").strip() == b"25"
                  and right.get("OBJTYPE", b"").strip() == b"25")
        for field in fields:
            if code_tag and field.name in ("TAG", "TAG2"):
                continue  # Report DataEnvironment source and bytecode are checked as code.
            a, b = left[field.name], right[field.name]
            if field.type in ("G", "P", "W") and field.length == 4:
                a = original._memo(int.from_bytes(a, "little"))
                b = rebuilt._memo(int.from_bytes(b, "little"))
            if a != b:
                if (de_row and field.name == "FONTFACE"
                        and _same_frx_include_cache(a, b)):
                    continue
                return False
    return True


def _empty_prg_source_matches(blob, app, data, expected, codec):
    """Check the source-path reference in an empty embedded program's native header."""
    # VFP9 emits this compact inner header for a PRG with no statements, procedures or classes.
    if len(blob) != 66 or struct.unpack_from("<HHI", blob, 4) != (0, 0, 37):
        return False
    offset = app.pool_start + struct.unpack_from("<I", blob, 36)[0]
    if offset >= app.pool_end or (offset != app.pool_start and data[offset - 1] != 0):
        return False
    end = data.find(b"\0", offset, app.pool_end)
    if end <= offset:
        return False
    try:
        path = data[offset:end].decode(codec)
    except UnicodeDecodeError:
        return False
    return _norm_base(path) == expected


def compare_apps(orig_path: Path, rebuilt_path: Path, *, name_codec: str = "latin1") -> dict:
    """Strict path-preserving, multiplicity-preserving comparison of two APP/EXE containers.

    Compares member sets by normalized relative path (never collapsing distinct directories
    to basenames), flags duplicate paths inside either container, verifies startup identity
    via AppContainer.word_b, checks raw resources byte-for-byte, and compares every compiled
    .fxp/.mpx/.qpx/.spx and table code record (.scx/.vcx/.frx/.lbx) with native-member section and declaration checks.
    """
    obuf = Path(orig_path).read_bytes()
    rbuf = Path(rebuilt_path).read_bytes()
    oapp = appcontainer.load(obuf, path=str(orig_path))
    rapp = appcontainer.load(rbuf, path=str(rebuilt_path))

    omap = _index_app_entries(oapp, obuf, name_codec)
    rmap = _index_app_entries(rapp, rbuf, name_codec)

    orig_dups = {p: len(v) for p, v in sorted(omap.items()) if len(v) > 1}
    reb_dups = {p: len(v) for p, v in sorted(rmap.items()) if len(v) > 1}

    missing_paths = sorted(set(omap) - set(rmap))
    extra_paths = sorted(set(rmap) - set(omap))
    multiplicity_diffs = {
        p: {"orig": len(omap[p]), "rebuilt": len(rmap[p])}
        for p in sorted(set(omap) & set(rmap))
        if len(omap[p]) != len(rmap[p])
    }

    o_start = (_norm_rel(oapp.entries[oapp.word_b].filename(name_codec))
               if 0 <= oapp.word_b < len(oapp.entries) else None)
    r_start = (_norm_rel(rapp.entries[rapp.word_b].filename(name_codec))
               if 0 <= rapp.word_b < len(rapp.entries) else None)
    startup_match = o_start is not None and o_start == r_start

    prg_eq = prg_empty_only = prg_diff = 0
    tbl_recs_orig = tbl_recs_eq = tbl_recs_empty_only = tbl_recs_diff = 0
    res_eq = res_diff = 0
    memo_pairs_checked = 0
    memo_pairs_missing = 0
    table_design_diffs = []
    code_diffs = []

    code_tables = {ext: dbf.MEMO_EXT[ext] for ext in (".scx", ".vcx", ".frx", ".lbx")}
    code_memos = {memo: table for table, memo in code_tables.items()}
    for rel_path in sorted(set(omap) & set(rmap)):
        for occurrence, ((oe, opay), (re_e, rpay)) in enumerate(zip(omap[rel_path], rmap[rel_path])):
            ext = Path(rel_path).suffix.lower()
            okind = extract.payload_kind(opay, oe.name)
            if okind in ("compiled_without_module_magic", "standalone_module_magic"):
                rkind = extract.payload_kind(rpay, re_e.name)
                try:
                    oblob = opay if okind == "standalone_module_magic" else extract.restore_compiled(opay)
                    rblob = rpay if rkind == "standalone_module_magic" else extract.restore_compiled(rpay)
                    c = compare.compare_native_member(oblob, rblob)
                except (ValueError, IndexError, struct.error) as exc:
                    c = compare.Comparison(False, str(exc))
                if c.equal:
                    prg_eq += 1
                elif (c.detail.get("empty_only") and ext == ".fxp"
                      and okind == rkind == "compiled_without_module_magic"
                      and oblob[:32] == rblob[:32] and oblob[40:] == rblob[40:]):
                    # Only the source file's DOS timestamp and its path offset may vary.
                    expected = _norm_base(rel_path)[:-4] + ".prg"
                    if (_empty_prg_source_matches(oblob, oapp, obuf, expected, name_codec)
                            and _empty_prg_source_matches(rblob, rapp, rbuf, expected, name_codec)):
                        prg_empty_only += 1
                    else:
                        prg_diff += 1
                        code_diffs.append({"path": rel_path, "occurrence": occurrence,
                                           "reason": "unverified empty program header or source path"})
                else:
                    prg_diff += 1
                    code_diffs.append({"path": rel_path, "occurrence": occurrence, "reason": c.reason})
            elif ext in code_tables:
                mext = code_tables[ext]
                mpath = rel_path[:-len(ext)] + mext
                omemos, rmemos = omap.get(mpath, []), rmap.get(mpath, [])
                om = omemos[occurrence][1] if occurrence < len(omemos) else b""
                rm = rmemos[occurrence][1] if occurrence < len(rmemos) else b""
                if om and rm:
                    memo_pairs_checked += 1
                elif bool(om) != bool(rm):
                    memo_pairs_missing += 1
                with tempfile.TemporaryDirectory() as td:
                    td_p = Path(td)
                    op = td_p / f"o{ext}"
                    rp = td_p / f"r{ext}"
                    op.write_bytes(opay)
                    if om:
                        op.with_suffix(mext).write_bytes(om)
                    rp.write_bytes(rpay)
                    if rm:
                        rp.with_suffix(mext).write_bytes(rm)
                    original_table, rebuilt_table = Table(op), Table(rp)
                    if not _same_table_design(original_table, rebuilt_table):
                        table_design_diffs.append(rel_path)
                    orecs = [(n, c) for n, c, d in dbf.code_records(original_table) if not d and c]
                    rrecs = [(n, c) for n, c, d in dbf.code_records(rebuilt_table) if not d and c]
                    tbl_recs_orig += len(orecs)
                    for original_rec, rebuilt_rec in zip_longest(orecs, rrecs):
                        oname, oc = original_rec or (None, None)
                        rname, rc = rebuilt_rec or (None, None)
                        if original_rec is None or rebuilt_rec is None:
                            c = compare.Comparison(False, "extra record" if original_rec is None else "missing record")
                        elif oname != rname:
                            c = compare.Comparison(False, "record names differ")
                        else:
                            c = compare.compare_native_member(oc, rc)
                        if c.equal:
                            tbl_recs_eq += 1
                        elif c.detail.get("empty_only"):
                            tbl_recs_empty_only += 1
                        else:
                            tbl_recs_diff += 1
                            code_diffs.append({"path": rel_path, "occurrence": occurrence,
                                               "original_record": oname, "rebuilt_record": rname,
                                               "reason": c.reason})
            else:
                if ext in code_memos:
                    table_path = rel_path[:-len(ext)] + code_memos[ext]
                    if occurrence < min(len(omap.get(table_path, [])), len(rmap.get(table_path, []))):
                        continue  # The paired code table compares this occurrence.
                if opay == rpay:
                    res_eq += 1
                else:
                    res_diff += 1

    exact_member_parity = (
        not missing_paths
        and not extra_paths
        and not multiplicity_diffs
        and not memo_pairs_missing
    )
    full_parity = (
        exact_member_parity
        and startup_match
        and prg_diff == 0
        and tbl_recs_diff == 0
        and not table_design_diffs
        and res_diff == 0
    )
    return {
        "orig_members": len(oapp.entries),
        "rebuilt_members": len(rapp.entries),
        "missing_count": len(missing_paths),
        "missing_paths": missing_paths,
        "missing_exts": dict(Counter(Path(p).suffix.lower() for p in missing_paths)),
        "extra_count": len(extra_paths),
        "extra_paths": extra_paths,
        "extra_exts": dict(Counter(Path(p).suffix.lower() for p in extra_paths)),
        "orig_duplicate_paths": orig_dups,
        "rebuilt_duplicate_paths": reb_dups,
        "multiplicity_diffs": multiplicity_diffs,
        "startup_orig": o_start,
        "startup_rebuilt": r_start,
        "startup_match": startup_match,
        "prg_eq": prg_eq,
        "prg_empty_only": prg_empty_only,
        "prg_diff": prg_diff,
        "table_design_diffs": table_design_diffs,
        "code_diffs": code_diffs,
        "tbl_recs_orig": tbl_recs_orig,
        "tbl_recs_eq": tbl_recs_eq,
        "tbl_recs_empty_only": tbl_recs_empty_only,
        "tbl_recs_diff": tbl_recs_diff,
        "res_eq": res_eq,
        "res_diff": res_diff,
        "memo_pairs_checked": memo_pairs_checked,
        "memo_pairs_missing": memo_pairs_missing,
        "exact_member_parity": exact_member_parity,
        "full_parity": full_parity,
    }
