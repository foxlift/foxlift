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

from foxlift import appcontainer, compare, dbf, extract, fox2x, typelib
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
    ".pjx": "x",
    ".pjt": "x",
}
SKIP_SUFFIX = {
    ".app", ".exe", ".fxp", ".mpx", ".qpx", ".spx", ".err",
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


def members_from_tree(
    tree: Path,
    *,
    cpm: int = 0x03,
    name_codec: str = "latin1",
    exclude_paths: set[Path] | None = None,
) -> list[dict]:
    """Project members in the extracted tree, including standalone memo/index and nested .pjx/.pjt resources."""
    tree = Path(tree)
    excluded = {_norm_case_path(p) for p in (exclude_paths or ())}
    rows = []
    paths = sorted(p for p in tree.rglob("*") if p.is_file())
    # Skip any FoxLift-generated or explicitly excluded .pjx along with its .pjt sidecar,
    # while keeping genuine embedded nested template .pjx/.pjt resources (e.g. project1.pjx/.pjt).
    for p in paths:
        if p.suffix.lower() != ".pjx":
            continue
        pk = _norm_case_path(p)
        if pk in excluded or _is_generated_project(p):
            excluded.add(pk)
            excluded.add(_norm_case_path(p.with_suffix(".pjt")))
    names = {p.as_posix().lower() for p in paths}
    memo_owners = {sidecar: owner for owner, sidecar in dbf.MEMO_EXT.items() if owner != ".pjx"}
    memo_owners[".cdx"] = ".dbf"
    for p in paths:
        if excluded and _norm_case_path(p) in excluded:
            continue
        ext = p.suffix.lower()
        if ext == ".prg" and _is_generated_build_script(p):
            continue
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
    """Read a compiled .fxp/.mpx/.spx sibling (case-insensitively) if non-empty.

    A FoxPro 2.x object is not one: a VFP9 project cannot run it."""
    ext = _COMPILED_OBJ_EXT.get(src_path.suffix.lower())
    if not ext:
        return b""
    want = src_path.with_suffix(ext)
    if want.is_file():
        data = want.read_bytes()
        return b"" if fox2x.is_module(data) else data
    want_l = want.name.lower()
    if want.parent.is_dir():
        for cand in want.parent.iterdir():
            if cand.name.lower() == want_l and cand.is_file():
                data = cand.read_bytes()
                return b"" if fox2x.is_module(data) else data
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
    exclude_paths = {
        Path(dest), Path(dest).with_suffix(".pjt"),
        Path(template), Path(template).with_suffix(".pjt"),
    }
    for mem in members_from_tree(tree, cpm=cpm, name_codec=name_codec, exclude_paths=exclude_paths):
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
        if _row_deleted(row):
            continue
        if _row_type(row) == "H":
            cur_user = row.get("USER") or b""
            if isinstance(cur_user, str):
                cur_user = cur_user.encode("latin1", "ignore")
            if _GENERATED_PROJECT_MARKER not in cur_user:
                new_user = (
                    (cur_user.rstrip(b"\r\n") + b"\r\n" + _GENERATED_PROJECT_MARKER)
                    if cur_user.strip()
                    else _GENERATED_PROJECT_MARKER
                )
                t.set_field(i, "USER", new_user)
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
_BUILD_SCRIPT_MARKER = b"* FoxLift two-stage native VFP9 build script (generated)"
_GENERATED_PROJECT_MARKER = b"foxlift:generated-project"


def _is_generated_project(path: Path) -> bool:
    """Return True if path is a FoxLift-generated .pjx marked in its header USER memo."""
    try:
        t = Table(path)
        for rec in t.records():
            if _row_deleted(rec):
                continue
            if _row_type(rec) == "H":
                user = rec.get("USER") or b""
                if isinstance(user, str):
                    user = user.encode("latin1", "ignore")
                return _GENERATED_PROJECT_MARKER in user
            break
    except (OSError, ValueError, struct.error):
        return False
    return False


def _is_generated_build_script(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            first = fh.readline(len(_BUILD_SCRIPT_MARKER) + 4)
        return first.rstrip(b"\r\n") == _BUILD_SCRIPT_MARKER
    except OSError:
        return False


def _norm_case_path(path: Path) -> str:
    return str(Path(path).resolve()).lower()


def _validate_build_script_dest(dest: Path, pjx_path: Path, tree: Path | None = None) -> None:
    """Refuse build-script paths that alias the project/sidecar or overwrite non-generated files."""
    dest = Path(dest)
    pjx_path = Path(pjx_path)
    refuse_corpus_dest(dest)
    if dest.suffix.lower() != ".prg":
        raise ValueError(f"build script path must end with .prg: {dest}")
    bs_key = _norm_case_path(dest)
    fxp_dest = dest.with_suffix(".fxp")
    fxp_key = _norm_case_path(fxp_dest)
    reserved = {
        _norm_case_path(pjx_path),
        _norm_case_path(pjx_path.with_suffix(".pjt")),
        _norm_case_path(pjx_path.with_suffix(".app")),
        _norm_case_path(pjx_path.with_suffix(".log")),
    }
    if bs_key in reserved or fxp_key in reserved:
        raise ValueError(f"build script path aliases project output or sidecar: {dest}")
    is_regenerating = dest.exists() and _is_generated_build_script(dest)
    if dest.exists() and not is_regenerating:
        raise ValueError(f"build script path would overwrite existing file: {dest}")
    if fxp_dest.exists() and not is_regenerating:
        raise ValueError(f"build script compilation would overwrite existing FXP sibling: {fxp_dest}")
    if dest.parent.exists():
        for sibling in dest.parent.iterdir():
            if not sibling.is_file():
                continue
            sk = _norm_case_path(sibling)
            if sk == bs_key and not _is_generated_build_script(sibling):
                raise ValueError(f"build script path would overwrite existing file: {sibling}")
            if sk == fxp_key and not is_regenerating:
                raise ValueError(f"build script compilation would overwrite existing FXP sibling: {sibling}")
    if tree is not None:
        tree_p = Path(tree)
        for existing in tree_p.rglob("*"):
            if not existing.is_file():
                continue
            ek = _norm_case_path(existing)
            if ek == bs_key and not _is_generated_build_script(existing):
                raise ValueError(f"build script path would overwrite recovered member: {existing}")
            if ek == fxp_key and not is_regenerating:
                raise ValueError(f"build script compilation would overwrite existing FXP sibling: {existing}")


def write_native_build_script(
    dest: Path,
    pjx_path: Path,
    *,
    tree: Path | None = None,
    filename_code_page: int | None = None,
) -> Path:
    """Write a pure-VFP9 two-stage build script for an assembled project.

    Validates the target .app destination before any mutation (refusing non-.app targets
    or destinations aliasing the project, script, or any member). Stage 1 compiles every
    live, included source member individually (erasing .err only for compiled/table types)
    and aborts cleanly on any compile error without disturbing any existing output .app.
    Stage 2 stamps each member's native filesystem timestamp via FDATE(..., 1) and attaches
    freshly compiled .fxp/.mpx/.spx/.qpx objects into the PJX table, then packs into a
    temporary .app via BUILD APP without RECOMPILE before replacing the target .app.
    Restores work area, directory, and SET/ON ERROR state on both success and failure.
    """
    dest = Path(dest)
    pjx_path = Path(pjx_path)
    _validate_build_script_dest(dest, pjx_path, tree=tree)
    try:
        rel_pjx = pjx_path.resolve().relative_to(dest.resolve().parent).as_posix()
    except ValueError:
        import os
        rel_pjx = os.path.relpath(pjx_path.resolve(), dest.resolve().parent).replace("\\", "/")
    rel_pjx_vfp = rel_pjx.replace("/", "\\")
    if '"' in rel_pjx_vfp or "\r" in rel_pjx_vfp or "\n" in rel_pjx_vfp:
        raise ValueError(f"unsupported characters in project path: {pjx_path!r}")
    if filename_code_page is not None:
        _, script_codec = dbf.code_page_for_id(filename_code_page)
        rel_pjx_vfp = unicodedata.normalize("NFC", rel_pjx_vfp)
    else:
        script_codec = "latin1"
    pre_hex = _PRECOMPILED_SYMBOLS.hex().upper()
    marker = _BUILD_SCRIPT_MARKER.decode("ascii")
    script = f"""{marker}
LPARAMETERS tcOutApp
LOCAL lnPrevArea, lcPrevDir, lcPrevTalk, lcPrevSafety, lcPrevCpDialog, lcPrevNotify, lcPrevErr
LOCAL lcScriptFile, lcScriptDir, lcPjx, lcProjDir, lcOutApp, lcTmpApp, lcLog, lcPjxErr, lcPreSyms, lcAlias
PRIVATE plFailed, pcFailMsg
lnPrevArea = SELECT(0)
lcPrevDir = FULLPATH(CURDIR())
lcPrevTalk = SET("TALK")
lcPrevSafety = SET("SAFETY")
lcPrevCpDialog = SET("CPDIALOG")
lcPrevNotify = SET("NOTIFY")
lcPrevErr = ON("ERROR")
SET TALK OFF
SET SAFETY OFF
SET CPDIALOG OFF
SET NOTIFY OFF
lcScriptFile = FULLPATH(SYS(16))
lcScriptDir = ADDBS(JUSTPATH(lcScriptFile))
lcPjx = FULLPATH("{rel_pjx_vfp}", lcScriptDir)
lcProjDir = ADDBS(JUSTPATH(lcPjx))
IF VARTYPE(tcOutApp) = "C" AND NOT EMPTY(tcOutApp)
    lcOutApp = FULLPATH(tcOutApp)
ELSE
    lcOutApp = FORCEEXT(lcPjx, "app")
ENDIF
lcTmpApp = ADDBS(JUSTPATH(lcOutApp)) + "_fl_" + SYS(2015) + ".app"
lcLog = FORCEEXT(lcPjx, "log")
lcPjxErr = FORCEEXT(lcPjx, "err")
lcPreSyms = STRCONV("{pre_hex}", 16)
lcAlias = "_" + SYS(2015)
plFailed = .F.
pcFailMsg = ""
ON ERROR DO _FoxLiftCaptureErr

IF NOT FILE(lcPjx)
    plFailed = .T.
    pcFailMsg = "project not found: " + lcPjx
ENDIF

* Validate output .app destination BEFORE any mutation (never clobber project, script, or members)
LOCAL lcOutUp, lcMemRel, lcMemFull
IF NOT plFailed
    IF LOWER(JUSTEXT(lcOutApp)) != "app"
        plFailed = .T.
        pcFailMsg = "output target must have .app extension: " + lcOutApp
    ELSE
        lcOutUp = UPPER(lcOutApp)
        IF lcOutUp == UPPER(lcPjx) OR lcOutUp == UPPER(FORCEEXT(lcPjx, "pjt")) ;
                OR lcOutUp == UPPER(lcScriptFile) OR lcOutUp == UPPER(FORCEEXT(lcScriptFile, "prg"))
            plFailed = .T.
            pcFailMsg = "output target aliases project or build script: " + lcOutApp
        ENDIF
    ENDIF
ENDIF

LOCAL lnCount, lnIdx
LOCAL ARRAY laMembers[1, 3]
lnCount = 0
IF NOT plFailed
    CD (lcProjDir)
    USE (lcPjx) IN 0 ALIAS (lcAlias) EXCLUSIVE
    IF NOT plFailed
        SELECT (lcAlias)
        SCAN FOR TYPE != "H" AND NOT DELETED()
            lcMemRel = STRTRAN(NAME, CHR(0), "")
            lcMemFull = FULLPATH(lcMemRel, lcProjDir)
            IF UPPER(lcMemFull) == UPPER(lcOutApp)
                plFailed = .T.
                pcFailMsg = "output target aliases project member: " + lcMemRel
                EXIT
            ENDIF
            IF EXCLUDE
                LOOP
            ENDIF
            lnCount = lnCount + 1
            DIMENSION laMembers[lnCount, 3]
            laMembers[lnCount, 1] = RECNO()
            laMembers[lnCount, 2] = ALLTRIM(TYPE)
            laMembers[lnCount, 3] = lcMemRel
        ENDSCAN
        USE IN (lcAlias)
    ENDIF
ENDIF

* Stage 1: compile every recovered source member individually (never reuse stale objects)
LOCAL lcType, lcRel, lcFull, lcExt, lcObjExt, lcObj, lcErr
FOR lnIdx = 1 TO lnCount
    IF plFailed
        EXIT
    ENDIF
    lcType = laMembers[lnIdx, 2]
    lcRel = laMembers[lnIdx, 3]
    lcFull = FULLPATH(lcRel, lcProjDir)
    IF NOT FILE(lcFull)
        plFailed = .T.
        pcFailMsg = "missing member: " + lcRel
        EXIT
    ENDIF
    IF NOT (lcType $ "PQKVRB")
        LOOP
    ENDIF
    lcExt = LOWER(JUSTEXT(lcFull))
    lcErr = FORCEEXT(lcFull, "err")
    IF FILE(lcErr)
        ERASE (lcErr)
    ENDIF
    DO CASE
        CASE lcType $ "PQ"
            DO CASE
                CASE lcExt == "mpr"
                    lcObjExt = "mpx"
                CASE lcExt == "spr"
                    lcObjExt = "spx"
                CASE lcExt == "qpr"
                    lcObjExt = "qpx"
                OTHERWISE
                    lcObjExt = "fxp"
            ENDCASE
            lcObj = FORCEEXT(lcFull, lcObjExt)
            IF FILE(lcObj)
                ERASE (lcObj)
            ENDIF
            COMPILE (lcFull)
            IF plFailed OR FILE(lcErr) OR NOT FILE(lcObj)
                plFailed = .T.
                pcFailMsg = "compile failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
        CASE lcType == "K"
            COMPILE FORM (lcFull)
            IF plFailed OR FILE(lcErr)
                plFailed = .T.
                pcFailMsg = "compile form failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
        CASE lcType == "V"
            COMPILE CLASSLIB (lcFull)
            IF plFailed OR FILE(lcErr)
                plFailed = .T.
                pcFailMsg = "compile classlib failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
        CASE lcType == "R"
            COMPILE REPORT (lcFull)
            IF plFailed OR FILE(lcErr)
                plFailed = .T.
                pcFailMsg = "compile report failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
        CASE lcType == "B"
            COMPILE LABEL (lcFull)
            IF plFailed OR FILE(lcErr)
                plFailed = .T.
                pcFailMsg = "compile label failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
    ENDCASE
ENDFOR

* Stage 2: stamp native FDATE(..., 1) timestamps and attach freshly compiled objects
LOCAL lnTs
IF NOT plFailed
    USE (lcPjx) IN 0 ALIAS (lcAlias) EXCLUSIVE
    IF NOT plFailed
        SELECT (lcAlias)
        FOR lnIdx = 1 TO lnCount
            GO (laMembers[lnIdx, 1]) IN (lcAlias)
            lcType = laMembers[lnIdx, 2]
            lcRel = laMembers[lnIdx, 3]
            lcFull = FULLPATH(lcRel, lcProjDir)
            IF lcType == "M"
                REPLACE TIMESTAMP WITH 0 IN (lcAlias)
                LOOP
            ENDIF
            lnTs = _FoxLiftVfpTs(lcFull)
            IF lcType $ "PQ"
                lcExt = LOWER(JUSTEXT(lcFull))
                DO CASE
                    CASE lcExt == "mpr"
                        lcObjExt = "mpx"
                    CASE lcExt == "spr"
                        lcObjExt = "spx"
                    CASE lcExt == "qpr"
                        lcObjExt = "qpx"
                    OTHERWISE
                        lcObjExt = "fxp"
                ENDCASE
                lcObj = FORCEEXT(lcFull, lcObjExt)
                REPLACE OBJECT WITH FILETOSTR(lcObj), TIMESTAMP WITH lnTs, ;
                    SYMBOLS WITH lcPreSyms, CKVAL WITH {_PRECOMPILED_CKVAL}, OBJREV WITH 544 IN (lcAlias)
            ELSE
                REPLACE TIMESTAMP WITH lnTs, SYMBOLS WITH lcPreSyms, ;
                    CKVAL WITH {_PRECOMPILED_CKVAL}, OBJREV WITH 544 IN (lcAlias)
            ENDIF
        ENDFOR
        USE IN (lcAlias)
    ENDIF
ENDIF

* Stage 3: pack into a temporary APP without RECOMPILE; replace target only on clean build
IF NOT plFailed
    IF FILE(lcTmpApp)
        ERASE (lcTmpApp)
    ENDIF
    IF FILE(lcPjxErr)
        ERASE (lcPjxErr)
    ENDIF
    BUILD APP (lcTmpApp) FROM (lcPjx)
    IF plFailed OR FILE(lcPjxErr) OR NOT FILE(lcTmpApp)
        plFailed = .T.
        IF EMPTY(pcFailMsg)
            pcFailMsg = "BUILD APP failed" + IIF(FILE(lcPjxErr), ": " + FILETOSTR(lcPjxErr), "")
        ENDIF
        IF FILE(lcTmpApp)
            ERASE (lcTmpApp)
        ENDIF
    ELSE
        COPY FILE (lcTmpApp) TO (lcOutApp)
        ERASE (lcTmpApp)
    ENDIF
ENDIF

IF USED(lcAlias)
    USE IN (lcAlias)
ENDIF
IF plFailed
    =STRTOFILE("FAILED" + CHR(13) + CHR(10) + pcFailMsg + CHR(13) + CHR(10), lcLog)
ELSE
    =STRTOFILE("OK" + CHR(13) + CHR(10) + lcOutApp + CHR(13) + CHR(10), lcLog)
ENDIF
SELECT (lnPrevArea)
CD (lcPrevDir)
SET TALK &lcPrevTalk
SET SAFETY &lcPrevSafety
SET CPDIALOG &lcPrevCpDialog
SET NOTIFY &lcPrevNotify
IF EMPTY(lcPrevErr)
    ON ERROR
ELSE
    ON ERROR &lcPrevErr
ENDIF

IF NOT _SCREEN.Visible AND PROGRAM(-1) = 1
    IF plFailed
        DECLARE ExitProcess IN kernel32 INTEGER
        ExitProcess(1)
    ENDIF
    QUIT
ENDIF
IF plFailed
    ERROR LEFT(STRTRAN(pcFailMsg, CHR(13) + CHR(10), " | "), 240)
    RETURN .F.
ENDIF
RETURN .T.

FUNCTION _FoxLiftVfpTs(tcFile)
    LOCAL ltDt
    ltDt = FDATE(tcFile, 1)
    RETURN (YEAR(ltDt) - 1980) * 33554432 ;
         + MONTH(ltDt) * 2097152 ;
         + DAY(ltDt) * 65536 ;
         + HOUR(ltDt) * 2048 ;
         + MINUTE(ltDt) * 32 ;
         + INT(SEC(ltDt) / 2)
ENDFUNC

PROCEDURE _FoxLiftCaptureErr
    plFailed = .T.
    IF EMPTY(pcFailMsg)
        pcFailMsg = "ERR " + TRANSFORM(ERROR()) + " " + MESSAGE()
    ENDIF
ENDPROC
"""
    try:
        encoded = script.replace("\n", "\r\n").encode(script_codec)
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"project path {rel_pjx_vfp!r} cannot be encoded in {script_codec}; pass --code-page"
        ) from exc
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(encoded)
    return dest


def _vfp_str_literal(text: str) -> str:
    """Render a short VFP string literal safely without embedded quotes or newlines."""
    if any(ch in text for ch in ('"', "\r", "\n", "\x00")):
        raise ValueError(f"unsupported control or quote character in VFP build script value: {text!r}")
    return f'"{text}"'


def write_native_com_build_script(
    dest: Path,
    pjx_path: Path,
    *,
    build_target: str = "mtdll",
    tree: Path | None = None,
    filename_code_page: int | None = None,
    com_typelib_info: typelib.TypeLibInfo | None = None,
    com_class_relpaths: dict[str, str] | None = None,
) -> Path:
    """Write a pure-VFP9 native COM MTDLL build script for an assembled COM server project.

    Validates that the output .dll and all COM output sidecars (.tlb, .vbr, .err, .log) do not
    collide with the project, script, or any member. Stage 1 compiles every included source
    member individually (normalizing bare LF to CRLF on .prg sources so VFP9's TypeLib builder
    parses OLEPUBLIC signatures reliably). Stage 2 optionally stamps a path-resolved RESERVED2
    COM identity record (preserving LIBID, CLSIDs, and interface IIDs) on the project header
    row. Stage 3 backs up any pre-existing .dll/.tlb/.vbr deliverables before calling
    `_VFP.ActiveProject.Build(lcOutDll, 5, .T., .F., .F.)` and restores them if the build fails
    or returns .F., without invoking regsvr32 or executing any component/demo.
    """
    if build_target != "mtdll":
        raise ValueError(f"unsupported COM build target: {build_target!r} (only proven 'mtdll' is supported)")
    build_action = 5
    dest = Path(dest)
    pjx_path = Path(pjx_path)
    _validate_build_script_dest(dest, pjx_path, tree=tree)
    try:
        rel_pjx = pjx_path.resolve().relative_to(dest.resolve().parent).as_posix()
    except ValueError:
        import os
        rel_pjx = os.path.relpath(pjx_path.resolve(), dest.resolve().parent).replace("\\", "/")
    rel_pjx_vfp = rel_pjx.replace("/", "\\")
    if '"' in rel_pjx_vfp or "\r" in rel_pjx_vfp or "\n" in rel_pjx_vfp:
        raise ValueError(f"unsupported characters in project path: {pjx_path!r}")
    if filename_code_page is not None:
        _, script_codec = dbf.code_page_for_id(filename_code_page)
        rel_pjx_vfp = unicodedata.normalize("NFC", rel_pjx_vfp)
    else:
        script_codec = "latin1"

    r2_stage = ""
    if com_typelib_info is not None:
        coclasses = sorted(com_typelib_info.coclasses(), key=lambda c: (c["name"] or "").lower())
        if not coclasses or not com_typelib_info.library_guid:
            raise ValueError("COM type library metadata is missing LIBID or TKIND_COCLASS entries")
        lib_name = com_typelib_info.library_name or pjx_path.stem
        srv_proj = typelib.server_project_name(com_typelib_info, lib_name)
        helpstring = com_typelib_info.helpstring or f"{srv_proj} Type Library"
        class_map = com_class_relpaths or {}

        r2_lines = [
            f'    lcR2 = "{4:4d}{103:4d}{4:4d}{len(coclasses):4d}"',
            "    lcR2 = lcR2 + _FoxLiftR2Str(lcOutDll)",
            f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(lib_name)})",
            f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(srv_proj)})",
            f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(helpstring)})",
            f'    lcR2 = lcR2 + "{4:4d}{116:4d}"',
            f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(com_typelib_info.library_guid)})",
        ]
        for cc in coclasses:
            cname = cc["name"] or ""
            clsid = cc.get("clsid") or ""
            iid = cc.get("iid") or ""
            rel_src = class_map.get(cname.lower())
            if not cname or not clsid or not iid or not rel_src:
                raise ValueError(f"incomplete COM identity mapping for CoClass {cname!r}")
            rel_vfp = rel_src.replace("/", "\\")
            progid = f"{srv_proj}.{cname}"
            r2_lines.extend(
                [
                    '    lcR2 = lcR2 + "   10"',
                    f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(progid)})",
                    f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(progid)})",
                    '    lcR2 = lcR2 + _FoxLiftR2Str("")',
                    f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(cname)})",
                    f"    lcR2 = lcR2 + _FoxLiftR2Str(LOWER(FULLPATH({_vfp_str_literal(rel_vfp)}, lcProjDir)))",
                    '    lcR2 = lcR2 + "   12"',
                    f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(clsid)})",
                    f"    lcR2 = lcR2 + _FoxLiftR2Str({_vfp_str_literal(iid)})",
                ]
            )
        r2_body = "\n".join(r2_lines)
        r2_stage = f"""
* Stage 2: stamp path-resolved RESERVED2 COM identities (LIBID, CLSIDs, IIDs) on PJX header
LOCAL lcR2
IF NOT plFailed
{r2_body}
    USE (lcPjx) IN 0 ALIAS (lcAlias) EXCLUSIVE
    IF NOT plFailed
        SELECT (lcAlias)
        LOCATE FOR TYPE == "H" AND NOT DELETED()
        IF FOUND()
            REPLACE RESERVED2 WITH lcR2 IN (lcAlias)
        ELSE
            plFailed = .T.
            pcFailMsg = "project header row not found: " + lcPjx
        ENDIF
        USE IN (lcAlias)
    ENDIF
ENDIF
"""

    marker = _BUILD_SCRIPT_MARKER.decode("ascii")
    script = f"""{marker}
* Target: native VFP9 COM MTDLL (Project.Build action {build_action}; lBuildNewGuids=.F.)
* Preserves existing DLL/TLB/VBR on failed rebuild; never runs COM components or demos.
LPARAMETERS tcOutDll
LOCAL lnPrevArea, lcPrevDir, lcPrevTalk, lcPrevSafety, lcPrevCpDialog, lcPrevNotify, lcPrevErr
LOCAL lcScriptFile, lcScriptDir, lcPjx, lcProjDir, lcOutDll, lcOutTlb, lcOutVbr, lcDllErr, lcLog, lcAlias
PRIVATE plFailed, pcFailMsg
lnPrevArea = SELECT(0)
lcPrevDir = FULLPATH(CURDIR())
lcPrevTalk = SET("TALK")
lcPrevSafety = SET("SAFETY")
lcPrevCpDialog = SET("CPDIALOG")
lcPrevNotify = SET("NOTIFY")
lcPrevErr = ON("ERROR")
SET TALK OFF
SET SAFETY OFF
SET CPDIALOG OFF
SET NOTIFY OFF
lcScriptFile = FULLPATH(SYS(16))
lcScriptDir = ADDBS(JUSTPATH(lcScriptFile))
lcPjx = FULLPATH("{rel_pjx_vfp}", lcScriptDir)
lcProjDir = ADDBS(JUSTPATH(lcPjx))
IF VARTYPE(tcOutDll) = "C" AND NOT EMPTY(tcOutDll)
    lcOutDll = FULLPATH(tcOutDll)
ELSE
    lcOutDll = FORCEEXT(lcPjx, "dll")
ENDIF
lcOutTlb = FORCEEXT(lcOutDll, "tlb")
lcOutVbr = FORCEEXT(lcOutDll, "vbr")
lcDllErr = FORCEEXT(lcOutDll, "err")
lcLog = FORCEEXT(lcPjx, "log")
lcAlias = "_" + SYS(2015)
plFailed = .F.
pcFailMsg = ""
ON ERROR DO _FoxLiftCaptureErr

IF NOT FILE(lcPjx)
    plFailed = .T.
    pcFailMsg = "project not found: " + lcPjx
ENDIF

* Validate output .dll and COM sidecars (.tlb, .vbr, .err, .log) BEFORE any mutation
LOCAL lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, lcMemRel, lcMemFull, lcMemUp
IF NOT plFailed
    IF LOWER(JUSTEXT(lcOutDll)) != "dll"
        plFailed = .T.
        pcFailMsg = "output target must have .dll extension: " + lcOutDll
    ELSE
        lcOutUp = UPPER(lcOutDll)
        lcTlbUp = UPPER(lcOutTlb)
        lcVbrUp = UPPER(lcOutVbr)
        lcErrUp = UPPER(lcDllErr)
        lcLogUp = UPPER(lcLog)
        IF _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, UPPER(lcPjx)) ;
                OR _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, UPPER(FORCEEXT(lcPjx, "pjt"))) ;
                OR _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, UPPER(lcScriptFile)) ;
                OR _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, UPPER(FORCEEXT(lcScriptFile, "prg"))) ;
                OR _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, UPPER(FORCEEXT(lcScriptFile, "fxp")))
            plFailed = .T.
            pcFailMsg = "output target or sidecar aliases project or build script: " + lcOutDll
        ENDIF
    ENDIF
ENDIF

LOCAL lnCount, lnIdx
LOCAL ARRAY laMembers[1, 3]
lnCount = 0
IF NOT plFailed
    CD (lcProjDir)
    USE (lcPjx) IN 0 ALIAS (lcAlias) EXCLUSIVE
    IF NOT plFailed
        SELECT (lcAlias)
        SCAN FOR TYPE != "H" AND NOT DELETED()
            lcMemRel = STRTRAN(NAME, CHR(0), "")
            lcMemFull = FULLPATH(lcMemRel, lcProjDir)
            lcMemUp = UPPER(lcMemFull)
            IF _FoxLiftAnyMatch(lcOutUp, lcTlbUp, lcVbrUp, lcErrUp, lcLogUp, lcMemUp)
                plFailed = .T.
                pcFailMsg = "output target or sidecar aliases project member: " + lcMemRel
                EXIT
            ENDIF
            IF EXCLUDE
                LOOP
            ENDIF
            lnCount = lnCount + 1
            DIMENSION laMembers[lnCount, 3]
            laMembers[lnCount, 1] = RECNO()
            laMembers[lnCount, 2] = ALLTRIM(TYPE)
            laMembers[lnCount, 3] = lcMemRel
        ENDSCAN
        USE IN (lcAlias)
    ENDIF
ENDIF

* Stage 1: normalize .prg line endings to CRLF and compile every included source member first
LOCAL lcType, lcRel, lcFull, lcExt, lcObjExt, lcObj, lcErr, lcSrcRaw
FOR lnIdx = 1 TO lnCount
    IF plFailed
        EXIT
    ENDIF
    lcType = laMembers[lnIdx, 2]
    lcRel = laMembers[lnIdx, 3]
    lcFull = FULLPATH(lcRel, lcProjDir)
    IF NOT FILE(lcFull)
        plFailed = .T.
        pcFailMsg = "missing member: " + lcRel
        EXIT
    ENDIF
    IF NOT (lcType $ "PQKVRB")
        LOOP
    ENDIF
    lcExt = LOWER(JUSTEXT(lcFull))
    lcErr = FORCEEXT(lcFull, "err")
    IF FILE(lcErr)
        ERASE (lcErr)
    ENDIF
    DO CASE
        CASE lcType $ "PQ"
            IF lcExt == "prg"
                lcSrcRaw = FILETOSTR(lcFull)
                IF AT(CHR(10), lcSrcRaw) > 0 AND AT(CHR(13) + CHR(10), lcSrcRaw) = 0
                    =STRTOFILE(STRTRAN(lcSrcRaw, CHR(10), CHR(13) + CHR(10)), lcFull)
                ENDIF
            ENDIF
            lcObjExt = IIF(lcExt == "mpr", "mpx", IIF(lcExt == "spr", "spx", IIF(lcExt == "qpr", "qpx", "fxp")))
            lcObj = FORCEEXT(lcFull, lcObjExt)
            IF FILE(lcObj)
                ERASE (lcObj)
            ENDIF
            COMPILE (lcFull)
            IF plFailed OR FILE(lcErr) OR NOT FILE(lcObj)
                plFailed = .T.
                pcFailMsg = "compile failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
                EXIT
            ENDIF
        CASE lcType == "K"
            COMPILE FORM (lcFull)
        CASE lcType == "V"
            COMPILE CLASSLIB (lcFull)
        CASE lcType == "R"
            COMPILE REPORT (lcFull)
        CASE lcType == "B"
            COMPILE LABEL (lcFull)
    ENDCASE
    IF plFailed OR FILE(lcErr)
        plFailed = .T.
        pcFailMsg = "compile failed: " + lcRel + IIF(FILE(lcErr), CHR(13) + CHR(10) + FILETOSTR(lcErr), "")
        EXIT
    ENDIF
ENDFOR
{r2_stage}
* Stage 3: back up any existing DLL/TLB/VBR, build native COM MTDLL, and restore on failure
LOCAL loProj, llBuilt, lcOutDir, lcBakTag, lcBakDll, lcBakTlb, lcBakVbr
LOCAL llHadDll, llHadTlb, llHadVbr, llBuildStarted, llKeepBackups
llBuildStarted = .F.
llKeepBackups = .F.
IF NOT plFailed
    lcOutDir = ADDBS(JUSTPATH(lcOutDll))
    lcBakTag = "_flbak_" + SYS(2015)
    lcBakDll = lcOutDir + lcBakTag + ".dll"
    lcBakTlb = lcOutDir + lcBakTag + ".tlb"
    lcBakVbr = lcOutDir + lcBakTag + ".vbr"
    llHadDll = FILE(lcOutDll)
    llHadTlb = FILE(lcOutTlb)
    llHadVbr = FILE(lcOutVbr)
    IF llHadDll
        COPY FILE (lcOutDll) TO (lcBakDll)
    ENDIF
    IF llHadTlb
        COPY FILE (lcOutTlb) TO (lcBakTlb)
    ENDIF
    IF llHadVbr
        COPY FILE (lcOutVbr) TO (lcBakVbr)
    ENDIF
    IF NOT plFailed
        IF FILE(lcDllErr)
            ERASE (lcDllErr)
        ENDIF
        MODIFY PROJECT (lcPjx) NOWAIT NOSHOW
    ENDIF
    IF NOT plFailed
        loProj = _VFP.ActiveProject
        loProj.Debug = .T.
        loProj.Encrypted = .F.
        llBuildStarted = .T.
        llBuilt = loProj.Build(lcOutDll, {build_action}, .T., .F., .F.)
        loProj.Close()
        IF plFailed OR NOT llBuilt OR FILE(lcDllErr) OR NOT FILE(lcOutDll)
            plFailed = .T.
            IF EMPTY(pcFailMsg)
                pcFailMsg = "BUILD MTDLL failed" + IIF(FILE(lcDllErr), ": " + FILETOSTR(lcDllErr), "")
            ENDIF
        ENDIF
    ENDIF
    IF plFailed AND llBuildStarted
        TRY
            IF llHadDll
                COPY FILE (lcBakDll) TO (lcOutDll)
            ELSE
                IF FILE(lcOutDll)
                    ERASE (lcOutDll)
                ENDIF
            ENDIF
            IF llHadTlb
                COPY FILE (lcBakTlb) TO (lcOutTlb)
            ELSE
                IF FILE(lcOutTlb)
                    ERASE (lcOutTlb)
                ENDIF
            ENDIF
            IF llHadVbr
                COPY FILE (lcBakVbr) TO (lcOutVbr)
            ELSE
                IF FILE(lcOutVbr)
                    ERASE (lcOutVbr)
                ENDIF
            ENDIF
        CATCH
            llKeepBackups = .T.
            pcFailMsg = pcFailMsg + "; recover saved outputs from " + lcOutDir + lcBakTag
        ENDTRY
    ENDIF
    IF NOT llKeepBackups AND FILE(lcBakDll)
        ERASE (lcBakDll)
    ENDIF
    IF NOT llKeepBackups AND FILE(lcBakTlb)
        ERASE (lcBakTlb)
    ENDIF
    IF NOT llKeepBackups AND FILE(lcBakVbr)
        ERASE (lcBakVbr)
    ENDIF
ENDIF

IF USED(lcAlias)
    USE IN (lcAlias)
ENDIF
IF plFailed
    =STRTOFILE("FAILED" + CHR(13) + CHR(10) + pcFailMsg + CHR(13) + CHR(10), lcLog)
ELSE
    =STRTOFILE("OK" + CHR(13) + CHR(10) + lcOutDll + CHR(13) + CHR(10), lcLog)
ENDIF
SELECT (lnPrevArea)
CD (lcPrevDir)
SET TALK &lcPrevTalk
SET SAFETY &lcPrevSafety
SET CPDIALOG &lcPrevCpDialog
SET NOTIFY &lcPrevNotify
IF EMPTY(lcPrevErr)
    ON ERROR
ELSE
    ON ERROR &lcPrevErr
ENDIF

IF NOT _SCREEN.Visible AND PROGRAM(-1) = 1
    IF plFailed
        DECLARE ExitProcess IN kernel32 INTEGER
        ExitProcess(1)
    ENDIF
    QUIT
ENDIF
IF plFailed
    ERROR LEFT(STRTRAN(pcFailMsg, CHR(13) + CHR(10), " | "), 240)
    RETURN .F.
ENDIF
RETURN .T.

FUNCTION _FoxLiftAnyMatch(tcA, tcB, tcC, tcD, tcE, tcTarget)
    RETURN tcTarget == tcA OR tcTarget == tcB OR tcTarget == tcC OR tcTarget == tcD OR tcTarget == tcE
ENDFUNC

FUNCTION _FoxLiftR2Str(tcVal)
    RETURN PADL(LTRIM(STR(LEN(tcVal))), 4) + tcVal
ENDFUNC

PROCEDURE _FoxLiftCaptureErr
    plFailed = .T.
    IF EMPTY(pcFailMsg)
        pcFailMsg = "ERR " + TRANSFORM(ERROR()) + " " + MESSAGE()
    ENDIF
ENDPROC
"""
    try:
        encoded = script.replace("\n", "\r\n").encode(script_codec)
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"COM build script metadata cannot be encoded in {script_codec}; pass --code-page"
        ) from exc
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(encoded)
    return dest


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
    build_script: Path | None = None,
    com_target: str | None = None,
    com_typelib: Path | None = None,
    apply_com_signatures: bool = False,
) -> dict:
    """Build a standalone VFP9 .pjx/.pjt directly from an extracted tree (no template required).

    Preserves every member's relative path, attaches precompiled .fxp/.mpx/.spx/.qpx siblings into
    OBJECT when present, marks MAINPROG on the exact startup_prg row, optionally emits a VFP9
    two-stage native build script, and reports duplicate basenames that VFP9 BUILD APP may collide
    or reject (ERR:2001).

    When opt-in COM server options (`com_target`, `com_typelib`, `apply_com_signatures`) are
    provided, validates OLEPUBLIC CoClass mappings, optionally applies proven COM-visible method
    signatures from `com_typelib`, stamps header RESERVED2 COM identities, and emits a native
    VFP9 COM DLL/MTDLL build script when `build_script` is requested.
    """
    tree = Path(tree)
    dest = Path(dest)
    refuse_corpus_dest(dest)
    if com_target not in (None, "mtdll"):
        raise ValueError(f"unsupported COM target: {com_target!r} (only proven 'mtdll' is supported)")
    if com_target is not None and build_script is None:
        raise ValueError("--com-target requires --build-script to emit a native COM build script")
    if apply_com_signatures and com_typelib is None:
        raise ValueError("--apply-com-signatures requires --com-typelib")
    if build_script is not None:
        build_script = Path(build_script)
        _validate_build_script_dest(build_script, dest, tree=tree)
    name_codec = "latin1"
    project_name = dest.name
    if filename_code_page is not None:
        cpid = filename_code_page
        cpm, name_codec = dbf.code_page_for_id(cpid)
        project_name = unicodedata.normalize("NFC", project_name)
        homedir = unicodedata.normalize("NFC", homedir)
        if startup_prg:
            startup_prg = unicodedata.normalize("NFC", startup_prg)
    exclude_paths = {dest, dest.with_suffix(".pjt")}
    if build_script is not None:
        exclude_paths.update({build_script, build_script.with_suffix(".fxp")})

    com_tlb_info: typelib.TypeLibInfo | None = None
    com_class_relpaths: dict[str, str] = {}
    com_reserved2_bytes: bytes | None = None
    com_sigs_applied: list[dict] = []
    pending_sig_writes: list[tuple[Path, bytes, list[dict]]] = []
    if com_typelib is not None:
        com_tlb_info = typelib.load_typelib_info(Path(com_typelib))
        com_class_relpaths = typelib.find_olepublic_classes(tree, name_codec=name_codec)
        # Validate RESERVED2 synthesis before any file writes so incomplete mappings fail cleanly
        r2_text = typelib.format_pjx_com_reserved2(
            com_tlb_info,
            dll_path=dest.with_suffix(".dll").name,
            codec=name_codec,
            class_to_srcpath={k: v.replace("/", "\\") for k, v in com_class_relpaths.items()},
        )
        com_reserved2_bytes = r2_text.encode(name_codec)
        if apply_com_signatures:
            # Stage and validate ALL target .prg edits before writing any file to disk
            tree_resolved = tree.resolve()
            seen_rel: set[str] = set()
            for cc in com_tlb_info.coclasses():
                rel = com_class_relpaths[(cc["name"] or "").lower()]
                if rel in seen_rel:
                    continue
                seen_rel.add(rel)
                prg_path = tree / rel
                if prg_path.is_symlink() or not prg_path.resolve().is_relative_to(tree_resolved):
                    raise ValueError(f"refusing to modify source outside recovery tree: {prg_path}")
                refuse_corpus_dest(prg_path)
                orig_text = prg_path.read_bytes().decode(name_codec)
                new_text, applied = typelib.apply_typelib_signatures_to_prg(orig_text, com_tlb_info)
                pending_sig_writes.append((prg_path, new_text.encode(name_codec), applied))

    members = members_from_tree(tree, cpm=cpm, name_codec=name_codec, exclude_paths=exclude_paths)
    if not members:
        raise ValueError(f"no project members found under {tree}")
    if com_tlb_info is not None:
        # Preserve original TypeInfo CoClass order in the PJX so VFP9 emits multi-class TLBs in original order
        com_order: dict[str, int] = {}
        for cc in com_tlb_info.coclasses():
            rel = com_class_relpaths.get((cc["name"] or "").lower())
            if rel is not None:
                norm_rel = _norm_rel(rel)
                if norm_rel not in com_order:
                    com_order[norm_rel] = len(com_order)
        if com_order:
            members = sorted(
                members,
                key=lambda m: (0, com_order[_norm_rel(m["filename"])])
                if _norm_rel(m["filename"]) in com_order
                else (1, 0),
            )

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

    header_row = {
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
        "USER": _GENERATED_PROJECT_MARKER,
    }
    if com_reserved2_bytes is not None:
        header_row["RESERVED2"] = com_reserved2_bytes
    rows: list[dict] = [header_row]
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

    # All validation passed (including startup resolution): now commit staged signature rewrites atomically
    if pending_sig_writes:
        import os as _os
        for prg_path, encoded_prg, applied in pending_sig_writes:
            with tempfile.NamedTemporaryFile(dir=prg_path.parent, delete=False) as tmp:
                tmp_path = Path(tmp.name)
                try:
                    tmp.write(encoded_prg)
                    tmp.close()
                    _os.replace(tmp_path, prg_path)
                finally:
                    tmp_path.unlink(missing_ok=True)
            com_sigs_applied.extend(applied)

    _write_synth_pjx(dest, rows, cpm=cpm)
    if build_script is not None:
        if com_target is not None:
            write_native_com_build_script(
                build_script,
                dest,
                build_target=com_target,
                tree=tree,
                filename_code_page=filename_code_page,
                com_typelib_info=com_tlb_info,
                com_class_relpaths=com_class_relpaths if com_tlb_info is not None else None,
            )
        else:
            write_native_build_script(
                build_script, dest, tree=tree, filename_code_page=filename_code_page
            )

    dup_basenames = {b: paths for b, paths in sorted(by_base.items()) if len(paths) > 1}
    type_counts = dict(Counter(m["type"] for m in members))
    report = {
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
    if build_script is not None:
        report["build_script"] = str(build_script)
    if com_target is not None or com_tlb_info is not None:
        com_report: dict = {"target": com_target or "app"}
        if com_tlb_info is not None:
            com_report.update(
                library_name=com_tlb_info.library_name,
                library_guid=com_tlb_info.library_guid,
                server_project=typelib.server_project_name(com_tlb_info, dest.stem),
                coclasses=com_tlb_info.coclasses(),
                reserved2_written=True,
                signatures_applied=com_sigs_applied,
            )
        report["com_server"] = com_report
    return report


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


_NODEBUG_EMPTY_HEAD = bytes.fromhex(
    "fef2ff2000000000250000000000000000000000000000000000000000000000"
)
_NODEBUG_EMPTY_SEC = bytes.fromhex("03000300550000")
_DEBUG_EMPTY_LINE_START = 44
_DEBUG_EMPTY_TRAILER = b"\x00" * 17


def _is_empty_prg_flag(byte: int) -> bool:
    """VFP9 stores 0xFF ^ code_page_mark at offset 40 of an empty compiled PRG."""
    return byte == 0xFF or (0xFF ^ byte) in dbf.CODE_PAGE_MARKS


def _is_nodebug_empty_prg(blob: bytes) -> bool:
    """Exact 48-byte VFP9 NODEBUG empty PRG (no statements, procedures, classes, or debug info)."""
    return (len(blob) == 48 and blob[:32] == _NODEBUG_EMPTY_HEAD
            and blob[36:40] == b"\x00\x00\x00\x00"
            and _is_empty_prg_flag(blob[40])
            and blob[41:] == _NODEBUG_EMPTY_SEC)


def _is_debug_empty_prg(blob: bytes) -> bool:
    """Strict structural check for a VFP9 DEBUG empty PRG (including multi-line comment/preprocessor-only files)."""
    if len(blob) < 66 or blob[:20] != _NODEBUG_EMPTY_HEAD[:20]:
        return False
    line_end, count, line_start = struct.unpack_from("<III", blob, 20)
    if line_start != _DEBUG_EMPTY_LINE_START or count < 1 or line_end != _DEBUG_EMPTY_LINE_START + 2 * count:
        return False
    if len(blob) != 64 + 2 * count or not _is_empty_prg_flag(blob[40]) or blob[41:48] != _NODEBUG_EMPTY_SEC:
        return False
    skip_end = 48 + 2 * (count - 1)
    for pos in range(48, skip_end, 2):
        word = struct.unpack_from("<H", blob, pos)[0]
        if (word & 0x0F) != 0 or (word >> 4) == 0:
            return False
    return 0x31 <= blob[skip_end] <= 0x3F and blob[skip_end + 1:] == _DEBUG_EMPTY_TRAILER


def _empty_prg_source_matches(blob, app, data, expected, codec):
    """Check the source-path reference in an empty embedded program's native header."""
    if not _is_debug_empty_prg(blob):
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
                      and okind == rkind == "compiled_without_module_magic"):
                    # Only the source file's DOS timestamp, path offset, debug line-skip count,
                    # and NODEBUG-vs-DEBUG empty wrapper may vary.
                    expected = _norm_base(rel_path)[:-4] + ".prg"
                    same_debug_pair = (
                        _empty_prg_source_matches(oblob, oapp, obuf, expected, name_codec)
                        and _empty_prg_source_matches(rblob, rapp, rbuf, expected, name_codec)
                        and (oblob[40] == rblob[40] or 0xFF in (oblob[40], rblob[40]))
                    )
                    nodebug_orig_ok = (
                        _is_nodebug_empty_prg(oblob)
                        and (
                            _is_nodebug_empty_prg(rblob)
                            or (_is_debug_empty_prg(rblob)
                                and _empty_prg_source_matches(rblob, rapp, rbuf, expected, name_codec))
                        )
                    )
                    if same_debug_pair or nodebug_orig_ok:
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
