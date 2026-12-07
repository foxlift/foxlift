#!/usr/bin/env python3
# ABOUTME: Extract an APP/EXE container to a named project tree from the directory alone.
# ABOUTME: Dispatch by measured payload kind; compiled members restore 4-byte magic then lift.

"""Container path in, project tree out. No per-file branches, name hints, or offsets."""

from __future__ import annotations

from pathlib import Path

from foxlift import appcontainer, codepage, container, lifter
from foxlift.appcontainer import MAGIC
from foxlift.dbf import MEMO_EXT, refuse_corpus_dest, write_table
from foxlift.reconstruct import reconstruct_table

COMPILED_SUFFIX = {
    ".fxp": ".prg",
    ".mpx": ".mpr",
    ".qpx": ".qpr",
    ".spx": ".spr",
}
TABLE_SUFFIX = {".scx", ".vcx", ".frx", ".mnx", ".dbf", ".lbx"}
RECONSTRUCT_SUFFIX = {".scx", ".vcx", ".frx", ".lbx"}
_MEMO_TO_TABLE = {memo: tbl for tbl, memo in MEMO_EXT.items()}


def payload_kind(payload: bytes, name: str = "") -> str:
    """Measured framing class. Name is the directory-bound entry name, used only
    for compiled/memo suffix when the bytes are otherwise ambiguous."""
    ext = ""
    if name and "." in name:
        ext = "." + name.rsplit(".", 1)[-1].lower()
    if not payload:
        return "empty"
    if payload.startswith(b"\xfe\xf2\xee"):
        return "encrypted"
    if payload[:4] in (
        b"\xfe\xf2\xff\x20",
        b"\xfe\xf2\xff\x22",
        b"\xfe\xf2\xff\x1f",
    ):
        return "standalone_module_magic"
    if ext in COMPILED_SUFFIX:
        return "compiled_without_module_magic"
    if ext in {".sct", ".vct", ".frt", ".lbt", ".mnt", ".fpt", ".pjt"}:
        return "memo_sidecar"
    if payload[:2] == b"BM":
        return "bmp"
    if payload[:1] == b"\x30":
        return "dbf_header"
    sample = payload[: min(64, len(payload))]
    if sample and all(32 <= b <= 126 or b in (9, 10, 13) for b in sample):
        return "text"
    if payload[:1] == b"\xfc":
        return "compiled_section_no_magic"
    return "other"


def restore_compiled(payload: bytes) -> bytes:
    """APP-stored compiled members omit the 4-byte module magic (D-family census)."""
    blob = MAGIC + payload
    container.parse(blob)
    return blob


def is_startup_fxp(payload: bytes, name: str) -> bool:
    """Legacy heuristic: True when an APP-stored .fxp has u32 0 (0 procs, 0 classes).

    Authoritative startup resolution uses the APP container header's `word_b`
    entry index (measured on VFP9 SP2 in round 337); this helper is kept only
    for backwards compatibility and synthetic containers lacking a valid `word_b`.
    """
    if payload_kind(payload, name) != "compiled_without_module_magic":
        return False
    if not name.lower().endswith(".fxp"):
        return False
    return payload[:4] == b"\x00\x00\x00\x00"


def output_name(entry_name: str, kind: str) -> str:
    """Safe relative project-tree path for one directory entry.

    Preserves relative nested subdirectories (normalizing backslashes to `/`),
    maps compiled members (.fxp/.mpx/.qpx/.spx) to their VFP source suffixes
    (.prg/.mpr/.qpr/.spr), and refuses empty or escaping (`..`, drive-prefixed,
    or NUL-containing) paths.
    """
    if "\x00" in entry_name:
        raise ValueError("directory entry contains NUL byte")
    norm = entry_name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha()):
        raise ValueError("directory entry has absolute or drive-prefixed path: %r" % entry_name)
    raw_parts = [p for p in norm.split("/") if p and p != "."]
    if not raw_parts:
        raise ValueError("directory entry has empty name")
    if any(p == ".." for p in raw_parts):
        raise ValueError("directory entry escapes destination: %r" % entry_name)
    base = raw_parts[-1]
    ext = ("." + base.rsplit(".", 1)[-1].lower()) if "." in base else ""
    stem = base[: -len(ext)] if ext else base
    if kind in ("compiled_without_module_magic", "standalone_module_magic"):
        base = stem + COMPILED_SUFFIX.get(ext, ".prg")
    return "/".join(raw_parts[:-1] + [base])


def _split_rel(rel: str) -> tuple[str, str, str]:
    """Return (parent_dir, stem, ext_with_dot_preserving_case)."""
    if "/" in rel:
        parent, base = rel.rsplit("/", 1)
    else:
        parent, base = "", rel
    if "." in base:
        stem, dot, ext = base.rpartition(".")
        return parent, stem, dot + ext
    return parent, base, ""


def _join_rel(parent: str, base: str) -> str:
    return f"{parent}/{base}" if parent else base


def _disambiguate_name(
    wanted: str,
    order: int,
    claimed: set[str],
    dest: Path,
    overwrite: bool,
) -> str:
    """Allocate a deterministic non-clobbering sibling path for a colliding entry."""
    parent, stem, ext = _split_rel(wanted)
    base_cand = f"{stem}__entry{order:04d}{ext}"
    cand = _join_rel(parent, base_cand)
    suffix_i = 1
    while cand.lower() in claimed or (not overwrite and (dest / cand).exists()):
        cand = _join_rel(parent, f"{stem}__entry{order:04d}_{suffix_i}{ext}")
        suffix_i += 1
    return cand


def _write(dest: Path, data: bytes) -> None:
    refuse_corpus_dest(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


def extract_container(path: Path, dest: Path, *, overwrite: bool = False, name_codec: str = "latin1") -> dict:
    """Write every directory entry under dest. dest is created; corpus paths refused.

    Compiled entries: restore magic, lift, write .prg/.mpr/.qpr/.spr. Form,
    class, report, and label tables extracted from this container: write
    table+memo then reconstruct METHODS/OBJCODE or DataEnvironment TAG/TAG2.
    Raw/text/dbf: payload bytes as named.

    Safety guarantees:
    - Relative nested directories are preserved; escaping paths are refused.
    - Distinct entries mapping to the same destination (case-insensitively) are
      disambiguated rather than silently overwriting each other, and reported
      in `collisions` and on the entry row (`collision_of`).
    - Pre-existing files in `dest` are preserved unless `overwrite=True`.
    - Only tables actually extracted in this run (with their own extracted memo
      sidecars) are reconstructed; unrelated tables in `dest` are never touched.
    """
    path = Path(path)
    dest = Path(dest)
    refuse_corpus_dest(dest)
    buf = path.read_bytes()
    if path.suffix.lower() == ".dll" and appcontainer.pe_raw_end(buf) is None:
        raise ValueError(f"{path}: not a VFP COM DLL (missing PE header)")
    app = appcontainer.load(buf, path=str(path))
    if not app.accepted:
        detail = "; ".join(app.problems) if app.problems else "APP directory failed validation"
        raise ValueError(f"{path}: {detail}")
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    rows = []
    misses = []
    collisions = []
    claimed: dict[str, str] = {}       # lowered rel -> first entry_name
    pair_rename: dict[tuple[str, str, str], str] = {}  # (parent_l, orig_stem, partner_ext_l) -> new_rel
    extracted_files: set[str] = set()  # lowered rel paths written in this run
    extracted_tables: list[tuple[str, Path]] = []
    startup = None
    startup_fallback = None
    header_startup_order = (
        app.word_b if 0 <= app.word_b < len(app.entries) else None
    )

    for e in app.entries:
        payload = app.extract(buf, e)
        kind = payload_kind(payload, e.name)
        try:
            entry_name = e.filename(name_codec)
            wanted = output_name(entry_name, kind)
        except ValueError as exc:
            misses.append({"name": e.name, "order": e.order, "miss": str(exc)})
            rows.append({
                "order": e.order,
                "entry_name": e.name,
                "kind": kind,
                "out_name": None,
                "size": len(payload),
                "col_x": e.col_x,
                "landed": False,
                "miss": str(exc),
            })
            continue

        out_name = wanted
        collision_of = None
        w_parent, w_stem, w_ext = _split_rel(wanted)
        w_ext_l = w_ext.lower()
        if wanted.lower() in claimed:
            collision_of = wanted
            pk_exact = (w_parent.lower(), w_stem, w_ext_l)
            pk_ci = (w_parent.lower(), w_stem.lower(), w_ext_l)
            if pk_exact in pair_rename:
                out_name = pair_rename.pop(pk_exact)
                pair_rename.pop(pk_ci, None)
            elif pk_ci in pair_rename:
                out_name = pair_rename.pop(pk_ci)
            else:
                out_name = _disambiguate_name(wanted, e.order, set(claimed), dest, overwrite)
                # Keep colliding table+memo pairs together under the same disambiguated stem.
                _, new_stem, _ = _split_rel(out_name)
                if w_ext_l in MEMO_EXT:
                    partner_ext = MEMO_EXT[w_ext_l]
                    partner_rel = _join_rel(w_parent, new_stem + partner_ext)
                    pair_rename[(w_parent.lower(), w_stem, partner_ext)] = partner_rel
                    pair_rename.setdefault((w_parent.lower(), w_stem.lower(), partner_ext), partner_rel)
                elif w_ext_l in _MEMO_TO_TABLE:
                    partner_ext = _MEMO_TO_TABLE[w_ext_l]
                    partner_rel = _join_rel(w_parent, new_stem + partner_ext)
                    pair_rename[(w_parent.lower(), w_stem, partner_ext)] = partner_rel
                    pair_rename.setdefault((w_parent.lower(), w_stem.lower(), partner_ext), partner_rel)

        if collision_of is not None:
            collisions.append({
                "order": e.order,
                "entry_name": entry_name,
                "wanted": wanted,
                "landed_as": out_name,
                "collided_with": claimed.get(wanted.lower()),
            })
        claimed.setdefault(out_name.lower(), entry_name)

        out_path = dest / out_name
        try:
            out_path.resolve().relative_to(dest_resolved)
        except ValueError:
            miss = "directory entry escapes destination: %r" % entry_name
            rows.append({
                "order": e.order,
                "entry_name": entry_name,
                "kind": kind,
                "out_name": out_name,
                "size": len(payload),
                "col_x": e.col_x,
                "landed": False,
                "miss": miss,
            })
            misses.append({"name": entry_name, "order": e.order, "miss": miss})
            continue

        miss = None
        existing_preserved = False
        if not overwrite and out_path.exists():
            miss = "destination already exists: %s (pass --overwrite to replace)" % out_name
            existing_preserved = True
        else:
            try:
                if kind in ("compiled_without_module_magic", "standalone_module_magic"):
                    blob = payload if kind == "standalone_module_magic" else restore_compiled(payload)
                    m = container.parse(blob)
                    src = codepage.prg_bytes(lifter.lift_program(m))
                    _write(out_path, src)
                elif kind == "encrypted":
                    miss = "encrypted fe f2 ee payload refused"
                else:
                    _write(out_path, payload)
            except (lifter.Unsupported, ValueError, OSError) as exc:
                miss = "%s: %s" % (type(exc).__name__, exc)

        landed_ok = miss is None and out_path.is_file()
        if landed_ok:
            extracted_files.add(out_name.lower())
            if out_path.suffix.lower() in RECONSTRUCT_SUFFIX:
                extracted_tables.append((out_name, out_path))
            if (e.order == header_startup_order
                    and kind in ("compiled_without_module_magic", "standalone_module_magic")):
                startup = out_name
            if header_startup_order is None and startup_fallback is None and is_startup_fxp(payload, entry_name):
                startup_fallback = out_name

        row = {
            "order": e.order,
            "entry_name": entry_name,
            "kind": kind,
            "out_name": out_name,
            "size": len(payload),
            "col_x": e.col_x,
            "landed": landed_ok,
            "miss": miss,
        }
        if collision_of is not None:
            row["collision_of"] = collision_of
        if existing_preserved:
            row["existing_preserved"] = True
        rows.append(row)
        if miss:
            misses.append({"name": entry_name, "order": e.order, "miss": miss})

    reconstruct_notes = []
    for rel_name, table_path in sorted(extracted_tables, key=lambda item: item[0].lower()):
        memo_ext = MEMO_EXT.get(table_path.suffix.lower())
        if memo_ext:
            memo_rel = rel_name[: -len(table_path.suffix)] + memo_ext
            memo_path = table_path.with_suffix(memo_ext)
            memo_upper = table_path.with_suffix(memo_ext.upper())
            if (memo_path.exists() or memo_upper.exists()) and memo_rel.lower() not in extracted_files:
                misses.append({
                    "name": rel_name,
                    "order": None,
                    "miss": "reconstruct skipped: memo sidecar %s was not extracted in this run" % memo_rel,
                })
                continue
        try:
            table, notes = reconstruct_table(table_path)
            if any(n.get("error") == "not a METHODS/OBJCODE table" for n in notes):
                continue
            if any(n.get("action") in ("reconstructed", "clear_includefile")
                   for n in notes):
                write_table(table, table_path)
            reconstruct_notes.append({"path": rel_name, "notes": notes})
            for note in notes:
                if note.get("action") == "lift_fail":
                    misses.append({
                        "name": rel_name,
                        "order": None,
                        "miss": "reconstruct record %s: %s" % (
                            note.get("index"), note.get("error")),
                    })
        except (OSError, ValueError) as exc:
            misses.append({
                "name": rel_name,
                "order": None,
                "miss": "reconstruct: %s: %s" % (type(exc).__name__, exc),
            })

    if startup is None:
        startup = startup_fallback

    landed = sum(1 for r in rows if r["landed"])
    return {
        "container": str(path),
        "dest": str(dest),
        "accepted": app.accepted,
        "n_entries": len(app.entries),
        "landed": landed,
        "misses": misses,
        "collisions": collisions,
        "entries": rows,
        "reconstruct": reconstruct_notes,
        "startup_prg": startup,
    }
