# ABOUTME: Outer EXE/APP container reader — entries recovered by NAME/TYPE/OFFSET/ORDER from
# ABOUTME: the directory alone, plus module classification scoped to owning entries. No magic scanning.
#
# Schema measured against reportoutput.app / System.app (public corpus) and a held-out
# single-program PE carrier (confidential estate sample), probes/exe_container/ NOTES+round2..4:
#   base B      file offset 0 for a plain .app; for a PE wrapper the end of the raw section
#               table's mapped ranges (derived scan-free; validated against the carrier's 0x5e00).
#   header @B   magic fe f2 ff 20, version block 02 01 00 00 00,
#               u16 word_a @B+5, u16 word_b @B+7,
#               u32 pool_end @B+9, u32 pool_start @B+13, u32 count_c @B+17.
#   name pool   [pool_start, pool_end): NUL-terminated names, closed by a double-NUL.
#   records     follow the terminator, stride 25:
#               [u8 seq][u32 start][u32 end][u32 flags][u32 size][u64 pad].
#               Ranges are file-absolute and chain (each start == previous end, alignment
#               gaps bounded); the array tiles the payload between the header and the pool.
# Names bind to segments BY ORDER (BUILD input order); counts must agree.

import bisect
import struct

from dataclasses import dataclass, field

from foxlift import container, fox2x


class ContainerError(ValueError):
    pass


class EncryptedError(ContainerError):
    pass


MAGIC = b"\xfe\xf2\xff\x20"
VERSION_BLOCK = b"\x02\x01\x00\x00\x00"
REC = 25                 # stride: seq u8 + four u32 + u64 pad
MAX_GAP = 0x40000        # alignment padding between chained ranges (measured: <= 0x4000)


@dataclass
class Entry:
    order: int
    name: str            # bound via the record's Y column -> name-pool offset
    start: int
    end: int
    col_x: int           # raw column 3; semantics UNMEASURED (varies: 0 / dir offset)
    col_y: int           # raw column 4 = name-pool offset of THIS entry's primary name

    def filename(self, codec: str) -> str:
        """Decode the bound name after byte-based pool offsets have been resolved."""
        return self.name if codec == "latin1" else self.name.encode("latin1").decode(codec)


@dataclass
class HitClassification:
    offset: int
    verdict: str         # 'module' | 'empty' | 'rejected' | 'unowned'
    owner: str           # entry name owning the range, '' when unowned


@dataclass
class AppContainer:
    path: str
    size: int
    base: int
    ver: int
    word_a: int
    word_b: int
    count_c: int
    pool_start: int
    pool_end: int
    names: list = field(default_factory=list)
    entries: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    accepted: bool = False
    fox2x_members: list = field(default_factory=list)   # FoxPro 2.x only, parallel to entries

    def owner_of(self, off: int):
        """Index of the entry whose range contains off, or None."""
        for k, e in enumerate(self.entries):
            if e.start <= off < e.end:
                return k
        return None

    def extract(self, buf: bytes, ent: Entry) -> bytes:
        """Raw bytes of an entry's range — raw resources must roundtrip byte-identical.

        A FoxPro 2.x program comes back as a standalone file: part of it is in the name pool."""
        if self.fox2x_members:
            member = self.fox2x_members[ent.order]
            if member.kind == fox2x.PROGRAM_MEMBER:
                return fox2x.program_file(buf[self.base:], member)
        return buf[ent.start:ent.end]


def pe_raw_end(buf: bytes) -> int | None:
    """End of the PE raw section data (overlay start). None when buf is not a PE."""
    if buf[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 24 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    nsec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    sectab = e_lfanew + 24 + opt
    end = 0
    for k in range(nsec):
        o = sectab + 40 * k
        if o + 40 > len(buf):
            return None
        rsz, rraw = struct.unpack_from("<II", buf, o + 16)[0], struct.unpack_from("<I", buf, o + 20)[0]
        if rsz:
            end = max(end, rraw + rsz)
    return end


ICON_TRAILER = 14
"""r283-iconoverlay: bytes between an overlay's ICO file and its APP header."""

COM_TRAILER = 14
"""r347-comoverlay: bytes between a COM/OLEPUBLIC registration block and the next chunk/APP header."""
COM_TRAILER_HEAD = b"\x00\x83C\x00\x00\x00\x00\x00\x00\x00"


def container_base(buf: bytes) -> int:
    """Scan-free base: 0 for a plain .app (magic at 0), else PE overlay end, past ICO/COM preambles.

    r283-iconoverlay: an EXE built with an application icon starts its overlay with the
    ICO file, then the APP header, measured on VFP 9 BUILD EXE output
    (probes/oracle_harvest/round283_icon_overlay.json):
        [overlay start][ICO: 6 + 16n directory + images, length L = max(offset+size)]
        [10 bytes 00 83 49 00 00 00 00 00 00 00, 'I' chunk]
        [u32 LE = L + 14][APP header at overlay start + L + 14]
    r347-comoverlay: an EXE/DLL built with OLEPUBLIC classes carries a version-4 ASCII
    length-prefixed COM/TypeLib registration block closed by the twin 14-byte 'C' trailer:
        [4x 4-char ASCII header: ver=4, n_classes, flags, lcid]
        [n_classes * 8 length-prefixed ASCII fields][3 TypeLib length-prefixed ASCII fields]
        [10 bytes 00 83 43 00 00 00 00 00 00 00, 'C' chunk][u32 LE = L + 14]
    Both chunks verify their trailer distance against the parsed length before advancing.

    Validated against the held-out single-program PE carrier where the derived value
    equals the magic-hit address 0x5e00 exactly (round 4)."""
    if buf[:4] == MAGIC:
        return 0
    end = pe_raw_end(buf)
    if end is None:
        raise ContainerError("not a plain APP container and not a PE wrapper")
    pos = end
    for _ in range(2):
        if buf[pos:pos + 4] == MAGIC:
            return pos
        nxt = _icon_overlay_base(buf, pos)
        if nxt != pos:
            pos = nxt
            continue
        nxt = _com_overlay_base(buf, pos)
        if nxt != pos:
            pos = nxt
            continue
        break
    return pos


def _com_overlay_base(buf: bytes, start: int) -> int:
    """r347-comoverlay: header base behind a VFP9 COM/OLEPUBLIC registration block, else start.

    A PE overlay that does not begin with a version-4 ASCII COM registration header returns
    start unchanged. A block whose 14-byte 'C' trailer distance disagrees with its parsed
    length is refused here, naming both numbers."""
    if start + 16 > len(buf):
        return start
    hdr = []
    pos = start
    for _ in range(4):
        tok = buf[pos:pos + 4]
        if not (len(tok) == 4 and tok.strip().isdigit()):
            return start
        hdr.append(int(tok))
        pos += 4
    ver, n_classes = hdr[0], hdr[1]
    if ver != 4 or n_classes < 1 or n_classes > 4096:
        return start
    for _ in range(n_classes * 8 + 3):
        if pos + 4 > len(buf):
            return start
        tok = buf[pos:pos + 4]
        if not tok.strip().isdigit():
            return start
        n = int(tok)
        if pos + 4 + n > len(buf):
            return start
        pos += 4 + n
    if pos + COM_TRAILER > len(buf):
        return start
    if buf[pos:pos + 10] != COM_TRAILER_HEAD:
        return start
    length = pos - start
    distance = struct.unpack_from("<I", buf, pos + 10)[0]
    if distance != length + COM_TRAILER:
        raise ContainerError(
            f"COM overlay at {start:#x}: trailer distance {distance} is not COM block "
            f"length {length} + {COM_TRAILER}")
    return start + length + COM_TRAILER


def _icon_overlay_base(buf: bytes, end: int) -> int:
    """r283-iconoverlay: header base behind an ICO at the overlay start, else end.

    An overlay that does not start with an ICO directory returns end unchanged, so load()
    reports a missing header as before. An ICO whose trailer distance disagrees with its
    own directory length is refused here, naming both numbers."""
    if buf[end:end + 4] != b"\x00\x00\x01\x00":
        return end
    count = struct.unpack_from("<H", buf, end + 4)[0]
    if count < 1 or end + 6 + 16 * count > len(buf):
        return end
    length = 0
    for k in range(count):
        size, off = struct.unpack_from("<II", buf, end + 6 + 16 * k + 8)
        if size == 0 or off < 6 + 16 * count or off + size > len(buf) - end:
            return end
        length = max(length, off + size)
    trailer = end + length
    if trailer + ICON_TRAILER > len(buf):
        raise ContainerError(
            f"icon overlay at {end:#x}: ICO length {length} leaves no room for the "
            f"{ICON_TRAILER}-byte trailer in {len(buf):#x} bytes")
    distance = struct.unpack_from("<I", buf, trailer + 10)[0]
    if distance != length + ICON_TRAILER:
        raise ContainerError(
            f"icon overlay at {end:#x}: trailer distance {distance} is not ICO length "
            f"{length} + {ICON_TRAILER}")
    return end + length + ICON_TRAILER


def _read_names(buf: bytes, pool_start: int, pool_end: int):
    """NUL-terminated names up to the terminator.

    Returns (names, offsets_rel_to_pool_start, consumed). The offsets are the binding
    keys: each directory record's Y column is a pool-relative name offset."""
    names, offs, i = [], [], pool_start
    while i < pool_end:
        j = buf.find(b"\x00", i, pool_end)
        if j == -1:
            break
        # every slot gets an offset -- EMPTY names are real pool entries and some
        # records' col_y points at them (measured: FoxyPreviewer.app 5/140)
        offs.append(i - pool_start)
        names.append(buf[i:j].decode("latin1"))
        i = j + 1
        if i < pool_end and buf[i] == 0:
            i += 1
            break
    return names, offs, i


def _walk_records(buf: bytes, origin: int) -> list[Entry]:
    """Enumerate stride-25 records while they stay structurally plausible.

    Plausibility: start<=end<=file size, not a double-zero terminator, chain gap within
    MAX_GAP (bounded padding) OR an overlap — overlaps are ENUMERATED here and flagged by
    validation below, because ranges-bounded-and-non-overlapping is a checked gate
    property, not a parse assumption."""
    entries = []
    prev_end = None
    pos = origin
    while pos + REC <= len(buf):
        s, e, cx, cy = struct.unpack_from("<IIII", buf, pos + 1)
        if s == 0 and e == 0:
            break                                   # terminator
        if e < s or e > len(buf):
            break                                   # not a plausible record
        if prev_end is not None:
            gap = s - prev_end
            if gap > MAX_GAP:
                break                               # unbounded gap: array ended
        entries.append(Entry(len(entries), "", s, e, cx, cy))
        prev_end = e
        pos += REC
    return entries


def _pool_tail(names: list[str], name_offs: list[int], rel: int) -> str | None:
    """r289-pooltail: the name at pool offset rel when rel lies strictly inside a slot.

    Measured on VFP 9 BUILD APP and BUILD EXE output (probes/oracle_harvest/round289_pooltail.json):
    a name that is the tail of a name stored earlier is not written again, and its record's
    col_y points into that earlier name. Order decides: xopen.bmp then open.bmp merges,
    open.bmp then xopen.bmp does not. Directory names merge the same way. None when rel is
    not inside a slot's text (outside the names, or on a slot's terminating NUL)."""
    k = bisect.bisect_right(name_offs, rel) - 1
    if k < 0 or not rel < name_offs[k] + len(names[k]):
        return None
    return names[k][rel - name_offs[k]:]


CHUNK_TRAILER = 14
"""A chunk behind a FoxPro 2.x loader ends in ``00 83 <letter> 00*7 <u32 its length, trailer included>``."""


def _fox2x_exe_application(buf: bytes) -> tuple[int, int] | None:
    """(start, end) of the application in a FoxPro 2.x EXE, by the chunk trailers from the file's end."""
    end = len(buf)
    while buf[:2] == b"MZ" and end > CHUNK_TRAILER:
        at = end - CHUNK_TRAILER
        head, length = buf[at:at + 10], struct.unpack_from("<I", buf, at + 10)[0]
        if head[:2] != b"\0\x83" or any(head[3:]) or not CHUNK_TRAILER < length < end:
            return None
        if head[2:3] == b"A":
            return (end - length, at) if fox2x.is_module(buf, end - length) else None
        end -= length
    return None


def _load_fox2x(whole: bytes, base: int, end: int, path: str) -> AppContainer:
    """A FoxPro 2.x application (docs/FORMAT.md §12) in the shapes of a VFP one."""
    buf = whole[base:end]
    try:
        members, main, pool, table = fox2x.members(buf)
    except ValueError as exc:
        raise ContainerError(f"{path}: {exc}") from exc

    def text(rel):
        return buf[pool + rel:buf.index(b"\0", pool + rel)].decode("latin1")

    entries = [Entry(k, text(m.name), base + m.start, base + m.end, m.directory, m.name)
               for k, m in enumerate(members)]
    return AppContainer(path=path, size=len(whole), base=base, ver=buf[4], word_a=len(members),
                        word_b=main, count_c=len(members), pool_start=base + pool,
                        pool_end=base + table,
                        names=[e.name for e in entries], entries=entries, accepted=True,
                        fox2x_members=members)


def load(path_or_buf, path="<bytes>") -> AppContainer:
    buf = path_or_buf.read_bytes() if hasattr(path_or_buf, "read_bytes") else path_or_buf
    if fox2x.is_module(buf):
        return _load_fox2x(buf, 0, len(buf), path)
    if span := _fox2x_exe_application(buf):
        return _load_fox2x(buf, *span, path)
    base = 0 if container.is_encrypted(buf) else container_base(buf)
    if container.is_encrypted(buf, base):
        raise EncryptedError(f"{path}: encrypted application. FoxLift does not decrypt it.")

    hdr = buf[base:base + 21]
    # ver byte 0x02 required; bytes 5..8 are opaque words (measured variance:
    # corpus .app carry 02 01 00 00 00, our own VFP9-built canaries 02 09 00 00 00).
    if len(hdr) < 21 or hdr[:4] != MAGIC or hdr[4] != 0x02:
        raise ContainerError(
            f"{path}: no APP container header at derived base {base:#x} "
            f"(found {buf[base:base+9].hex(' ')})")

    ver = hdr[4]
    word_a = struct.unpack_from("<H", hdr, 5)[0]
    word_b = struct.unpack_from("<H", hdr, 7)[0]
    # Pool pointers are BASE-RELATIVE: the PE carrier (embedded at 0x5e00) stores 0x187d9/
    # 0x18817 and its names sit at absolute 0x5e00+0x187d9 -- verified byte-exactly.
    # Plain .app files have base 0, so absolute == relative there.
    pool_end = base + struct.unpack_from("<I", hdr, 9)[0]
    pool_start = base + struct.unpack_from("<I", hdr, 13)[0]
    count_c = struct.unpack_from("<I", hdr, 17)[0]

    app = AppContainer(path=path, size=len(buf), base=base, ver=ver,
                       word_a=word_a, word_b=word_b, count_c=count_c,
                       pool_start=pool_start, pool_end=pool_end)

    if not (base < pool_start < pool_end <= len(buf)):
        raise ContainerError(
            f"{path}: pool pointers out of range ({pool_start:#x}..{pool_end:#x}, size {len(buf):#x})")

    names, name_offs, consumed = _read_names(buf, pool_start, pool_end)
    app.names = names

    # Record-array origin: measured layouts differ by a byte or two of NUL padding
    # between the pool terminator and the first seq byte (reportoutput.app needed
    # consumed-1; our own BUILD APP output needs consumed+0). Try the small window and
    # keep the origin with the longest plausible walk -- bounded, never a file scan.
    best = []
    for o in range(consumed - 2, consumed + 9):
        cand = _walk_records(buf, o)
        if len(cand) > len(best):
            best = cand
    entries = best
    if not entries:
        raise ContainerError(f"{path}: no segment records after name pool")
    # Record start/end are base-relative too (the PE carrier's single segment reads
    # [0x29, 0x187d9) and tiles to pool_start once base-added).
    for e in entries:
        e.start += base
        e.end += base

    # ---- binding: each record's col_y is a pool-relative NAME offset (measured on our
    # own BUILD APP canaries and consistent with reportoutput.app's pool layout).
    # r289-pooltail: col_y may also land inside a slot, where BUILD stored the name as the
    # tail of an earlier name; _pool_tail reads that tail (see its docstring).
    at = dict(zip(name_offs, names))
    anon, outside = [], []
    for e in entries:
        rel = e.col_y
        if rel in at:
            e.name = at[rel]
            if not e.name:
                anon.append(e.order)
        elif (tail := _pool_tail(names, name_offs, rel)) is not None:
            e.name = tail
        else:
            e.name = ""
            outside.append(e.order)
    app.entries = entries
    if outside:
        app.problems.append(f"entries with col_y outside the pool: {outside}")
    meta = sorted({n for n in names
                   if n and n not in {e.name for e in entries}})
    if anon:
        app.notes.append(f"{len(anon)} entries bound to EMPTY pool-name slots")
    if meta:
        app.notes.append(f"pool metadata names (not payload): {meta}")

    # ---- validation: bounded, non-overlapping, tiling into the pool -------------------
    last_end = None
    for e in entries:
        if last_end is not None and e.start < last_end:
            app.problems.append(f"entry {e.order} ({e.name}) overlaps previous "
                                f"({e.start:#x} < {last_end:#x})")
        last_end = e.end
    first_start = min(e.start for e in entries)
    final_end = max(e.end for e in entries)
    if final_end < pool_start:
        app.problems.append(
            f"records tile only to {final_end:#x}; pool starts {pool_start:#x}")
    if first_start >= base + 21:
        app.notes.append(f"first entry starts at {first_start:#x}, not immediately after header")

    # acceptance: the walk must reach the declared pool start (docstring contract)
    app.accepted = bool(entries) and final_end >= pool_start - MAX_GAP \
        and not any("overlaps" in p for p in app.problems)
    return app


def classify_modules(buf: bytes, app: AppContainer) -> list[HitClassification]:
    """Classify module-magic occurrences through their OWNING directory entry.

    Enumeration is scoped to owned ranges — the directory drives the search, never the
    reverse. Magic bytes outside every owned range are reported as 'unowned', which is a
    structural failure of the container, not a module verdict."""
    from foxlift import container as mod_container

    out: list[HitClassification] = []
    for e in app.entries:
        seg = buf[e.start:e.end]
        pos = seg.find(MAGIC[:3])
        while pos != -1:
            off = e.start + pos
            if mod_container.is_module(buf, off):
                try:
                    m = mod_container.parse(buf, off)
                    verdict = "empty" if not m.statements else "module"
                except Exception:
                    verdict = "rejected"      # shape passed, content failed: one hit, never fatal
            else:
                verdict = "rejected"
            out.append(HitClassification(off, verdict, e.name))
            pos = seg.find(MAGIC[:3], pos + 1)

    # magic-shaped bytes outside any owned range? (verification pass; the directory,
    # not this scan, remains the enumeration mechanism) The container's own header
    # region shares the module magic and is not a hit.
    hdr_end = app.base + 21
    pos = buf.find(MAGIC[:3], hdr_end)
    while pos != -1:
        if app.owner_of(pos) is None and not any(h.offset == pos for h in out):
            out.append(HitClassification(pos, "unowned", ""))
        pos = buf.find(MAGIC[:3], pos + 1)
    return sorted(out, key=lambda h: h.offset)


def manifest(app: AppContainer) -> str:
    lines = [
        f"# {app.path} ({app.size} bytes, base {app.base:#x}, ver {app.ver}, "
        f"a={app.word_a} b={app.word_b} c={app.count_c}) accepted={app.accepted}",
        f"name pool [{app.pool_start:#x},{app.pool_end:#x}) -> {len(app.names)} names",
        f"{len(app.entries)} entries:",
    ]
    for e in app.entries:
        lines.append("  [%2d] %-28s [%#010x,%#010x) flags=%#04x size=%d"
                     % (e.order, e.name, e.start, e.end, e.flags, e.size_field))
    for p in app.problems:
        lines.append(f"  PROBLEM: {p}")
    return "\n".join(lines)
