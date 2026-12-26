# ABOUTME: Reader for the VFP compiled-module container (.fxp, and the OBJCODE memo of .scx/.vcx).
# ABOUTME: Accepts measured magic variants and both framings; preserves section structure and symbols.

import struct
from dataclasses import dataclass, field

from foxlift import codepage as _codepage

# Magic variants measured in the public corpus (docs/FORMAT.md §1):
#
#   fe f2 ff 20   dominant module, VFP8 and VFP9 alike            (24,518 OBJCODE records)
#   fe f2 ff 22   normal module using u32 section framing (§3)     (16 records)
#   fe f2 ff 1f   older variant; otherwise reads the same          (9 records)
#   fe f2 ff 1b   earlier VFP: a procedure-directory entry has no
#                 class word, otherwise reads the same (§2)         (35 distinct records)
#
# fe f2 ee XX is VFP's build-time encryption of redistributable APPs (§8) — deliberately NOT
# accepted: decrypting them is out of scope and they must never be mistaken for plain modules.
MAGIC_VFP9 = b"\xfe\xf2\xff\x20"
MAGIC_U32 = b"\xfe\xf2\xff\x22"
MAGIC_OLD = b"\xfe\xf2\xff\x1f"
MAGIC_CLASSLESS_DIR = b"\xfe\xf2\xff\x1b"
ACCEPTED_MAGICS = (MAGIC_VFP9, MAGIC_U32, MAGIC_OLD, MAGIC_CLASSLESS_DIR)
ENCRYPTED_PREFIX = b"\xfe\xf2\xee"

# Backwards-compat alias for callers written against the single-magic reader.
MAGIC = MAGIC_VFP9

# Code-section framing, established by differentially probing 1-, 2- and 3-statement programs
# against the oracle and cross-checked on listener.vcx (magic fe f2 ff 22):
#
#   <marker byte> <length field>               prologue; u16 field normally, u32 in some modules
#     <statement>...                           statements tile the section exactly
#   03 00                                      section terminator
#
# The length value N counts MARKER + STATEMENTS + TERMINATOR — everything except the length
# field itself. Fresh oracle compiles of 1/2/3-statement programs gave N = 18 / 33 / 50 =
# 3 + 15, 3 + 30, 3 + 47; fxabstract's single 87-byte method gives N = 1 + 87 + 2 = 90.
#
# The historical reading ("N counts the marker byte onward, terminator not counted") produced
# the same numbers for u16 fields purely by accident: with a 2-byte field, fc + N lands exactly
# on the terminator because the field's own 2 bytes cancel the terminator's 2. With a u32 field
# they do not cancel, which is why the first u32 implementation found nothing. The marker byte
# varies (0xFC standalone, other values incl. 0x00 inside form/class methods), so sections are
# located by validation, never by matching the marker.
SECTION_START = 0xFC              # observed marker in standalone programs; do not match on it
# The build-time encryption of VFP9, VFP's older compilers and FoxPro 2.x. FoxLift does not undo it.
ENCRYPTED_MAGICS = (b"\xfe\xf2\xee", b"\xfe\xf2\xfe", b"\xfe\xf2\xfc")


def is_encrypted(buf: bytes, off: int = 0) -> bool:
    return buf[off:off + 3] in ENCRYPTED_MAGICS


END_EXPR = 0xFD
_OPEN_EXPR = 0xFC
_COORDINATE = 0xE7          # e7 <16.16 fixed>, between clauses only
_STRINGS = (0xFB, 0xD9)     # <u16 n> and n bytes
_TOKEN_WIDTHS = {**dict.fromkeys((0xDC, 0xE0, 0xE5, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF6, 0xF7, 0xF8), 3),
                 **dict.fromkeys((0x1A, 0xE1, 0xEA, 0xEC, 0xED, 0xF5), 2),
                 0xE6: 9, 0xE8: 4, 0xE9: 6, 0xEE: 9, 0xF9: 4, 0xFA: 11}


def _ends_inside_operand(stream: bytes) -> bool:
    """Whether the last byte, an fd, belongs to a bare string or a jump and closes no expression.

    A name or a command stored outside an fc..fd group can end on that byte: it is a letter
    in several code pages and the second half of many double-byte characters."""
    end = len(stream)
    if stream[-4:-3] != b"\xf9":
        for mark in _STRINGS:
            at = stream.find(mark)
            while at != -1 and at + 3 + int.from_bytes(stream[at + 1:at + 3], "little") != end:
                at = stream.find(mark, at + 1)
            if at != -1:
                break
        else:
            return False
    pos, grouped = 1, False
    while pos < end:
        lead = stream[pos]
        if lead in _STRINGS:
            size = 3 + int.from_bytes(stream[pos + 1:pos + 3], "little")
        elif lead == _COORDINATE and not grouped:
            size = 5
        else:
            size = _TOKEN_WIDTHS.get(lead, 1)
        if pos + size == end:
            return size > 1 and not grouped
        grouped = lead == _OPEN_EXPR or grouped and lead != END_EXPR
        pos += size
    return False
END_STMT = 0xFE
ESCAPE = 0xEA                     # escape prefix introducing VFP's second function range
PROLOGUE_U16 = 3
PROLOGUE_U32 = 5
PROLOGUE_BASE = 40
# ^ the module header the procedure directory's offsets are measured from:
#   entry u32 + PROLOGUE_BASE is the section's own offset (r48-nonames).
SECTION_TERMINATOR = b"\x03\x00"

# Two kinds of statement are stored as VERBATIM SOURCE rather than compiled, sharing one
# envelope — <u16 len> <marker> <ascii source text> 0a:
#
#   01  macro-substitution lines (&var): not compiled BY DESIGN; VFP cannot know their content
#       until runtime. Easiest construct in the language for a decompiler (verbatim recovery,
#       comments included); hardest for a migrator (nothing static to translate).
#   b4  lines the COMPILER REJECTED (measured 2026-08-23: a PRG whose SELECT contains a syntax
#       error still emits an .fxp — the .err records the error and the offending line is stored
#       verbatim). Confirmed against corpus form mainmenur.scx, whose shipped source genuinely
#       contains literal '????????' runs: the bytecode preserves them exactly while the .err
#       echo strips them to spaces.
#
# A THIRD measured shape exists for lead 01 only (docs/VERBATIM.md, n=35 dev-draw
# statements): a verbatim line that OPENS A BLOCK keeps the standard statement
# terminator and carries the standard frame-jump token before it —
#
#     <u16 len> 01 <source-line bytes> f9 05 <u16 target> fe
#
# The u16 anchors to the matching depth-0 ELSE or bare 1e ENDIF exactly like a compiled
# 25-opener (23 ENDIF-paired + 4 ELSE-paired occurrences measured across the 21 blocked
# methods). Plain lines have NO trailing fe (marker + line + 0a tiles their length);
# framed openers are ordinary statements in that respect. Round 30 corpus-carried the
# framed shape for b4 too (mainmenur.scx::grdmain stmt[107] stores the compiler-rejected
# line 'IF  .NOT. ISNULL(??????)' WITH the f9 05 trailer; its u16 anchors to the matching
# depth-0 ELSE exactly like the 01 openers — target = ELSE offset − code base), so the
# framed branch admits BOTH markers.
TEXT_STMT = 0x01
ERROR_STMT = 0xB4
TEXT_END = 0x0A
TEXT_MARKERS = (TEXT_STMT, ERROR_STMT)
FRAME_JUMP = b"\xf9\x05"          # frame-jump token closing a framed verbatim opener
LONG_FRAME_JUMP = b"\xe9\x00"     # its 32-bit form, e9 00 <u32>
FRAME_JUMP_LEN = 4                # f9 05 <u16>
FRAMED_MIN_BODY = 1 + 1 + FRAME_JUMP_LEN + 1   # marker + >=1 line byte + f9 05 uu + fe

# Statements declare their own u16 length, so the hard ceiling is 65,535 by construction. The
# old 4,096 plausibility cap silently discarded valid methods — corpus carrier 07f600ed0475f481
# (object Command2) carries macro statements of 8,004 and 5,759 bytes. MIN_STMT stays as a cheap
# disambiguation floor: no statement shorter than 4 bytes has ever been observed in oracle
# output or the corpus (UNVERIFIED below that bound, hence kept).
MIN_STMT = 4


@dataclass
class Statement:
    offset: int          # absolute offset in the module buffer
    declared: int        # the u16 length prefix, inclusive of itself
    stream: bytes        # opcode bytes, excluding the length prefix and the fe/fd-fe terminator
    text: str | None = None   # verbatim source line, for uncompiled macro-substitution statements
    known: bool = True        # False when the statement shape is not understood
    raw_text: bytes | None = None
    # ^ verbatim SOURCE BYTES with all delimiters excluded (the 0a newline, resp. the
    #   f9 05 <u16> block-opener trailer). The byte-faithful representation: .text is a
    #   latin-1-carried VIEW of exactly these bytes, kept for display and back-compat.
    jump_rel: int | None = None
    # ^ framed verbatim block opener only (lead 01, or b4 since the round-30
    #   carrier, + f9 05 trailer): the trailer's u16, anchored to the post-prologue
    #   code base like every compiled frame target. None for plain lines.
    refusal: str | None = None
    # ^ why a FoxPro 2.x statement could not be renumbered (foxlift/fox2x.py); it does not lift.


@dataclass
class Section:
    """One code section: a method body, a procedure, or the program's main section.

    Sections are kept distinct — never flattened into one statement list — because method
    ownership, symbol scope and branch domains all live at this level. Empty sections are real:
    a valid empty method compiles to just a prologue and terminator (fc 03 00 03 00 observed),
    and they matter for method alignment downstream.
    """
    offset: int          # prologue start
    declared: int        # the prologue length value; counts the marker byte onward
    framing: str         # "u16" or "u32"
    statements: list[Statement] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)   # table following this section, if parsed
    symbols_parsed: bool = False
    codec: str | None = None   # table code-page for symbol names AND string payloads (I6/I11)
    preserve_raw: bool = False # r325-bytepreserve: decode undecodable bytes via surrogateescape
    decimal_literals: bool = False  # the source language has no 0x literals (FoxPro 2.x)
    compiler: int | None = None     # the module magic's fourth byte; None outside a VFP module
    older_menus: bool = False       # a `20` module that numbers its system menus the older way

    @property
    def end(self) -> int:
        """Offset of the section's 03 00 terminator (start of it, not past it).

        For a u16 field this equals offset+declared because the field's own 2 bytes cancel
        the terminator's 2 in the N arithmetic; the u32 field does not cancel, hence +2.
        """
        extra = 2 if self.framing == "u32" else 0
        return self.offset + self.declared + extra

    @property
    def is_empty(self) -> bool:
        return not self.statements

    @property
    def all_unknown(self) -> bool:
        return bool(self.statements) and all(not s.known for s in self.statements)


@dataclass
class HitClassification:
    """The outcome of trying to read one raw magic occurrence as a module."""
    offset: int
    magic: bytes
    status: str          # "parsed" | "empty" | "rejected"
    reason: str
    module: "Module | None" = None


@dataclass
class ClassIdentity:
    """DEFINE CLASS name / AS base / OLEPUBLIC from the post-section directory.

    r43-fxphdr: these identities are not in the FORMAT.md §2 front header.
    After the last section terminator and its 55-table (count may be 0):
        <u16 nlen> <name> <u16 blen> <base> <u16 unk0> <u16 unk1> <u16 ole>
    ``ole`` is 1 for OLEPUBLIC, 0 otherwise. Name and base keep stored case.
    ``methods`` is the name list riding ahead of the class-init section
    (``<u16 nlen> <name> <u32> <u32>``, last u32 overlaps the next marker).
    Names may be ``object.event`` (ADD OBJECT methods). ``method_vis`` is
    parallel: empty for public (0xa2), ``PROTECTED`` (0xa3), ``HIDDEN`` (0x9e).
    The 0xa2/0xa3/0x9e INT32 is a 1-based index into that name list.
    """
    name: str
    as_base: str
    olepublic: bool
    methods: list[str] = field(default_factory=list)
    method_vis: list[str] = field(default_factory=list)
    of_lib: str = ""


def _base_and_lib(raw: bytes, *, codec: str | None = None,
                  preserve_raw: bool = False) -> tuple[str, str] | None:
    """Parse `<base>` or `<base>:<lib>` from a class-directory record (r323/r326/r327).

    VFP9 SP2 stores `DEFINE CLASS c AS b OF <lib>` as `b:<lib>` in the
    post-section class directory up to `blen == 254` bytes (oracle
    round326_cells c01-c19, round327_cells l01-l09). Returns `(base, of_lib)` or None.
    """
    if len(raw) > 254:
        return None
    if b":" not in raw:
        base = _ident_bytes(raw, codec=codec, preserve_raw=preserve_raw)
        return (base, "") if base is not None else None
    base_b, lib_b = raw.split(b":", 1)
    base = _ident_bytes(base_b, codec=codec, preserve_raw=preserve_raw)
    if base is None or not (1 <= len(lib_b) <= 252):
        return None
    if any(b < 0x20 or b == 0x7F for b in lib_b):
        return None
    return base, _codepage.decode_source_bytes(
        lib_b, codec, preserve_raw=preserve_raw)


def _u16le(buf: bytes, i: int) -> int:
    return int.from_bytes(buf[i:i + 2], "little")


# Class-init method-index leads (docs/FORMAT.md §2): public / PROTECTED / HIDDEN.
_METHOD_INDEX_LEADS = (0xA2, 0xA3, 0x9E)


_DBCS_CODECS = frozenset({
    "gbk", "cp936", "big5", "cp950", "cp932", "shift_jis", "cp949", "euc_kr",
})


def _ident_bytes(raw: bytes, *, dotted: bool = False,
                 codec: str | None = None,
                 preserve_raw: bool = False) -> str | None:
    """Stored identifier decoded through ``codec`` (or latin-1 when None).
    ASCII letter/_ or a high/DBCS lead may start a name; digits follow.
    ``dotted`` reads a procedure or method directory: it allows ``object.event``
    (ADD OBJECT methods) and a leading digit (VFP9 compiles ``PROCEDURE 3dbox``). DBCS trail bytes in 0x40..0x7E (e.g. GBK 0x81 0x40) are
    accepted only as the second byte of a valid DBCS character pair."""
    if not raw:
        return None
    dbcs_codec = codec if (codec and codec.lower() in _DBCS_CODECS) else "gbk"
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b >= 0x80:
            if (b >= 0x81 and i + 1 < n and 0x40 <= raw[i + 1] <= 0x7E):
                try:
                    raw[i:i + 2].decode(dbcs_codec)
                except UnicodeDecodeError:
                    return None
                i += 2
                continue
            i += 1
            continue
        if i == 0:
            if not (65 <= b <= 90 or 97 <= b <= 122 or b == 95
                    or (dotted and 48 <= b <= 57)):
                return None
        else:
            if not (65 <= b <= 90 or 97 <= b <= 122 or 48 <= b <= 57
                    or b == 95 or (dotted and b == 46)):
                return None
        i += 1
    return _codepage.decode_source_bytes(raw, codec, preserve_raw=preserve_raw)


def _skip_symbol_table(buf: bytes, pos: int, end: int) -> int:
    """Advance past a 55-table, including the count-0 form the section reader rejects."""
    if pos + 3 > end or buf[pos] != 0x55:
        return pos
    count = _u16le(buf, pos + 1)
    cur = pos + 3
    for _ in range(count):
        if cur + 2 > end:
            return pos
        nlen = _u16le(buf, cur)
        cur += 2 + nlen
        if cur > end:
            return pos
    return cur


def _method_names(buf: bytes, start: int, stop: int, *,
                  codec: str | None = None,
                  preserve_raw: bool = False) -> list[str]:
    pos = _skip_symbol_table(buf, start, stop)
    names: list[str] = []
    while pos + 3 <= stop:
        nlen = _u16le(buf, pos)
        if not (1 <= nlen <= 128) or pos + 2 + nlen > stop:
            break
        ident = _ident_bytes(buf[pos + 2:pos + 2 + nlen], dotted=True,
                             codec=codec, preserve_raw=preserve_raw)
        if ident is None:
            break
        names.append(ident)
        pos += 2 + nlen
        pos = min(pos + 8, stop)
    return names


def _class_init_window(secs: list, nclass: int, footer: bool) -> list:
    """The class-init sections, one per class, in class order.

    r57-classinit: every DEFINE CLASS spends exactly one class-init section and
    they are the LAST ``nclass`` sections of the module, counting EMPTY ones. A
    class with no methods and no PEM assignments has nothing to put in its
    class-init, so that section is empty — it is still spent and still sits in
    class order. Taking the last ``nclass`` NON-EMPTY sections instead slides
    the window one section earlier for each empty class-init, into the member
    bodies.

    ``footer`` says the class directory was reachable only BEFORE the last
    section, which is exactly what makes that section the FXP footer phantom
    r46-classinit named rather than a class-init.
    """
    tail = secs[:-1] if (footer and secs) else secs
    return tail[-nclass:] if len(tail) >= nclass else []


def _class_records(buf: bytes, off: int, end: int, *,
                   codec: str | None = None, preserve_raw: bool = False):
    """(module, class records, class-init sections) or (None, [], [])."""
    if fox2x.is_module(buf, off):       # FoxPro 2.x has no DEFINE CLASS
        return None, [], []
    try:
        mod = parse(buf, off)
    except ValueError:
        return None, [], []
    if not mod.sections:
        return None, [], []

    def _read_recs(anchor) -> list:
        pos = _skip_symbol_table(buf, anchor.end + 2, end)
        out: list[ClassIdentity] = []
        while pos + 6 <= end:
            nlen = _u16le(buf, pos)
            if not (1 <= nlen <= 128) or pos + 2 + nlen + 2 > end:
                break
            name = _ident_bytes(buf[pos + 2:pos + 2 + nlen],
                                codec=codec, preserve_raw=preserve_raw)
            if name is None:
                break
            j = pos + 2 + nlen
            blen = _u16le(buf, j)
            # r327-classofbounds: VFP9 SP2 caps `<base>:<lib>` at 254 bytes.
            if not (1 <= blen <= 254) or j + 2 + blen + 6 > end:
                break
            parsed_base = _base_and_lib(
                buf[j + 2:j + 2 + blen], codec=codec, preserve_raw=preserve_raw)
            if parsed_base is None:
                break
            base, of_lib = parsed_base
            k = j + 2 + blen
            ole = _u16le(buf, k + 4)
            out.append(ClassIdentity(name=name, as_base=base,
                                     olepublic=ole == 1, of_lib=of_lib))
            pos = k + 6
        return out

    recs = _read_recs(mod.sections[-1])
    nonempty = [s for s in mod.sections if not s.is_empty]
    # r46-classinit: a phantom empty section can parse out of the FXP
    # footer after the class directory. If the last section is empty and
    # yielded no records, retry at the last nonempty section (class-init).
    # A real empty class section still has the directory after it — the
    # first try succeeds (mixed top-level + empty class).
    footer = False
    if not recs and mod.sections[-1].is_empty and nonempty:
        recs = _read_recs(nonempty[-1])
        footer = bool(recs)
    if not recs:
        return mod, [], []
    inits = _class_init_window(mod.sections, len(recs), footer)
    if not inits:
        inits = nonempty[-len(recs):] if nonempty else []
    return mod, recs, inits


def class_init_offsets(buf: bytes, off: int = 0,
                       end: int | None = None, *,
                       codec: str | None = None,
                       preserve_raw: bool = False) -> list[int]:
    """Offsets of the class-init sections, one per class, in class order."""
    if end is None:
        end = len(buf)
    _mod, _recs, inits = _class_records(
        buf, off, end, codec=codec, preserve_raw=preserve_raw)
    return [s.offset for s in inits]


def class_identities(buf: bytes, off: int = 0,
                     end: int | None = None, *,
                     codec: str | None = None,
                     preserve_raw: bool = False) -> list[ClassIdentity]:
    """Read DEFINE CLASS identities from the post-section directory. No VM."""
    if end is None:
        end = len(buf)
    mod, recs, inits = _class_records(
        buf, off, end, codec=codec, preserve_raw=preserve_raw)
    if not recs:
        return []
    # Method names sit in one directory immediately before the first
    # class-init section. Each 0xa2/0xa3/0x9e INT32 is a 1-based index
    # into that list (public / PROTECTED / HIDDEN). Names not referenced
    # by any index are leftover module-level procedures, not class members.
    secs = mod.sections
    if inits:
        first_init = inits[0]
        layout = _declared_layout(buf, off, end)
        names: list[str] = []
        if layout is not None and layout.method_dir is not None:
            names = _method_names(buf, layout.method_dir[0], first_init.offset,
                                  codec=codec, preserve_raw=preserve_raw)
        if not names:
            prev = None
            for s in secs:
                if s is first_init:
                    break
                prev = s
            if prev is not None:
                names = _method_names(buf, prev.end + 2, first_init.offset,
                                      codec=codec, preserve_raw=preserve_raw)
        if names or (layout is not None and layout.method_dir is not None) or len(secs) > len(inits):
            for rec, sec in zip(recs, inits):
                rec.methods = []
                rec.method_vis = []
                for st in sec.statements:
                    if not st.stream or st.stream[0] not in _METHOD_INDEX_LEADS:
                        continue
                    if len(st.stream) < 7:
                        continue
                    idx = int.from_bytes(st.stream[3:7], "little")
                    if 1 <= idx <= len(names):
                        rec.methods.append(names[idx - 1])
                    else:
                        rec.methods.append("_m%d" % idx)
                    rec.method_vis.append(
                        {0xA3: "PROTECTED", 0x9E: "HIDDEN"}.get(
                            st.stream[0], ""))
    return recs


def _classless_directory(buf: bytes, off: int, *, codec: str | None,
                         preserve_raw: bool) -> list[tuple[str, int]]:
    """(name, offset from the program header) of an fe f2 ff 1b module's procedures.

    Entries are ``<u16 nlen> <name> <u32 offset> <u16 0>``, counted by the header.
    """
    layout = _declared_layout(buf, off, len(buf))
    if layout is None or layout.proc_dir is None:
        return []
    base = layout.first.offset + 1 - FIRST_SECTION_FIELD
    (count,), pos, out = struct.unpack_from("<H", buf, base), layout.proc_dir, []
    for _ in range(count):
        nlen = _u16le(buf, pos)
        out.append((_codepage.decode_source_bytes(buf[pos + 2:pos + 2 + nlen], codec,
                                                  preserve_raw=preserve_raw),
                    struct.unpack_from("<I", buf, pos + 2 + nlen)[0]))
        pos += 2 + nlen + 6
    return out


def member_directory(buf: bytes, off: int = 0, *,
                     codec: str | None = None,
                     preserve_raw: bool = False) -> list[tuple[str, int]]:
    """(name, stored section offset) of a class file's procedures and methods, else []."""
    layout = _declared_layout(buf, off, len(buf))
    if layout is None or layout.method_dir is None:
        return []
    pos, stop = layout.method_dir
    out = []
    while pos < stop:
        name = buf[pos + 2:pos + 2 + _u16le(buf, pos)]
        pos += 2 + len(name)
        out.append((_codepage.decode_source_bytes(name, codec, preserve_raw=preserve_raw),
                    struct.unpack_from("<I", buf, pos)[0]))
        pos += 8
    return out


def procedure_names(buf: bytes, off: int = 0,
                    end: int | None = None, *,
                    codec: str | None = None,
                    preserve_raw: bool = False) -> list[str]:
    """Procedure names after the last 55-table of a non-class module.

    r43 G3: generated menus compile an unnamed main section plus
    ``<u16 nlen> <name> <u32> <u16 0> <u16 0xffff>`` records. Class
    files use :func:`class_identities` instead (their next record is
    AS-base, not a 0xffff trailer). Names may be ``object.event``
    (COMPILE FORM METHODS of a commandgroup; a PRG
    ``PROCEDURE cdSave.Click`` is rejected — r44-stmtcount).
    """
    if end is None:
        end = len(buf)
    if fox2x.is_module(buf, off):
        return [n for n, _ in fox2x.procedure_directory(
            buf, off, codec=codec, preserve_raw=preserve_raw)]
    if buf[off:off + 4] == MAGIC_CLASSLESS_DIR:
        return [n for n, _ in _classless_directory(
            buf, off, codec=codec, preserve_raw=preserve_raw)]
    if class_identities(buf, off, end, codec=codec, preserve_raw=preserve_raw):
        return []
    try:
        mod = parse(buf, off)
    except ValueError:
        return []
    if not mod.sections:
        return []
    layout = _declared_layout(buf, off, end)
    if layout is not None and layout.proc_dir is not None:
        pos = layout.proc_dir
    else:
        pos = _skip_symbol_table(buf, mod.sections[-1].end + 2, end)
    names: list[str] = []
    while pos + 10 <= end:
        nlen = _u16le(buf, pos)
        if not (1 <= nlen <= 128) or pos + 2 + nlen + 8 > end:
            break
        ident = _ident_bytes(buf[pos + 2:pos + 2 + nlen], dotted=True,
                             codec=codec, preserve_raw=preserve_raw)
        if ident is None:
            break
        trailer = buf[pos + 2 + nlen:pos + 2 + nlen + 8]
        if trailer[6:8] != b"\xff\xff":
            break
        names.append(ident)
        pos += 2 + nlen + 8
    return names


def procedure_directory(buf: bytes, off: int = 0,
                        end: int | None = None, *,
                        codec: str | None = None,
                        preserve_raw: bool = False) -> list[tuple[str, int]]:
    """(name, section offset - PROLOGUE_BASE) — the module's own name binding.

    The directory is the r43-G3 ``<u16 nlen> <name> <u32 offset> <u16 0>
    <u16 0xffff>`` run, and its u32 is the section's own offset minus the module
    prologue, so a name BINDS to one section rather than pairing by position.

    It sits after a section's symbol table, and WHICH section depends on the
    module. r48-nonames read it after the last NON-EMPTY section, which is where
    a form record whose OBJCODE ends on an empty footer carries it (exact on
    both its carriers, 12/12 and 9/9 entries). r57-procdir measured the other
    anchor on authored programs: a module whose LAST member has an empty body
    carries the directory after that empty section, where the non-empty anchor
    lands short and reports nothing — which is how 14 declared members in four
    corpus-2 records came to leave no trace at all. Both anchors are tried and
    the first whose every entry binds wins; they coincide whenever the last
    member has a body.
    """
    if end is None:
        end = len(buf)
    if fox2x.is_module(buf, off):
        return [(n, o - PROLOGUE_BASE) for n, o in fox2x.procedure_directory(
            buf, off, codec=codec, preserve_raw=preserve_raw)]
    if buf[off:off + 4] == MAGIC_CLASSLESS_DIR:
        return _classless_directory(buf, off, codec=codec, preserve_raw=preserve_raw)
    if class_identities(buf, off, end, codec=codec, preserve_raw=preserve_raw):
        return []
    try:
        mod = parse(buf, off)
    except ValueError:
        return []
    if not mod.sections:
        return []
    nonempty = [s for s in mod.sections if not s.is_empty]
    offsets = {s.offset for s in mod.sections}
    layout = _declared_layout(buf, off, end)
    first = layout.first if layout is not None else None
    dir_base = (first.offset - FIRST_SECTION_FIELD) if first is not None else PROLOGUE_BASE
    starts: list[int] = []
    if layout is not None and layout.proc_dir is not None:
        starts.append(layout.proc_dir)
    anchors = [mod.sections[-1]]
    if nonempty and nonempty[-1] is not mod.sections[-1]:
        anchors.append(nonempty[-1])
    for anchor in anchors:
        starts.append(_skip_symbol_table(buf, anchor.end + 2, end))
    for pos in starts:
        out: list[tuple[str, int]] = []
        while pos + 10 <= end:
            nlen = _u16le(buf, pos)
            if not (1 <= nlen <= 128) or pos + 2 + nlen + 8 > end:
                break
            ident = _ident_bytes(buf[pos + 2:pos + 2 + nlen], dotted=True,
                                 codec=codec, preserve_raw=preserve_raw)
            if ident is None:
                break
            trailer = buf[pos + 2 + nlen:pos + 2 + nlen + 8]
            if trailer[6:8] != b"\xff\xff":
                break
            out.append((ident, int.from_bytes(trailer[0:4], "little")))
            pos += 2 + nlen + 8
        # Without the offset binding these are bytes that merely look like a
        # directory; an unbound name is worse than no name.
        if out and all(o + dir_base in offsets for _, o in out):
            delta = dir_base - PROLOGUE_BASE
            return [(n, o + delta) for n, o in out] if delta else out
    return []


@dataclass
class Module:
    data: bytes
    offset: int
    magic: bytes = MAGIC_VFP9
    extent: int = 0            # byte after the last byte belonging to this module's search span
    sections: list[Section] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)   # union of all parsed section tables
    symbols_parsed: bool = False

    # --- backwards-compatible views over the nested structure ---------------------------------
    @property
    def code_start(self) -> int:
        """Offset of the first code-section prologue, or -1 when none was found."""
        return self.sections[0].offset if self.sections else -1

    @property
    def statements(self) -> list[Statement]:
        return [s for sec in self.sections for s in sec.statements]

    @property
    def recognised(self) -> int:
        """Statements whose shape is understood (macro-text statements included)."""
        return sum(1 for s in self.statements if s.known)

    @property
    def opcodes(self) -> list[int]:
        """LEAD LIST ONLY — operand bytes are still counted here because no harvested operand
        schema exists yet in this reader, so entries like lit_int_big = 0x2c (the low byte of
        300) are known misattributions. Never cite this as an opcode reference; the harvested
        schema table under probes/ is the authority."""
        out, stream = [], bytes(
            b for s in self.statements if s.text is None and s.known for b in s.stream
        )
        i = 0
        while i < len(stream):
            if stream[i] == ESCAPE and i + 1 < len(stream):
                out.append(0xEA00 | stream[i + 1])
                i += 2
            else:
                out.append(stream[i])
                i += 1
        return out


def is_module(buf: bytes, off: int = 0) -> bool:
    """True when an accepted magic variant sits at off."""
    return buf[off:off + 4] in ACCEPTED_MAGICS


def find_modules(buf: bytes) -> list[int]:
    """Offsets of every accepted-magic occurrence.

    These are HITS, not proven modules — an embedded DBF header inside an .exe can begin with
    the magic bytes (one held-out estate .exe does at offset 0x38cc). Classify them with classify_hits()
    instead of treating every hit as readable code. A FoxPro 2.x program is only ever a whole
    file, so its magics count at the start of the buffer and nowhere else.
    """
    if fox2x.is_module(buf):
        return [0]
    out, pos = [], 0
    while (pos := _find_any_magic(buf, pos)) != -1:
        out.append(pos)
        pos += 4
    return out


def _find_any_magic(buf: bytes, pos: int) -> int:
    best = -1
    for magic in ACCEPTED_MAGICS:
        hit = buf.find(magic, pos)
        if hit != -1 and (best == -1 or hit < best):
            best = hit
    return best


def _next_magic(buf: bytes, pos: int) -> int:
    """First accepted-magic occurrence at or after pos, or len(buf)."""
    hit = _find_any_magic(buf, pos)
    return len(buf) if hit == -1 else hit


def classify_hits(buf: bytes) -> list[HitClassification]:
    """Classify every raw magic hit: parsed (code sections recovered), empty (valid module
    whose sections are all empty frames) or rejected (no section validates anywhere in the
    hit's span — embedded data that merely begins with the magic bytes). Every hit gets an
    explicit verdict; none disappear into exceptions."""
    out: list[HitClassification] = []
    for off in find_modules(buf):
        try:
            mod = parse(buf, off)
        except ValueError as why:                    # a FoxPro 2.x header that does not agree
            out.append(HitClassification(off, buf[off:off + 4], "rejected", str(why)))
            continue
        if any(not s.is_empty for s in mod.sections):
            out.append(HitClassification(off, mod.magic, "parsed",
                                         f"{len(mod.sections)} section(s)", mod))
        elif mod.sections:
            out.append(HitClassification(off, mod.magic, "empty",
                                         f"{len(mod.sections)} empty section(s)", mod))
        else:
            out.append(HitClassification(off, mod.magic, "rejected",
                                         "no section validates in span"))
    return out


def _try_read_section(buf: bytes, fc: int, wide: bool,
                      ) -> tuple["Section | None", str | None]:
    """Read the section whose prologue sits at fc. Returns (section, None) on success or
    (None, reason) when it does not validate exactly.

    Validation is all-or-nothing: the declared span must be terminated by 03 00 and its
    statements must tile it with no bytes left over. A wrong candidate offset almost always
    fails this, which is what makes search viable without a mapped header. Two extra rules
    prune garbage, both earned from real failures: a candidate whose statements are ALL
    unknown-shaped is rejected (metadata that tiles by coincidence must not pass as code —
    frxbuilder2.vcx panelmultirotate had such a case), while a genuinely EMPTY section
    (prologue + terminator, zero statements) stays valid.
    """
    plen = PROLOGUE_U32 if wide else PROLOGUE_U16
    fmt = "<I" if wide else "<H"
    if fc + plen > len(buf):
        return None, "prologue past end"
    (declared,) = struct.unpack_from(fmt, buf, fc + 1)
    # N = marker + statements + terminator. Statements begin after the full prologue and must
    # tile exactly up to the terminator.
    if declared < 3:
        return None, "declared length < 3"
    stmts_stop = fc + plen + (declared - 3)
    if stmts_stop + 2 > len(buf):
        return None, "span past end of buffer"
    if buf[stmts_stop:stmts_stop + 2] != SECTION_TERMINATOR:
        return None, "no 03 00 at computed terminator"
    end = stmts_stop

    stmts, pos = [], fc + plen
    while pos < end:
        if pos + 2 > end:
            return None, "truncated length prefix"
        (slen,) = struct.unpack_from("<H", buf, pos)
        if not (MIN_STMT <= slen <= 0xFFFF):
            return None, f"statement length {slen} out of range"
        if pos + slen > end:
            return None, "statement overruns section span"
        body = buf[pos + 2: pos + slen]
        line_end = body.find(bytes([TEXT_END])) if body[:1] in (b"\x01", b"\xb4") else -1
        if 0 < line_end < len(body) - 1 and len(body) - 1 - line_end in (
                FRAME_JUMP_LEN, FRAME_JUMP_LEN + 1):
            # a line that opens a block it never closes (`If you want ...`): the line, its
            # 0a, and a jump slot that holds whatever the memory held
            raw = body[1:line_end]
            stmts.append(Statement(offset=pos, declared=slen, stream=body[:line_end + 1],
                                   text=raw.decode("latin1"), raw_text=raw))
        elif body[:1] in [bytes([m]) for m in TEXT_MARKERS] \
                and body.endswith(bytes([TEXT_END])):
            # plain verbatim line: marker + source bytes + 0a
            raw = body[1:-1]
            stmts.append(Statement(offset=pos, declared=slen, stream=body,
                                   text=raw.decode("latin1"), raw_text=raw))
        elif body[:1] in [bytes([m]) for m in TEXT_MARKERS] \
                and len(body) >= FRAMED_MIN_BODY + 2 \
                and body[-1] == END_STMT \
                and body[-7:-5] == LONG_FRAME_JUMP:
            # the same opener in a section that stores its jumps as `e9 00 <u32>`
            raw = body[1:-7]
            stmts.append(Statement(offset=pos, declared=slen, stream=body,
                                   text=raw.decode("latin1"), raw_text=raw,
                                   jump_rel=int.from_bytes(body[-5:-1], "little")))
        elif body[:1] in [bytes([m]) for m in TEXT_MARKERS] \
                and len(body) >= FRAMED_MIN_BODY \
                and body[-1] == END_STMT \
                and body[-5:-3] == FRAME_JUMP:
            # framed verbatim block opener (lead 01 measured n=35; b4 corpus-carried
            # round-30): marker + line + f9 05 <u16> + fe. The plain envelope is
            # checked FIRST, so a line ending in its own 0a can never be mistaken
            # for a trailer. Anything marker-led that matches NEITHER measured
            # shape falls through to the unknown-shape branch below and costs
            # one Unsupported statement downstream — malformed input is rejected,
            # never crashed on and never guessed into a shape it does not have.
            raw = body[1:-5]
            stmts.append(Statement(offset=pos, declared=slen, stream=body,
                                   text=raw.decode("latin1"), raw_text=raw,
                                   jump_rel=int.from_bytes(body[-3:-1], "little")))
        elif body.endswith(bytes([END_STMT])):
            stream = body[:-1]
            if stream.endswith(bytes([END_EXPR])) and not _ends_inside_operand(stream):
                stream = stream[:-1]
            stmts.append(Statement(offset=pos, declared=slen, stream=stream))
        else:
            # Unrecognised shape. The length prefix is still trustworthy, so skip exactly one
            # statement and resynchronise — an unknown construct costs one statement, never
            # the module. Whether the SECTION survives is decided by the all-unknown rule.
            stmts.append(Statement(offset=pos, declared=slen, stream=body, known=False))
        pos += slen

    if pos != end:
        return None, "statements do not tile the span"
    section = Section(offset=fc, declared=declared, framing="u32" if wide else "u16",
                      statements=stmts)
    if section.all_unknown:
        return None, "all statements unknown-shaped"
    return section, None


def _symbol_table_span(buf: bytes, tail: int, end: int) -> int | None:
    """Byte length L of the clean strict symbol table at tail, else None.

    Used only by :func:`sections` to know how far the window of the previously
    accepted section's table reaches. FORMAT.md §7: one table follows each
    section terminator, so a *code section* starting inside that table
    contradicts the measured layout.
    """
    names, ok = parse_symbol_table(buf, tail, end)
    if not ok:
        return None
    cur = tail + 3
    for _ in range(len(names)):
        (nlen,) = struct.unpack_from("<H", buf, cur)
        cur += 2 + nlen
    return cur - tail


def _symbol_table_heads(buf: bytes, tail: int, end: int) -> frozenset:
    """Offsets of every entry's ``<u16 nlen>`` in the clean strict table at tail.

    r317-entryhead: used only by :func:`sections`. A candidate whose prologue
    sits on an entry's own length field reads the length's low byte as its
    marker and ``00`` plus the name's first letter as its u16 length, so it
    declares ``letter * 256`` bytes, and the name's second and third letters
    are its first statement's length. Authored class programs that put that
    span's end on the next method's terminator and its first statement's end
    on one of that method's statement boundaries (oracle round317_frame_cells
    f_a, f_l, f_q) validate there and swallow the method; one plain statement
    more or fewer, or a pad one byte longer, and nothing validates. No scored
    module of either corpus has a section there (round317_frame.json).
    """
    names, ok = parse_symbol_table(buf, tail, end)
    if not ok:
        return frozenset()
    heads, cur = [], tail + 3
    for _ in range(len(names)):
        heads.append(cur)
        (nlen,) = struct.unpack_from("<H", buf, cur)
        cur += 2 + nlen
    return frozenset(heads)


def _prologue_is_ascii_carve(buf: bytes, pos: int, framing: str) -> bool:
    """True when the candidate's LENGTH FIELD reads as name LETTERS, not binary.

    A genuine prologue is a marker byte plus a little-endian length field;
    its high byte is printable only for declared lengths >= 8224, and a
    length field made entirely of printable ASCII (0x21..0x7E) is exactly
    what a length carved out of an uppercase symbol name looks like
    ('F'|'PS' in CVFPSPROTOCOL, 'T'|'VI' in _SETVISIBLE — the two measured
    Round-35 false anchors).

    The MARKER byte in front of it takes two measured values and both mean the
    same thing. Round 35's anchors sit in the middle of a name, so the marker is
    the previous letter and is printable too. r61-carve measured the other end:
    a table entry is ``<u16 nlen> <name bytes>`` (§7) and every stored name is
    shorter than 256 bytes, so the length's HIGH byte is zero — an anchor one
    position further left reads ``00 <c1> <c2>``, a NUL marker with the name's
    first two characters as its length field. Uppercase characters put that
    length between 16,705 and 24,415, so such a candidate declares a section
    8-24 KB long, validates wherever the arithmetic lands on a real 03 00
    (whose preceding fe closes the one swallowing statement), and hides every
    real section inside its span. Measured on authored programs that force the
    shape and on five corpus-2 records, whose own procedure directories name 82
    sections the walk did not produce because of it.
    """
    plen = PROLOGUE_U32 if framing == "u32" else PROLOGUE_U16
    chunk = buf[pos:pos + plen]
    if len(chunk) < plen:
        return False
    if not all(0x21 <= b <= 0x7E for b in chunk[1:]):
        return False
    return chunk[0] == 0 or 0x21 <= chunk[0] <= 0x7E


# r313-firstsection: the module header says where the first section starts.
# Its inner part begins at B — module + 41 in a standalone module (an .fxp, an
# OBJCODE memo, system.app), module + 4 in a program restored from a built EXE
# or APP (round 307): u16 B counts directory entries, u16 B+2 classes, and
# u32 B+4 is the offset from B of the first section's prologue. The field reads
# 37 in every module measured, whatever the code size: 194,689 scored modules
# of both corpora, round 313's authored cells (u16 and u32 framing), round
# 307's 9 EXE/APP builds; the section there validates in every one. The byte
# at B+36 that a u16 reading takes as the first section's marker is the
# header's last byte (0xfc in most stored records, 0x85 from the oracle guest);
# a u32 prologue is 00 00 <u32 N>, so its reading's marker sits at B+38.
FIRST_SECTION_FIELD = 37
_HEADER_BASES = (4, 41)


@dataclass(frozen=True)
class _DeclaredLayout:
    """Header-declared code boundaries for one module (r313-firstsection + directory/debug bounds)."""
    first: Section
    code_limit: int                   # exclusive end of all code sections (class/proc dir or debug map)
    method_dir: tuple[int, int] | None = None  # [lo, hi) method directory between methods and class-inits
    proc_dir: int | None = None                # validated start of non-class procedure directory


def _walk_declared_proc_dir(buf: bytes, start: int, stop: int, count: int,
                            dir_base: int, first_off: int,
                            class_count: int, classless: bool = False) -> int | None:
    """Validate ``count`` procedure/method-directory entries starting at ``start``; return end offset or None."""
    pos, trailer = start, 6 if classless else 8
    for _ in range(count):
        if pos + 2 + trailer > stop:
            return None
        nlen = _u16le(buf, pos)
        if not (1 <= nlen <= 128) or pos + 2 + nlen + trailer > stop:
            return None
        name_b = buf[pos + 2:pos + 2 + nlen]
        if any(b < 0x20 or b == 0x7F for b in name_b):
            return None
        rel, member = struct.unpack_from("<IH", buf, pos + 2 + nlen)
        cls = 0xFFFF if classless else _u16le(buf, pos + 2 + nlen + 6)
        if class_count:
            if not ((member == 0 and cls == 0xFFFF)
                    or (member == 1 and cls < class_count)):
                return None
        else:
            if member != 0 or cls != 0xFFFF:
                return None
        target = rel + dir_base
        if not (first_off <= target < start):
            return None
        pos += 2 + nlen + trailer
    return pos


def _walk_declared_class_dir(buf: bytes, start: int, stop: int, count: int,
                             dir_base: int, first_off: int) -> tuple[int | None, list[int]]:
    """Validate ``count`` class-directory entries starting at ``start``; return (end_pos, init_offsets)."""
    pos = start
    inits: list[int] = []
    for _ in range(count):
        if pos + 6 > stop:
            return None, []
        nlen = _u16le(buf, pos)
        if not (1 <= nlen <= 128) or pos + 2 + nlen + 2 > stop:
            return None, []
        name_b = buf[pos + 2:pos + 2 + nlen]
        if any(b < 0x20 or b == 0x7F for b in name_b):
            return None, []
        j = pos + 2 + nlen
        blen = _u16le(buf, j)
        if not (1 <= blen <= 254) or j + 2 + blen + 6 > stop:
            return None, []
        base_b = buf[j + 2:j + 2 + blen]
        if any(b < 0x20 or b == 0x7F for b in base_b):
            return None, []
        init_rel, ole = struct.unpack_from("<IH", buf, j + 2 + blen)
        if ole not in (0, 1):
            return None, []
        init_off = init_rel + dir_base
        if not (first_off <= init_off < start):
            return None, []
        inits.append(init_off)
        pos = j + 2 + blen + 6
    return pos, inits


def _declared_layout(buf: bytes, off: int, end: int) -> "_DeclaredLayout | None":
    """Read the module header's first section and validated directory/debug code boundaries."""
    for rel_base in _HEADER_BASES:
        base = off + rel_base
        if base + FIRST_SECTION_FIELD > end:
            continue
        if struct.unpack_from("<I", buf, base + 4)[0] != FIRST_SECTION_FIELD:
            continue
        prologue = base + FIRST_SECTION_FIELD
        first, _ = _try_read_section(buf, prologue - 1, wide=False)
        if first is None:
            first, _ = _try_read_section(buf, prologue + 1, wide=True)
        if first is None or first.end + 2 > end:
            continue
        # A multi-member APP container has magic fe f2 ff 20 followed by entry_count > 1 at off + 5;
        # its first member's inner header at +41 bounds only member 0, never the whole APP buffer.
        if rel_base == 41 and off + 7 <= end and struct.unpack_from("<H", buf, off + 5)[0] != 1:
            return _DeclaredLayout(first=first, code_limit=end)

        dir_count, class_count = struct.unpack_from("<HH", buf, base)
        pd_rel, cd_rel, dt_rel, dbg_lines, lm_rel = struct.unpack_from("<IIIII", buf, base + 8)
        first_tail = first.end + 2
        dir_base = first.offset - FIRST_SECTION_FIELD
        code_limit = end
        method_dir: tuple[int, int] | None = None
        proc_dir: int | None = None

        if class_count and cd_rel and first_tail <= base + cd_rel <= end:
            cdir = base + cd_rel
            c_end, init_offs = _walk_declared_class_dir(
                buf, cdir, end, class_count, dir_base, first.offset)
            if c_end is not None:
                code_limit = cdir
                if dir_count and pd_rel and first_tail <= base + pd_rel < cdir:
                    pdir = base + pd_rel
                    p_end = _walk_declared_proc_dir(
                        buf, pdir, end, dir_count, dir_base, first.offset, class_count)
                    if p_end is not None and p_end - 1 <= init_offs[0]:
                        # Under u16 framing the last entry's final byte overlaps first_init's
                        # marker (p_end - 1 == init_offs[0]); under u32 framing p_end < init_offs[0].
                        method_dir = (pdir, p_end - 1)
        elif not class_count and dir_count and pd_rel and first_tail <= base + pd_rel <= end:
            pdir = base + pd_rel
            p_end = _walk_declared_proc_dir(
                buf, pdir, end, dir_count, dir_base, first.offset, 0,
                classless=buf[off:off + 4] == MAGIC_CLASSLESS_DIR)
            if p_end is not None:
                code_limit = pdir
                proc_dir = pdir
        elif not class_count and not dir_count and lm_rel and dt_rel:
            lmap, dtbl = base + lm_rel, base + dt_rel
            if first_tail <= lmap <= dtbl <= end and (dtbl - lmap) == 2 * dbg_lines:
                code_limit = lmap

        return _DeclaredLayout(first=first, code_limit=code_limit,
                               method_dir=method_dir, proc_dir=proc_dir)
    return None


def _declared_first_section(buf: bytes, off: int, end: int) -> "Section | None":
    """The first section where the module header puts it (r313-firstsection), else None."""
    layout = _declared_layout(buf, off, end)
    return layout.first if layout is not None else None


def sections(buf: bytes, off: int = 0, end: int | None = None,
             reject_trace: list | None = None) -> list[Section]:
    """Every code section in [off, end), found by validation rather than by signature.

    r313-firstsection: the section the module header declares first is read where
    the header puts it, and a candidate ahead of it whose span runs across it is
    not a section. Header bytes validate that way when the arithmetic lands on a
    real terminator and swallow the declared section: the guest's ``00 85 03`` at
    module + 76 (901 bytes to 977) and ``00 00 <u16 39>`` at + 37, u16 39 being a
    function of header bytes 0-38 alone (round 313 cells a01, b01).
    r314-nothingahead: no candidate ahead of the declared first section is a
    section, whether or not its span reaches it. The two that end before it are
    header fields: an empty u32 section at 9 is u32 9 and u32 13 read as one
    when u32 13 is 768 (round 61), and an empty u16 section at 40 is the entry
    and class counts at 41 when both are 3. Round 314's cells move each field
    with the code fixed (a name one character longer, an empty procedure or
    class more or less), and the section comes and goes with the field.

    Directory and debug bounds: when the module header declares validated
    procedure/method-directory, class-directory, or debug line-map offsets,
    candidates inside the method directory (e.g. class index 3 followed by a
    3-character method name forming ``00 03 00 03 00``) or at/after the
    post-code directory/debug boundary (e.g. adjacent debug table u32 values
    forming ``00 03 00 00 00 03 00``) are metadata, not code sections.

    ``reject_trace``: optional list collecting ``(candidate_offset, reason)`` for every
    candidate that failed validation. OPT-IN and off by default — the corpus sweeps parse
    tens of thousands of modules and per-candidate bookkeeping there would be pure memory
    cost; harnesses and tooling that need to account for LOST spans pass a list explicitly
    (see foxlift/resync.py). Nothing is ever silently swallowed where a trace is provided.

    Anchor plausibility (Round 37, from r35-container-analysis): a candidate that VALIDATES
    but sits strictly inside the previous accepted section's symbol-table window AND carries
    a name-carved LENGTH FIELD is rejected as an implausible anchor. Both clauses are forced
    by measurement — (i) by the §7 one-table-per-terminator alternation plus real anchors
    sitting systematically at T-1 (hence the open bound), which is why the window excludes
    T-1; (ii) because only letter-carved length fields are the observed pathology — under
    either measured marker, the name's previous letter (round 35) or the zero high byte of
    the name's own ``<u16 nlen>`` (r61-carve) — so every candidate whose length field is
    binary (including the '55 03 00 03 00' empty-frame/table-header ambiguity class) stays
    untouched. Earlier designs without clause (ii), or authenticating
    the window at T-1, reclassified 17 genuine corpus records — 19 counting the two artifact
    candidates themselves — and were discarded by the
    census gate; content thresholds were rejected outright — STATUS #3 documents that any
    plausibility cap silently discards valid methods (8,004-byte macro statements exist).
    Excluded candidates are reported through ``reject_trace``, never dropped silently.
    """
    end = len(buf) if end is None else end
    found, pos = [], off + 8
    excl_hi = -1          # exclusive upper bound of the active symbol-table window
    heads = frozenset()   # r317-entryhead: that table's entry length fields
    layout = _declared_layout(buf, off, end)
    first = layout.first if layout is not None else None
    code_limit = layout.code_limit if layout is not None else end
    method_dir = layout.method_dir if layout is not None else None
    scan_stop = (end - 4) if reject_trace is not None else min(end - 4, code_limit)
    while pos < scan_stop:
        if reject_trace is None and method_dir is not None and method_dir[0] <= pos < method_dir[1]:
            pos = method_dir[1]
            continue
        sec, reason16 = (first, None) if first is not None and pos == first.offset \
            else _try_read_section(buf, pos, wide=False)
        if sec is None and reject_trace is not None:
            reject_trace.append((pos, reason16))
        if sec is None:
            sec, reason32 = _try_read_section(buf, pos, wide=True)
            if sec is None and reject_trace is not None:
                reject_trace.append((pos, "u32: " + reason32))
        if sec is not None and sec.end + 2 <= end:
            if first is not None and pos < first.offset:
                # r313-firstsection, r314-nothingahead: it sits ahead of the section
                # the header declares first, so it is header bytes.
                if reject_trace is not None:
                    reject_trace.append(
                        (pos, "ahead of the first section the module header declares"))
                pos += 1
                continue
            if method_dir is not None and method_dir[0] <= pos < method_dir[1]:
                if reject_trace is not None:
                    reject_trace.append(
                        (pos, "inside the module header's method directory"))
                pos += 1
                continue
            if pos >= code_limit:
                if reject_trace is not None:
                    reject_trace.append(
                        (pos, "at or after the module header's directory or debug boundary"))
                pos += 1
                continue
            if pos < excl_hi and _prologue_is_ascii_carve(buf, pos, sec.framing):
                # THE DISCRIMINATOR: an ASCII-carved anchor inside the preceding
                # section's symbol table is not a plausible section start.
                if reject_trace is not None:
                    reject_trace.append(
                        (pos, "implausible anchor: printable prologue carved "
                              "inside previous section's symbol table"))
                pos += 1
                continue
            if pos < excl_hi and pos in heads:
                # r317-entryhead: a prologue on a table entry's own length field
                # is that entry read as a section, not a section start.
                if reject_trace is not None:
                    reject_trace.append(
                        (pos, "implausible anchor: a symbol-table entry's length "
                              "field inside previous section's symbol table"))
                pos += 1
                continue
            found.append(sec)
            pos = sec.end + 2
            span = _symbol_table_span(buf, pos, end)
            excl_hi = (pos + span - 1) if span is not None else -1
            heads = _symbol_table_heads(buf, pos, end) if span is not None \
                else frozenset()
            continue
        pos += 1
    return found


def parse_symbol_table(buf: bytes, pos: int, end: int,
                       codec: str | None = None, *,
                       preserve_raw: bool = False) -> tuple[list[str], bool]:
    """Try to read the symbol table documented in FORMAT.md §7 at pos:

        55 <u16 count> then count entries of <u16 len> <name bytes>

    Strictly: the marker must be 0x55, every entry must fit in [pos, end), lengths must be
    sane. Returns (names, True) only on a clean parse — anything else returns ([], False) and
    the caller treats symbols as unparsed rather than guessing. Confirmed against lans.scx;
    whether a table ALWAYS follows the last section is UNVERIFIED, so failure here is
    reported, never fatal.

    ``codec`` is the table code-page (``dbf.CODE_PAGE_MARKS.get(mark)``). None, an unmapped
    mark, or a codec that cannot decode a slot stays latin-1 — byte-preserving, the
    standalone .fxp default. Callers that have the table mark pass it; compare.py does not.
    """
    if pos + 3 > end or buf[pos] != 0x55:
        return [], False
    (count,) = struct.unpack_from("<H", buf, pos + 1)
    if count == 0 or count > 65535:
        return [], False
    names, cur = [], pos + 3
    for _ in range(count):
        if cur + 2 > end:
            return [], False
        (nlen,) = struct.unpack_from("<H", buf, cur)
        if not (1 <= nlen <= 4096) or cur + 2 + nlen > end:
            return [], False
        raw = buf[cur + 2:cur + 2 + nlen]
        names.append(_codepage.decode_source_bytes(
            raw, codec, preserve_raw=preserve_raw))
        cur += 2 + nlen
    return names, True


def parse(buf: bytes, off: int = 0,
          reject_trace: list | None = None,
          codec: str | None = None, *,
          preserve_raw: bool = False) -> Module:
    """Parse one module beginning at off. Raises ValueError if no accepted magic is there.

    The search span stops at the next accepted magic occurrence, so an embedded module's
    symbol table and strings can never bleed into the following one. A module may hold several
    code sections — a main body plus one per procedure — kept nested under Module.sections in
    file order. ``reject_trace`` is the opt-in candidate-rejection ledger documented on
    :func:`sections`. ``codec`` is forwarded to :func:`parse_symbol_table`; omit it for
    standalone .fxp (latin-1).
    """
    magic = buf[off:off + 4]
    if magic in fox2x.MAGICS:
        return fox2x.parse(buf, off, codec, preserve_raw=preserve_raw)
    if magic not in ACCEPTED_MAGICS:
        raise ValueError(f"no accepted module magic at 0x{off:x} "
                         f"(found {magic.hex(' ') if magic else '<eof>'})")

    nxt = _next_magic(buf, off + 4)
    secs = sections(buf, off, nxt, reject_trace=reject_trace)

    mod = Module(data=buf, offset=off, magic=magic, extent=nxt, sections=secs)
    # Context-matrix evidence (probes/context_matrix): multi-section modules carry ONE symbol
    # table after EACH section terminator, not only after the last one. Parse every table;
    # a section followed directly by another section simply has none.
    for sec in secs:
        tail = sec.end + 2
        names, ok = parse_symbol_table(buf, tail, nxt, codec=codec,
                                       preserve_raw=preserve_raw)
        if ok:
            sec.symbols, sec.symbols_parsed = names, True
            mod.symbols.extend(names)
            mod.symbols_parsed = True
        sec.codec = codec
        sec.preserve_raw = preserve_raw
        sec.compiler = magic[3]
    older = any(stores_older_menu_bar(sec) for sec in secs)
    for sec in secs:
        sec.older_menus = older
    return mod


def stores_older_menu_bar(sec) -> bool:
    """True when a DEFINE BAR or DEFINE POPUP stores an id only the older numbers explain."""
    return any(st.stream[:4] == b"\x73\x06\xfc\xec" and st.stream[5:6] == b"\xfd"
               and st.stream[4] in schemas.OLDER_MENU_PROOF
               or st.stream[:3] in (b"\x73\xc6\xec", b"\x3c\xc6\xec")
               and st.stream[3] in schemas.OLDER_POPUP_PROOF
               or st.stream[:4] == b"\x3c\xc6\xc0\xec" and st.stream[4] in schemas.OLDER_POPUP_PROOF
               or st.stream[:4] == b"\x73\x06\xfc\xf8" and st.stream[6:9] == b"\xfd\xc3\xec"
               and st.stream[9] in schemas.OLDER_POPUP_PROOF
               for st in sec.statements if st.stream)


# fox2x builds on the shapes above, and schemas may too, so they are bound once those exist.
from foxlift import fox2x, schemas  # noqa: E402
