# ABOUTME: Reader for the FoxPro 2.x compiled-program container (.fxp, .spx, .mpx, .qpx, .app).
# ABOUTME: Every boundary comes from the file's own header; names lose their uninitialised slot bytes.

import struct
from dataclasses import dataclass

from foxlift import codepage as _codepage
from foxlift import container

# docs/FORMAT.md §12. The fourth byte takes four measured values; the layout is the same in all
# of them and what the value encodes is UNVERIFIED.
MAGICS = tuple(b"\xfe\xf2\xff" + bytes([last]) for last in (0xFC, 0xFD, 0xFE, 0xFF))

FILE_HEADER = 42                  # the program header B starts here
ENTRY_SIZE = 17                   # <u8 type> <u32 start> <u32 end> <u32 0> <u32 name offset>
FIRST_SECTION = 30                # B -> first section, one constant in every module
SYMBOL_SLOT = 10                  # NUL-terminated unless the name fills it
PROCEDURE_NAME_SLOT = 11
PROCEDURE_ENTRY = PROCEDURE_NAME_SLOT + 4

PROGRAM_MEMBER = 0
INDEX_MEMBERS = (4, 5)            # .cdx files, stored on a 512-byte boundary behind zero bytes
FILE_MEMBERS = (2, 3, *INDEX_MEMBERS, 6, 7)    # table, memo, index, other file, .plb library
INDEX_ALIGNMENT = 512


@dataclass(frozen=True)
class Layout:
    base: int                     # B, the program header every program offset counts from
    first: int                    # first section's length field
    procedures: int               # start of the procedure directory (== line_map without one)
    procedure_count: int
    line_map: int                 # u16 per source line; the end of the program without one
    source_path: bytes            # empty without a line map
    module_name: bytes


@dataclass(frozen=True)
class Member:
    kind: int                     # PROGRAM_MEMBER or one of FILE_MEMBERS
    start: int
    end: int
    directory: int                # offsets into the name pool; directory 0 where none is stored
    name: int


def is_module(buf: bytes, off: int = 0) -> bool:
    return buf[off:off + 4] in MAGICS


def _c_string(buf: bytes, pos: int, end: int) -> bytes:
    stop = buf.find(b"\0", pos, end)
    if not 0 <= pos < end or stop == -1:
        raise ValueError("FoxPro 2.x header: a file name runs out of the name pool")
    return buf[pos:stop]


def _slot_name(slot: bytes) -> bytes:
    """A fixed name slot up to its NUL; the bytes behind it are uninitialised memory."""
    name = slot.split(b"\0", 1)[0]
    if not name:
        raise ValueError("FoxPro 2.x name slot is empty")
    return name


def members(buf: bytes) -> tuple[list[Member], int, int, int]:
    """(members in file order, index of the main program, name pool, member table).

    The members tile the bytes between the file header and the name pool; the only gaps are
    the zero bytes that align an index. Raises ValueError where that does not hold.
    """
    if not is_module(buf) or len(buf) < FILE_HEADER:
        raise ValueError("no FoxPro 2.x file header")
    count, main, table, pool, pool_size = struct.unpack_from("<HHIII", buf, 6)
    if (not FILE_HEADER < pool < table or table - pool != pool_size
            or table + count * ENTRY_SIZE != len(buf) or main >= count):
        raise ValueError("FoxPro 2.x header: member table does not close the file")
    out, at = [], FILE_HEADER
    for pos in range(table, len(buf), ENTRY_SIZE):
        member = Member(*struct.unpack_from("<BIIII", buf, pos))
        if member.kind != PROGRAM_MEMBER and member.kind not in FILE_MEMBERS:
            raise ValueError("FoxPro 2.x member %d has unmeasured type %d" % (len(out), member.kind))
        if member.kind in INDEX_MEMBERS and not any(buf[at:member.start]):
            at += -at % INDEX_ALIGNMENT
        if member.start != at or not at <= member.end <= pool:
            raise ValueError("FoxPro 2.x member %d does not follow the one before it" % len(out))
        _c_string(buf, pool + member.name, table)
        _c_string(buf, pool + member.directory, table)
        out.append(member)
        at = member.end
    if at != pool or out[main].kind != PROGRAM_MEMBER:
        raise ValueError("FoxPro 2.x header: the members do not fill the file")
    return out, main, pool, table


def program_file(buf: bytes, member: Member) -> bytes:
    """A program member as the single-program file it is when it stands alone.

    Its offsets count from its own start, except the source path, which is in the container's
    name pool; the pool therefore comes along whole.
    """
    _count, _main, table, pool, pool_size = struct.unpack_from("<HHIII", buf, 6)
    end = FILE_HEADER + member.end - member.start
    head = buf[:6] + struct.pack("<HHIII", 1, 0, end + pool_size, end, pool_size)
    return (head.ljust(FILE_HEADER, b"\0") + buf[member.start:member.end] + buf[pool:table]
            + struct.pack("<BIIII", PROGRAM_MEMBER, FILE_HEADER, end, member.directory,
                          member.name))


def layout(buf: bytes, off: int = 0) -> Layout:
    """Read and cross-check the header of the module at off. Raises ValueError."""
    if not is_module(buf, off):
        raise ValueError("no FoxPro 2.x module magic at 0x%x" % off)
    if off + FILE_HEADER + FIRST_SECTION > len(buf):
        raise ValueError("FoxPro 2.x header is truncated")
    count, _main, entries, pool = struct.unpack_from("<HHII", buf, off + 6)
    if count != 1:
        raise ValueError("FoxPro 2.x file with %d members: only single programs are read" % count)
    entry, pool = off + entries, off + pool
    if not off + FILE_HEADER < pool <= entry or entry + ENTRY_SIZE > len(buf):
        raise ValueError("FoxPro 2.x header: member table outside the file")
    _type, start, stop, _zero, name = struct.unpack_from("<BIIII", buf, entry)
    base = off + start
    if start != FILE_HEADER or off + stop != pool:
        raise ValueError("FoxPro 2.x header: member table does not bound the program")
    (procs, first, proc_dir, map_end, map_count, line_map, _stamp,
     source) = struct.unpack_from("<HIIIIIII", buf, base)
    if not (map_end or map_count or line_map):      # compiled without debugging information
        line_map = map_end = stop - start
        source = None
    lines = base + line_map
    directory = base + proc_dir if procs else lines
    if (first != FIRST_SECTION or bool(procs) != bool(proc_dir)
            or map_end - line_map != 2 * map_count or base + map_end > pool
            or not base + first < directory <= lines
            or lines - directory != procs * PROCEDURE_ENTRY):
        raise ValueError("FoxPro 2.x header: program offsets do not agree")
    return Layout(base=base, first=base + first, procedures=directory,
                  procedure_count=procs, line_map=lines,
                  source_path=b"" if source is None else _c_string(buf, pool + source, entry),
                  module_name=_c_string(buf, pool + name, entry))


def _symbols(buf: bytes, pos: int, end: int) -> tuple[list[bytes], int]:
    """The name table behind one section: 55 <u16 count> then 10-byte slots."""
    if pos + 3 > end or buf[pos] != 0x55:
        raise ValueError("FoxPro 2.x section at 0x%x has no name table" % pos)
    (count,) = struct.unpack_from("<H", buf, pos + 1)
    pos += 3
    stop = pos + count * SYMBOL_SLOT
    if stop > end:
        raise ValueError("FoxPro 2.x name table overruns the code area")
    return [_slot_name(buf[p:p + SYMBOL_SLOT]) for p in range(pos, stop, SYMBOL_SLOT)], stop


def procedure_directory(buf: bytes, off: int = 0, *, codec: str | None = None,
                        preserve_raw: bool = False) -> list[tuple[str, int]]:
    """(name, offset of the section it binds), in file order."""
    lay = layout(buf, off)
    out = []
    for pos in range(lay.procedures, lay.line_map, PROCEDURE_ENTRY):
        raw = _slot_name(buf[pos:pos + PROCEDURE_NAME_SLOT])
        (rel,) = struct.unpack_from("<I", buf, pos + PROCEDURE_NAME_SLOT)
        out.append((_codepage.decode_source_bytes(raw, codec, preserve_raw=preserve_raw),
                    lay.base + rel - 1))
    return out


def parse(buf: bytes, off: int = 0, codec: str | None = None, *,
          preserve_raw: bool = False) -> container.Module:
    """Parse one FoxPro 2.x program into the shapes container.parse returns.

    Statement streams come back in VFP9 numbering; one that has no measured VFP9 form keeps its
    own bytes and a ``refusal``. Sections and their name tables tile [first section, procedure directory) exactly, and every
    directory entry binds one of them; a file where either fails is refused, never searched.
    """
    lay = layout(buf, off)
    mod = container.Module(data=buf, offset=off, magic=buf[off:off + 4], extent=len(buf))
    pos, names = lay.first, []
    while pos < lay.procedures:
        # The length field counts the byte in front of it, as in a VFP u16 prologue.
        sec, why = container._try_read_section(buf, pos - 1, wide=False)
        if sec is None:
            raise ValueError("FoxPro 2.x section at 0x%x: %s" % (pos, why))
        raw, pos = _symbols(buf, sec.end + 2, lay.procedures)
        sec.symbols = [_codepage.decode_source_bytes(n, codec, preserve_raw=preserve_raw)
                       for n in raw]
        sec.symbols_parsed = True
        sec.decimal_literals = True
        sec.codec, sec.preserve_raw = codec, preserve_raw
        sec.compiler = mod.magic[3]
        mod.sections.append(sec)
        names.append(raw)
        mod.symbols.extend(sec.symbols)
    mod.symbols_parsed = True
    menu_numbers = _shows_menu_numbers(mod.statements)
    for sec, raw in zip(mod.sections, names):
        for st in sec.statements:
            _renumber(st, raw, menu_numbers)
    offsets = {s.offset for s in mod.sections[1:]}
    bound = {o for _n, o in procedure_directory(buf, off, codec=codec, preserve_raw=preserve_raw)}
    if bound != offsets or len(bound) != lay.procedure_count:
        raise ValueError("FoxPro 2.x procedure directory does not bind the module's sections")
    return mod


# --- statement streams --------------------------------------------------------------------------
#
# FoxPro 2.x and VFP9 share one token grammar; what differs is the numbering and a few operand
# orders. Each 2.x statement is renumbered into the VFP9 stream of the same statement, so the one
# lifter reads both. Every table entry was read off statements whose source line is known (the
# file's own line map) next to the VFP9 oracle's compile of that line (docs/FORMAT.md §12).
# Nothing is extrapolated: a token outside the tables refuses its statement.

_EXPR_OPEN, _EXPR_CLOSE = 0xFC, 0xFD
_ESCAPE = 0xEA
_SUBQUERY = 0xE8                  # e8 <u16 n> 00; n - 1 bytes of query follow
_SKIPS = frozenset((0xF0, 0xF1, 0xF2, 0xF3))         # <u16 n>; n bytes to a token boundary
_LENGTHS = {0xF7: 3, 0xF6: 3, 0xF4: 3, 0xF5: 2, 0xEC: 2, 0xED: 2, 0xF8: 3, 0xF9: 4,
            0xE9: 6, 0xFA: 11, 0xEE: 9, _SUBQUERY: 4, _ESCAPE: 2, **dict.fromkeys(_SKIPS, 3)}
_STRING = 0xFB
_REFERENCE = 0xF7
_NAME, _ALIAS = 0xF6, 0xF4
_FLAG, _ISBLANK = b"\x18", b"\xea\x4b"                 # 18 marks a name passed by itself
_MEMVAR = b"\xf5\x0d"                                 # m. ahead of a reference
_COORDINATE = 0xE7                # clause position only: e7 <16.16 fixed>

# Operators, literals and references whose byte is the same in both.
_EXPR_SAME = frozenset(bytes.fromhex(
    "00010304050608090a0b0c0d0e0f1011121314 18 e9 eb ee f0f1f2f3f4f5f6f7f8f9fafb"))

# ec <id>, a system menu name: 2.x numbers its own, shorter set of menus.
_SYSTEM_MENU = 0xEC
_MENU_NAMES = {pair[0]: pair[1] for pair in map(bytes.fromhex, (
    "0202 0303 0404 0505 0606 0707 0808 0909 0a0d 0b1f 0c0f 0d10 0e11 0f12 1013 1114 1215 "
    "1316 1417 1518 1619 171a 181b 1923 1a24 1b25 1c26 1d27 1e28 1f29 202a 212b 222c 232d "
    "242e 2531 2739 283a 293b 2a3c 2b3d 2c3e 2d3f 2e40 2f41 3042 3143 3244 3345 3446 3547 "
    "3648 3749 384a 394b 3a4c 3b4d 3c4e 3d4f 3e51 5164 5d70 6073 6174 697d 6a7f 6b80 6c81 "
    "6d82 6e83 6f84 7085 7186 7287 7388 7489 758a 768b 779d 789b 798c 861c 871d").split())}
# One compiler numbers the later menus two higher and no header field tells which. The bars of
# these popups are read only in a program that shows the measured numbering (_shows_menu_numbers).
_POPUP_BARS = {0x51: range(0x52, 0x5D), 0x5D: range(0x5E, 0x69), 0x69: range(0x6A, 0x7A)}
# ed <id>, a system variable: the same number in both.
_SYSTEM_VARIABLE = 0xED
_VARIABLES = frozenset(bytes.fromhex("03 04 08 09 0b 0c 0e 12 16 18 19 1d 1e 1f 20 21 22 27 28 32 33 34 35"))

# 2.x function or operator byte -> VFP9 bytes.
_EXPR = {
    0x19: "19", 0x1B: "1b", 0x1C: "1c", 0x1D: "1d", 0x1E: "1e", 0x1F: "1f", 0x20: "20", 0x21: "21",
    0x22: "22", 0x23: "23", 0x24: "24", 0x25: "25", 0x26: "26", 0x27: "27", 0x29: "28", 0x2A: "29",
    0x2B: "2a", 0x2C: "2b", 0x2D: "2c", 0x2F: "2d", 0x30: "2e", 0x31: "2f", 0x32: "30", 0x35: "33",
    0x36: "34", 0x37: "35", 0x38: "36", 0x39: "37", 0x3A: "38", 0x3B: "39", 0x3C: "3a", 0x3F: "3d",
    0x40: "3e", 0x41: "3f", 0x43: "40", 0x44: "41", 0x46: "43", 0x47: "44", 0x48: "45", 0x49: "46",
    0x4A: "47", 0x4B: "48", 0x4E: "4b", 0x4F: "4c", 0x50: "4d", 0x51: "4e", 0x52: "4f", 0x53: "50",
    0x54: "51", 0x55: "52", 0x56: "53", 0x57: "54", 0x58: "55", 0x59: "56", 0x5A: "57", 0x5B: "ea41", 0x5C: "58",
    0x5D: "59", 0x5E: "5a", 0x5F: "5b", 0x60: "5c", 0x61: "5d", 0x62: "5e", 0x63: "5f", 0x64: "60",
    0x65: "61", 0x66: "62", 0x67: "63", 0x68: "64", 0x6A: "66", 0x6B: "67", 0x6C: "68", 0x6D: "69",
    0x70: "6c", 0x71: "6d", 0x73: "6f", 0x74: "70", 0x75: "71", 0x77: "73", 0x78: "74", 0x7A: "76", 0x80: "77", 0x86: "7a",
    0x89: "7c", 0x8E: "7f", 0x8F: "80", 0x90: "81", 0x91: "82", 0x94: "84", 0x95: "85", 0x96: "86", 0x97: "87",
    0x9A: "8a", 0x9B: "8b", 0x9D: "8c", 0xA1: "8e", 0xA3: "8f", 0xA4: "90", 0xA5: "91", 0xA6: "92",
    0xA7: "93", 0xA8: "94", 0xA9: "95", 0xAA: "96", 0xAB: "97", 0xAC: "98", 0xAD: "99", 0xAF: "9b",
    0xB1: "9d", 0xB2: "9e", 0xB3: "9f", 0xB5: "a1", 0xB6: "a2", 0xB7: "a3", 0xB9: "a5", 0xBB: "ea40", 0xBC: "a7",
    0xBD: "a8", 0xBF: "aa", 0xC0: "ab", 0xC1: "ac", 0xC2: "ad", 0xC3: "ae", 0xC4: "af", 0xC5: "b0",
    0xC6: "b1", 0xC7: "b2", 0xC8: "b3", 0xC9: "b4", 0xCA: "b5", 0xCB: "b6", 0xCC: "b7", 0xCD: "b8", 0xCE: "b9",
    0xCF: "ba", 0xD0: "bb", 0xD1: "bc", 0xD2: "bd", 0xD3: "be", 0xD4: "bf", 0xD5: "c0", 0xD6: "c1",
    0xD7: "c2", 0xD8: "ea3e", 0xD9: "c3", 0xDA: "ea3f", 0xDB: "c4", 0xDC: "c5", 0xDD: "c6",
    0xDE: "c7", 0xDF: "c8", 0xE0: "c9", 0xE1: "ca", 0xE2: "cb", 0xE3: "cc", 0xE4: "cd", 0xE5: "ce",
}
# ea <id> -> VFP9 bytes. f8 is IN <subquery>; fa to fe are SUM, AVG, COUNT, MIN and MAX in
# a SELECT.
_ESCAPED = {
    0x01: "ea01", 0x03: "ea03", 0x05: "ea05", 0x07: "ea07", 0x09: "ea09", 0x0B: "ea0b", 0x0C: "ea0c",
    0x0D: "ea0d", 0x0E: "ea0e", 0x0F: "ea0f", 0x10: "ea10", 0x11: "ea11", 0x12: "ea12",
    0x13: "ea13", 0x14: "ea14", 0x15: "ea15", 0x16: "ea16", 0x18: "ea18", 0x19: "ea19",
    0x1A: "ea1a", 0x1B: "ea1b", 0x1F: "ea1f", 0x20: "ea20", 0x23: "ea23", 0x24: "ea24",
    0x25: "ea25", 0x26: "ea26", 0x27: "ea27", 0x28: "ea28", 0x33: "ea33", 0x37: "ea37", 0x38: "ea38",
    0x39: "ea39", 0x3A: "ea3a", 0x3B: "ea3b", 0x3E: "ea6e", 0x3F: "ea4f", 0x4B: "ea5a", 0x4E: "ea71", 0x50: "ea73", 0x51: "ea74",
    0xF8: "eaf8", 0xFA: "eafa", 0xFB: "eafb", 0xFC: "eafc", 0xFD: "eafd", 0xFE: "eafe",
}

# Clause bytes measured under each statement lead. Below c9 a clause keeps its byte; from c9 on
# VFP9 counts it 0d lower. The exceptions are in _clause.
_CLAUSE_SHIFT_FROM, _CLAUSE_SHIFT = 0xC9, 0x0D
_CLAUSES = {lead: frozenset(bytes.fromhex(known)) for lead, known in {
    0x02: "07", 0x03: "07",
    0x04: "03 05 07 0c 0d 0e 0f 10 15 1c 1d 22 28 2a 34 37 40 41 42 43 44 cb cc cd ce cf d1 d2 d3 d4 d5 "
          "d9 db dd de df e0 e3",
    0x05: "28", 0x06: "04 07 08 11 13 15 1b cb cf d1 d2 de e1",
    0x09: "07 0d 10 11 13 16 17 24 25 27 2a 2c 3a 40 41 c9 ca cb cc cd ce cf d1 d2 d3 d5 d6 d7 d8 "
          "d9 da db dc dd de df e0 e1 e2 e3",
    0x0A: "de", 0x0B: "", 0x0C: "", 0x0D: "de e3", 0x0E: "03 11 1a 1b 2c ce cf d0 d5 e1", 0x0F: "03 14 c9 ce cf",
    0x10: "", 0x11: "03 04 07 11 12 13 1b 1e 24 28 2b cd cf d4 d9 df e1", 0x12: "03 13 24 28 2b",
    0x13: "0d 14 15 33 d0 d1 d3 d7 e1 e2", 0x14: "03 12 13 1e 24 2b d7", 0x15: "03 07 16", 0x18: "07 16 1a 2b c9 de",
    0x19: "07 10 11 16 17 1e 27 2c d3 d4", 0x1A: "cb", 0x1B: "", 0x1C: "", 0x1D: "", 0x1E: "", 0x1F: "", 0x20: "",
    0x21: "", 0x23: "16 29 36", 0x24: "", 0x25: "", 0x26: "01 13 20 28 3c cc d0 d7 e0", 0x28: "08 cb",
    0x2A: "14 21 22 28 39", 0x2B: "07 11 12 13 1b 1f 21 28 2b 39 d8", 0x2C: "", 0x2D: "13 24 2b", 0x2E: "",
    0x2F: "05 07 12 16 1b 25 26 27 2c 33 3a 40 41 c9 ca cb cc d0 d2 d3 d7 d9 df e0 e3",
    0x31: "03 06 10 17 32 c9 ca d0 d3 d5 da dd", 0x32: "", 0x33: "", 0x34: "07", 0x35: "03 07 18 c9",
    0x37: "03 07 16", 0x38: "", 0x39: "07 0d 1c 28 2a 2e 3e c9 cb cd d7 db dd de df", 0x3A: "03", 0x3B: "",
    0x3C: "03 06 07 18 1c 2c c9 ca cc d0 d3", 0x3D: "28", 0x3E: "01 03 07 13 2b de",
    0x3F: "12 13 14 1e 1f 21 22 23 24 28 2b 39 ce d1 db dd", 0x40: "01 15 1a 1b 26", 0x42: "28 c9", 0x43: "",
    0x44: "03 18 1a 1b 26 28 2c c9", 0x45: "", 0x46: "", 0x48: "16", 0x49: "07 20 28", 0x4A: "03 07 16 28",
    0x4B: "03 07 13 24 28 2b", 0x4C: "", 0x4D: "", 0x4E: "11 13 20 28", 0x4F: "", 0x50: "07 15 20 d0 de", 0x51: "02 07 16 c9 ca cb ce cf d0",
    0x52: "0c 28 2c 3a db", 0x53: "", 0x54: "03 07 10 16", 0x56: "28 d4 e1", 0x58: "", 0x5A: "03 16", 0x5B: "",
    0x5C: "0c", 0x5D: "28", 0x5E: "07 08 11 1b 28 cf", 0x5F: "11 15 1b cf", 0x60: "07",
    0x68: "02 03 04 07 15 31 ca", 0x72: "02 03 04 07 15 c9 cf d2",
    0x73: "05 06 07 0d 0f 11 12 13 15 16 17 18 1c 1d 22 27 28 2c 40 41 42 c9 ca cb cc cd ce cf d0 "
          "d1 d3 d4 d5 d6 d7 d8 d9 da db dc dd de e0 e1 e2 e3",
    0x74: "06 1c 26 29 2c c9 d3 db dc", 0x75: "03 07 1c 2c d3", 0x76: "", 0x77: "", 0x79: "",
    0x7A: "07 28 2c 38 ca", 0x7B: "06 10 17 32 c9 ca d0 d3 d5 da dd", 0x7D: "02 03 07 13 28 ca cb cc cf",
    0x7E: "03 13 1e 24 2b", 0x7F: "", 0x80: "03 07 0d 19 1c 1f 22 25 29 2c 2e c9 cc ce cf d0 d1 d3 e3",
    0x81: "1a", 0x82: "0e 28 e1", 0x83: "", 0x84: "10 28 d4", 0x85: "", 0x86: "", 0x87: "03 07 16 1c 2c d3",
    0x8A: "0c 17 1c", 0x8B: "03 17 1c", 0x8C: "07 15 28 2c cb cc e3", 0x8D: "", 0x8E: "", 0x8F: "07 15 ca cb d2",
    0x90: "04 07 cb",
}.items()}

_BLOCK_OPENERS = (b"\x0c", b"\x12", b"\x18", b"\x1b", b"\x25", b"\x7e")   # CASE FOR DO ELSE IF SCAN
_JUMP_SLOT = 4
_AT, _SET, _SELECT, _SQL, _GATHER, _USE = 0x04, 0x47, 0x46, 0x6F, 0x5F, 0x51
# ON ... without an action. Compilers up to 1993 also use it for ON PAD | BAR ... ACTIVATE
# POPUP, where later ones and VFP9 write the lead of an ON with an action.
_ON_CLEARED, _ON_ACTION = 0x7B, b"\x31"
_SET_ORDER, _SET_RELATION, _SET_KEY = 0x28, 0x2D, 0x78
# SET <id>: the setting number is its own space and moves by one from KEY on.
_SETTINGS = frozenset(bytes.fromhex(
    "01 02 03 05 07 09 0a 0b 0c 0d 0e 0f 11 12 13 15 16 17 18 1a 1b 1c 1d 1e 1f 21 22 23 24 26 28 29"
    "2a 2b 2d 2e 2f 30 31 32 35 36 37 39 3a 3b 3c 3d 3e 41 42 45 46 48 49 4d 4e 4f 51 52 53 54 55"
    "56 58 59 5a 5c 5d 5e 5f 60 62 65 66 68 6a 6b 6d 78 7a"))
_SET_CLAUSES = frozenset(bytes.fromhex("01 06 07 0e 1f 20 21 26 28 2c 3c c9 ce d0 d8 d9"))
_ONE_SETTING_CLAUSES = {setting: frozenset(clauses) for setting, *clauses in (
    (0x07, 0x1D, 0xD7),             # COLOR OF ... TO; SET TO <name>
    (0x11, 0x12),                   # DEVICE TO FILE <name>
    (0x26, 0xCA),                   # MESSAGE TO <row> CENTER
    (0x28, 0x16, 0xCA),             # ORDER ... IN <alias>; DESCENDING
    (0x32, 0x3D),                   # TALK NOWINDOW
    (0x3A, 0x1C),                   # MARK OF MENU <name>
    (0x4E, 0x1C, 0xD3),             # SKIP OF MENU <name>; OF POPUP
    (0x4F, 0xCA, 0xCD),             # DISPLAY TO EGA43; VGA50
    (0x60, 0xCB, 0xD7, 0xDB),       # TEXTMERGE DELIMITERS TO; SHOW; NOSHOW
    (0x68, 0xCB),                   # KEYCOMP TO DOS
)}


class Unmeasured(Exception):
    """A 2.x statement holding a token no aligned source line has shown."""


def _tokens(stream: bytes) -> list[tuple[bytes, bool]]:
    """(token, inside an fc..fd expression), covering the stream exactly."""
    out, pos, inside = [], 0, False
    while pos < len(stream):
        lead = stream[pos]
        if lead == _STRING:
            size = 3 + int.from_bytes(stream[pos + 1:pos + 3], "little")
        elif lead == _COORDINATE and not inside:
            size = 5
        else:
            size = _LENGTHS.get(lead, 1)
        token = stream[pos:pos + size]
        if len(token) != size:
            raise Unmeasured("token 0x%02x runs past its statement" % lead)
        out.append((token, inside))
        if lead == _EXPR_OPEN:
            inside = True
        elif lead == _EXPR_CLOSE:
            inside = False
        pos += size
    return out


def _named(token: bytes) -> bytes:
    """A system menu or variable, by its VFP9 number."""
    lead, number = token
    if lead == _SYSTEM_MENU and number in _MENU_NAMES:
        return bytes([lead, _MENU_NAMES[number]])
    if lead == _SYSTEM_VARIABLE and number in _VARIABLES:
        return token
    raise Unmeasured("system name %s" % token.hex(" "))


def _expr_token(token: bytes) -> bytes:
    lead = token[0]
    if lead in (_SYSTEM_MENU, _SYSTEM_VARIABLE):
        return _named(token)
    if lead in _EXPR_SAME:
        return token
    known = _ESCAPED.get(token[1]) if lead == _ESCAPE else _EXPR.get(lead)
    if known is None:
        raise Unmeasured("expression token %s" % token[:2].hex(" "))
    return bytes.fromhex(known)


def _expression(toks: list[bytes]) -> bytes:
    """Renumber one expression's tokens (between fc and fd) and re-measure its skips."""
    out: list[bytes] = []
    starts, at = {}, 0                       # stream offset -> index of the piece starting there
    skips = []                               # (piece index, offset the skip lands on)
    i = 0
    while i < len(toks):
        token = toks[i]
        starts[at] = len(out)
        at += len(token)
        i += 1
        if token[0] == _SUBQUERY:
            size = int.from_bytes(token[1:3], "little") - 1
            body, got = [], 0
            while got < size and i < len(toks):
                body.append(toks[i])
                got += len(toks[i])
                i += 1
            if got != size or token[3]:
                raise Unmeasured("subquery length does not land on a token")
            inner = _Clauses(body)
            query = _query(inner)
            if inner.pos != len(body):
                raise Unmeasured("subquery clause 0x%02x" % inner.peek())
            at += size
            out.append(_sized(query))
            continue
        if token == _FLAG and _ISBLANK in toks[i + 1:i + 3]:
            if toks[i][0] == _NAME and toks[i + 1] == _ISBLANK:
                continue                                        # ISBLANK(<array>(..)) has no flag
            if toks[i][0] == _ALIAS and toks[i + 1][0] == _REFERENCE:
                out.append(toks[i])                             # ISBLANK(<alias>.<field>)
                out.append(b"\xe0" + toks[i + 1][1:])
                at += len(toks[i]) + len(toks[i + 1])
                i += 2
                continue
        if token[0] in _SKIPS:
            skips.append((len(out), at + int.from_bytes(token[1:], "little")))
            out.append(token)
            continue
        out.append(_expr_token(token))
    starts[at] = len(out)
    for index, target in skips:
        if target not in starts:
            raise Unmeasured("skip does not land on a token")
        distance = sum(map(len, out[index + 1:starts[target]]))
        out[index] = out[index][:1] + struct.pack("<H", distance)
    return b"".join(out)


class _Clauses:
    """A cursor over one statement's tokens; expressions come back whole and renumbered."""

    def __init__(self, toks: list[bytes]):
        self.toks, self.pos = toks, 0

    def peek(self) -> int:
        return self.toks[self.pos][0] if self.pos < len(self.toks) else -1

    def take(self) -> bytes:
        if self.pos >= len(self.toks):
            raise Unmeasured("statement ends inside a clause")
        self.pos += 1
        return self.toks[self.pos - 1]

    def expression(self) -> bytes:
        """fc <tokens> [fd]; the reader strips the fd that ends a statement."""
        self.take()
        body, nested, end = [], 0, b""
        while self.pos < len(self.toks):
            token = self.take()
            if token[0] == _SUBQUERY:
                # A subquery holds whole expressions of its own.
                nested = int.from_bytes(token[1:3], "little") - 1
            elif nested > 0:
                nested -= len(token)
            elif token[0] == _EXPR_CLOSE:
                end = token
                break
            body.append(token)
        return b"\xfc" + _expression(body) + end


def _source(cur: _Clauses) -> bytes:
    """One FROM or INTO operand: an expression, a string, or a reference."""
    if cur.peek() == _EXPR_OPEN:
        return cur.expression()
    if cur.peek() in (_STRING, _REFERENCE):
        return cur.take()
    raise Unmeasured("SELECT operand 0x%02x" % (cur.peek() & 0xFF))


def _columns(cur: _Clauses) -> list[bytes]:
    out = []
    while True:
        if cur.peek() == 0xF4:                                  # <alias>.*
            out.append(cur.take())
            if cur.peek() != 0xD4:
                raise Unmeasured("SELECT column shape")
        if cur.peek() == 0xD4:                                  # *
            cur.take()
            out.append(b"\xc7")
        elif cur.peek() == _EXPR_OPEN:
            out.append(cur.expression())
            if cur.peek() == 0xDF:                              # AS <name>
                cur.take()
                if cur.peek() != _REFERENCE:
                    raise Unmeasured("SELECT column name shape")
                out += [b"\x51", cur.take()]
        else:
            raise Unmeasured("SELECT column shape")
        if cur.peek() != 0x07:
            return out
        out.append(cur.take())


def _query(cur: _Clauses) -> list[bytes]:
    """One SELECT core. 2.x writes the columns ahead of FROM, VFP9 behind it."""
    distinct = []
    if cur.peek() == 0xCB:
        cur.take()
        distinct = [b"\xbe"]
    columns = _columns(cur)
    if cur.peek() != 0x15:
        raise Unmeasured("SELECT without FROM")
    tables = [cur.take()]
    while True:
        tables.append(_source(cur))
        if cur.peek() == _REFERENCE:                            # local alias
            tables += [b"\x51", cur.take()]
        if cur.peek() != 0x07:
            break
        tables.append(cur.take())
    rest = []
    for clause in (0xD3, 0xCC, 0xCD):                           # WHERE, GROUP BY, HAVING
        if cur.peek() != clause:
            continue
        cur.take()
        rest += [bytes([clause - _CLAUSE_SHIFT]), cur.expression()]
        while clause == 0xCC and cur.peek() == 0x07:
            rest += [cur.take(), cur.expression()]
    return distinct + tables + columns + rest


def _sized(query: list[bytes]) -> bytes:
    body = b"".join(query)
    return bytes([_SUBQUERY]) + struct.pack("<H", len(body) + 1) + b"\0" + body


def _select_statement(cur: _Clauses) -> list[bytes]:
    """SELECT: the cores, then ORDER BY and INTO. VFP9 puts the first core last."""
    first, unions = _query(cur), []
    while cur.peek() == 0xD1:                                   # UNION [ALL]
        cur.take()
        unions.append(b"\xc4")
        if cur.peek() == 0x03:
            unions.append(cur.take())
        if cur.peek() != _SUBQUERY:
            raise Unmeasured("UNION shape")
        span, start = cur.take(), cur.pos
        query = _query(cur)
        size = sum(map(len, cur.toks[start:cur.pos]))
        if span[1:] != struct.pack("<H", size + 1) + b"\0":
            raise Unmeasured("UNION length does not match its query")
        unions.append(_sized(query))
    tail = []
    if cur.peek() == 0xD0:                                      # ORDER BY
        cur.take()
        tail += [b"\xc3", cur.expression()]
        while cur.peek() in (0x3C, 0x07):                       # DESC, next key
            tail.append(cur.take())
            if tail[-1] == b"\x07":
                tail.append(cur.expression())
    if cur.peek() == 0xC9:                                      # INTO CURSOR | TABLE | ARRAY
        cur.take()
        into = {0xCA: b"\xbd", 0x31: b"\x31", 0x04: b"\x04"}.get(cur.peek())
        if into is None:
            raise Unmeasured("SELECT INTO target 0x%02x" % (cur.peek() & 0xFF))
        cur.take()
        tail += [b"\xbc", into, _source(cur)]
    if cur.peek() == 0x28:                                      # TO FILE <name> [NOCONSOLE]
        tail.append(cur.take())
        if cur.peek() != 0x12:
            raise Unmeasured("SELECT TO target 0x%02x" % (cur.peek() & 0xFF))
        tail += [cur.take(), _source(cur)]
        if cur.peek() == 0x39:
            tail.append(cur.take())
    if cur.pos != len(cur.toks):
        raise Unmeasured("SELECT clause 0x%02x" % cur.peek())
    return unions + first + tail


def _clause(lead: int, byte: int, before: int, allowed: frozenset) -> int:
    if byte not in allowed:
        raise Unmeasured("clause 0x%02x under lead 0x%02x" % (byte, lead))
    if byte < _CLAUSE_SHIFT_FROM:
        return byte
    if byte == 0xD9:
        if before in (0x0D, 0xD0):                              # COLOR SCHEME, SET COLOR OF SCHEME
            return 0x4E
        if lead == 0x09:                                        # BROWSE ... NOLGRID
            return 0x50
    if byte == 0xC9 and lead == 0x18:                           # DO CASE
        return 0x48
    if byte == 0xD0 and lead == 0x0E:                           # CLEAR PROGRAM
        return 0x4B
    if byte == 0xCF and lead in (0x06, 0x11):                   # APPEND, COPY ... TYPE SDF
        return 0xD0
    if byte == 0xDF and lead == 0x2F:                           # MODIFY COMMAND ... AS <page>
        return 0x51
    if byte == 0xD0 and lead == 0x13:                           # CREATE QUERY
        return 0x4C
    if byte == 0xD1 and lead == 0x13:                           # CREATE VIEW
        return 0xD6
    return byte - _CLAUSE_SHIFT


def _move_ahead(out: list[bytes], start: int, size: int) -> None:
    """Move one clause right behind a SET's number. The reader strips the fd that ends a
    statement: a clause moved off the end gets its closer back, the piece now last loses it."""
    was_last = start + size == len(out)
    clause = out[start:start + size]
    del out[start:start + size]
    if was_last and clause[-1][0] == _EXPR_OPEN:
        clause[-1] += bytes([_EXPR_CLOSE])
    out[2:2] = clause
    if was_last and out[-1][0] == _EXPR_OPEN:
        out[-1] = out[-1][:-1]


def to_vfp9(stream: bytes, names: list[bytes] = ()) -> bytes:
    """The VFP9 stream of one compiled 2.x statement. Raises Unmeasured.

    ``names`` is the section's name table: @ ... GET <list> FROM <array> refers to it, where
    VFP9 stores the array's name as text.
    """
    lead = stream[0]
    if lead == _STRING:                                         # a line of a TEXT block
        return stream
    toks = _tokens(stream[1:])
    if lead == _SQL:
        # The reader takes the fd that ends the statement; the moved cores need theirs back.
        if toks and toks[-1][1] and toks[-1][0] != b"\xfd":
            toks.append((b"\xfd", True))
        out = [bytes([lead])] + _select_statement(_Clauses([t for t, _ in toks]))
        if out[-1][0] == _EXPR_OPEN:
            out[-1] = out[-1][:-1]
        return b"".join(out)
    cur = _Clauses([t for t, _inside in toks])
    allowed = _CLAUSES.get(lead)
    out = [bytes([lead])]
    if lead == _SET:
        setting = cur.take()
        if len(setting) != 1 or setting[0] not in _SETTINGS:
            raise Unmeasured("SET setting 0x%02x" % setting[0])
        out.append(bytes([setting[0] + (setting[0] >= _SET_KEY)]))
        allowed = _SET_CLAUSES | _ONE_SETTING_CLAUSES.get(setting[0], frozenset())
    if allowed is None:
        raise Unmeasured("statement lead 0x%02x" % lead)
    before = -1
    while cur.pos < len(cur.toks):
        kind = cur.peek()
        if kind == _EXPR_OPEN:
            out.append(cur.expression())
        else:
            token = cur.take()
            if kind == 0xF8 and lead in (_SELECT, _USE):        # a work-area number is a word
                token = b"\xf9" + token[1:] + b"\0"
            elif lead == _AT and before == 0x15 and (kind == _REFERENCE or token == _MEMVAR):
                space = b" "
                if token == _MEMVAR and cur.pos < len(cur.toks) and cur.peek() == _REFERENCE:
                    space, token = b" m.", cur.take()
                index = int.from_bytes(token[1:], "little")
                if token[0] != _REFERENCE or index >= len(names):
                    raise Unmeasured("@ ... GET FROM names no table entry")
                text = space + names[index]
                token = bytes([_STRING]) + struct.pack("<H", len(text)) + text
            elif kind in (_SYSTEM_MENU, _SYSTEM_VARIABLE):
                token = _named(token)
            elif kind == 0xD1 and lead == 0x06 and before == 0xDE:  # DELIMITED WITH TAB
                token = b"\xbf\xc4"
            elif len(token) == 1:
                token = bytes([_clause(lead, kind, before, allowed)])
                if lead == _SET and out[1][0] == _SET_ORDER and kind == 0xCA:
                    token = b"\x3c"                             # DESCENDING
            out.append(token)
        before = kind
    if lead == _ON_CLEARED and len(out) > 3 and out[-3:-1] == [b"\xbc", b"\xc6"]:
        out[0] = _ON_ACTION                                     # ACTIVATE POPUP <name>
    if lead == _SET and out[1][0] == _SET_RELATION and out[-1] == b"\x01":
        _move_ahead(out, len(out) - 1, 1)                       # ADDITIVE leads in VFP9
    if lead == _SET and out[1][0] == _SET_ORDER and b"\x16" in out[2:]:
        _move_ahead(out, out.index(b"\x16", 2), 2)              # IN <alias> leads in VFP9
    if lead == _GATHER and b"\x1b" in out[1:]:
        out.insert(1, out.pop(out.index(b"\x1b", 1)))              # MEMO leads in VFP9
    return b"".join(out)


def _menus(st: container.Statement) -> list[tuple[int, int]]:
    """(system menu number, first byte of the token before it) in one statement."""
    if st.text is not None or _SYSTEM_MENU not in st.stream:
        return []
    try:
        toks = [t for t, _inside in _tokens(_whole_stream(st)[1:])]
    except Unmeasured:
        return []
    return [(t[1], before[0]) for before, t in zip([b"\0", *toks], toks) if t[0] == _SYSTEM_MENU]


def _shows_menu_numbers(statements: list[container.Statement]) -> bool:
    """Whether one of _POPUP_BARS stands as a popup: behind OF or POPUP, or listed with a bar."""
    for st in statements:
        menus = _menus(st)
        numbers = {number for number, _before in menus}
        for popup, bars in _POPUP_BARS.items():
            if (popup, 0xD0) in menus or (popup, 0xD3) in menus or (
                    popup in numbers and numbers.intersection(bars)):
                return True
    return False


def _whole_stream(st: container.Statement) -> bytes:
    """The statement's stream with an operand byte fd the reader took for the terminator's.

    A jump word or a string can end on fd, which then reads as ``fd fe``. The declared length
    says one was taken, and the last token being one byte short says whose it was.
    """
    if st.declared == len(st.stream) + 4:
        try:
            _tokens(st.stream[1:])
        except Unmeasured:
            return st.stream + b"\xfd"
    return st.stream


def _renumber(st: container.Statement, names: list[bytes], menu_numbers: bool = True) -> None:
    if st.text is not None:
        return
    if not menu_numbers and any(number in bars for number, _before in _menus(st)
                                for bars in _POPUP_BARS.values()):
        st.known = False
        st.refusal = "FoxPro 2.x: system bar in a program that does not show its menu numbering"
        return
    head, slot = st.stream[:-_JUMP_SLOT], st.stream[-_JUMP_SLOT:]
    unclosed = not st.known and head[:1] in _BLOCK_OPENERS and head[-1:] == b"\xfe"
    if not st.known and not unclosed:
        st.refusal = "FoxPro 2.x: statement without a terminator"
        return
    try:
        if unclosed:
            # a block the compiler reported as never closed: its jump holds leftover memory
            st.stream = to_vfp9(head[:-1], names) + b"\xfe" + slot
            st.known = True
        else:
            st.stream = to_vfp9(_whole_stream(st), names)
    except Unmeasured as why:
        st.known = False
        st.refusal = "FoxPro 2.x: %s has no measured VFP9 form" % why
