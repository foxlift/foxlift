# ABOUTME: Re-emits a section's block frames from their jump targets alone.
# ABOUTME: Used when a macro in a block's closing or clause line left that line uncompiled.
"""A line that holds a macro is stored as its own source text. When that line is a clause
or a closer (`ELSE &x`, `ENDSCAN &x`) no block mark is stored for it, and only the jump
of the mark before it says which block it belongs to. This walk keeps one entry per open
block: the distance its next mark must stand at."""

from foxlift import lifter as L
from foxlift import schemas as S

Unsupported = L.Unsupported

_DO_WHILE = "DO WHILE"
_OPENERS = {S.IF_LEAD, S.SCAN_LEAD, S.FOR_LEAD, S.FOR_EACH_LEAD,
            S.WITH, S.TRY_LEAD, S.PRINTJOB_LEAD}
_CLAUSES = {S.ELSE_LEAD: "ELSE", S.CASE_CLAUSE: "CASE", S.OTHERWISE_LEAD: "OTHERWISE",
            S.CATCH_LEAD: "CATCH", S.FINALLY_LEAD: "FINALLY"}
_CLOSERS = {S.ENDIF_LEAD: ("ENDIF", {S.IF_LEAD}),
            S.ENDSCAN_LEAD: ("ENDSCAN", {S.SCAN_LEAD}),
            S.ENDDO_LEAD: ("ENDDO", {_DO_WHILE}),
            S.ENDFOR_LEAD: ("ENDFOR", {S.FOR_LEAD}),
            S.ENDEACH_LEAD: ("ENDFOR", {S.FOR_EACH_LEAD}),
            S.ENDWITH: ("ENDWITH", {S.WITH}),
            S.ENDCASE_LEAD: ("ENDCASE", {S.DO_CASE_LEAD}),
            S.ENDTRY_LEAD: ("ENDTRY", {S.TRY_LEAD}),
            S.ENDPRINTJOB_LEAD: ("ENDPRINTJOB", {S.PRINTJOB_LEAD})}
_CLAUSE_OF = {S.ELSE_LEAD: S.IF_LEAD, S.CASE_CLAUSE: S.DO_CASE_LEAD,
              S.OTHERWISE_LEAD: S.DO_CASE_LEAD, S.CATCH_LEAD: S.TRY_LEAD,
              S.FINALLY_LEAD: S.TRY_LEAD}


class _Block:
    def __init__(self, lead, target, end=None):
        self.lead, self.target, self.end = lead, target, end


def _jumps(stream):
    """The jump distances at the end of an opener or clause, first to last, and the
    bytes ahead of them."""
    out = []
    while True:
        if stream[-4:-2] == b"\xf9\x05":
            out.insert(0, int.from_bytes(stream[-2:], "little"))
            stream = stream[:-4]
        elif stream[-6:-4] == b"\xe9\x00":
            out.insert(0, int.from_bytes(stream[-4:], "little"))
            stream = stream[:-6]
        else:
            return out, stream


def _opener_line(stream, syms):
    ast = L.dec_statement(stream, syms)
    ast.body = []
    return L._emit_line(ast).split("\n")[0]


def _clause_line(stream, lead, syms):
    ast = L.dec_statement(stream, syms)
    if lead == S.CASE_CLAUSE:
        return "CASE " + L._emit(ast.cond)
    if lead == S.CATCH_LEAD:
        return L._emit_line(ast).split("\n")[0]
    return _CLAUSES[lead]


def _head_without_jump(stream):
    """An opener or clause whose block is never closed: its bytes up to the end mark. The
    jump behind it was never written and holds whatever the memory held."""
    lead = stream[0]
    if not _is_block_mark(stream) or lead in _CLOSERS or _jumps(stream)[0]:
        return None
    if stream[1:2] == b"\xfe":
        return stream[:1]
    if stream[:2] == bytes([S.DO_CASE_LEAD, S.DO_CASE_FRAME_MARK]):
        slot = 6 if _first_case(stream) else 2
        return stream[:2] if stream[slot:slot + 1] == b"\xfe" else None
    if lead == S.FOR_EACH_LEAD:
        at = stream.find(b"\xfe\xfd\xfe", len(stream) - 6)
        return stream[:at] if at > 0 else None
    for at in range(max(len(stream) - 6, 1), len(stream)):
        if stream[at - 1:at + 1] == b"\xfd\xfe":
            return stream[:at]
    return stream + b"\xfd" if stream[1:2] == b"\xfc" and b"\xfe" not in stream else None


def _first_case(stream):
    """Where an unclosed DO CASE's first CASE stands; only its end was never written."""
    if stream[:4] == bytes([S.DO_CASE_LEAD, S.DO_CASE_FRAME_MARK, 0xF9, 0x05]):
        return [int.from_bytes(stream[4:6], "little")]
    return []


def _is_block_mark(stream):
    lead = stream[0]
    return lead in _OPENERS or lead in _CLAUSES or lead in _CLOSERS or lead == S.DO_CASE_LEAD


def unpaired(stmts, code_base):
    """Offsets of the block marks that belong to no complete block: a closer or clause at
    which no open jump lands, and an opener or clause without a jump."""
    alone, targets = set(), []
    for st in stmts:
        if st.text is not None or not st.stream or not _is_block_mark(st.stream):
            continue
        at, lead = st.offset - code_base, st.stream[0]
        jumps, _head = _jumps(st.stream)
        if lead in _CLOSERS or lead in _CLAUSES:
            if targets and targets[-1] == at:
                targets.pop()
            elif lead in _CLOSERS or not jumps:
                alone.add(at)
                continue
        if lead in _CLOSERS:
            continue
        if _head_without_jump(st.stream) is not None:
            alone.add(at)
            targets += _first_case(st.stream)
        elif jumps:
            targets.append(jumps[0])
    return alone


def walk(stmts, syms, code_base, alone=frozenset()):
    """Every line of the section, with each block mark checked against its jump. The marks
    in ``alone`` belong to no complete block and are written where they stand."""
    out = []
    blocks = []

    def put(text, depth):
        out.append("    " * depth + text)

    def at_mark(at):
        if not blocks or blocks[-1].target != at:
            raise Unsupported("block mark away from its jump target")
        return blocks[-1]

    k = 0
    while k < len(stmts):
        st = stmts[k]
        k += 1
        at = st.offset - code_base
        depth = len(blocks)
        if st.text is not None:
            raw_text = getattr(st, "raw_text", None)
            text = L._payload_text(raw_text) if raw_text is not None else st.text
            if blocks and blocks[-1].target == at:
                block = blocks[-1]
                if st.jump_rel is None:
                    if block.end not in (None, at):
                        raise Unsupported("block closer away from its jump target")
                    blocks.pop()
                else:
                    block.target = st.jump_rel
                put(text, depth - 1)
            else:
                if st.jump_rel is not None:
                    jumps, raw = _jumps(st.stream[:-1])
                    if len(jumps) == 1:
                        blocks.append(_Block(None, jumps[0]))
                    elif len(jumps) == 2:
                        blocks.append(_Block(S.DO_CASE_LEAD, *jumps))
                        text = L._payload_text(raw[1:])
                    else:
                        raise Unsupported("block opener without a jump target")
                put(text, depth)
            continue
        lead = st.stream[0]
        if at in alone:
            if blocks and blocks[-1].target == at:
                blocks.pop()                    # a clause that opens no further part
                depth -= 1
            if lead in _CLOSERS and len(st.stream) == 1:
                put(_CLOSERS[lead][0], depth)
            elif len(st.stream) == 1 and lead in (S.ELSE_LEAD, S.OTHERWISE_LEAD, S.FINALLY_LEAD):
                put(_CLAUSES[lead], depth)
            else:
                head = _head_without_jump(st.stream)
                if head is None:
                    raise Unsupported("block mark without its block")
                framed = head + b"\xf9\x05\x00\x00"
                put("DO CASE" if head[1:] == bytes([S.DO_CASE_FRAME_MARK]) else
                    _clause_line(framed, lead, syms) if lead in _CLAUSES
                    else _opener_line(framed, syms), depth)
                for target in _first_case(st.stream):
                    blocks.append(_Block(lead, target))
        elif lead in _CLOSERS:
            block = at_mark(at)
            word, leads = _CLOSERS[lead]
            if block.lead is not None and block.lead not in leads \
                    or block.end not in (None, at) or len(st.stream) != 1:
                raise Unsupported("block closer of another block")
            blocks.pop()
            put(word, depth - 1)
        elif lead in _CLAUSES:
            block = at_mark(at)
            jumps, _raw = _jumps(st.stream)
            if block.lead not in (None, _CLAUSE_OF[lead]) or len(jumps) != 1:
                raise Unsupported("block clause of another block")
            block.target = jumps[0]
            put(_clause_line(st.stream, lead, syms), depth - 1)
        elif lead == S.DO_CASE_LEAD and st.stream[1:2] == bytes([S.DO_CASE_FRAME_MARK]):
            jumps, _raw = _jumps(st.stream)
            if len(jumps) != 2:
                raise Unsupported("block opener without a jump target")
            blocks.append(_Block(lead, *jumps))
            put("DO CASE", depth)
        elif lead in _OPENERS or (lead == S.DO_CASE_LEAD and st.stream[1:2] == bytes([S.DOWHILE_MARK])):
            jumps, _raw = _jumps(st.stream)
            if len(jumps) != 1:
                raise Unsupported("block opener without a jump target")
            blocks.append(_Block(_DO_WHILE if lead == S.DO_CASE_LEAD else lead, jumps[0]))
            put(_opener_line(st.stream, syms), depth)
        else:
            stop = k
            if lead == S.TEXT_LEAD:
                while stop < len(stmts) and (stmts[stop].text is not None
                                             or stmts[stop].stream != bytes([S.ENDTEXT_LEAD])):
                    stop += 1
                stop = min(stop + 1, len(stmts))
            lines, _at = L._walk_block(stmts[k - 1:stop], 0, stop - k + 1, syms,
                                       code_base=code_base)
            for _level in range(depth):
                lines = L._indent(lines)
            out += lines
            k = stop
    if blocks:
        raise Unsupported("block frame left open")
    return out
