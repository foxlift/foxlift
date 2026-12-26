# ABOUTME: Strict operand-stack reader for expressions whose call and element chains nest several deep.
# ABOUTME: Runs only on a statement every other reader refused, so it never changes a line that already lifts.
"""One pass over a stored expression with a single operand stack.

The compiler stores a call as `43`, its arguments, and a closer. A chain stores the
arguments of its last link first: `o.Item(a).Nodes.Item(b)` is

    43 <b> 43 <a> f4 o e5 Item f4 Nodes f6 Item

so each closer takes the innermost argument list still open, and the names behind an `e5`
continue the value that link produced. Reading left to right with one stack needs no
lookahead. Anything outside this grammar raises Unsupported.
"""

import struct

from foxlift import lifter as L
from foxlift import schemas as S

Unsupported = L.Unsupported
u16 = S.u16

_MARK = object()
_FIXED_WIDTH = {S.INT8: 3, S.INT16: 4, S.INT32: 6, S.FLOAT: 11, S.TRUE: 1, S.FALSE: 1,
                S.NULL: 1, S.DATE: 9, S.DATETIME: 9, S.CURRENCY: 11,
                S.SYSVAR_READ: 2, S.MENU_BAR_ID_MARK: 2}
_PATH_OPENERS = frozenset({S.SYM, S.MEMBER, S.NAME, S.ARRAY_ELEM_CALL, S.WITHREF,
                           S.WORKAREA_REF, 0xE1, S.ARRAY_MEMBER})
_SKIPS = frozenset({S.SC_AND, S.SC_OR, S.SKIP_PARAM_ON_FALSE, S.SKIP_PARAM_ON_TRUE})
_ARITY_BANK = {"bare_builtin": "bare", "builtin": "ea", "x1a_builtin": "x1a"}
_FOLDED = 0xCC
_ARRAY_ELEMENT = 0xDC                    # an element of a member array, passed as an array
_ARRAY_OPERANDS = (b"\xea\x19", bytes([S.BARE_BYREF]))      # ahead of an array argument
_BYREF = 0x18


def _literal(buf, i, end, syms):
    """A constant, decoded by the shared reader over exactly its own bytes."""
    op = buf[i]
    if op in (S.STR, S.STR2):
        if i + 3 > end:
            raise Unsupported("string literal truncated")
        stop = i + 3 + u16(buf, i + 1)
    else:
        stop = i + _FIXED_WIDTH[op]
    if stop < end and buf[stop] == _FOLDED:
        stop += 1
    if stop > end:
        raise Unsupported("literal truncated")
    nodes, at = L._dec_expr(buf, i, stop, syms)
    if len(nodes) != 1 or at != stop:
        raise Unsupported("literal shape")
    return nodes[0], stop


def _close(stack, what):
    """Pop the operands back to the innermost open argument list."""
    for k in range(len(stack) - 1, -1, -1):
        if stack[k] is _MARK:
            args = stack[k + 1:]
            del stack[k:]
            return args
    raise Unsupported("%s without an open argument list" % what)


def _path(buf, i, end, syms, stack):
    """A dotted reference with its element and call links, as one source atom."""
    text = ""
    op = buf[i]
    if op == S.WITHREF:
        text, i = ".", i + 1
    elif op == S.WORKAREA_REF:
        if i + 1 >= end or not 1 <= buf[i + 1] <= 10 and buf[i + 1] != 0x0D:
            raise Unsupported("work area reference in a call chain")
        text, i = "m." if buf[i + 1] == 0x0D else chr(64 + buf[i + 1]) + ".", i + 2
    elif op == 0xE1:
        root = S.SYSTEM_OBJECT_REFS.get(buf[i + 1]) if i + 1 < end else None
        if root is None:
            raise Unsupported("system object reference in a call chain")
        text, i = root + ".", i + 2
    while True:
        if i + 3 > end:
            raise Unsupported("call chain truncated")
        op = buf[i]
        if op == S.SYSVAR_READ and text.endswith(")."):
            return text + _literal(buf, i, end, syms)[0].name, i + 2   # a property named _TALLY
        if op == _BYREF and buf[i + 1] == S.NAME and "@" not in text:
            text, i, op = "@" + text, i + 1, S.NAME
        if op not in (S.SYM, S.MEMBER, S.NAME, S.ARRAY_ELEM_CALL, S.ARRAY_MEMBER,
                      _ARRAY_ELEMENT):
            raise Unsupported("call chain byte 0x%02x" % op)
        text += L._sym(syms, u16(buf, i + 1))
        i += 3
        if op in (S.SYM, S.ARRAY_MEMBER):
            return text, i
        if op != S.MEMBER:
            args = _close(stack, "call chain link")
            text += "(%s)" % ", ".join(L._emit(a) for a in args)
            if op in (S.NAME, _ARRAY_ELEMENT):
                return text, i
        text += "."


# Fewest and most arguments VFP9 compiles for the functions the two tables leave open.
_SPANS = {
    ("bare_builtin", 0x44): (2, 200), ("bare_builtin", 0x46): (2, 200),   # MAX, MIN
    ("bare_builtin", 0xA8): (2, 6), ("bare_builtin", 0xAD): (2, 200),     # STRTRAN, INLIST
    ("bare_builtin", 0xC1): (0, 5), ("bare_builtin", 0xC2): (0, 3),       # GETFILE, PUTFILE
    ("builtin", 0x10): (1, 5), ("builtin", 0x15): (1, 5),                 # ASORT, ADIR
    ("builtin", 0x33): (0, 5), ("builtin", 0x93): (0, 4),                 # GETDIR, TABLEUPDATE
    ("builtin", 0xD7): (1, 4), ("builtin", 0xDB): (1, 200),               # INDEXSEEK, NEWOBJECT
    ("builtin", 0xE4): (1, 200), ("builtin", 0xF0): (2, 5),               # EXECSCRIPT, STREXTRACT
    ("builtin", 0xF5): (1, 4),                                            # TEXTMERGE
}


def _argument_span(kind, ident):
    """The measured (fewest, most) arguments of a function, None where none is known.
    The two closer tables carry the counts the main decoder enforces."""
    if kind == "bare_builtin" and ident in S.MEASURED_LOCAL_GROUP_CLOSERS:
        return S.MEASURED_LOCAL_GROUP_CLOSERS[ident]
    if kind == "builtin" and S.MEASURED_EA_GROUP_CLOSERS.get(ident) is not None:
        return S.MEASURED_EA_GROUP_CLOSERS[ident]
    if (kind, ident) in _SPANS:
        return _SPANS[kind, ident]
    if (kind, ident) == ("x1a_builtin", 0x0E):
        return 2, 200                    # ICASE: condition/value pairs and a default
    return S.parse_arity(S.ARITY.get((_ARITY_BANK[kind], ident)))


def _builtin(kind, ident, args):
    name = L._BUILTIN_TABLES[kind].get(ident)
    if name is None:
        raise Unsupported("builtin closer 0x%02x unmeasured" % ident)
    if kind == "x1a_builtin" and ident == 0x0F:
        L._fold_cast_args(args)
        return L.Call((kind, ident), args)
    span = _argument_span(kind, ident)
    if span is None:
        raise Unsupported("%s argument count unmeasured" % name)
    if not span[0] <= len(args) <= span[1]:
        raise Unsupported("%s with %d arguments" % (name, len(args)))
    if kind == "bare_builtin" and ident == 0x47 and len(args) == 2:
        return L.Mod(*args)
    return L.Call((kind, ident), args)


def read(buf, i, end, syms, stop_bytes=frozenset()):
    """The expression at i as (node, index of the byte behind it)."""
    stack = []
    applies = {}         # where a skip lands: (operator, stack depth it needs)
    byref = False

    def pop():
        if not stack or stack[-1] is _MARK:
            raise Unsupported("operator without an operand")
        return stack.pop()

    while i < end:
        op = buf[i]
        if op in stop_bytes and _MARK not in stack:
            break
        if byref and op not in _PATH_OPENERS:
            raise Unsupported("by-reference operand form")
        if op in _FIXED_WIDTH or op in (S.STR, S.STR2):
            node, i = _literal(buf, i, end, syms)
            stack.append(node)
        elif op in _PATH_OPENERS:
            text, i = _path(buf, i, end, syms, stack)
            stack.append(L.Sym(("@" if byref else "") + text))
            byref = False
        elif op == S.CALL_OPEN:
            stack.append(_MARK)
            i += 1
        elif op == 0x00:
            i += 1                       # the next argument is a plain variable
        elif op == _BYREF:
            byref = True
            i += 1
        elif op == S.EMPTY_ARG:
            stack.append(L.EmptyArg())
            i += 1
        elif op in _SKIPS:
            # a jump past operands that need no evaluation; AND's and OR's lands on the
            # operator that joins the left value on the stack to the one it skips
            if i + 3 > end or i + 2 + u16(buf, i + 1) >= end:
                raise Unsupported("skip past the expression end")
            if op in (S.SC_AND, S.SC_OR):
                applies[i + 2 + u16(buf, i + 1)] = (
                    S.AND_APPLY if op == S.SC_AND else S.OR_APPLY, len(stack) + 1)
            i += 3
        elif op == S.BINARY and buf[i + 1:i + 4] == b"\x02\x1a\x0e":
            i += 2                       # ICASE's absent default
        elif op == S.PAREN:
            stack.append(L.Paren(pop()))
            i += 1
        elif op == S.NEG:
            stack.append(L.Neg(pop()))
            i += 1
        elif op == S.NOT:
            stack.append(L.Not(pop()))
            i += 1
        elif op in L._BINOP:
            right, left = pop(), pop()
            stack.append(L.Bin(L._BINOP[op], left, right))
            i += 1
        elif op in (S.AND_APPLY, S.OR_APPLY):
            if applies.pop(i, (op, len(stack))) != (op, len(stack)):
                raise Unsupported("short-circuit apply opcode mismatch")
            right, left = pop(), pop()
            stack.append(L.ShortCircuit("AND" if op == S.AND_APPLY else "OR", left, right))
            i += 1
        elif buf[i:end].startswith(_ARRAY_OPERANDS):
            i += 2 if op == S.ESCAPE else 1
            if i >= end or buf[i] != S.SYM:
                raise Unsupported("array operand mark without an array")
        elif op in (S.ESCAPE, S.X1A_ESCAPE):
            if i + 2 > end:
                raise Unsupported("builtin closer truncated")
            kind = "builtin" if op == S.ESCAPE else "x1a_builtin"
            if op == S.ESCAPE and (buf[i + 1] in S.SQL_SUBQUERY_OPS
                                   or buf[i + 1] in S.SQL_SUBQUERY_QUANT):
                raise Unsupported("subquery operator in a call chain")
            stack.append(_builtin(kind, buf[i + 1], _close(stack, "builtin")))
            i += 2
        elif op in S.BUILTIN_BARE:
            stack.append(_builtin("bare_builtin", op, _close(stack, "builtin")))
            i += 1
        else:
            raise Unsupported("expression opcode 0x%02x" % op)
    if len(stack) != 1 or stack[0] is _MARK or byref or applies:
        raise Unsupported("expression did not resolve to one value")
    return stack[0], i
