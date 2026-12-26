# ABOUTME: Table-driven reader for xBase commands whose clause bank the statement lifter does not cover.
# ABOUTME: Runs only on a statement lifter.dec_statement refused, so it never changes a line that already lifts.
"""The clause grammar of the file, project, menu, window and aggregate commands.

VFP9 stores a command as its lead byte, sometimes an object byte, and a run of clauses.
Every clause is a mark byte followed by an operand, and the compiler writes the clauses in
one fixed order whatever order the source used. The section's symbol table does follow the
source: a name is numbered where it is first written. So the reader takes the clauses off
the wire, notes which new symbol entries each one owns, and writes the clauses back in the
order of those entries. Clauses that introduce no name keep their place in the table below;
either spelling of those compiles to the same bytes.

A mark that is not in a command's table raises Unsupported.
"""

import re
import struct

from foxlift import lifter as L
from foxlift import schemas as S

Unsupported = L.Unsupported
u16 = S.u16
FC, FD, JOIN = S.FC, S.FD, S.ARGJOIN

_COLOR_PAIRS = re.compile(r"COLOR (?!SCHEME|RGB)[A-Z,]")
_NAME = re.compile(r"[^\W\d]\w*(\.[^\W\d]\w*)*")


class Entries(frozenset):
    """Symbol entries of a clause; `read` maps those its operands name to that name."""
    read = {}

    def name(self, idx, syms):
        self.read = {i: str(syms[i]).casefold() for i in idx if i in self}

    def disordered(self, claimed, text):
        """Whether an entry not in `claimed` stands behind a higher one in the clause's text.
        The stream is no measure: it stores the name of a call behind the arguments."""
        at = {}
        for m in _WORDS.finditer(text):
            at.setdefault(m.group(0).casefold(), m.start())
        left = [i for i in self.read if i not in claimed]
        if all(self.read[i] in at for i in left):
            left.sort(key=lambda i: at[self.read[i]])
        return left != sorted(left)


class _Trace:
    """The new symbol entries one clause introduces."""

    def __init__(self, syms):
        self.syms = syms
        self.tap = L._sym_tap()
        self.new = set()

    def spelled(self, text):
        """A bare name is stored as text, yet the compiler numbered its first word, and
        each word a dot joins to it."""
        m = _NAME.search(text)
        for word in m.group(0).split(".") if m else ():
            self.note(_new_entry(self.syms, word))

    def note(self, idx):
        if idx is not None:
            self.new.add(idx)

    def key(self):
        """The entries this clause may have introduced, None when there are none."""
        hi = L._SYM_TABLE_HI
        if hi is not None:
            self.new.update(i for i in self.tap.idx if i > hi)
        if not self.new:
            return None
        entries = Entries(self.new)
        entries.name(self.tap.idx, self.syms)
        return entries


def _new_entry(syms, word):
    """Index of `word` in the section table when no earlier statement can own it."""
    hi = L._SYM_TABLE_HI
    if hi is None:
        return None
    low = word.casefold()
    if L._SYM_SPELLED and low in L._SYM_SPELLED:
        return None
    for i in range(hi + 1, len(syms)):
        if isinstance(syms[i], str) and syms[i].casefold() == low:
            return i
    return None


# ---------- operands ----------------------------------------------------------------------

def read_expr(buf, t, end, syms):
    """`fc <expr> [fd]`, or the bare 16.16 number a fractional coordinate is stored as."""
    if t + 5 <= end and buf[t] == 0xE7:
        node, t = L._dec_fixed_e7(buf, t)
    else:
        node, t = L._fc_group(buf, t, end, syms)
    return L._emit(node), t


def read_list(reader, buf, t, end, syms):
    out = []
    while True:
        text, t = reader(buf, t, end, syms)
        out.append(text)
        if t < end and buf[t] == JOIN:
            t += 1
            continue
        return ", ".join(out), t


def read_ref(buf, t, end, syms):
    """A variable, field, property path or array element written without a group.

    `f7 x` / `f5 0d f7 x` (m.x) / `f4 a f4 b f7 c` / `f6 x <subscripts>` /
    `f4 a e5 b <subscripts> f7 c`, optionally WITH-scoped by a leading `e2`.
    """
    prefix = ""
    if t < end and buf[t] == S.WITHREF:
        prefix, t = ".", t + 1
    elif t + 1 < end and buf[t] == S.WORKAREA_REF and buf[t + 1] == 0x0D:
        prefix, t = "m.", t + 2
    elif t + 1 < end and buf[t] == S.WORKAREA_REF and 1 <= buf[t + 1] <= 10:
        prefix, t = "ABCDEFGHIJ"[buf[t + 1] - 1] + ".", t + 2
    elif t + 1 < end and buf[t] == 0xE1 and buf[t + 1] in S.SYSTEM_OBJECT_REFS:
        prefix, t = S.SYSTEM_OBJECT_REFS[buf[t + 1]] + ".", t + 2
    elif t + 1 < end and buf[t] == S.SYSVAR_READ and buf[t + 1] in S.SYSTEM_VARS:
        return S.SYSTEM_VARS[buf[t + 1]], t + 2
    hops = []
    while t + 3 <= end and buf[t] in (S.MEMBER, S.SYM, S.NAME, S.ARRAY_ELEM_CALL):
        op = buf[t]
        name = L._sym(syms, u16(buf, t + 1))
        t += 3
        if op == S.MEMBER:
            hops.append(name)
            continue
        if op == S.SYM:
            return prefix + ".".join(hops + [name]), t
        dims, close, t = L._dec_declarator_dims(buf, t, end, syms, "element")
        hops.append(L._dims_text(name, dims, close))
        if op == S.NAME:
            return prefix + ".".join(hops), t
    raise Unsupported("reference form unmeasured")


_MENU_NAMES = {}


def _menu_constant(buf, t, end, bank):
    menus = L._MENUS
    table = {"menu": menus.menus, "popup": menus.popups, "bar": menus.bars}[bank]
    name = None
    if t + 1 < end:
        # every slot takes the whole bank: ON BAR ... ACTIVATE POPUP names a bar's submenu
        name = (table.get(buf[t + 1]) or menus.popups.get(buf[t + 1])
                or menus.bars.get(buf[t + 1]))
        if buf[t + 1] == 0xFF and t + 2 < end:
            name, t = menus.wide.get(buf[t + 2]), t + 1
    if name is None:
        raise Unsupported("system-menu %s id unmeasured" % bank)
    return name, t + 2


# A property path or an `m.` variable, which a name slot takes without parentheses.
_PROPERTY = re.compile(r"[\w.]*(\([^\"']*\)|\[[^\"']*\])?(\.[^\W\d]\w*)+")


class Reader:
    """Operand readers that also record what each clause introduced."""

    def __init__(self, buf, end, syms):
        self.buf, self.end, self.syms = buf, end, syms
        self.trace = None
        self.words = set()
        self.targets = 0             # variables in an aggregate's TO list
        self.counts = {}             # entries in each plain expression list

    def expr(self, t):
        text, n = read_expr(self.buf, t, self.end, self.syms)
        if n == self.end and self.buf[t] == FC:
            # the compiler drops the fd that would end the statement
            try:
                read_expr(self.buf, t, self.end - 1, self.syms)
            except (Unsupported, IndexError, struct.error):
                pass
            else:
                if self.buf[n - 1] == FD:
                    raise Unsupported("group closed at the statement end")
        return text, n

    def exprs(self, t):
        self.counts["exprs"] = self._entries(self.expr, t)
        return read_list(read_expr, self.buf, t, self.end, self.syms)

    def last_exprs(self, t):
        return self.exprs(t)

    def _counted(self, t, counts):
        start = t
        n = 0
        while True:
            _text, t = self.expr(t)
            n += 1
            if t < self.end and self.buf[t] == JOIN:
                t += 1
                continue
            break
        if n not in counts:
            raise Unsupported("operand count %d" % n)
        return self.exprs(start)

    def pair(self, t):
        return self._counted(t, (2,))

    def points(self, t):
        return self._counted(t, range(2, 512, 2))

    def one_or_two(self, t):
        return self._counted(t, (1, 2))

    def size(self, t):
        return self._counted(t, (2, 3))

    def font(self, t):
        return self._counted(t, (1, 2, 3))

    def ref(self, t):
        """A variable or field; the slot also takes `(expression)` and a quoted name."""
        if self.buf[t:t + 1] in (b"\xfb", b"\xd9", b"\xfc"):
            return self.ident(t)
        return read_ref(self.buf, t, self.end, self.syms)

    def refs(self, t):
        return self.names(t, self.ref)

    def name(self, t, bank=None):
        """A name slot: bare text, a quoted literal, a group, a reference or a menu id."""
        buf, end = self.buf, self.end
        if t >= end:
            raise Unsupported("command operand missing")
        if buf[t] in (S.STR, S.STR2):
            if t + 3 > end or t + 3 + u16(buf, t + 1) > end:
                raise Unsupported("command operand truncated")
            text, n = L._dec_str_arg(buf, t, end)
            if buf[t] == S.STR:
                if not text or any(c.isspace() for c in text):
                    raise Unsupported("bare file name form")
                self.trace.spelled(text)
                return text, n
            return L._emit(L.Str(text, dq=True)), n
        if buf[t] == FC:
            text, n = self.expr(t)
            if buf[t + 1] == S.SYM and text.isidentifier():
                raise Unsupported("file name group without its parentheses")
            return text, n
        if buf[t] == S.MENU_BAR_ID_MARK and bank:
            return _menu_constant(buf, t, end, bank)
        raise Unsupported("file name form")

    def class_name(self, t):
        """AS: a bare class name is stored in capitals, so other text was quoted."""
        if self.buf[t:t + 1] not in (b"\xfb", b"\xd9"):
            return self.name(t)
        text, n = L._dec_str_arg(self.buf, t, self.end)
        return L._as_class_name(self.buf[t], text), n

    def file(self, t):
        """A name slot whose quoted literal stands in a group."""
        if t < self.end and self.buf[t] == S.STR2:
            raise Unsupported("quoted file name outside its group")
        return self.name(t)

    def ident(self, t, bank=None):
        """A symbol slot: a bare name is a symbol there, so text was a quoted literal."""
        if t < self.end and self.buf[t] == S.STR:
            text, n = L._dec_str_arg(self.buf, t, self.end)
            if n > self.end:
                raise Unsupported("command operand truncated")
            return L._emit(L.Str(text)), n
        if t < self.end and self.buf[t] not in (S.STR2, FC, S.MENU_BAR_ID_MARK):
            return self.ref(t)
        text, n = self.name(t, bank)
        if self.buf[t:t + 2] in (b"\xfc\xf8", b"\xfc\xf9"):
            text = "(%s)" % text       # the compiler folds the parentheses of an integer away
        elif self.buf[t:t + 2] == b"\xfc\xfa":
            pass                       # and marks a decimal it took out of them
        elif self.buf[t] == FC and text[0] not in "('\"[" and text[-1] != ")" \
                and not _PROPERTY.fullmatch(text):
            raise Unsupported("name group without its parentheses")
        return text, n

    def titled(self, t):
        """A window name; the compiler has no answer for an empty one."""
        text, n = self.ident(t)
        if text in ('""', "''"):
            raise Unsupported("empty window name")
        return text, n

    def idents(self, t):
        return self.names(t, self.ident)

    def names(self, t, reader=None):
        out = []
        while True:
            text, t = (reader or self.name)(t)
            out.append(text)
            if t < self.end and self.buf[t] == JOIN:
                t += 1
                continue
            return ", ".join(out), t

    def files_or_empty(self, t):
        """SET PROCEDURE's list, where a place left empty keeps its comma."""
        def one(k):
            return ("", k + 3) if self.buf[k:k + 3] == b"\xfb\x00\x00" else self.name(k)
        text, n = self.names(t, one)
        if not text.strip(", "):
            raise Unsupported("bare file name form")
        return text, n

    def popup(self, t):
        return self.ident(t, "popup")

    def menu(self, t):
        return self.ident(t, "menu")

    def bar(self, t):
        """`06 <bar number group> [c3 <popup>]` behind its own mark."""
        buf, end = self.buf, self.end
        text, t = self.expr(t)
        if t >= end or buf[t] != 0xC3:
            raise Unsupported("BAR OF missing")
        of, t = self.popup(t + 1)
        return "%s OF %s" % (text, of), t

    def pad(self, t):
        text, t = self.ident(t, "bar")
        if t >= self.end or self.buf[t] != 0xC3:
            raise Unsupported("PAD OF missing")
        of, t = self.menu(t + 1)
        return "%s OF %s" % (text, of), t

    def keys(self, t):
        """SORT's key list: a field and its optional `/A`, `/D`, `/C` text."""
        out = []
        while True:
            key, t = self.ref(t)
            if t < self.end and self.buf[t] == S.STR:
                flag, t = L._dec_str_arg(self.buf, t, self.end)
                key += " " + flag
            out.append(key)
            if t < self.end and self.buf[t] == JOIN:
                t += 1
                continue
            return ", ".join(out), t

    def fields(self, t):
        """A FIELDS list: names, or LIKE and EXCEPT skeletons."""
        buf, end = self.buf, self.end
        out = []
        for mark, word in ((0x18, "LIKE"), (0xBC, "EXCEPT")):
            if t < end and buf[t] == mark:
                text, t = self.names(t + 1)
                out.append("%s %s" % (word, text))
        if out:
            return " ".join(out), t
        return self.names(t, self.column)

    def column(self, t):
        """A field name, or `(expression)` that yields one."""
        return self.ref(t)

    def output(self, t):
        """`12 <file>` or `21` behind a TO mark: a text file or the printer."""
        buf, end = self.buf, self.end
        if t < end and buf[t] == 0x12:
            text, t = self.name(t + 1)
            return "FILE " + text, t
        if t < end and buf[t] == 0x21:
            if buf[t + 1:t + 2] == b"\x22":
                return "PRINTER PROMPT", t + 2
            return "PRINTER", t + 1
        raise Unsupported("TO target form")

    def vars(self, t):
        """An aggregate's TO list: variables, or `04` ARRAY and one array."""
        if t < self.end and self.buf[t] == 0x04:
            text, t = self.ref(t + 1)
            return "ARRAY " + text, t
        text, stop = self.refs(t)
        self.targets = self._entries(self.ref, t)
        return text, stop

    def _entries(self, reader, t):
        n = 0
        while True:
            _text, t = reader(t)
            n += 1
            if t >= self.end or self.buf[t] != JOIN:
                return n
            t += 1

    def array(self, t):
        """`04 <array>` behind a FROM mark."""
        if t < self.end and self.buf[t] == 0x04:
            text, t = self.ident(t + 1)
            return "ARRAY " + text, t
        raise Unsupported("FROM ARRAY missing")

    def memvar(self, t):
        """SET TEXTMERGE TO: `c2` MEMVAR and a variable, or a file name."""
        if t < self.end and self.buf[t] == 0xC2:
            text, t = self.ref(t + 1)
            return "MEMVAR " + text, t
        return self.name(t)

    def area(self, t):
        """An IN operand: a work area number and its digit count, a letter, or a table reference."""
        letter = L._dec_area_letter(self.buf, t, self.end, self.syms)
        if letter:
            return letter
        if self.buf[t:t + 1] == b"\xf9" and t + 4 <= self.end:
            return str(u16(self.buf, t + 2)).zfill(self.buf[t + 1]), t + 4
        return self.ident(t)

    def key(self, t):
        """KEY: the stored key text and an optional label expression."""
        if t >= self.end or self.buf[t] != S.STR:
            raise Unsupported("KEY text missing")
        text, t = L._dec_str_arg(self.buf, t, self.end)
        if t < self.end and self.buf[t] == JOIN:
            label, t = self.expr(t + 1)
            text += ", " + label
        return text, t

    def _rgb(self, t, places):
        """(values, next) of an RGB group with that many places, an empty one having no bytes, or None.

        RGB(1,2,3) leaves its last three places out, commas included. RGB(1,2,3),,, and
        RGB(1,2,3,,,) are the same bytes."""
        values, t = [], t + 1
        for k in range(places):
            if k:
                if self.buf[t:t + 1] != bytes([JOIN]) or t >= self.end:
                    return None
                t += 1
            value = ""
            if t < self.end and self.buf[t] == FC:
                value, t = self.expr(t)
            values.append(value)
        return values, t

    def colors(self, t):
        """COLOR's list: letter pairs and RGB groups with empty places between them, or one
        string or `(expression)` for the whole list."""
        buf, out = self.buf, []
        if t < self.end and buf[t] in (FC, S.STR, S.STR2):
            return self.ident(t)
        while True:
            if buf[t:t + 2] == b"\xf8\x03" and t + 3 <= self.end:
                out.append(L._window_color_pair(buf[t + 2]))
                t += 3
            elif buf[t:t + 1] == b"\x42":
                group = self._rgb(t, 6)
                if group is None or (not group[0][-1] and buf[group[1]:group[1] + 1] in (b"\xf8", b"\x42")):
                    group = self._rgb(t, 3)
                    if group is None:
                        raise Unsupported("COLOR RGB form")
                values, t = group
                out.append("RGB(%s)" % ", ".join(values))
            elif buf[t:t + 1] == bytes([FC]):
                raise Unsupported("COLOR RGB form")
            else:
                out.append("")
            if t < self.end and buf[t] == JOIN:
                t += 1
                continue
            break
        if len(out) == 1 and not out[0]:
            raise Unsupported("COLOR without a pair")
        return ",".join(out), t

    def declared(self, t):
        """A parameter or variable name; a quoted one is stored as text."""
        if t < self.end and self.buf[t] in (S.STR, S.STR2):
            text, n = L._dec_str_arg(self.buf, t, self.end)
            if n > self.end:
                raise Unsupported("command operand truncated")
            return L._emit(L.Str(text, dq=self.buf[t] == S.STR2)), n
        if self.buf[t:t + 1] == bytes([S.WORKAREA_REF]) and self.buf[t + 1:t + 2] != b"\x0d":
            raise Unsupported("declared name in a work area")
        return self.column(t)

    def declareds(self, t):
        return self.names(t, self.declared)

    def referenced(self, t):
        """REFERENCES: the parent table and the TAG written behind it."""
        text, t = self.ident(t)
        if t < self.end and self.buf[t] == S.SQL_SET_MARK:
            tag, t = self.ident(t + 1)
            text += " TAG " + tag
        return text, t

    def delimited(self, t):
        """`[d1 <delimiter>] [d1 bf <separator>]`: the two WITH clauses of DELIMITED."""
        buf, out = self.buf, []
        while t + 2 < self.end and buf[t] == S.COPY_DELIM_WITH:
            t += 1
            word = "WITH "
            if buf[t] == S.COPY_DELIM_WORD:
                t += 1
                if buf[t] in S.COPY_DELIM_WORDS:
                    out.append(word + S.COPY_DELIM_WORDS[buf[t]])
                    t += 1
                    continue
                word += "CHARACTER "
            if t >= self.end or buf[t] != S.STR:
                raise Unsupported("DELIMITED form")
            text, t = L._dec_delimiter(buf, t, self.end)
            out.append(word + L._delimiter_text(text))
        if t > self.end:
            raise Unsupported("command operand truncated")
        if len(out) > 2:
            raise Unsupported("DELIMITED form")
        return " ".join(out), t

    def field_rules(self, t):
        """SET FIELDS TO: field names and `name = expression` calculated fields."""
        def one(k):
            text, k = self.ident(k)
            if k < self.end and self.buf[k] == S.EQ:
                value, k = self.expr(k + 1)
                text += " = " + value
            return text, k
        return self.names(t, one)

    def libraries(self, t):
        """SET CLASSLIB TO: library names, each with its ALIAS."""
        def one(k):
            text, k = self.name(k)
            if k < self.end and self.buf[k] == 0x02:
                alias, k = self.ident(k + 1)
                text += " ALIAS " + alias
            return text, k
        return self.names(t, one)

    def area_letter(self, t):
        """UPDATE ... FROM a: the letter of one of the first ten work areas."""
        return L._dec_area_letter(self.buf, t, self.end, self.syms) or self.ident(t)

    def areas(self, t):
        """SET SKIP TO: work areas, each a letter, a number, a name or an expression."""
        return self.names(t, lambda k: self.expr(k) if self.buf[k:k + 1] == b"\xfc" else self.area(k))

    def export_type(self, t):
        if t < self.end and self.buf[t] in S.EXPORT_TYPE_WORDS:
            return S.EXPORT_TYPE_WORDS[self.buf[t]], t + 1
        raise Unsupported("EXPORT type word")

    def import_type(self, t):
        if t < self.end and self.buf[t] in S.IMPORT_BARE_TYPE_WORDS:
            return S.IMPORT_BARE_TYPE_WORDS[self.buf[t]], t + 1
        raise Unsupported("IMPORT type word")

    def ref_or_expr(self, t):
        return self.expr(t) if t < self.end and self.buf[t] == FC else self.ref(t)

    def field(self, t):
        """A field, never a memory variable."""
        if self.buf[t:t + 2] == bytes([S.WORKAREA_REF, 0x0D]):
            raise Unsupported("memory variable in a field slot")
        return self.ref_or_expr(t)

    def get_slot(self, t):
        """SHOW GET's variable, with the button number a comma adds."""
        text, t = self.ref_or_expr(t)
        if t < self.end and self.buf[t] == JOIN:
            button, t = self.expr(t + 1)
            text += ", " + button
        return text, t

    def key_range(self, t):
        """RANGE low, high with either side left out."""
        low = high = ""
        if t < self.end and self.buf[t] == FC:
            low, t = self.expr(t)
        if t >= self.end or self.buf[t] != JOIN:      # stored even for `RANGE low`
            raise Unsupported("SET KEY RANGE comma missing")
        t += 1
        if t < self.end and self.buf[t] == FC:
            high, t = self.expr(t)
            return "%s, %s" % (low, high), t
        return low, t

    def delimiters(self, t):
        left, t = self.expr(t)
        if t < self.end and self.buf[t] == JOIN:
            t += 1
            if t < self.end:
                right, t = self.expr(t)
                left += ", " + right
        return left, t

    def puts(self, t):
        """`field WITH value [, ...]`."""
        out = []
        while True:
            field, t = self.ref(t)
            if t >= self.end or self.buf[t] != S.REPLACE_WITH:
                raise Unsupported("REPLACE WITH missing")
            value, t = self.expr(t + 1)
            out.append("%s WITH %s" % (field, value))
            if t < self.end and self.buf[t] == JOIN:
                t += 1
                continue
            return ", ".join(out), t

    def item_font(self, t):
        """FONT name [, size]; a further group belongs to the next item."""
        text, t = self.expr(t)
        if self.buf[t:t + 2] == bytes([JOIN, FC]):
            size, t = self.expr(t + 1)
            text += ", " + size
        return text, t

    def slots(self, t):
        """`<count> <item> [07 <item>]`: what `?`, LIST and DISPLAY print."""
        if t >= self.end:
            raise Unsupported("print count missing")
        count, t = self.buf[t], t + 1
        out = []
        for k in range(count):
            if k:
                if t >= self.end or self.buf[t] != JOIN:
                    raise Unsupported("print item missing")
                t += 1
            text, t = (self.expr(t) if self.buf[t:t + 1] == b"\xfc"
                       else read_ref(self.buf, t, self.end, self.syms))
            for mark, word, kind in ((S.PRINT_FUNC_MARK, "FUNCTION", self.expr),
                                     (S.PRINT_PIC_MARK, "PICTURE", self.expr),
                                     (S.PRINT_AT_MARK, "AT", self.expr),
                                     (S.PRINT_FONT_MARK, "FONT", self.item_font),
                                     (S.PRINT_STYLE_MARK, "STYLE", self.expr)):
                if t < self.end and self.buf[t] == mark:
                    clause, t = kind(t + 1)
                    text += " %s %s" % (word, clause)
            out.append(text)
        return ", ".join(out), t

    def idents_or_all(self, t):
        if t < self.end and self.buf[t] == 0x03:
            return "ALL", t + 1
        return self.names(t, lambda k: self.ident(k, "menu"))

    def pad_name(self, t):
        return self.ident(t, "bar")

    def handler(self, t):
        text, t = L._on_handler_text(self.buf, t, self.end)
        return text, t


# ---------- the clause tables --------------------------------------------------------------
# One row per clause: mark bytes, source word, operand reader name (None for a bare flag).
# Rows stand in the order the clauses are written when the symbol table cannot tell.

_SCOPE = [(b"\x03", "ALL", None), (b"\x24", "REST", None),
          (b"\x1e", "NEXT", "expr"), (b"\x23", "RECORD", "expr")]
_COND = [(b"\x13", "FOR", "expr"), (b"\x2b", "WHILE", "expr")]
_NOOPT = [(b"\x30", "NOOPTIMIZE", None), (b"\x2f", "OPTIMIZE", None)]
_LISTING = [(b"\x18", "LIKE", "name"), (b"\x28", "TO", "output"),
            (b"\x01", "ADDITIVE", None), (b"\x39", "NOCONSOLE", None)]
_NOWAIT = [(b"\x3a", "NOWAIT", None)]
_SAVE = [(b"\x25", "SAVE", None)]
_DESIGNER = _NOWAIT + _SAVE
_DESIGNER_IN = [(b"\x2c", "WINDOW", "ident"), (b"\x16", "IN", "window_parent")] + _DESIGNER
_DESIGN_WINDOWS = [(b"\xc5", "NOENVIRONMENT", None)] + _DESIGNER_IN

_LIKE_OBJECTS = {0x1B, 0x2E}      # MEMORY and OBJECTS take LIKE
_LIST_OBJECTS = {0x1B: "MEMORY", 0x2E: "OBJECTS", 0xCB: "STATUS", 0x12: "FILES",
                 0xBE: "PROCEDURES", 0xD1: "CONNECTIONS", 0xC4: "VIEWS",
                 0xC2: "DATABASE", 0x56: "DLLS"}

# prefix bytes -> (command words, name of the operand reader right behind them, clauses)
COMMANDS = {
    b"\x49": ("SORT", None, [
        (b"\x20", "ON", "keys"), (b"\x28", "TO", "name"),
        (b"\xbd", "ASCENDING", None), (b"\x3c", "DESCENDING", None)]
        + _SCOPE + [(b"\x11", "FIELDS", "fields")] + _COND + _NOOPT),
    b"\x4e": ("TOTAL", None, [
        (b"\x20", "ON", "expr"), (b"\x28", "TO", "name")]
        + _SCOPE + [(b"\x11", "FIELDS", "fields")] + _COND + _NOOPT),
    b"\x4b": ("SUM", None, [(b"", "", "last_exprs")] + _SCOPE + _COND
              + [(b"\x28", "TO", "vars")] + _NOOPT),
    b"\x08": ("AVERAGE", None, [(b"", "", "last_exprs")] + _SCOPE + _COND
              + [(b"\x28", "TO", "vars")] + _NOOPT),
    b"\x7a\x2c": ("MOVE WINDOW", "ident", [
        (b"\x28", "TO", "pair"), (b"\x38", "BY", "pair")]),
    b"\x33": ("PACK", None, [(b"\x1b", "MEMO", None), (b"\x31", "DBF", None),
                             (b"", "", "name"), (b"\x16", "IN", "ident")]),
    b"\x33\xc2": ("PACK DATABASE", None, []),
    b"\x14\xc2": ("DELETE DATABASE", "name", [
        (b"\xcd", "DELETETABLES", None), (b"\xc4", "RECYCLE", None)]),
    b"\x14\xca": ("DELETE TAG", "idents", [(b"\xc3", "OF", "name")]),
    b"\x0f\x1b": ("CLOSE MEMO", None, [(b"\x03", "ALL", None), (b"", "", "refs")]),
    b"\xab\x31": ("FREE TABLE", "name", []),
    b"\xa0\xc2": ("VALIDATE DATABASE", None, [
        (b"\xc8", "RECOVER", None), (b"\x28", "TO", "output"),
        (b"\x39", "NOCONSOLE", None)]),
    b"\x11\xbe": ("COPY PROCEDURES", None, [(b"\x28", "TO", "name"), (b"\xc0", "EXTENDED", None)]),
    b"\x06\xbe": ("APPEND PROCEDURES", None, [
        (b"\x15", "FROM", "name"), (b"\xc5", "OVERWRITE", None), (b"\x51", "AS", "expr")]),
    b"\x5a": ("UNLOCK", None, [(b"\x23", "RECORD", "expr"), (b"\x16", "IN", "area")]),
    b"\x96\x4f": ("ADD CLASS", "ident", [
        (b"\xc3", "OF", "name"), (b"\x28", "TO", "name"), (b"\xc5", "OVERWRITE", None)]),
    b"\x11\xc1": ("COPY INDEXES", "names", [(b"\x28", "TO", "name")]),
    b"\x11\xca": ("COPY TAG", "ident", [(b"\xc3", "OF", "name"), (b"\x28", "TO", "name")]),
    b"\x3c": ("RELEASE", "refs", []),
    b"\x72\xbc": ("INSERT INTO", "name", [(b"\x15", "FROM", "array")]),
    b"\x06\x15\x04": ("APPEND FROM ARRAY", "ident", [
        (b"\x13", "FOR", "expr"), (b"\x11", "FIELDS", "fields")]),
    b"\x68\x31": ("CREATE TABLE", "name", [
        (b"\x4a", "NAME", "name"), (b"\x15", "FROM", "array")]),
    b"\x68\xbd": ("CREATE CURSOR", "name", [(b"\x15", "FROM", "array")]),
    b"\x5e": ("SCATTER", None, [
        (b"\x11", "FIELDS", "fields"), (b"\x28", "TO", "ref"), (b"\xc2", "MEMVAR", None),
        (b"\x1b", "MEMO", None),
        (b"\x08", "BLANK", None), (b"\x4a", "NAME", "ref"), (b"\x01", "ADDITIVE", None)]),
    b"\x5f": ("GATHER", None, [
        (b"\x15", "FROM", "ref"), (b"\x4a", "NAME", "ref"), (b"\xc2", "MEMVAR", None),
        (b"\x11", "FIELDS", "fields"), (b"\x1b", "MEMO", None)]),
    b"\x74\xc6": ("ACTIVATE POPUP", "popup", [
        (b"\x05", "AT", "pair"), (b"\x06", "BAR", "expr"),
        (b"\x3a", "NOWAIT", None), (b"\x24", "REST", None)]),
    b"\x47\x62\x28": ("SET LIBRARY TO", "names", [(b"\x01", "ADDITIVE", None)]),
    b"\x47\x60": ("SET TEXTMERGE", None, [
        (b"\x20", "ON", None), (b"\x1f", "OFF", None), (b"\x28", "TO", "memvar"),
        (b"\x01", "ADDITIVE", None), (b"\xce", "NOSHOW", None), (b"\xca", "SHOW", None)]),
    b"\x47\x5b": ("SET BRSTATUS", None, [(b"\x20", "ON", None), (b"\x1f", "OFF", None)]),
    b"\x2f\xc5": ("MODIFY PROJECT", "?name", [(b"\x16", "IN", "ident")] + _DESIGNER + [
        (b"\xce", "NOSHOW", None), (b"\x5d", "NOPROJECTHOOK", None)]),
    b"\x2f\x26": ("MODIFY FORM", "?name", [
        (b"\xcb", "METHOD", "ident"), (b"\x16", "IN", "ident")] + _DESIGNER),
    b"\x2f\x4f": ("MODIFY CLASS", "?name", [
        (b"\xc3", "OF", "name")] + _DESIGNER + [(b"\xcb", "METHOD", "ident")]),
    b"\x2f\xd5": ("MODIFY GENERAL", "refs_or_name", [(b"\xc5", "NOMODIFY", None)] + _NOWAIT
                  + [(b"\x2c", "WINDOW", "ident"), (b"\x16", "IN", "ident")]),
    b"\x2f\x1b": ("MODIFY MEMO", "refs_or_name", [
        (b"\xc5", "NOEDIT", None), (b"\xca", "NOMENU", None), (b"\xc7", "RANGE", "one_or_two"),
        (b"\x2c", "WINDOW", "ident"), (b"\x16", "IN", "ident")] + _DESIGNER),
    b"\x2f\x33": ("MODIFY REPORT", "?name", _DESIGN_WINDOWS),
    b"\x2f\x32": ("MODIFY LABEL", "?name", _DESIGN_WINDOWS),
    b"\x13\x33": ("CREATE REPORT", "?name", [
        (b"\x15", "FROM", "name"), (b"\x14", "FORM", None), (b"\xd5", "COLUMN", None),
        (b"\x11", "FIELDS", "fields"), (b"\x02", "ALIAS", None),
        (b"\xc6", "NOOVERWRITE", None), (b"\xd4", "WIDTH", "expr"),
    ] + _DESIGNER_IN),
    b"\x13\x32": ("CREATE LABEL", "?name", _DESIGNER_IN),
    b"\x13\x1c": ("CREATE MENU", "?name", _DESIGNER_IN),
    b"\x13\x4c": ("CREATE QUERY", "?name", _DESIGNER_IN),
    b"\x13\xc5": ("CREATE PROJECT", "?name", _DESIGNER_IN + [
        (b"\xce", "NOSHOW", None), (b"\x5d", "NOPROJECTHOOK", None)]),
    b"\x13\xd1": ("CREATE CONNECTION", "?name", [
        (b"\xc8", "DATASOURCE", "name"), (b"\xcb", "USERID", "name"),
        (b"\xca", "PASSWORD", "name"), (b"\xc2", "DATABASE", "name"),
        (b"\xd0", "CONNSTRING", "expr"), (b"\xcc", "?", None)]),
    b"\x13\xc1\x20": ("CREATE TRIGGER ON", "name", [
        (b"\x13\xcd", "FOR DELETE", None), (b"\x13\xd6", "FOR INSERT", None),
        (b"\x13\xce", "FOR UPDATE", None), (b"\x51", "AS", "expr")]),
    b"\x7b\x06": ("ON BAR", "bar", [(b"\xfb\x00\x00", "", None)]),
    b"\x7b\xbc": ("ON PAD", "pad", [(b"\xfb\x00\x00", "", None)]),
    b"\x7b\xd0\xc6": ("ON SELECTION POPUP", "popup_or_all", [(b"\xfb\x00\x00", "", None)]),
    b"\x7b\xd0\x1c": ("ON SELECTION MENU", "menu_or_all", [(b"\xfb\x00\x00", "", None)]),
    b"\x31\xd0\x1c": ("ON SELECTION MENU", "menu_or_all", [(b"", "", "handler")]),
    b"\x31\x06": ("ON BAR", "bar", [(b"\xbc\xc6", "ACTIVATE POPUP", "popup"),
                                    (b"\xbc\x1c", "ACTIVATE MENU", "menu")]),
}
for _lead, _verb in ((0x2B, "LIST"), (0x17, "DISPLAY")):
    for _kind, _word in _LIST_OBJECTS.items():
        COMMANDS[bytes([_lead, _kind])] = (
            "%s %s" % (_verb, _word), None,
            _LISTING if _kind in _LIKE_OBJECTS else _LISTING[1:])
# BROWSEIME is the same id as BROWSEIMECONTROL, and SET DISPLAY TO CGA the same mark as VGA25.
for _sid, _word in ((0x56, "BLINK"), (0x25, "MENU"), (0x3F, "INSTRUCT"), (0x52, "SHADOWS"), (0x34, "TITLES"),
                    (0x95, "VARCHARMAPPING"), (0x6F, "MACDESKTOP"), (0x8D, "BROWSEIMECONTROL")):
    for _mark, _state in ((0x20, "ON"), (0x1F, "OFF")):
        COMMANDS[bytes([0x47, _sid, _mark])] = ("SET %s %s" % (_word, _state), None, [])
for _sid, _word, _values in (
        (0x3D, "BORDER", {0xD2: "SINGLE", 0x0F: "DOUBLE", 0xD0: "PANEL", 0xCB: "NONE"}),
        (0x4F, "DISPLAY", {0xBC: "VGA25", 0xC0: "VGA50", 0xBD: "EGA43", 0x0D: "COLOR", 0xBE: "MONO"})):
    for _mark, _value in _values.items():
        COMMANDS[bytes([0x47, _sid, 0x28, _mark])] = (
            "SET %s TO %s" % (_word, _value), None, [])
COMMANDS[b"\x47\x3d\x28"] = ("SET BORDER TO", "exprs", [])
COMMANDS[b"\x47\x03\x28"] = ("SET CARRY TO", "refs", [(b"\x01", "ADDITIVE", None)])
COMMANDS[b"\x47\x3e\x28"] = ("SET CLOCK TO", "pair", [])
COMMANDS[b"\x47\x8a\x28"] = ("SET DEBUGOUT TO", "name", [(b"\x01", "ADDITIVE", None)])

_ENABLED = [(b"\xd6", "ENABLE", None), (b"\xbf", "DISABLE", None)]
_LEVEL = [(b"\xc3", "LEVEL", "expr")]
_SCHEME = [(b"\x0d\x4e", "COLOR SCHEME", "exprs")]
_PROMPT = [(b"\x22", "PROMPT", "expr")]
_DIRECTION = [(b"\xbd", "ASCENDING", None), (b"\x3c", "DESCENDING", None)]
_ADDITIVE = [(b"\x01", "ADDITIVE", None)]
_LOOK = [(b"\x40", "FONT", "font"), (b"\x41", "STYLE", "expr")]
_PLACES = [(b"\x28", "TO", "pair"), (b"\x38", "BY", "pair")]
_FILE_TYPES = [(_type + bytes([_m]), _word + _w, "delimited" if _m == 0xBE else None)
               for _type, _word in ((b"", ""), (b"\xd4", "TYPE "))
               for _m, _w in list(S.FILE_TYPE_WORDS.items()) + [(0xBA, "XL8")]]
_EDITOR = [
    (b"\xc5", "NOEDIT", None), (b"\xca", "NOMENU", None), (b"\xc7", "RANGE", "one_or_two"),
    (b"\x2c", "WINDOW", "ident"), (b"\x16", "IN", "window_parent"), (b"\x51", "AS", "expr"),
    (b"\x3a", "NOWAIT", None), (b"\xcf", "SAME", None), (b"\x25", "SAVE", None)]
_WINDOW = [
    (b"\x15", "FROM", "window_from"), (b"\x05", "AT", "window_from"), (b"\xd3", "SIZE", "pair"),
    (b"\x4a", "NAME", "ident"), (b"\x16", "IN", "window_parent"),
    (b"\xc4\x12", "ICON FILE", "name"), (b"\xd6\x12", "FILL FILE", "name"),
    (b"\xd6", "FILL", "expr"), (b"\x27", "TITLE", "expr"), (b"\xc0", "FOOTER", "expr")] \
    + _LOOK + _SCHEME \
    + [(bytes([_m]), _w, None) for _m, _w in S.DEFINE_WINDOW_ATTRS.items()] \
    + [(b"\xc9", "NOMDI", None), (b"\xcd", "NOSHADOW", None), (b"\x0d", "COLOR", "colors")]
for _lead, _verb in ((0x80, "SHOW"), (0x87, "HIDE")):
    COMMANDS[bytes([_lead, 0x1C])] = ("%s MENU" % _verb, None, [
        (b"", "", "idents_or_all"), (b"\xbc", "PAD", "pad_name")] + _SAVE)
    COMMANDS[bytes([_lead, 0xC6])] = ("%s POPUP" % _verb, None,
                                      [(b"", "", "idents_or_all")] + _SAVE)
    COMMANDS[bytes([_lead, 0x2C])] = ("%s WINDOW" % _verb, None, [
        (b"", "", "idents_or_all"), (b"\x16", "IN WINDOW", "ident"),
        (b"\xc4", "REFRESH", None), (b"\x29", "TOP", None), (b"\x36", "BOTTOM", None),
        (b"\xcf", "SAME", None)] + _SAVE)
    COMMANDS[bytes([_lead, 0x2E])] = ("%s OBJECT" % _verb, "expr",
                                      _ENABLED + _LEVEL + _PROMPT + _SCHEME + [(b"\x0d", "COLOR", "colors")])
COMMANDS.update({
    b"\x87\xc2": ("HIDE GETS", None, []),
    b"\x11\x28\x04": ("COPY TO ARRAY", "ident", [(b"\x11", "FIELDS", "fields")]
                     + _SCOPE + _COND + _NOOPT),
    b"\x8c\x2c": ("ZOOM WINDOW", "titled", [
        (bytes([_m]), _w, None) for _m, _w in S.ZOOM_WINDOW_MODES.items()] + [
        (b"\xbc", "AUTO", None), (b"\x05", "AT", "pair"), (b"\x15", "FROM", "pair"),
        (b"\x28", "TO", "pair"),
        (b"\xd3", "SIZE", "pair")]),
    b"\x17\x12": ("DISPLAY FILES", None, [(b"\x20", "ON", "name"), (b"\x18", "LIKE", "name"),
                                          (b"\x28", "TO", "output"), (b"\x39", "NOCONSOLE", None),
                                          (b"", "", "name")]),
    b"\x47\x89\x28": ("SET EVENTLIST TO", "refs", _ADDITIVE),
    b"\x47\x87\x28": ("SET EVENTTRACKING TO", "name", _ADDITIVE),
    b"\x47\x87\x22": ("SET EVENTTRACKING PROMPT", None, []),
    b"\x47\x12\x28": ("SET DOHISTORY TO", "name", _ADDITIVE),
    b"\x47\x18\x28\x03": ("SET FIELDS TO ALL", None, [
        (b"\x18", "LIKE", "name"), (b"\xbc", "EXCEPT", "name")]),
    b"\x47\x63\xbc\x28": ("SET HELPFILTER AUTOMATIC TO", "?expr", []),
    b"\x47\x21\x28": ("SET INDEX TO", "names", [
        (b"\xc3", "ORDER", "name"), (b"\xc3", "OF", "name")] + _DIRECTION + _ADDITIVE),
    b"\x47\x21\x28\xcc": ("SET INDEX TO ?", None, []),
    b"\x47\x79\x28": ("SET KEY TO", None, [(b"", "", "expr"), (b"\xc7", "RANGE", "key_range"),
                                           (b"\x16", "IN", "area")]),
    b"\x47\x26\x28": ("SET MESSAGE TO", "expr", [
        (b"\x58", "LEFT", None), (b"\xbd", "CENTER", None), (b"\x59", "RIGHT", None)]),
    b"\x47\x26\x2c": ("SET MESSAGE WINDOW", "?ident", []),
    b"\x47\x2a\x40": ("SET PRINTER FONT", "font", [(b"\x41", "STYLE", "expr")]),
    b"\x47\x4d\x28": ("SET REPROCESS TO", "expr", [(b"\xd4", "SYSTEM", None)]),
    b"\x47\x30\xce\x28": ("SET STATUS TIMEOUT TO", "?expr", []),
    b"\x47\x60\xbe": ("SET TEXTMERGE DELIMITERS TO", "delimiters", []),
    b"\x47\x4c\xc3\x1b\x28": ("SET WINDOW OF MEMO TO", "?ident", []),
    b"\x47\x6e\x28": ("SET XCMDFILE TO", "?name", []),
    b"\x60": ("SCROLL", "exprs", []),
    b"\x3c\x52\x02": ("RELEASE CLASSLIB ALIAS", "refs", []),
    b"\x74\x2c": ("ACTIVATE WINDOW", None, [
        (b"", "", "idents_or_all"), (b"\x16", "IN WINDOW", "ident"), (b"\x29", "TOP", None),
        (b"\x36", "BOTTOM", None), (b"\xcf", "SAME", None), (b"\xce", "NOSHOW", None)]),
    b"\x57": ("IMPORT", None, [
        (b"\x15", "FROM", "name"), (b"\xc2", "DATABASE", "name"), (b"\x4a", "NAME", "name"),
        (b"\xd4", "TYPE", "import_type"), (b"\xd6", "SHEET", "name"), (b"\x51", "AS", "expr")]),
    b"\x31\xc6": ("ON POPUP", "popup_or_all", [(b"", "", "handler")]),
    b"\x31\x17\x10": ("ON KEY =", "expr", [(b"", "", "handler")]),
    b"\x7b\x17\x10": ("ON KEY =", "expr", [(b"", "", "handler")]),
    b"\x31\xc1": ("ON APLABOUT", None, [(b"", "", "handler")]),
    b"\x7b\xc1": ("ON APLABOUT", None, [(b"", "", "handler")]),
    b"\x31\xc2": ("ON MACHELP", None, [(b"", "", "handler")]),
    b"\x7b\xc2": ("ON MACHELP", None, [(b"", "", "handler")]),
    b"\x31\xca\xc6": ("ON EXIT POPUP", "popup", [(b"", "", "handler")]),
    b"\x7b\xca\xc6": ("ON EXIT POPUP", "popup", [(b"", "", "handler")]),
    b"\x31\xca\x1c": ("ON EXIT MENU", "popup", [(b"", "", "handler")]),
    b"\x7b\xca\x1c": ("ON EXIT MENU", "popup", [(b"", "", "handler")]),
    b"\x31\xca\x06": ("ON EXIT BAR", "expr", [(b"\xc3", "OF", "popup"), (b"", "", "handler")]),
    b"\x7b\xca\x06": ("ON EXIT BAR", "expr", [(b"\xc3", "OF", "popup"), (b"", "", "handler")]),
    b"\x31\xca\xbc": ("ON EXIT PAD", "popup", [(b"\xc3", "OF", "popup"), (b"", "", "handler")]),
    b"\x7b\xca\xbc": ("ON EXIT PAD", "popup", [(b"\xc3", "OF", "popup"), (b"", "", "handler")]),
    b"\x47\x93": ("SET REPORTBEHAVIOR", None, []),
    b"\x47\x4e\x28": ("SET SKIP TO", "areas", []),
    b"\x31\xbe\x05\xc1": ("ON PAGE AT LINE", "expr", [(b"", "", "handler")]),
    b"\x31\xbe": ("ON PAGE", None, [(b"", "", "handler")]),
    b"\x8a\xc6": ("PUSH POPUP", "idents_or_all", []),
    b"\x8b\xc6": ("POP POPUP", "idents_or_all", []),
    b"\x52": ("WAIT", None, [
        (b"", "", "expr"), (b"\x28", "TO", "ref"), (b"\x2c\x05", "WINDOW AT", "pair"),
        (b"\x2c", "WINDOW", None), (b"\xd0", "NOCLEAR", None), (b"\x3a", "NOWAIT", None),
        (b"\xce", "TIMEOUT", "expr")]),
    b"\x15": ("DIMENSION", "declareds", [(b"\x51", "AS", "class_name"), (b"\xc3", "OF", "name")]),
    b"\x0f\x21": ("CLOSE PRINTER", None, []),
    b"\x40\x2c": ("RESTORE WINDOW", None, [
        (b"", "", "idents_or_all"), (b"\x15\x1b", "FROM MEMO", "ref"), (b"\x15", "FROM", "name")]),
    b"\x44\x2c": ("SAVE WINDOW", None, [
        (b"", "", "idents_or_all"), (b"\x28\x1b", "TO MEMO", "ref"), (b"\x28", "TO", "name")]),
    b"\x44\x28": ("SAVE TO", "name", [(b"\x03", "ALL", None)]),
    b"\x50": ("UPDATE", None, [
        (b"\x20", "ON", "ref"), (b"\x15", "FROM", "area_letter"), (b"\xc3", "REPLACE", "puts"),
        (b"\xc2", "RANDOM", None)]),
    b"\x29": ("JOIN", None, [
        (b"\xd1", "WITH", "area_letter"), (b"\x28", "TO", "name"), (b"\x13", "FOR", "expr"),
        (b"\x11", "FIELDS", "fields")] + _NOOPT),
    b"\x81\x1a": ("PLAY MACRO", "name", [(b"\xce", "TIME", "expr")]),
    b"\x83": ("COMPILE", None, [
        (bytes([_m]), _w, None) for _m, _w in S.COMPILE_KINDS.items()] + [
        (b"", "", "name"), (b"\x03", "ALL", None), (b"\xbc", "ENCRYPT", None),
        (b"\xc4", "NODEBUG", None), (b"\x51", "AS", "expr")]),
    b"\x0a": ("CALL", "name", [(b"\xd1", "WITH", "ref_or_expr")]),
    b"\x3a": ("RECALL", None, _SCOPE + _COND + _NOOPT + [(b"\x16", "IN", "area")]),
    b"\x4f": ("TYPE", None, [
        (b"", "", "name"), (b"\xd5", "AUTO", None), (b"\xbc", "WRAP", None),
        (b"\x28", "TO", "output"), (b"\xbe", "NUMBER", None)]),
    b"\x80\xc2": ("SHOW GETS", None, _ENABLED + _LEVEL + [
        (b"\x1f", "OFF", None), (b"\xc4", "ONLY", None), (b"\x2c", "WINDOW", "ident"),
        (b"\x19", "LOCK", None)] + _SCHEME + [(b"\x0d", "COLOR", "colors")]),
    b"\x80\xc1": ("SHOW GET", "get_slot", _ENABLED + _LEVEL + _PROMPT + _SCHEME + [(b"\x0d", "COLOR", "colors")]),
    b"\x89\xc6": ("SIZE POPUP", "popup", _PLACES),
    b"\x89\x2c": ("SIZE WINDOW", "ident", _PLACES),
    b"\x56\x28": ("EXPORT TO", "name", [
        (b"\x11", "FIELDS", "fields"), (b"\xd4", "TYPE", "export_type"),
        (b"\x51", "AS", "expr")] + [
        (bytes([_m]), _w, None) for _m, _w in S.EXPORT_BARE_TYPE_WORDS.items()] + _SCOPE + _COND + _NOOPT),
    b"\x6a\xbe": ("DROP PROCEDURE", "ident", []),
    b"\x6a\x31": ("DROP TABLE", "name", [(b"\xc4", "RECYCLE", None)]),
    b"\x5b": ("FLUSH", "?name", [(b"\xca", "FORCE", None)]),
    b"\x3d": ("RENAME", "name", [(b"\x28", "TO", "name")]),
    b"\x3d\x4f": ("RENAME CLASS", "ident", [(b"\xc3", "OF", "name"), (b"\x28", "TO", "name")]),
    b"\x82": ("GETEXPR", None, [(b"", "", "expr"), (b"\x28", "TO", "ref_or_expr"),
                                (b"\xd4", "TYPE", "expr"), (b"\x0e", "DEFAULT", "expr")]),
    b"\x05": ("ACCEPT", None, [(b"", "", "expr"), (b"\x28", "TO", "ref")]),
    b"\x27": ("INPUT", None, [(b"", "", "expr"), (b"\x28", "TO", "ref")]),
    b"\x5d\x28": ("MENU TO", "ref_or_expr", []),
    b"\x31\x17\x32": ("ON KEY LABEL", "expr", [(b"", "", "handler")]),
    b"\x2b\xcc": ("LIST STRUCTURE", None, [(b"\x28", "TO", "output"), (b"\x01", "ADDITIVE", None),
                                           (b"\x39", "NOCONSOLE", None)]),
    b"\x2b\x31": ("LIST TABLES", None, _LISTING[1:]),
    b"\x17\xcc": ("DISPLAY STRUCTURE", None, [(b"\x28", "TO", "output"), (b"\x01", "ADDITIVE", None),
                                              (b"\x39", "NOCONSOLE", None)]),
    b"\x8b\x17\x03": ("POP KEY ALL", None, []),
    b"\x8b\x1c": ("POP MENU", None, [(b"", "", "idents_or_all"), (b"\x28\xbc", "TO MASTER", None)]),
    b"\x8a\x1c": ("PUSH MENU", "idents_or_all", []),
    b"\x73\x1c": ("DEFINE MENU", "menu", [
        (b"\x06", "BAR", None), (b"\x05\xc1", "AT LINE", "expr"), (b"\x16", "IN", "ident")]
        + _LOOK + [(b"\xc7", "MARK", "expr"), (b"\x1d", "MESSAGE", "expr"),
                   (b"\xce", "NOMARGIN", None)] + _SCHEME + [(b"\x0d", "COLOR", "colors")]),
    b"\x47\x28": ("SET ORDER", None, [(b"\x28", "TO", "name"), (b"\xc3", "OF", "name"),
                                      (b"\x16", "IN", "area")] + _DIRECTION),
    b"\x47\x59\x28": ("SET SYSMENU TO", "exprs", []),
    b"\x47\x2b\x28": ("SET PROCEDURE TO", "files_or_empty", [(b"\x01", "ADDITIVE", None)]),
    b"\x47\x3a\xc3\x06": ("SET MARK OF BAR", "bar", [(b"\x28", "TO", "expr")]),
    b"\x35": ("PRIVATE", "idents", []),
    b"\x13\x26": ("CREATE FORM", "?name", _DESIGNER_IN + [
        (b"\x0e", "DEFAULT", None), (b"\xc5", "NOENVIRONMENT", None),
        (b"\x51", "AS", "ident"), (b"\x15", "FROM", "name")]),
    b"\x0e\xcc": ("CLEAR RESOURCES", "name", []),
    b"\x13\x4f": ("CREATE CLASS", "?ident", [
        (b"\xc3", "OF", "name"), (b"\x51", "AS", "ident"), (b"\x15", "FROM", "name")] + _DESIGNER_IN),
    b"\x13\x0d\xca": ("CREATE COLOR SET", "?ident", []),
    b"\x13\x15": ("CREATE FROM", "name", []),
    b"\x14\xc4": ("DELETE VIEW", "?name", []),
    b"\x0f\x14": ("CLOSE FORMAT", None, []),
    b"\x06\xd5": ("APPEND GENERAL", "field", [
        (b"\x15", "FROM", "name"), (b"\xc2", "DATA", "expr"), (b"\xbe", "LINK", None),
        (b"\x4f", "CLASS", "name")]),
    b"\x06\x1b": ("APPEND MEMO", "field", [
        (b"\x15", "FROM", "name"), (b"\xc5", "OVERWRITE", None), (b"\x51", "AS", "expr")]),
    b"\x7b\xc6": ("ON POPUP", "popup_or_all", [(b"\xfb\x00\x00", "", None)]),
    b"\x31\xd0\xbc": ("ON SELECTION PAD", "pad", [(b"", "", "handler")]),
    b"\x31\xd0\xc6": ("ON SELECTION POPUP", "popup_or_all", [(b"", "", "handler")]),
    b"\x31\xbc": ("ON PAD", "pad", [(b"\xbc\xc6", "ACTIVATE POPUP", "popup"),
                                    (b"\xbc\x1c", "ACTIVATE MENU", "menu")]),
    b"\x73\xbc": ("DEFINE PAD", "pad", _PROMPT + [
        (b"\x05", "AT", "pair"), (b"\xbe", "BEFORE", "pad_name"), (b"\x2d", "AFTER", "pad_name")]
        + _LOOK + [(b"\x1d", "MESSAGE", "expr"), (b"\xc7", "MARK", "expr"),
                   (b"\xc9\x13", "SKIP FOR", "expr"), (b"\x17", "KEY", "key"),
                   (b"\xc2", "PICTURE", "expr"), (b"\x5f", "PICTRES", "expr")] + _SCHEME + [
                   (b"\x0d", "COLOR", "colors")]),
    b"\x73\x06": ("DEFINE BAR", "bar", _PROMPT + [
        (b"\xbe\x06", "BEFORE", "expr"), (b"\x2d\x06", "AFTER", "expr")]
        + _LOOK + [(b"\x1d", "MESSAGE", "expr"), (b"\xc9\x13", "SKIP FOR", "expr"),
                   (b"\xc9", "SKIP", None)] + _SCHEME + [
        (b"\x0d", "COLOR", "colors"),
        (b"\xc7", "MARK", "expr"), (b"\x17", "KEY", "key"), (b"\xc2", "PICTURE", "expr"),
        (b"\x5f", "PICTRES", "expr"), (b"\x61", "INVERT", None)]),
    b"\x73\xc6": ("DEFINE POPUP", "popup", [
        (b"\x15", "FROM", "pair"), (b"\x28", "TO", "pair"),
        (b"\x22\x11", "PROMPT FIELD", "expr"), (b"\x22\x12\x18", "PROMPT FILES LIKE", "name"),
        (b"\x22\x12", "PROMPT FILES", None), (b"\x22\xcc", "PROMPT STRUCTURE", None)]
        + _LOOK + [(b"\x1d", "MESSAGE", "expr"), (b"\x27", "TITLE", "expr")] + _SCHEME + [
        (b"\x0d", "COLOR", "colors"), (b"\xcf", "SHADOW", None), (b"\xc7", "MARK", "expr"), (b"\x17", "KEY", "key"),
        (b"\xc8", "MARGIN", None), (b"\x16", "IN", "ident"), (b"\xcc", "RELATIVE", None),
        (b"\xd5", "MULTISELECT", None), (b"\xc0", "FOOTER", "expr"), (b"\xce", "SCROLL", None),
        (b"\xbd", "MOVER", None), (b"\x57", "SHORTCUT", None)]),
    b"\x73\x2c": ("DEFINE WINDOW", "ident", _WINDOW + [(b"", "", "expr")]),
    b"\x31\xd0\x06": ("ON SELECTION BAR", "bar", [(b"", "", "handler")]),
    b"\x2f\x2c": ("MODIFY WINDOW", "ident", _WINDOW),
    b"\x7a\xc6": ("MOVE POPUP", "popup", _PLACES),
    b"\x2d": ("LOCATE", None, _SCOPE + _COND + _NOOPT),
    b"\x12": ("COUNT", None, _SCOPE + _COND + [(b"\x28", "TO", "vars")] + _NOOPT
              + [(b"\x16", "IN", "area")]),
    b"\x23": ("GO", None, [(b"\x29", "TOP", None), (b"\x36", "BOTTOM", None),
                           (b"", "", "expr"), (b"\x16", "IN", "area")]),
    b"\x06": ("APPEND", None, [(b"\x08", "BLANK", None), (b"\x16", "IN", "area")]),
    b"\x06\x15": ("APPEND FROM", "name", _FILE_TYPES + [
        (b"\xd6", "SHEET", "expr"), (b"\x11", "FIELDS", "fields"), (b"\x13", "FOR", "expr"),
        (b"\x51", "AS", "expr")]),
    b"\x11\x28": ("COPY TO", "name", [(b"\x11", "FIELDS", "fields")] + _SCOPE + _COND + _NOOPT
                  + _FILE_TYPES + [(b"\x51", "AS", "expr")]),
    b"\x11\x1b": ("COPY MEMO", "ref", [(b"\x28", "TO", "name"), (b"\xd0", "SDF", None),
                                       (b"\x01", "ADDITIVE", None), (b"\x51", "AS", "expr")]),
    b"\x93": ("BLANK", None, [(b"\x0e\xd8", "DEFAULT AUTOINC", None),
                             (b"\x11", "FIELDS", "fields")] + _SCOPE + _COND + _NOOPT
              + [(b"\x16", "IN", "ident")]),
    b"\x46": ("SELECT", "ref", []),
    b"\x34": ("PARAMETERS", "declareds", []),
    b"\xaf": ("LPARAMETERS", "declareds", []),
    b"\x26\x20": ("INDEX ON", "expr", [
        (b"\x28", "TO", "file"), (b"\xca", "TAG", "ident"), (b"\xc3", "OF", "name"),
        (b"\x13", "FOR", "expr"), (b"\x6b", "COLLATE", "expr"), (b"\xd3", "UNIQUE", None),
        (b"\xd4", "CANDIDATE", None), (b"\xcb", "BINARY", None)] + _DIRECTION + _ADDITIVE),
    b"\x40\x15\x1b": ("RESTORE FROM MEMO", "ref", _ADDITIVE),
    b"\x44\x28\x1b": ("SAVE TO MEMO", "ref", [
        (b"\x03", "ALL", None), (b"\x18", "LIKE", "name"), (b"\xbc", "EXCEPT", "name")]),
    b"\x24\x3a\xfb\x00\x00": ("HELP NOWAIT", None, []),
    b"\xbf\x2c": ("DOCK WINDOW", "ident", [
        (b"\x64", "POSITION", "expr"), (b"\x2c", "WINDOW", "ident"), (b"\x4a", "NAME", "ident")]),
    b"\x16": ("DIR", None, [(b"\x28", "TO", "output"), (b"\x01", "ADDITIVE", None), (b"\x20", "ON", "name"),
                           (b"\x18", "LIKE", "name"), (b"", "", "name")]),
    b"\x3e\x15\x04": ("REPLACE FROM ARRAY", "ident", [(b"\x11", "FIELDS", "fields")]
                      + _SCOPE + _COND + _NOOPT + [(b"\x16", "IN", "area")]),
    b"\x39": ("READ", None, [
        (bytes([_m]), _w, "expr") for _m, _w in S.READ_EXPR_WORDS.items()] + [
        (bytes([_m]), _w, None) for _m, _w in S.READ_FLAG_WORDS.items()] + [
        (b"\xd1", "WITH", "idents")] + _SCHEME + [(b"\x0d", "COLOR", "colors")]),
    b"\x39\x1c\x28": ("READ MENU TO", "ref", _SAVE),
    b"\x39\x1c\x06\x28": ("READ MENU BAR TO", "refs", _SAVE),
    b"\x7e": ("SCAN", None, _SCOPE + _COND + _NOOPT),
    b"\x2f\xbc": ("MODIFY COMMAND", "?name", _EDITOR),
    b"\x2f\x12": ("MODIFY FILE", "?name", _EDITOR),
    b"\x47\x67": ("SET VOLUME", "name", [(b"", "TO", "name")]),
    b"\x47\x1f\xcd": ("SET HELP COLLECTION", "name", []),
    b"\x47\x18\x28": ("SET FIELDS TO", "field_rules", _ADDITIVE),
    b"\x47\x10\x28\x0e": ("SET DELIMITERS TO DEFAULT", None, []),
    b"\x47\x7e\x28": ("SET CLASSLIB TO", "libraries", _ADDITIVE),
    b"\x47\x32\x2c": ("SET TALK WINDOW", "ident", []),
})
_RECORDS = [(b"\x11\xf8\x03", "FIELDS", "slots"), (b"\xf8\x03", "", "slots")] + _SCOPE + _COND + [
    (b"\x1f", "OFF", None), (b"\x39", "NOCONSOLE", None)] + _NOOPT + [
    (b"\x28", "TO", "output"), (b"\x16", "IN", "area")]
COMMANDS[b"\x17"] = ("DISPLAY", None, _RECORDS)
COMMANDS[b"\x2b"] = ("LIST", None, _RECORDS)
COMMANDS[b"\x02\xf8\x03"] = ("?", "slots", [])
COMMANDS[b"\x03\xf8\x03"] = ("??", "slots", [])
for _structure in (b"\x17\xcc", b"\x2b\xcc"):
    COMMANDS[_structure][2].append((b"\x16", "IN", "area"))
# Clause groups a command cannot do without: exactly one word of each group must be there.
REQUIRED = {
    b"\x4f": [("",)],
    b"\x49": [("ON",), ("TO",)],
    b"\x4e": [("ON",), ("TO",)],
    b"\x7a\x2c": [("TO", "BY")],
    b"\x11\xc1": [("TO",)],
    b"\x11\xca": [("TO",)],
    b"\x72\xbc": [("FROM",)],
    b"\x68\x31": [("FROM",)],
    b"\x68\xbd": [("FROM",)],
    b"\x13\xc1\x20": [("FOR DELETE", "FOR INSERT", "FOR UPDATE"), ("AS",)],
    b"\x31\x06": [("ACTIVATE POPUP", "ACTIVATE MENU")],
    b"\x31\xbc": [("ACTIVATE POPUP", "ACTIVATE MENU")],
    b"\x82": [("TO",)],
    b"\x05": [("TO",)],
    b"\x27": [("TO",)],
    b"\x3d": [("TO",)],
    b"\x89\xc6": [("TO", "BY")],
    b"\x8c\x2c": [("MAX", "MIN", "NORM")],
    b"\x57": [("FROM",)],
    b"\x50": [("ON",), ("FROM",), ("REPLACE",)],
    b"\x29": [("WITH",), ("TO",), ("FOR",)],
    b"\x89\x2c": [("TO", "BY")],
    b"\x7a\xc6": [("TO", "BY")],
}
# (clause, clause it only stands with), by command
_ONLY_WITH = {b"\x26\x20": (("OF", "TAG"), ("BINARY", "TAG"))}
# Clauses the compiler stores in this order however the source has them.
_STORED_AHEAD = (("FOR", "WHILE"), ("FONT", "STYLE"), ("ADDITIVE", "FOR"),
                 ("NOCLEAR", "TIMEOUT"), ("NOWAIT", "TIMEOUT"))
# Words that exclude each other wherever they appear together in one clause table.
EXCLUSIVE = [("ALL", "REST", "NEXT", "RECORD"), ("ASCENDING", "DESCENDING"),
             ("OPTIMIZE", "NOOPTIMIZE"), ("ON", "OFF"), ("SHOW", "NOSHOW"), ("LEFT", "MIDDLE", "RIGHT"),
             ("CLICK", "DBLCLICK"), ("FLOAT", "NOFLOAT"), ("CLOSE", "NOCLOSE"),
             ("LAST", "PREFERENCE"), ("LOCK", "NOLOCK"),
             ("ENABLE", "DISABLE"), ("TOP", "BOTTOM", "SAME")]
EXCLUSIVE += [("EVENTS", word) for word in
              [*S.READ_EXPR_WORDS.values(), *S.READ_FLAG_WORDS.values()] if word != "EVENTS"]
_PREFIXES = sorted(COMMANDS, key=len, reverse=True)


_STORED_ORDER = {b"\x73\xc6", b"\x73\x06"}


def _all_or(reader):
    def read(self, t):
        if t < self.end and self.buf[t] == 0x03:
            return "ALL", t + 1
        return reader(self, t)
    return read


Reader.popup_or_all = _all_or(Reader.popup)
Reader.menu_or_all = _all_or(Reader.menu)


def _window_parent(self, t):
    """IN SCREEN, IN DESKTOP, IN MACDESKTOP or IN [WINDOW] name: the word WINDOW is stored
    only by the symbol table."""
    text, t = self.ident(t)
    if text.upper() not in ("SCREEN", "DESKTOP", "MACDESKTOP"):
        text = "WINDOW " + text
    return text, t


Reader.window_parent = _window_parent


def _refs_or_name(self, t):
    if t < self.end and self.buf[t] == FC:
        return self.name(t)
    return self.refs(t)


Reader.refs_or_name = _refs_or_name


def in_source_order(clauses, claimed=None):
    """Order (entries, text) clauses the way the symbol table numbered them.

    The next clause of the source is the one that owns the lowest entry no earlier clause
    has claimed; of two that share it, the one that reads its entries in ascending order,
    then the one whose own entries run on without a gap. A clause that introduces nothing
    follows its neighbour.
    """
    claimed = set(claimed or ())
    left = [c for c in clauses if c[0] and c[0] - claimed]
    anchor = {}
    last = None
    for c in clauses:
        if any(c is k for k in left):
            last = c
        else:
            anchor.setdefault(id(last) if last is not None else None, []).append(c)

    def rank(c):
        new = sorted(c[0] - claimed)
        if not new:
            return (-1, False, 0)
        run = 1
        while run < len(new) and new[run] == new[run - 1] + 1:
            run += 1
        return (new[0], _disordered(c, claimed), len(new) - run)

    out = list(anchor.get(None, []))
    while left:
        c = min(left, key=rank)
        left = [k for k in left if k is not c]
        claimed |= c[0]
        out.append(c)
        out += anchor.get(id(c), [])
    return [text for _k, text in out if text]


def _disordered(clause, claimed):
    return isinstance(clause[0], Entries) and clause[0].disordered(claimed, clause[1])


def _faults(clauses, claimed=None):
    """(clauses numbered below an earlier one, clauses whose own entries run backwards)
    when the clauses are written in this order: what the table holds against it."""
    done = set(claimed or ())
    top = -1
    below = backwards = 0
    for entries, text in clauses:
        entries = entries or frozenset()
        new = entries - done
        below += bool(new) and min(new) < top
        backwards += _disordered((entries, text), done)
        top = max(new, default=top)
        done |= new
    return below, backwards


def settled(clauses, claimed=None):
    """The clause texts as they stand, or in source order when the table contradicts that
    order and not the other."""
    source = in_source_order(clauses, claimed)
    entries = {text: new for new, text in clauses}
    found = _faults([(entries[text], text) for text in source], claimed)
    if found[0] == 0 and found < _faults(clauses, claimed):
        return source
    return [text for _k, text in clauses if text]


def _standing(line, clauses):
    """The clauses in the order `line` holds them, or None when it misses one."""
    line += " "
    at = [line.find(" " + text + " ") for _k, text in clauses]
    if -1 in at:
        return None
    return [c for _a, c in sorted(zip(at, clauses), key=lambda k: k[0])]


def _command_text(words, texts):
    """The command line. I and N are colour letters, so VFP9 reads an IN behind a colour pair
    or an empty place as one more colour: that IN goes ahead of the COLOR list."""
    texts = list(texts)
    for i in range(1, len(texts)):
        colors = texts[i - 1]
        if texts[i].startswith("IN ") and colors.startswith("COLOR ") \
                and not colors.startswith("COLOR SCHEME ") and colors[-1] not in ")\"']":
            texts[i - 1:i + 1] = texts[i], colors
    return " ".join([words] + texts)


def _unless_numbered(line, words, clauses, claimed):
    """`line` rewritten in source order when its own clause order contradicts the table."""
    standing = _standing(line, clauses)
    if standing is None:
        return None
    source = settled(standing, claimed)
    if words == "USE":
        source = _table_ahead(clauses, source)
    if source == [text for _k, text in standing if text]:
        return None
    return L.CommandLine(_command_text(words, source))


def _operand(rd, kind, t):
    text, t = getattr(rd, kind)(t)
    return text, t


# Operands the compiler stores behind every clause.
_LAST_OPERAND = {"idents_or_all", "last_exprs"}


def read_clauses(buf, t, end, syms, rows, rd, stored_order=False):
    """Take every clause from t to the statement end; returns [(new entries, text)].
    With `stored_order` the rows stand in the order the compiler stores them, and a
    statement that holds them in another order is not its output."""
    got = {}
    last = -1
    while t < end:
        hits = [i for i, row in enumerate(rows)
                if i not in got and row[0] and buf[t:t + len(row[0])] == row[0]]
        if hits:
            i = max(hits, key=lambda k: len(rows[k][0]))
            mark, word, kind = rows[i]
        else:
            for i, (mark, word, kind) in enumerate(rows):
                if not mark and i not in got:
                    break
            else:
                raise Unsupported("command clause 0x%02x unmeasured" % buf[t])
        if stored_order:
            if i < last:
                raise Unsupported("command clause 0x%02x out of order" % mark[0])
            last = i
        rd.trace = trace = _Trace(syms)
        t += len(mark)
        text = word
        if kind is not None:
            with trace.tap:
                operand, t = _operand(rd, kind, t)
            if not mark and kind in _LAST_OPERAND and t != end:
                raise Unsupported("clause behind the command's last operand")
            text = ("%s %s" % (word, operand)).strip()
        if word and (buf[0] == 0x3E or _has_skeleton(buf)):
            # REPLACE numbers its clause words, and so does a word behind a skeleton
            trace.note(_new_entry(syms, word.split()[0]))
        got[i] = (trace.key(), text)
    words = {rows[i][1] for i in got}
    for i, (mark, _word, kind) in enumerate(rows):
        if not mark and kind == "idents_or_all" and i not in got:
            raise Unsupported("command name missing")
    if any(k == "slots" for _m, _w, k in rows) and not any(rows[i][2] == "slots" for i in got):
        raise Unsupported("item count missing")
    for group in EXCLUSIVE:
        if len(words & set(group)) > 1:
            raise Unsupported("clauses that exclude each other: " + ", ".join(group))
    taken = [rows[i][1] for i in got]
    for ahead, behind in _STORED_AHEAD:
        if ahead in words and behind in words and taken.index(ahead) > taken.index(behind):
            raise Unsupported("%s stored behind %s" % (ahead, behind))
    rd.words = words
    return [got[i] for i in sorted(got)]


def _table_command(buf, syms):
    parts = _table_parts(buf, syms)
    if parts is None:
        return None
    words, clauses, claimed = parts
    return L.CommandLine(_command_text(words, in_source_order(clauses, claimed)))


def _table_parts(buf, syms):
    """(command and first operand, clauses, entries that operand owns)."""
    for prefix in _PREFIXES:
        if buf[:len(prefix)] == prefix:
            return _row_parts(buf, syms, prefix, *COMMANDS[prefix])
    return None


def _row_parts(buf, syms, prefix, words, head, rows):
    end = len(buf)
    t = len(prefix)
    rd = Reader(buf, end, syms)
    first = ""
    claimed = None
    if head:
        optional = head.startswith("?")
        head = head.lstrip("?")
        marks = {m[0] for m, _w, _k in rows if m}
        if not optional or (t < end and buf[t] not in marks and buf[t] != 0x28):
            rd.trace = _Trace(syms)
            with rd.trace.tap:
                first, t = _operand(rd, head, t)
            claimed = rd.trace.key()
    clauses = read_clauses(buf, t, end, syms, rows, rd,
                           stored_order=prefix in _STORED_ORDER)
    for group in REQUIRED.get(prefix, ()):
        if len(rd.words & set(group)) != 1:
            raise Unsupported("%s without %s" % (words, " or ".join(group)))
    for word, partner in _ONLY_WITH.get(prefix, ()):
        if word in rd.words and partner not in rd.words:
            raise Unsupported("%s %s without %s" % (words, word, partner))
    if prefix in (b"\x4b", b"\x08") and rd.targets and "exprs" in rd.counts \
            and rd.counts["exprs"] != rd.targets:
        raise Unsupported("%s with unequal expression and variable counts" % words)
    if _has_skeleton(buf):
        # A word behind a wildcard is numbered like a name, so one that is not stood ahead.
        # Behind a plain name nothing tells, and either order compiles to the same bytes.
        behind = [c for c in clauses if c[0] or c[1].startswith("FIELDS ")]
        clauses = [c for c in clauses if c not in behind] + behind
    return " ".join(p for p in (words, first) if p), clauses, claimed


# ---------- commands with a shape of their own ----------------------------------------------

def _mouse(buf, syms):
    """MOUSE [CLICK | DBLCLICK] [AT r, c] [DRAG TO r, c [, r, c ...]] [WINDOW w] [PIXELS]
    [LEFT | MIDDLE | RIGHT] [SHIFT] [CONTROL] [ALT]."""
    rows = [(b"\xc3", "CLICK", None), (b"\xc5", "DBLCLICK", None),
            (b"\x05", "AT", "pair"), (b"\xc6\x28", "DRAG TO", "points"),
            (b"\x2c", "WINDOW", "ident"), (b"\xca", "PIXELS", None),
            (b"\x58", "LEFT", None), (b"\x55", "MIDDLE", None), (b"\x59", "RIGHT", None)]
    rows += [(bytes([k]), w, None) for k, w in S.MOUSE_KEY_FLAGS.items()
             if k not in (0x55, 0x58, 0x59)]
    end = len(buf)
    got = read_clauses(buf, 1, end, syms, rows, Reader(buf, end, syms))
    return L.CommandLine("MOUSE " + " ".join(in_source_order(got)))


def _display_record(buf, syms):
    """DISPLAY RECORD n: the scope group ahead of DISPLAY's own window byte."""
    end = len(buf)
    text, t = read_expr(buf, 2, end, syms)
    if buf[t:] != b"\xf8\x03\x00":
        raise Unsupported("DISPLAY RECORD clause")
    return L.CommandLine("DISPLAY RECORD " + text)


def _create_table_named(buf, syms):
    """CREATE TABLE file NAME longname (fields): the NAME clause ahead of the field list."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    _table, t = rd.name(2)
    if t >= end or buf[t] != 0x4A:
        return _table_command(buf, syms)
    name, stop = rd.name(t + 1)
    if buf[stop:stop + 1] != b"\x02":
        return _table_command(buf, syms)
    line = L._emit_line(L._dec_statement(buf[:t] + buf[stop:], syms))
    head = "CREATE TABLE " + _table
    if not line.startswith(head):
        raise Unsupported("CREATE TABLE NAME form")
    return L.CommandLine("%s NAME %s%s" % (head, name, line[len(head):]))


def _set_function(buf, syms):
    """SET FUNCTION <key> TO [<text>]: the key is a number group or bare key words."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    key, t = rd.name(2)
    if t >= end or buf[t] != 0x28:
        raise Unsupported("SET FUNCTION TO missing")
    value = ""
    t += 1
    if t < end:
        value, t = rd.expr(t)
    if t != end:
        raise Unsupported("SET FUNCTION trailing bytes")
    return L.CommandLine(("SET FUNCTION %s TO %s" % (key, value)).rstrip())


def _replace(buf, syms):
    """REPLACE field WITH value [ADDITIVE] [, ...] [scope] [FOR] [WHILE] [IN] [NOOPTIMIZE]."""
    end = len(buf)
    if buf[1:3] == b"\x15\x04":
        return _table_command(buf, syms)
    if buf[1:2] == b"\x16":
        rd = Reader(buf, end, syms)
        rd.trace = trace = _Trace(syms)
        with trace.tap:
            area, t = rd.area(2)
        if buf[t:t + 2] == b"\x15\x04":
            # its IN stands ahead of FROM ARRAY in the stream and behind it in the source
            trace.note(_new_entry(syms, "IN"))
            words, clauses, claimed = _table_parts(buf[:1] + buf[t:], syms)
            clauses.append((trace.key(), "IN " + area))
            return L.CommandLine(" ".join([words] + in_source_order(clauses, claimed)))
    rd = Reader(buf, end, syms)
    t = 1
    clauses = []
    if t < end and buf[t] == 0x16:
        rd.trace = trace = _Trace(syms)
        with trace.tap:
            area, t = rd.area(t + 1)
        trace.note(_new_entry(syms, "IN"))
        clauses.append((trace.key(), "IN " + area))
    trace = rd.trace = _Trace(syms)
    puts = []
    with trace.tap:
        while True:
            field, t = rd.ref_or_expr(t)
            if t >= end or buf[t] != S.REPLACE_WITH:
                raise Unsupported("REPLACE WITH missing")
            value, t = rd.expr(t + 1)
            if t < end and buf[t] == 0x01:
                value, t = value + " ADDITIVE", t + 1
            puts.append("%s WITH %s" % (field, value))
            if t < end and buf[t] == JOIN:
                t += 1
                continue
            break
    fields = (trace.key(), ", ".join(puts))
    tail = read_clauses(buf, t, end, syms, _SCOPE + _COND + _NOOPT, rd)
    return L.CommandLine("REPLACE " + " ".join(in_source_order([fields] + tail + clauses)))


def _browse_fields(self, t):
    try:
        items, stop = L._dec_browse_fields(self.buf, t, self.end, self.syms)
        line = L._emit_line(L.BrowseWindow(None, fields=items, clauses=[]))
        return line[len("BROWSE FIELDS "):], stop
    except Unsupported:
        return self.names(t)


def _browse_valid(self, t):
    force = self.buf[t:t + 1] == b"\xc6"
    text, t = self.expr(t + 1 if force else t)
    if t < self.end and self.buf[t] == S.EQ:
        message, t = self.expr(t + 1)
        text += " ERROR " + message
    return (":F " if force else "") + text, t


def _browse_color(self, t):
    value, t = L._dec_browse_color(self.buf, t - 1, self.end, self.syms)
    line = L._emit_line(L.BrowseWindow(None, clauses=[("COLOR", value)]))
    return line[len("BROWSE "):], t


def _freeze(self, t):
    """FREEZE's field, work area included."""
    return self.ref(t) if self.buf[t:t + 1] in (b"\xf4", b"\xf5") else self.ident(t)


Reader.freeze = _freeze
Reader.browse_color = _browse_color
Reader.browse_fields = _browse_fields
Reader.browse_valid = _browse_valid
_BROWSE_KINDS = {"flag": None, "group1": "expr", "group2": "one_or_two", "group3": "font",
                 "name": "ident", "litname": "ident", "fields": "browse_fields",
                 "valid": "browse_valid"}
# Clauses S.BROWSE_CLAUSES does not name, each behind the mark the compiler stores it after.
_BROWSE_MORE = {
    0x30: [row for row in _SCOPE if row[1] != "REST"],
    S.BROWSE_FOR_MARK: [(b"\x2b", "WHILE", "expr")],
    0x40: [(b"\x41", "STYLE", "expr")],
    0x25: _SCHEME + [(b"\x0d", "", "browse_color")],
    0xC3: [(b"\x4a", "NAME", "ref")],
}
_BROWSE_WORDS = {0x19: "EDIT", 0x0D: "CHANGE", 0x09: "BROWSE"}
_BROWSE_ROWS = []
for _mark, _kind, _word, _slot in S.BROWSE_CLAUSES:
    if _kind != "color":          # _SCHEME carries it
        _BROWSE_ROWS.append((bytes([_mark]), _word,
                             "freeze" if _word == "FREEZE" else _BROWSE_KINDS[_kind]))
    _BROWSE_ROWS += _BROWSE_MORE.get(_mark, [])


def _browse_clauses(buf, t, end, syms):
    """BROWSE's clauses in source order."""
    return _pairs_last(in_source_order(read_clauses(
        buf, t, end, syms, _BROWSE_ROWS, Reader(buf, end, syms), stored_order=True)))


def _pairs_last(clauses):
    """A bare colour pair list runs to the end of the line: VFP9 reads no clause behind it."""
    return sorted(clauses, key=lambda text: bool(_COLOR_PAIRS.match(text)))


# Commands whose first operand may stand behind another clause, for `reordered`: that operand
# is one more clause here.
_FIRST_MOVES = (
    (b"\x26\x20", "INDEX", [(b"\x20", "ON", "expr")] + COMMANDS[b"\x26\x20"][2]),
    (b"\x11\x28", "COPY", [(b"\x28", "TO", "name"), (b"\xd2", "WITH CDX", None)]
     + COMMANDS[b"\x11\x28"][2]),
    (b"\x06\x15", "APPEND", [(b"\x15", "FROM", "name"), (b"\xd6", "SHEET", "name")]
     + [_row for _row in COMMANDS[b"\x06\x15"][2] if _row[1] != "SHEET"]),
)


def _joined(clauses, word, lead):
    """The clause `word` made one with the `lead` clause it stands behind."""
    for i, (new, text) in enumerate(clauses):
        if i and text.startswith(word + " ") and clauses[i - 1][1].startswith(lead + " "):
            head, name = clauses[i - 1]
            return clauses[:i - 1] + [(frozenset(head or new or ()) or None,
                                       name + " " + text)] + clauses[i + 1:]
    return clauses


def _parts(buf, syms):
    """(command words, clauses, entries of the words) for `reordered`."""
    if buf[0] == 0x70:
        return _update_parts(buf, syms)
    if buf[0] == 0x51:
        return "USE", _use_clauses(buf, syms), None
    for form, words, rows in _FIRST_MOVES:
        prefix = form[:1]
        if buf[:len(form)] == form and buf[len(form)] != 0x04:
            if words == "COPY" and 0xCC in buf:
                rd = Reader(buf, len(buf), syms)
                rd.trace = _Trace(syms)
                _name, t = rd.name(2)
                if buf[t:t + 1] == b"\xcc":
                    extended = buf[t + 1:t + 2] == b"\xc0"
                    words = "COPY STRUCTURE EXTENDED" if extended else "COPY STRUCTURE"
                    buf = buf[:t] + buf[t + 1 + extended:]
            words, clauses, claimed = _row_parts(buf, syms, prefix, words, None, rows)
            return words, _joined(clauses, "OF", "TAG"), claimed
    return _table_parts(buf, syms)


def reordered(buf, syms, ast):
    """The statement in the clause order its symbol table gives, for the commands whose
    main reader writes one fixed order. None where that order stands."""
    if buf[0] in (0x09, 0x0D, 0x19):
        return browse_in_source_order(buf, syms, L._emit_line(ast))
    if _has_skeleton(buf) and (buf[0] in (0x5E, 0x5F) or buf[:2] == b"\x11\x28"):
        return _scatter(buf, syms) if buf[0] == 0x5E else _table_command(buf, syms)
    if buf[0] in (0x17, 0x2B) and b"\xf8\x03" in buf and (0x13 in buf or 0x2B in buf[1:]):
        return _table_command(buf, syms)
    if buf[0] not in _FIXED_ORDER and buf[:2] not in (b"\x2f\x32", b"\x2f\x33"):
        return None
    parts = _parts(buf, syms)
    return parts and _unless_numbered(L._emit_line(ast), *parts)


_WORDS = re.compile(r"""\"[^"]*\"|'[^']*'|[^\W\d]\w*""")


def _numbered_in_order(text, syms):
    """Whether the names a statement introduces stand in the order the table numbers them."""
    first = {}
    for at, m in enumerate(_WORDS.finditer(text)):
        first.setdefault(m.group(0).casefold(), at)
    hi = L._SYM_TABLE_HI
    at = [first[syms[i].casefold()] for i in sorted({i for i in L._SYM_SEEN if i > hi})
          if isinstance(syms[i], str) and syms[i].casefold() in first]
    return at == sorted(at)


def in_table_order(buf, syms, ast):
    """The statement read again by its clause table when the main reader wrote names in an
    order that contradicts the symbol table, and the clause table's order agrees with it."""
    new = {i for i in L._SYM_SEEN if i > L._SYM_TABLE_HI}
    if buf[0] not in _REREAD or len(new) < 2 or _numbered_in_order(L._emit_line(ast), syms):
        return None
    if buf[0] == S.SCAN_LEAD:
        # the line alone: the statement also carries the jump to its ENDSCAN
        buf = buf[:-4] if buf[-4:-2] == b"\xf9\x05" else buf[:-6]
        line = _table_command(buf[:-1] if buf[-1] == FD else buf, syms)
        if _numbered_in_order(line.text, syms):
            ast.head = line.text
        return None
    if buf[0] in _BROWSE_WORDS:
        line = L.CommandLine(" ".join([_BROWSE_WORDS[buf[0]]]
                                      + _browse_clauses(buf, 1, len(buf), syms)))
    else:
        line = decode(buf, syms, opener=True)
    return line if line is not None and _numbered_in_order(line.text, syms) else None


def _has_skeleton(buf):
    return b"\x11\x18" in buf or b"\x11\xbc" in buf


def browse_in_source_order(buf, syms, line):
    """A BROWSE, EDIT or CHANGE whose symbol table contradicts the stored clause order, or
    the order `line` writes it in."""
    word = _BROWSE_WORDS[buf[0]]
    try:
        got = read_clauses(buf, 1, len(buf), syms, _BROWSE_ROWS,
                           Reader(buf, len(buf), syms), stored_order=True)
    except Unsupported:
        return None
    source = in_source_order(got)
    standing = _standing(line, got)
    if standing is not None and settled(standing) == [text for _k, text in standing]:
        source = [text for _k, text in standing]
    source = _pairs_last(source)
    if standing is None and source == [text for _k, text in got if text] \
            or standing is not None and source == [text for _k, text in standing]:
        return None
    return L.CommandLine(word + " " + " ".join(source))


def _edit(buf, syms):
    """EDIT and CHANGE: a record scope in front of BROWSE's own clause bank."""
    end = len(buf)
    word = _BROWSE_WORDS[buf[0]]
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    t, scope = 1, ""
    for mark, name, kind in _SCOPE:
        if t < end and buf[t:t + 1] == mark:
            scope, t = " " + name, t + 1
            if kind:
                text, t = rd.expr(t)
                scope += " " + text
            break
    rest = buf[:1] + buf[t:]
    if len(rest) == 1:
        return L.CommandLine(word + scope)
    try:
        line = L._emit_line(L._dec_browse(rest, len(rest), syms, word=word))
    except Unsupported:
        line = word + " " + " ".join(_browse_clauses(buf, t, end, syms))
    if not line.startswith(word):
        raise Unsupported("%s clause form" % word)
    if L._SYM_TABLE_HI is not None:
        other = browse_in_source_order(rest, syms, line)
        if other is not None:
            line = other.text
        elif not _numbered_in_order(line, syms):
            line = word + " " + " ".join(_browse_clauses(rest, 1, len(rest), syms))
    return L.CommandLine(word + scope + line[len(word):])


def _window_from(self, t):
    a, t = self.pair(t)
    if t >= self.end or self.buf[t] != 0x28:
        return a, t
    b, t = self.pair(t + 1)
    return "%s TO %s" % (a, b), t


Reader.window_from = _window_from


def _update(buf, syms):
    """UPDATE target SET ... FROM <table list with aliases and joins> [WHERE ...]."""
    words, clauses, claimed = _update_parts(buf, syms)
    return L.CommandLine(_command_text(words, in_source_order(clauses, claimed)))


def _update_parts(buf, syms):
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    with rd.trace.tap:
        target, t = rd.name(1)
    claimed = rd.trace.key() or frozenset()
    clauses = []
    if t < end and buf[t] == S.FROM_MARK:
        trace = _Trace(syms)
        start = t + 1
        with trace.tap:
            text, t = L._dec_sql_from_list(buf, start, end, syms)
        for name in L._spelled_names(buf[start:t]):
            if name != target.casefold():
                trace.note(_new_entry(syms, name))
        clauses.append((trace.key(), "FROM " + text))
    if t >= end or buf[t] != S.SQL_SET_MARK:
        raise Unsupported("UPDATE SET clause missing")
    trace = rd.trace = _Trace(syms)
    t += 1
    puts = []
    with trace.tap:
        while True:
            column, t = rd.ref(t)
            if t >= end or buf[t] != S.EQ:
                raise Unsupported("UPDATE SET value missing")
            value, t = rd.expr(t + 1)
            puts.append("%s = %s" % (column, value))
            if t < end and buf[t] == JOIN:
                t += 1
                continue
            break
    # a plain set: SET is not numbered in the order its operands are stored
    clauses.insert(0, (frozenset(trace.key() or ()), "SET " + ", ".join(puts)))
    clauses += read_clauses(buf, t, end, syms, [(b"\xc6", "WHERE", "expr")], rd)
    return "UPDATE " + target, clauses, claimed


def _declare(buf, syms):
    """LOCAL and PUBLIC lists whose array carries its class behind the subscripts:
    `LOCAL a[1, 2] AS String`."""
    end = len(buf)
    word = {S.LOCAL: "LOCAL", 0x37: "PUBLIC"}[buf[0]]
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    out, t = [], 1
    while True:
        name, t = rd.declared(t)
        name, t = L._typed_extension(name, buf, t, end, syms, word)
        if isinstance(name, tuple):
            name, cls, lib = name
            name += " AS" + (" " + cls if cls is not None else "")
            if lib is not None:
                name += " OF " + lib
        out.append(name)
        if t == end:
            return L.CommandLine("%s %s" % (word, ", ".join(out)))
        if buf[t] != JOIN:
            raise Unsupported("%s joiner" % word)
        t += 1


def _assign(buf, syms):
    """`arr[1].h[2] = v`: a target that ends in an element behind another element."""
    end = len(buf)
    target, t = read_ref(buf, 1, end, syms)
    if t >= end or buf[t] != S.EQ:
        raise Unsupported("assignment marker missing")
    value, t = read_expr(buf, t + 1, end, syms)
    if t != end:
        raise Unsupported("assignment trailing bytes")
    return L.CommandLine("%s = %s" % (target, value))


def _store(buf, syms):
    end = len(buf)
    value, t = read_expr(buf, 1, end, syms)
    if t >= end or buf[t] != S.TO_MARK:
        raise Unsupported("STORE TO missing")
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    targets, t = rd.idents(t + 1)
    if t != end:
        raise Unsupported("STORE trailing bytes")
    return L.CommandLine("STORE %s TO %s" % (value, targets))


_AT_LOOK = _LOOK + [(b"\xd3", "SIZE", "size")] + _SCHEME + [(b"\x0d", "COLOR", "colors")]
_AT_SAY = [(b"\xc4", "SAY", "expr"), (b"\xc0", "FUNCTION", "expr"),
           (b"\xc2", "PICTURE", "expr")] + _AT_LOOK
_AT_GET = [(b"\xc1", "GET", "ref"), (b"\xc0", "FUNCTION", "expr"), (b"\xc2", "PICTURE", "expr"),
           (b"\x0e", "DEFAULT", "expr"), (b"\xc7", "RANGE", "key_range"),
           (b"\x2a", "VALID", "expr"), (b"\xd2", "WHEN", "expr"), (b"\x1d", "MESSAGE", "expr"),
           (b"\x10", "ERROR", "expr"), (b"\xd6", "ENABLE", None),
           (b"\xbf", "DISABLE", None)] + _AT_LOOK


def _select_columns_first(buf, syms):
    """A `fe f2 ff 1b` module stores a SELECT's columns ahead of FROM; behind it, they
    are the later compilers' statement."""
    seen, lines = list(L._SYM_SEEN), []
    for at in range(2, len(buf)):
        if buf[at] != 0x15:
            continue
        columns, tail = buf[1:at], buf[at:]
        for table_end in range(2, len(tail) + 1):
            if tail[table_end:table_end + 1] not in (b"", b"\xc6", b"\xc3", b"\xbc", b"\xbf", b"\xc0", b"\x28"):
                continue
            try:
                line = L._emit_line(L._dec_statement(
                    buf[:1] + tail[:table_end] + columns + tail[table_end:], syms))
            except (Unsupported, IndexError):
                continue
            finally:
                L._SYM_SEEN[:] = seen
            if line not in lines:
                lines.append(line)
    if len(lines) != 1:
        raise Unsupported("SQL SELECT header mismatch")
    return L.CommandLine(lines[0])


def _set_no_order(buf, syms):
    """SET ORDER IN area TO: behind TO, the word IN would name a tag."""
    if buf[-1] != S.TO_MARK:
        words, clauses, claimed = _table_parts(buf, syms)
        clauses = _joined(clauses, "OF", "TO")       # VFP9 takes OF only right behind the tag
        return L.CommandLine(_command_text(words, in_source_order(clauses, claimed)))
    rd = Reader(buf, len(buf), syms)
    rd.trace = _Trace(syms)
    area, t = rd.area(3)
    if t != len(buf) - 1:
        return _table_command(buf, syms)
    return L.CommandLine("SET ORDER IN %s TO" % area)


def _at(buf, syms):
    """`@ row, column` with one SAY or one GET and the clauses that dress it."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    with rd.trace.tap:
        place, t = rd.pair(1)
    claimed = rd.trace.key()
    for mark, words in ((b"\x0c\xd6\x28", "CLEAR TO %s FILL %s"), (b"\x0c\x28", "CLEAR TO %s %s"),
                        (b"\xd6\x28", "FILL TO %s %s")):
        if buf[t:t + len(mark)] == mark:
            corner, t = rd.pair(t + len(mark))
            text, t = rd.expr(t)
            if t != end:
                raise Unsupported("@ TO trailing bytes")
            return L.CommandLine("@ %s %s" % (place, words % (corner, text)))
    for rows in (_AT_SAY, _AT_GET):
        try:
            got = read_clauses(buf, t, end, syms, rows, rd)
        except Unsupported:
            continue
        if rows[0][1] in rd.words:
            return L.CommandLine("@ %s %s" % (place, " ".join(in_source_order(got, claimed))))
    return None                      # both in one statement carry two sets of clauses


def _add_object(buf, syms):
    """ADD OBJECT name AS class WITH member.path = value: quoted names and property paths."""
    if buf[1:2] != b"\x2e":
        return None
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    hidden = buf[2:3] == b"\xcc"
    name, t = rd.declared(3 if hidden else 2)
    if t >= end or buf[t] != S.AS_CLAUSE_MARK:
        raise Unsupported("ADD OBJECT AS missing")
    kind, t = rd.declared(t + 1)
    text = "ADD OBJECT %s%s AS %s" % ("PROTECTED " if hidden else "", name, kind)
    if t < end and buf[t] == 0xC2:
        text, t = text + " NOINIT", t + 1
    if t < end and buf[t] == S.REPLACE_WITH:
        puts = []
        while True:
            target, t = rd.ref(t + 1)
            if t >= end or buf[t] != S.EQ:
                raise Unsupported("ADD OBJECT WITH assignment missing")
            value, t = rd.expr(t + 1)
            puts.append("%s = %s" % (target, value))
            if t >= end or buf[t] != JOIN:
                break
        text += " WITH " + ", ".join(puts)
    if t != end:
        raise Unsupported("ADD OBJECT trailing bytes")
    return L.CommandLine(text)


def _object_call(buf, syms):
    """`_SCREEN.Forms[1].Controls[2].Move(1, 2)` as a statement."""
    text, t = read_ref(buf, 1, len(buf), syms)
    if t != len(buf) or text[-1] not in ")]":
        raise Unsupported("call statement form")
    return L.CommandLine(text)


def _optimize(buf, syms):
    """OPTIMIZE takes the place NOOPTIMIZE takes on every record command."""
    found = []
    for at in range(1, len(buf)):
        if buf[at] != 0x2F:
            continue
        try:
            line = L._emit_line(L._dec_statement(buf[:at] + b"\x30" + buf[at + 1:], syms))
        except (Unsupported, IndexError, struct.error):
            continue
        if line.count(" NOOPTIMIZE") == 1:
            found.append(line.replace(" NOOPTIMIZE", " OPTIMIZE"))
    return L.CommandLine(found[0]) if len(found) == 1 else None


def _calculate(buf, syms):
    """CALCULATE stores the word behind its lead and IN, ahead of every other clause."""
    t = 1
    if buf[1:2] == b"\x16":
        rd = Reader(buf, len(buf), syms)
        rd.trace = _Trace(syms)
        _area, t = rd.area(2)
    word = {0x30: "NOOPTIMIZE", 0x2F: "OPTIMIZE"}.get(buf[t] if len(buf) > t else None)
    if word is None:
        return None
    return L.CommandLine("%s %s" % (L._emit_line(L._dec_statement(buf[:t] + buf[t + 1:], syms)), word))


def _alter_key(buf, syms):
    """ALTER TABLE t ADD PRIMARY KEY | UNIQUE | FOREIGN KEY with FOR, TAG and REFERENCES."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    table, t = rd.name(2)
    for mark, word in ((b"\xc0\xcb\x17", "PRIMARY KEY"), (b"\xc0\xd3", "UNIQUE"),
                       (b"\xc0\xcc\x17", "FOREIGN KEY")):
        if buf[t:t + len(mark)] == mark:
            break
    else:
        return None
    text = _key_clauses(rd, t + len(mark), end, syms, word)
    return L.CommandLine("ALTER TABLE %s ADD %s" % (table, text))


def _key_clauses(rd, t, end, syms, word):
    """A table key behind its mark: `[expression] [FOR] [TAG] [REFERENCES] [COLLATE]`."""
    got = read_clauses(rd.buf, t, end, syms, [
        (b"", "", "expr"), (b"\x13", "FOR", "expr"), (b"\xca", "TAG", "ident"),
        (b"\xc9", "REFERENCES", "referenced"), (b"\x6b", "COLLATE", "expr")], rd)
    if ("REFERENCES" in rd.words) != (word == "FOREIGN KEY") \
            or not rd.words & {"", "TAG"} or "" not in rd.words and word != "FOREIGN KEY":
        raise Unsupported(word + " clauses")
    # VFP9 takes FOR only right behind the key expression
    texts = in_source_order(got)
    return " ".join([word] + sorted(texts, key=lambda text: (
        text.startswith(("TAG ", "REFERENCES ", "COLLATE ")))))


def _pack(buf, syms):
    """PACK [IN area] [MEMO | DBF | DATABASE] [table]. `PACK MEMO IN x` is a syntax error,
    so IN goes ahead of the word unless a table numbered first stands between them."""
    end = len(buf)
    rows = [(b"\x16", "IN", "area"), (b"\xc2", "DATABASE", None), (b"\x1b", "MEMO", None),
            (b"\x31", "DBF", None), (b"", "", "name")]
    rd = Reader(buf, end, syms)
    got = read_clauses(buf, 1, end, syms, rows, rd)
    if "IN" in rd.words and "" in rd.words and got[-1][0] \
            and (not got[0][0] or min(got[-1][0]) < min(got[0][0])):
        got = got[1:] + got[:1]
    return L.CommandLine(" ".join(["PACK"] + [text for _k, text in got]))


def _scatter(buf, syms):
    """SCATTER: bare, or with a TO or NAME target; ADDITIVE goes with NAME."""
    line = _table_command(buf, syms)
    rd = Reader(buf, len(buf), syms)
    read_clauses(buf, 1, len(buf), syms, COMMANDS[b"\x5e"][2], rd)
    if len(buf) > 1 and len(rd.words & {"TO", "NAME", "MEMVAR"}) != 1 \
            or "ADDITIVE" in rd.words and "NAME" not in rd.words:
        raise Unsupported("SCATTER without its target")
    return line


def _use(buf, syms):
    clauses = _use_clauses(buf, syms)
    return L.CommandLine("USE " + " ".join(_table_ahead(clauses, in_source_order(clauses))))


def _table_ahead(clauses, texts):
    """USE's clause `texts` with only the open mode and the work area ahead of the table."""
    at = texts.index(clauses[0][1]) if clauses[0][1] in texts else 0
    early = [text for text in texts[:at] if not re.match(
        r"(EXCLUSIVE|SHARED|NOUPDATE)$|IN ", text)]
    return [text for text in texts[:at] if text not in early] + [clauses[0][1]] \
        + early + texts[at + 1:]


def _use_clauses(buf, syms):
    """USE: the open mode and work area ahead of the table, everything else behind it.
    One byte means EXCLUSIVE in front of the name and AGAIN behind it."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    before = {0xBC: "EXCLUSIVE", 0xC2: "SHARED", 0xBE: "NOUPDATE"}
    lead, t = [], 1
    while t < end and (buf[t] in before or buf[t] == 0x16):
        rd.trace = trace = _Trace(syms)
        if buf[t] == 0x16:
            with trace.tap:
                text, t = rd.area(t + 1)
            t += 1 if buf[t:t + 1] == b"\x00" else 0
            lead.append((trace.key(), "IN " + text))
        else:
            lead.append((None, before[buf[t]]))
            t += 1
    rd.trace = trace = _Trace(syms)
    if t == end and lead:
        return lead
    with trace.tap:
        name, t = rd.name(t)
    rows = [(b"\xbc", "AGAIN", None), (b"\xc5\xfc", "NOREQUERY", "group_behind"),
            (b"\xc5", "NOREQUERY", None), (b"\xc6", "NODATA", None), (b"\x02", "ALIAS", "ident"),
            (b"\xc1", "INDEX", "names"), (b"\xc3", "ORDER", "name"), (b"\xc3", "OF", "name"),
            (b"\xd0", "CONNSTRING", "expr")] + _DIRECTION
    tail = read_clauses(buf, t, end, syms, rows, rd)
    return [(trace.key(), name)] + lead + _joined(tail, "OF", "ORDER")


def _group_behind(self, t):
    return self.expr(t - 1)


Reader.group_behind = _group_behind


def _delete_from(buf, syms):
    """DELETE target FROM <table list with joins> [WHERE ...]."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    target, t = rd.name(1)
    if t >= end or buf[t] != S.FROM_MARK:
        raise Unsupported("DELETE FROM missing")
    tables, t = L._dec_sql_from_list(buf, t + 1, end, syms)
    where = read_clauses(buf, t, end, syms, [(b"\xc6", "WHERE", "expr")], rd)
    return L.CommandLine(" ".join(["DELETE", target, "FROM", tables]
                                  + [text for _k, text in where]))


def _alter_column(buf, syms):
    """ALTER TABLE t ADD | ALTER | DROP column, written without the word COLUMN."""
    end = len(buf)
    rd = Reader(buf, end, syms)
    rd.trace = _Trace(syms)
    table, t = rd.name(2)
    if t < end and buf[t] == 0xBF and buf[-1] == 0xD2:
        line = L._emit_line(L._dec_statement(buf[:-1], syms))
        return L.CommandLine(line + " NOVALIDATE")
    words = {0xC0: "ADD", 0xBC: "ALTER", 0xC2: "DROP"}
    if t + 1 >= end or buf[t] not in words or buf[t + 1] not in (S.SYM, FC, S.STR, S.STR2):
        return _alter_key(buf, syms)
    line = L._emit_line(L._dec_statement(buf[:t + 1] + b"\xd5" + buf[t + 1:], syms))
    head = "ALTER TABLE %s %s" % (table, words[buf[t]])
    if not line.startswith(head + " COLUMN "):
        raise Unsupported("ALTER TABLE column form")
    return L.CommandLine(head + line[len(head + " COLUMN"):])


_SHAPED = [
    (b"\x33", _pack), (b"\x5e", _scatter),
    (b"\x69\x31", _alter_column), (b"\x51", _use), (b"\x71", _delete_from),
    (b"\x47\x28\x16", _set_no_order), (b"\x6f\xfc", _select_columns_first), (b"\x04", _at), (b"\x96", _add_object), (b"\x7d", _calculate), (b"\x54", _assign), (b"\x4a", _store), (b"\x99", _object_call),
    (b"\xad", _mouse), (b"\x47\x1d", _set_function), (b"\x3e", _replace),
    (b"\x19", _edit), (b"\x0d", _edit), (b"\x09", _edit),
    (b"\x17\x23", _display_record), (b"\x68\x31", _create_table_named),
    (b"\x70", _update), (bytes([S.LOCAL]), _declare), (b"\x37", _declare),
]


# Commands that take OPTIMIZE and NOOPTIMIZE.
_OPTIMIZED = b"\x08\x09\x0d\x11\x12\x14\x17\x19\x2a\x2b\x2d\x3a\x3e\x3f\x49\x4b\x4e\x56\x93"


# Leads whose clauses a source can write in any order behind the command's object, and
# whose main reader writes one fixed order: SAY and GET, APPEND FROM, COPY, COUNT, LOCATE, MODIFY,
# WAIT, DEFINE, SCAN, BROWSE.
_REREAD = frozenset(b"\x04\x06\x09\x0d\x11\x12\x19\x2d\x2f\x52\x73\x7e")
# Commands whose main reader writes one order; `reordered` asks the symbol table about it.
_FIXED_ORDER = frozenset(
    b"\x06\x08\x11\x12\x13\x17\x26\x29\x2b\x2d\x3d\x49\x4b\x51\x5a\x70\x73\x8c\x93\x96")
ORDERED_LEADS = _REREAD | _FIXED_ORDER | {0x5E, 0x5F}


def decode(buf, syms, opener=False):
    """The command in `buf` as a CommandLine, or None when this module does not know it."""
    if buf[0] == S.SCAN_LEAD and not opener:
        return None             # its body and end belong to the block walk
    if buf[0] in _OPTIMIZED and b"\x2f" in buf[1:]:
        line = _optimize(buf, syms)
        if line is not None:
            return line
    if buf == b"\x5f\x4a":
        return L.CommandLine("GATHER NAME")
    if buf == b"\xb0":
        return L.CommandLine("CD")              # shows the current directory
    if buf == b"\x47":
        return L.CommandLine("SET")             # opens the Data Session window
    for prefix, reader in _SHAPED:
        if buf[:len(prefix)] == prefix:
            return reader(buf, syms)
    return _table_command(buf, syms)
