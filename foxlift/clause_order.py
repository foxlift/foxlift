# ABOUTME: Reads the source order of REPLACE, DELETE and RECALL clauses from the symbol table.
# ABOUTME: The compiled frame normalises the order; only the numbering of names and clause words keeps it.

"""Clause order of the record-scoped commands.

`DELETE IN t FOR c` and `DELETE FOR c IN t` compile to one frame. The symbol
table tells them apart, because the compiler numbers names in source order and
also numbers some clause words (IN, FOR, ALL, ...). Measured on the oracle
(r355-clauseorder, `tests/test_clause_order.py`):

- DELETE numbers the word of its first clause and no other.
- RECALL numbers no clause word.
- REPLACE numbers each word written ahead of the field list except IN, and the
  first word written behind it.
- FOR followed by a parenthesised condition numbers no word, and still counts
  as the first clause.

An order is a tuple of clause keys. `FIELDS` stands for REPLACE's field list,
`SCOPE` for ALL, REST, NEXT n or RECORD n.
"""

from dataclasses import dataclass
from itertools import permutations

FIELDS, SCOPE, NOOPTIMIZE, FOR, WHILE, IN = (
    "FIELDS", "SCOPE", "NOOPTIMIZE", "FOR", "WHILE", "IN")

DEFAULT_ORDER = {
    "DELETE": (SCOPE, FOR, WHILE, IN, NOOPTIMIZE),
    "RECALL": (SCOPE, FOR, WHILE, IN),
    "REPLACE": (FIELDS, SCOPE, NOOPTIMIZE, FOR, WHILE, IN),
}


@dataclass(frozen=True)
class Clause:
    word: str          # the word the table may hold: ALL, FOR, IN, ...
    text: str          # the clause as written
    names: tuple = ()  # symbol indexes the clause's operands resolve
    silent: bool = False   # its word is never numbered (a parenthesised FOR)


def numbered_words(verb, order, clauses):
    """The clause keys whose words the compiler numbers in this order."""
    if verb == "RECALL":
        return ()
    ahead, behind = (), order
    if verb == "REPLACE":
        at = order.index(FIELDS)
        ahead, behind = order[:at], order[at + 1:]
    keys = [k for k in ahead if k != IN] + list(behind[:1])
    return tuple(k for k in keys if not clauses[k].silent)


def fits(verb, order, clauses, syms, is_old, start):
    """How many entries this order numbers from slot `start` on, or None when
    the table does not hold them there.

    Every new name and numbered word must take the next free slot. Names inside
    one clause may stand in any order: a call chain resolves its arguments
    ahead of its member name."""
    known = set()

    def free(i):
        while i < len(syms) and is_old(i):
            i += 1
        return i

    slot = free(start)
    words = numbered_words(verb, order, clauses)
    for key in order:
        groups = []
        if key in words:
            hits = [i for i, s in enumerate(syms)
                    if isinstance(s, str) and s.upper() == clauses[key].word]
            if len(hits) != 1:
                return None
            groups.append(hits)
        groups.append(sorted(set(clauses[key].names)))
        for group in groups:
            for i in group:
                if is_old(i) or i in known:
                    continue
                if i != slot:
                    return None
                known.add(i)
                slot = free(slot + 1)
    return len(known)


def _late_starts(verb, order, clauses, syms, is_old):
    """Slots this order's entries may start at: its lowest new entry, or its
    lowest new word with the names below it numbered earlier. Empty unless a
    new word and a new operand name are both numbered."""
    words = {i for k in numbered_words(verb, order, clauses)
             for i, s in enumerate(syms)
             if isinstance(s, str) and s.upper() == clauses[k].word and not is_old(i)}
    names = {i for c in clauses.values() for i in c.names if not is_old(i)} - words
    if not words or not any(i > min(words) for i in names):
        return []
    return sorted({min(words | names), min(words)})


def _orders(verb, clauses):
    """The orders to try, nearest to the default first."""
    default = [k for k in DEFAULT_ORDER[verb] if k in clauses]
    rank = {k: i for i, k in enumerate(default)}

    def distance(order):
        return sum(rank[a] > rank[b]
                   for i, a in enumerate(order) for b in order[i + 1:])

    return sorted(permutations(default), key=distance)


def _measured(order) -> bool:
    """NOOPTIMIZE ahead of the field list is not measured, and a scope word
    right behind it may not be read as one (round 223): never switch to those."""
    if NOOPTIMIZE not in order:
        return True
    at = order.index(NOOPTIMIZE)
    return (FIELDS not in order[at:]) and order[at + 1:at + 2] != (SCOPE,)


def text_of(verb, order, clauses) -> str:
    return " ".join([verb] + [clauses[k].text for k in order])


def order_of(verb, clauses, text):
    """The order `text` is written in, or None."""
    return next((o for o in _orders(verb, clauses)
                 if text_of(verb, o, clauses) == text), None)


def written_order(verb, clauses, syms, is_old, start, current, bracketed=False):
    """The order the table proves, or None when `current` (the text about to be
    emitted, None if there is none) already numbers the table as stored or no
    order does. `bracketed` says that text brackets a condition's lead string,
    which numbers no FOR."""
    orders = _orders(verb, clauses)
    counts = {o: fits(verb, o, clauses, syms, is_old, start) for o in orders}
    # REPLACE: the order that accounts for the most entries in a row is the one
    # written. DELETE's next word may be the next DELETE's.
    most = max((n or 0 for n in counts.values()), default=0) if verb == "REPLACE" else 0
    if any(n is not None and n >= most and text_of(verb, o, clauses) == current
           for o, n in counts.items()):
        return None
    # An order that numbers nothing new holds for any table: no evidence,
    # unless the current text needs a word the table does not hold at all.
    found = [o for o in orders if counts[o] and counts[o] >= most]
    if not found and not bracketed and any(
            clauses[k].word not in syms
            for o in orders if text_of(verb, o, clauses) == current
            for k in numbered_words(verb, o, clauses)):
        found = [o for o in orders if counts[o] == 0]
    if not found:
        # A line the compiler rejected numbers names no operand accounts for,
        # so the statement's own entries start further on (cells `gap1`-`gap5`).
        # They must still run without a gap, and the order that accounts for
        # the most entries, the one starting lowest, is the one written.
        starts = {}
        for o in orders:
            for at in _late_starts(verb, o, clauses, syms, is_old):
                if fits(verb, o, clauses, syms,
                        lambda i, at=at: i < at or is_old(i), at):
                    starts[o] = at
                    break
        found = [o for o in starts if starts[o] == min(starts.values())]
    if any(text_of(verb, o, clauses) == current for o in found):
        return None
    return next((o for o in found if _measured(o)), None)
