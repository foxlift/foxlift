"""Every command form of the VFP9 reference that foxlift reads, from authored one-line programs.

`fixtures/command_forms.json` holds, per program, what VFP9 SP2 compiled and the source
foxlift writes for it. Each of those sources was compiled again by VFP9 and gave back the
same statements and names, so a changed line here has to be proven on the compiler again.
"""

import base64
import json
from pathlib import Path

import pytest

from foxlift import container, lifter

FORMS = json.loads((Path(__file__).parent / "fixtures/command_forms.json").read_text())


def test_every_proven_form_lifts_to_the_source_that_recompiled_equal():
    wrong = {}
    for name, (fxp, source) in FORMS.items():
        try:
            got = lifter.lift_program(container.parse(base64.b64decode(fxp)))
        except lifter.Unsupported as refusal:
            got = ["REFUSED " + str(refusal)]
        if got != source:
            wrong[name] = (source, got)
    assert not wrong, "%d of %d: %r" % (len(wrong), len(FORMS), list(wrong.items())[:3])


def test_text_vfp9_would_reject_or_read_differently_is_refused():
    """`DO a.b + c` is a syntax error and `DO a.b+c` names a file; a folded quotient's double
    that no token reaches would come back one unit in the last place off."""
    unspellable = {
        "18fc f40000 f70100 f70200 06": ["A", "B", "C"],
        "1814fc f70000 f70100 06": ["A", "B"],
        "18f70000 16fc f70100 f70200 06": ["A", "B", "C"],
        "54f7000010 fc fa1412 66bf3c94d750de3f cc": ["A"],
    }
    for stream, names in unspellable.items():
        with pytest.raises(lifter.Unsupported):
            lifter.statement_source(bytes.fromhex(stream), names)


def test_a_clause_never_stands_ahead_of_the_table_use_opens():
    """`USE ALIAS b (a+'x')` is a syntax error, whatever an older table's numbering says."""
    stream = bytes.fromhex("51 fc f70100 fb010078 06 03 fd 02 f70000")
    section = container.Section(offset=0, declared=0, framing="u16", symbols=["B", "A"], statements=[
        container.Statement(offset=0, declared=len(stream) + 2, stream=stream)])
    assert lifter.lift_section(section) == ["USE (A + 'x') ALIAS B"]


def test_a_statement_cut_short_is_never_read_as_another_one():
    """Dropping the last byte leaves no text that claims the whole statement."""
    kept = []
    for name, (fxp, _source) in FORMS.items():
        for section in container.parse(base64.b64decode(fxp)).sections:
            for stmt in section.statements:
                if not stmt.stream or len(stmt.stream) < 3:
                    continue
                try:
                    whole = lifter.statement_source(stmt.stream, section.symbols)
                    short = lifter.statement_source(stmt.stream[:-1], section.symbols)
                except lifter.Unsupported:
                    continue
                if short == whole:
                    kept.append((name, whole))
    assert not kept, kept[:5]


def test_a_long_sum_lifts_and_an_endless_one_is_refused():
    """Printing recurses once per term: real code joins hundreds, corrupt input any number."""
    def section(terms):
        stream = bytes.fromhex("54f7000010fc") + b"\xf8\x01\x01" + b"\xf8\x01\x01\x06" * (terms - 1)
        return container.Section(offset=0, declared=0, framing="u16", symbols=["X"], statements=[
            container.Statement(offset=0, declared=len(stream) + 2, stream=stream)])
    assert lifter.lift_section(section(3000)) == ["X = " + " + ".join(["1"] * 3000)]
    with pytest.raises(lifter.Unsupported):
        lifter.lift_section(section(60000))
