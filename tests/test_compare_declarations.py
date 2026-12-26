# ABOUTME: The compiled-program comparator reads the names a section is reached by, not only its code.
# ABOUTME: Authored VFP9 pairs: one class file against copies that differ in a single declaration.

import base64
import json
from pathlib import Path

from foxlift import compare

PROGRAMS = {name: base64.b64decode(fxp) for name, fxp in json.loads(
    (Path(__file__).parent / "fixtures/declaration_pairs.json").read_text()).items()}


def test_a_changed_declaration_is_never_equal_and_a_changed_spelling_always_is():
    """`u_` programs rename or re-mark a class, parent, library, method, property or procedure;
    `e_` programs change letter case, spacing, comments or PROCEDURE to FUNCTION."""
    base = PROGRAMS["base"]
    verdicts = {name: (compare.compare_compiled(base, fxp).equal,
                       compare.compare_compiled(fxp, base).equal,
                       compare.compare_native_member(base, fxp).equal)
                for name, fxp in PROGRAMS.items()}
    assert len(verdicts) == 23
    assert verdicts == {name: (not name.startswith("u_"),) * 3 for name in verdicts}
