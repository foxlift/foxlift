# ABOUTME: Modules with magic fe f2 ff 1b: a procedure-directory entry carries no class word.
# ABOUTME: One authored two-procedure image read through container.parse and lift_program.

import struct

from foxlift import container, lifter


def _module(procedures):
    """An authored fe f2 ff 1b module: an empty lead section, then one section per procedure."""
    code, directory = b"\x03\x00\x03\x00\x55\x00\x00", b""
    for name, body in procedures:
        directory += (struct.pack("<H", len(name)) + name + struct.pack("<IH", 37 + len(code), 0))
        code += (struct.pack("<H", len(body) + 5) + struct.pack("<H", len(body) + 2) + body
                 + b"\x03\x00\x55\x00\x00")
    proc_at = 37 + len(code)
    line_map = proc_at + len(directory)
    header = struct.pack("<HHIIIIII", len(procedures), 0, 37, proc_at, 0, line_map + 2, 1, line_map)
    return (b"\xfe\xf2\xff\x1b\x02\x01\x00".ljust(41, b"\0") + header.ljust(36, b"\0") + b"\xfc"
            + code + directory + struct.pack("<H", 0x31))


def test_procedures_keep_their_names():
    module = _module([(b"First", b"\x42\xfc\x61\xfd\xfe"), (b"Second", b"\x42\xfc\x2d\xfd\xfe")])
    assert container.procedure_names(module) == ["First", "Second"]
    assert lifter.lift_program(container.parse(module)) == [
        "PROCEDURE First", "RETURN .T.", "ENDPROC",
        "PROCEDURE Second", "RETURN .F.", "ENDPROC"]
