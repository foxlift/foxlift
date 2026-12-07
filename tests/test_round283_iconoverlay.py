# ABOUTME: VM-free tests for an EXE overlay that starts with an application icon (r283-iconoverlay).
# ABOUTME: Layout as measured on VFP 9 BUILD EXE output: ICO file, 14-byte trailer, then the APP header.

import struct

import pytest

from foxlift import appcontainer
from foxlift.appcontainer import ContainerError
from test_appcontainer import build_container  # noqa: E402

PE_OVERLAY_START = 0x3A0


def pe_wrapper() -> bytes:
    """DOS stub, PE header and one section whose raw data ends at PE_OVERLAY_START."""
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = bytearray(24 + 0xE0)
    pe[:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 6, 1)
    struct.pack_into("<H", pe, 20, 0xE0)
    sect = bytearray(40)
    struct.pack_into("<I", sect, 16, 0x200)
    struct.pack_into("<I", sect, 20, 0x1A0)
    image = bytes(dos) + bytes(pe) + bytes(sect) + b"\x00" * 0x200
    assert len(image) == PE_OVERLAY_START
    return image


def icon_file(images) -> bytes:
    """ICO file from (size, bits, image bytes) triples: header, 16-byte directory entries, images.

    The payloads are filler; the overlay reader parses only the directory."""
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    directory = b""
    for dim, bits, size in images:
        directory += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, bits, size, offset)
        offset += size
    return header + directory + b"".join(b"\x28" * size for _, _, size in images)


def icon_overlay(images, distance=None):
    """PE + ICO + 14-byte trailer + APP container. Returns (blob, header offset).

    The container's header is placed where the measured layout puts it, ICO length + 14
    past the overlay start; `distance` is what the trailer's u32 claims."""
    ico = icon_file(images)
    if distance is None:
        distance = len(ico) + 14
    trailer = b"\x00\x83\x49\x00" + b"\x00" * 6 + struct.pack("<I", distance)
    base = PE_OVERLAY_START + len(ico) + len(trailer)
    container = build_container([("m.prg", b"M" * 32, 0x0E)], base=base)[0]
    return pe_wrapper() + ico + trailer + container[base:], base


ONE_IMAGE = [(16, 32, 1128)]
TWO_IMAGES = [(16, 32, 1128), (32, 32, 4264)]


@pytest.mark.parametrize("images", [ONE_IMAGE, TWO_IMAGES], ids=["one_image", "two_images"])
def test_icon_overlay_base_derived_scan_free(images):
    blob, base = icon_overlay(images)
    assert appcontainer.container_base(blob) == base
    app = appcontainer.load(blob)
    assert app.base == base
    assert app.entries[0].name == "m.prg"
    assert app.accepted


def test_icon_trailer_distance_disagreeing_with_ico_length_raises():
    wrong = len(icon_file(ONE_IMAGE)) + 15
    blob, _ = icon_overlay(ONE_IMAGE, distance=wrong)
    with pytest.raises(ContainerError, match="trailer distance"):
        appcontainer.load(blob)
