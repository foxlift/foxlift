# ABOUTME: VM-free tests for VFP9 COM/OLEPUBLIC PE overlay preambles (r347-comoverlay).
# ABOUTME: Layout measured on clean-room VFP9 BUILD EXE/DLL output: ASCII COM table + 14-byte 'C' trailer + APP header.
from __future__ import annotations

import struct

import pytest

from foxlift import appcontainer
from foxlift.appcontainer import ContainerError
from test_appcontainer import build_container  # noqa: E402
from test_round283_iconoverlay import (  # noqa: E402
    ONE_IMAGE,
    PE_OVERLAY_START,
    icon_file,
    pe_wrapper,
)


def _len_field(text: str) -> bytes:
    raw = text.encode("ascii")
    return f"{len(raw):4d}".encode("ascii") + raw


def com_block(n_classes: int = 1, ver: int = 4) -> bytes:
    """Synthetic version-4 VFP9 COM/OLEPUBLIC registration block."""
    parts = [f"{ver:4d}{n_classes:4d}{4:4d}{103:4d}".encode("ascii")]
    for idx in range(n_classes):
        fields = [
            f"DemoClass{idx}",
            f"c:\\demo\\main{idx}.prg",
            f"demo.DemoClass{idx}",
            "1",
            f"demo.DemoClass{idx}",
            "{00000000-0000-0000-0000-000000000001}",
            "{00000000-0000-0000-0000-000000000002}",
            "",
        ]
        parts.extend(_len_field(f) for f in fields)
    typelib = [
        "{00000000-0000-0000-0000-000000000003}",
        "demo Type Library",
        "1.0",
    ]
    parts.extend(_len_field(f) for f in typelib)
    return b"".join(parts)


def com_overlay(n_classes: int = 1, *, distance: int | None = None, with_icon: bool = False):
    pre = b""
    if with_icon:
        ico = icon_file(ONE_IMAGE)
        ico_tr = b"\x00\x83I\x00" + b"\x00" * 6 + struct.pack("<I", len(ico) + 14)
        pre += ico + ico_tr
    blk = com_block(n_classes)
    dist = len(blk) + 14 if distance is None else distance
    trailer = appcontainer.COM_TRAILER_HEAD + struct.pack("<I", dist)
    base = PE_OVERLAY_START + len(pre) + len(blk) + len(trailer)
    container = build_container([("m.prg", b"M" * 32, 0x0E)], base=base)[0]
    return pe_wrapper() + pre + blk + trailer + container[base:], base


@pytest.mark.parametrize("n_classes", [1, 2], ids=["one_class", "two_classes"])
def test_com_overlay_base_derived_scan_free(n_classes):
    blob, base = com_overlay(n_classes)
    assert appcontainer.container_base(blob) == base
    app = appcontainer.load(blob)
    assert app.base == base
    assert app.entries[0].name == "m.prg"
    assert app.accepted


def test_icon_then_com_overlay_chained_scan_free():
    blob, base = com_overlay(2, with_icon=True)
    assert appcontainer.container_base(blob) == base
    app = appcontainer.load(blob)
    assert app.base == base
    assert app.accepted


def test_com_trailer_distance_mismatch_raises():
    wrong = len(com_block(1)) + 15
    blob, _ = com_overlay(1, distance=wrong)
    with pytest.raises(ContainerError, match="COM overlay.*trailer distance"):
        appcontainer.load(blob)


def test_non_vfp_overlay_not_mistaken_for_com_block():
    blob = pe_wrapper() + b"not a com overlay at all"
    assert appcontainer.container_base(blob) == PE_OVERLAY_START
    with pytest.raises(ContainerError, match="no APP container header"):
        appcontainer.load(blob)
