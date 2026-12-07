# ABOUTME: Pins CLEAR and PRIVATE statement grammars against authored oracle streams.
# ABOUTME: Keeps clause bytes and name-list joins exact; malformed tails stay unsupported.

import pytest

from foxlift import lifter


def _source(stream, symbols=()):
    return lifter.statement_source(bytes.fromhex(stream), list(symbols))


def test_clear_events_and_dlls_forms():
    assert _source("0e") == "CLEAR"
    assert _source("0ed5") == "CLEAR EVENTS"
    assert _source("0e5602fb05004d594c4942") == "CLEAR DLLS MYLIB"
    assert _source("0e5602fb04004c49423107fb04004c494232") == \
        "CLEAR DLLS LIB1, LIB2"


def test_clear_get_gets_and_screen_forms():
    # VFP9 distinguishes 3-letter GET (0xc1) from 4-letter GETS (0xc2),
    # and collapses SCREEN/SCREENS onto 0x26.
    assert _source("0ec1") == "CLEAR GET"
    assert _source("0ec2") == "CLEAR GETS"
    assert _source("0e26") == "CLEAR SCREEN"


@pytest.mark.parametrize(
    "stream",
    ["0ec100", "0ec103", "0ec1f70000", "0ec200", "0e2600", "0e2603", "0e99"],
)
def test_clear_keyword_trailing_and_unknown_bytes_fail_loudly(stream):
    with pytest.raises(lifter.Unsupported, match="CLEAR trailing bytes"):
        _source(stream, ["X"])


def test_private_name_list_and_all_like_forms():
    assert _source("35f7000007f7010007f70200", ["PA", "PB", "PC"]) == \
        "PRIVATE PA, PB, PC"
    assert _source("350318fb040070725f2a", ["PRX"]) == "PRIVATE ALL LIKE pr_*"
    assert _source("37f7000007f70100", ["PC1", "PC2"]) == "PUBLIC PC1, PC2"


@pytest.mark.parametrize("stream", ["0ed500", "0e5602", "350318", "35f60000"])
def test_round16_statement_tails_fail_loudly(stream):
    with pytest.raises(lifter.Unsupported):
        _source(stream)
