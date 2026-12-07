# ABOUTME: Explicit code-page policy for VFP-facing source bytes — Option A (docs/VERBATIM.md).
# ABOUTME: Internal str values are a lossless latin-1 byte carrier; cp936 is the display codec.

"""One explicit representation for emitted source bytes.

Measured ground (docs/VERBATIM.md): the affected corpus population stores CP936/GBK
source bytes in verbatim 0x01 statements and inside compiled fb/d9 string literals,
while DBF code-page marks are not uniformly trustworthy (three carriers declare
0x03/cp1252 over strict-GBK content). The policy here therefore never transcodes:

- ``CARRIER`` ("latin-1") is BIJECTIVE bytes <-> code points. Every str flowing through
  the lifter carries stored bytes losslessly; it is an internal transport, not a claim
  about semantics, and it must never reach disk through a default UTF-8 writer.
- ``prg_bytes()`` is THE one explicit byte-producing path for VFP-facing standalone or
  container .prg content: it re-materialises the carried bytes exactly.
- ``display_text()`` renders stored bytes for humans/tests under the measured content
  code page (CP936), strictly — mojibake stays visible instead of being laundered.
- ``cpid_for_source_bytes()`` derives writer-side metadata from what the bytes ARE:
  a wrong source declaration cannot override measured content, so generated project
  metadata must describe the emitted bytes, never copy a possibly-wrong input mark.
"""

CARRIER = "latin-1"        # bijective byte carrier; NOT a semantic decode
VFP_CODE_PAGE = 936        # CP936 / GBK — measured content page of the GBK population
DISPLAY_CODEC = "cp936"    # strict display rendering; failures stay loud

CPID_LATIN = 1252          # Windows ANSI project CPID for ASCII/Western content
CPID_GBK = 936             # project CPID describing strict-CP936 content


def prg_bytes(lines) -> bytes:
    """Materialise lifted source lines as the exact VFP-facing file bytes.

    One newline-joined LF layout, matching every existing emitter; each line's
    characters are carried back to their stored bytes via CARRIER. Callers must write
    the result with write_bytes (or an equivalent binary sink) — never write_text.
    """
    lines = list(lines)
    return b"\n".join(l.encode(CARRIER) for l in lines) + (b"\n" if lines else b"")


def decode_source_bytes(raw: bytes, codec: str | None, *,
                        preserve_raw: bool = False) -> str:
    """Decode VFP symbol/payload/verbatim bytes under ``codec`` (or latin-1).

    When ``preserve_raw`` is True and ``codec`` is a non-latin-1 codec, undecodable
    raw high bytes are carried via ``surrogateescape`` (U+DC80..U+DCFF) so they
    never collide with decoded Unicode characters in ``codec`` and re-encode back
    to their exact original bytes via :func:`table_prg_bytes`.
    When ``preserve_raw`` is False (display default), decode failures fall back to
    latin-1. Unknown codec names always fall back to latin-1.
    """
    eff = codec or "latin1"
    if preserve_raw and eff.lower().replace("-", "") != "latin1":
        try:
            return raw.decode(eff, "surrogateescape")
        except LookupError:
            return raw.decode("latin1")
    try:
        return raw.decode(eff)
    except (UnicodeDecodeError, LookupError):
        return raw.decode("latin1")


def display_surrogate_text(text: str) -> str:
    """Render any surrogateescape bytes (U+DC80..U+DCFF) as latin-1 for UTF-8 metadata."""
    return "".join(
        chr(ord(c) - 0xDC00) if 0xDC80 <= ord(c) <= 0xDCFF else c
        for c in text
    )


def table_prg_bytes(lines, codec: str | None) -> bytes:
    """prg_bytes for a module parsed with a table's code page (container.parse codec=).

    When ``codec`` is set, encode through ``codec`` with ``surrogateescape`` first so:
    - valid multi-byte characters in U+0080..U+00FF (e.g. GBK 0xA1 0xEC '§') restore
      their original multi-byte sequence instead of collapsing to latin-1;
    - undecodable raw high bytes carried via ``preserve_raw=True`` (U+DC80..U+DCFF)
      restore their exact raw byte without colliding with Unicode characters in
      ``codec`` (e.g. raw 0xA7 never silently transcodes to GBK 0xA1 0xEC).
    Falls back to CARRIER (latin-1) only when ``codec`` is None or cannot encode a
    plain latin-1-carried line; raises UnicodeEncodeError when neither carries every line.
    """
    lines = list(lines)
    if codec:
        try:
            return (b"\n".join(l.encode(codec, "surrogateescape") for l in lines)
                    + (b"\n" if lines else b""))
        except UnicodeEncodeError:
            pass
    return prg_bytes(lines)


def display_text(raw: bytes, codec: str = DISPLAY_CODEC) -> str:
    """Human/test-facing rendering of stored source bytes (strict, default CP936).

    Raises UnicodeDecodeError on non-conforming bytes on purpose: silent repair would
    hide exactly the corruption this module exists to prevent. Pass ``codec`` (e.g.
    ``"cp1250"``, ``"cp1252"``, ``"cp852"``) when rendering bytes from a non-CP936
    code page.
    """
    return raw.decode(codec)


def cpid_for_source_bytes(raw: bytes) -> int:
    """Project-writer CPID describing these source bytes (measured-content rule).

    Strict-CP936 with at least one non-ASCII byte -> 936; anything else -> 1252. The
    mark describes the bytes we emit, never a declaration read next to them.
    """
    if not raw.isascii():
        try:
            raw.decode("cp936")
        except UnicodeDecodeError:
            return CPID_LATIN
        return CPID_GBK
    return CPID_LATIN


# High bytes in CP-1250 that represent Romanian/Polish/Central-European letters
# (Ş/ş/Ţ/ţ/Ă/ă/Ł/ł/Ś/ś/Ź/ź/Ż/ż/Ć/ć/Ę/ę/Ń/ń) while colliding with punctuation or
# different characters in CP-1252. Used strictly for advisory ambiguity warnings.
_CP1250_OVERLAP_BYTES = frozenset({
    0x8C, 0x8F, 0x9C, 0x9F, 0xA3, 0xAA, 0xAF, 0xB3,
    0xBA, 0xBF, 0xC3, 0xDE, 0xE3, 0xE6, 0xEA, 0xF1, 0xFE,
})
_CANDIDATE_CODECS = ("cp1252", "cp1250", "cp852", "cp936")


def _strict_decodes_all(blobs: list[bytes], codec: str) -> bool:
    for b in blobs:
        try:
            b.decode(codec)
        except (UnicodeDecodeError, LookupError):
            return False
    return True


def encoding_diagnostics(blobs, declared_codec: str | None) -> dict:
    """Advisory encoding check over raw text/code blobs from a VFP table or file.

    Never mutates or transcodes bytes. Reports whether non-ASCII bytes are present,
    whether they decode strictly under ``declared_codec``, which common VFP codecs
    accept every blob strictly, and whether the declared-vs-content encoding is
    ambiguous (e.g. unmarked 0x00 table with high bytes, CP-1250 bytes undefined in
    declared CP-1252 such as 0x8D/0x8F/0x9D, GBK stored inside a 0x03 table, or
    0x03/CP-1252 content containing CP-1250 Central/Eastern European overlap bytes).
    """
    non_ascii = [b for b in blobs if b and not b.isascii()]
    if not non_ascii:
        return {
            "has_non_ascii": False,
            "declared_codec": declared_codec,
            "declared_valid": True,
            "ambiguous": False,
            "candidate_codecs": [],
            "warnings": [],
        }

    declared_valid = (
        _strict_decodes_all(non_ascii, declared_codec)
        if declared_codec is not None
        else False
    )
    candidates: list[str] = []
    if declared_codec and declared_valid:
        candidates.append(declared_codec)
    for c in _CANDIDATE_CODECS:
        if c not in candidates and _strict_decodes_all(non_ascii, c):
            candidates.append(c)

    warnings: list[str] = []
    ambiguous = False
    if declared_codec is None:
        ambiguous = True
        warnings.append(
            "non-ASCII bytes present with no mapped DBF code-page mark; "
            "raw bytes preserved without transcoding"
        )
    elif not declared_valid:
        ambiguous = True
        warnings.append(
            "non-ASCII bytes are invalid under declared codec %s; "
            "raw bytes preserved without transcoding" % declared_codec
        )
    elif declared_codec == "cp1252":
        if "cp936" in candidates:
            ambiguous = True
            warnings.append(
                "declared cp1252 non-ASCII bytes also decode strictly as cp936 (GBK); "
                "raw bytes preserved without transcoding"
            )
        raw_bytes = set().union(*non_ascii)
        if raw_bytes & _CP1250_OVERLAP_BYTES:
            ambiguous = True
            warnings.append(
                "declared cp1252 contains high bytes shared with cp1250 "
                "(Central/Eastern European letters); raw bytes preserved without transcoding"
            )

    return {
        "has_non_ascii": True,
        "declared_codec": declared_codec,
        "declared_valid": declared_valid,
        "ambiguous": ambiguous,
        "candidate_codecs": candidates,
        "warnings": warnings,
    }
