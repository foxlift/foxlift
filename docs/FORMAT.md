# The Visual FoxPro compiled-module format

ABOUTME: Byte-level reference for the VFP compiled-module container, as established against a VFP9 oracle.
ABOUTME: Every claim here is measured; anything unverified is marked UNVERIFIED and must not be relied on.

Everything below was established either by compiling controlled sources on the VFP9 oracle
(see [ORACLE.md](ORACLE.md)) or by measuring the corpora. Offsets are hex, integers are
little-endian unless stated.

**Rule for this document: no claim goes in without evidence.** If you infer something, mark it
UNVERIFIED until an oracle probe or a corpus count confirms it. Three format assumptions in the
first implementation looked obviously right and were all wrong (§7).

## 1. Container magic

A compiled module begins with a 4-byte magic. The same magic introduces standalone `.fxp` files
**and** the `OBJCODE` memo of `.scx`/`.vcx` records — one decoder serves both.

| Magic | Count in public corpus | Meaning |
|---|---:|---|
| `fe f2 ff 20` | 24,518 | Normal module. VFP8 and VFP9 both emit this. |
| `fe f2 ff 22` | 16 | Normal module, **u32 section framing** (§3) |
| `fe f2 ff 1f` | 9 | Normal module, older variant |
| `fe f2 ff 1b` | 35 distinct records | Normal module, earlier VFP: procedure entries without a class word (below) |
| `fe f2 ff ff` / `fe` / `fd` / `fc` | 901 distinct files | FoxPro 2.x program, a different container, see §12 |
| `fe f2 ee XX`, `fe f2 fe`, `fe f2 fc` | 6 `ee` files in corpora 1 and 2 | **Encrypted**, see §8 |

The fourth byte names the compiler generation. It selects the section framing (`22` → u32), the
procedure entry and `SELECT` layout (`1b`, below) and, for `1f`, the system-menu numbers. In
corpora 3 and 4 it is `20` in 125,194 distinct modules, `1f` in 7,401, `22` in 581 and `1b` in 80.
VFP8 and VFP9 share `20`, so that byte alone does not say which of the two wrote a module.

**System-menu numbers.** `ec <id>` stores a system menu name by number, and VFP9 added a name
between `0d` and `22`. Modules with their menu source beside them agree that `1f` stores the ids
from `_MFILE` to `_MTOOLS` one lower than VFP9. Some `20` modules use the same older numbers. They
are recognised by an id that VFP9 gives to a whole menu standing where only a bar can stand
(`DEFINE BAR` with `23`, `39`, `70`, `7d` or `c5`), or by a menu slot holding `22`, `38`, `6f`, `7c`
or `8f`, which are no menus in VFP9. Of 62 distinct compiled menu programs with a `.mpr` beside
them, 57 give the author's names, 3 have a source that does not match the compiled file, 1 uses
bars VFP9 no longer has and is refused, and **1 uses the older numbers without any such id: it
lifts with the neighbouring names and nothing in the file shows it.**

Bytes 4–8 are `02 01 00 00 00` in both VFP8 (a production EXE) and VFP9 (oracle output). Note this
establishes **container** compatibility only. It says nothing about opcode-semantics stability
across versions — do not repeat that inference.

A `fe f2 ff 1b` module has the header, sections and name tables of §2-§7. Its procedure directory
differs: an entry is `<u16 nlen> <name> <u32 offset from B> <u16 0>`, two bytes shorter than the
entry the other magics carry, because the class word is absent. Measured on the 35 distinct `1b`
`OBJCODE` records of `.vcx` files in corpora 2 and 3: in 35 of 35 the entries end exactly at the
line map, and their names are the `PROCEDURE` names of the record's `METHODS` memo. 34 of the 35
lift; each recompiles on VFP9 to the statements of the stored record (`compare_compiled(...).equal`),
one of them with the dots taken out of two procedure names, which a `.prg` does not accept.

A `1b` module stores a `SELECT` with its columns ahead of FROM: `6f <columns> 15 <tables> ...`.
Behind it, the later compilers store `6f 15 <tables> <columns> ...`. The star is a mark of its own
(`c7`) in every version; `SELECT FROM t`, which VFP9 accepts, has no such mark and is refused.

## 2. Header

Immediately after the magic is a block of u32 fields, most of them section offsets and lengths.
The front-header field layout is still not fully mapped — code sections are located by
validation (§3) rather than by reading a length field.

**The first section is where the header puts it** (round 313, r313-firstsection). An inner
header begins at B = module + 41 in a standalone module (`.fxp`, `OBJCODE`, `system.app`) and
at module + 4 in a program restored from a built EXE or APP: `u16 B` directory entries,
`u16 B+2` classes, `u32 B+4` the offset from B of the first section's prologue, `u32 B+8` the
procedure directory's offset from B (0, or a section's symbol-table end, in 194,686 of the 194,689
scored modules the reader accepts), and line-table fields: `u32 B+24` to `u32 B+16` spans two bytes per line
counted by `u32 B+20` in all 194,689. `u32 B+4` reads 37 in every module measured, whatever the
code size (the 194,689, round 313's cells, round 307's 9 EXE/APP builds). The byte at B+36,
which a u16 reading takes as the first section's marker, is the header's last byte (`0xfc` in
most stored records, `0x85` from the oracle guest); a u32 prologue is `00 00 <u32 N>`. `u32 9`
is the module length − 25 in every scored `OBJCODE` memo and every authored `.fxp` cell (not in
`system.app`). `u16 39` is an XOR-affine function of bytes 0–38 alone (of 1,922 corpus headers
left out of the fit, 1,919 predicted, 0 wrong, 3 outside the fitted span; 21 / 21 cells;
`round313_checksum.json`). Header bytes can still validate as a section: `00 85 03` at 76,
`00 00 <u16 39>` at 37, an empty u32 section at 9 when `u32 13` is 768, an empty u16 section at
40 when the entry and class counts are both 3. The reader refuses all four. The first two run
across the declared first section (r313-firstsection). The last two end before it and are the
header's own fields (r314-nothingahead): in authored programs whose code is fixed, the section
at 40 appears at exactly 3 entries and 3 classes (2 or 4 of either: none), and the section at 9
at exactly `u32 13` = 768 (767, 769: none; a longer file stem moves `u32 9`, not `u32 13`).

**Class identities are not in that front header.** Oracle r43-fxphdr: DEFINE CLASS name,
AS base, and OLEPUBLIC live in a directory after the last section terminator and its
`55` symbol table (count may be 0):

```
<u16 nlen> <name bytes> <u16 blen> <base bytes> <u16 unk0> <u16 unk1> <u16 ole>
```

Name and base keep the stored source case. `ole` is 1 for `OLEPUBLIC`, 0 otherwise.
`unk0` grows when PROCEDURE/FUNCTION members are added; it is not a simple member
count (PROCEDURE and FUNCTION differ). Method names ride a second directory
immediately before the class-init section: `<u16 nlen> <name> <u32> <u32>`, with
the last u32 overlapping the next section marker. Names include ADD OBJECT
events (`object.event`). Each class-init `a2`/`a3`/`9e` INT32 is a 1-based
index into that list (public / PROTECTED / HIDDEN). A non-class program has
zero class records.

The sections between the start of a class module's body region and its
class-init section are its MEMBERS, one per class-init index, and a member with
an empty body occupies its section exactly like one with a body: `PROCEDURE m1 /
ENDPROC / PROCEDURE m2 / RETURN 1 / ENDPROC` and the same pair with a body in
m1 both compile to four sections with two `a2`. A module with no top-level code
carries one leading empty section of padding, which top-level code replaces when
it is present, and a comment-only body compiles to an empty section. So a
leading empty is padding only in the SURPLUS over the index count (r51-emptymethod). The same `object.event` spelling rides the non-class
procedure directory (`<u16 nlen> <name> <u32> <u16 0> <u16 0xffff>`) of
COMPILE FORM METHODS (commandgroup `cdSave.Click`); a standalone PRG
`PROCEDURE cdSave.Click` is rejected (r44-stmtcount). See
`foxlift.container.class_identities`, `procedure_names`, and
`probes/oracle_harvest/round43_fxphdr_batch.py`.

In an authored VFP9 APP with a comment-only PRG, the four bytes at inner-header B+28 store the source file's DOS timestamp. Changing only the file time changed these bytes and the program still returned true. The next four bytes at B+32 point into the APP name pool at the original PRG path. Adding other project members changed the offset while it still resolved to the same source filename. An added callable procedure changed the native sections, and an explicit false return changed both the sections and the runtime result. The application verifier counts matching empty PRGs separately and requires both source pointers to resolve, with every other byte equal.

## 3. Code sections

A module holds one or more code sections. A section is:

```
<marker byte> <length field>   prologue; u16 field normally, u32 in some modules
  <statement>                  statements tile the section exactly
  <statement>
  ...
03 00                          section terminator
```

**The length value N counts marker + statements + terminator — everything except the length
field itself.** Established by fresh oracle compiles of 1/2/3-statement programs
(N = 18/33/50 = 3 + Σstmt for 15-byte `? 'one'`-shaped statements) and by `listener.vcx`
`fxabstract` (single 87-byte method, N = 1 + 87 + 2 = 90).

The historical reading — "N counts the marker byte onward, terminator not counted" — produces
identical numbers for u16 fields *by accident*: the field's own 2 bytes cancel the terminator's
2, so the terminator lands exactly at `fc + N`. With a u32 field they do not cancel, which is
why every early attempt to read those sections failed. Operationally:

- u16 field: statements begin at `fc+3`; terminator begins at `fc+N`
- u32 field: statements begin at `fc+5`; terminator begins at `fc+N+2`

The original 16/29/42 measurements are reproduced exactly by the corrected arithmetic
(`3 + 13n` = marker + n thirteen-byte statements + terminator).

**The marker byte is not a constant.** It is `0xFC` in standalone programs and other values
(`0x00` observed) in form and class methods. Do not match on it. Sections are found by scanning
for a candidate whose statements tile exactly up to the computed terminator position, then
confirming `03 00` sits there. Two extra rules prune garbage, both earned from real failures:
a candidate whose statements are ALL unknown-shaped is rejected (`frxbuilder2.vcx`
`panelmultirotate` had such metadata), while a genuinely EMPTY section (prologue + terminator,
zero statements) stays valid.

### u32 framing variant

Some sections use a **5-byte prologue** with a u32 length instead of u16:

```
<marker byte> <u32 N>
```

Confirmed in `ReportingApps/ReportOutput/listener.vcx` object `fxabstract` (magic `fe f2 ff 22`):
length field 90 at `0x5b`, single statement of length 87 at `0x5f`, terminator at `0xb6`
(= fc+N+2). A production single-program EXE's module at `0x5e00` carries the DOMINANT magic
`fe f2 ff 20` yet uses u32 fields throughout (5 sections; its first holds 1,775 statements) —
so the fourth magic byte does **not** select the field width, eliminating the leading hypothesis
for what it encodes. Both widths must be tried at every candidate offset; the narrow reading is
preferred and the wide one accepted when the narrow cannot tile.

## 4. Statements

```
<u16 len> <opcode stream ...> fd fe
```

`len` **includes its own 2 bytes.** A 13-byte statement has 11 bytes of body.

- `fd` — end of expression. Absent in statements with no expression.
- `fe` — end of statement. Always last.

Statement lengths reach at least **8,004 bytes** in real code
(`YiFeiERP/Frms/buyskpiprint.scx`, object `Command2`). Any plausibility cap below 65,535 silently
discards valid methods.

Because every statement declares its own length, a statement whose *shape* is not understood can
be skipped and decoding resumes at the next one. **An unknown construct must cost one statement,
never the module.**

## 5. Verbatim-source statements

Two kinds of line are stored as raw source text instead of compiled, sharing one envelope:

```
<u16 len> <marker> <ascii source text> 0a
```

| Marker | Kind | Evidence |
|---|---|---|
| `01` | Macro-substitution lines (`&var`) — not compiled by design | oracle + corpus; `? &x` → `08 00 \| 01 3f 20 26 78 0a` |
| `b4` | Lines the compiler REJECTED — measured: a PRG whose SELECT contains a syntax error still emits an `.fxp`; the `.err` records the error and the offending line is stored verbatim | oracle probe + YiFeiERP `mainmenur.scx`, whose shipped source contains literal `????????` runs preserved byte-exactly in OBJCODE while the `.err` echo strips them to spaces |

A rejected line that begins like a block opener (`If you want ...`) has its `0a` followed by a
four-byte jump slot that nothing was written to. The line ends at the first `0a`; the rest is
whatever the compiler's memory held.

### Blocks that do not pair

VFP9 reports a nesting error and still writes the program. A closer or clause without its opener is
stored as its bare lead byte. An opener whose block never closes keeps its operands and an end mark
`fe` where the jump belongs, followed by unwritten memory. Both are lifted where they stand:
31 of 33 authored forms, rejected openers included, recompile equal. The other 2, an unclosed `FOR`
and `DO WHILE`, differ only in that unwritten memory.

For the decompiler both are free fidelity: the original bytes return exactly. For the migrator,
`01` lines have no static content to translate, and `b4` lines mark code that never compiled in
the first place — worth surfacing per method rather than silently emitting.

Consequences, which cut opposite ways:

- **For a decompiler this is the easiest construct in the language.** The original source returns
  verbatim, comments included. ReFox cannot do better than verbatim.
- **For a migrator it is the hardest.** There is nothing static to translate, which is the
  argument for an interpreter fallback rather than attempted static translation.

Measured prevalence across the public corpus:

| | |
|---|---|
| Methods containing ≥1 macro statement | **40.9%** |
| Statements that are macros | **3.1%** |

Sparse but pervasive. A tool that cannot handle them fails 41% of methods; a compatibility path
only has to carry 3% of lines.

## 6. Opcodes

The stream is **reverse Polish** — operands precede their operator. `x = y + 2`:

```
54 f7 01 00        STORE → symbol[1]
10 fc              begin expression
   f7 01 00        push symbol[1]   (y)
   f8 01 02        push numeric literal, width 1, value 2
   06              ADD
fd fe              end expression, end statement
```

Hand-verified opcodes:

| Opcode | Meaning |
|---|---|
| `54` | STORE / assignment |
| `f7 <u16>` | symbol reference by index |
| `f4 <u16>` | name/member reference by index (seen in `THIS.member` chains) |
| `f8 <width> <u8>` | numeric literal, 1-byte value |
| `f9 <width> <u16>` | numeric literal, 2-byte value |
| `fb <u16 len> <bytes>` | string literal |
| `af` | LPARAMETERS |
| `fc` / `fd` | begin / end expression |
| `fe` | end statement |
| `06` | ADD |
| `ea <u8>` | escape prefix into the second function range |

`build/coverage.json` holds ~157 more attributed by differential probing, **but that table is not
trustworthy** — it contains operand bytes misattributed as opcodes (§7). Treat it as a lead
list, not a reference.
### Folded zero-argument builtin calls collide with int32 literals

Measured (`fn_LINENO` roundtrip failure): some parameterless builtins fold at compile
time to their current value, producing an `e9`-framed constant byte-inseparable from a large
int32 literal by opcode alone:

| source | bytecode | reading |
|---|---|---|
| `x = 1000000` | `e9 07 40 42 0f 00` | digits `07` = `len("1000000")`; u32 LE = 1000000 |
| `x = LINENO()` | `e9 0a 01 00 00 00` | digits byte `0a` carries the FUNCTION escape number; u32 = folded line number (1) |

The measured digit law for `e9 <D> <u32>` literals (round-37 oracle lane, C01/C02; hex
spellings refute the simpler reading that a real literal's digits byte always equals
`len(str(value))`):

| authored spelling | digits byte D |
|---|---|
| plain decimal / trailing-dot decimal (`65536` ≡ `65536.`, byte-for-byte identical wire) | `len(str(value))` |
| unpadded hex (`0x10000` → `06`, `0xFFFF` → `05`) | `hexdigit_count + 1` |
| zero-padded hex (`0x00080000` → `0a`, corpus alignment) | token length incl. `0x` |

Where two readings coincide — exactly when **`hexdigit_count + 1 == len(str(value))`**, which reaches far
beyond the all-nibble examples 15, 255, 4095, 65535 into whole bands such as 10–15, 100–255, 1000–4095,
10000–65535 — the wire cannot distinguish authorship **only when the value itself needs the e9
opcode** (|v| > 32767). r48-intlit and r65-hexlit
compiled hexadecimal and decimal of the same 16-bit values: the opcode is the narrowest that holds
the value (255 and below ride `f8`, 256..32767 ride `f9`, 32768 and above ride `e9`), so a hex
token of a 16-bit value never rides e9 (`0x0000002a` → `f8 0a 2a`, `0x000002c2` → `f9 0a c202`).
A stored `e9 0a <u32>` whose payload fits f8/f9 is therefore not a hex token even though digit
byte `0x0a` is also the zero-padded-hex token length of a ten-character token. It is LINENO():
`x = LINENO()` at line 2 is `e9 0a 02 00 00 00`, and `x = ABS(LINENO())` folds the same way.
Emitting `0x000000NN` for that frame recompiles to f8/f9 (the `e9->f8` / `e9->f9` cluster). The
reader emits `LINENO()`. The stored u32 is the
physical line VFP counted, and the form decides which space:

| form | counting base (oracle r67-lineno) |
|---|---|
| `LINENO()` / `LINENO(0)` | 1-based physical lines of the compiled program (a `.prg` file, or a `.scx`/`.vcx` METHODS memo as stored). Comments, blanks, `#DEFINE`, `TEXT` body lines (including empty) count. An `#INCLUDE`d file's lines do not. A `DEFINE CLASS` method in a `.prg` still counts the file, not the method. |
| `LINENO(1)` | 1-based physical lines of the current procedure *body* — `PROCEDURE`/`FUNCTION` excluded, comments and blanks inside the body counted. A later method's first body line stores 1. |

The argument is not on the wire: `LINENO()` and `LINENO(1)` that store the same u32 are the same six bytes. They diverge once the fold is not on line 1 of a one-procedure program. A `;`-continued statement folds to the last physical line of the statement, not the token line (`x = LINENO() + ;` / ` y` stores 3). `LINENO()+LINENO()` and `LINENO()+0` constant-fold; e9 is gone. Hex/decimal of the same small value still ride f8/f9 (r65-hexlit). The `Num` carries the stored line as `lineno`. `lift_program` inserts blank lines before a fold-bearing statement so `LINENO()` occupies the stored program line, or emits `LINENO(1)` and pads inside the procedure when the stored value is body-relative and the program line cannot move back. Reconstruction ahead of the stored line is the named refusal `lineno_reconstruction_ahead`.

### Constant folding is irreversible

| Source | Bytecode | Note |
|---|---|---|
| `x = 3` | `f8 01 03` | width 1, value 3 |
| `x = 1 + 2` | `f8 02 03` | width 2, value 3 — the `1+2` is gone |
| `x = 300` | `f9 03 2c 01` | 2-byte literal, width 3 |

The width byte survives as a fingerprint of the original expression's shape; the expression does
not. This is why naive byte-exact roundtrip cannot be the pass criterion. Whether the width byte
is pure source provenance or carries runtime numeric-type meaning is UNVERIFIED, and it must be
settled by oracle probe before it is ever normalised away.

Also unrecoverable, for ReFox equally: **comments** (absent from bytecode entirely).

## 7. Symbol table

Follows the code section:

```
55 <u16 count>
   <u16 len> <name>
   <u16 len> <name>
   ...
```

Confirmed in `lans.scx`: `55 0a 00` then `08 00 THISFORM`, `03 00 PGF`, `0a 00 ACTIVEPAGE`,
`05 00 PAGE1`, `09 00 CMDEXPORT`, `05 00 CLICK`, …

Symbol indexes in `f7`/`f4` operands index this table. A strict parser now exists
(`container.parse_symbol_table`): it accepts only a clean run of count entries fitting the span.
Context-matrix probing extended the picture: multi-section modules carry **one table after EACH
section terminator**, not only after the last — `container.parse` reads them per-section and
exposes `Section.symbols` alongside the module-wide union. Whether a table ALWAYS follows a
section (as opposed to only when the section references symbols) is UNVERIFIED; parse failure
there is reported, never fatal.

## 8. Encrypted APP files

Six of eleven public `.app` files begin `fe f2 ee XX` and measure **exactly 8.00 bits/byte** —
maximal entropy, so encrypted or strongly compressed, not merely packed. The fourth byte differs
per file (`1c 68 84 cd 34 b9`), consistent with a per-file key or seed.

None of them carry `refox`/`xitech` markers, so this is VFP's own build-time encryption, not
ReFox protection.

All six are third-party **redistributables** (xfrx, FoxyPreviewer, foxcode, frx2any,
ReportBuilder, ReportPreview, AATest) — the population with a motive to obfuscate. Customer
applications are not like this: the two customer production EXEs measured are plain PE at 6.03 and
6.05 bits/byte with readable module magic.

Modules that start `fe f2 fe` or `fe f2 fc` also hold bytes that look encrypted. FoxLift reports
all three as encrypted and does not decrypt them.

## 9. The DBF family

`.scx/.sct`, `.vcx/.vct`, `.frx/.frt`, `.mnx/.mnt` are DBF tables with an FPT-style memo
side-file sharing the stem. `foxlift/dbf.py` reads them.

**Memo block numbers are binary little-endian u32 inside the record**, not ASCII digits. Reading
them as ASCII returns zero everywhere and looks like "no memos exist" rather than like an error.

For `.scx`/`.vcx`, the interesting fields are:

- `METHODS` — the original source text
- `OBJCODE` — its compiled bytecode, a module in the §1 format

**24,541 records carry both**, pre-aligned. That is the gold standard for scoring, and it needs no
ReFox to produce.

`.frx` declares `OBJCODE` as numeric `N(3)`, not a memo — reports do not carry bytecode this way,
so `objcode_records()` correctly yields nothing for them. Report expressions live in other fields.

A `METHODS` memo may hold **several procedures**, while `OBJCODE` may omit code for empty ones. So
the 24,541 pairs are **record-aligned, not method-aligned** — the method directory has to be
decoded before they can supervise anything at statement granularity.

## 10. What is not known

Listed so nobody assumes these are settled:

- The header layout (§2), which is why section-finding is a search.
- Which `fe f2 ff 20` modules VFP8 wrote, unless a menu id shows it (§1).
- The method directory — how method names bind to sections.
- Operand lengths and types for most opcodes; the current table has operands in it.
- Whether the folded-constant width byte is runtime-relevant.
- The outer EXE/APP container: how modules and resources are enumerated. Raw magic scanning is
  **not** this — in one production EXE the hit at `0x38cc` is an embedded DBF header (`PLATFOR` appears
  at `+0x49`), not a module.
- VFP8 opcode semantics. Matching container header bytes does not establish it.

## 11. The project tables (.pjx/.pjt) and MAINPROG

A .pjx is a DBF table whose companion .pjt acts as its memo stream with BLOCK SIZE 1:
memo pointers are byte offsets into the .pjt, each entry being
[u32 marker=1][u32 len][bytes]. Measured against fb2p_test.pjx/pjt and
proj1.pjx/PJT.

Record length 130, header length 1192 (includes zero padding after the field
terminator). Fields, in order: NAME M, TYPE C(1), ID N(10), TIMESTAMP N(10),
OUTFILE M, HOMEDIR M, EXCLUDE L, MAINPROG L, SAVECODE L, DEBUG L, ENCRYPT L,
NOLOGO L, CMNTSTYLE N(1), OBJREV N(5), DEVINFO M, SYMBOLS M, OBJECT M, CKVAL
N(6), CPID N(5), OSTYPE C(4), OSCREATOR C(4), COMMENTS M, RESERVED1/2 M,
SCCDATA M, LOCAL L, KEY C(32), USER M.

TYPE codes measured against authored ground truth (KEY fields of real
projects): H = project-header pseudo-record (always record 0), d = database
(.dbc), K = form (.scx), P = program (.prg), R = report (.frx), V = classlib
(.vcx), x = image resource, T = text/config file.

**MAINPROG is a plain logical column** (T/F bytes). Setting it on one record -
no UI involved - designates the build entry point, which is what makes a
generated project buildable headlessly via BUILD APP ... FROM ... RECOMPILE.
Generated projects must emit exactly one MAINPROG=.T. row.

**TIMESTAMP N(10) is a DOS-packed local datetime**
`((yy-1980)<<25 | mm<<21 | dd<<16 | hh<<11 | mi<<5 | ss/2)` with even
seconds. A member whose TIMESTAMP matches its source file mtime is fresh:
BUILD APP skips that compile. Measured against builder bytes:
1562204634 = 11:14:52; 1562206208 = 12:00:00. The builder's own TIMESTAMP
for a given mtime is the value to write — a naive pack of 12:00:00 was
1562206208, the builder wrote 1562206209 for the same guest LastWriteTime.

Reader/writer: foxlift/pjx.py (schema as data in _FIELDS); round-trip tests
against fb2p_test.pjx in tests/test_pjx.py.

## 12. FoxPro 2.x programs (.fxp, .spx, .mpx, .qpx)

A FoxPro 2.x compiled program starts `fe f2 ff` like a VFP module and then `ff`, `fe`, `fd` or
`fc`. The fourth byte's meaning is UNVERIFIED; the layout is the same under all four. The numbers in
this section are over the 901 distinct files (by content) with these magics in corpora 2 and 3:
421 `ff`, 254 `fd`, 220 `fe`, 6 `fc`. In 901 of 901 the regions below tile the file with no byte
left over. Numbers from corpus 4 are named as such; it adds 691 single-program files. 90 more files,
all `.app` (89 in corpus 4, 1 in corpus 3), hold several members; see "Applications".

### Container

File header, 42 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic |
| 4 | 2 | `0c 02` |
| 6 | 2 | members, 1 in a program file |
| 8 | 2 | index of the main member |
| 10 | 4 | offset of the member table |
| 14 | 4 | offset of the name pool |
| 18 | 4 | size of the name pool |
| 22 | 18 | zero |
| 40 | 2 | varies like a checksum, UNVERIFIED |

The program header starts at B = 42. Its offsets count from B:

| Offset | Size | Field |
|---:|---:|---|
| B+0 | 2 | procedures |
| B+2 | 4 | first section, 30 in every file |
| B+6 | 4 | procedure directory, 0 without procedures |
| B+10 | 4 | end of the line map |
| B+14 | 4 | line-map entries |
| B+18 | 4 | start of the line map |
| B+22 | 4 | DOS timestamp |
| B+26 | 4 | source path, an offset into the name pool |

Then, in file order:

- **Sections**, the main code first and one per procedure behind it. A section is `<u16 length>`,
  statements framed as in §4, `03 00`, and `55 <u16 count>` with `count` name slots.
- **Procedure directory**, 15-byte entries: an 11-byte name slot and a u32 offset from B to the
  section's length field. 463 of 901 files have one. Its count is always the section count less one,
  and every entry binds a section.
- **Line map**, one u16 per statement: `statement length << 4 | lines since the previous
  statement`. A zero low nibble marks an extension entry whose upper bits are added to the next
  delta. A standalone VFP9 `.fxp` spends the same encoding.
- **A table no reader needs**, 12 bytes per section and more in some programs. UNVERIFIED.
- **Name pool**, NUL-terminated module name and source path.
- **Member table**, 17 bytes: `<u8 0> <u32 start> <u32 end> <u32 0> <u32 module name>`. `start` is
  42 and `end` is the name pool.

A program compiled without debugging information has zero in the three line-map fields. Its last
region is then the procedure directory, or the last section when there is none, and it names no
source path.

A name slot is 10 bytes (11 in the directory). A shorter name ends in NUL and **the bytes behind the
NUL are uninitialised memory**; a 10-character name has no NUL. FoxPro 2.x keeps no more than ten
characters, so a longer source name comes back cut.

### Applications

A FoxPro 2.x `.app` is the program file above with more members. It is not the container of a VFP
`.app` (magic `fe f2 ff 20`, 25-byte records). Both put a header first, then the members, a name pool
and the member table, and both leave the module magic off a stored program. The header fields and the
record differ. Measured on the 90 files, 2,181 members:

- The member table closes the file. A record is `<u8 type> <u32 start> <u32 end> <u32 directory>
  <u32 name>`; the last two are offsets into the name pool.
- The members tile the bytes from 42 to the name pool in table order. The only gaps are 11 runs of
  zero bytes that put an index file on a 512-byte boundary.
- A program member (type 0) starts with the program header, and its offsets count from there. Its
  source path is an offset into the shared pool.

| Type | Members | Content |
|---:|---:|---|
| 0 | 1,446 | program (`.fxp`, `.spx`, `.mpx`, `.qpx`) |
| 2 | 199 | table (`.dbf`, `.scx`, `.frx`, `.lbx`) |
| 3 | 173 | memo file of a table |
| 4 | 5 | `.cdx` |
| 5 | 6 | `.cdx`; how it differs from type 4 is UNVERIFIED |
| 6 | 348 | any other file: pictures, text, sources |
| 7 | 4 | `.plb` library |

Every member that is not a program is a whole file: 315 of the 735 are byte-equal to a loose file of
the same name in the corpus, and each of the 199 tables is as long as its own header says. `foxlift
extract` writes all 735 unchanged. A type outside this list refuses the file.

A FoxPro 2.x `.exe` carries the same application behind its loader. What follows the loader is a chain
of chunks, each closed by 14 bytes: `00 83 <letter> 00*7 <u32 length>`, the length counting the chunk
and those 14 bytes. Read from the end of the file, chunk `A` is the application and its offsets count
from its own start; two of the seven files have a chunk `R` behind it. All 7 such files in corpora 3
and 4 (MZ and NE loaders) read this way, and their 232 program members lift whole.

### Statement streams

FoxPro 2.x and VFP9 share one token grammar and number it differently. `foxlift/fox2x.py` rewrites
each statement into the VFP9 stream of the same statement and the VFP lifter reads that. The tables
were read off statements whose source line is known from the file's own line map, beside the VFP9
compile of the same line:

- Lead bytes are equal. Clause bytes from `c9` up are `0d` higher than in VFP9, with a few
  contextual exceptions (`_clause`).
- System menu names (`ec <id>`) have numbers of their own: `_MSYSTEM` is `0a`, in VFP9 `0d`. System
  variables (`ed <id>`) keep theirs. One 1994 build of an application counts the bars behind
  `_MRECORD` two higher than every other file, and no header field tells which, so those bars are read
  only in a program that shows the usual number of one of their popups.
- `ON PAD` and `ON BAR ... ACTIVATE POPUP` have lead `7b` in programs stamped up to October 1993 and
  `31` in programs stamped from March 1994 on. VFP9 writes `31`, and keeps `7b` for an `ON` that
  clears its handler.
- Function numbers follow a table of their own; a few one-byte functions became `ea` escapes, which
  widens the skip counts of `f0`-`f3` around them.
- `SELECT <n>` and `USE ... IN <n>` hold the work area as `f8` where VFP9 writes `f9`.
- A SQL `SELECT` stores its columns ahead of `FROM`, its aliases without `51`, and the later cores
  of a `UNION` behind the first.
- `SET RELATION ... ADDITIVE`, `SET ORDER ... IN` and `GATHER ... MEMO` store the clause behind the
  others, VFP9 ahead of them.
- `@ ... GET ... FROM <array>` names the array through the name table, VFP9 as a string.
- All three string delimiters are stored as `fb`, so the quote style is lost.

Check, statement by statement: the denominator is the 140,869 statements, from 770 programs, that the
line maps pair one to one with a statement of VFP9's compile of the same source line. 6,682 pairs
are verbatim text on at least one side and are not compared. Of the other 134,187, the renumbered
stream is byte-equal to VFP9's in **132,441**, 1,744 differ and 2 have no terminator to renumber.
Equal means every byte except the quote style, bytes above `7f` in strings (folded to `x` for the
oracle) and block jump words.

The 1,744 by cause:

| Statements | Cause | Evidence |
|---:|---|---|
| 835 | name-table order | equal once each index is read as its name |
| 670 | source edited after the compile | equal to VFP9's stream of another line within 60 |
| 146 | `GET ... FROM <array>` | equal but for the array name's case; 2.x keeps the name table's upper case |
| 13 | word 2.x drops | 8 `ADDITIVE` after `SET RELATION OFF`, 5 `ALL` after `CLOSE DATABASES` |
| 78 | source edited after the compile | names, literals, numbers or the command itself differ, read by hand or by operand |
| 1 | constant folding | last bit of one folded power |
| 1 | unclassified | a second file name on `SET PROCEDURE TO` that the 2.x stream lacks |

None was traced to the renumbering. The within-60 test is indirect evidence: a one-word statement
such as `ENDIF` can match another line by chance.

Corpus 4, same check: 88,233 pairs from 564 programs, 1,968 with verbatim text; of the other 86,265,
**84,293** are byte-equal, 1,971 differ and 1 cannot be tokenised. Of the 1,971:

| Statements | Cause |
|---:|---|
| 1,630 | name-table order or the case of an array name; equal once each index is read as its name |
| 122 | source edited after the compile: equal to VFP9's stream of another line within 60 |
| 218 | operands or command differ; of these the first three in each of the 42 programs were read, and all were edited source or a function name VFP9 has since made a built-in |
| 1 | not tokenised |

Check, program by program: 892 of the 901 files lift with no section refused, and 4,805 of 4,814
sections lift. The text of each of the 892 was compiled by VFP9 and its statements compared with the
renumbered original: names resolved and cut to ten characters, jump words resolved to the statement
they land on, quote style and high bytes ignored. **886 of 892 are equal** in every statement, section
count and procedure name. The other six:

- 3 hold lines the 2.x compiler kept as text and VFP9 rejects as well; one of them is a data file.
- 1 passes four arguments to `SUBSTR`, which VFP9 refuses.
- 1 calls its own function by a name VFP9 takes for the abbreviation of `ACLASS()`.
- 1 holds a folded power: the value returns, the recorded width and decimals do not.

Corpus 4, same check: 686 of 691 files lift whole and 3,159 of 3,164 sections. **662 of 686 are equal**. Of the other 24:

- 9 call their own function by a name VFP9 has since made a built-in (`JUSTPATH`, `ADDBS`,
  `MESSAGEBOX`), or create a cursor with a field named `UNIQUE`; the text is the 2.x statement, VFP9
  reads it differently.
- 10 hold a line VFP9 rejects; in 8 the 2.x compiler had kept it as text, in 2 it is a `REPLACE` of a
  field named `FROM`.
- 3 hold a line 2.x kept as text that VFP9 can compile.
- 2 have names outside ASCII, folded for the oracle.

Program members of the 90 applications, same check: 1,311 of 1,446 lift whole and **1,231 of 1,311
are equal**. Of the other 80:

- 76 call their own function by a name VFP9 has since made a built-in (`JUSTSTEM`, `FORCEEXT`,
  `ADDBS`, `REFRESH`), create a cursor with a field named `UNIQUE`, or both.
- 1 calls its own `SAVE()`, which VFP9 rejects for too few arguments.
- 2 hold lines both compilers reject and keep as text.
- 1 holds folded constants: the value returns, the recorded width and decimals do not.

Program members of the 7 executables, same check, equal bodies counted once: **all 223 are equal**.

This check runs through the same renumbering on one side, so it proves the lifted text against the
renumbered stream. The statement check above is what proves the renumbering against source.

FoxPro 2.x has no `0x` literals. A digit count wider than its value is leading zeros (`06`), where the
same bytes in a VFP module can also be a hexadecimal token.

A token no source line has shown is not guessed. It refuses its section with the byte named.
