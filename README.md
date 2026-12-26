# FoxLift

[![CI](https://github.com/foxlift/foxlift/actions/workflows/ci.yml/badge.svg)](https://github.com/foxlift/foxlift/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/foxlift.svg)](https://pypi.org/project/foxlift/)
[![Python](https://img.shields.io/pypi/pyversions/foxlift.svg)](https://pypi.org/project/foxlift/)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](https://github.com/foxlift/foxlift/blob/main/LICENSE)

FoxLift is an open-source Visual FoxPro 9 decompiler that also reads compiled FoxPro 2.x programs. It reads compiled files and produces a source tree that can be inspected, versioned, and rebuilt where the input is fully supported.

FoxLift is under active development. Treat output as unverified unless the command reports `"verified": true`.

## Install

Install the command with [pipx](https://pipx.pypa.io/) or [uv](https://docs.astral.sh/uv/):

```console
pipx install foxlift
# or
uv tool install foxlift
```

To install into the current Python environment instead:

```console
python -m pip install foxlift
```

## Use

Inspect a compiled file without writing output:

```console
foxlift inspect app.exe --json
```

For an application with a readable directory, `inspect` lists member names and sizes in directory order and identifies the startup member.

Decompile it to a directory:

```console
foxlift decompile app.exe -o recovered
```

`decompile` exits with `0` only when every discovered section was lifted inside the supported slice. Exit code `2` means partial output was written but could not be fully verified. Invalid or unsupported input exits with `1`.

For an `.app`, a VFP executable, or a VFP COM DLL with a readable embedded application directory, `decompile` writes each compiled program, form, class library, and report to its own `NNNN_<name>/` folder. FoxLift reads DLLs directly from disk. You can inspect and extract them on any supported platform without registering them with Windows.

For a VFP COM DLL, `foxlift inspect` also reports embedded type libraries. To save the original type library bytes alongside the recovered source, run:

```console
foxlift extract server.dll -o recovered --typelib-out metadata/server.tlb
```

The embedded type library records the library, class and interface identifiers used by COM clients. FoxLift can read it without loading the server. To build a multithreaded COM DLL, pass the saved type library to `assemble` and use the `startup_prg` reported by `extract`. The example uses `worker.prg`. The optional `--apply-com-signatures` updates public method declarations in the recovered source tree with the parameter and return types recorded in that library.

```console
foxlift assemble recovered -o recovered/server.pjx --startup worker.prg --com-target mtdll --com-typelib metadata/server.tlb --apply-com-signatures --build-script build-server.prg
```

Run `DO build-server.prg` in Visual FoxPro 9. Native COM builds can register their output on the Windows build machine. The JSON from `foxlift verify` compares the embedded application. Check the rebuilt type library separately when an existing COM client will use the replacement.

Extract an application into a named project tree:

```console
foxlift extract app.exe -o recovered
```

`extract` names every file from the container's own directory: compiled `.fxp` and `.mpx` members come back as `.prg` and `.mpr` source, form and class tables are reconstructed with their method source restored, and tables, memo sidecars, and raw resources are written byte-for-byte. The detected startup program is reported. Exit `0` means every entry landed; `2` means the tree was written with named misses.

Assemble a project inside the recovered directory. Pass the startup path reported by `extract`. It can name a program, generated screen or menu, form, query, or menu definition. For example, a query project can use `--startup queries/main.qpr`. An explicit startup must resolve to a single eligible project member.

```console
foxlift assemble recovered -o recovered/project.pjx --startup main.prg
```

In Visual FoxPro, open the recovered directory and recompile the project. The `RECOMPILE` option compiles reconstructed form and class methods that may have no stored object code.

```foxpro
CD recovered
BUILD APP "../rebuilt.app" FROM "project.pjx" RECOMPILE
```

When an application calls a generated menu (`.mpr` without its original `.mnx`) or references a class library excluded by its original project, `BUILD APP ... RECOMPILE` can prompt for missing upstream files. Pass `--build-script` to emit a two-stage VFP9 build script that compiles each recovered member first, stamps native file timestamps and compiled objects into the project, and packs the `.app` without `RECOMPILE` (preserving any existing `.app` if a compile fails):

```console
foxlift assemble recovered -o recovered/project.pjx --startup main.prg --build-script build.prg
```

Run it interactively in VFP9 (raises an error on compile failure and restores work area, settings, and directory) or in a dedicated unattended VFP9 process with `SCREEN=OFF` and `_STARTUP=` in a config file (exits nonzero on failure and writes `OK` or `FAILED` to `recovered/project.log`; verify both the exit code and the first line of `project.log`):

```foxpro
DO build.prg WITH "rebuilt.app"
```

```console
vfp9.exe -cisolated.fpw -t build.prg
```

For an unattended native build, start VFP9 with a build-specific configuration file containing `_STARTUP=` on its own line. This stops IDE startup applications from keeping a library in use while VFP recompiles a project member with the same name. The `-C` switch selects the configuration file for that process.

For filenames stored in a known legacy code page, pass the same numeric `--code-page` to `inspect`, `extract`, `assemble`, and `verify`. For example, `--code-page 936` writes Chinese filenames to disk and records them in the project using GBK. This option applies to filenames and project metadata. Program and table contents keep their original encodings. When rebuilding DOS sources, set the native compiler to the original code page as well. For example, put `CODEPAGE=437` in the VFP configuration file and start VFP9 with `-c<path-to-config.fpw>`. Check `CPCURRENT()` in that session. The Windows system locale also matters when its multibyte character rules affect the source.

Compare the two applications from the original directory.

```console
foxlift verify app.exe rebuilt.app --json
```

`verify` checks member paths and counts, the startup program, compiled code, stored form properties and class references, report layout fields, and raw resources including data memos and indexes. Native code comparison checks the number and order of sections, their statement frames and symbols, and decoded procedure and class declarations. The JSON report lists the member and reason for each code difference. Its result describes the contents of the compiled applications. Runtime behavior requires a separate check.

FoxLift works offline and does not require Visual FoxPro at runtime.

A worked example ships in [demo/](demo/): authored source, compiled on a real VFP9, decompiled with this CLI, recompiled byte-identical — with every exit code, hash, and per-section verdict recorded in its receipts.

## Scope

FoxLift targets unprotected Visual FoxPro 9 artifacts, including `.fxp`, `.app`, `.exe`, VFP COM `.dll`, `.scx`, `.vcx`, `.frx`, and `.mnx` files. Coverage varies by format and language feature while development continues.

It also reads FoxPro 2.x programs, screens, menus and queries (`.fxp`, `.spx`, `.mpx`, `.qpx`) and FoxPro 2.x `.app` and `.exe` files. The recovered source uses Visual FoxPro 9 syntax. `assemble` does not add FoxPro 2.x object files to a project.

Programs compiled before Visual FoxPro 9 number the system menus differently. FoxLift detects this from the menu commands in the program. When a program gives no such evidence, its system menu names can come back as the neighbouring name, for example `_MED_CUT` for `_MED_COPY`.

Decompiler output is functionally equivalent source, not the original source. Comments are not present in compiled bytecode, and some expressions lose their original spelling during compilation. Protected or encrypted applications are not supported.

Only decompile software you own or are authorized to inspect.

## Contributing

See [CONTRIBUTING.md](https://github.com/foxlift/foxlift/blob/main/CONTRIBUTING.md) for setup and contribution rules. Do not submit proprietary binaries, confidential data, or output derived from ReFox.

FoxLift is licensed under the [GNU Affero General Public License v3.0](https://github.com/foxlift/foxlift/blob/main/LICENSE). [Separate commercial terms](https://github.com/foxlift/foxlift/blob/main/COMMERCIAL-LICENSE.md) may be available for proprietary integrations that cannot comply with the AGPL. The FoxLift name and logo are covered by the [trademark policy](https://github.com/foxlift/foxlift/blob/main/TRADEMARKS.md). Project updates are published at [foxlift.dev](https://foxlift.dev).
