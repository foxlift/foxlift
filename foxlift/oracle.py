# ABOUTME: Drives the VFP9 compile oracle VM (Win11 ARM + Prism) over SSH as a batch compiler.
# ABOUTME: Ships a directory of .prg up as one archive, compiles in a single VFP run, pulls .fxp/.err back.

import base64
import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from foxlift import oracle_cache, vmlock

VM = os.environ.get("FOXLIFT_ORACLE_VM", "")  # ssh destination of the compile VM, e.g. "user@host"
KEY = Path.home() / "vfp9-oracle/ssh/id_vfp9"
VFP = r"C:\Program Files (x86)\Microsoft Visual FoxPro 9\vfp9.exe"

_SSH_OPTS = [
    "-i", str(KEY),
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=15",
]


class OracleError(RuntimeError):
    pass


class UnansweredError(OracleError):
    """vfp9 gave no output for some programs; `results` holds every answer it did give."""

    def __init__(self, message: str, results: dict):
        super().__init__(message)
        self.results = results


def _ssh(args, **kw):
    kw.setdefault("encoding", "utf-8")
    kw.setdefault("errors", "replace")
    return subprocess.run(["ssh", *_SSH_OPTS, VM, *args],
                          capture_output=True, text=True, **kw)


def _scp(src, dst):
    r = subprocess.run(["scp", *_SSH_OPTS, "-q", src, dst], capture_output=True, text=True)
    if r.returncode:
        raise OracleError(f"scp {src} -> {dst}: {r.stderr.strip()}")


def powershell(script: str) -> str:
    """Run a PowerShell script in the guest via base64-UTF16LE, dodging ssh->cmd->pwsh quoting."""
    script = "\x24ProgressPreference = 'SilentlyContinue'\n" + script
    b64 = base64.b64encode(script.encode("utf-16-le")).decode()
    r = _ssh([f"powershell -NoProfile -EncodedCommand {b64}"])
    if r.returncode:
        raise OracleError(f"powershell failed rc={r.returncode}: {r.stderr.strip()}")
    return r.stdout


def alive() -> bool:
    return _ssh(["echo ok"]).stdout.strip() == "ok"


@dataclass
class CompileResult:
    name: str               # source stem
    fxp: bytes | None       # compiled output, None if compilation produced nothing
    err: str                # contents of the .err file, empty when clean
    timed_out: bool = False # True when vfp9 hung or preflight blocked a known hang

    @property
    def ok(self) -> bool:
        return bool(self.fxp) and not self.err and not self.timed_out


# Exact Windows IsDBCSLeadByteEx(cp, b) lead-byte ranges verified on Windows VM.
# Note: CP-932 (Shift-JIS) excludes single-byte half-width katakana (0xA1..0xDF)
# as well as 0xA0 and 0xFD..0xFE.
DBCS_LEAD_RANGES: dict[int, tuple[tuple[int, int], ...]] = {
    932: ((0x81, 0x9F), (0xE0, 0xFC)),
    936: ((0x81, 0xFE),),
    949: ((0x81, 0xFE),),
    950: ((0x81, 0xFE),),
}
DBCS_CODE_PAGES = frozenset(DBCS_LEAD_RANGES)


def is_dbcs_lead_byte(b: int, acp: int | None = 936) -> bool:
    """True iff byte ``b`` is a DBCS lead byte under Windows active code page ``acp``."""
    ranges = DBCS_LEAD_RANGES.get(acp) if acp is not None else None
    if not ranges:
        return False
    return any(lo <= b <= hi for lo, hi in ranges)


def _scan_line_dbcs(line: bytes, acp: int) -> tuple[bool, bool]:
    """Return (has_dangling_lead, certain_compile_error) for one source line under ``acp``.

    VFP9 SP2's pre-lexer strips ``&&`` comments unconditionally (even inside quotes)
    and advances 2 bytes across any DBCS lead byte plus the following non-EOL byte.
    When an unpaired lead byte sits directly before CR/LF/EOF, VFP9 hangs inside its
    .ERR writer ONLY if the line triggers a compile error (e.g. bare lead-byte garbage
    or an unclosed string literal); syntactically valid lines like ``x = <lead>`` or
    ``RETURN <lead>`` compile cleanly without hanging.
    """
    stripped = line.lstrip(b" \t")
    if not stripped or stripped.startswith((b"*", b"&&")):
        return False, False
    low = stripped[:5].lower()
    if low == b"note" or (low.startswith(b"note") and low[4:5] in (b" ", b"\t")):
        return False, False
    in_quote: int | None = None
    i = 0
    n = len(line)
    while i < n:
        b = line[i]
        if is_dbcs_lead_byte(b, acp):
            if i + 1 == n:
                # Certain error if inside an unclosed quote, or bare lead-byte line with no '='.
                bare_lead = is_dbcs_lead_byte(stripped[0], acp) and b"=" not in stripped
                return True, (in_quote is not None or bare_lead)
            i += 2
            continue
        if b == 0x26 and i + 1 < n and line[i + 1] == 0x26:
            break  # VFP9 strips && comments even inside quotes
        if in_quote is None:
            if b in (0x22, 0x27):
                in_quote = b
            elif b == 0x5B:
                in_quote = 0x5D
        elif b == in_quote:
            in_quote = None
        i += 1
    return False, False


def dangling_dbcs_lead_lines(raw: bytes, acp: int | None = 936) -> list[int]:
    """Return 1-based line numbers ending with an unpaired DBCS lead byte under ``acp``.

    Uses exact Windows ``IsDBCSLeadByteEx`` lead-byte ranges per code page (so CP-932
    single-byte half-width katakana ``0xA1..0xDF`` are never falsely flagged, and
    single-byte code pages like 1250/1252 always return ``[]``).
    """
    if acp not in DBCS_LEAD_RANGES:
        return []
    bad: list[int] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        dangling, _ = _scan_line_dbcs(line, acp)
        if dangling:
            bad.append(lineno)
    return bad


def _dangling_dbcs_classification(raw: bytes, acp: int | None) -> tuple[list[int], bool]:
    """Return (dangling_line_numbers, certain_hang) for ``raw`` under ``acp``."""
    if acp not in DBCS_LEAD_RANGES:
        return [], False
    bad: list[int] = []
    certain = False
    for lineno, line in enumerate(raw.splitlines(), 1):
        dangling, is_certain = _scan_line_dbcs(line, acp)
        if dangling:
            bad.append(lineno)
            if is_certain:
                certain = True
    return bad, certain


def _isolated_compiler(driver: str, bench: str, timeout_ms: int | None = None) -> str:
    """Start VFP without an IDE startup app holding project files open."""
    launch = rf"Start-Process '{VFP}' -ArgumentList '-c{driver}.fpw','-t','{driver}.prg'"
    if timeout_ms is None:
        run = launch + " -Wait | Out-Null"
    else:
        run = rf"""$p = {launch} -PassThru
    if (-not $p.WaitForExit({timeout_ms})) {{
        $p.Kill()
        Set-Content '{bench}\_oracle_timeout.flag' -Value 'TIMEOUT' -Encoding ascii
    }}"""
    # Preserve the guest's compiler settings. The per-batch override also covers
    # a startup application configured in the Windows user's VFP preferences.
    return rf"""
try {{
    if (Test-Path -LiteralPath '{oracle_cache.CONFIG_FPW}') {{
        Copy-Item -LiteralPath '{oracle_cache.CONFIG_FPW}' -Destination '{driver}.fpw'
    }}
    Add-Content -LiteralPath '{driver}.fpw' -Value "`r`n_STARTUP=" -Encoding ascii
    {run}
}} finally {{
    Remove-Item -LiteralPath '{driver}.fpw' -Force -ErrorAction SilentlyContinue
}}
"""


def driver_script(bench: str, in_zip: str, out_zip: str, driver: str,
                  compile_as: int | None = None) -> str:
    """Build the PowerShell guest script for one compile batch.

    Extracted from compile_dir so its load-bearing string-construction properties are
    testable without the VM. Two properties keep single-file batches alive:

    - Get-ChildItem output is coerced with @(...). Without it $cmds is a SCALAR for a
      one-file batch and ($cmds + 'QUIT') string-concatenates into "COMPILE x.prgQUIT";
      VFP then waits forever on a file named x.prgQUIT. Batches of two or more masked
      this for the harness's entire life.
    - 'QUIT' is appended as its own array element — a separate driver line — never glued
      onto the last COMPILE argument.
    """
    as_clause = (" + ' AS %d'" % compile_as) if compile_as else ""
    return rf"""
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path '{bench}' | Out-Null
Expand-Archive -Path {in_zip} -DestinationPath '{bench}' -Force
# @() forces an array even for a single file: otherwise $cmds is a scalar and
# ($cmds + 'QUIT') string-concatenates into "COMPILE x.prgQUIT", which hangs VFP on a
# missing filename. Batches of two or more files masked this since the harness was written.
$cmds = @(Get-ChildItem '{bench}\*.prg' | ForEach-Object {{ 'COMPILE ' + $_.FullName{as_clause} }})
Set-Content {driver}.prg -Value ($cmds + 'QUIT') -Encoding ascii
{_isolated_compiler(driver, bench)}
Compress-Archive -Path '{bench}\*' -DestinationPath {out_zip}
Remove-Item -Recurse -Force '{bench}' -EA SilentlyContinue
"""


def driver_script_bounded(
    bench: str,
    in_zip: str,
    out_zip: str,
    driver: str,
    timeout_seconds: int,
    compile_as: int | None = None,
) -> str:
    """Bounded-timeout PowerShell guest script that kills a hung vfp9 and preserves partial outputs."""
    as_clause = (" + ' AS %d'" % compile_as) if compile_as else ""
    ms = max(1000, int(timeout_seconds) * 1000)
    return rf"""
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path '{bench}' | Out-Null
Expand-Archive -Path {in_zip} -DestinationPath '{bench}' -Force
$cmds = @(Get-ChildItem '{bench}\*.prg' | ForEach-Object {{ 'COMPILE ' + $_.FullName{as_clause} }})
Set-Content {driver}.prg -Value ($cmds + 'QUIT') -Encoding ascii
{_isolated_compiler(driver, bench, ms)}
Compress-Archive -Path '{bench}\*' -DestinationPath {out_zip}
Remove-Item -Recurse -Force '{bench}' -EA SilentlyContinue
"""


# Default per-batch wall-clock cap (seconds) for ordinary compile_dir callers.
DEFAULT_BATCH_TIMEOUT = 120
# Short isolation timeout (seconds) for DBCS-suspect files that may still compile cleanly.
DEFAULT_QUARANTINE_TIMEOUT = 10


def default_timeout_seconds(file_count: int) -> int:
    """Default bounded batch timeout: honors FOXLIFT_ORACLE_TIMEOUT or scales with batch size."""
    env_to = os.environ.get("FOXLIFT_ORACLE_TIMEOUT", "").strip()
    if env_to.isdigit():
        return int(env_to)
    return max(DEFAULT_BATCH_TIMEOUT, 2 * max(1, int(file_count)))


def _effective_dbcs_acp(preflight_dbcs: bool | None) -> int | None:
    """Return the DBCS code page to check, or None when DBCS preflight should not run."""
    if preflight_dbcs is False:
        return None
    acp = oracle_cache.guest_acp()
    if preflight_dbcs is True:
        return acp if acp in DBCS_LEAD_RANGES else 936
    return acp if acp in DBCS_LEAD_RANGES else None


def _should_preflight_dbcs(preflight_dbcs: bool | None) -> bool:
    """Apply DBCS dangling-lead preflight only when explicitly requested or when guest ACP is DBCS."""
    return _effective_dbcs_acp(preflight_dbcs) is not None


# Files per batch when resending what vfp9 left unanswered.
RESEND_BATCH = 10


def _unanswered(prgs: list, results: dict) -> list:
    """The programs vfp9 never reached.

    It writes an .fxp for every program it reads, also for an empty one and beside the .err of
    one it rejects. Neither file means that vfp9 ended early: the guest logs show an access
    violation for some of those runs and nothing at all for others, and the same batch sent
    again compiles whole.
    """
    def answered(res):
        return res is not None and (res.fxp or res.err or res.timed_out)
    return [p for p in prgs if not answered(results.get(p.stem))]


def compile_dir(
    src_dir: Path,
    compile_as: int | None = None,
    *,
    timeout_seconds: int | None = None,
    preflight_dbcs: bool | None = None,
) -> dict[str, CompileResult]:
    """Compile every .prg in src_dir on the oracle. One VFP invocation for the whole batch.

    Transfers both ways as a single zip — per-file scp costs a round trip each and dominates
    wall-clock once the corpus passes a few dozen files.

    A file whose result is already in the compile-result store is answered from there and
    never reaches the VM; the rest are compiled in one batch exactly as before and stored on
    the way back. See foxlift/oracle_cache.py for what the key covers and what is never
    stored; `FOXLIFT_ORACLE_NOCACHE=1` bypasses it. One receipt line per call reports
    files / hits / misses / stored, so the saving is measured rather than asserted.

    Default safety controls (r336/r338):
    - Bounded timeout is enabled by default via `_compile_batch` (`default_timeout_seconds`
      or `FOXLIFT_ORACLE_TIMEOUT`; pass `timeout_seconds=0` to disable, or a positive int
      to override). When a batch times out, VFP9 is killed, partial `.fxp`/`.err` outputs
      are preserved, and remaining files are bisected so healthy siblings still compile.
    - A program that comes back with no .fxp and no .err is sent again, in batches of
      RESEND_BATCH and then alone. If it still has no answer, UnansweredError names it
      and carries the other results.
    - `preflight_dbcs=None` (default) inspects the actual guest OS code page reported by
      `oracle_cache.guest_acp()` and applies `dangling_dbcs_lead_lines` preflight ONLY when
      the guest runs a DBCS code page (932/936/949/950). Single-byte guests (e.g. 1252,
      1250) are never preflight-blocked. Pass `True`/`False` to override explicitly.
    """
    prgs = sorted(src_dir.glob("*.prg"))
    if not prgs:
        return {}

    store, off = oracle_cache.open_store(compile_as, powershell, driver_script, VFP)
    results: dict[str, CompileResult] = {}
    misses = list(prgs)
    raws: dict[Path, bytes] = {}
    if store is not None:
        misses = []
        for prg in prgs:
            raws[prg] = raw = prg.read_bytes()
            got = store.load(prg.stem, raw) if oracle_cache.cacheable(raw) else None
            if got is None:
                misses.append(prg)
            else:
                results[prg.stem] = CompileResult(name=prg.stem, fxp=got[0], err=got[1])

    dbcs_acp = _effective_dbcs_acp(preflight_dbcs)
    quarantined: list[tuple[Path, list[int]]] = []
    if dbcs_acp is not None and misses:
        safe_misses = []
        for prg in misses:
            raw = raws.get(prg)
            if raw is None:
                raws[prg] = raw = prg.read_bytes()
            bad_lines, certain_hang = _dangling_dbcs_classification(raw, dbcs_acp)
            if bad_lines and (preflight_dbcs is True or certain_hang):
                shown = ",".join(str(n) for n in bad_lines[:5])
                results[prg.stem] = CompileResult(
                    name=prg.stem,
                    fxp=None,
                    err="ORACLE PREFLIGHT: dangling DBCS lead byte before EOL on line(s) %s" % shown,
                    timed_out=True,
                )
            elif bad_lines:
                quarantined.append((prg, bad_lines))
            else:
                safe_misses.append(prg)
        misses = safe_misses

    stored = 0
    if misses or quarantined:
        with vmlock.hold(label="compile_dir %s" % src_dir.name):
            fresh: dict[str, CompileResult] = {}

            def send(batch):
                if timeout_seconds is not None and timeout_seconds > 0:
                    fresh.update(_compile_batch_bounded(src_dir, batch, compile_as, timeout_seconds))
                elif timeout_seconds == 0:
                    batch_out, _ = _run_guest_batch(src_dir, batch, compile_as, timeout_seconds=None)
                    fresh.update(batch_out)
                else:
                    fresh.update(_compile_batch(src_dir, batch, compile_as))

            if misses:
                send(misses)
            q_cap = (min(timeout_seconds, DEFAULT_QUARANTINE_TIMEOUT)
                     if (timeout_seconds is not None and timeout_seconds > 0)
                     else DEFAULT_QUARANTINE_TIMEOUT)
            for prg, bad_lines in quarantined:
                q_out = _compile_batch_bounded(src_dir, [prg], compile_as, q_cap)
                q_res = q_out.get(prg.stem)
                if q_res is not None and q_res.timed_out:
                    shown = ",".join(str(n) for n in bad_lines[:5])
                    q_res = CompileResult(
                        name=prg.stem,
                        fxp=None,
                        err="ORACLE TIMEOUT: dangling DBCS lead byte before EOL on line(s) %s" % shown,
                        timed_out=True,
                    )
                if q_res is not None:
                    fresh[prg.stem] = q_res
            for size in (RESEND_BATCH, 1):
                unanswered = _unanswered(misses + [p for p, _ in quarantined], fresh)
                for i in range(0, len(unanswered), size):
                    send(unanswered[i:i + size])
        results.update(fresh)
        if store is not None:
            for prg in list(misses) + [p for p, _ in quarantined]:
                res = fresh.get(prg.stem)
                if res is None or res.timed_out or not oracle_cache.cacheable(raws[prg]):
                    continue
                if store.save(prg.stem, raws[prg], res.fxp, res.err):
                    stored += 1

    lost = _unanswered(misses + [p for p, _ in quarantined], results)
    if lost:
        raise UnansweredError("vfp9 gave neither an .fxp nor an .err, also when sent alone: "
                              + ", ".join(p.name for p in lost), results)

    compiled_count = len(misses) + len(quarantined)
    print(oracle_cache.receipt(len(prgs), len(prgs) - compiled_count, compiled_count,
                               stored, off), flush=True)
    return results


def _run_guest_batch(
    src_dir: Path,
    prgs: list,
    compile_as: int | None,
    timeout_seconds: int | None = None,
) -> tuple[dict[str, CompileResult], bool]:
    """One oracle round trip: zip up, one VFP invocation, zip back, unpack."""
    rid = uuid.uuid4().hex[:8]
    bench = rf"C:\oracle\bench_{rid}"
    in_zip = f"C:/oracle/in_{rid}.zip"
    out_zip = f"C:/oracle/out_{rid}.zip"
    driver = rf"C:\oracle\_bench_{rid}"

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        up = td / "in.zip"
        ship = oracle_cache.ship_dir(src_dir, prgs, td / "ship")
        shutil.make_archive(str(up.with_suffix("")), "zip", ship)
        _scp(str(up), f"{VM}:{in_zip}")

        if timeout_seconds is not None:
            script = driver_script_bounded(
                bench, in_zip, out_zip, driver, timeout_seconds, compile_as=compile_as
            )
        else:
            script = driver_script(bench, in_zip, out_zip, driver, compile_as=compile_as)
        powershell(script)

        down = td / "out.zip"
        _scp(f"{VM}:{out_zip}", str(down))
        _ssh([f"Remove-Item -Force -ErrorAction SilentlyContinue "
              f"{in_zip},{out_zip},{driver}.prg,{driver}.fxp"])
        got = td / "out"
        shutil.unpack_archive(str(down), str(got))

        timed_out = (got / "_oracle_timeout.flag").is_file()
        by_stem: dict[str, dict[str, Path]] = {}
        for f in got.iterdir():
            if f.name == "_oracle_timeout.flag":
                continue
            by_stem.setdefault(f.stem.lower(), {})[f.suffix.lower()] = f

        results = {}
        for prg in prgs:
            slot = by_stem.get(prg.stem.lower(), {})
            fxp = slot.get(".fxp")
            err = slot.get(".err")
            fxp_bytes = fxp.read_bytes() if fxp else None
            if not fxp_bytes:
                # VFP9 opens/truncates <stem>.FXP to 0 bytes before lexing; a
                # 0-byte stub left behind by a killed compile is not an output.
                fxp_bytes = None
            results[prg.stem] = CompileResult(
                name=prg.stem,
                fxp=fxp_bytes,
                err=err.read_text(errors="replace").strip() if err else "",
            )
        return results, timed_out


def _compile_batch_bounded(
    src_dir: Path,
    prgs: list,
    compile_as: int | None,
    timeout_seconds: int,
) -> dict[str, CompileResult]:
    """Bounded batch compile with automatic partial-output recovery and hang bisection."""
    got, timed_out = _run_guest_batch(src_dir, prgs, compile_as, timeout_seconds=timeout_seconds)
    if not timed_out:
        return got
    out: dict[str, CompileResult] = {}
    pending: list[Path] = []
    for prg in prgs:
        res = got.get(prg.stem)
        # Preserve any file that produced a non-empty .fxp or an .err before the hang.
        if res is not None and (bool(res.fxp) or bool(res.err)):
            out[prg.stem] = res
        else:
            pending.append(prg)
    if not pending:
        return out
    if len(pending) == 1:
        p = pending[0]
        out[p.stem] = CompileResult(
            name=p.stem,
            fxp=None,
            err="ORACLE TIMEOUT: vfp9 compile exceeded %ds" % timeout_seconds,
            timed_out=True,
        )
        return out
    mid = len(pending) // 2
    out.update(_compile_batch_bounded(src_dir, pending[:mid], compile_as, timeout_seconds))
    out.update(_compile_batch_bounded(src_dir, pending[mid:], compile_as, timeout_seconds))
    return out


def _compile_batch(src_dir: Path, prgs: list, compile_as: int | None) -> dict[str, CompileResult]:
    """One oracle round trip with bounded default timeout and automatic hang recovery."""
    cap = default_timeout_seconds(len(prgs))
    if cap > 0:
        return _compile_batch_bounded(src_dir, prgs, compile_as, cap)
    results, _ = _run_guest_batch(src_dir, prgs, compile_as, timeout_seconds=None)
    return results
