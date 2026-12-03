"""pii-scan: CI / pre-commit gate that blocks real-looking Indian PII.

Uses the validation rules in pii_core.detectors: a 12-digit number only
blocks if it passes the Aadhaar Verhoeff checksum, and so on.

  pii-scan path/ file.csv          scan files / directories
  pii-scan --staged                scan what's staged in git (plain git hook)
  pii-scan --all                   scan every tracked file (CI)
  pii-scan --fingerprint VALUE     print allowlist fingerprints for a synthetic value

Escape hatches, in order of preference:
  1. Use values that FAIL validation in fixtures (python -m pii_core.fixtures).
  2. Add `pii-scan:allow` on the line (reviewed in the diff like any code).
  3. Add `sha256:<fingerprint>` or `path:<glob>` to .pii-allowlist.

Exit codes: 0 clean, 1 PII found, 2 usage/git error.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, NoReturn

from .detectors import DEFAULT_TRIGGER_KINDS, KINDS, Finding, decode, detect_format, scan_text, split_lines

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".terraform", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build",
}
SUPPRESS_MARKER = "pii-scan:allow"
DEFAULT_ALLOWLIST = ".pii-allowlist"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024


def _fail(message: str) -> NoReturn:
    """The scan couldn't run. Exit 2, as documented, so CI can tell a broken
    setup apart from PII found (1). Both are non-zero, so both block."""
    print(message, file=sys.stderr)
    raise SystemExit(2)


@dataclass
class Allowlist:
    path_globs: list[str] = field(default_factory=list)
    fingerprints: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path | None) -> "Allowlist":
        al = cls()
        if path is None or not path.is_file():
            return al
        # utf-8-sig: Windows Notepad saves a byte-order mark by default.
        for n, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("path:"):
                al.path_globs.append(line[5:].strip())
            elif line.startswith("sha256:"):
                al.fingerprints.add(line[7:].strip().lower())
            else:
                _fail(f"pii-scan: {path}:{n}: expected 'path:<glob>' or 'sha256:<hex>', got {line!r}")
        return al

    def skips(self, rel_path: str) -> bool:
        return any(fnmatch.fnmatch(rel_path, g) for g in self.path_globs)


@dataclass
class Report:
    blocked: list[tuple[str, Finding]] = field(default_factory=list)
    rejected: list[tuple[str, Finding]] = field(default_factory=list)
    files_scanned: int = 0
    skipped_binary: list[str] = field(default_factory=list)
    truncated: list[str] = field(default_factory=list)
    allowlisted: int = 0


# (path, load): load(limit) returns at most `limit` bytes of the content.
Source = tuple[str, Callable[[int], bytes]]


# --------------------------------------------------------------------------- #
# File sources
# --------------------------------------------------------------------------- #


def _git(*args: str) -> bytes:
    try:
        return subprocess.run(["git", *args], check=True, capture_output=True).stdout
    except FileNotFoundError:
        _fail("pii-scan: git not found")
    except subprocess.CalledProcessError as e:
        _fail(f"pii-scan: git {' '.join(args)} failed: {e.stderr.decode(errors='replace').strip()}")


def _git_head(limit: int, *args: str) -> bytes:
    """Run git and return at most `limit` bytes of its output, without
    holding the rest in memory: a staged database dump can be gigabytes."""
    try:
        proc = subprocess.Popen(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        _fail("pii-scan: git not found")
    with proc:
        data = proc.stdout.read(limit)
        if len(data) == limit:
            proc.kill()  # enough read; the rest is never needed
            return data
        err = proc.stderr.read()
    if proc.returncode:
        _fail(f"pii-scan: git {' '.join(args)} failed: {err.decode(errors='replace').strip()}")
    return data


def _read_head(path: Path, limit: int) -> bytes:
    with open(path, "rb") as f:
        return f.read(limit)


def _split_z(out: bytes) -> list[str]:
    return [p.decode("utf-8", errors="surrogateescape") for p in out.split(b"\0") if p]


_GITLINK_MODE = "160000"  # a submodule: the commit it points to lives in another repo


def _display(path: str) -> str:
    """File names from the filesystem or git keep bytes that aren't valid
    UTF-8 as surrogate escapes, which crash print(). Show them as \\xNN."""
    try:
        return path.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    except UnicodeEncodeError:
        return path.encode("utf-8", "backslashreplace").decode("utf-8")


def repo_root() -> str:
    """The top of the working tree. --staged and --all run git from here, so
    they cover the whole repository wherever pii-scan is started, and a
    diff.relative setting can't narrow them to the current directory."""
    return _git("rev-parse", "--show-toplevel").decode("utf-8", errors="surrogateescape").rstrip("\n")


# C0 and C1 control characters, DEL, and the Unicode bidi controls that
# reorder how text is shown ("Trojan Source").
_UNPRINTABLE = {
    c: f"\\x{c:02x}" if c <= 0xFF else f"\\u{c:04x}"
    for c in [*range(0x20), 0x7F, *range(0x80, 0xA0), *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
}


def _printable(text: str) -> str:
    """Escape control characters before printing a file name, so a name
    can't clear lines, move the cursor or start a fake report line on the
    terminal. git quotes such names the same way. JSON output escapes them
    itself."""
    return text.translate(_UNPRINTABLE)


def staged_sources(root: str) -> Iterator[Source]:
    """Read staged content from the index (not the working tree), so a plain
    git hook scans exactly what's about to be committed.

    Blobs are read by object id rather than by `:<path>`, so a file named like
    git revision syntax (`1:notes.txt`) can't be misread. Submodule entries
    are skipped: they have no content in this repository."""
    fields = _git("-C", root, "diff", "--cached", "--raw", "-z", "--no-abbrev", "--diff-filter=ACMRT").split(b"\0")
    i = 0
    while i < len(fields):
        meta = fields[i]
        if not meta.startswith(b":"):
            i += 1
            continue
        # :<old mode> <new mode> <old id> <new id> <status>, then the path
        # (renames and copies list the old path first, then the new one).
        _, new_mode, _, new_id, status = meta[1:].decode("ascii").split()
        n_paths = 2 if status[0] in "RC" else 1
        path = fields[i + n_paths].decode("utf-8", errors="surrogateescape")
        i += 1 + n_paths
        if new_mode == _GITLINK_MODE or not new_id.strip("0"):
            continue
        yield path, (lambda limit, oid=new_id: _git_head(limit, "-C", root, "cat-file", "blob", oid))


def tracked_sources(root: str) -> Iterator[Source]:
    for path in _split_z(_git("-C", root, "ls-files", "-z")):
        full = Path(root, path)
        if full.is_file():
            yield path, (lambda limit, f=full: _read_head(f, limit))


def path_sources(paths: list[str]) -> Iterator[Source]:
    """Regular files only. A named pipe (FIFO) would block the read forever,
    and sockets and devices have no content of their own to scan."""
    for p in paths:
        root = Path(p)
        if root.is_file():
            yield str(root), (lambda limit, r=root: _read_head(r, limit))
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    fp = Path(dirpath) / name
                    if fp.is_file():
                        yield str(fp), (lambda limit, f=fp: _read_head(f, limit))
        elif root.exists():
            print(f"pii-scan: warning: {_printable(_display(p))} is not a regular file, skipping", file=sys.stderr)
        else:
            print(f"pii-scan: warning: {_printable(_display(p))} not found, skipping", file=sys.stderr)


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #


def scan_sources(
    sources: Iterator[Source],
    *,
    fail_on: frozenset[str],
    allowlist: Allowlist,
    max_bytes: int,
) -> Report:
    report = Report()
    for path, load in sources:
        rel = _display(path.replace(os.sep, "/"))
        if allowlist.skips(rel):
            continue
        try:
            data = load(max_bytes + 1)  # one byte more says whether there is more
        except OSError as e:
            print(f"pii-scan: warning: cannot read {_printable(rel)}: {_printable(str(e))}", file=sys.stderr)
            continue
        if len(data) > max_bytes:
            report.truncated.append(rel)
            data = data[:max_bytes]
        text = decode(data)
        if text is None:
            report.skipped_binary.append(rel)
            continue
        report.files_scanned += 1
        suppressed = {i for i, line in enumerate(split_lines(text), start=1) if SUPPRESS_MARKER in line}
        for f in scan_text(text, detect_format(path)):
            if f.kind not in fail_on:
                continue
            if not f.validated:
                report.rejected.append((rel, f))
            elif f.line in suppressed or f.fingerprint in allowlist.fingerprints:
                report.allowlisted += 1
            else:
                report.blocked.append((rel, f))
    return report


def _fmt(path: str, f: Finding) -> str:
    col = f" column={f.column!r}" if f.column else ""
    return f"{_printable(path)}:{f.line}: {f.kind:<8} {f.redacted:<18} [{f.reason}]{col}"


def print_text(report: Report, show_rejected: bool) -> None:
    for path, f in report.blocked:
        print(_fmt(path, f))
    if show_rejected and report.rejected:
        print("\n# rejected by validation (not blocking):")
        for path, f in report.rejected:
            print(_fmt(path, f))
    for p in report.truncated:
        print(f"pii-scan: warning: {_printable(p)} larger than limit; only the first part was scanned", file=sys.stderr)

    summary = (
        f"pii-scan: {report.files_scanned} file(s) scanned, {len(report.blocked)} blocking finding(s), "
        f"{len(report.rejected)} rejected candidate(s), {report.allowlisted} allowlisted"
    )
    print(summary, file=sys.stderr)
    if report.blocked:
        print(
            "\nReal-looking Indian PII found. This commit/build is blocked.\n"
            "  - Test data: use values that fail validation (python -m pii_core.fixtures prints some)\n"
            f"  - Reviewed synthetic value: add '{SUPPRESS_MARKER}' on that line,\n"
            "    or `pii-scan --fingerprint <value>` and add the sha256 to .pii-allowlist\n"
            "  - If this is REAL customer data: remove it, purge it from git history,\n"
            "    and tell the security team.",
            file=sys.stderr,
        )


def print_json(report: Report) -> None:
    print(
        json.dumps(
            {
                "blocked": [{"path": p, **f.to_dict()} for p, f in report.blocked],
                "rejected": [{"path": p, **f.to_dict()} for p, f in report.rejected],
                "files_scanned": report.files_scanned,
                "skipped_binary": report.skipped_binary,
                "truncated": report.truncated,
                "allowlisted": report.allowlisted,
            },
            indent=2,
        )
    )


def print_fingerprints(value: str) -> int:
    # Prefix with a keyword so bare 10-digit mobiles get context.
    findings = scan_text(f"mobile {value}")
    if not findings:
        print("pii-scan: no Aadhaar/PAN/mobile/IFSC candidate found in that value", file=sys.stderr)
        return 2
    for f in findings:
        print(f"sha256:{f.fingerprint}  # {f.kind} {f.redacted}")
    return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def _kinds(value: str) -> frozenset[str]:
    kinds = frozenset(k.strip() for k in value.split(",") if k.strip())
    bad = kinds - set(KINDS)
    if bad or not kinds:
        raise argparse.ArgumentTypeError(f"kinds must be a subset of {','.join(KINDS)}")
    return kinds


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from None
    if n <= 0:
        # 0 would scan nothing and a negative value would drop the end of
        # every file, both while reporting the files as scanned.
        raise argparse.ArgumentTypeError("must be a positive number of bytes")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pii-scan",
        description="Block real-looking Indian PII (Aadhaar/PAN/mobile) in commits and CI.",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--staged", action="store_true", help="scan files staged in git (reads the index)")
    src.add_argument("--all", action="store_true", help="scan every git-tracked file")
    src.add_argument("--fingerprint", metavar="VALUE", help="print allowlist fingerprint(s) for a synthetic value")
    p.add_argument("paths", nargs="*", help="files or directories to scan")
    p.add_argument(
        "--allowlist",
        help=f"allowlist file (default: {DEFAULT_ALLOWLIST} at the top of the repo for --staged/--all, "
        "else in the current directory)",
    )
    p.add_argument(
        "--fail-on",
        type=_kinds,
        default=DEFAULT_TRIGGER_KINDS,
        help="comma-separated kinds that fail the scan (default aadhaar,pan,mobile)",
    )
    p.add_argument("--max-bytes", type=_positive_int, default=DEFAULT_MAX_BYTES, help="per-file scan limit")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--show-rejected", action="store_true", help="also list candidates rejected by validation")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.fingerprint is not None:
        return print_fingerprints(args.fingerprint)

    default_allowlist = Path(DEFAULT_ALLOWLIST)
    if args.staged or args.all:
        root = repo_root()
        sources: Iterator[Source] = staged_sources(root) if args.staged else tracked_sources(root)
        default_allowlist = Path(root, DEFAULT_ALLOWLIST)
    elif args.paths:
        sources = path_sources(args.paths)
    else:
        build_parser().print_usage(sys.stderr)
        print("pii-scan: give paths, --staged or --all", file=sys.stderr)
        return 2

    allowlist = Allowlist.load(Path(args.allowlist) if args.allowlist else default_allowlist)
    report = scan_sources(sources, fail_on=args.fail_on, allowlist=allowlist, max_bytes=args.max_bytes)
    if args.format == "json":
        print_json(report)
    else:
        print_text(report, args.show_rejected)
    return 1 if report.blocked else 0


if __name__ == "__main__":
    sys.exit(main())
