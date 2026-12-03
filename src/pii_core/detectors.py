"""Second-pass detection and validation of Indian PII.

A plain regex flags every 12-digit order ID or timestamp as "Aadhaar". This
module finds candidates with a regex, then validates each one (Verhoeff
checksum, PAN holder type, phone context) so only real-looking PII is
reported. The `pii-scan` CLI / CI gate is built on it.

Kinds
-----
aadhaar  12 digits, first digit 2-9, optional consistent space/hyphen grouping,
         and the Verhoeff checksum must pass.
pan      5 letters + 4 digits + 1 letter, with a valid holder-type 4th letter (P, C, H, F, A, T, B,
         L, J, G) and a serial number other than 0000.
mobile   10 digits starting 6-9. Accepted with a +91/0091/0 prefix, or when a
         phone-ish keyword (column header or preceding text) is nearby.
ifsc     AAAA0XXXXXX bank branch code. Reported, but not a trigger by default:
         IFSC codes are public. They matter as context next to account numbers.

Raw values never appear in repr() or to_dict(), and neither do fingerprints:
an unsalted hash of a 10- or 12-digit number can be reversed in seconds.
Log `redacted` instead.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Iterable

from . import verhoeff

AADHAAR = "aadhaar"
PAN = "pan"
MOBILE = "mobile"
IFSC = "ifsc"
KINDS = (AADHAAR, PAN, MOBILE, IFSC)
DEFAULT_TRIGGER_KINDS = frozenset({AADHAAR, PAN, MOBILE})

# When two candidates overlap, validated ones win, then this order.
_PRIORITY = {AADHAAR: 0, PAN: 1, IFSC: 2, MOBILE: 3}

_AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})([ -]?)(\d{4})\2(\d{4})(?!\d)")
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}\d{4}[A-Za-z](?![A-Za-z0-9])")
_PAN_HOLDER_TYPES = frozenset("ABCFGHJLPT")
_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{4}0[A-Za-z0-9]{6}(?![A-Za-z0-9])")
_MOBILE_RE = re.compile(r"(?<![\d+])(?:(\+91|0091|91|0)[ -]?)?([6-9]\d{4})[ -]?(\d{5})(?!\d)")
_MOBILE_STRONG_PREFIXES = frozenset({"+91", "0091", "0"})
# A phone word has to start a word: after a non-letter, or at a camelCase
# hump (customerPhone, userMobile), but not inside one (smartphone,
# MICROPHONE). The short forms must end a word the same way (phNo, mob_no),
# so photo, telemetry and PHOTO don't count. (?-i:...) keeps the case test
# case-sensitive inside the IGNORECASE pattern.
_CAMEL_HUMP = r"(?<=(?-i:[a-z]))(?=(?-i:[A-Z]))"
_MOBILE_CONTEXT_RE = re.compile(
    rf"(?:(?<![a-z])|{_CAMEL_HUMP})"
    rf"(?:mobile|phone|contact|whatsapp|cell|telephone|msisdn|(?:mob|ph|tel|mno)(?:(?![a-z])|{_CAMEL_HUMP}))",
    re.IGNORECASE,
)
_CONTEXT_WINDOW = 60
_HAS_DIGIT = re.compile(r"\d")

_BINARY_SNIFF_BYTES = 8192


def fingerprint(normalized_value: str) -> str:
    """Stable SHA-256 of a normalised value, for allowlists. Unsalted: only
    allowlist synthetic values (a 12-digit space is brute-forceable)."""
    return hashlib.sha256(normalized_value.encode("utf-8")).hexdigest()


def redact(kind: str, value: str) -> str:
    if kind == AADHAAR:
        return f"XXXX XXXX {value[-4:]}"  # UIDAI "masked Aadhaar" format
    if kind == PAN:
        return "XXXXXX" + value[-4:]
    if kind == MOBILE:
        return "+91 XXXXXX" + value[-4:]
    if kind == IFSC:
        return value[:4] + "0XXXXXX"  # bank code is public; branch is not needed
    return "X" * max(len(value) - 4, 0) + value[-4:]


@dataclass(frozen=True)
class Finding:
    kind: str
    value: str = field(repr=False)  # normalised. Never log this.
    validated: bool
    reason: str
    line: int
    column: str | None = None
    start: int = 0
    end: int = 0

    @property
    def redacted(self) -> str:
        return redact(self.kind, self.value)

    @property
    def fingerprint(self) -> str:
        """For matching .pii-allowlist entries. Treat it like the raw value:
        there are only about 4e9 mobile numbers and 8e10 valid Aadhaar
        numbers, so a GPU recovers the value from this hash in seconds."""
        return fingerprint(self.value)

    def to_dict(self) -> dict:
        """Masked fields only, safe to log or archive. No fingerprint: it
        would give the raw value back to anyone who reads the report."""
        return {
            "kind": self.kind,
            "redacted": self.redacted,
            "validated": self.validated,
            "reason": self.reason,
            "line": self.line,
            "column": self.column,
        }


@dataclass
class ScanResult:
    findings: list[Finding]
    fmt: str = "text"
    truncated: bool = False

    def confirmed(self, kinds: Iterable[str] = DEFAULT_TRIGGER_KINDS) -> list[Finding]:
        kinds = frozenset(kinds)
        return [f for f in self.findings if f.validated and f.kind in kinds]

    def rejected(self) -> list[Finding]:
        return [f for f in self.findings if not f.validated]

    def summary(self) -> dict[str, dict[str, int]]:
        ok = Counter(f.kind for f in self.findings if f.validated)
        bad = Counter(f.kind for f in self.findings if not f.validated)
        return {
            k: {"confirmed": ok.get(k, 0), "rejected": bad.get(k, 0)}
            for k in KINDS
            if ok.get(k) or bad.get(k)
        }


# --------------------------------------------------------------------------- #
# Candidate extraction
# --------------------------------------------------------------------------- #

_ALNUM = frozenset("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_HEX = frozenset("0123456789abcdefABCDEF")
_MIN_DIGEST_LEN = 16


def _inside_hex_digest(seg: str, start: int, end: int) -> bool:
    """True if the match is part of a longer token made only of hex digits,
    with at least one letter a-f: a sha256, md5 or git SHA. Aadhaar and phone
    numbers are never written that way, but about 1 in 300 sha256 strings
    holds a run of digits that passes the checks (lockfiles are full of them)."""
    left = start
    while left > 0 and seg[left - 1] in _ALNUM:
        left -= 1
    right = end
    while right < len(seg) and seg[right] in _ALNUM:
        right += 1
    token = seg[left:right]
    return (
        (left, right) != (start, end)
        and len(token) >= _MIN_DIGEST_LEN
        and all(c in _HEX for c in token)
        and not token.isdigit()
    )


_DIGITS = frozenset("0123456789")


def _part_of_decimal(seg: str, start: int, end: int) -> bool:
    """True if the match is the whole or fractional part of a decimal number,
    such as 15.08491739245 or 605948586551.54. Nobody writes an Aadhaar or a
    phone number that way, but about 1 in 12 floats printed with 11 or 12
    decimal places used to pass the checks. A full stop that ends a sentence
    ("call 9876543210.") has no digit after it, so it still counts."""
    return (start >= 2 and seg[start - 1] == "." and seg[start - 2] in _DIGITS) or (
        seg[end : end + 1] == "." and seg[end + 1 : end + 2] in _DIGITS
    )


# (start, end, kind, normalised_value, validated, reason)
_Cand = tuple[int, int, str, str, bool, str]


def _candidates(seg: str, header: str | None) -> list[_Cand]:
    out: list[_Cand] = []

    for m in _AADHAAR_RE.finditer(seg):
        if _inside_hex_digest(seg, m.start(), m.end()) or _part_of_decimal(seg, m.start(), m.end()):
            continue
        sep = m.group(2)
        if sep:
            # Grouped match that's really part of a longer grouped number,
            # e.g. the first 12 digits of a card "4111 1111 1111 1111".
            s, e = m.start(), m.end()
            if (s >= 2 and seg[s - 1] == sep and seg[s - 2].isdigit()) or (
                seg[e : e + 1] == sep and seg[e + 1 : e + 2].isdigit()
            ):
                continue
        digits = m.group(1) + m.group(3) + m.group(4)
        ok = verhoeff.validate(digits)
        out.append((m.start(), m.end(), AADHAAR, digits, ok, "verhoeff-ok" if ok else "verhoeff-fail"))

    for m in _PAN_RE.finditer(seg):
        v = m.group(0).upper()
        if v[3] not in _PAN_HOLDER_TYPES:
            ok, why = False, "pan-holder-type-invalid"
        elif v[5:9] == "0000":
            ok, why = False, "pan-serial-zero"
        else:
            ok, why = True, "pan-structure-ok"
        out.append((m.start(), m.end(), PAN, v, ok, why))

    for m in _IFSC_RE.finditer(seg):
        out.append((m.start(), m.end(), IFSC, m.group(0).upper(), True, "ifsc-structure-ok"))

    for m in _MOBILE_RE.finditer(seg):
        if _inside_hex_digest(seg, m.start(), m.end()) or _part_of_decimal(seg, m.start(), m.end()):
            continue
        prefix = m.group(1)
        number = m.group(2) + m.group(3)
        if prefix in _MOBILE_STRONG_PREFIXES:
            ok, why = True, "mobile-country-prefix"
        else:
            ctx = f"{header or ''} {seg[max(0, m.start() - _CONTEXT_WINDOW):m.start()]}"
            if _MOBILE_CONTEXT_RE.search(ctx):
                ok, why = True, "mobile-keyword-context"
            else:
                ok, why = False, "mobile-no-context"
        out.append((m.start(), m.end(), MOBILE, number, ok, why))

    return out


def _resolve_overlaps(cands: list[_Cand]) -> list[_Cand]:
    """Keep at most one candidate per span of text: validated beats rejected,
    then by kind priority. A 12-digit '919876543210' can't be both an
    Aadhaar and a mobile number."""
    ordered = sorted(cands, key=lambda c: (not c[4], _PRIORITY[c[2]], c[0]))
    taken: list[tuple[int, int]] = []
    keep: list[_Cand] = []
    for c in ordered:
        if any(c[0] < e and s < c[1] for s, e in taken):
            continue
        taken.append((c[0], c[1]))
        keep.append(c)
    keep.sort(key=lambda c: c[0])
    return keep


def _scan_segment(seg: str, line: int, column: str | None) -> list[Finding]:
    return [
        Finding(kind=k, value=v, validated=ok, reason=why, line=line, column=column, start=s, end=e)
        for s, e, k, v, ok, why in _resolve_overlaps(_candidates(seg, column))
    ]


# --------------------------------------------------------------------------- #
# Format handling
# --------------------------------------------------------------------------- #


def detect_format(filename: str | None = None, content_type: str | None = None) -> str:
    name = (filename or "").lower()
    ctype = (content_type or "").lower()
    if name.endswith(".csv") or "text/csv" in ctype:
        return "csv"
    if name.endswith((".tsv", ".tab")) or "tab-separated" in ctype:
        return "tsv"
    return "text"


# UTF-32 first: its little-endian mark starts with the UTF-16 one.
_UNICODE_BOMS = (
    (b"\xff\xfe\x00\x00", "utf-32-le"),
    (b"\x00\x00\xfe\xff", "utf-32-be"),
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)


def decode(data: bytes) -> str | None:
    """Return text, or None if the payload looks binary (NUL bytes).

    UTF-16 and UTF-32 text is full of NUL bytes, so it is recognised by its
    byte-order mark first. Excel's "Unicode Text" export and many Windows
    tools write UTF-16; treating it as binary let PII through unscanned."""
    for bom, encoding in _UNICODE_BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(encoding, errors="replace")
    if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8-sig", errors="replace")


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> list[str]:
    """Split on \\n, \\r\\n and \\r only, the way editors, git and the csv
    module count lines. str.splitlines() also breaks on form feeds, vertical
    tabs and Unicode separators, which shifts every line number after them."""
    lines = _LINE_BREAK.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _scan_lines(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(split_lines(text), start=1):
        if _HAS_DIGIT.search(line):
            findings.extend(_scan_segment(line, lineno, None))
    return findings


def _breaks(s: str) -> int:
    return len(_LINE_BREAK.findall(s))


def _scan_delimited(text: str, delimiter: str) -> list[Finding]:
    """Scan cell by cell so the column header acts as keyword context
    (a 'mobile' column makes a bare 10-digit number a phone). If the first row contains PII
    candidates it is data (headerless file), not a header.

    A quoted cell can span lines, so each finding gets the physical line it
    is on, not the line its record ends on. Blank lines before the header are
    skipped, so they don't take its place."""
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    findings: list[Finding] = []
    header: list[str] | None = None
    record_end = 0
    first_row = True
    for row in reader:
        lineno = record_end + 1  # the line this record starts on
        record_end = reader.line_num
        if not any(cell.strip() for cell in row):
            continue  # a blank line holds nothing to scan
        row_findings: list[Finding] = []
        for col, cell in enumerate(row):
            if cell and _HAS_DIGIT.search(cell):
                colname = header[col] if header is not None and col < len(header) else None
                row_findings.extend(
                    replace(f, line=lineno + _breaks(cell[: f.start]))
                    for f in _scan_segment(cell, lineno, colname)
                )
            lineno += _breaks(cell)
        if first_row:
            first_row = False
            if not row_findings:
                header = [h.strip() for h in row]
                continue
        findings.extend(row_findings)
    return findings


def scan_text(text: str, fmt: str = "text") -> list[Finding]:
    if fmt in ("csv", "tsv"):
        try:
            return _scan_delimited(text, "," if fmt == "csv" else "\t")
        except csv.Error:
            pass  # malformed or huge fields: fall back to line scanning
    return _scan_lines(text)


def scan_bytes(
    data: bytes,
    *,
    filename: str | None = None,
    content_type: str | None = None,
    truncated: bool = False,
) -> ScanResult | None:
    """Scan raw bytes. Returns None for binary payloads (we can't verify
    those, so callers decide whether to skip or fail closed)."""
    text = decode(data)
    if text is None:
        return None
    fmt = detect_format(filename, content_type)
    return ScanResult(findings=scan_text(text, fmt), fmt=fmt, truncated=truncated)
