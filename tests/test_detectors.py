import random

import pytest

from conftest import aadhaar_starting_with
from pii_core import detectors as d
from pii_core import fixtures, synthetic
from pii_core.detectors import scan_bytes, scan_text


def kinds(findings, validated=True):
    return [(f.kind, f.reason) for f in findings if f.validated is validated]


# ---------------------------------------------------------------- aadhaar ---


@pytest.mark.parametrize("sep", ["", " ", "-"])
def test_aadhaar_formats(valid_aadhaar, sep):
    text = f"id: {synthetic.group_aadhaar(valid_aadhaar, sep) if sep else valid_aadhaar}"
    (f,) = scan_text(text)
    assert (f.kind, f.validated, f.reason) == ("aadhaar", True, "verhoeff-ok")
    assert f.value == valid_aadhaar


def test_aadhaar_mixed_separators_not_matched(valid_aadhaar):
    a = valid_aadhaar
    assert not [f for f in scan_text(f"{a[:4]} {a[4:8]}-{a[8:]}") if f.kind == "aadhaar"]


def test_aadhaar_bad_checksum_rejected(bad_aadhaar):
    (f,) = scan_text(f"ref {bad_aadhaar}")
    assert (f.kind, f.validated, f.reason) == ("aadhaar", False, "verhoeff-fail")


@pytest.mark.parametrize("first", ["0", "1"])
def test_aadhaar_never_starts_with_0_or_1(first, rng):
    n = aadhaar_starting_with(first, rng)
    assert not [f for f in scan_text(f"x {n} x") if f.kind == "aadhaar"]


def test_aadhaar_inside_longer_number_ignored(valid_aadhaar):
    assert scan_text(f"card {valid_aadhaar}1234") == []
    assert scan_text(f"ts 1{valid_aadhaar}") == []


# -------------------------------------------------------------------- pan ---


def test_pan_valid_upper_and_lower(rng):
    p = synthetic.pan(rng)
    found = scan_text(f"{p} and {p.lower()}")
    assert [(f.kind, f.validated, f.value) for f in found] == [("pan", True, p), ("pan", True, p)]


@pytest.mark.parametrize(
    "token,reason",
    [
        ("ABCXE1234F", "pan-holder-type-invalid"),  # X isn't a holder type  pii-scan:allow
        ("ABCPE0000F", "pan-serial-zero"),
    ],
)
def test_pan_rejections(token, reason):
    (f,) = scan_text(token)
    assert (f.validated, f.reason) == (False, reason)


def test_pan_inside_longer_token_ignored():
    assert scan_text("XABCPE1234FX ABCPE1234F9") == []


# ----------------------------------------------------------------- mobile ---


@pytest.mark.parametrize("fmt", ["+91 {a} {b}", "+91-{a}{b}", "0091{a}{b}", "0{a}{b}"])
def test_mobile_with_country_prefix(fmt):
    (f,) = scan_text("call " + fmt.format(a="98765", b="43210"))
    assert (f.kind, f.validated, f.reason, f.value) == ("mobile", True, "mobile-country-prefix", "9876543210")  # pii-scan:allow


def test_mobile_bare_without_context_rejected():
    (f,) = scan_text("order 9876543210 shipped")
    assert (f.kind, f.validated, f.reason) == ("mobile", False, "mobile-no-context")


@pytest.mark.parametrize("ctx", ["Mobile:", "phone_number=", "Ph.", "contact", '"whatsapp": "', "tel "])
def test_mobile_bare_with_keyword(ctx):
    (f,) = scan_text(f"{ctx}9876543210")
    assert (f.validated, f.reason) == (True, "mobile-keyword-context")


def test_mobile_keyword_must_be_a_word():
    # 'photo' / 'telemetry' shouldn't count as phone context
    assert kinds(scan_text("photo 9876543210 telemetry")) == []


@pytest.mark.parametrize("n", ["5876543210", "19876543210", "98765432101"])
def test_not_mobile(n):
    assert not [f for f in scan_text(f"mobile {n}") if f.kind == "mobile" and f.validated]


# ------------------------------------------------------------------- ifsc ---


def test_ifsc_found_but_not_a_default_trigger(rng):
    code = synthetic.ifsc(rng)
    res = scan_bytes(f"ifsc {code}".encode())
    assert [f.kind for f in res.findings] == ["ifsc"]
    assert res.confirmed() == []
    assert len(res.confirmed({"ifsc"})) == 1


# --------------------------------------------------------------- overlaps ---


def test_overlap_valid_aadhaar_beats_mobile(rng):
    # '91' + '9xxxxxxxx' + check: a valid Aadhaar whose tail is also a mobile
    n = aadhaar_starting_with("919", rng, valid=True)
    found = scan_text(f"phone {n}")
    assert [(f.kind, f.validated) for f in found] == [("aadhaar", True)]


def test_overlap_validated_mobile_beats_failed_aadhaar(rng):
    n = aadhaar_starting_with("919", rng, valid=False)
    found = scan_text(f"phone {n}")
    assert [(f.kind, f.validated) for f in found] == [("mobile", True)]


# -------------------------------------------------------------------- csv ---


def test_csv_header_gives_column_and_phone_context(valid_aadhaar):
    text = f"name,aadhaar_no,mobile_no\nA,{valid_aadhaar},9876543210\n"  # pii-scan:allow
    found = scan_text(text, "csv")
    assert [(f.kind, f.column, f.validated, f.line) for f in found] == [
        ("aadhaar", "aadhaar_no", True, 2),
        ("mobile", "mobile_no", True, 2),
    ]


def test_csv_without_header_scans_first_row(valid_aadhaar):
    found = scan_text(f"{valid_aadhaar},x\n", "csv")
    assert [(f.kind, f.line, f.column) for f in found] == [("aadhaar", 1, None)]


def test_csv_quoted_multiline_cell(valid_aadhaar):
    text = f'id,notes\n1,"line one\nAadhaar {valid_aadhaar}"\n'
    (f,) = scan_text(text, "csv")
    assert (f.kind, f.column, f.line) == ("aadhaar", "notes", 3)


def test_detect_format():
    assert d.detect_format("a/b.CSV") == "csv"
    assert d.detect_format("x.tsv") == "tsv"
    assert d.detect_format("x", "text/csv; charset=utf-8") == "csv"
    assert d.detect_format("x.json") == "text"


# ----------------------------------------------------- bytes & redaction ---


def test_binary_returns_none():
    assert scan_bytes(b"PK\x03\x04\x00\x00binary") is None


def test_utf8_bom_and_bad_bytes(valid_aadhaar):
    res = scan_bytes(b"\xef\xbb\xbfaadhaar,x\n" + valid_aadhaar.encode() + b",\xff\xfe\n", filename="f.csv")
    assert [f.kind for f in res.confirmed()] == ["aadhaar"]


def test_redaction_never_leaks_full_value(rng):
    values = {
        "aadhaar": synthetic.aadhaar(rng),
        "pan": synthetic.pan(rng),
        "mobile": synthetic.mobile(rng),
        "ifsc": synthetic.ifsc(rng),
    }
    for kind, v in values.items():
        r = d.redact(kind, v)
        assert v not in r and v[:6] not in r.replace(" ", "")
    assert d.redact("aadhaar", "234567890123") == "XXXX XXXX 0123"  # pii-scan:allow


def test_repr_and_dict_have_no_raw_value(valid_aadhaar):
    (f,) = scan_text(valid_aadhaar)
    assert valid_aadhaar not in repr(f)
    assert valid_aadhaar not in str(f.to_dict())


def test_dict_has_no_fingerprint(valid_aadhaar):
    # The hash of a 12-digit number can be reversed, so it stays out of
    # anything meant to be logged. Allowlist matching uses f.fingerprint.
    (f,) = scan_text(valid_aadhaar)
    assert "fingerprint" not in f.to_dict()
    assert f.fingerprint not in str(f.to_dict())


def test_summary_counts(valid_aadhaar, bad_aadhaar):
    res = scan_bytes(f"{valid_aadhaar}\n{bad_aadhaar}\n".encode())
    assert res.summary() == {"aadhaar": {"confirmed": 1, "rejected": 1}}


def test_common_noise_is_ignored():
    noise = "\n".join(
        [
            "2026-12-03T10:15:30Z 1733220930123",
            "uuid 3f2b8c1e-9d4a-4b7e-a1c2-8e9f0a1b2c3d",
            "card 4111 1111 1111 1111",
            "ip 192.168.100.200 port 8080",
            "sha 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ]
    )
    assert [f for f in scan_text(noise) if f.validated and f.kind != "ifsc"] == []


def test_safe_fixtures_never_validate():
    rng = random.Random(9)
    for _ in range(500):
        text = (
            f"aadhaar {fixtures.safe_aadhaar(rng)} pan {fixtures.safe_pan(rng)} "
            f"mobile {fixtures.safe_mobile(rng)}"
        )
        assert scan_bytes(text.encode()).confirmed() == []


# ------------------------------------------------------------ line numbers ---


def test_line_numbers_ignore_form_feeds(valid_aadhaar):
    # str.splitlines() treats \x0c (page break in old source files) and
    #   as line breaks, which shifted every later line number.
    text = f"one\n\x0ctwo   still two\naadhaar {valid_aadhaar}\n"
    (f,) = scan_text(text)
    assert f.line == 3


@pytest.mark.parametrize("nl", ["\n", "\r\n", "\r"])
def test_line_numbers_with_any_line_ending(valid_aadhaar, nl):
    (f,) = scan_text(nl.join(["a", "b", f"aadhaar {valid_aadhaar}", ""]))
    assert f.line == 3


def test_csv_finding_reports_its_physical_line(valid_aadhaar):
    # The record spans lines 2-3 because of a quoted note; the Aadhaar is on
    # line 2. It used to be reported on line 3, where the record ends.
    text = f'name,aadhaar,note\nA,{valid_aadhaar},"first\nsecond"\nB,x,y\n'
    (f,) = scan_text(text, "csv")
    assert (f.line, f.column) == (2, "aadhaar")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-32"])
def test_utf16_and_utf32_text_is_scanned(valid_aadhaar, encoding):
    # Excel's "Unicode Text" export is UTF-16 with a byte-order mark. It is
    # full of NUL bytes, so it used to be skipped as binary.
    text = f"name\taadhaar\nA\t{valid_aadhaar}\n"
    data = ("﻿" + text).encode(encoding) if encoding.endswith("-be") else text.encode(encoding)
    res = scan_bytes(data, filename="export.txt")
    assert res is not None
    assert [(f.kind, f.line) for f in res.confirmed()] == [("aadhaar", 2)]


def test_nul_bytes_without_a_bom_are_still_binary(valid_aadhaar):
    assert scan_bytes(valid_aadhaar.encode("utf-16-le")) is None


@pytest.mark.parametrize("context", ["Customer contact:", "mobile", "phone"])
def test_safe_aadhaar_fixture_is_safe_next_to_phone_words(context):
    # A value like 91 7xxxxxxxxx also parses as a mobile number with a 91 prefix;
    # about 1 in 250 fixtures used to block when a phone word came first.
    rng = random.Random(0)
    for _ in range(3000):
        assert scan_bytes(f"{context} {fixtures.safe_aadhaar(rng)}".encode()).confirmed() == []


# ------------------------------------------------------------ hex digests ---


def test_hex_digests_are_not_pii():
    # Lockfiles (poetry.lock, requirements --hash, Cargo.lock) are full of
    # sha256 digests; about 1 in 300 used to contain a digit run that passed
    # as an Aadhaar or a 0-prefixed mobile number.
    import hashlib

    lines = [f"--hash=sha256:{hashlib.sha256(str(i).encode()).hexdigest()}" for i in range(5000)]
    lines += [f"commit {hashlib.sha1(str(i).encode()).hexdigest()}" for i in range(5000)]
    assert [f for f in scan_text("\n".join(lines)) if f.validated] == []


def test_digits_glued_to_other_text_are_still_found(valid_aadhaar):
    for text in (f"UID{valid_aadhaar}", f"0x{valid_aadhaar}", f"id={valid_aadhaar}ab"):
        assert kinds(scan_text(text)) == [("aadhaar", "verhoeff-ok")], text


def test_csv_field_too_big_for_the_csv_module_falls_back_to_lines(valid_aadhaar):
    # csv's default field limit is 131072 characters; past it csv.Error is
    # raised and the file is scanned line by line instead of being skipped.
    text = "name,notes\n" + "A," + "x" * 200_000 + "\n" + f"B,{valid_aadhaar}\n"
    findings = scan_text(text, "csv")
    assert [(f.kind, f.line, f.validated) for f in findings] == [("aadhaar", 3, True)]


def test_decimal_numbers_are_not_pii():
    # Floats printed with 11 or 12 decimal places, and 12-digit amounts with
    # paise, used to pass as a 0-prefixed mobile or a Verhoeff-valid Aadhaar.
    import random

    r = random.Random(7)
    values = [f"{r.uniform(0, 100):.11f}" for _ in range(3000)]
    values += [f"{r.uniform(0, 100):.12f}" for _ in range(3000)]
    values += [f"{r.uniform(2e11, 1e12):.2f}" for _ in range(3000)]
    values += ["15.08491739245", "42.451918914251", "605948586551.54"]
    assert [f for f in scan_text("\n".join(f"value: {v}" for v in values)) if f.validated] == []


def test_a_full_stop_after_a_number_is_not_a_decimal(valid_aadhaar, rng):
    mobile = synthetic.mobile(rng)
    assert kinds(scan_text(f"Aadhaar {valid_aadhaar}.")) == [("aadhaar", "verhoeff-ok")]
    assert kinds(scan_text(f"Call me on 0{mobile}. Thanks")) == [("mobile", "mobile-country-prefix")]
    assert kinds(scan_text(f"Ph.{mobile}")) == [("mobile", "mobile-keyword-context")]


CAMEL_PHONE_WORDS = ["customerPhone", "CustomerPhone", "userMobile", "emergencyContact", "custMobNo", "phNo", "homeTelNo"]
NOT_PHONE_WORDS = ["smartphone", "SMARTPHONE", "microphone", "userPhoto", "PHOTO", "hotelNo", "telemetry"]


@pytest.mark.parametrize("word", CAMEL_PHONE_WORDS)
def test_camel_case_phone_words_are_context(word, rng):
    # The README promises a column whose header contains a phone word counts;
    # JSON fixtures and ORM models name it customerPhone, not customer_phone.
    mobile = synthetic.mobile(rng)
    assert kinds(scan_text(f'{{"{word}": "{mobile}"}}')) == [("mobile", "mobile-keyword-context")]
    assert kinds(scan_text(f"id,{word}\n1,{mobile}\n", "csv")) == [("mobile", "mobile-keyword-context")]


@pytest.mark.parametrize("word", NOT_PHONE_WORDS)
def test_phone_words_inside_other_words_are_not_context(word, rng):
    mobile = synthetic.mobile(rng)
    assert kinds(scan_text(f'{{"{word}": "{mobile}"}}')) == []
    assert kinds(scan_text(f"id,{word}\n1,{mobile}\n", "csv")) == []


@pytest.mark.parametrize("lead", ["\n", "\r\n", "\n\n", ",,\n", " \n"])
def test_blank_lines_before_a_csv_header_keep_its_context(lead, rng):
    # A leading blank line used to become the "header", so the real header
    # was read as data and the mobile column gave no context.
    mobile = synthetic.mobile(rng)
    text = f"{lead}name,mobile\nA,{mobile}\n"
    (f,) = scan_text(text, "csv")
    assert (f.kind, f.validated, f.column) == ("mobile", True, "mobile")
    assert f.line == text.count("\n")


def test_blank_lines_between_csv_rows_are_skipped(valid_aadhaar):
    text = f"name,aadhaar\n\nA,{valid_aadhaar}\n\n"
    (f,) = scan_text(text, "csv")
    assert (f.line, f.column, f.validated) == (3, "aadhaar", True)
