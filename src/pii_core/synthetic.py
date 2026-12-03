"""Synthetic Indian identifiers for demos and tests.

These are random, not real. Note that a Verhoeff-valid 12-digit number that
starts with 2-9 is in the same space as real Aadhaar numbers, so a generated
value could collide with a real one by chance. Treat generated files as
sensitive-shaped: keep them out of git (the CI gate will block them anyway)
and delete them after the demo.
"""

from __future__ import annotations

import random
import string

from .verhoeff import check_digit

BANK_CODES = ("SBIN", "HDFC", "ICIC", "UTIB", "PUNB", "BARB", "CNRB", "KKBK", "UBIN", "IDIB")
_PAN_HOLDER = "PPPPPPPPCFHT"  # mostly individuals
_FIRST = ("Aarav", "Vivaan", "Ananya", "Diya", "Ishaan", "Kavya", "Rohan", "Saanvi",
          "Arjun", "Meera", "Kabir", "Priya", "Vikram", "Neha", "Farhan", "Lakshmi")
_LAST = ("Sharma", "Verma", "Iyer", "Reddy", "Nair", "Gupta", "Patel", "Singh",
         "Das", "Khan", "Menon", "Joshi", "Bose", "Kulkarni")


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choices(string.digits, k=n))


def aadhaar(rng: random.Random) -> str:
    """12 digits, first 2-9, valid Verhoeff check digit."""
    payload = str(rng.randint(2, 9)) + _digits(rng, 10)
    return payload + check_digit(payload)


def aadhaar_lookalike(rng: random.Random) -> str:
    """12 digits, first 2-9, deliberately WRONG check digit. Looks like Aadhaar
    to a regex, but Verhoeff rejects it. Exactly one check
    digit is valid per payload, so any other digit is guaranteed to fail."""
    payload = str(rng.randint(2, 9)) + _digits(rng, 10)
    good = check_digit(payload)
    return payload + rng.choice([d for d in string.digits if d != good])


def pan(rng: random.Random) -> str:
    up = string.ascii_uppercase
    return (
        "".join(rng.choices(up, k=3))
        + rng.choice(_PAN_HOLDER)
        + rng.choice(up)
        + f"{rng.randint(1, 9999):04d}"
        + rng.choice(up)
    )


def mobile(rng: random.Random) -> str:
    return str(rng.randint(6, 9)) + _digits(rng, 9)


def ifsc(rng: random.Random) -> str:
    return rng.choice(BANK_CODES) + "0" + _digits(rng, 6)


def name(rng: random.Random) -> str:
    return f"{rng.choice(_FIRST)} {rng.choice(_LAST)}"


def group_aadhaar(value: str, sep: str = " ") -> str:
    return sep.join((value[0:4], value[4:8], value[8:12]))
