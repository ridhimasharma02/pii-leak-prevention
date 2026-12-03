"""Verhoeff checksum — the algorithm UIDAI uses for the 12th digit of Aadhaar.

Verhoeff catches every single-digit error and every adjacent transposition,
so a random 12-digit number passes only ~10% of the time. That is what lets us
throw away order IDs, invoice numbers, timestamps etc. that a plain regex
flags as "Aadhaar-shaped".
"""

from __future__ import annotations

# Multiplication table of the dihedral group D5.
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Position-dependent permutation table.
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _is_ascii_digits(s: str) -> bool:
    # str.isdigit() alone accepts things like '²' and Devanagari digits.
    return bool(s) and s.isascii() and s.isdigit()


def validate(number: str) -> bool:
    """True if `number` (check digit included, digits only) passes Verhoeff."""
    if not _is_ascii_digits(number):
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def check_digit(payload: str) -> str:
    """Return the Verhoeff check digit to append to `payload`."""
    if not _is_ascii_digits(payload):
        raise ValueError("payload must be ASCII digits")
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])
