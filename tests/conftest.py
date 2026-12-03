import random
import string

import pytest

from pii_core import synthetic, verhoeff


@pytest.fixture
def rng():
    return random.Random(42)


@pytest.fixture
def valid_aadhaar(rng):
    return synthetic.aadhaar(rng)


@pytest.fixture
def bad_aadhaar(rng):
    return synthetic.aadhaar_lookalike(rng)


def aadhaar_starting_with(prefix: str, rng: random.Random, valid: bool = True) -> str:
    payload = prefix + "".join(rng.choices(string.digits, k=11 - len(prefix)))
    good = verhoeff.check_digit(payload)
    if valid:
        return payload + good
    return payload + next(d for d in string.digits if d != good)
