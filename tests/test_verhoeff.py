import random
import string

import pytest

from pii_core import verhoeff


@pytest.mark.parametrize("payload,check", [("236", "3"), ("12345", "1"), ("142857", "0")])
def test_known_vectors(payload, check):
    assert verhoeff.check_digit(payload) == check
    assert verhoeff.validate(payload + check)


def test_roundtrip_random():
    rng = random.Random(1)
    for _ in range(2000):
        payload = "".join(rng.choices(string.digits, k=11))
        assert verhoeff.validate(payload + verhoeff.check_digit(payload))


def test_detects_every_single_digit_error():
    rng = random.Random(2)
    for _ in range(300):
        payload = "".join(rng.choices(string.digits, k=11))
        good = payload + verhoeff.check_digit(payload)
        for pos in range(12):
            for d in string.digits:
                if d != good[pos]:
                    assert not verhoeff.validate(good[:pos] + d + good[pos + 1 :])


def test_detects_adjacent_transpositions():
    rng = random.Random(3)
    for _ in range(300):
        payload = "".join(rng.choices(string.digits, k=11))
        good = payload + verhoeff.check_digit(payload)
        for i in range(11):
            if good[i] != good[i + 1]:
                swapped = good[:i] + good[i + 1] + good[i] + good[i + 2 :]
                assert not verhoeff.validate(swapped)


@pytest.mark.parametrize("bad", ["", "12a4", "١٢٣", "²³", " 2363", "2363 "])
def test_rejects_non_ascii_digits(bad):
    assert not verhoeff.validate(bad)


def test_check_digit_rejects_non_digits():
    with pytest.raises(ValueError):
        verhoeff.check_digit("12x")
