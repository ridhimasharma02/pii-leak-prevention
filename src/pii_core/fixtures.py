"""Safe test-fixture values: shaped like Indian PII, guaranteed to FAIL validation.

Use these in seed files and unit tests so the CI gate stays green without
allowlisting anything:

  python -m pii_core.fixtures          # print 5 of each
  python -m pii_core.fixtures -n 20

aadhaar  Aadhaar-shaped, wrong Verhoeff check digit
pan      PAN-shaped, 4th letter is not a valid holder type (uses 'X')
mobile   10 digits starting with 5. Not a valid Indian mobile range.

If your application code itself validates these fields (e.g. runs Verhoeff),
you need valid values instead: use pii_core.synthetic and allowlist their
fingerprints in .pii-allowlist.
"""

from __future__ import annotations

import argparse
import random
import string

from .synthetic import aadhaar_lookalike


def safe_aadhaar(rng: random.Random) -> str:
    # 12 digits that start "91" and then 6-9 also read as a mobile number
    # with a 91 prefix, which validates next to a word like "contact". Draw
    # again in that case (about 1 in 250) so the value is safe anywhere.
    while True:
        value = aadhaar_lookalike(rng)
        if not (value.startswith("91") and value[2] in "6789"):
            return value


def safe_pan(rng: random.Random) -> str:
    up = string.ascii_uppercase
    return "".join(rng.choices(up, k=3)) + "X" + rng.choice(up) + f"{rng.randint(1, 9999):04d}" + rng.choice(up)


def safe_mobile(rng: random.Random) -> str:
    return "5" + "".join(rng.choices(string.digits, k=9))


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m pii_core.fixtures")
    ap.add_argument("-n", type=int, default=5)
    ap.add_argument("--seed", type=int)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    for label, fn in (("aadhaar", safe_aadhaar), ("pan", safe_pan), ("mobile", safe_mobile)):
        print(f"{label}: " + ", ".join(fn(rng) for _ in range(a.n)))


if __name__ == "__main__":
    main()
