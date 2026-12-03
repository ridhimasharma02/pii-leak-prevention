#!/usr/bin/env python3
"""Generate SYNTHETIC Indian PII CSVs for the demo.

  customers.csv  real-shaped rows: Verhoeff-valid Aadhaar, PAN, mobile, IFSC.
                 Plus an order_ref column of Aadhaar-LOOKALIKES (12 digits,
                 bad checksum). A plain regex flags both; Verhoeff kills
                 the lookalikes.
  invoices.csv   ONLY lookalikes. pii-scan rejects them all and passes the
                 file (no false alarm).

Output goes to demo/out/, which is gitignored and blocked by the CI gate.
Delete it after the demo.
"""

from __future__ import annotations

import argparse
import csv
import io
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pii_core import synthetic as syn  # noqa: E402


def customers_csv(rng: random.Random, rows: int) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["customer_id", "full_name", "aadhaar_number", "pan", "mobile", "ifsc", "order_ref"])
    for i in range(1, rows + 1):
        a = syn.aadhaar(rng)
        style = i % 3
        aadhaar = syn.group_aadhaar(a, " ") if style == 0 else syn.group_aadhaar(a, "-") if style == 1 else a
        m = syn.mobile(rng)
        mobile = f"+91 {m[:5]} {m[5:]}" if i % 2 else m
        w.writerow(
            [f"CUST{i:05d}", syn.name(rng), aadhaar, syn.pan(rng), mobile, syn.ifsc(rng), syn.aadhaar_lookalike(rng)]
        )
    return buf.getvalue()


def invoices_csv(rng: random.Random, rows: int) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["invoice_no", "amount_inr", "status"])
    for _ in range(rows):
        w.writerow([syn.aadhaar_lookalike(rng), f"{rng.randint(100, 99999)}.00", rng.choice(["paid", "due"])])
    return buf.getvalue()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rows", type=int, default=50)
    ap.add_argument("--out", type=Path, default=ROOT / "demo" / "out")
    ap.add_argument("--seed", type=int, default=None)
    a = ap.parse_args()

    rng = random.Random(a.seed)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "customers.csv").write_text(customers_csv(rng, a.rows), encoding="utf-8")
    (a.out / "invoices.csv").write_text(invoices_csv(rng, a.rows), encoding="utf-8")
    print(f"wrote {a.out / 'customers.csv'}  ({a.rows} synthetic customers + {a.rows} lookalike order refs)")
    print(f"wrote {a.out / 'invoices.csv'}   ({a.rows} lookalike invoice numbers, should be a false positive)")


if __name__ == "__main__":
    main()
