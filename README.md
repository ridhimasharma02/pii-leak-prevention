# PII Leak Prevention: Aadhaar, PAN and mobile numbers

[![ci](https://github.com/ridhimasharma02/pii-leak-prevention/actions/workflows/ci.yml/badge.svg)](https://github.com/ridhimasharma02/pii-leak-prevention/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Finds real-looking Indian personal data in files and stops it from being committed or shipped.

**TL;DR:** `pii-scan` looks for Aadhaar, PAN, Indian mobile numbers and IFSC codes. It then **validates** each match: a **Verhoeff checksum** for Aadhaar, holder-type and serial checks for PAN, and context checks for phone numbers. This removes false positives such as order IDs and timestamps. It runs as a pre-commit hook and a CI step, so test data and seed files with real-looking PII never reach a repo. Output is always redacted (`XXXX XXXX 1234`).

```
  Developer laptop          GitHub Actions / Bitbucket / Jenkins
  git commit                PR / main build
      │                         │
      ▼                         ▼
  pii-scan --staged         pii-scan --all
      │                         │
      └──► find candidates ──► validate (Verhoeff, PAN type, phone context)
                                   │
                   confirmed PII ──┴── nothing confirmed
                        │                    │
                 block (exit 1)        pass (exit 0)
                 redacted report
```

## What counts as PII

| Kind | Candidate | Validation (must pass to block) |
|---|---|---|
| Aadhaar | 12 digits, first digit 2-9, optional consistent space/hyphen grouping | **Verhoeff checksum**; not part of a longer number or a grouped card number |
| PAN | 5 letters + 4 digits + 1 letter | 4th letter is a valid holder type (`P C H F A T B L J G`), serial ≠ `0000` |
| Mobile | 10 digits starting 6-9 | `+91` / `0091` / `0` prefix, **or** a phone keyword nearby (`mobile`, `phone`, `contact`, … or a CSV column header) |
| IFSC | `AAAA0XXXXXX` | Reported for context only. IFSC codes are public, so they don't block on their own. |

Verhoeff catches every single-digit error and every adjacent transposition. A random 12-digit number passes only about 10% of the time, so about 90% of Aadhaar-shaped noise is discarded.

## Layout

```
src/pii_core/          detection library (no dependencies)
  verhoeff.py          checksum
  detectors.py         candidates → validation → overlap resolution → redaction
  cli.py               `pii-scan` CI / pre-commit gate
  fixtures.py          safe test values that FAIL validation
  synthetic.py         realistic synthetic values (demo only)
ci/                    git hook, GitHub Actions / Bitbucket Pipelines / Jenkins examples
demo/                  synthetic data generator, live commit-gate demo
tests/                 Verhoeff properties, detectors, CLI (incl. a real git staged-commit test)
.github/workflows/     this repo's own CI: tests, self-scan, gate demo
```

## Quick start

```bash
make venv     # .venv with pytest
make test     # Python tests
make demo       # generate synthetic data and scan it
make demo-gate  # live commit-gate demo in a throwaway git repo (8 cases)
make scan       # this repo's source must pass its own gate
```

`make demo-gate` installs the pre-commit hook in a temporary git repo and tries 8 commits, then checks each result:

| # | Commit | Expected |
|---|---|---|
| 1 | seed file "copied from prod" (Aadhaar, PAN, mobile) | blocked |
| 2 | PAN hardcoded in a unit test | blocked |
| 3 | support notes with "Customer mobile: …" | blocked |
| 4 | the Aadhaar from #1 with only the last digit changed (checksum fails) | allowed |
| 5 | 12-digit invoice numbers | allowed |
| 6 | logs: timestamps, test card, order and build numbers | allowed |
| 7 | the seed file rewritten with safe test values | allowed |
| 8 | a reviewed synthetic value marked `pii-scan:allow` | allowed |

It ends with `Result: 8 / 8 behaved exactly as expected` (exit 0), or exits 1 if any case differs.

`make demo` writes two files to `demo/out/` (gitignored):

| File | Contents | Result |
|---|---|---|
| `customers.csv` | 50 synthetic people: valid Aadhaar, PAN, mobile, IFSC, plus 50 Aadhaar-shaped order refs with a bad checksum | **Blocked**: 150 findings; the 50 order refs are rejected by Verhoeff |
| `invoices.csv` | 50 Aadhaar-shaped invoice numbers, all with a bad checksum | **Passes**: 0 findings, no false alarm |

Delete `demo/out/` after the demo (`make clean`).

## Using the gate

```bash
pii-scan .                    # files / directories
pii-scan --staged             # exactly what's staged (reads the git index)
pii-scan --all                # all tracked files
pii-scan --format json        # machine output (redacted only, safe to archive)
pii-scan --show-rejected      # also list candidates that failed validation
pii-scan --fingerprint "<v>"  # sha256 for .pii-allowlist
```

Exit codes: `0` clean, `1` PII found, `2` usage error.

### Add it to another repo

```bash
pip install "pii-core @ git+https://github.com/ridhimasharma02/pii-leak-prevention@v0.1.0"
```

Or, with the [pre-commit](https://pre-commit.com) framework, in that repo's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ridhimasharma02/pii-leak-prevention
    rev: v0.1.0
    hooks:
      - id: pii-scan
```

| Integration | File |
|---|---|
| pre-commit framework | `.pre-commit-hooks.yaml` (hook id `pii-scan`) |
| plain git hook | `ci/git-hooks/pre-commit` (copy to `.git/hooks/pre-commit`) |
| GitHub Actions | `ci/github-actions-pii-gate.yml` (copy to `.github/workflows/`) |
| Bitbucket Pipelines | `ci/bitbucket-pipelines.yml` |
| Jenkins | `ci/Jenkinsfile.pii-gate` |

### Test data that won't trip the gate

In order of preference:

1. **Use values that fail validation.** `python -m pii_core.fixtures` prints Aadhaar-shaped numbers with a wrong check digit, PANs with an invalid holder letter, and mobile numbers starting with 5.
2. Add `pii-scan:allow` on the line (visible in code review).
3. Add `sha256:<fingerprint>` or `path:<glob>` to `.pii-allowlist`. Use this for synthetic values only: fingerprints are unsalted, and a 12-digit space is brute-forceable.

If the gate finds **real** customer data: remove it, purge it from git history, and tell the security team.

## DPDP Act 2023 (engineering view, not legal advice)

| Obligation | What this provides |
|---|---|
| s.8(5) reasonable security safeguards to prevent a personal data breach | stops real-looking personal data from leaking through repos, test fixtures and seed files |

## Known limits

- Text formats only (CSV, TSV, JSON, logs, code). Binary files (xlsx, parquet, pdf, zip) are skipped.
- Files over 10 MB are only partly scanned (`--max-bytes`), and the report says so.
- PAN and mobile have no checksum, so a made-up value with the right structure still blocks. Use the safe fixtures for test data.
- `pii-scan --staged` checks what's being committed. It doesn't clean PII already in git history.

## Licence

[MIT](LICENSE)
