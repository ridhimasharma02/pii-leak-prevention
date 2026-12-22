# PII Commit Gate: stop Aadhaar, PAN and mobile numbers leaking into git

[![ci](https://github.com/ridhimasharma02/pii-leak-prevention/actions/workflows/ci.yml/badge.svg)](https://github.com/ridhimasharma02/pii-leak-prevention/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

`pii-scan` finds real-looking Indian personal data (Aadhaar, PAN and mobile numbers) in files and stops it from being committed or shipped. It runs as a **pre-commit hook** on developer laptops and as a **CI step** on every pull request and build.

Simple regex scanners treat every 12-digit invoice number, order ID or timestamp as an Aadhaar, so teams end up switching them off. `pii-scan` makes every match **prove itself** first: Aadhaar numbers must pass the **Verhoeff checksum**, PANs must have a valid holder type, and phone numbers need a `+91` prefix or a phone label. Only confirmed PII blocks, and the output is always masked (`XXXX XXXX 1234`), so reports are safe to keep in CI logs.

## Demo (60 seconds)

[![PII Commit Gate demo: one digit decides whether a number is an Aadhaar](docs/demo/poster.jpg)](docs/demo/pii-commit-gate-demo.mp4)

▶ **[Watch the 60-second demo](docs/demo/pii-commit-gate-demo.mp4)** (MP4, 720p, narrated, 12 MB)

<details>
<summary>Transcript</summary>

| Time | Narration |
|---|---|
| 0:00 | One digit decides whether a number is someone's Aadhaar. |
| 0:05 | Aadhaar, PAN and phone numbers often leak into test files, copied from production. |
| 0:10 | Once committed, every clone of the repo keeps a copy. |
| 0:14 | PII Commit Gate stops it first: a pre-commit hook scans what's staged, and blocks the commit. |
| 0:20 | Every match must prove itself: Aadhaar by its Verhoeff checksum, PAN by its holder type, a phone by +91, or a label. |
| 0:29 | A random twelve-digit number passes that checksum only one time in ten. |
| 0:34 | So invoice numbers, order IDs and timestamps pass. No false alarms. |
| 0:40 | The fix: safe test values that fail validation, or a reviewed allow marker. |
| 0:45 | The same scan runs in Bitbucket Pipelines and Jenkins, and reports stay masked. |
| 0:51 | In the live demo, all eight cases behave as expected. |
| 0:55 | PII Commit Gate. Run `make demo-gate`, and see it for yourself. |

</details>

## Contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [What counts as PII](#what-counts-as-pii)
- [Quick start](#quick-start)
- [Walkthrough with screenshots](#walkthrough-with-screenshots)
- [Command reference](#command-reference)
- [Add it to your repo](#add-it-to-your-repo)
- [Test data that won't trip the gate](#test-data-that-wont-trip-the-gate)
- [If the gate finds real customer data](#if-the-gate-finds-real-customer-data)
- [Use it as a Python library](#use-it-as-a-python-library)
- [Project layout](#project-layout)
- [Development](#development)
- [DPDP Act 2023](#dpdp-act-2023-engineering-view-not-legal-advice)
- [What we learned](#what-we-learned)
- [Known limits](#known-limits)

## The problem

Personal data reaches repos in ordinary ways:

- a production export copied into `seed_users.csv` "just to test locally";
- a real customer's PAN pasted into a unit test;
- a support ticket with a phone number saved into `docs/`.

Once that is committed, **deleting the file doesn't remove it**. Every clone, fork, CI cache and backup keeps the old commit. The cheapest place to stop it is before the commit exists.

The hard part is false alarms. A plain regex for "12 digits" also matches invoice numbers, order IDs, build numbers and timestamps. When a check cries wolf on every commit, developers bypass it. `pii-scan` only blocks values that pass the same structural checks a real Aadhaar, PAN or Indian mobile number would pass.

## How it works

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

Every run goes through the same seven steps:

| # | Step | What happens |
|---|---|---|
| 1 | **Pick the files** | `--staged` reads the *staged* version of each added, copied, modified, renamed or type-changed file straight from the git index, so it checks exactly what is about to be committed, even if the working copy differs. Submodule entries are skipped, since their content lives in another repository. `--all` scans every tracked file. Plain paths are walked recursively, skipping `.git`, `.venv`, `node_modules`, `__pycache__`, `dist`, `build` and similar folders. |
| 2 | **Skip what isn't text** | UTF-8 is read directly; UTF-16 and UTF-32 text (such as Excel's "Unicode Text" export) is recognised by its byte-order mark. Anything else with a NUL byte in its first 8 KB is treated as binary and skipped (images, videos, archives). Files over 10 MB are scanned up to the limit, with a warning. |
| 3 | **Find candidates** | A regex per kind finds anything *shaped* like an Aadhaar, PAN, mobile or IFSC. CSV and TSV files are read cell by cell, so a column header such as `mobile` counts as context for the values below it. Digits inside long hex strings (sha256 digests in lockfiles, git SHAs) and digits that are part of a decimal number (`15.08491739245`, `605948586551.54`) are ignored. |
| 4 | **Validate each candidate** | Each candidate must pass the rules in [What counts as PII](#what-counts-as-pii). Failures are kept as *rejected* (visible with `--show-rejected`) but never block. |
| 5 | **Resolve overlaps** | One piece of text gives at most one finding. A validated match beats a rejected one, then Aadhaar > PAN > IFSC > mobile. For example, 12 digits starting with `91` are reported once, as an Aadhaar or as a phone number, never both. |
| 6 | **Apply reviewed exceptions** | A line containing `pii-scan:allow`, a value whose fingerprint is in `.pii-allowlist`, or a file matching a `path:` glob there is not blocked. |
| 7 | **Report and exit** | Prints masked values only, then exits `1` if anything was confirmed, `0` if not, and `2` if the scan couldn't run (bad arguments, a git failure or a malformed allowlist). A git hook that exits non-zero aborts the commit. |

![Every match must prove itself: Aadhaar by Verhoeff checksum, PAN by holder type, mobile by +91 or a phone label](docs/images/film-validation.jpg)

## What counts as PII

| Kind | Candidate (shape) | Validation: must pass to block | Masked as |
|---|---|---|---|
| **Aadhaar** | 12 digits, first digit 2-9. Optional grouping with one consistent separator (`2345 6789 0123`, `2345-6789-0123`). | **Verhoeff checksum** passes, and it isn't part of a longer number or a grouped card number such as `4111 1111 1111 1111`. | `XXXX XXXX 1234` (UIDAI's masked-Aadhaar format) |
| **PAN** | 5 letters, 4 digits, 1 letter. | 4th letter is a real holder type, and the 4-digit serial isn't `0000`. | `XXXXXX123A` |
| **Mobile** | 10 digits starting 6-9, optionally prefixed `+91`, `0091`, `91` or `0`. | Has a `+91`, `0091` or `0` prefix, **or** a phone word within 60 characters before it (`mobile`, `phone`, `contact`, `whatsapp`, `cell`, `telephone`, `msisdn`, `mob`, `ph`, `tel`, `mno`), **or** sits in a CSV column whose header contains one. The word must start a word or a camelCase part: `customerPhone` counts, `smartphone` doesn't. | `+91 XXXXXX1234` |
| **IFSC** | 4 letters, `0`, 6 letters or digits. | Structure only. IFSC codes are public, so the CLI ignores them unless you add `ifsc` to `--fail-on`. | `ABCD0XXXXXX` |

**Why the Verhoeff checksum matters.** UIDAI uses the Verhoeff algorithm to compute the 12th digit of every Aadhaar. It catches every single-digit typo and every swap of two adjacent digits. A random 12-digit number has only a 1 in 10 chance of passing, so about 90% of Aadhaar-shaped noise is discarded before anyone sees it. The implementation is in [`src/pii_core/verhoeff.py`](src/pii_core/verhoeff.py).

![About 90% of random 12-digit numbers fail the checksum](docs/images/film-checksum.jpg)

**PAN holder types.** The 4th letter of a PAN says who holds it: `P` person, `C` company, `H` Hindu undivided family, `F` firm, `A` association of persons, `T` trust, `B` body of individuals, `L` local authority, `J` artificial juridical person, `G` government. Any other letter means it isn't a real PAN.

**Why phone numbers need context.** Ten-digit numbers starting 6-9 are everywhere: order IDs, build numbers, epoch timestamps. A bare one only counts as a phone number when something around it says so.

## Quick start

You need Python 3.10 or newer and git. `pii-scan` has no runtime dependencies (pytest is only for the tests).

```bash
git clone https://github.com/ridhimasharma02/pii-leak-prevention
cd pii-leak-prevention
make venv        # creates .venv and installs pii-scan with pytest
make demo-gate   # live commit-gate demo: 8 commits, checks each result
```

| Command | What it does |
|---|---|
| `make venv` | Creates `.venv` and installs the package in editable mode with the dev extras. |
| `make test` | Runs the test suite (133 tests: Verhoeff properties, detectors and the CLI, including `--staged` reading a real git index). |
| `make demo-gate` | Live commit-gate demo in a throwaway git repo (8 cases). Exits 0 only if all 8 behave as expected. |
| `make demo` | Generates synthetic data in `demo/out/` and scans it: `customers.csv` blocks, `invoices.csv` passes. |
| `make scan` | This repo's own source must pass its own gate. |
| `make clean` | Deletes `demo/out/` and the pytest cache. |

All demo values are **synthetic**, generated on the fly. `demo/out/` is gitignored; delete it after a demo with `make clean`.

## Walkthrough with screenshots

The screenshots below are real output from `pii-scan` in a throwaway repo with the pre-commit hook installed, using synthetic data.

### 1. A commit with real-looking PII is blocked

A developer stages a seed file copied from production and tries to commit it:

![git commit is blocked: 9 findings in seed_users.csv, all masked, exit code 1](docs/images/blocked-commit.png)

What happened:

- The hook ran `pii-scan --staged`, which read `seed_users.csv` from the git index.
- Each row had an Aadhaar that passes Verhoeff, a PAN with a valid holder type, and a 10-digit number in a column called `mobile`. That's **9 confirmed findings**.
- The command exited `1`, so git aborted the commit. **Nothing reached the repo history.**
- The values are masked in the output, so the report itself doesn't leak anything.

How to read one line of the report:

```
seed_users.csv:2: aadhaar  XXXX XXXX 6734     [verhoeff-ok] column='aadhaar'
└─── file ───┘ │  └kind─┘  └──masked────┘     └──reason───┘ └─ CSV column ─┘
               └─ line
```

### 2. Look-alikes pass: no false alarms

The same scanner on an invoice export and an application log. `--show-rejected` shows what it considered and why it let each one go:

![Invoice numbers fail the Verhoeff checksum and order or build numbers have no phone context, so nothing blocks and the exit code is 0](docs/images/lookalikes-pass.png)

- The five **invoice numbers** are 12 digits and Aadhaar-shaped, but fail the checksum (`verhoeff-fail`).
- `order 7412589630` and `build 9876501234` look like mobile numbers, but nothing nearby says "phone" (`mobile-no-context`).
- The **test card** `4111 1111 1111 1111` isn't even a candidate: its first 12 digits are part of a longer grouped number. The 13-digit `ts=` timestamp is too long to match.
- **0 blocking findings, exit code 0.** The commit goes through.

### 3. The live gate demo: 8 commits, 8 correct results

`make demo-gate` creates a throwaway repo, installs the hook, and tries 8 commits. 3 contain real-looking PII; 5 only look like it or use the approved fixes.

| # | Commit | Expected | Why |
|---|---|---|---|
| 1 | Seed file "copied from prod" (Aadhaar, PAN, mobile) | blocked | All three kinds validate |
| 2 | PAN hardcoded in a unit test | blocked | Valid holder type |
| 3 | Support notes with "Customer mobile: …" | blocked | Phone word right before the number |
| 4 | The Aadhaar from #1 with only the last digit changed | allowed | Checksum fails |
| 5 | 12-digit invoice numbers | allowed | Checksum fails |
| 6 | Logs: timestamps, test card, order and build numbers | allowed | No phone context, not Aadhaar-valid |
| 7 | The seed file rewritten with safe test values | allowed | [Fixtures](#test-data-that-wont-trip-the-gate) built to fail validation |
| 8 | A reviewed synthetic value marked `pii-scan:allow` | allowed | Explicit, reviewable exception |

<img src="docs/images/demo-gate.png" alt="make demo-gate: cases 1 to 3 blocked, 4 to 8 committed, result 8 out of 8 behaved exactly as expected" width="720">

*Trimmed: file contents, `git commit` lines and the repeated help text are hidden. Run `make demo-gate` for the full output.*

### 4. Machine-readable output for CI

`--format json` gives the same findings for dashboards or archived build artefacts. It contains masked values and reasons, never the raw value or its fingerprint:

```json
{
  "blocked": [
    {
      "path": "seed_users.csv",
      "kind": "aadhaar",
      "redacted": "XXXX XXXX 6734",
      "validated": true,
      "reason": "verhoeff-ok",
      "line": 2,
      "column": "aadhaar"
    }
  ],
  "rejected": [],
  "files_scanned": 1,
  "skipped_binary": [],
  "truncated": [],
  "allowlisted": 0
}
```

*Shortened: one finding shown.*

There is no `fingerprint` field, in `blocked` or `rejected`. Fingerprints are unsalted SHA-256, and there are only about 4×10⁹ mobile numbers and 8×10¹⁰ valid Aadhaar numbers, so a GPU turns a fingerprint back into the number in seconds. A report that carried them would leak every value it masks. To allowlist a reviewed synthetic value, get its line from `pii-scan --fingerprint VALUE` ([see below](#test-data-that-wont-trip-the-gate)).

## Command reference

```bash
pii-scan .                     # files and directories
pii-scan --staged              # exactly what's staged (reads the git index)
pii-scan --all                 # every tracked file (CI)
pii-scan --format json         # machine output (masked only, safe to archive)
pii-scan --show-rejected       # also list candidates that failed validation
pii-scan --fingerprint "<v>"   # sha256 line for .pii-allowlist
```

| Option | Default | What it does |
|---|---|---|
| `paths…` | | Files or directories to scan. |
| `--staged` | | Scan staged files from the git index. Use in a pre-commit hook. Covers the whole repository, even when run from a subdirectory. |
| `--all` | | Scan every git-tracked file. Use in CI. Covers the whole repository, even when run from a subdirectory. |
| `--fingerprint VALUE` | | Print the `sha256:` allowlist line(s) for a synthetic value, then exit. |
| `--allowlist FILE` | `.pii-allowlist` | Where to read reviewed exceptions from. A missing file is fine. With `--staged` or `--all` the default is the one at the top of the repository; with paths, the one in the current directory. |
| `--fail-on KINDS` | `aadhaar,pan,mobile` | Comma-separated kinds that block. Add `ifsc` to block IFSC codes too. |
| `--max-bytes N` | `10485760` (10 MB) | Per-file scan limit. Larger files are scanned up to the limit, with a warning. Only that much is read, so a huge file doesn't use more memory. |
| `--format text\|json` | `text` | Human-readable or JSON output. |
| `--show-rejected` | off | Also list candidates that failed validation (text format). |

`--staged`, `--all`, `--fingerprint` and paths are alternatives: use one per run.

| Exit code | Meaning |
|---|---|
| `0` | Nothing confirmed. Safe to commit or ship. |
| `1` | Confirmed PII found. The commit or build should stop. |
| `2` | The scan couldn't run: bad arguments, nothing to scan, git failed (for example `--staged` outside a repo) or `.pii-allowlist` has a malformed line. |

`2` is non-zero too, so a broken setup blocks the commit rather than letting it through. CI can tell it apart from `1` (PII found).

In text mode, findings go to stdout and the summary and help text go to stderr.

### Reason codes

| Reason | Blocks? | Meaning |
|---|---|---|
| `verhoeff-ok` | yes | 12 digits that pass the Aadhaar checksum. |
| `verhoeff-fail` | no | Aadhaar-shaped, but the checksum fails. |
| `pan-structure-ok` | yes | PAN shape with a valid holder type and a non-zero serial. |
| `pan-holder-type-invalid` | no | 4th letter isn't a real holder type. |
| `pan-serial-zero` | no | Serial number is `0000`. |
| `mobile-country-prefix` | yes | Has a `+91`, `0091` or `0` prefix. |
| `mobile-keyword-context` | yes | A phone word or CSV column header says it's a phone number. |
| `mobile-no-context` | no | A 10-digit number with nothing saying it's a phone. |
| `ifsc-structure-ok` | only with `--fail-on …,ifsc` | IFSC-shaped bank branch code. |

## Add it to your repo

Install the scanner from this repo (pinned to a release tag):

```bash
pip install "pii-core @ git+https://github.com/ridhimasharma02/pii-leak-prevention@v0.2.0"
```

Then pick where it runs. Use the commit hook **and** CI: the hook gives instant feedback, and CI catches anyone who skipped the hook.

![The same gate on every commit, every pull request and every build](docs/images/film-ci.jpg)

**Option A: the [pre-commit](https://pre-commit.com) framework.** In that repo's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ridhimasharma02/pii-leak-prevention
    rev: v0.2.0
    hooks:
      - id: pii-scan
```

**Option B: a plain git hook** (no framework):

```bash
cp ci/git-hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

The hook runs `pii-scan --staged`. In an emergency, `git commit --no-verify` skips it, but CI runs the same check, so that only delays the failure.

**Option C: CI.** Copy the matching file from [`ci/`](ci):

| CI system | File | What it runs |
|---|---|---|
| GitHub Actions | [`ci/github-actions-pii-gate.yml`](ci/github-actions-pii-gate.yml) → `.github/workflows/` | `pii-scan --all` on every pull request and push to `main` |
| Bitbucket Pipelines | [`ci/bitbucket-pipelines.yml`](ci/bitbucket-pipelines.yml) | `pii-scan .` on every pull request and on `main` |
| Jenkins | [`ci/Jenkinsfile.pii-gate`](ci/Jenkinsfile.pii-gate) | `pii-scan --all --format json`, archives `pii-scan.json`, prints the readable reason on failure |

This repo uses its own gate too. Every push runs the tests on Python 3.10 and 3.13, scans the repo with `pii-scan --all`, and runs the 8-case demo ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

![GitHub Actions run: tests, the repo's own PII gate and the live commit-gate demo all pass on Python 3.13 and 3.10](docs/images/ci-run.png)

## Test data that won't trip the gate

Tests and seed files often need values that *look* like PII. In order of preference:

**1. Use values built to fail validation.** `python -m pii_core.fixtures` prints them:

![Safe fixture values: Aadhaar with a wrong check digit, PAN with X as the 4th letter, mobile numbers starting with 5](docs/images/safe-fixtures.png)

- **Aadhaar:** 12 digits with the wrong Verhoeff check digit.
- **PAN:** the 4th letter is `X`, which isn't a holder type.
- **Mobile:** starts with `5`, which isn't an Indian mobile range.

They look right to a human and to most input forms, and the gate stays green without any exceptions. Use `-n 20` for more, or `--seed` for repeatable values.

**2. Mark a reviewed line with `pii-scan:allow`.** The marker sits next to the value, so reviewers see it in the diff:

```python
assert parse(value)  # pii-scan:allow synthetic, reviewed in PR
```

**3. Add an entry to `.pii-allowlist`.** Every entry should be reviewed like code:

```bash
pii-scan --fingerprint "<synthetic value>"
# prints: sha256:<64 hex chars>  # aadhaar XXXX XXXX 1234
```

```
# .pii-allowlist
sha256:<64 hex chars>        # one specific synthetic value
path:tests/fixtures/*.csv    # skip matching files entirely ('*' also matches '/')
```

Fingerprints are **unsalted** SHA-256. There are only about 10¹¹ valid Aadhaar numbers, so a fingerprint can be brute-forced back to the number. Only allowlist synthetic values, never real ones.

If your application code itself runs Verhoeff and rejects invalid numbers, the fixtures won't work for you. Use valid synthetic values from `pii_core.synthetic` and allowlist their fingerprints.

## If the gate finds real customer data

1. **Don't bypass it.** Remove the data from the file and use [safe fixtures](#test-data-that-wont-trip-the-gate) instead.
2. **If it was already committed or pushed**, deleting the file isn't enough. Purge it from history (for example with [`git filter-repo`](https://github.com/newren/git-filter-repo)), force-push, and ask everyone with a clone to re-clone. `pii-scan` stops new leaks; it doesn't clean history.
3. **Tell the security team**, so they can assess it as a possible personal data breach.

## Use it as a Python library

The scanner is a plain Python package (`pii_core`) with no dependencies, so other tools can use it directly:

```python
from pii_core import scan_bytes

with open("users.csv", "rb") as fh:
    result = scan_bytes(fh.read(), filename="users.csv")

if result is None:
    print("binary file, not scanned")
else:
    for f in result.confirmed():            # validated Aadhaar / PAN / mobile
        print(f.line, f.kind, f.redacted, f.reason)
```

`Finding.value` holds the raw value and is hidden from `repr()`. Log `f.redacted`, never `f.value`.

`f.to_dict()` returns the same masked fields as an entry in the JSON report (`kind`, `redacted`, `validated`, `reason`, `line`, `column`), so it is safe to log. It has no fingerprint. `f.fingerprint` is still there for matching `.pii-allowlist` entries, but treat it like `f.value`: it can be brute-forced back to the number, so never log or store it.

## Project layout

```
src/pii_core/          detection library (no dependencies)
  verhoeff.py          Aadhaar checksum
  detectors.py         candidates → validation → overlap resolution → masking
  cli.py               the `pii-scan` command: file sources, allowlist, report, exit code
  fixtures.py          safe test values that FAIL validation
  synthetic.py         realistic synthetic values (demo and tests only)
ci/                    git hook, GitHub Actions / Bitbucket Pipelines / Jenkins examples
demo/                  synthetic data generator, live commit-gate demo
docs/demo/             60-second narrated demo video and its poster frame
docs/images/           README screenshots
tests/                 Verhoeff properties, detectors, CLI (incl. a real git staged-commit test)
.github/workflows/     this repo's own CI: tests, self-scan, gate demo
.pre-commit-hooks.yaml lets other repos use this as a pre-commit hook
.pii-allowlist         reviewed exceptions (empty here)
CHANGELOG.md           what changed in each release
```

## Development

```bash
make venv    # once
make test    # 133 tests
make scan    # the repo's own source must pass its own gate
make demo-gate
```

CI runs the same steps on Python 3.10 and 3.13 for every push to `main` and every pull request.

## DPDP Act 2023 (engineering view, not legal advice)

| Obligation | What this provides |
|---|---|
| s.8(5): reasonable security safeguards to prevent a personal data breach | Stops real-looking personal data leaking through repos, test fixtures and seed files, and keeps scan reports masked. |

## What we learned

The most exciting moment was catching our own scanner leaking data, through the unsalted SHA-256 fingerprints in its JSON reports. A mobile number has only about 4 billion possible values, so a small C program recovered a synthetic one from its fingerprint in 52 seconds on a laptop. We removed fingerprints from the reports, and learned that the best test of a security claim is to attack it yourself.

## Known limits

- Text formats only (CSV, TSV, JSON, logs, code) in UTF-8, or UTF-16/UTF-32 with a byte-order mark. Binary files (xlsx, parquet, pdf, zip, images) are skipped.
- Files over 10 MB are only partly scanned (`--max-bytes`), and the report says so.
- PAN and mobile numbers have no checksum, so a made-up value with the right structure still blocks. Use the safe fixtures for test data.
- Names, addresses, emails, bank account and card numbers are out of scope; pair it with a general secret or PII scanner if you need those.
- `pii-scan --staged` checks what's being committed. It doesn't clean PII already in git history.

## Licence

[MIT](LICENSE)
