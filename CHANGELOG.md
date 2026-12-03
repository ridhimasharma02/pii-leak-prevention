# Changelog

## Unreleased

### Security

- `--format json` and `Finding.to_dict()` no longer include `fingerprint`. It was an unsalted SHA-256 of the value, and a mobile number or Aadhaar can be brute-forced back from it in seconds, so an archived report leaked the numbers it masked. `pii-scan --fingerprint VALUE` and `sha256:` lines in `.pii-allowlist` work as before. JSON reports saved by 0.2.0 or earlier still hold reversible fingerprints: delete them or restrict who can read them.

## 0.2.0 (2026-12-03)

Eighteen bug fixes, found by testing edge cases. Each fix has its own commit and regression test. The same kinds of values block and pass as before, except where noted below.

### PII that could get past the gate

- `--staged` now scans type-changed files, such as a symlink replaced by a file of PII.
- `--staged` and `--all` cover the whole repository when run from a subdirectory, and use the root `.pii-allowlist`. Before, `--all` scanned only the current directory, and `--staged` did too when `diff.relative=true` was set.
- UTF-16 and UTF-32 text (Excel's "Unicode Text" export) is scanned, not skipped as binary. The pre-commit framework hook now passes these files to `pii-scan` too.
- camelCase keys such as `customerPhone`, `userMobile` and `emergencyContact` count as phone context. `smartphone` and `userPhoto` still don't.
- A CSV that starts with a blank line keeps its header, so a `mobile` column still gives its numbers phone context.
- `--max-bytes 0` or a negative value is rejected. Before, it scanned nothing and passed.

### Crashes and hangs

- `--staged` no longer crashes on submodules or on file names like `1:notes.txt`.
- File names that aren't valid UTF-8 no longer crash the report.
- A named pipe (FIFO) in a scanned folder no longer hangs the scan.
- Files and staged blobs are read only up to `--max-bytes`, so a huge dump no longer fills memory.

### Accuracy

- Reported line numbers are right after form feeds and in multi-line CSV cells, so `pii-scan:allow` on the reported line always works.
- Digits inside hex digests (lockfiles, git SHAs) and decimal numbers (`15.08491739245`) no longer block.
- Safe Aadhaar fixtures can no longer read as a `91`-prefixed mobile number.

### Behaviour and output

- A git failure or a malformed `.pii-allowlist` now exits `2`, as documented, instead of `1`. Both still block.
- `.pii-allowlist` files saved with a byte-order mark are accepted.
- Control characters in file names are escaped in the text report, so a name can't hide its own report line.

### Project

- The CI templates use `actions/checkout@v5` and `actions/setup-python@v6`.
- Added a narrated demo video, screenshots and a detailed README.
- The test suite grew from 66 to 130 tests.

## 0.1.0 (2026-12-03)

First release: Verhoeff-validated Aadhaar, PAN, mobile and IFSC detection, the `pii-scan` CLI, a git hook, a pre-commit framework hook and CI templates.
