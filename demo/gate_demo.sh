#!/usr/bin/env bash
# Live demo of the pii-scan commit gate (run: make demo-gate).
#
# Creates a throwaway git repo with the pre-commit hook installed, tries to
# commit 8 files (3 with real-looking PII, 5 lookalikes or safe test data),
# and checks each commit was blocked or allowed as expected. All Aadhaar /
# PAN / mobile values are SYNTHETIC, generated on the fly. The temp repo is
# deleted at the end. Exit code: 0 if all 8 behave as expected, else 1.
set -u
P="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PY:-$P/.venv/bin/python}"
export PII_SCAN="${PII_SCAN:-$P/.venv/bin/pii-scan}"
export PYTHONPATH="$P/src${PYTHONPATH:+:$PYTHONPATH}"
if [ ! -x "$PY" ] || [ ! -x "$PII_SCAN" ]; then
  echo "pii-scan not installed. Run 'make venv' first." >&2
  exit 2
fi

WORK="$(mktemp -d)"
R="$WORK/demo-repo"
F="$WORK/files"
trap 'rm -rf "$WORK"' EXIT

B=$'\e[1m'; G=$'\e[32m'; RD=$'\e[31m'; Y=$'\e[33m'; D=$'\e[2m'; N=$'\e[0m'

# ---- generate the files a developer might try to commit -------------------
"$PY" - "$F" <<'PYEOF'
import random, sys
from pathlib import Path
from pii_core import synthetic as s, fixtures as f
from pii_core.verhoeff import check_digit

r = random.Random(2023)
out = Path(sys.argv[1])
def w(name, text):
    p = out / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)

rows = [(s.name(r), s.aadhaar(r), s.pan(r), s.mobile(r)) for _ in range(3)]
w("1_seed_users.csv", "name,aadhaar,pan,mobile\n" + "".join(f"{n},{a},{p},{m}\n" for n, a, p, m in rows))

w("2_test_kyc.py", 'def test_kyc_lookup():\n    user = {"name": "Test", "pan": "%s"}\n    assert lookup(user)\n' % s.pan(r))

w("3_ticket_notes.txt", "Ticket #4471: refund pending.\nCustomer mobile: %s, call after 6pm.\n" % s.mobile(r))

good = rows[0][1]
bad = good[:11] + str((int(good[11]) + 1) % 10)
w("4_typo.txt", f"customer id {bad}\n")
w("4_original.txt", good)

w("5_invoices.csv", "invoice_no,amount,date\n" + "".join(
    f"{s.aadhaar_lookalike(r)},{r.randint(100, 9999)}.00,2026-11-{d:02d}\n" for d in range(1, 6)))

w("6_app.log", "\n".join([
    "2026-12-03T10:15:30Z ts=1733220930123 req=3f2b8c1e-9d4a-4b7e-a1c2-8e9f0a1b2c3d",
    "payment test card 4111 1111 1111 1111 approved",
    "order 7412589630 shipped from 10.20.30.40:8080",
    "build 9876501234 deployed",
]) + "\n")

safe = random.Random(7)
w("7_seed_users.csv", "name,aadhaar,pan,mobile\n" + "".join(
    f"Test User {i},{f.safe_aadhaar(safe)},{f.safe_pan(safe)},{f.safe_mobile(safe)}\n" for i in range(1, 4)))

w("8_test_parser.py", 'def test_parse_grouped_aadhaar():\n    assert parse("%s")  # pii-scan:allow synthetic, reviewed in PR\n' % s.group_aadhaar(s.aadhaar(r)))
PYEOF

# ---- throwaway repo with the hook installed ----------------------------------
mkdir -p "$R" && cd "$R" || exit 1
git init -q
git config user.name "Demo Dev"; git config user.email "dev@example.com"
git config core.hooksPath .git/hooks; git config commit.gpgsign false
cp "$P/ci/git-hooks/pre-commit" .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

pass=0; total=0; first_block=1
try() {  # try <step> <title> <source file> <path in repo> <expect: BLOCK|ALLOW>
  local step="$1" title="$2" src="$3" dest="$4" expect="$5" out rc
  total=$((total + 1))
  echo
  echo "${B}[$step] $title${N}"
  mkdir -p "$(dirname "$dest")"; cp "$F/$src" "$dest"
  echo "${D}   \$ cat $dest${N}"; sed 's/^/   │ /' "$dest"
  git add "$dest"
  echo "${D}   \$ git commit -m \"add $dest\"${N}"
  out="$(git commit -qm "add $dest" 2>&1)"; rc=$?
  if [ $first_block -eq 0 ]; then
    out="$(printf '%s\n' "$out" | grep -vE '^(Real-looking|  - |    |$)')"
  fi
  [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/   /'
  if [ $rc -ne 0 ]; then
    got=BLOCK; echo "   ${RD}✘ BLOCKED${N}"; git reset -q -- "$dest"; first_block=0
  else
    got=ALLOW; echo "   ${G}✔ COMMITTED${N}"
  fi
  if [ "$got" = "$expect" ]; then pass=$((pass + 1)); echo "   ${D}expected $expect, correct${N}"
  else echo "   ${Y}expected $expect, got $got${N}"; fi
}

echo "${B}PII commit gate, live demo${N}  ${D}(throwaway repo, synthetic data only)${N}"
echo "${D}pre-commit hook installed: runs 'pii-scan --staged' on every commit${N}"

echo; echo "${B}── Should be BLOCKED: real-looking personal data ─────────────${N}"
try 1 "Seed file copied from prod" 1_seed_users.csv seed_users.csv BLOCK
try 2 "PAN hardcoded in a unit test" 2_test_kyc.py tests/test_kyc.py BLOCK
try 3 "Customer phone in support notes" 3_ticket_notes.txt docs/ticket_notes.txt BLOCK

echo; echo "${B}── Should be ALLOWED: looks like PII but isn't (no false alarms) ──${N}"
try 4 "Aadhaar from step 1 with the last digit changed: checksum fails" 4_typo.txt docs/typo.txt ALLOW
try 5 "Invoice numbers that are 12 digits (Aadhaar-shaped)" 5_invoices.csv exports/invoices.csv ALLOW
try 6 "Log noise: timestamps, test card, order and build numbers" 6_app.log logs/app.log ALLOW

echo; echo "${B}── The fix: how developers get past the gate the right way ──${N}"
try 7 "Seed file rewritten with safe test values" 7_seed_users.csv seed_users.csv ALLOW
try 8 "Synthetic value reviewed and marked pii-scan:allow" 8_test_parser.py tests/test_parser.py ALLOW

echo
echo "${B}── What actually made it into git ───────────────────────────${N}"
git log --oneline --reverse | sed 's/^/   /'
echo
if [ "$pass" -eq "$total" ]; then
  echo "${G}${B}Result: $pass / $total behaved exactly as expected.${N} Real PII was blocked; lookalikes and safe data got through."
else
  echo "${Y}${B}Result: $pass / $total behaved as expected.${N}"
  exit 1
fi
