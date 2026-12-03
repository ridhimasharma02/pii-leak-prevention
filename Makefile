PY ?= .venv/bin/python

.PHONY: venv test scan demo demo-gate demo-data clean

venv:
	python3 -m venv .venv
	.venv/bin/pip install -q -e '.[dev]'

test:
	$(PY) -m pytest -q

# Self-check: this repo's source must pass its own gate. demo/out/ holds the
# synthetic PII on purpose, so it isn't part of this check.
scan:
	$(PY) -m pii_core.cli src tests ci demo/generate_synthetic.py demo/gate_demo.sh --show-rejected

# Generate synthetic data and scan it.
#   customers.csv  real-shaped PII            -> blocked (exit 1)
#   invoices.csv   Aadhaar-shaped, bad checksum -> passes (exit 0)
demo: demo-data
	@echo; echo "== customers.csv: synthetic people with real-shaped PII, expect BLOCKED =="
	@$(PY) -m pii_core.cli demo/out/customers.csv > demo/out/customers.findings.txt; \
	  status=$$?; head -n 6 demo/out/customers.findings.txt; \
	  echo "  ... full list in demo/out/customers.findings.txt"; \
	  echo "exit code $$status (1 = blocked)"
	@echo; echo "== invoices.csv: Aadhaar-shaped invoice numbers that fail Verhoeff, expect PASS =="
	@$(PY) -m pii_core.cli demo/out/invoices.csv --show-rejected | head -n 4; \
	  $(PY) -m pii_core.cli demo/out/invoices.csv >/dev/null 2>&1; \
	  echo "exit code $$? (0 = clean)"

# Live commit-gate demo: a throwaway git repo with the hook installed tries to
# commit 8 files and checks each one is blocked or allowed as expected.
demo-gate:
	@PY=$(PY) ./demo/gate_demo.sh

demo-data:
	$(PY) demo/generate_synthetic.py

clean:
	rm -rf demo/out .pytest_cache
