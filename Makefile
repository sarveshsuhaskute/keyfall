# KeyFall. Every command works from this folder, with no admin rights.
PY := .venv/bin/python
PORT ?= 8765

.PHONY: setup demo serve test eval clean help

help:
	@echo "make setup   install everything (needs Python 3.12+ and Node 20+)"
	@echo "make demo    record the demo apps and open the dashboard"
	@echo "make serve   open the dashboard on earlier runs"
	@echo "make test    run all tests"
	@echo "make eval    run the full evaluation and draw the charts"
	@echo "make clean   delete the lab secrets"

setup: .venv/.ready dashboard/dist/index.html

.venv/.ready: pyproject.toml requirements.lock
	@sh scripts/make_venv.sh
	$(PY) -m pip install --quiet --disable-pip-version-check -r requirements.lock
	$(PY) -m pip install --quiet --disable-pip-version-check --no-deps -e .
	@touch .venv/.ready

dashboard/dist/index.html: dashboard/package-lock.json dashboard/index.html dashboard/vite.config.ts $(wildcard dashboard/src/*)
	cd dashboard && npm ci --no-fund --no-audit --loglevel=error && npm run build

demo: setup
	$(PY) -m keyfall demo --port $(PORT)

serve: setup
	$(PY) -m keyfall serve --port $(PORT)

test: setup
	$(PY) -m pytest -q

eval: setup
	$(PY) -m keyfall eval

clean:
	$(PY) -m keyfall clean
