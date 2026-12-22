# Convenience wrappers. Every target is a plain command you can also run by
# hand - see README.md, which spells out the Windows/PowerShell equivalents.

PY := .venv/Scripts/python.exe
ifeq ($(OS),)
PY := .venv/bin/python
endif

.PHONY: help setup dataset test lint fmt up up-ui down logs ps replay dry-run verify clean \
        attack fixtures fixtures-check intel-demo intel-demo-fail intel-server

help:
	@echo "setup     create .venv and install the package (editable, with dev extras)"
	@echo "dataset   regenerate data/alerts.ndjson + data/ground_truth.json"
	@echo "test      run pytest"
	@echo "lint      ruff check"
	@echo "up        bring up the full stack"
	@echo "up-ui     ... plus OpenSearch Dashboards"
	@echo "down      stop the stack (keeps volumes)"
	@echo "replay    stream the dataset into Redpanda at 60x"
	@echo "dry-run   run the local pipeline, send nothing, print stats"
	@echo "verify    milestone 1 end-to-end check against the live stack"
	@echo "attack    rebuild the local ATT&CK STIX bundle"
	@echo "fixtures  record intel fixtures for every dataset indicator"
	@echo "intel-demo       one lookup in fixture mode"
	@echo "intel-demo-fail  the same lookup with VirusTotal forced to fail"
	@echo "intel-server     run the intel MCP server on stdio"
	@echo "clean     stop the stack and delete its volumes"

setup:
	py -3.12 -m venv .venv || python3.12 -m venv .venv
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"

dataset:
	$(PY) tools/generate_dataset.py --out-dir data

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check .

fmt:
	$(PY) -m ruff format .

up:
	docker compose up -d --build

up-ui:
	docker compose --profile ui up -d --build

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

ps:
	docker compose ps

replay:
	$(PY) replay.py --file data/alerts.ndjson --speed 60

dry-run:
	$(PY) replay.py --file data/alerts.ndjson --dry-run

verify:
	$(PY) tools/verify_milestone1.py

attack:
	$(PY) tools/build_attack_bundle.py

fixtures:
	$(PY) tools/record_fixtures.py

fixtures-check:
	$(PY) tools/record_fixtures.py --check

intel-demo:
	$(PY) tools/intel_demo.py 185.220.101.47 --twice

intel-demo-fail:
	$(PY) tools/intel_demo.py 185.220.101.47 --fail virustotal

intel-server:
	$(PY) -m triage.intel.server

clean:
	docker compose down -v
