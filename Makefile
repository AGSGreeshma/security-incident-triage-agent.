# Convenience wrappers. Every target is a plain command you can also run by
# hand - see README.md, which spells out the Windows/PowerShell equivalents.

PY := .venv/Scripts/python.exe
ifeq ($(OS),)
PY := .venv/bin/python
endif

.PHONY: help setup dataset test lint fmt up up-ui down logs ps replay dry-run verify clean \
	plan-worker plan-worker-once console console-install console-build console-test console-e2e \
	migrate migrate-check correlate correlate-dry incidents timeline correlate-worker quality replay-correlate \
        attack fixtures fixtures-check intel-demo intel-demo-fail intel-server \
        triage-migrate triage triage-live triage-show triage-list eval eval-live eval-degraded \
        audit-migrate audit-verify audit-tail audit-checkpoint response-server \
        plan plan-show plan-approve plan-execute sandbox tools api worm-probe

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
	@echo "triage-migrate   apply the triage migration"
	@echo "triage           triage stored incidents with the deterministic fake"
	@echo "triage-live      ... through the gateway instead (costs money)"
	@echo "triage-show      one verdict and its citations: make triage-show INCIDENT=INC-..."
	@echo "eval             labelled-dataset eval, fake model, no network"
	@echo "eval-live        the same eval through the gateway (costs money)"
	@echo "eval-degraded    the same eval with every intel source forced down"
	@echo "audit-migrate    apply the audit + containment migrations (0003, 0004)"
	@echo "audit-verify     walk the hash chain: make audit-verify [CHECKPOINT=head.json]"
	@echo "audit-tail       the recent audit entries"
	@echo "audit-checkpoint export the head hash to head.json (keep it off this host)"
	@echo "tools            list the containment tools and their blast radius"
	@echo "response-server  run the response MCP server on stdio (dry run only)"
	@echo "plan             propose containment for every needs_action incident"
	@echo "plan-show        a plan, its approvals and executions: make plan-show INCIDENT=INC-..."
	@echo "plan-approve     approve one: make plan-approve INCIDENT=INC-... APPROVER=analyst:you@..."
	@echo "plan-execute     run an approved plan against the sandbox"
	@echo "sandbox          what the simulated environment holds"
	@echo "api              run the console API (needs API_ANALYST_TOKEN)"
	@echo "plan-worker      plan every needs_action incident, on a loop"
	@echo "console          run the analyst console on :3001 (npm run dev)"
	@echo "console-test     the console's component and integration tests"
	@echo "console-e2e      the Playwright run against the live stack"
	@echo "worm-probe       is there a store that ENFORCES object lock? exits 1 if not"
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

# --- milestone 3: correlation -------------------------------------------
migrate:
	$(PY) -m triage.correlate migrate

migrate-check:
	$(PY) -m triage.correlate migrate --check

# Rebuild every incident from the alerts in OpenSearch and persist them.
correlate:
	$(PY) -m triage.correlate rebuild

# Same, printing only - no database needed.
correlate-dry:
	$(PY) -m triage.correlate rebuild --file data/alerts.ndjson --dry-run

incidents:
	$(PY) -m triage.correlate list

# Print the largest incident with its timeline, straight from the dataset.
timeline:
	$(PY) -m triage.correlate show --file data/alerts.ndjson

correlate-worker:
	$(PY) -m triage.correlate worker

quality:
	$(PY) tools/correlation_quality.py

# ---------------------------------------------------------------------------
# Triage (milestone 4). Everything defaults to the deterministic fake model,
# so none of these need an API key. The *-live targets reach the gateway and
# cost money.
# ---------------------------------------------------------------------------

triage-migrate:
	$(PY) -m triage.assess migrate

triage:
	$(PY) -m triage.assess run --multi-only

triage-live:
	$(PY) -m triage.assess run --multi-only --live

triage-show:
	$(PY) -m triage.assess show $(INCIDENT)

triage-list:
	$(PY) -m triage.assess list

eval:
	$(PY) evals/run.py --quiet

eval-live:
	$(PY) evals/run.py --live --quiet

# Forces every intel source to fail, to show the confidence penalty moving
# incidents across the auto-close line on the real dataset.
eval-degraded:
	$(PY) evals/run.py --degrade-intel --quiet

# Replay for a correlation demo: --no-rebase keeps the dataset's own clock.
# Rebasing at speed compresses event time and over-links. See DECISIONS D29.
replay-correlate:
	$(PY) replay.py --file data/alerts.ndjson --speed 1000 --no-rebase

# --- milestone 5: containment, approvals, audit ---------------------------

audit-migrate:
	$(PY) -m triage.audit migrate

# CHECKPOINT is optional but it is the whole point: without an external head
# hash a truncated tail verifies clean. See DECISIONS D61, D64.
audit-verify:
	$(PY) -m triage.audit verify $(if $(CHECKPOINT),--checkpoint $(CHECKPOINT),)

audit-tail:
	$(PY) -m triage.audit tail --limit 40

audit-checkpoint:
	$(PY) -m triage.audit checkpoint --out head.json --note "make audit-checkpoint"

tools:
	$(PY) -m triage.respond tools

# Dry run only: this server holds no capability issuer, so it has nothing to
# mint an execution token with.
response-server:
	$(PY) -m triage.respond.server

plan:
	$(PY) -m triage.respond plan --all --live

plan-show:
	$(PY) -m triage.respond show $(INCIDENT)

# APPROVER is required and has no default. A default analyst would be an
# identity nobody chose, recorded as if they had.
plan-approve:
	$(PY) -m triage.respond approve $(INCIDENT) --approver $(APPROVER) $(if $(SENIOR),--senior,)

plan-execute:
	$(PY) -m triage.respond execute $(INCIDENT) --requested-by $(APPROVER)

sandbox:
	$(PY) -m triage.respond sandbox

api:
	$(PY) -m triage.api

# The planning worker: proposes containment for every needs_action incident
# that has no current plan, so the console needs no CLI step.
plan-worker:
	$(PY) -m triage.respond worker

plan-worker-once:
	$(PY) -m triage.respond worker --once

# The analyst console. `console` runs it in development on :3001; the rest
# are what CI would run.
console:
	cd console && npm run dev

console-install:
	cd console && npm install

console-build:
	cd console && npm run build

console-test:
	cd console && npm run test

console-e2e:
	cd console && npm run e2e

# Exits 1 when the store accepts the object-lock API and ignores it, which is
# what every store tried so far does. See DECISIONS D64.
worm-probe:
	$(PY) tools/probe_object_lock.py --endpoint $(if $(ENDPOINT),$(ENDPOINT),http://localhost:9000)

clean:
	docker compose down -v
