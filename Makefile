PYTHON ?= python
HOST ?= 127.0.0.1
PORT ?= 8000

.PHONY: run local demo test eval serve build

# Primary single-command evaluator execution using Docker + host browser auto-open
run:
	docker build -t avira .
	@( \
	  url="http://127.0.0.1:$(PORT)/"; \
	  i=0; \
	  while [ $$i -lt 240 ]; do \
	    if python3 -c "import urllib.request; urllib.request.urlopen('$${url}health', timeout=1)" >/dev/null 2>&1 || curl -fsS "$${url}health" >/dev/null 2>&1; then \
	      if command -v cmd.exe >/dev/null 2>&1; then \
	        if [ -d /mnt/c ]; then (cd /mnt/c && cmd.exe /c start "" "$$url") >/dev/null 2>&1; \
	        else cmd.exe /c start "" "$$url" >/dev/null 2>&1; fi; \
	      elif command -v open >/dev/null 2>&1; then open "$$url" >/dev/null 2>&1; \
	      elif command -v xdg-open >/dev/null 2>&1 && { [ -n "$${DISPLAY:-}" ] || [ -n "$${WAYLAND_DISPLAY:-}" ]; }; then xdg-open "$$url" >/dev/null 2>&1; \
	      fi; \
	      break; \
	    fi; \
	    i=$$((i + 1)); \
	    sleep 1; \
	  done \
	) & \
	OPENER_PID=$$!; \
	trap "kill $$OPENER_PID 2>/dev/null || true" EXIT INT TERM; \
	docker run --rm -p $(PORT):8000 avira

# Local single-command execution without Docker
local:
	$(PYTHON) -m avira.demo --verify-all --serve --open --host $(HOST) --port $(PORT)

demo:
	$(PYTHON) -m avira.demo

test:
	$(PYTHON) -m pytest -v --tb=short

eval:
	$(PYTHON) -m avira.evaluation --dataset data/eval/dev_dataset.json --policies config/policies.yaml --json-out data/eval/reports/dev_report.json --csv-out data/eval/reports/dev_metrics.csv --mismatches-csv-out data/eval/reports/dev_mismatches.csv
	$(PYTHON) -m avira.evaluation --dataset data/eval/holdout_dataset.json --policies config/policies.yaml --json-out data/eval/reports/holdout_report.json --csv-out data/eval/reports/holdout_metrics.csv --mismatches-csv-out data/eval/reports/holdout_mismatches.csv

serve:
	$(PYTHON) -m avira.demo --serve --open --host $(HOST) --port $(PORT)

build:
	npm --prefix frontend run build
