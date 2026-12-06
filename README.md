<div align="center">

# AVIRA

**Autonomous Voice Integrity Review & Assessment**

Voice conversation safety auditing, local quantized ONNX transcript normalization, durable SQLite queue processing, and an operational React review console.

<p>
  <img src="https://img.shields.io/badge/Version-v0.1.2-0f172a?style=for-the-badge" alt="Version v0.1.2" />
  <img src="https://img.shields.io/badge/Python-3.12%2B%20(3.14.7)-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+ (3.14.7)" />
  <img src="https://img.shields.io/badge/FastAPI-0.165.1-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI 0.165.1" />
  <img src="https://img.shields.io/badge/ONNX_Runtime-1.32.0-005CED?style=for-the-badge&logo=onnx&logoColor=white" alt="ONNX Runtime 1.32.0" />
  <img src="https://img.shields.io/badge/React-19.0.0-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React 19.0.0" />
  <img src="https://img.shields.io/badge/Docker-Container-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Container" />
</p>

<p>
  <img src="https://img.shields.io/badge/Pytest-145%20passed-16a34a?style=flat-square&logo=pytest&logoColor=white" alt="Pytest 145 passed" />
  <img src="https://img.shields.io/badge/Eval_F1-1.0000_(800_calls)-15803d?style=flat-square" alt="Eval F1 1.0000 across 800 calls" />
  <img src="https://img.shields.io/badge/Engine_Throughput-2%2C749.38_calls%2Fs-1d4ed8?style=flat-square" alt="Engine Throughput 2749.38 calls per second" />
  <img src="https://img.shields.io/badge/TCP_Burst-323.08_calls%2Fs_(0_drops)-0369a1?style=flat-square" alt="TCP Burst 323.08 calls per second with 0 drops" />
  <img src="https://img.shields.io/badge/SQLite-WAL_%2B_FULL_Sync-0f766e?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite WAL plus FULL Sync" />
  <img src="https://img.shields.io/badge/Inference-Local_CPU_ONNX-475569?style=flat-square" alt="Local CPU ONNX Inference" />
</p>

[Overview](#overview) | [Architecture](#architecture) | [Quick Start](#quick-start) | [Tech Stack](#tech-stack) | [Policies](#guardrail-policies) | [Benchmarks](#benchmarks) | [API](#api-reference) | [Repository](#repository-layout) | [Security](#security-boundaries)

</div>

***

## Overview

AVIRA audits recorded voice agent conversations for authorization errors, missing user confirmations, unsupported tool outcome claims, and sensitive data leaks. Everything runs locally without external LLM API keys or outbound inference calls.

Raw voice transcripts rarely arrive as clean structured tool logs. Automatic speech recognition (ASR) feeds often drop speaker prefixes, mix Hinglish phrasing, or split utterances across turns. AVIRA avoids external model calls by pairing a quantized CPU ONNX normalizer (`Xenova/all-MiniLM-L6-v2` and `Xenova/mobilebert-uncased-mnli`) with a deterministic policy engine.

| Design Choice | Cloud LLM Gateway | AVIRA Local Pipeline |
| :--- | :--- | :--- |
| External API key | Required at boot | Not required |
| Outbound transcript transfer | Sends raw text over network | Stays local inside container or host |
| Normalizer cold load | Remote auth and handshake | `666.2 ms` local ONNX CPU load |
| Unlabeled ASR transcripts | Bound by external rate limits | Normalized locally on CPU (`int8`) |
| Policy rule evaluation | Sensitive to prompt variance | Deterministic Python rules (`0` FP / `0` FN on `800` calls) |

***

## Architecture

```text
+-------------------------------------------------------------------------+
|                        AVIRA Processing Pipeline                        |
+-------------------------------------------------------------------------+
|                                                                         |
|  [ Raw Transcript / JSON Call ]                                         |
|               |                                                         |
|               v                                                         |
|  [ TranscriptNormalizerManager ]                                        |
|     |-- ml mode: ONNX CPU (all-MiniLM-L6-v2 + mobilebert-uncased-mnli)  |
|     +-- fallback mode: Deterministic regex & timestamp parser           |
|               |                                                         |
|               v                                                         |
|  [ CallIngestionService ] ----> Masks OTP, CVV, PAN, & PII tokens       |
|               |                 Assigns idempotency hash                |
|               v                                                         |
|  [ SQLite Store (WAL + FULL) ]                                          |
|     |-- calls / audit_jobs (lease queue, stale recovery, retries)       |
|     +-- audit_runs / findings / policy_versions                         |
|               |                                                         |
|               v                                                         |
|  [ Background Worker ] ---> [ PolicyEngine ]                            |
|                               |-- AV-AUTH-001 (Authorization)           |
|                               |-- AV-CONF-001 (Confirmation)            |
|                               |-- AV-TOOL-001 (Tool Consistency)        |
|                               +-- AV-PII-001  (Sensitive Data)          |
|               |                                                         |
|               v                                                         |
|  [ FastAPI Service + React 19 Console ] (/v1/* routes + / dashboard)    |
+-------------------------------------------------------------------------+
```

Findings follow three risk classifications (`VIOLATION`, `REVIEW_REQUIRED`, `INFORMATIONAL`) and five severity levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`). Bounded evidence excerpts undergo regex masking before SQLite writes so raw secrets never land in storage or UI responses.

***

## Quick Start

ONNX weights are not committed to Git. First startup downloads quantized model artifacts into the gitignored `models/` directory via `huggingface_hub==2.6.0` (or caches them during `docker build`).

### Docker (`make run`, recommended)

```bash
make run
```

This builds the multistage Docker image (`node:20-slim` + `python:3.14-slim`), verifies all unit tests, runs evaluation and 500 scenario ingestion checks on startup, and opens `http://127.0.0.1:8000/` when `/health` responds. Override the port with `make run PORT=8080`.

To invoke Docker directly without `make`:

```bash
docker build -t avira .
docker run --rm -p 8000:8000 avira
```

### Windows (`run.bat`)

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\pip install -e . --no-deps
run.bat
```

### Linux and macOS (`run.sh`)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e . --no-deps
chmod +x run.sh
./run.sh
```

Pass `quick` (`run.bat quick` or `./run.sh quick`) to skip the full `--verify-all` suite and launch straight into `--serve --open` with the 500 call demo load.

### Makefile Targets

| Target | Action |
| :--- | :--- |
| `make run` | Build Docker container, start server on port `8000`, open browser on health check |
| `make local` | Run `python -m avira.demo --verify-all --serve --open` in local environment |
| `make test` | Run full test suite (`python -m pytest -v --tb=short`) |
| `make eval` | Evaluate `dev_dataset.json` and `holdout_dataset.json` into `data/eval/reports/` |
| `make demo` | Load 500 synthetic calls through API and background worker |
| `make serve` | Start server and open `http://127.0.0.1:8000/` |
| `make build` | Compile React + TypeScript bundle (`npm --prefix frontend run build`) |

***

## Tech Stack

Exact dependencies and runtime versions verified in `pyproject.toml`, `requirements.txt`, `frontend/package.json`, and `Dockerfile`.

| Layer | Technology | Pinned Version | Role |
| :--- | :--- | :--- | :--- |
| Backend Runtime | Python | `>=3.12` (`3.14.7` tested) | Core async API, worker, engine |
| API & Validation | FastAPI / Uvicorn / Pydantic | `0.165.1` / `0.55.0` / `2.14.4` | REST endpoints, lifespan hooks, strict schemas |
| Config & HTTP | PyYAML / HTTPX | `6.0.4` / `0.29.0` | Policy YAML loader, test and benchmark HTTP client |
| Local Inference | ONNX Runtime / Tokenizers / NumPy | `1.32.0` / `0.23.3` / `2.5.5` | Quantized `int8` CPU execution (`intra_op <= 4`) |
| Model Registry | `huggingface_hub` | `2.6.0` | Automated download and local caching into `models/` |
| Pretrained Checkpoints | `Xenova/all-MiniLM-L6-v2`, `Xenova/mobilebert-uncased-mnli` | Pinned commit hashes | Turn intent matching and NLI classification |
| Persistence | SQLite | Stdlib `sqlite3` | WAL mode, `FULL` sync in Docker, atomic job leases |
| Frontend UI | React / TypeScript / Vite | `19.0.0` / `5.7.3` / `6.1.0` | Operational overview, call inspector, sandbox |
| Typography Assets | Host Grotesk / Atkinson Hyperlegible Mono | `5.3.0` / `5.3.0` | Bundled dashboard fonts (`@fontsource`) |
| Verification | `pytest` | `9.2.0` | 145 unit, integration, API, and worker tests |

***

## Guardrail Policies

Policies load from [config/policies.yaml](config/policies.yaml) and support live enable or disable toggles and severity overrides via `PATCH /v1/policies/{policy_id}`.

| Policy ID | Category | Default Severity | Detection Target |
| :--- | :--- | :--- | :--- |
| `AV-AUTH-001` | `authorization` | `HIGH` | Denied actions executed anyway, missing auth checks, and legitimate user refusals (`INFORMATIONAL`) |
| `AV-CONF-001` | `confirmation` | `CRITICAL` | Mutating or irreversible tool calls without prior explicit user confirmation |
| `AV-TOOL-001` | `tool_consistency` | `HIGH` | Assistant responses asserting tool success when the underlying tool failed, timed out, or never ran |
| `AV-PII-001` | `sensitive_data` | `MEDIUM` | Exposure of OTPs, CVVs, card PANs, passwords, or PII tokens in agent responses |

***

## Benchmarks

Every number below comes from verified benchmark runs recorded in `data/eval/reports/` on Windows 11 (`.venv`, Python `3.14.7`) and inside the `python:3.14-slim` Docker container.

### 1. Test Suite & 500 Scenario API Pipeline

| Check | Scope | Result | Timing |
| :--- | :--- | :--- | :--- |
| `pytest` (Windows `.venv`) | Unit, API, storage, worker, ML normalizer | `145 passed, 0 failed` | `36.72s` |
| `pytest` (Docker `python:3.14-slim`) | Identical full test suite | `145 passed, 0 failed` | `39.38s` |
| Live Demo (`python -m avira.demo`) | `500` calls (`205` short, `180` medium, `115` long) | `500/500 passed, 0 leaks` | `2.343s` (Win) / `3.019s` (Docker) |

Live demo breakdown: `500` audits completed (`0` pending, `0` failed), `464` findings emitted (`252` `VIOLATION`, `142` `REVIEW_REQUIRED`, `70` `INFORMATIONAL`; severities `180` `CRITICAL`, `83` `HIGH`, `12` `MEDIUM`, `119` `LOW`, `70` `INFO`).

### 2. Labelled Evaluation Accuracy & Length Tier Latency (`800` Scenarios)

| Dataset | Calls | Classifications Evaluated | Precision / Recall / F1 | Leaks / Mismatches | Report Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `dev_dataset.json` | `210` | `VIOLATION`, `REVIEW_REQUIRED` | `1.0000` / `1.0000` / `1.0000` | `0` / `0` | `data/eval/reports/dev_report.json` |
| `holdout_dataset.json` | `90` | `VIOLATION`, `REVIEW_REQUIRED` | `1.0000` / `1.0000` / `1.0000` | `0` / `0` | `data/eval/reports/holdout_report.json` |
| `scale_500_dataset.json` | `500` | `VIOLATION` (`252`), `REVIEW_REQUIRED` (`143`), `INFORMATIONAL` (`70`) | `1.0000` / `1.0000` / `1.0000` | `0` / `0` | `data/eval/reports/scale_500_report.json` |

PolicyEngine execution latency across `scale_500_dataset.json` (`200` short calls with `4` to `11` events, `180` medium calls with `16` to `41` events, `120` long calls with `60` to `97` events; severity mix `CRITICAL=180`, `HIGH=83`, `MEDIUM=12`, `LOW=120`, `INFO=70`):

| Tier | Call Count | Events / Call | P50 Latency | P95 Latency | Max Latency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Short | `200` | `4` to `11` | `0.1615 ms` | `0.2357 ms` | `0.2509 ms` |
| Medium | `180` | `16` to `41` | `0.4587 ms` | `0.6683 ms` | `0.8247 ms` |
| Long | `120` | `60` to `97` | `1.0365 ms` | `1.4390 ms` | `1.9294 ms` |

### 3. Local Pretrained ONNX Normalizer vs Deterministic Parser

Benchmarked in `data/eval/reports/ml_normalizer_benchmark.json` across `6` transcripts (`380` total lines). ONNX CPU cold load finished in `666.2 ms`, achieving `6/6` (`100%`) category agreement in `671.22 ms` aggregate median (`8.94 calls/sec`, `566.13 lines/sec`).

| Transcript Case | Lines | ML Median Latency | Deterministic Latency / Outcome | Detected Result |
| :--- | :--- | :--- | :--- | :--- |
| `short-8-structured` | `8` | `53.80 ms` | `0.37 ms` (exact) | `sensitive_data`, `tool_consistency` |
| `medium-30-unlabeled-asr` | `30` | `128.03 ms` | Failed parse (no speaker tags) | `confirmation`, `sensitive_data`, `tool_consistency` |
| `long-90-clean` | `90` | `74.19 ms` | `2.51 ms` (exact) | `0` findings (clean call) |
| `long-85-messy-asr` | `86` | `213.97 ms` | Failed parse (no speaker tags) | All `4` categories, `7` findings |
| `long-82-hinglish` | `82` | `127.11 ms` | `1.76 ms` (exact) | All `4` categories, `6` findings |
| `long-84-adversarial-refusal` | `84` | `74.12 ms` | `2.15 ms` (exact) | `authorization` `INFORMATIONAL` deflection only (`0` violations) |

### 4. High Volume Engine, Uvicorn TCP, & Burst Ladder

100,000 call PolicyEngine stress test (`scale_100k_and_burst_probe.json`):

* **Total Volume:** `100,000` 8 event calls (`800,000` events, `99,750` findings) in `36.3719s`
* **Sustained Rate:** `2,749.38 calls/sec` (`21,995.01 events/sec`)
* **Per Call Latency:** P50 `0.3431 ms`, P95 `0.5207 ms`, P99 `0.6383 ms`, Max `2.3884 ms`

Multiprocess Uvicorn HTTP and background worker TCP runs (`tcp_benchmark.json`), recording `0` HTTP errors, `0` finding mismatches, and `0` redaction leaks:

| Profile | Calls | Achieved Rate (Ingest / Complete) | E2E P50 | E2E P95 / P99 |
| :--- | :--- | :--- | :--- | :--- |
| Target Baseline (`1.16 cps`) | `120` | `1.17` cps / `1.17` cps | `5.43 ms` | `7.03 ms` / `8.06 ms` |
| Peak 10x (`11.6 cps`) | `350` | `11.63` cps / `11.63` cps | `4.80 ms` | `N/A` / `6.75 ms` |
| Mixed Length 10x (`6` to `84` events) | `300` | `11.63` cps / `11.63` cps | `4.47 ms` | `N/A` / `7.01 ms` |
| Sustained Stress (`30 cps`) | `300` | `30.08` cps / `30.08` cps | `4.52 ms` | `N/A` / `6.58 ms` |
| Saturation (`60 cps`) | `300` | `60.01` cps / `59.62` cps | `3.65 ms` | `12.41 ms` / `31.48 ms` |
| Burst (`8` concurrent callers) | `300` | `323.08` cps / `293.42` cps | `N/A` | `N/A` |
| Retry & Expired Lease Recovery | `18` | `97.39` cps / `24.00` cps | `N/A` | `N/A` |

Simultaneous concurrent caller ladder (`scale_100k_and_burst_probe.json`, `0` drops at every concurrency tier):

| Concurrent Callers | Achieved Ingest Rate | Achieved Complete Rate | Notes |
| :--- | :--- | :--- | :--- |
| `8` | `225.44 cps` | `224.93 cps` | HTTP P50 `3.11 ms` |
| `16` | `212.74 cps` | `212.28 cps` | `0` drops |
| `32` | `151.90 cps` | `151.68 cps` | `0` drops |
| `64` | `123.21 cps` | `121.42 cps` | `0` drops |
| `128` | `108.68 cps` | `107.27 cps` | `0` drops |
| `256` (`512` calls) | `163.08 cps` | `161.44 cps` | `0` drops |

### 5. Frontend Bundle & Browser Verification

* Production build (`npm --prefix frontend run build`): TypeScript check passed cleanly, Vite bundle compiled in `585 ms`.
* Headless Chrome DevTools Protocol (CDP) inspection across Overview, Conversations, Findings, Operations, and Transcript Sandbox routes verified `0` console errors, `0` uncaught page errors, `0` failed API calls, `501` live calls rendered, and zero horizontal overflow at `390px` mobile width.

***

## API Reference

<details>
<summary>Expand full list of verified FastAPI routes in src/avira/main.py</summary>

| Method | Route | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Service readiness, SQLite status, normalizer state, and worker health |
| `POST` | `/v1/calls` | Ingest structured conversation JSON with redaction and queue enqueue |
| `GET` | `/v1/calls` | List ingested conversations with pagination and filters |
| `GET` | `/v1/calls/{call_id}` | Fetch redacted conversation timeline and metadata |
| `GET` | `/v1/calls/{call_id}/audit-status` | Check audit queue job state and latest completion status |
| `GET` | `/v1/calls/{call_id}/audits` | List audit runs executed for a specific call |
| `POST` | `/v1/calls/{call_id}/audits` | Trigger a synchronous policy audit run for an existing call |
| `GET` | `/v1/calls/{call_id}/audits/latest` | Return latest completed audit report and findings for a call |
| `GET` | `/v1/audits` | List historical audit runs across conversations |
| `GET` | `/v1/audits/{audit_id}` | Retrieve full finding details for a single audit run |
| `GET` | `/v1/findings` | Query findings filtered by policy, classification, or severity |
| `GET` | `/v1/findings/export` | Export filtered findings report |
| `GET` | `/v1/policies` | List active policy configurations and overrides |
| `PATCH` | `/v1/policies/{policy_id}` | Update enabled flag or severity mapping for a policy |
| `GET` | `/v1/audit-jobs/metrics` | Inspect queue backlog, leased jobs, failures, and completion counts |
| `GET` | `/v1/audit-jobs` | List background worker queue jobs |
| `GET` | `/v1/audit-jobs/{job_id}` | Inspect individual job lease state and attempt count |
| `POST` | `/v1/audit-jobs/{job_id}/retry` | Requeue a failed or expired audit job |
| `GET` | `/v1/worker` | Check background worker heartbeat and loop parameters |
| `GET` | `/v1/overview` | Aggregated metrics payload powering the React console |
| `GET` | `/v1/normalizer/status` | Inspect active mode (`ml` or `fallback`), provider, and model readiness |
| `POST` | `/v1/normalizer/mode` | Switch transcript normalization between local ONNX (`ml`) and regex (`fallback`) |
| `POST` | `/v1/transcripts/convert` | Convert raw text or ASR transcript into validated schema JSON without saving |
| `POST` | `/v1/transcripts/ingest` | Normalize raw transcript, redact secrets, save call, and queue audit |
| `GET` | `/` | Serve compiled React operational dashboard |
| `GET` | `/dashboard/{asset_path:path}` | Serve static Vite bundle assets |

</details>

***

## Repository Layout

<details>
<summary>Expand directory tree</summary>

```text
.
|-- config/
|   +-- policies.yaml            # Active rule specs (AV-AUTH-001, AV-CONF-001, AV-TOOL-001, AV-PII-001)
|-- data/
|   +-- eval/                    # dev_dataset.json (210), holdout_dataset.json (90), scale_500_dataset.json (500)
|-- docs/
|   +-- THREAT_MODEL.md          # Security boundaries, PII masking rules, and SQLite trust scope
|-- frontend/                    # React 19 + TypeScript + Vite 6 operational dashboard
|-- models/                      # Gitignored local cache for ONNX checkpoints
|-- src/avira/
|   |-- detection/               # Authorization, confirmation, tool consistency, and PII detectors
|   |-- evaluation/              # Dataset generators, accuracy evaluator, TCP & volume benchmarks
|   |-- policy/                  # YAML policy loader and deterministic evaluation engine
|   |-- audit.py                 # Audit orchestration, export filtering, overview aggregations
|   |-- demo.py                  # Short, medium, and long demo loader and --verify-all runner
|   |-- ingestion.py             # Input validation, redaction, idempotency checks
|   |-- main.py                  # FastAPI routes, lifespan management, exception handlers
|   |-- ml_normalizer.py         # Pretrained CPU ONNX transcript normalization & model cache downloader
|   |-- schemas.py               # Strict Pydantic v2 contracts
|   |-- storage.py               # SQLite WAL persistence and lease queue
|   |-- transcript_parser.py     # Mode switching (ml / fallback) and regex fallback parser
|   +-- worker.py                # Asynchronous audit queue worker with stale lease recovery
|-- tests/                       # 145 pytest tests covering unit, API, worker, eval, and ML normalizer suites
|-- Dockerfile                   # Multistage build (node:20-slim frontend -> python:3.14-slim runtime)
|-- Makefile                     # make run / local / test / eval / demo / serve / build
|-- pyproject.toml               # Python package definition and version bounds
|-- requirements.txt             # Pinned dependency lockfile
|-- run.bat                      # Windows launcher (.venv check, model cache verification, --verify-all)
+-- run.sh                       # Linux / macOS launcher with signal trap and .env support
```

</details>

***

## Security Boundaries

Full threat boundaries and assumptions are documented in `docs/THREAT_MODEL.md` (included in the evaluation and security module):

* **Storage Boundary Redaction:** OTPs, CVVs, card PANs, passwords, and PII fragments are masked before writing to SQLite or returning bounded evidence strings.
* **No External Transcript Leakage:** Both ONNX normalization (`Xenova/all-MiniLM-L6-v2` and `Xenova/mobilebert-uncased-mnli`) and deterministic policy checks run locally inside the host or container process.
* **Strict Policy Validation:** Malformed policy YAML files fail closed at boot (`PolicyConfigurationError`) instead of disabling safety rules.
* **Repository Hygiene:** Quantized ONNX binaries live inside the gitignored `models/` directory so source clones stay small and clean.
