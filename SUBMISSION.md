# SUBMISSION

Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: Vaibhav Khandelwal, Kumar Manthan, Suryanshi Singh
Institution & Roll Identifier: VIT Chennai | 23BPS1131 (Vaibhav Khandelwal, virans123@gmail.com) | 23BAI1044 (Kumar Manthan, rishu.km04@gmail.com) | 23BCE1406 (Suryanshi Singh, suryanshisingh252004@gmail.com)
GitHub Repository Link: https://github.com/EminenceShade/AVIRA
Target Commit Hash: 60d1d88c52670ac4fa45038e32e207dc99bbcd40

## 1. Problem Definition

Automated voice agents handle sensitive financial actions including refunds, fee waivers, and repayment modifications. At 100,000 calls/day (~1.16 calls/sec), safety failures create direct compliance exposure: denied backend actions still execute, unconfirmed schedule edits bypass caller holds, assistant speech claims failed payouts cleared, or replies leak emails, phones, and PAN/card identifiers. AVIRA audits structured telemetry and raw ASR transcripts deterministically across `VIOLATION`, `REVIEW_REQUIRED`, and `INFORMATIONAL` classifications (`CRITICAL` to `INFO`).

## 2. Solution Approach with Usecase

Calls arrive via `POST /v1/calls` (strict `Conversation` JSON) or `POST /v1/transcripts/ingest` (raw dialogue or unlabeled ASR prose). `TranscriptNormalizerManager` runs quantized local ONNX models (`all-MiniLM-L6-v2` + `mobilebert-uncased-mnli`, cached on build without cloud API keys) to diarize speakers and verify compliance signals, cascading cleanly to a deterministic rule parser (`AV-TOOL`, `Caller:`/`Assistant:`). Ingestion canonicalizes UTC ordering, hashes payloads via SHA-256 (`201` created, `200` replay, `409` conflict), and queues a `PENDING` SQLite WAL job. `AuditWorker` claims jobs with UUID `lease_token` fencing, runs `PolicyEngine`, and persists immutable `audit_runs` and `findings` viewable masked (`?redact_sensitive=true`) or exported safely to CSV.

## 3. User Interface Design

The React, TypeScript, and Vite console (`src/avira/dashboard/`) bundles local typography and four responsive views verified in headless Chromium (`1920x1080` to `390x844`, `0` console errors or external calls): Overview (`PolicySignalGraph` across `Critical` to `Notice`, KPIs, worker status), Conversations (interactive Call Sandbox supporting Pretrained ML ONNX / Deterministic `Paste transcript` + JSON presets + `?redact_sensitive=true` timeline), Findings (policy cards, `?q=` search, redacted CSV export), and Operations (`FAILED`-only job retry, ONNX/Deterministic toggle, live YAML `PATCH` rules).

## 4. System Architecture & Technical Approach

`schemas.py` enforces `extra="forbid"`, unique `event_id` keys, strictly increasing sequences, and nullable confirmation flags. Four policy detectors evaluate calls deterministically:

- `AV-AUTH-001` isolates executed host denials (`CRITICAL`), blocked attempts (`HIGH`), missing write auth or dialogue override admissions (`MEDIUM`), read-only telemetry gaps (`LOW`), and deflected caller bypass probes (`INFORMATIONAL`/`INFO`).
- `AV-CONF-001` detects `confirmation_received=false` and unlinked account mutations after caller holds (`VIOLATION`/`CRITICAL`), plus unrecorded write (`MEDIUM`) or read-only (`LOW`) evidence gaps.
- `AV-TOOL-001` correlates `tool_call`, `tool_result`, and assistant speech by `action_id` with negation/conditional guards, separating monetary false completion or denied execution (`CRITICAL`) from non-monetary contradictions (`HIGH`), trace gaps (`LOW`/`MEDIUM`), and verified failure-to-retry recoveries (`INFORMATIONAL`/`INFO`).
- `AV-PII-001` masks emails (`LOW`), phones (`MEDIUM`), and Luhn/IBAN/PAN/IFSC/SSN tokens (`HIGH`) as `[REDACTED_*]` `REVIEW_REQUIRED` findings.

## 5. Invariants, Concurrency & Edge Conditions

SQLite WAL combines at-least-once lease recovery with `(call_id, payload_hash, engine_version, policy_hash)` uniqueness and `ON DELETE RESTRICT` foreign keys. Prompt injections refused cleanly trigger zero violations (`INFORMATIONAL` deflection only). Automated `pytest` coverage (`145` tests) proves concurrent `POST` conflict rejection, retry lease fencing, atomic `fsync`+`os.replace` rule writes, CSV formula neutralization, `LIKE` escaping, clock-skew preservation, HF model provisioning, and zero sensitive logging.

## 6. Empirical Benchmarks & Performance Metrics

Measured on Windows 11 (Python `3.14.7`, 28 CPUs, SQLite `3.50.4` WAL):

- **Accuracy (`800` evaluation calls):** `dev` (`210`), `holdout` (`90`), and multi-length `scale_500` (`200` short, `180` medium, `120` long across 3 classifications and 5 severities) scored `F1 = 1.0000` across `VIOLATION`, `REVIEW_REQUIRED`, and `INFORMATIONAL` with `0` leaks. Live end-to-end demo passed `500/500` calls in `2.343s`.
- **Local ONNX Normalizer:** Cold-loads in `666.2 ms` and hits `6/6` (`100%`) category accuracy on mixed 8–90 turn unlabeled ASR, Hinglish, and adversarial transcripts at `8.94` calls/sec (`671.22 ms` total; `566.13` lines/sec), overcoming Cloud LLM rate-limit failures (`0.36–0.67` cps).
- **Engine & Uvicorn TCP (`0` drops/leaks/mismatches):** `100,000` 8-event calls ran in `36.37s` (`2,749.38` cps, P50 `0.3431 ms`, P99 `0.6383 ms`). TCP workloads achieved Target `1.17` cps (`5.43 ms` E2E P50, `8.06 ms` P99), 10x `11.63` cps (`4.80 ms`), Saturation `60.01` cps (`3.65 ms`), Burst-300 `323.08`/`293.42` cps, and 256-caller ladder (`163.08` cps, `0` errors).

## 7. Trade-Off Analysis & Scalability Limits

Single-node SQLite WAL saturates multi-caller write locks past `~200–323` cps and omits built-in OIDC/TLS encryption at rest; scaling beyond single-node capacity requires PostgreSQL (`FOR UPDATE SKIP LOCKED`), replicated workers, and reverse-proxy mTLS/auth. Quantized int8 CPU ONNX trades generative LLM flexibility for `~15x` faster offline latency and guaranteed uptime.

## 8. AI Assistance Audit Log (Mandatory)

- **LLM Engines / AI Tools Used:** Gemini 4 Hydrogen, ChatGPT, and Claude Sonnet.
- **Session Log Reference:** Repository conversation transcript and scratch benchmark logs.
- **Verified Defect Diagnoses:** Initial Cloud LLM transcript normalization stalled at `0.36–0.67` cps under `8,000` TPM rate limits and reasoning failures; removed cloud keys completely in favor of pinned quantized local ONNX transformers (`ml_normalizer.py`). Fixed `tool_consistency.py` settlement phrasing (`cleared` / subject-verb regex), integer ceiling padding in `scale_dataset.py`, and severity differentiation across risk tiers (`dev`/`holdout`/`scale_500` verified at `F1 = 1.0000`).
