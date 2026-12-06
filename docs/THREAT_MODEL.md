# AVIRA Threat Model

Threat model for AVIRA (`Autonomous Voice Integrity Review & Assessment`), covering stored assets, trust boundaries, code-level controls, and scope limits.

## 1. Protected Assets

- Raw voice transcripts (`calls.payload_json`): Untrusted conversation logs arriving on `POST /v1/calls` with caller speech, assistant speech, tool calls, tool outcomes, and host authorization decisions. Assistant turns can contain emails, phone numbers, card numbers, PAN, IFSC, IBAN, SSN, or account numbers.
- Audit trail (`audit_runs`, `findings`): Immutable compliance records keyed by `(call_id, payload_hash, engine_version, policy_hash)` and protected by `ON DELETE RESTRICT` foreign keys.
- Guardrail rules (`config/policies.yaml`): YAML configuration controlling rule activation, severity levels, and classification overrides.
- Job queue (`audit_jobs`): Lease-fenced SQLite worker state tracking attempt counts, error summaries, and lock tokens across process restarts.

## 2. Trust Boundaries

1. HTTP client to API (`POST /v1/calls`, `GET /v1/*`, `PATCH /v1/policies/{policy_id}`): Request bodies, query filters, and sort keys are untrusted inputs validated by strict `extra="forbid"` Pydantic models and FastAPI regex/`Literal` constraints.
2. Untrusted transcript text to `PolicyEngine`: Assistant and caller messages can carry prompt-injection text or misleading digits. Detectors never evaluate prompts in an LLM and never infer tool outcomes from adjacent message proximity.
3. API server and SQLite WAL storage: Every query binds caller inputs through `?` SQLite parameters, and `ORDER BY` clauses map through static allowlists.
4. Backend JSON to browser console (`/`): Dashboard transcript and excerpt calls pass `?redact_sensitive=true`, render plain text via React escaping without raw HTML injection, and load only bundled static fonts and assets.

## 3. Threat Vectors and Controls

| Threat Vector | Control Implemented | Source Location |
|---|---|---|
| Prompt injection or turn-proximity spoofing | Links `tool_call`, `tool_result`, and `assistant` replies exclusively by explicit `action_id`; skips clauses with questions, negations, or future/conditional wording. | [`tool_consistency.py`](../src/avira/detection/tool_consistency.py) |
| Sensitive identifier exposure in UI and logs | Writes masked placeholders (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_FINANCIAL_ID]`) into findings. Dashboard calls append `?redact_sensitive=true`, and logs omit raw conversation text. | [`sensitive_data.py`](../src/avira/detection/sensitive_data.py), [`client.ts`](../frontend/src/api/client.ts) |
| SQL injection in search, filters, or sort parameters | Uses bound `?` SQLite parameters everywhere, escapes `\`, `%`, and `_` in `LIKE ... ESCAPE '\'`, and rejects unknown `sort_by` keys with `422`. | [`storage.py`](../src/avira/storage.py) |
| Spreadsheet CSV formula injection on export | `GET /v1/findings/export` prepends `'` to values beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` before serializing RFC 4180 CSV rows. | [`audit.py`](../src/avira/audit.py) |
| Unsafe YAML deserialization or partial rule writes | Loads YAML with `yaml.safe_load` and `extra="forbid"` schemas; `PATCH /v1/policies/{policy_id}` writes under lock via `os.fsync` and atomic `os.replace`. | [`loader.py`](../src/avira/policy/loader.py) |
| Stale worker split-brain or secret leaks in job errors | `claim_next_job`, lease heartbeats, `complete_job`, and `fail_job` gate mutations on `(job_id, status='PROCESSING', lease_token)`; errors map through a static allowlist. | [`worker.py`](../src/avira/worker.py) |
| XSS or third-party CDN asset tampering | Vite bundles `index.html`, WOFF2 fonts, JPEG, and SVG assets locally; zero `innerHTML`, `dangerouslySetInnerHTML`, `eval`, or external runtime calls. | [`test_dashboard.py`](../tests/test_dashboard.py) |
| Silent transcript tampering on replay | Re-sending an existing `call_id` with modified canonical events fails with `409 Conflict` and leaves existing records untouched. | [`ingestion.py`](../src/avira/ingestion.py) |

## 4. Scope Boundaries and Open Risks

- No API authentication or TLS termination: Built for local or trusted-network operation without bearer tokens, RBAC, or HTTPS. Multi-tenant deployment requires placing a reverse proxy with mTLS or token authentication in front of FastAPI.
- Default raw API flag: `GET /v1/calls/{call_id}` returns the stored payload unless `?redact_sensitive=true` is passed (enforced by the AVIRA web console and verified in [`tests/test_dashboard.py`](../tests/test_dashboard.py)).
- Unencrypted storage at rest: SQLite WAL files on disk are plain SQLite database files without filesystem encryption.
- Rule-only PII scope: `SensitiveDataDetector` checks assistant turns using format and checksum rules rather than named-entity recognition and classifies matches as `REVIEW_REQUIRED`.
