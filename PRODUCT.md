# Product: AVIRA

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

React, TypeScript, and Vite frontend (`frontend/`, built into `src/avira/dashboard/`) paired with a Python FastAPI backend (`avira.main`) and SQLite WAL storage.

## Users

Safety engineers, compliance reviewers, and operations leads inspecting AI voice agent transcripts, rule violations, masked sensitive-data matches, and background audit execution.

## Purpose

AVIRA (`Autonomous Voice Integrity Review & Assessment`) accepts structured voice conversation traces at `POST /v1/calls`, checks every turn against YAML rules in `config/policies.yaml`, stores immutable audit runs and findings in SQLite, processes queued audits through a lease-fenced `AuditWorker`, and serves a four-view web console (`Overview`, `Conversations`, `Findings`, `Operations`).

## Core Capabilities

- Deterministic rule checking across four guardrails: `AV-AUTH-001` (permission boundary), `AV-CONF-001` (confirmation safeguard), `AV-TOOL-001` (outcome honesty), and `AV-PII-001` (privacy protection).
- Live REST support for sorting (`?sort_by=...`), rule tuning (`PATCH /v1/policies/{policy_id}`), keyword search (`?q=...`), formula-safe redacted CSV export (`/v1/findings/export`), interactive Call Sandbox ingestion, `FAILED`-only manual job retries, and `?redact_sensitive=true` transcript masking.
- Plain-English browser UI displaying masked dialogue (`[REDACTED_*]`) rather than raw internal identifiers.
- Self-contained frontend bundle shipping `Avira.svg`, `lavender-atmosphere.jpg`, `Host Grotesk`, and `Atkinson Hyperlegible Mono` offline with zero external CDN requests.

## Constraints

- Console detail views request `GET /v1/calls/{call_id}?redact_sensitive=true`.
- Manual job retries are rejected unless `status === "FAILED"`.
- Health states read directly from `/health`, `/v1/overview`, and `/v1/worker` without hardcoded fallbacks.
