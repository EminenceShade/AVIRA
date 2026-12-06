#!/usr/bin/env bash
set -euo pipefail

# Resolve project root regardless of caller working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

trap 'echo ""; echo "[AVIRA] Shutting down cleanly..."; kill 0 2>/dev/null || true' SIGINT SIGTERM

if [ -f ".env" ]; then
  set -a
  # shellcheck disable=SC1091
  source ".env"
  set +a
fi

if [ -x ".venv/bin/python" ]; then
  PYTHON_BIN=".venv/bin/python"
elif [ -x ".venv/Scripts/python.exe" ]; then
  PYTHON_BIN=".venv/Scripts/python.exe"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "[ERROR] Python 3.12+ was not found in PATH and .venv does not exist." >&2
  exit 1
fi

echo "[AVIRA] Verifying local quantized ONNX transcript models (cached once on first run)..."
"$PYTHON_BIN" -c "from avira.ml_normalizer import ensure_models_downloaded; ensure_models_downloaded()"

if [ "${1:-}" = "quick" ]; then
  echo "[AVIRA] Fast launch: verifying 500 multi-length scenarios and opening http://127.0.0.1:8000/ ..."
  "$PYTHON_BIN" -m avira.demo --serve --open --host 127.0.0.1 --port 8000
else
  echo "[AVIRA] Running full verification suite (tests + dev/holdout/scale_500 evals + 500-call demo) and opening http://127.0.0.1:8000/ ..."
  "$PYTHON_BIN" -m avira.demo --verify-all --serve --open --host 127.0.0.1 --port 8000
fi
