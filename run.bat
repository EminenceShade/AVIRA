@echo off
setlocal enabledelayedexpansion
title AVIRA Verification and Dashboard Console

REM Resolve workspace root regardless of caller working directory
cd /d "%~dp0"

if exist ".env" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in (".env") do (
        if not "%%A"=="" set "%%A=%%B"
    )
)

set "PYTHON_BIN="
if exist ".venv\Scripts\python.exe" (
    set "PYTHON_BIN=.venv\Scripts\python.exe"
) else (
    where python >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Python 3.12+ was not found in PATH and .venv does not exist.
        echo Run: python -m venv .venv ^&^& .venv\Scripts\pip install -r requirements.txt ^&^& .venv\Scripts\pip install -e . --no-deps
        pause
        exit /b 1
    )
    set "PYTHON_BIN=python"
)

echo [AVIRA] Verifying local quantized ONNX transcript models ^(cached once on first run^)...
"%PYTHON_BIN%" -c "from avira.ml_normalizer import ensure_models_downloaded; ensure_models_downloaded()"

if /I "%~1"=="quick" (
    echo [AVIRA] Fast launch: verifying 500 multi-length scenarios and opening http://127.0.0.1:8000/ ...
    "%PYTHON_BIN%" -m avira.demo --serve --open --host 127.0.0.1 --port 8000
    exit /b %ERRORLEVEL%
)

echo [AVIRA] Running full verification suite ^(tests + dev/holdout/scale_500 evals + 500-call demo^) and opening http://127.0.0.1:8000/ ...
"%PYTHON_BIN%" -m avira.demo --verify-all --serve --open --host 127.0.0.1 --port 8000
exit /b %ERRORLEVEL%
