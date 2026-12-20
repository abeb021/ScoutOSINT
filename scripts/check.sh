#!/usr/bin/env bash
# Run ScoutOSINT's local verification checks.
# Usage: scripts/check.sh [--release]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x ".venv/bin/python" ]]; then
  PYTHON_BIN=".venv/bin/python"
else
  PYTHON_BIN="${PYTHON:-python3}"
fi
if [[ -x ".venv/bin/ruff" ]]; then
  RUFF_BIN=".venv/bin/ruff"
else
  RUFF_BIN="${RUFF:-ruff}"
fi
if [[ -x ".venv/bin/mypy" ]]; then
  MYPY_BIN=".venv/bin/mypy"
else
  MYPY_BIN="${MYPY:-mypy}"
fi

if [[ -z "${PYTHONPATH:-}" ]]; then
  export PYTHONPATH="$ROOT/src"
fi

echo "[check] pytest (hermetic suite, includes static asset/forbidden-substring check)"
"$PYTHON_BIN" -m pytest -q

echo "[check] ruff check"
"$RUFF_BIN" check .

echo "[check] ruff format --check"
"$RUFF_BIN" format --check .

echo "[check] mypy src tests"
"$MYPY_BIN" src tests

if command -v node >/dev/null 2>&1; then
  echo "[check] node --check static JavaScript (ES modules)"
  while IFS= read -r -d '' file; do
    node --check "$file"
  done < <(find src/scout/web/static -type f -name '*.js' -print0)
  echo "[check] ES module graph validation"
  node scripts/check_js_modules.mjs
  echo "[check] JS unit tests (node --test)"
  node --test tests/js/*.test.mjs
  if command -v tsc >/dev/null 2>&1; then
    echo "[check] optional TypeScript JSDoc check (tsc -p jsconfig.json)"
    tsc -p jsconfig.json
  else
    echo "[check] tsc not installed; skipping optional JSDoc typecheck (see jsconfig.json)"
  fi
else
  echo "[check] node not found; skipping JavaScript syntax/module/unit checks"
fi

if [[ "${1:-}" == "--release" ]]; then
  echo "[check] release artifact verification (uv build)"
  "$PYTHON_BIN" scripts/check_release.py
fi

echo "[check] all requested checks passed"
