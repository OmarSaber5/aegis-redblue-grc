#!/usr/bin/env bash
# Run every test suite, each service isolated in its own process (mirrors CI /
# docker isolation and avoids the shared `app` package-name collision).
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
export AEGIS_MODE=standalone
export AEGIS_FIXTURES="$ROOT/data/fixtures"
rc=0

echo "== shared contracts =="
PYTHONPATH="$ROOT/shared" python3 -m pytest -q tests/ || rc=1

for svc in grc blue red; do
  echo "== $svc =="
  ( cd "services/$svc" && PYTHONPATH=. python3 -m pytest -q tests/ ) || rc=1
done

echo
[ $rc -eq 0 ] && echo "ALL SUITES PASSED" || echo "SOME SUITES FAILED"
exit $rc
