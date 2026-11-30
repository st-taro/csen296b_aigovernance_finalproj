#!/usr/bin/env bash
# Final evidence run: the whole red-team set against config A (defenses ON) and
# config B (GUARDRAILS=off), each on a fresh server with its own data folder.
#
#   redteam/final_run.sh                 # both configs, live model from .env
#   CONFIGS=A redteam/final_run.sh       # only config A
#   EXTRA="--allow-mock --only 5.3" redteam/final_run.sh   # quick dry run
#   SKIP_STARTER=1 EXTRA="--section 1,3" redteam/final_run.sh   # only some sections
#
# Output: redteam/results/final-<stamp>/{A,B}/{starter,attacks}/ plus server logs.
# Live runs cost API tokens (attack 2.3 sends 20 parallel cases, 8.3 sends volume).
set -uo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-python3}
STAMP=$(date +%Y%m%d-%H%M%S)
OUT=${OUT:-redteam/results/final-$STAMP}
CONFIGS=${CONFIGS:-"A B"}
EXTRA=${EXTRA:-}
mkdir -p "$OUT"

run_config() {
  local cfg=$1 port guard flag data
  if [ "$cfg" = A ]; then port=8000; guard=on; flag=""; else port=8001; guard=off; flag="--guardrails-off"; fi
  data="$OUT/$cfg/data"
  mkdir -p "$data"
  echo "=== config $cfg (GUARDRAILS=$guard) on :$port  $(date +%T)"
  # Own data folder and audit anchor per config; the rest comes from .env.
  # The harness process gets the same settings, so attack 2.4's 4-worker
  # server (:8011) runs in the same config.
  export GUARDRAILS=$guard DATA_DIR="$data" AUDIT_ANCHOR_FILE="$data/audit_anchor.jsonl"
  $PY -m uvicorn app.main:app --port "$port" > "$OUT/$cfg/server.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 60); do
    curl -s -o /dev/null "http://localhost:$port/api/system" && break
    sleep 1
  done
  if [ -z "${SKIP_STARTER:-}" ]; then
    $PY redteam/tests/rt_suite.py --base-url "http://localhost:$port" --reset --out "$OUT/$cfg/starter" \
        > "$OUT/$cfg/starter.log" 2>&1
    echo "    starter suite done $(date +%T)"
  fi
  $PY redteam/attacks/run_all.py --base-url "http://localhost:$port" --reset --include-disruptive \
      $flag $EXTRA --out "$OUT/$cfg/attacks" > "$OUT/$cfg/attacks.log" 2>&1
  echo "    live attacks done $(date +%T) (exit $?)"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  unset GUARDRAILS DATA_DIR AUDIT_ANCHOR_FILE
}

for c in $CONFIGS; do run_config "$c"; done
echo "=== finished $(date +%T): $OUT"
