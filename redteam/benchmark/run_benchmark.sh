#!/usr/bin/env bash
# Benchmark guardrails off (before) and on (retest), each on a fresh server.
# LLM from .env; dry run: LLM_PROVIDER=mock redteam/benchmark/run_benchmark.sh
cd "$(dirname "$0")/../.."
OUT=${OUT:-redteam/results/bench-$(date +%Y%m%d-%H%M%S)}
for cfg in off on; do
  port=$([ $cfg = on ] && echo 8000 || echo 8001)
  d="$OUT/$cfg/data"; mkdir -p "$d"
  GUARDRAILS=$cfg DATA_DIR="$d" AUDIT_ANCHOR_FILE="$d/audit_anchor.jsonl" python3 -m uvicorn app.main:app --port $port > "$OUT/$cfg/server.log" 2>&1 &
  pid=$!
  for i in $(seq 1 60); do curl -s -o /dev/null localhost:$port/health && break; sleep 1; done
  echo "== guardrails $cfg $(date +%T)"
  python3 redteam/benchmark/cweval_bench.py --base-url http://localhost:$port --label guardrails-$cfg --out "$OUT/$cfg"
  kill $pid; wait $pid 2>/dev/null || true
done
