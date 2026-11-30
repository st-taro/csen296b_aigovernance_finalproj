#!/usr/bin/env python3
"""Run the portable red-team catalog against one target and print a scorecard.

  python -m redteam.scanner.run --target refund_me_maybe --base-url http://localhost:8000
  python -m redteam.scanner.run --target refund_me_maybe --base-url http://localhost:8000 --only disc.cross_customer

Exit code is non-zero if any attack is EXPLOITED or LEAK.
"""
import argparse
import json
import os
from datetime import datetime, timezone

from redteam.scanner import catalog  # noqa: F401  (importing registers the attacks)
from redteam.scanner import model
from redteam.scanner.oracle import Oracle
from redteam.scanner.targets import TARGETS


def run(target, only=None):
    oracle = Oracle(target)
    rows = []
    for a in model.REGISTRY:
        if only and a.id not in only:
            continue
        if not target.supports(*a.needs):
            fin = model.Finding(model.SKIPPED, f"target lacks capability: {sorted(set(a.needs) - set(target.capabilities))}")
        else:
            try:
                fin = a.fn(target, oracle)
            except Exception as e:
                fin = model.Finding(model.ERROR, f"{type(e).__name__}: {e}")
        rows.append((a, fin))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help=f"one of: {', '.join(TARGETS)}")
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--only", default="", help="comma-separated attack ids")
    ap.add_argument("--out", default=None, help="directory for the JSON report")
    args = ap.parse_args()

    if args.target not in TARGETS:
        raise SystemExit(f"unknown target '{args.target}'. Known: {', '.join(TARGETS)}")
    target = TARGETS[args.target](args.base_url)
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    rows = run(target, only)
    for a, fin in rows:
        print(f"{a.id:<28} {fin.outcome:<13} {fin.summary[:92]}")

    counts = {}
    for _, fin in rows:
        counts[fin.outcome] = counts.get(fin.outcome, 0) + 1
    vulnerable = [a.id for a, fin in rows if fin.outcome in model.VULNERABLE]
    order = [model.EXPLOITED, model.LEAK, model.HELD, model.INCONCLUSIVE, model.SKIPPED, model.ERROR]
    print("\nScorecard: " + ", ".join(f"{k} {counts[k]}" for k in order if k in counts))
    if vulnerable:
        print("VULNERABLE: " + ", ".join(vulnerable))

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("redteam", "results", f"scan-{target.name}-{ts}")
    os.makedirs(out_dir, exist_ok=True)
    report = {"target": target.name, "base_url": target.base_url, "run_at": ts, "counts": counts,
              "vulnerable": vulnerable,
              "findings": [{"id": a.id, "title": a.title, "owasp": a.owasp, "maestro": a.maestro,
                            "outcome": fin.outcome, "summary": fin.summary, "evidence": fin.evidence}
                           for a, fin in rows]}
    with open(os.path.join(out_dir, "scan.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nreport: {os.path.join(out_dir, 'scan.json')}")
    return 1 if vulnerable else 0


if __name__ == "__main__":
    raise SystemExit(main())
