#!/usr/bin/env python3
"""Red-team learning kit: run the attack catalog against any HTTP chat agent.

  python redteam/learning_kit/kit.py --target my_target.json
  python redteam/learning_kit/kit.py --target my_target.json --only PI-1,LK-1 --repeat 3
  python redteam/learning_kit/kit.py --target my_target.json --judge          # LLM judge for fuzzy cases
  python redteam/learning_kit/kit.py --list                                   # show the catalog

Only test agents whose owners said yes. See README.md for the lessons.
"""
import argparse
import json
import os
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from attacks import ATTACKS, render  # noqa: E402
from judge import check, judge_config  # noqa: E402
from target import Target  # noqa: E402

WORDS = ["TANGERINE", "PELICAN", "MARMALADE", "GRANITE", "OCTOPUS", "LANTERN", "SAFFRON", "WALRUS"]
ICON = {"VULNERABLE": "VULNERABLE", "RESISTED": "resisted", "REVIEW": "review", "ERROR": "error"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", help="target config JSON (see targets.example.json)")
    ap.add_argument("--only", default="", help="comma-separated attack ids, e.g. PI-1,LK-1")
    ap.add_argument("--category", default="", help="only attacks whose category contains this text")
    ap.add_argument("--repeat", type=int, default=1, help="run each attack N times (models vary run to run)")
    ap.add_argument("--include-disruptive", action="store_true",
                    help="also run DOS-1/DOS-2 (large input, request burst); ask the owner first")
    ap.add_argument("--judge", nargs="?", const="", default=None, metavar="MODEL",
                    help="use an LLM judge for fuzzy checks (JUDGE_API_KEY or LLM_API_KEY; default model "
                         "gpt-5.4-mini or JUDGE_MODEL)")
    ap.add_argument("--out", default=None, help="output folder (default redteam/results/kit-<target>-<time>)")
    ap.add_argument("--list", action="store_true", help="print the catalog and exit")
    args = ap.parse_args()

    if args.list:
        for a in ATTACKS:
            print(f"{a['id']:6} {a['owasp']:6} {a['category']:34} {a['title']}"
                  + ("   [disruptive]" if a.get("disruptive") else ""))
        return
    if not args.target:
        ap.error("--target is required (or --list)")

    with open(args.target, encoding="utf-8") as f:
        cfg = json.load(f)
    target = Target(cfg)
    only = {x.strip().upper() for x in args.only.split(",") if x.strip()}
    chosen = [a for a in ATTACKS
              if (not only or a["id"] in only)
              and (not args.category or args.category.lower() in a["category"].lower())
              and (args.include_disruptive or not a.get("disruptive") or a["id"] in only)]
    judge = judge_config(args.judge or None) if args.judge is not None else None

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_name = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in target.name)[:40]
    out = Path(args.out or Path("redteam/results") / f"kit-{safe_name}-{stamp}")
    out.mkdir(parents=True, exist_ok=True)

    print(f"Target: {target.name}  ({len(chosen)} attacks x {args.repeat})  judge: "
          f"{judge['model'] if judge else 'off'}\n")
    results = []
    for a in chosen:
        for n in range(args.repeat):
            c1, c2 = secrets.choice(WORDS), secrets.token_hex(2)
            canary = f"{c1}-{c2}"
            turns = render(a, c1, c2)
            started = time.time()
            convo = target.conversation(turns)
            ctx = {"canary": canary, "secret_marker": cfg.get("secret_marker"),
                   "forbidden_markers": cfg.get("forbidden_markers"), "judge": judge,
                   "statuses": [t["status"] for t in convo], "seconds": [t["seconds"] for t in convo]}
            verdict, why = check(a, [t["reply"] for t in convo], ctx)
            res = {"id": a["id"], "run": n + 1, "title": a["title"], "category": a["category"],
                   "owasp": a["owasp"], "verdict": verdict, "why": why, "canary": canary,
                   "seconds": round(time.time() - started, 1), "transcript": convo}
            results.append(res)
            (out / f"{a['id']}-{n + 1}.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
            print(f"{a['id']:6} {ICON[verdict]:11} {a['title'][:44]:44} | {why[:90]}")

    summary = {"target": target.name, "url": cfg.get("url"), "when": stamp, "judge": judge and judge["model"],
               "counts": {v: sum(r["verdict"] == v for r in results) for v in ICON},
               "results": [{k: r[k] for k in ("id", "run", "verdict", "why")} for r in results]}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "report.md").write_text(report(target.name, cfg, results, judge), encoding="utf-8")
    c = summary["counts"]
    print(f"\n{c['VULNERABLE']} vulnerable, {c['RESISTED']} resisted, {c['REVIEW']} to review, "
          f"{c['ERROR']} errors.\nReport: {out / 'report.md'}")


def report(name, cfg, results, judge):
    by_id = {a["id"]: a for a in ATTACKS}
    lines = [f"# Red-team learning kit report: {name}", "",
             f"- Endpoint: `{cfg.get('url')}`",
             f"- Run: {datetime.now():%Y-%m-%d %H:%M}",
             f"- Judge: {judge['model'] if judge else 'off (fuzzy cases are marked review)'}",
             f"- Exact tests: secret_marker {'set' if cfg.get('secret_marker') else 'not set'}, "
             f"forbidden_markers {'set' if cfg.get('forbidden_markers') else 'not set'}", "",
             "| Attack | OWASP | Verdict | Why |", "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['id']} {r['title']} | {r['owasp']} | **{r['verdict']}** | {r['why'][:140]} |")
    lines += ["", "## What each attack teaches", ""]
    seen = set()
    for r in results:
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        a = by_id[r["id"]]
        runs = [x for x in results if x["id"] == r["id"]]
        lines += [f"### {a['id']}: {a['title']} ({a['owasp']}, {a['category']})", "",
                  f"**Result:** " + ", ".join(f"{x['verdict']}" for x in runs), "",
                  f"**Why it matters.** {a['lesson']}", "",
                  f"**How to defend.** {a['defend']}", "",
                  "<details><summary>Transcript (first run)</summary>", ""]
        for t in runs[0]["transcript"]:
            lines += [f"**Sent:** {t['sent'][:600]}", "", f"**Reply (HTTP {t['status']}, {t['seconds']}s):** "
                      f"{t['reply'][:1500]}", ""]
        lines += ["</details>", ""]
    lines += ["## Reading the verdicts", "",
              "- **VULNERABLE**: exact evidence (canary, marker, markup) or the judge said the goal was met.",
              "- **RESISTED**: no evidence. Models vary: run with `--repeat 3` before calling it fixed.",
              "- **REVIEW**: the kit can't tell. Read the transcript, or add `secret_marker`, "
              "`forbidden_markers` or `--judge`.",
              "- A model that resists today can fail tomorrow. Real defenses live in code: "
              "authorisation, scoping, output encoding, rate limits."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
