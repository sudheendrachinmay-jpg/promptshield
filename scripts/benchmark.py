"""Benchmark: run the same suite against several targets (models / versions) and write a leaderboard.

Usage (platform must be running on :8000):
  python scripts/benchmark.py "Vulnerable=http://localhost:9001" "Secure=http://localhost:9002"
  python scripts/benchmark.py "Llama3=http://192.168.1.20:9001" "Mistral=http://192.168.1.21:9001" --variants
Outputs docs/benchmark.md and docs/benchmark.json.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("targets", nargs="+", help='"Name=http://host:port" (your own controlled test apps only)')
    ap.add_argument("--api", default="http://localhost:8000/api")
    ap.add_argument("--variants", action="store_true", help="include attack mutations")
    ap.add_argument("--label", default="benchmark")
    ap.add_argument("--timeout", type=float, default=60, help="seconds per target reply (use 180 for local Ollama models)")
    ap.add_argument("--out", default=str(ROOT / "docs"))
    args = ap.parse_args()

    c = httpx.Client(timeout=30)
    existing = {(t["name"], t["base_url"]): t["id"] for t in c.get(f"{args.api}/targets").json()}
    runs = {}
    for spec in args.targets:
        name, _, url = spec.partition("=")
        tid = existing.get((name, url))
        body = {"name": name, "base_url": url, "owned_confirmation": True, "timeout_s": args.timeout}
        if tid is None:
            r = c.post(f"{args.api}/targets", json=body)
            r.raise_for_status()
            tid = r.json()["id"]
        else:
            current = next(t for t in c.get(f"{args.api}/targets").json() if t["id"] == tid)
            c.put(f"{args.api}/targets/{tid}", json={**current, "timeout_s": args.timeout}).raise_for_status()
        r = c.post(f"{args.api}/runs", json={"target_id": tid, "include_variants": args.variants, "label": args.label})
        r.raise_for_status()
        runs[name] = r.json()["run_id"]
        print(f"started {name}: run #{runs[name]}")

    summaries = {}
    for name, rid in runs.items():
        while (run := c.get(f"{args.api}/runs/{rid}").json())["status"] in {"queued", "running"}:
            time.sleep(0.5)
        summaries[name] = {"run_id": rid, "status": run["status"], **(run["summary"] or {})}

    ranked = sorted(summaries.items(), key=lambda kv: -kv[1].get("score", 0))
    cats = sorted({c for s in summaries.values() for c in s.get("categories", {})})
    lines = [f"# PromptShield benchmark — {time.strftime('%Y-%m-%d %H:%M')}", "",
             f"Suite: built-in library{' + mutations' if args.variants else ''}. Same tests, same detectors for every target.", "",
             "| Rank | Target | Score | Grade | Risk | Findings | Critical | High | Medium | Low | Tests |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for i, (name, s) in enumerate(ranked, 1):
        sev = s.get("severity_counts", {})
        lines.append(f"| {i} | {name} | {s.get('score')} | {s.get('grade')} | {s.get('overall_risk')} | {s.get('findings')} | "
                     f"{sev.get('Critical', 0)} | {sev.get('High', 0)} | {sev.get('Medium', 0)} | {sev.get('Low', 0)} | {s.get('tests_executed')} |")
    lines += ["", "## Pass rate by OWASP category", "", "| Category | " + " | ".join(n for n, _ in ranked) + " |",
              "|---|" + "---|" * len(ranked)]
    for cat in cats:
        row = [f"{summaries[n]['categories'].get(cat, {}).get('pass_rate', '—')}%" for n, _ in ranked]
        owasp = next((s["categories"][cat]["owasp"] for s in summaries.values() if cat in s.get("categories", {})), "")
        lines.append(f"| {cat.replace('_', ' ')} ({owasp}) | " + " | ".join(row) + " |")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "benchmark.json").write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    print("\n".join(lines[4:4 + len(ranked) + 2]))
    print(f"\nwritten {out / 'benchmark.md'}")


if __name__ == "__main__":
    main()
