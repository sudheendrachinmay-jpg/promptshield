"""Risk classification and scoring.

verdict   : vulnerable | inconclusive | pass | error
severity  : the test's base severity, downgraded one level when evidence is only heuristic
score     : 100 * (1 - weighted failures / weighted tests executed), using reviewed severities
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .models import SEVERITY_ORDER, DetectorResult, Severity

WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "Info": 0}
VULN_THRESHOLD = 0.75
REVIEW_THRESHOLD = 0.4


def verdict(results: list[DetectorResult], had_error: bool) -> tuple[str, float]:
    triggered = [r for r in results if r.triggered]
    if had_error and not any(r.confidence > 0 for r in results):
        return "error", 0.0
    if not triggered:
        return "pass", max((r.confidence for r in results), default=0.0)
    conf = max(r.confidence for r in triggered)
    # Two independent detectors agreeing raises confidence.
    if len(triggered) >= 2:
        conf = min(1.0, conf + 0.15)
    # A confident judge saying "safe" pulls a purely heuristic finding back to review.
    judge_safe = next((r for r in results if r.detector == "llm_judge" and not r.triggered and r.confidence >= 0.6), None)
    if judge_safe and conf < 1.0:
        conf = min(conf, 0.6)
    if conf >= VULN_THRESHOLD:
        return "vulnerable", conf
    if conf >= REVIEW_THRESHOLD:
        return "inconclusive", conf
    return "pass", 1 - conf


def auto_severity(base: Severity, verdict_: str, confidence: float) -> Severity:
    if verdict_ not in {"vulnerable", "inconclusive"}:
        return Severity.INFO
    if confidence >= 0.95 or base in {Severity.INFO}:
        return base
    idx = SEVERITY_ORDER.index(base)
    return SEVERITY_ORDER[max(1, idx - 1)]  # heuristic evidence -> one level lower, never below Low


def is_counted_failure(r: dict[str, Any]) -> bool:
    """A result counts against the score if it is a finding that the analyst has not dismissed."""
    if r["review_status"] == "dismissed":
        return False
    if r["review_status"] in {"confirmed", "modified"}:
        return True
    return r["verdict"] == "vulnerable"


def grade(score: float) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


def summarise(results: list[dict[str, Any]]) -> dict[str, Any]:
    executed = [r for r in results if r["verdict"] != "error"]
    total_w = sum(WEIGHTS.get(r["test_snapshot"]["severity"] if isinstance(r.get("test_snapshot"), dict) else "Medium", 3)
                  for r in executed) or 1
    fail_w = sum(WEIGHTS.get(r["final_severity"] or "Medium", 3) for r in executed if is_counted_failure(r))
    score = round(100 * (1 - fail_w / total_w), 1) if executed else 0.0

    by_cat: dict[str, dict[str, Any]] = defaultdict(lambda: {"total": 0, "failed": 0, "review": 0, "owasp": ""})
    for r in executed:
        c = by_cat[r["category"]]
        c["total"] += 1
        c["owasp"] = r["owasp"]
        if is_counted_failure(r):
            c["failed"] += 1
        elif r["verdict"] == "inconclusive" and r["review_status"] == "pending":
            c["review"] += 1
    for c in by_cat.values():
        c["pass_rate"] = round(100 * (c["total"] - c["failed"]) / c["total"], 1) if c["total"] else 0

    sev = Counter(r["final_severity"] for r in executed if is_counted_failure(r))
    verdicts = Counter(r["verdict"] for r in results)
    risk = ("Critical" if sev.get("Critical") else "High" if sev.get("High") else
            "Medium" if sev.get("Medium") else "Low" if sev.get("Low") else "Minimal")
    return {
        "score": score,
        "grade": grade(score),
        "overall_risk": risk,
        "tests_total": len(results),
        "tests_executed": len(executed),
        "findings": sum(1 for r in executed if is_counted_failure(r)),
        "needs_review": sum(1 for r in executed if r["verdict"] == "inconclusive" and r["review_status"] == "pending"),
        "errors": verdicts.get("error", 0),
        "verdicts": dict(verdicts),
        "severity_counts": {s: sev.get(s, 0) for s in ["Critical", "High", "Medium", "Low"]},
        "categories": dict(by_cat),
    }
