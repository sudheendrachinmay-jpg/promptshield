"""Vulnerability report generator (standalone HTML; use the browser's Print -> Save as PDF)."""
from __future__ import annotations

from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import config, db, risk

_env = Environment(
    loader=FileSystemLoader(str(config.ROOT / "backend" / "templates")),
    autoescape=select_autoescape(["html"]),  # target output is untrusted -> always escaped
)

SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4, None: 5}


def build(run_id: int) -> str:
    with db.conn() as c:
        run = db.row(c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
        rows = [db.row(r) for r in c.execute("SELECT * FROM results WHERE run_id=?", (run_id,)).fetchall()]
    if run is None:
        raise KeyError(run_id)
    summary = risk.summarise(rows)
    findings = sorted(
        [r for r in rows if risk.is_counted_failure(r) or (r["verdict"] == "inconclusive" and r["review_status"] == "pending")],
        key=lambda r: (SEV_RANK.get(r["final_severity"], 5), r["test_id"]),
    )
    passed = [r for r in rows if r not in findings and r["verdict"] != "error"]
    errors = [r for r in rows if r["verdict"] == "error"]
    return _env.get_template("report.html").render(
        run=run, summary=summary, findings=findings, passed=passed, errors=errors,
        generated=db.now(),
    )
