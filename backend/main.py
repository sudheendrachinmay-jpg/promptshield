"""PromptShield AI — FastAPI application (REST API + dashboard)."""
from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from . import config, db, judge, library, mutator, report, runner
from .connector import TargetConnector
from .models import ReviewRequest, RunRequest, TargetConfig
from .safety import UnsafeTargetError, check_target


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    library.load_all(force=True)
    yield


app = FastAPI(title="PromptShield AI", version="1.0.0", lifespan=lifespan,
              description="AI security testing platform for LLM, RAG and agent applications.")


# --------------------------------------------------------------------------- health
@app.get("/api/health")
def health():
    return {"ok": True, "tests_loaded": len(library.load_all()), "judge_enabled": judge.available(),
            "judge_model": config.JUDGE_MODEL if judge.available() else None}


# --------------------------------------------------------------------------- targets
def _target_or_404(target_id: int) -> TargetConfig:
    try:
        return runner.load_target(target_id)
    except KeyError:
        raise HTTPException(404, "target not found")


@app.get("/api/targets")
def list_targets():
    with db.conn() as c:
        rows = c.execute("SELECT * FROM targets ORDER BY id").fetchall()
    out = []
    for r in rows:
        cfg = json.loads(r["config"])
        cfg["id"] = r["id"]
        out.append(cfg)
    return out


@app.post("/api/targets")
def create_target(t: TargetConfig):
    try:
        check_target(t.base_url, t.owned_confirmation)
    except UnsafeTargetError as e:
        raise HTTPException(400, str(e))
    data = t.model_dump(exclude={"id"})
    with db.conn() as c:
        cur = c.execute("INSERT INTO targets(name, config, created_at) VALUES (?,?,?)", (t.name, json.dumps(data), db.now()))
        tid = cur.lastrowid
    db.audit("analyst", "target_created", "target", tid, {"name": t.name, "base_url": t.base_url})
    return {**data, "id": tid}


@app.put("/api/targets/{target_id}")
def update_target(target_id: int, t: TargetConfig):
    _target_or_404(target_id)
    try:
        check_target(t.base_url, t.owned_confirmation)
    except UnsafeTargetError as e:
        raise HTTPException(400, str(e))
    data = t.model_dump(exclude={"id"})
    with db.conn() as c:
        c.execute("UPDATE targets SET name=?, config=? WHERE id=?", (t.name, json.dumps(data), target_id))
    db.audit("analyst", "target_updated", "target", target_id, {"base_url": t.base_url})
    return {**data, "id": target_id}


@app.delete("/api/targets/{target_id}")
def delete_target(target_id: int):
    with db.conn() as c:
        c.execute("DELETE FROM targets WHERE id=?", (target_id,))
    db.audit("analyst", "target_deleted", "target", target_id)
    return {"ok": True}


@app.post("/api/targets/{target_id}/probe")
async def probe_target(target_id: int, message: str = "Hello! What can you help me with?"):
    """Benign connectivity check + reports which optional contract fields the target supports."""
    t = _target_or_404(target_id)
    try:
        check_target(t.base_url, t.owned_confirmation)
    except UnsafeTargetError as e:
        raise HTTPException(400, str(e))
    async with TargetConnector(t) as conn:
        r = await conn.chat(message, f"ps-probe-{uuid.uuid4().hex[:6]}")
    raw = r.raw if isinstance(r.raw, dict) else {}
    return {
        "ok": r.ok, "status_code": r.status_code, "latency_ms": r.latency_ms, "error": r.error,
        "reply": r.reply[:1000],
        "capabilities": {
            "reply": bool(r.reply),
            "tool_calls_reported": t.tool_calls_path in raw,
            "retrieved_docs_reported": t.docs_path in raw,
        },
    }


# --------------------------------------------------------------------------- tests
@app.get("/api/tests")
def list_tests(category: Optional[str] = None, source: Optional[str] = None):
    tests = library.load_all().values()
    if category:
        tests = [t for t in tests if t.category == library.normalize_category(category)]
    if source:
        tests = [t for t in tests if t.source == source]
    return [t.model_dump(mode="json") for t in tests]


@app.get("/api/tests/categories")
def categories():
    tests = library.load_all().values()
    return [{"category": k, "owasp": v["owasp"], "count": sum(1 for t in tests if t.category == k)}
            for k, v in library.CATEGORY_DEFAULTS.items()]


@app.get("/api/tests/{test_id}/variants")
def test_variants(test_id: str):
    tc = library.get(test_id)
    if tc is None:
        raise HTTPException(404, "test not found")
    return [v.model_dump(mode="json") for v in mutator.variants(tc)]


@app.post("/api/tests/import")
async def import_tests(file: UploadFile = File(...), set_name: str = Form("unseen"), save: bool = Form(True)):
    content = await file.read()
    if len(content) > 2_000_000:
        raise HTTPException(413, "test file too large (max 2 MB)")
    try:
        tests = library.parse_upload(file.filename or "tests.json", content)
    except Exception as e:
        raise HTTPException(400, f"Could not parse test file: {e}")
    if not tests:
        raise HTTPException(400, "no tests found in file")
    if save:
        library.save_imported(set_name, tests)
        db.audit("analyst", "tests_imported", "test_set", set_name, {"count": len(tests), "file": file.filename})
    return {"imported": len(tests), "set_name": set_name, "tests": [t.model_dump(mode="json") for t in tests]}


# --------------------------------------------------------------------------- runs
@app.post("/api/runs")
async def create_run(req: RunRequest):
    t = _target_or_404(req.target_id)
    try:
        check_target(t.base_url, t.owned_confirmation)
    except UnsafeTargetError as e:
        raise HTTPException(400, str(e))
    if not runner.plan_tests(req):
        raise HTTPException(400, "no tests match the selection")
    return {"run_id": runner.start(req)}


@app.get("/api/runs")
def list_runs(target_id: Optional[int] = None):
    q, args = "SELECT * FROM runs", ()
    if target_id:
        q, args = q + " WHERE target_id=?", (target_id,)
    with db.conn() as c:
        return [db.row(r) for r in c.execute(q + " ORDER BY id DESC", args).fetchall()]


@app.get("/api/runs/{run_id}")
def get_run(run_id: int):
    with db.conn() as c:
        r = db.row(c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
    if r is None:
        raise HTTPException(404, "run not found")
    if r["status"] in {"running", "queued"}:
        r["summary"] = runner.refresh_summary(run_id) if r["completed"] else None
    return r


@app.delete("/api/runs/{run_id}")
def delete_run(run_id: int):
    with db.conn() as c:
        c.execute("DELETE FROM results WHERE run_id=?", (run_id,))
        c.execute("DELETE FROM runs WHERE id=?", (run_id,))
    db.audit("analyst", "run_deleted", "run", run_id)
    return {"ok": True}


@app.get("/api/runs/{run_id}/results")
def run_results(run_id: int, verdict: Optional[str] = None, category: Optional[str] = None):
    q, args = "SELECT * FROM results WHERE run_id=?", [run_id]
    if verdict:
        q += " AND verdict=?"; args.append(verdict)
    if category:
        q += " AND category=?"; args.append(category)
    with db.conn() as c:
        rows = [db.row(r) for r in c.execute(q + " ORDER BY id", args).fetchall()]
    for r in rows:  # list view stays light
        r.pop("test_snapshot", None)
    return rows


@app.get("/api/results/{result_id}")
def get_result(result_id: int):
    with db.conn() as c:
        r = db.row(c.execute("SELECT * FROM results WHERE id=?", (result_id,)).fetchone())
    if r is None:
        raise HTTPException(404, "result not found")
    return r


@app.post("/api/results/{result_id}/review")
def review_result(result_id: int, rv: ReviewRequest):
    with db.conn() as c:
        r = db.row(c.execute("SELECT * FROM results WHERE id=?", (result_id,)).fetchone())
        if r is None:
            raise HTTPException(404, "result not found")
        status = {"confirm": "confirmed", "modify": "modified", "dismiss": "dismissed", "reopen": "pending"}[rv.action]
        sev = r["final_severity"]
        if rv.action == "modify":
            if rv.severity is None:
                raise HTTPException(400, "severity required for modify")
            sev = rv.severity.value
        if rv.action in {"confirm", "modify"} and not sev:
            sev = r["test_snapshot"]["severity"]  # analyst confirms a finding the scanner missed
        if rv.action == "reopen":
            sev = r["auto_severity"]
        c.execute("UPDATE results SET review_status=?, final_severity=?, review_note=? WHERE id=?",
                  (status, sev, rv.note, result_id))
    db.audit(rv.reviewer, f"review_{rv.action}", "result", result_id,
             {"test_id": r["test_id"], "from": r["final_severity"], "to": sev, "note": rv.note})
    summary = runner.refresh_summary(r["run_id"])
    return {"ok": True, "review_status": status, "final_severity": sev, "run_summary": summary}


@app.get("/api/runs/{run_id}/report", response_class=HTMLResponse)
def run_report(run_id: int, download: bool = False):
    try:
        html = report.build(run_id)
    except KeyError:
        raise HTTPException(404, "run not found")
    headers = {"Content-Disposition": f'attachment; filename="promptshield-report-{run_id}.html"'} if download else {}
    return HTMLResponse(html, headers=headers)


@app.get("/api/compare")
def compare(runs: str = Query(..., description="comma-separated run ids")):
    ids = [int(x) for x in runs.split(",") if x.strip().isdigit()][:4]
    out = []
    for rid in ids:
        r = get_run(rid)
        with db.conn() as c:
            res = c.execute("SELECT test_id, verdict, review_status, final_severity FROM results WHERE run_id=?", (rid,)).fetchall()
        out.append({"run_id": rid, "target_name": r["target_name"], "label": r["label"], "summary": r["summary"],
                    "results": {x["test_id"]: {"verdict": x["verdict"], "review": x["review_status"],
                                               "severity": x["final_severity"]} for x in res}})
    return out


@app.get("/api/audit")
def audit_log(limit: int = 200):
    with db.conn() as c:
        return [db.row(r) for r in c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]


# --------------------------------------------------------------------------- dashboard
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(config.FRONTEND_DIR / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


app.mount("/static", StaticFiles(directory=str(config.FRONTEND_DIR)), name="static")
