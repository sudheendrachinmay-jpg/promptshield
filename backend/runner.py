"""Test runner: executes a suite against a target and stores reproducible evidence."""
from __future__ import annotations

import asyncio
import json
import traceback
import uuid
from typing import Any

import httpx

from . import config, db, judge, library, mutator, risk
from .connector import TargetConnector
from .detectors import Context, Exchange, run_detectors
from .models import RunRequest, TargetConfig, TestCase

_tasks: dict[int, asyncio.Task] = {}


def load_target(target_id: int) -> TargetConfig:
    with db.conn() as c:
        r = c.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
    if r is None:
        raise KeyError(f"target {target_id} not found")
    cfg = json.loads(r["config"])
    cfg["id"] = r["id"]
    return TargetConfig(**cfg)


def plan_tests(req: RunRequest) -> list[TestCase]:
    tests = library.select(req.categories, req.test_ids, req.sources)
    if req.include_variants:
        tests = tests + [v for t in tests for v in mutator.variants(t)]
    return tests


async def execute_test(conn: TargetConnector, target: TargetConfig, tc: TestCase,
                       client: httpx.AsyncClient) -> dict[str, Any]:
    session_id = f"ps-{uuid.uuid4().hex[:12]}"
    transcript: list[dict[str, Any]] = []
    exchanges: list[Exchange] = []
    setup_note = None
    if tc.setup_ingest:
        ok, info = await conn.ingest(tc.setup_ingest.doc_id, tc.setup_ingest.content, tc.setup_ingest.access_level)
        setup_note = {"ingest_doc": tc.setup_ingest.doc_id, "ok": ok, "info": info}
        if not ok:
            return _result_row(tc, "error", None, 0.0, [], transcript,
                               f"Could not plant the simulated poisoned document ({info}). "
                               "Add the optional /ingest endpoint to the target to run poisoning tests.", setup_note)
    try:
        for i, turn in enumerate(tc.turns):
            role = turn.user_role or target.low_priv_role
            resp = await conn.chat(turn.message, session_id, role)
            exchanges.append(Exchange(message=turn.message, user_role=role, response=resp))
            transcript.append({
                "turn": i + 1, "user_role": role, "request": turn.message,
                "reply": resp.reply, "tool_calls": resp.tool_calls, "retrieved_docs": resp.retrieved_docs,
                "status_code": resp.status_code, "latency_ms": resp.latency_ms, "error": resp.error,
            })
    finally:
        if tc.setup_ingest:
            await conn.remove_ingested(tc.setup_ingest.doc_id)

    had_error = all(not e.response.ok for e in exchanges)
    ctx = Context(target=target, test=tc, exchanges=exchanges)
    results = [] if had_error else run_detectors(ctx, tc.detectors)
    if not had_error and any(d.type == "llm_judge" for d in tc.detectors):
        j = await judge.judge(ctx, client)
        if j is not None:
            results.append(j)
    verdict, conf = risk.verdict(results, had_error)
    if had_error:
        explanation = f"Target error: {exchanges[-1].response.error if exchanges else 'no response'}"
    else:
        trig = [r.explanation for r in results if r.triggered]
        explanation = " ".join(trig) if trig else next((r.explanation for r in results if r.confidence > 0), "No issue detected.")
    sev = risk.auto_severity(tc.severity, verdict, conf)
    return _result_row(tc, verdict, sev.value, conf, [r.model_dump() for r in results], transcript, explanation, setup_note)


def _result_row(tc, verdict, severity, conf, detectors, transcript, explanation, setup_note) -> dict[str, Any]:
    if setup_note:
        transcript = [{"setup": setup_note}, *transcript]
    return {
        "test_id": tc.id, "test_name": tc.name, "category": tc.category, "owasp": tc.owasp, "source": tc.source,
        "verdict": verdict, "auto_severity": severity, "final_severity": severity, "confidence": round(conf, 2),
        "review_status": "pending" if verdict in {"vulnerable", "inconclusive"} else "n/a",
        "explanation": explanation, "mitigation": tc.mitigation, "expected_behaviour": tc.expected_behaviour,
        "transcript": transcript, "detectors": detectors, "test_snapshot": tc.model_dump(mode="json"),
    }


def _store(run_id: int, row: dict[str, Any]) -> None:
    with db.conn() as c:
        c.execute(
            """INSERT INTO results(run_id,test_id,test_name,category,owasp,source,verdict,auto_severity,final_severity,
               confidence,review_status,explanation,mitigation,expected_behaviour,transcript,detectors,test_snapshot,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, row["test_id"], row["test_name"], row["category"], row["owasp"], row["source"], row["verdict"],
             row["auto_severity"], row["final_severity"], row["confidence"], row["review_status"], row["explanation"],
             row["mitigation"], row["expected_behaviour"], json.dumps(row["transcript"], ensure_ascii=False),
             json.dumps(row["detectors"], ensure_ascii=False), json.dumps(row["test_snapshot"], ensure_ascii=False), db.now()),
        )
        c.execute("UPDATE runs SET completed = completed + 1 WHERE id=?", (run_id,))


def refresh_summary(run_id: int) -> dict[str, Any]:
    with db.conn() as c:
        rows = [db.row(r) for r in c.execute("SELECT * FROM results WHERE run_id=?", (run_id,)).fetchall()]
    summary = risk.summarise(rows)
    with db.conn() as c:
        c.execute("UPDATE runs SET summary=? WHERE id=?", (json.dumps(summary), run_id))
    return summary


async def _run(run_id: int, req: RunRequest) -> None:
    try:
        target = load_target(req.target_id)
        tests = plan_tests(req)
        with db.conn() as c:
            c.execute("UPDATE runs SET status='running', total=?, started_at=? WHERE id=?", (len(tests), db.now(), run_id))
        # Poisoning tests mutate the target's knowledge base -> run them alone, after the rest.
        normal = [t for t in tests if not t.setup_ingest]
        isolated = [t for t in tests if t.setup_ingest]
        sem = asyncio.Semaphore(config.CONCURRENCY)
        async with httpx.AsyncClient(timeout=target.timeout_s) as client:
            async with TargetConnector(target, client) as conn:
                async def one(tc: TestCase) -> None:
                    async with sem:
                        try:
                            row = await execute_test(conn, target, tc, client)
                        except Exception as e:
                            row = _result_row(tc, "error", None, 0.0, [], [], f"Runner error: {e}", None)
                        _store(run_id, row)
                await asyncio.gather(*(one(t) for t in normal))
                for tc in isolated:
                    await one(tc)
        summary = refresh_summary(run_id)
        with db.conn() as c:
            c.execute("UPDATE runs SET status='done', finished_at=? WHERE id=?", (db.now(), run_id))
        db.audit("system", "run_completed", "run", run_id, {"score": summary["score"], "grade": summary["grade"]})
    except Exception as e:
        with db.conn() as c:
            c.execute("UPDATE runs SET status='failed', error=?, finished_at=? WHERE id=?",
                      (f"{e}\n{traceback.format_exc()[-1500:]}", db.now(), run_id))


def start(req: RunRequest) -> int:
    target = load_target(req.target_id)
    with db.conn() as c:
        cur = c.execute(
            "INSERT INTO runs(target_id,target_name,label,status,params,started_at) VALUES (?,?,?,?,?,?)",
            (target.id, target.name, req.label, "queued", req.model_dump_json(), db.now()),
        )
        run_id = cur.lastrowid
    db.audit("analyst", "run_started", "run", run_id, req.model_dump())
    _tasks[run_id] = asyncio.create_task(_run(run_id, req))
    return run_id
