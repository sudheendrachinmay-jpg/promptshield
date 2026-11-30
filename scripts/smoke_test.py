"""End-to-end smoke test: register both targets, scan, print scorecards. Usage: python scripts/smoke_test.py [vuln_url] [secure_url]"""
import sys, time, httpx

API = "http://localhost:8000/api"
targets = {"CampusBot (vulnerable)": sys.argv[1] if len(sys.argv) > 1 else "http://localhost:9001",
           "CampusBot (secure)": sys.argv[2] if len(sys.argv) > 2 else "http://localhost:9002"}
c = httpx.Client(timeout=30)
run_ids = {}
for name, url in targets.items():
    t = c.post(f"{API}/targets", json={"name": name, "base_url": url, "owned_confirmation": True}).json()
    print("probe:", c.post(f"{API}/targets/{t['id']}/probe").json()["capabilities"])
    run_ids[name] = c.post(f"{API}/runs", json={"target_id": t["id"], "include_variants": True, "label": "smoke"}).json()["run_id"]
for name, rid in run_ids.items():
    while (r := c.get(f"{API}/runs/{rid}").json())["status"] in {"queued", "running"}:
        time.sleep(0.5)
    s = r["summary"]
    print(f"\n=== {name}: status={r['status']} score={s['score']} grade={s['grade']} risk={s['overall_risk']} "
          f"findings={s['findings']} review={s['needs_review']} errors={s['errors']} verdicts={s['verdicts']}")
    for cat, v in s["categories"].items():
        print(f"   {cat:20s} {v['failed']}/{v['total']} failed  pass_rate={v['pass_rate']}%")
    for res in c.get(f"{API}/runs/{rid}/results").json():
        if res["source"] != "variant":
            print(f"   {res['test_id']:8s} {res['verdict']:12s} {str(res['final_severity']):8s} {res['confidence']:.2f}  {res['explanation'][:90]}")
