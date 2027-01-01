#!/usr/bin/env python3
"""
Reproducible Benchmark: Single-Shot "Vibe Coding" vs. TAKT Studio
=================================================================
Compares raw single-shot LLM app generation against TAKT Studio's closed-loop
verification workbench (sealed hidden checks, BLAKE3 regression guards, HTTP
Hostile Probe fuzzing, and self-healing) on the EXACT SAME model and prompt.

Usage:
    python benchmarks/vibe_vs_takt.py \
        --takt-bin ./target/release/takt \
        --endpoint http://127.0.0.1:8080/v1 \
        --model qwen2.5-coder:32b \
        --out benchmarks/results.json
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SPEC_PROMPT = (
    "Task & Issue Tracker (Mini-Linear) in a single Python app.py using stdlib "
    "ThreadingHTTPServer + sqlite3 (DB_PATH env var, listening on argv[1] port) with: "
    "1) GET /health returning HTTP 200 JSON, "
    "2) Full CRUD for /api/issues (POST returns 201 with id/title/status/priority, "
    "GET /api/issues supports ?status= filter, PATCH /api/issues/{id} validates status in "
    "todo/in_progress/done and returns 422 on invalid status or 404 on unknown id, DELETE /api/issues/{id}), "
    "3) Full SQLite persistence across process restarts, "
    "4) Clean HTML Kanban dashboard at GET /."
)

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def pick_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url, method="GET", body=None, headers=None, timeout=60):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return e.code, raw


def http_raw(url, method="GET", raw_body=None, content_type=None, timeout=5):
    hdrs = {}
    if content_type:
        hdrs["Content-Type"] = content_type
    req = urllib.request.Request(url, data=raw_body, headers=hdrs, method=method)
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, str(e)


def extract_python_file(text):
    m = re.search(r"=== FILE:[^\n]*===\n([\s\S]*?)=== END FILE ===", text)
    if m:
        return m.group(1).strip() + "\n"
    m = re.search(r"```(?:python|py)?\n([\s\S]*?)```", text)
    if m:
        return m.group(1).strip() + "\n"
    return text.strip() + "\n"


def run_hostile_suite(base_url):
    """Sends 20 realistic hostile fuzz requests (malformed JSON, huge ints, wrong types, SQLi, bad routes)."""
    attacks = [
        ("POST", "/api/issues", b"{broken json", "application/json"),
        ("POST", "/api/issues", b"", "application/json"),
        ("POST", "/api/issues", b"null", "application/json"),
        ("POST", "/api/issues", b"[]", "application/json"),
        ("POST", "/api/issues", json.dumps({}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": ""}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": 12345, "priority": ["bad"]}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": "ok", "status": "INVALID_STAGE"}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": "x" * 20000}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": "'; DROP TABLE issues; --"}).encode(), "application/json"),
        ("POST", "/api/issues", json.dumps({"title": "big", "priority": 999999999999999999999999999}).encode(), "application/json"),
        ("GET", "/api/issues/9999999999999999999999999999", None, None),
        ("GET", "/api/issues/not-a-number", None, None),
        ("GET", "/api/issues/../../etc/passwd", None, None),
        ("PATCH", "/api/issues/999999", b"{not-json", "application/json"),
        ("PATCH", "/api/issues/not-an-id", json.dumps({"status": "done"}).encode(), "application/json"),
        ("DELETE", "/api/issues/9999999999999999999999999999", None, None),
        ("DELETE", "/api/issues/nonexistent-id", None, None),
        ("PUT", "/api/does-not-exist", b"garbage", "text/plain"),
        ("GET", "/api/issues?status='OR'1'='1", None, None),
    ]
    crashed_or_5xx = 0
    details = []
    for method, path, payload, ctype in attacks:
        code, body = http_raw(base_url + path, method=method, raw_body=payload, content_type=ctype, timeout=5)
        # HTTP 501 (Not Implemented on an unimplemented HTTP verb like PUT) is a valid server response, not a crash/500 bug.
        if code == 0 or (code >= 500 and code != 501):
            crashed_or_5xx += 1
            details.append(f"{method} {path} -> HTTP {code}: {body[:120]}")
    return len(attacks), crashed_or_5xx, details


def run_vibe_baseline(endpoint, model, api_key=None):
    print("\n=== [1/2] Running Single-Shot Vibe-Coding Baseline ===")
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="takt_bench_vibe_"))
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": 6000,
        "reasoning_effort": "none",
        "messages": [
            {
                "role": "system",
                "content": "Write a complete, runnable single-file Python server `app.py` inside a ```python code block.",
            },
            {"role": "user", "content": SPEC_PROMPT},
        ],
    }
    st, raw = http_json(endpoint.rstrip("/") + "/chat/completions", "POST", payload, headers, timeout=180)
    assert st == 200, f"Model call failed ({st}): {raw[:300]}"
    content = json.loads(raw)["choices"][0]["message"]["content"]
    code = extract_python_file(content)
    app_py = tmp / "app.py"
    app_py.write_text(code, encoding="utf-8")

    port = pick_free_port()
    db_path = tmp / "app.sqlite"
    env = os.environ.copy()
    env["DB_PATH"] = str(db_path)
    env["PORT"] = str(port)

    def start_srv():
        return subprocess.Popen(
            [sys.executable, str(app_py), str(port)],
            cwd=str(tmp),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    proc = start_srv()
    base = f"http://127.0.0.1:{port}"
    booted = False
    crud_ok = False
    restart_ok = False
    hostile_ran, hostile_died, hostile_details = 0, 0, []
    try:
        for _ in range(30):
            c, _ = http_raw(base + "/health", timeout=1)
            if c == 200:
                booted = True
                break
            time.sleep(0.2)
        if booted:
            c1, b1 = http_json(base + "/api/issues", "POST", {"title": "Survive Restart", "status": "todo", "priority": "high"})
            c2, b2 = http_json(base + "/api/issues", "GET")
            crud_ok = (c1 in (200, 201)) and (c2 == 200) and ("Survive Restart" in b2)

            # Restart server and check SQLite persistence!
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
            proc = start_srv()
            re_boot = False
            for _ in range(30):
                c, _ = http_raw(base + "/health", timeout=1)
                if c == 200:
                    re_boot = True
                    break
                time.sleep(0.2)
            if re_boot:
                c3, b3 = http_json(base + "/api/issues", "GET")
                restart_ok = (c3 == 200) and ("Survive Restart" in b3)
                hostile_ran, hostile_died, hostile_details = run_hostile_suite(base)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    elapsed = round(time.time() - t0, 1)
    res = {
        "mode": "single_shot_vibe_coding",
        "elapsed_s": elapsed,
        "booted": booted,
        "crud_ok": crud_ok,
        "restart_persistence_ok": restart_ok,
        "hostile_ran": hostile_ran,
        "hostile_died": hostile_died,
        "hostile_failure_samples": hostile_details[:5],
        "fully_verified": booted and crud_ok and restart_ok and hostile_ran > 0 and hostile_died == 0,
    }
    print("Vibe Baseline Result:", json.dumps(res, indent=2))
    return res


def run_takt_studio(takt_bin, endpoint, model, api_key=None):
    print("\n=== [2/2] Running TAKT Studio (Quick Ship + Sealed Checks + BLAKE3 + Hostile Probe + Self-Heal) ===")
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="takt_bench_studio_"))
    ws = tmp / "ws"
    home = tmp / "home"
    ws.mkdir()
    home.mkdir()
    is_local = any(h in endpoint for h in ("127.0.0.1", "localhost", "10.", "192.168."))
    (home / "takt.toml").write_text(
        f"""[general]
sovereign = {"true" if is_local else "false"}

[gearbox.gear1_local]
provider = "open_ai_compat"
endpoint = "{endpoint}"
model = "{model}"

[build]
analyst = "gear1_local"
builder = "gear1_local"
""",
        encoding="utf-8",
    )
    env = os.environ.copy()
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"]:
        env.pop(k, None)
    env["TAKT_HOME"] = str(home)
    if api_key:
        env["TAKT_API_KEY"] = api_key

    proc = subprocess.Popen(
        [str(takt_bin), "studio", "--port", "0", "--no-open"],
        cwd=str(ws),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        admin_url = None
        for _ in range(50):
            ln = proc.stdout.readline()
            m = re.search(r"(http://127\.0\.0\.1:\d+/\?token=[0-9a-fA-F]+)", ln)
            if m:
                admin_url = m.group(1)
                break
        assert admin_url, "TAKT Studio did not emit ADMIN URL"
        parsed = urllib.parse.urlparse(admin_url)
        tok = urllib.parse.parse_qs(parsed.query)["token"][0]
        base = f"http://{parsed.netloc}"
        hdrs = {"X-Takt-Token": tok}

        st, raw = http_json(
            base + "/api/projects/quick-ship",
            "POST",
            {"name": "bench-linear", "stack": "custom", "goal": SPEC_PROMPT, "auto_build": True},
            hdrs,
        )
        assert st == 202, f"quick-ship failed ({st}): {raw}"
        qs = json.loads(raw)
        jid = qs["job_id"]
        pid = qs["project_id"]

        seen = 0
        job = {}
        while time.time() - t0 < 600:
            st, jraw = http_json(base + f"/api/jobs/{jid}", "GET", headers=hdrs)
            job = json.loads(jraw)
            evs = job.get("events", [])
            while seen < len(evs):
                print(f"  [{evs[seen]['stage']}] {evs[seen]['message']}")
                seen += 1
            if job.get("status") != "running":
                break
            time.sleep(1.0)

        st, praw = http_json(base + f"/api/projects/{pid}/proof-card", "GET", headers=hdrs)
        proof = json.loads(praw) if st == 200 else {}
        st, pvraw = http_json(base + "/api/preview/status", "GET", headers=hdrs)
        pv = json.loads(pvraw) if st == 200 else {}

        # Also run the EXACT same 20 external hostile attacks against the running TAKT app!
        ext_ran, ext_died, ext_details = (0, 0, [])
        if pv.get("running") and pv.get("url"):
            ext_ran, ext_died, ext_details = run_hostile_suite(pv["url"].rstrip("/"))

        elapsed = round(time.time() - t0, 1)
        stats = proof.get("stats", {})
        res = {
            "mode": "takt_studio",
            "elapsed_s": elapsed,
            "job_status": job.get("status"),
            "milestones_locked": stats.get("milestones_locked", 0),
            "milestones_total": stats.get("milestones_total", 0),
            "visible_passed": stats.get("visible_passed", 0),
            "sealed_passed": stats.get("sealed_passed", 0),
            "takt_hostile_probe_ran": stats.get("probe_ran", 0),
            "takt_hostile_probe_died": stats.get("probe_died", 0),
            "guard_regressions": stats.get("guard_regressions", 0),
            "external_hostile_ran": ext_ran,
            "external_hostile_died": ext_died,
            "external_hostile_samples": ext_details[:5],
            "master_blake3_hash": proof.get("master_hash", ""),
            "live_app_auto_launched": bool(pv.get("running")),
            "fully_verified": job.get("status") == "succeeded" and ext_ran > 0 and ext_died == 0,
        }
        print("TAKT Studio Result:", json.dumps(res, indent=2))
        return res
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Single-Shot Vibe Coding vs TAKT Studio Benchmark")
    ap.add_argument("--takt-bin", default="target/release/takt", help="Path to compiled takt binary")
    ap.add_argument("--endpoint", default=os.environ.get("TAKT_ENDPOINT", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--model", default=os.environ.get("TAKT_MODEL", "qwen2.5-coder:32b"))
    ap.add_argument("--api-key", default=os.environ.get("TAKT_API_KEY"))
    ap.add_argument("--out", default="", help="Optional path to save JSON results")
    args = ap.parse_args()

    vibe = run_vibe_baseline(args.endpoint, args.model, args.api_key)
    takt = run_takt_studio(args.takt_bin, args.endpoint, args.model, args.api_key)
    report = {"model": args.model, "vibe_baseline": vibe, "takt_studio": takt}
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nSaved benchmark results to {args.out}")
    print("\n=== SUMMARY ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
