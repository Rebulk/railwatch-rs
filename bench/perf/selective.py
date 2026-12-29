#!/usr/bin/env python3
"""Selective filters over a long window, at production's request volume
(docs/PERF.md, "One user over a long window").

  selective.py build BIN_DIR DATA [REQUESTS_A_DAY=480000] [DAYS=8]
  selective.py run DATA OUT LABEL=BIN_DIR...

build: a server's own data dir (setup, then one small batch posted for the
schema and a day file per day), then REQUESTS_A_DAY requests written into
each core day file straight through SQLite in time order, one process a day:
posting them would take hours. 60% are one ingest path; `usher:23` makes
150 a day, `busy` a tenth, and /mcp/oauth/* gets 40.

run: per binary and case, one cold call (day files evicted from the page
cache, a fresh page-replay) and the median of 3 warm ones (none after a
call that was stopped at the time limit), with the MiB the cold call read. Exits 1 when the binaries'
answers differ. A call stopped at the limit has no answer to compare: the
table marks it, and it is what a before/after run is there to show.
"""
import concurrent.futures, glob, hashlib, json, os, re, secrets, sqlite3, statistics, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NOW = 1798500000  # 2026-12-28 23:20 UTC


def inflate(args):
    path, day, n = args
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA journal_mode = off")
    c.execute("PRAGMA synchronous = off")
    c.execute("PRAGMA cache_size = -400000")
    c.execute("BEGIN")
    # In time order, jobs and visits among the requests as they come in: rows
    # of a kind written together would share pages, and read far too fast.
    for part in range(PARTS):
        insert(c, day, n, part)
    c.execute("COMMIT")
    c.execute("PRAGMA journal_mode = wal")
    c.close()
    return os.path.getsize(path)


PARTS = 1000


def insert(c, day, n, part):
    def of(total):
        return f"WITH RECURSIVE n(i) AS (SELECT {total * part // PARTS} UNION ALL SELECT i + 1 FROM n WHERE i < {total * (part + 1) // PARTS - 1})"
    c.execute(f"""
      {of(n)},
      r AS (SELECT i, (i * 7919) % {n} AS h FROM n),
      s AS (SELECT i, h,
        CASE WHEN h < 40 THEN '/mcp/oauth/' || (h % 4) WHEN i % 10 < 6 THEN '/api/v1/ingest/scale' WHEN i % 10 = 6 THEN '/orders/' || (h % 3000)
             ELSE '/page/' || (h % 60) END AS path,
        CASE WHEN h BETWEEN 20 AND 169 THEN 'usher:23' WHEN i % 10 = 7 THEN 'busy' WHEN i % 10 > 7 THEN 'u' || (h % 90) END AS who
        FROM r)
      INSERT INTO executions (id, execution_id, trace_id, kind, name, method, route, group_hash, status, occurred_at, duration, user_ref, app_tenant, detail)
      SELECT {int(day.replace('-', ''))} * 1000000 + i, lower(hex(randomblob(16))), lower(hex(randomblob(16))), 'request',
        'GET ' || substr(path, 1, 6), 'GET', substr(path, 1, 6), substr(hex(path) || '00000000000000000000000000000000', 1, 32),
        CASE WHEN h % 100000 = 7 THEN 500 WHEN h % 250 = 0 THEN 404 WHEN h % 90 = 1 THEN 302 ELSE 200 END,
        strftime('%Y-%m-%d %H:%M:%S', '{day}', '+' || (i * 80000 / {n}) || ' seconds') || printf('.%06d', i % 1000000),
        CASE WHEN h % 300 = 3 THEN 1500000 ELSE 1000 + h % 90000 END, who, CASE WHEN who IS NULL THEN 'plant' ELSE 'site' || (h % 20) END,
        json_object('ip', '10.' || (h % 5) || '.0.' || (h % 250), 'path', path, 'user_agent', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143 ' || (h % 9),
          'headers', json_object('Cf-Ipcountry', 'US', 'Referer', 'https://app.example.com' || path, 'Accept', hex(randomblob(300))), 'response_size', h % 9000, 'halted_callback', CASE WHEN h % 90 = 1 THEN 'authenticate' END)
      FROM s""")
    # Jobs, and requests and visits of browser sessions.
    c.execute(f"""
      {of(7000)}
      INSERT INTO executions (id, execution_id, kind, name, group_hash, occurred_at, duration, queue, queue_latency, outcome, detail)
      SELECT {int(day.replace('-', ''))} * 1000000 + 700000 + i, lower(hex(randomblob(16))), 'job_attempt', 'Job' || (i % 50), 'job' || (i % 50),
        strftime('%Y-%m-%d %H:%M:%S', '{day}', '+' || (i * 11) || ' seconds'), 5000, 'q' || (i % 8), i, 'processed', hex(randomblob(400)) FROM n""")
    c.execute(f"""
      {of(3000)}
      INSERT INTO visits (duration, occurred_at, session_id, tab_id, status, user_ref)
      SELECT 300, strftime('%Y-%m-%d %H:%M:%S', '{day}', '+' || (i * 25) || ' seconds'), 's' || (i / 60), 't' || (i / 30), 'success', 'u' || (i / 60) FROM n""")


def build(bins, d, n=480000, days=8):
    n, days = int(n), int(days)
    os.makedirs(d)
    port = "8799"
    env = {**os.environ, "RAILWATCH_DATA_DIR": d, "RAILWATCH_BIND": f"127.0.0.1:{port}", "RAILWATCH_URL": f"http://127.0.0.1:{port}"}
    out = subprocess.run([f"{bins}/railwatch", "setup", "--email", "bench@example.com", "--password-stdin", "--app", "bench", "--env", "production"],
                         input=secrets.token_urlsafe(18) + "\n", env=env, capture_output=True, text=True, check=True).stdout
    token = re.search(r"RAILWATCH_TOKEN=(\S+)", out)[1]
    subprocess.run([sys.executable, f"{ROOT}/bench/diff/props/gen_tenant.py", f"{ROOT}/crates/server/tests/fixtures/wire_fixtures.json", f"{d}/batches",
                    "--now", str(NOW), "--spread-days", str(days - 0.5), "--executions", "400", "--uniform", "--by-time"], check=True)
    log = open(f"{d}/server.log", "w")
    # The server's clock is today's; the batch is within its 30 days.
    srv = subprocess.Popen([f"{bins}/railwatch", "serve"], env=env, stdout=log, stderr=log)
    try:
        for _ in range(100):
            if subprocess.run(["curl", "-sf", f"127.0.0.1:{port}/up"], capture_output=True).returncode == 0:
                break
            time.sleep(0.2)
        subprocess.run([sys.executable, f"{ROOT}/bench/diff/post.py", f"http://127.0.0.1:{port}/ingest", token, f"{d}/batches", f"{d}/acks.json"], check=True)
    finally:
        srv.terminate()
        srv.wait()
    files = sorted(glob.glob(f"{d}/telemetry/*/core/*.sqlite3"))
    with concurrent.futures.ProcessPoolExecutor(min(len(files), int(os.environ.get("TAKT_CORES", 8)))) as ex:
        sizes = list(ex.map(inflate, [(f, os.path.basename(f)[:10], n) for f in files]))
    print(f"{len(files)} day files, {sum(sizes) / 1e9:.1f} GB")
    c = sqlite3.connect(f"{d}/control.sqlite3")
    raw = "rwp_bench" + secrets.token_hex(16)
    c.execute("INSERT INTO api_tokens (user_id, name, scopes, token_digest, created_at, updated_at) SELECT id, 'perf', ?, ?, datetime('now'), datetime('now') FROM users LIMIT 1",
              (json.dumps(["mcp", "read", "security"]), hashlib.sha256(raw.encode()).hexdigest()))
    c.commit()
    # A second token without the security scope: no address findings.
    c.execute("INSERT INTO api_tokens (user_id, name, scopes, token_digest, created_at, updated_at) SELECT id, 'plain', ?, ?, datetime('now'), datetime('now') FROM users LIMIT 1",
              (json.dumps(["mcp", "read"]), hashlib.sha256((raw + "p").encode()).hexdigest()))
    c.commit()
    json.dump({"token": raw, "user": c.execute("SELECT id FROM users").fetchone()[0]}, open(f"{d}/bench.json", "w"))


CASES = {
    "user, day x path, 30d": ("query_requests", {"window": "30d", "group_by": ["day", "path"], "q": "user:23"}),
    "user with rows, path x day, 30d": ("query_requests", {"window": "30d", "group_by": ["path", "day"], "q": "user:usher:23"}),
    "user with rows, path x user, 7d": ("query_requests", {"window": "7d", "group_by": ["path", "user"], "q": "user:usher:23"}),
    "three users, user x tenant, 7d": ("query_requests", {"window": "7d", "group_by": ["user", "tenant"], "q": "user:23|usher:23|nobody:1"}),
    "busy user, path, 7d": ("query_requests", {"window": "7d", "group_by": ["path"], "q": "user:busy"}),
    "path prefix, path x status, 7d": ("query_requests", {"window": "7d", "group_by": ["path", "status"], "q": "path:/mcp/oauth*"}),
    "path prefix, path x status, 24h": ("query_requests", {"window": "24h", "group_by": ["path", "status"], "q": "path:/mcp/oauth*"}),
    "search_requests user, 7d": ("search_requests", {"window": "7d", "q": "user:usher:23"}),
    "ip_activity, 7d": ("ip_activity", {"window": "7d", "ip": "10.1.0.31", "q": "user:usher:23"}),
    "status:5xx, search_requests, 7d": ("search_requests", {"window": "7d", "q": "status:5xx"}),
    "status:404, path, 7d": ("query_requests", {"window": "7d", "group_by": ["path"], "q": "status:404 path:/orders*"}),
    "min_ms:1000, route, 7d": ("query_requests", {"window": "7d", "group_by": ["route"], "q": "min_ms:1000"}),
    "halted, 7d": ("query_requests", {"window": "7d", "group_by": ["halted"], "q": "halted:true"}),
    "security_summary, 24h": ("security_summary", {"window": "24h"}),
    "security_summary, 7d": ("security_summary", {"window": "7d"}),
    "security_summary, no addresses, 24h": ("security_summary", {"window": "24h"}),
    "security_summary, no addresses, 7d": ("security_summary", {"window": "7d"}),
    "status:302, path, 7d": ("query_requests", {"window": "7d", "group_by": ["path"], "q": "status:302"}),
    "list_jobs, 7d": ("list_jobs", {"window": "7d"}),
    "list_tenants, 24h": ("list_tenants", {"window": "24h"}),
    "list_tenants, 7d": ("list_tenants", {"window": "7d"}),
    "list_tenants q, 7d": ("list_tenants", {"window": "7d", "q": "site1"}),
    "route filter, 7d": ("search_requests", {"window": "7d", "q": "route:/orders"}),
    "explain_route, 7d": ("explain_route", {"window": "7d", "route": "GET /orders"[:10]}),
    "get_route, 7d": ("get_route", {"window": "7d", "route": "GET /orders"[:10]}),
    "failed jobs, 7d": ("search_telemetry", {"window": "7d", "resource": "jobs", "q": "outcome:failed"}),
    "list_llm_calls, 7d": ("list_llm_calls", {"window": "7d"}),
    "list_sessions, 7d": ("list_sessions", {"window": "7d"}),
    "no filter, user, 7d": ("query_requests", {"window": "7d", "group_by": ["user"]}),
}


def run(d, out, *bins):
    os.makedirs(out, exist_ok=True)
    b = json.load(open(f"{d}/bench.json"))
    app, env = sqlite3.connect(f"{d}/control.sqlite3").execute(
        "SELECT ap.slug, e.name FROM environments e JOIN applications ap ON ap.id = e.application_id LIMIT 1").fetchone()
    print("| case | " + " | ".join(f"{x.split('=')[0]} cold ms | MiB | warm ms" for x in bins) + " |\n|---|" + "---:|" * 3 * len(bins))
    differ = False
    only = re.compile(os.environ.get("CASES", ""))
    for name, (tool, args) in CASES.items():
        if not only.search(name):
            continue
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {"application_slug": app, "environment": env, **args}}}
        json.dump([{"name": name, "path": "/mcp", "body": body, "authorization": "Bearer " + b["token"] + ("p" if "no addresses" in name else "")}], open(f"{out}/case.json", "w"))
        row, answers = [], []
        for x in bins:
            label, path = x.split("=")
            subprocess.run([sys.executable, f"{ROOT}/bench/perf/evict.py", f"{d}/telemetry"], check=True, capture_output=True)
            o = f"{out}/{label}.json"
            def replay(warm):
                subprocess.run([f"{path}/page-replay", d, f"{out}/case.json", str(NOW), str(b["user"]), o, str(warm)], check=True, capture_output=True)
                return json.load(open(o + ".timings.json"))[name], json.dumps(json.load(open(o))[name])
            t, answer = replay(0)
            stopped = "Internal error" in answer or "30-second limit" in answer
            if stopped:
                row.append(f"{t['first']:.0f} (stopped) | {t['first_read_bytes'] / 1048576:.0f} | -")
                continue
            warm, _ = replay(3)
            row.append(f"{t['first']:.0f} | {t['first_read_bytes'] / 1048576:.0f} | {statistics.median(warm['warm']):.0f}")
            answers.append(answer)
        same = len(set(answers)) <= 1
        differ |= not same
        print(f"| {name} | " + " | ".join(row) + " |" + ("" if same else " ANSWERS DIFFER"), flush=True)
    sys.exit(differ)


{"build": build, "run": run}[sys.argv[1]](*sys.argv[2:])
