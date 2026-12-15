r"""Compare Railwatch binaries over loopback with fresh data per run (Linux, Python 3.11+).

    python3 -I bench/perf/framework.py --check-upgrade --load target/release/rw-load \
        /tmp/before/railwatch target/release/railwatch > /tmp/comparison.json

Build both binaries in release mode with the same toolchain and frontend.
Each installation lives in a private temporary directory under --work-dir.
With --check-upgrade, also open the same installation in the first, second
and first binary again to check both upgrade and rollback compatibility.
Alternate execution order by round. rw-load prebuilds 500-record gzip batches
using the same seed per pair. Time real signed-in Inertia visits, API reads and
MCP calls over keep-alive after ingest. Page timings exclude JSON validation.
Only the server process contributes to CPU and memory measurements.
"""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time

EMAIL = "bench@example.com"


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    return (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK")


def memory(pid, name):
    line = next(s for s in Path(f"/proc/{pid}/status").read_text().splitlines() if s.startswith(name + ":"))
    return int(line.split()[1]) / 1024


def install(binary, work):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    env = dict(HOME=str(work), PATH=os.environ["PATH"], RAILWATCH_DATA_DIR=str(work / "data"),
               RAILWATCH_BIND=address, RAILWATCH_URL=f"http://{address}", RAILWATCH_ALERT_DELIVERY="off",
               RAILWATCH_SECRET_KEY_BASE=secrets.token_hex(64), RAILWATCH_RATE_LIMIT_ENV="0")
    password = secrets.token_urlsafe(24)
    setup = subprocess.run([binary, "setup", "--email", EMAIL, "--password-stdin", "--app", "bench"],
                           cwd=work, env=env, check=True, text=True, input=password + "\n", stdout=subprocess.PIPE)
    token = re.search(r"RAILWATCH_TOKEN=(\S+)", setup.stdout)[1]
    (work / "token").write_text(token + "\n")
    return env, password


@contextlib.contextmanager
def server(binary, work, env):
    address = env["RAILWATCH_BIND"]
    with (work / "server.log").open("w") as log:
        proc = subprocess.Popen([binary, "serve"], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            until = time.monotonic() + 30
            while proc.poll() is None and time.monotonic() < until:
                try:
                    with contextlib.closing(http.client.HTTPConnection(address, timeout=2)) as conn:
                        conn.request("GET", "/up")
                        if conn.getresponse().status == 200:
                            break
                except ConnectionRefusedError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError(f"{binary} did not start")
            yield address, proc.pid
        finally:
            proc.terminate()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if proc.returncode:
                raise RuntimeError(f"{binary} exited with code {proc.returncode}")


def ingest(args, address, pid, work, seed):
    # Server CPU during the client preparation + ingest interval, including
    # background workers. Client wall time excludes payload generation.
    cpu = cpu_seconds(pid)
    subprocess.run([args.load, "--url", f"http://{address}", "--tokens", "token", "--out", "load.json",
                    "--batches", str(args.batches), "--concurrency", str(args.concurrency),
                    "--seed", str(seed), "--duration", "300"], cwd=work, check=True, stdout=subprocess.DEVNULL)
    cpu = cpu_seconds(pid) - cpu
    result = json.loads((work / "load.json").read_text())
    events = sum(sample["events"] for sample in result["timeline"])
    if result["batches_ok"] != args.batches or events != args.batches * result["records_per_batch"]:
        raise RuntimeError(f"Incomplete ingestion: {result['status_counts']}, {events} accepted events")
    latency = result["latency"]["200"]
    return dict(events_per_s=result["events_per_s"], ingest_p50_ms=latency["p50_ms"],
                ingest_p99_ms=latency["p99_ms"], ingest_cpu_us_per_event=cpu * 1e6 / events)


def client(conn, cookies):

    def request(path, data=None, auth=None, **headers):
        if auth:
            headers["Authorization"] = f"Bearer {auth}"
        else:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            if data is not None:
                headers["X-XSRF-TOKEN"] = cookies["XSRF-TOKEN"]
        body = None
        if data is not None:
            body = json.dumps(data)
            headers["Content-Type"] = "application/json"
        start = time.perf_counter()
        conn.request("GET" if data is None else "POST", path, body, headers)
        res = conn.getresponse()
        content = res.read()
        elapsed = (time.perf_counter() - start) * 1000
        if res.status not in ((302, 303) if data is not None and not auth else (200,)):
            raise RuntimeError(f"{path} returned {res.status}")
        for name, value in res.getheaders():
            if not auth and name.lower() == "set-cookie":
                k, v = value.split(";", 1)[0].split("=", 1)
                cookies[k] = v
        return content, elapsed

    return request


def login(request, password):
    html, _ = request("/sign_in")
    version = re.search(rb'"version":"([^"]+)"', html)[1].decode()
    inertia = {"X-Inertia": "true", "X-Inertia-Version": version}
    request("/sign_in", {"email": EMAIL, "password": password})
    request("/settings/profile/generate_mcp_token", {"scopes_present": True, "scopes": ["api", "mcp", "read"]})
    profile, _ = request("/settings/profile", **inertia)
    token = json.loads(profile)["props"]["mcp_token"]
    if not token:
        raise RuntimeError("Missing benchmark token")
    return inertia, token


def check_upgrade(work, before, after):
    env, password = install(before, work)
    ingest_token = (work / "token").read_text().strip()
    cookies = {}
    for stage, binary in enumerate((before, after, before)):
        with server(binary, work, env) as (address, _), contextlib.closing(http.client.HTTPConnection(address, timeout=10)) as conn:
            request = client(conn, cookies)
            if stage == 0:
                inertia, token = login(request, password)
            dashboard, _ = request("/dashboard", **inertia)
            me, _ = request("/api/v1/me", auth=token)
            tools, _ = request("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token)
            ping, _ = request("/ingest/ping", auth=ingest_token)
            if (json.loads(dashboard)["props"]["auth"]["user"]["email"] != EMAIL or
                    json.loads(me)["user"]["email"] != EMAIL or not json.loads(tools)["result"]["tools"] or
                    not json.loads(ping)["ok"]):
                raise RuntimeError(f"Unexpected identity or response after starting {binary}")
            if stage == 1:
                request("/apps/1/envs/1/saved_views", {"name": "Migrated", "page": "requests"})
        with contextlib.closing(sqlite3.connect(work / "data/control.sqlite3")) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or db.execute("PRAGMA foreign_key_check").fetchall():
                raise RuntimeError(f"Control database failed integrity check after {binary}")
            if stage and db.execute("SELECT COUNT(*) FROM saved_views WHERE name='Migrated'").fetchone() != (1,):
                raise RuntimeError("The saved view did not survive the restart")
    print("Upgrade and rollback passed", file=sys.stderr)


def reads(conn, password, samples):
    request = client(conn, {})
    inertia, token = login(request, password)
    cases = {
        "dashboard": ("/dashboard", inertia, lambda r: r["component"] == "dashboard/index"),
        "api": ("/api/v1/me", {"auth": token}, lambda r: r["user"]["email"] == EMAIL),
        "mcp": ("/mcp", {"auth": token, "data": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}},
                lambda r: r["result"]["tools"]),
    }
    for name in ("overview", "requests", "jobs", "queries", "exceptions"):
        suffix = "" if name == "overview" else "/" + name
        component = "overview/show" if not suffix else name + "/index"
        cases[name] = (f"/apps/1/envs/1{suffix}?window=24h", inertia, lambda r, c=component: r["component"] == c)
    timings = {k: [] for k in cases}
    for i in range(samples + 1):
        for name, (path, kwargs, validate) in cases.items():
            body, elapsed = request(path, **kwargs)
            response = json.loads(body)
            if not validate(response):
                raise RuntimeError(f"Unexpected response for {name}")
            if name == "queries" and not response["props"]["slowest"]:
                raise RuntimeError("No query telemetry on the dashboard")
            if i:
                timings[name].append(elapsed)
    return {name + "_p50_ms": statistics.median(values) for name, values in timings.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--load", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, default=Path.cwd())
    parser.add_argument("--check-upgrade", action="store_true")
    parser.add_argument("--batches", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    if min(args.samples, args.rounds, args.batches, args.concurrency) <= 0:
        parser.error("counts must be positive")
    args.load = args.load.resolve(strict=True)
    runs = {str(b.resolve(strict=True)): [] for b in args.binaries}
    # Save the exact binary identities. A path such as target/release/railwatch
    # may refer to a different build by the time the results are reviewed.
    hashes = {}
    for binary in [args.load, *runs]:
        with open(binary, "rb") as f:
            hashes[str(binary)] = hashlib.file_digest(f, "sha256").hexdigest()
    args.work_dir = args.work_dir.resolve(strict=True)
    if args.check_upgrade:
        if len(runs) != 2:
            parser.error("--check-upgrade requires a baseline and a candidate binary")
        with tempfile.TemporaryDirectory(dir=args.work_dir) as tmp:
            check_upgrade(Path(tmp), *runs)
    for i in range(args.rounds):
        for binary in reversed(runs) if i % 2 else runs:
            with tempfile.TemporaryDirectory(dir=args.work_dir) as tmp:
                work = Path(tmp)
                env, password = install(binary, work)
                with server(binary, work, env) as (address, pid):
                    result = dict(idle_rss_mib=memory(pid, "VmRSS"))
                    result.update(ingest(args, address, pid, work, i + 1))
                    with contextlib.closing(http.client.HTTPConnection(address, timeout=60)) as conn:
                        result.update(reads(conn, password, args.samples))
                    result["peak_rss_mib"] = memory(pid, "VmHWM")
                    runs[binary].append(result)
                    print(f"Round {i+1}, {binary}: {result['events_per_s']:.0f} events/s", file=sys.stderr)
    medians = {b: {k: statistics.median(r[k] for r in rows) for k in rows[0]} for b, rows in runs.items()}
    report = dict(parameters=vars(args), cpus=sorted(os.sched_getaffinity(0)), sha256=hashes,
                  medians=medians, rounds=runs)
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
