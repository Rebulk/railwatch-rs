r"""Compare authenticated Inertia settings reads on Linux (Python 3.11+).

    python3 -IB bench/perf/settings.py --rounds 4 --samples 80 \
        /tmp/before/railwatch target/release/railwatch > /tmp/settings.json

The signed-in owner has 24 accounts, each with 16 apps and two environments
per app. A separate user's account must stay out of every response. Each run
uses an isolated installation and a single keep-alive connection. Timings
exclude setup, sign-in, warm-up, JSON decoding and content checks.
"""
import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import sqlite3
import statistics
import sys
import tempfile

# Load the adjacent helpers even under Python's isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import framework

ACCOUNTS = 24
APPS = 16
PAGES = {
    "profile": ("/settings/profile", "settings/profiles/show"),
    "integrations": ("/settings/integrations", "settings/integrations/index"),
    "environment": ("/apps/1/envs/1/edit", "environments/edit"),
}


def seed(db):
    db.execute("PRAGMA foreign_keys = ON")
    now = db.execute("SELECT created_at FROM users WHERE id=1").fetchone()[0]

    def insert(table, **fields):
        fields.update(created_at=now, updated_at=now)
        db.execute(f"INSERT INTO {table} ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})", tuple(fields.values()))

    insert("users", id=2, email="unrelated@example.com", name="unrelated-user", password_digest="disabled")
    insert("api_tokens", user_id=2, name="unrelated-token", token_digest="f" * 64)
    db.execute("UPDATE accounts SET name='Account 01' WHERE id=1")
    db.execute("UPDATE environments SET kamal_config=?, crash_free_threshold=99.5 WHERE id=1", ('{"service":"bench"}',))
    accounts, apps, envs = [], [], {}
    targets = [{"value": "", "label": "All my accounts and applications"}]
    for account in range(1, ACCOUNTS + 2):
        hidden = account > ACCOUNTS
        name = "unrelated-account" if hidden else f"Account {account:02}"
        if account != 1:
            insert("accounts", id=account, name=name, slug=f"account-{account}")
            insert("memberships", account_id=account, user_id=2 if hidden else 1, role="owner")
        insert("integrations", id=account, account_id=account, name=f"{name} email", kind="email",
               settings=json.dumps({"to": f"alerts-{account}@example.com"}))
        if not hidden:
            accounts.append(dict(id=account, name=name))
            targets.append(dict(value=f"account:{account}", label=f"Account: {name}"))
        options = []
        for offset in range(1 if hidden else APPS):
            aid = (account - 1) * APPS + offset + 1
            # Insert names out of order to exercise the sort, including
            # matching app names under different accounts.
            app = "unrelated-app" if hidden else ("bench" if aid == 1 else f"service-{APPS - offset:02}")
            if aid != 1:
                insert("applications", id=aid, account_id=account, name=app, slug=app, issue_prefix=f"A{aid}")
            insert("alert_rules", application_id=aid, integration_id=account, event="new_issue")
            options.append(dict(id=aid, name=app))
            environments = []
            for eid, stage in ((2 * aid - 1, "production"), (2 * aid, "staging")):
                if eid != 1:
                    slug = f"tenant-{account}-{app}-{stage}"
                    digest = hashlib.sha256(slug.encode()).hexdigest()
                    insert("environments", id=eid, application_id=aid, name=stage, slug=slug,
                           token_digest=digest, token_prefix="rw_" + digest[:9])
                environments.append(dict(id=eid, name=stage))
            if account == 1:
                envs[str(aid)] = environments
        options.sort(key=lambda row: row["name"])
        if account == 1:
            apps = options
        if not hidden:
            targets.extend(dict(value=f"application:{row['id']}", label=f"Application: {name} / {row['name']}") for row in options)
    db.commit()
    return accounts, apps, envs, targets


def validate(case, body, expected):
    accounts, apps, envs, targets = expected
    page = json.loads(body)
    p = page["props"]
    if (page["component"] != PAGES[case][1] or b"unrelated-" in body or p["auth"]["user"]["email"] != framework.EMAIL
            or p["account"]["id"] != 1 or p["accounts"] != accounts):
        raise RuntimeError(f"{case}: wrong page, user or account scope")
    navigation = p["applications"]
    if ([dict(id=a["id"], name=a["name"]) for a in navigation] != apps or
            any([dict(id=e["id"], name=e["name"]) for e in a["environments"]] != envs[str(a["id"])] for a in navigation)):
        raise RuntimeError(f"{case}: incorrect account navigation")
    if case == "profile":
        valid = (p["token_targets"] == targets and len(p["api_tokens"]) == 1 and
                 sorted(p["deletion"]["blocking_accounts"], key=lambda a: a["id"]) == accounts)
    elif case == "integrations":
        valid = (p["application_options"] == apps and p["environment_options"] == envs and
                 [i["destination"] for i in p["integrations"]] == ["alerts-1@example.com"] and
                 [(r["application_id"], r["integration_id"]) for r in p["alert_rules"]] == [(i, 1) for i in range(1, APPS + 1)])
    else:
        e = p["environment"]
        valid = (p["application"] == {"id": 1, "name": "bench"} and e["id"] == e["application_id"] == 1 and
                 e["name"] == "production" and e["kamal_config"] == {"service": "bench"} and
                 e["crash_free_threshold"] == 99.5 and e["expected_servers"] == p["silent_servers"] == [])
    if not valid:
        raise RuntimeError(f"{case}: unexpected settings or cross-account data")


def run(binary, work, samples):
    env, password = framework.install(binary, work)
    timings = {name: [] for name in PAGES}
    with framework.server(binary, work, env) as (address, pid), contextlib.closing(http.client.HTTPConnection(address, timeout=30)) as conn:
        request = framework.client(conn, {})
        inertia, _ = framework.login(request, password)
        # Let the startup prune run on the installed environment. The
        # synthetic rows model settings, without provisioning telemetry
        # files for hundreds of otherwise idle environments.
        with contextlib.closing(sqlite3.connect(work / "data/control.sqlite3")) as db:
            expected = seed(db)
        for i in range(samples + 3):
            if i == 3:
                cpu = framework.cpu_seconds(pid)
            for name, (path, _) in PAGES.items():
                body, elapsed = request(path, **inertia)
                validate(name, body, expected)
                if i >= 3:
                    timings[name].append(elapsed)
        result = {"cpu_us_per_read": (framework.cpu_seconds(pid) - cpu) * 1e6 / (samples * len(PAGES))}
    for name, values in timings.items():
        result[name + "_p50_ms"] = statistics.median(values)
        result[name + "_p95_ms"] = sorted(values)[math.ceil(samples * .95) - 1]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work-dir", type=Path, default=Path.cwd())
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--samples", type=int, default=80)
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    if min(args.rounds, args.samples) < 1:
        parser.error("counts must be positive")
    runs = {str(b.resolve(strict=True)): [] for b in args.binaries}
    hashes = {}
    for binary in runs:
        with open(binary, "rb") as f:
            hashes[binary] = hashlib.file_digest(f, "sha256").hexdigest()
    for i in range(args.rounds):
        for binary in reversed(runs) if i % 2 else runs:
            with tempfile.TemporaryDirectory(dir=args.work_dir.resolve(strict=True)) as tmp:
                runs[binary].append(run(binary, Path(tmp), args.samples))
                print(f"Round {i+1}, {binary} passed", file=sys.stderr)
    medians = {b: {k: statistics.median(r[k] for r in rows) for k in rows[0]} for b, rows in runs.items()}
    fixture = dict(visible_accounts=ACCOUNTS, apps_per_account=APPS, environments_per_app=2, unrelated_accounts=1)
    print(json.dumps(dict(parameters=vars(args), fixture=fixture, cpus=sorted(os.sched_getaffinity(0)),
                          sha256=hashes, medians=medians, rounds=runs), indent=2, default=str))


if __name__ == "__main__":
    main()
