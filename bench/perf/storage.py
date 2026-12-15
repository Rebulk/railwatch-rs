"""Compare CLI backup and restore across two Railwatch releases (Linux, Python 3.11+).

    python3 -I bench/perf/storage.py /tmp/before/railwatch target/release/railwatch

A loopback S3 fixture checks the signatures of requests made with synthetic
credentials. Each release restores the other's SQLite snapshots, including a
large, incompressible blob. RSS measurements exclude the fixture. The fixture
is not a model of production S3 latency or throughput.
"""
import argparse
import contextlib
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.parse

PREFIX = "prefix + nested/a"
LEGACY = "telemetry/legacy.sqlite3"


class Bucket(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def respond(self, body=b""):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", '"multipart"')
        self.end_headers()
        self.wfile.write(body)

    def signed_request(self):
        url = urllib.parse.urlsplit(self.path)
        assert url.path == "/rw-bucket" or url.path.startswith("/rw-bucket/")
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        digest = hashlib.sha256(body).hexdigest()
        assert self.headers["x-amz-content-sha256"] == digest
        auth = self.headers["Authorization"]
        names = auth.split("SignedHeaders=")[1].split(",")[0]
        headers = "".join(f"{name}:{self.headers[name]}\n" for name in names.split(";"))
        canonical = "\n".join([self.command, url.path, url.query, headers, names, digest])
        date = self.headers["x-amz-date"]
        scope = date[:8] + "/test-region/s3/aws4_request"
        assert auth.startswith(f"AWS4-HMAC-SHA256 Credential=rw-test/{scope},")
        material = "\n".join(["AWS4-HMAC-SHA256", date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        signing = ("AWS4" + self.server.secret).encode()
        for part in scope.split("/"):
            signing = hmac.digest(signing, part.encode(), "sha256")
        assert hmac.digest(signing, material.encode(), "sha256").hex() == auth.split("Signature=")[1]
        key = urllib.parse.unquote(url.path)[len("/rw-bucket/"):]
        return key, urllib.parse.parse_qs(url.query, keep_blank_values=True), body

    def do_GET(self):
        key, query, _ = self.signed_request()
        if "list-type" in query:
            prefix = query["prefix"][0]
            keys = (k for k in self.server.objects if k.startswith(prefix))
            contents = "".join(f"<Contents><Key>{k}</Key></Contents>" for k in keys)
            self.respond(f"<ListBucketResult>{contents}</ListBucketResult>".encode())
        else:
            self.respond(self.server.objects[key])

    def do_POST(self):
        key, query, body = self.signed_request()
        if "uploads" in query:
            self.server.parts[key] = {}
            self.respond(b"<InitiateMultipartUploadResult><UploadId>local</UploadId></InitiateMultipartUploadResult>")
        else:
            assert query["uploadId"] == ["local"]
            parts = self.server.parts.pop(key)
            self.server.completed[key] = len(parts)
            assert body.count(b"<Part>") == len(parts)
            self.server.objects[key] = b"".join(parts[i] for i in range(1, len(parts) + 1))
            self.respond(b"<CompleteMultipartUploadResult/>")

    def do_PUT(self):
        key, query, body = self.signed_request()
        if "partNumber" in query:
            self.server.parts[key][int(query["partNumber"][0])] = body
        else:
            self.server.completed.pop(key, None)
            self.server.objects[key] = body
        self.respond()


def run(binary, command, env, data):
    # Sample the new process. wait4's ru_maxrss can include the fixture's
    # memory inherited briefly between fork and exec.
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        args = dict(env=env | {"RAILWATCH_DATA_DIR": str(data)}, cwd=env["HOME"], stdout=output, stderr=subprocess.STDOUT)
        with subprocess.Popen([binary, command], **args) as proc:
            peak = 0
            while proc.poll() is None:
                for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                    if line.startswith("VmHWM:"):
                        peak = max(peak, int(line.split()[1]))
                time.sleep(0.002)
            elapsed = time.monotonic() - start
            if proc.returncode:
                output.seek(0)
                raise RuntimeError(output.read().decode())
            if not peak:
                raise RuntimeError("CLI exited before memory sampling. Increase --size-mib.")
            return {"peak_mib": round(peak / 1024, 2), "seconds": round(elapsed, 3)}


def verify(data):
    with contextlib.closing(sqlite3.connect(data / "control.sqlite3")) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT slug FROM environments WHERE slug = 'test'").fetchone() == ("test",)
    with contextlib.closing(sqlite3.connect(data / LEGACY)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return hashlib.sha256(db.execute("SELECT bytes FROM bench").fetchone()[0]).hexdigest()


def compare(args, server, root):
    src = root / "src"
    env = dict(HOME=str(root), PATH=os.environ["PATH"], RAILWATCH_DATA_DIR=str(src), RAILWATCH_LOG="warn",
               RAILWATCH_SECRET_KEY_BASE=secrets.token_hex(64), RAILWATCH_BACKUP_S3_PREFIX=PREFIX,
               RAILWATCH_BACKUP_S3_ENDPOINT=f"http://127.0.0.1:{server.server_port}", RAILWATCH_BACKUP_S3_BUCKET="rw-bucket",
               RAILWATCH_BACKUP_S3_REGION="test-region", RAILWATCH_BACKUP_S3_ACCESS_KEY_ID="rw-test",
               RAILWATCH_BACKUP_S3_SECRET_ACCESS_KEY=server.secret)
    binaries = {"before": args.before.resolve(), "after": args.after.resolve()}
    subprocess.run([binaries["before"], "env", "create", "test"], env=env, cwd=root, stdout=subprocess.DEVNULL, check=True)
    with contextlib.closing(sqlite3.connect(src / LEGACY)) as db:
        db.execute("CREATE TABLE bench(bytes BLOB)")
        db.execute("INSERT INTO bench VALUES(randomblob(?))", [args.size_mib << 20])
        db.commit()
    expected = verify(src)
    results = {name: {"binary": str(binary), "backup": [], "restore": []} for name, binary in binaries.items()}
    for i in range(args.rounds):
        pairs = [("before", "after"), ("after", "before")]
        for writer, reader in reversed(pairs) if i % 2 else pairs:
            server.objects = {}
            server.parts = {}
            server.completed = {}
            results[writer]["backup"].append(run(binaries[writer], "backup", env, src))
            assert not server.parts, "unfinished multipart upload"
            if writer == "after":
                for key, blob in server.objects.items():
                    if len(blob) >= 8 << 20:
                        assert server.completed.get(key, 0) > 0, f"large object bypassed multipart upload: {key}"
            results[writer]["parts"] = sum(server.completed.values())
            assert f"{PREFIX}/control/latest.sqlite3.zst" in server.objects
            with tempfile.TemporaryDirectory(dir=root) as target:
                results[reader]["restore"].append(run(binaries[reader], "restore", env, target))
                assert expected == verify(Path(target))
    for result in results.values():
        for command in ("backup", "restore"):
            runs = result[command]
            result[command + "_median"] = {k: statistics.median(r[k] for r in runs) for k in runs[0]}
    print(json.dumps({"blob_mib": args.size_mib, "results": results}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--size-mib", type=int, default=64)
    parser.add_argument("--work-dir", type=Path, default=Path.cwd())
    args = parser.parse_args()
    if args.rounds < 1 or args.size_mib < 1 or not __debug__:
        parser.error("Use positive rounds and size, and run Python without -O so integrity checks are enabled.")
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bucket) as server, tempfile.TemporaryDirectory(dir=args.work_dir) as tmp:
        server.secret = secrets.token_hex(32)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            compare(args, server, Path(tmp).resolve())
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
