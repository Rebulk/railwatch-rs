# Railwatch (railwatch-rs)

Self-hosted monitoring for Rails apps: requests, jobs, queries, exceptions,
logs, deploys, issues and alerts, on one static binary and SQLite. It is the
server for the [railwatch gem](https://github.com/Rebulk/railwatch): point an
unmodified app's `RAILWATCH_INGEST_URL` at it and the gem's dashboard, MCP
server and JSON API work as they do against the hosted Railwatch.

One process on a small VPS serves many apps. Telemetry files stay
byte-compatible with the gem's schema, so data moves between this server, the
gem's embedded store and the hosted platform without conversion.

- `crates/server` - the server (`railwatch` binary: ingest, dashboard, alerts, MCP, `/api/v1`), and a
  command-line client of any Railwatch server's MCP endpoint ([docs/CLI.md](docs/CLI.md))
- `crates/load`   - `rw-load`, a load generator that speaks the gem's wire protocol
- `frontend/`     - the dashboard (React + Inertia), embedded at build time
- `bench/`        - differential harnesses against the Rails implementation, install proofs, benchmarks
- `research/`     - measured experiments behind the storage and restart designs
- `docs/`         - [SELF-HOST.md](docs/SELF-HOST.md) (install, config, backups, releases),
  [DIFFERENCES.md](docs/DIFFERENCES.md) (every known difference from the Rails server),
  [STORAGE.md](docs/STORAGE.md), [PERF.md](docs/PERF.md), [GATE1.md](docs/GATE1.md) (benchmarks),
  [agent-webhooks.md](docs/agent-webhooks.md) (alert webhooks an agent can act on, and a GitHub Action recipe),
  [sessions.md](docs/sessions.md) (browser sessions across tabs, and the session journey),
  [uptime.md](docs/uptime.md) (uptime monitors, incidents and public status pages),
  [security-watcher.md](docs/security-watcher.md) (security detectors, incidents and alerts; off by default),
  [SCALE.md](docs/SCALE.md) and [RAILS-VS-RUST.md](docs/RAILS-VS-RUST.md) (Rails vs Rust, measured),
  [CHANGELOG.md](CHANGELOG.md), [PUBLISH.md](docs/PUBLISH.md) (release checklist)

## Self-hosting: the default path

On a Linux VPS with systemd, DNS for `monitor.example.com` pointing at it and
ports 443/80 open (full guide: docs/SELF-HOST.md):

```sh
curl -fsSL https://github.com/Rebulk/railwatch-rs/releases/latest/download/install.sh \
  | sudo sh -s -- --domain monitor.example.com --email you@example.com \
                  --alert-slack-file /root/slack-url
```

It downloads the static binary for the CPU (checksum-verified), creates a
`railwatch` user, installs `railwatch.socket` + `railwatch.service`, serves
HTTPS itself with a Let's Encrypt certificate (no proxy package), runs
`railwatch setup`, and prints the two lines the Rails app needs
(`RAILWATCH_INGEST_URL`, `RAILWATCH_TOKEN`). `sudo railwatch upgrade` (or
re-running the command) upgrades with zero dropped ingest posts: systemd
holds the sockets across the restart. `--no-tls` puts it behind your own
proxy instead; `--backup-s3-*` turns on backups.

**Docker** (x86_64 and arm64, plain HTTP for a proxy on the same host):

```sh
docker run -d --name railwatch -p 127.0.0.1:8790:8790 -v railwatch:/data \
  -e RAILWATCH_URL=https://monitor.example.com -e RAILWATCH_TRUST_PROXY=1 \
  ghcr.io/rebulk/railwatch:latest
docker exec -it railwatch railwatch setup
```

Compose, upgrades and image verification: docs/SELF-HOST.md, "Docker".

**Alerts during setup.** With `install.sh`, use `--alert-webhook URL`
(with optional `--alert-webhook-secret-file PATH`), `--alert-slack-file PATH`
or `--alert-email ADDR` (requires SMTP). When calling `railwatch setup`
directly, replace `--alert-webhook-secret` and `--alert-slack` with the
environment variables `RAILWATCH_SETUP_ALERT_WEBHOOK_SECRET` and
`RAILWATCH_SETUP_ALERT_SLACK`. The destination gets `new_issue`,
`regressed_issue`, `silent_environment` ("your app stopped reporting", 60 s
without data by default) and `environment_recovered`. Without one, setup says
nothing will alert you. Change them later in Settings > Integrations; "Send
test" proves a destination works. Webhooks are signed:
`X-Railwatch-Signature: sha256=<hex HMAC-SHA256(secret, body)>`.

Alert destinations must be public HTTPS by default (no SSRF into the box's
network), and not one of the server's own addresses. `RAILWATCH_ALLOW_PRIVATE_ALERT_TARGETS=1` allows private and loopback
addresses (ntfy on the same box, a LAN relay); that lets anyone who can edit an
integration make the server POST to anything it can reach (cloud metadata,
localhost admin ports), so only set it when every account admin is trusted with
that. `RAILWATCH_ALERT_CA_FILE=/path/ca.pem` trusts a private CA for such a
receiver. Integration secrets (webhook URL/secret, Slack URL) are encrypted at
rest with a key derived from `secret_key_base` (XChaCha20-Poly1305); losing
`/var/lib/railwatch/secret_key_base` means re-entering them.

**What an ack means.** The server answers 200 after the batch is committed to
SQLite with `synchronous=NORMAL` (WAL), Rails' setting. An acked batch survives a
crash or kill of the railwatch process; it does not survive power loss or a
kernel panic before the next checkpoint (the last few hundred ms of commits).
Apps that need more use the gem's receipted export path (an on-disk outbox in
the app, replayed until a receipt says committed), which loses nothing across a
Railwatch host failure within its 24 h expiry.

Without systemd: `railwatch serve` binds `RAILWATCH_BIND` (default
127.0.0.1:8790); it accepts an inherited socket whenever `LISTEN_FDS=1` is set.

## Connect a Rails app

```sh
bundle add railwatch
bin/rails generate railwatch:install --url=https://monitor.example.com --prompt-token   # paste the rw_ token
bin/rails railwatch:doctor
```

The generator writes `RAILWATCH_INGEST_URL` and `RAILWATCH_TOKEN` to `.env`
only when the app loads dotenv and Git ignores `.env`. Otherwise it prints
them, and you set them where the app gets its environment (Kamal secrets,
your platform's env, or Rails credentials) and restart before running the
doctor. Without a token the agent sends nothing.

Requests, jobs and exceptions appear in the dashboard at
`https://monitor.example.com` a couple of seconds after they happen. For
the dashboard inside the app with nothing else to run, the
[railwatch-sidecar](https://github.com/Rebulk/railwatch-sidecar) gem runs this
same binary next to Puma. Railwatch has one engine: this server is
Railwatch Cloud (railwatch.rebulk.com, since 2026-10-18), the self-hosted
install, and the embedded one. The Rails app it replaced,
railwatch-cloud, is kept as a frozen reference.

## How it compares with the Rails server

Same box for both: 2 threads (one core and its SMT sibling) and 4 GiB in a
systemd slice on an AMD Ryzen AI 9 HX 370 workstation, the same disk, the same load generator, and a
typical-app traffic profile taken from production. Rust is PR #92
(`46fa311`), and Rails is the tuned railwatch-cloud #261. Each step ran
for 10 minutes. Full method, raw results and the root cause of each limit
are in [docs/SCALE.md](docs/SCALE.md) and
[docs/RAILS-VS-RUST.md](docs/RAILS-VS-RUST.md).

| | Rust (this repo) | Rails, tuned (#261) | Rails, stock |
|---|---:|---:|---:|
| apps that fit on 2 threads / 4 GiB | **500, the largest step run** (limit not reached) | about 150-200 (broke at 250) | about 100 (broke at 250) |
| what limits it | not found yet; at 500, private memory was flat at about 1.5 GiB and page cache filled the rest of the cap | CPU, in each minute's burst | CPU |
| p99 at 100 apps | 10.6 ms | 38.5 ms | 122.9 ms |
| CPU at 100 apps (% of 2 threads) | 2.7 | 16.5 | 23.0 |
| private memory at 100 apps (steady) | 262 MiB | 1,052 MiB | 973 MiB |

- Rust used about a sixth of the tuned Rails server's CPU at every size, and
  about a quarter of its private memory at 100 apps (a fifth to a twentieth
  below that).
- Neither side dropped a request at any step it passed.
- Rails was not run past 250 apps: the sweep stops at the first step that
  breaks, and Rails broke there (p99 1.3 s).
- On a host whose transparent huge pages are `always`, turning them off for
  the server (#89) about halved its memory at 100 apps, 740 against 394 MiB.
  The server now does this itself.
- These are single-box numbers on a shared workstation, not a guarantee for
  your VPS. Take the ratios more seriously than the absolute values.

## Running from source

Building and testing: [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
bin/build                                     # frontend (Vite) + release binary with it embedded
export RAILWATCH_DATA_DIR=./data              # control.sqlite3, telemetry/<slug>.sqlite3, sourcemaps/
target/release/railwatch env create acme-web-production --retention-days 30   # prints the rw_ token
target/release/railwatch env import <slug> <sha256-of-existing-token>          # reuse a Rails token
target/release/railwatch serve                # 127.0.0.1:8790 (PORT or RAILWATCH_BIND)
```

Env: `RAILWATCH_RATE_LIMIT_IP` (2400/min), `RAILWATCH_RATE_LIMIT_ENV` (600/min), 0 disables;
`RAILWATCH_TRUST_PROXY=1` to key the IP limit on X-Forwarded-For; `RAILWATCH_TENANT_IDLE_SECONDS`
(300) closes an idle tenant writer; `RAILWATCH_LOG=debug` logs one line per batch.

## The web app

One Laravel Rust 0.2 application routes the Inertia 3 dashboard, REST API,
MCP, ingestion, health checks, live connections, status pages and embedded
assets. Axum and Hyper handle the sockets and mount point. Register routes
in `crates/server/src/web` or, for ingestion, `crates/server/src/http.rs`.
The web group uses the Inertia session hook for Railwatch's existing
cookies, CSRF checks and one-time messages.

Laravel guards, validation, models and pooled SQLite connections serve
the control database. Single-statement model writes use a dedicated
connection. Multi-step domain changes keep their existing immediate
transactions. Laravel ticks
dispatch jobs in the server process. Laravel Mail, notifications and
broadcasts feed the configured SMTP server, alert integrations and
Action Cable clients. Laravel storage handles source maps and S3 backups.
The telemetry engine still owns tenant files, rollups and receipts.

The binary embeds the Vite build. It runs without a Node process, Redis,
a separate queue worker or a Laravel environment file.

```sh
export RAILWATCH_DATA_DIR=./data RAILWATCH_URL=https://railwatch.example.com
target/release/railwatch setup                # admin, account, first app + env; prints RAILWATCH_INGEST_URL + token
target/release/railwatch serve                # pages, /cable, /ingest on one port
target/release/railwatch doctor               # config + sources, data dir, disk, SMTP
target/release/railwatch import-rails --primary storage/production.sqlite3 --telemetry-dir storage/telemetry
```

Config: `RAILWATCH_*` env vars, else `railwatch.toml` (keys: data_dir, bind, url,
signup = "open"|"invite", smtp_address/port/username/password/security/from,
secret_key_base, trust_proxy, rate_limit_ip, rate_limit_env, enforce_quota,
alert_delivery = "on"|"off"; off records alerts as skipped and sends nothing, for a
shadow install fed a mirror of another server).
Alerting (env only): `RAILWATCH_SILENCE_SECONDS` (60), `RAILWATCH_DEADMAN_URL`,
`RAILWATCH_ALLOW_PRIVATE_ALERT_TARGETS`, `RAILWATCH_ALERT_CA_FILE`. Auto-resolve
is the account's setting (application settings page). Email alerts use the smtp_* settings above;
links in alerts use `url`.

Proofs: `bench/alerts/silent_proof.sh` (an app goes quiet; silent_environment and
environment_recovered reach an HTTPS receiver with verified signatures),
`bench/restart/run.sh bind|restart|overlap` (restarts under load).


## Verifying a release

Every release's `SHA256SUMS` is signed keyless with cosign by the release
workflow (no key exists); `sudo railwatch upgrade` checks it before
installing. By hand:

```sh
sha256sum -c --ignore-missing SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/Rebulk/railwatch-rs/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-repository Rebulk/railwatch-rs
```

Builds are reproducible: `bin/release vX.Y.Z` on the tagged commit gives the
same `SHA256SUMS` (docs/SELF-HOST.md, "Releases").

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) covers building, tests and the
differential harnesses. Report vulnerabilities privately:
[SECURITY.md](SECURITY.md).

## License

Railwatch (railwatch-rs) is under the **Functional Source License 1.1,
Apache 2.0 future license** (`FSL-1.1-ALv2`, [LICENSE](LICENSE)).
Use, change and self-host it freely, including inside your company to
monitor your own applications. What it does not allow is a Competing Use:
making Railwatch available to others in a commercial product or service
that substitutes for Railwatch, offers substantially similar functionality,
or substitutes for another product or service Rebulk offers using Railwatch
(one that existed when that version was released). LICENSE has the exact
terms. Each version released under FSL also becomes available under the
Apache License 2.0 two years after its release.

Releases up to and including v0.2.12 were published under AGPL-3.0-only and
stay available under it alone; the Apache-2.0 grant does not apply to them. The server still links every page and response to
its source (`SOURCE_URL` in `crates/server/src/lib.rs`, overridable at build
time with `RAILWATCH_SOURCE_URL`; `/source` redirects there).

Third-party code it contains or is built from (ported Ruby/C code, the
railwatch gem's frontend, npm packages, Rust crates) keeps its own licenses:
[THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES), regenerated by
`bin/third-party-licenses` and shipped in every release tarball.
`cargo deny check` (deny.toml) allows FSL-1.1-ALv2 only for this
workspace's crates and checks every dependency against a permissive list.
