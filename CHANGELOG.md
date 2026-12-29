# Changelog

Each release's GitHub page also lists its pull requests (generated from the
tag). This file is the human summary. Versions follow semver; a `-rc.N`
tag is a release candidate (marked pre-release, not "latest", so
`install.sh` and `railwatch upgrade` do not pick it up).

## Unreleased

- `railwatch mcp-calls` shows how long each MCP tool took, how much it
  returned and what was stopped, refused or cut short, over the last days.
  The server keeps the tool, argument names, window, time and size of each
  call for about four months, never what was asked.
- Railwatch says when its own backups stop: one alert after an hour without a
  successful backup, one a day while it lasts, and one when they work again.
  No alert rule is needed. A server with several accounts names the one to
  tell in `RAILWATCH_OPERATOR_ACCOUNT`.
- `RAILWATCH_MAX_DATA_BYTES` counts a batch before its sender is answered. A
  sender that sent again at once could have one more batch written over the
  limit.
- Requests recorded without their details (`railwatch_sample_details` in the
  gem) say so on their page and in `get_execution`, and `explain_route`
  works from the ones that kept theirs.
- Quota alerts ("reached 80% of its monthly event quota") are sent only when
  the server enforces the quota. Without `RAILWATCH_ENFORCE_QUOTA=1` nothing
  is turned away, so there is nothing to warn about.
- New log lines are kept as long as requests by default, instead of being
  deleted with the queries after 7 days or as soon as the disk budget was
  reached. `RAILWATCH_LOG_RETENTION_DAYS` sets another length, shorter or
  longer, up to 168 days. They have files of their own now, which
  `RAILWATCH_MAX_DATA_BYTES` deletes last, or by age among the requests where
  the logs are the larger part. Lines written before the upgrade still go with
  the queries.
- Railwatch keeps an audit trail of who changed access to it: sign-ins, API
  tokens, members, invitations, integrations and ingest tokens, with the
  person, address, request and time. Changes written straight to the
  database are recorded too, and marked. Read it with the
  `list_audit_events` MCP tool. It starts with this release.
- Railwatch now runs its dashboard, APIs, ingest routes and background
  jobs in one Laravel Rust application with Inertia 3. Existing databases,
  cookies, tokens, SDKs and Action Cable clients continue to work.
- `security_summary` and `compare` read their two sides at the same time when
  readers are free, and `compare` no longer reads a day of other deploys'
  requests on each side.
- `railwatch token list`, `create` and `revoke`: tokens for programs, made on
  the server without a dashboard sign-in. A change needs a reason, which the
  audit trail keeps.
- The server no longer drops its own locks on the telemetry databases every
  time it measures them. Opening one from outside, even with
  `sqlite3 -readonly`, could crash it.
- Ingest no longer waits for the retention pass at each start, which scanned
  every rollup under the write lock (42 seconds on a 2 GB file).
- Backups finish on a database that is written to all the time. SQLite
  started the copy again after every write from ingest, so a large, busy
  environment kept the disk busy without end and no later environment was
  backed up. Check with `railwatch doctor`. A single-file environment is now
  uploaded at most hourly, as meta files are.
- Backups no longer fail with "connection closed before message completed"
  after copying a large database, and one environment that cannot be backed
  up no longer stops the ones after it.
- One user's or tenant's requests over 7 or 30 days are found directly
  instead of by reading every request in the window, which on a busy app ran
  into the 30-second limit (`query_requests`, `search_requests`, the API and
  the dashboard's requests page).
- Finished days are rewritten once in the background, with every table and
  index in one piece, so reads over 7 or 30 days take a fraction of the disk
  reads. The rows are the same. A day is left alone unless twice its size
  plus 2 GB is free on the disk; `RAILWATCH_COMPACT_DAYS=off` turns it off.
- One route's or job's requests (`get_route`, `explain_route`, `compare`, the
  API, the route and job pages) are found directly, not by walking every
  request of the window. `list_tenants` reads each tenant's p95 from an index.
- Failed, slow (a second or longer), halted, rate-limited and refused
  requests, `security_summary`, `list_jobs` and `list_sessions` read small
  indexes of their own instead of every request in the window. As with
  `path:`, days that exist at the upgrade get them once they are two days old.
- One path's requests (`path:`, `probe:true`) over 7 or 30 days are found
  through a new index. New day files have it; existing ones get it in the
  background once they are two days old, so a window that includes the day of
  the upgrade is fully fast two days later.
- A read stopped at the 30-second limit says so and how to narrow it. It was
  "Internal error" from MCP tools and a 500 elsewhere.
- Detector scans no longer hold the server's shared database connection while
  they read telemetry. On a large install that stopped sign-ins, MCP calls and
  `/up` for up to a minute and a half every ten minutes.
- The dashboard batches application and environment reads. Scheduled
  detector scans select eligible environments in one query.
- Security: `/mcp` and `/api/v1` refuse a request without a valid token
  before reading its body, and `/api/v1` refuses an address after 300 such
  requests a minute, as `/mcp` does. Per-address limits count an IPv6 /64 as
  one client.
- Security: Rails signed values in a path (`<value>--<digest>`, as in Active
  Storage file links) are stored as `[FILTERED]`, whichever client sent them.
- Backups and restores stream through Laravel storage. Compressed objects
  of 8 MiB or more use multipart uploads. Check the bucket permissions and
  prefix requirements in [Self-hosting](docs/SELF-HOST.md) before upgrading.

## v0.3.10 (2026-11-27)

No upgrade steps: `railwatch upgrade` (or re-running install.sh) is
enough. Deploy markers dated before 2000-01-01 UTC or more than a day in
the future are now refused with a 422, so a client posting such a date
starts seeing that refusal. `railwatch open` prints, and no longer opens,
a link that is not on the server it is connected to (for example, when
connected through an SSH tunnel to localhost while the server's public URL
is configured). The `cookie` crate is 0.18.3 (RUSTSEC-2026-0594).

**Security**
- Security: the `railwatch` client commands no longer pass terminal control
  sequences from a server to your terminal. Their text output carries
  strings that lower-trust parties wrote (an app's ingest token writes
  exception titles and profile frames; any account member writes issue
  comments), and those strings could hold escape sequences that redraw the
  screen, set the window title, disguise a link or, on terminals that allow
  it, write the clipboard. Text output, failure messages, `railwatch
  upgrade`'s refusals (which can quote a release that has not been verified
  yet) and `railwatch digest send --dry-run` now show every control
  character other than line feed and tab, every C1 control and the bidi
  override and isolate characters as U+FFFD. `--json` output is unchanged.
- Security: `railwatch open` only hands the desktop opener (`xdg-open`,
  macOS `open`) an http or https link on the scheme, host and port of the
  server it is connected to. It used to open whatever `url` the server
  answered, so a hostile server, or a process answering on the default
  localhost port, could make the desktop open a `file:` path or any
  registered URI scheme. Anything else is printed and not opened.
- Security: `install.sh` (the repository copy, which has no baked
  checksums) no longer skips the cosign check when the release host does
  not serve `SHA256SUMS.sigstore.json`. With cosign installed, a bundle that
  cannot be downloaded now stops the install and shows the download error,
  where it used to say "cosign is not installed" and trust SHA256SUMS as
  served. SHA256SUMS alone is trusted only when cosign is not installed. A
  release's own copy of the script, with its pinned checksums, still
  installs when no bundle is served, and now says so.
- Security: a release page no longer builds a chart of unbounded length. It
  charts its deploy's window (from the deploy to the next one, or now), and
  nothing capped that span, so an app's ingest key could post a deploy dated
  year 0001 and every account member who opened that release page made the
  server build one chart point per 6 hours across two thousand years (about
  3 million JSON objects) on a shared worker. The chart now covers at most
  the window's last 90 days (at most 361 points); the summary still covers
  the whole window. Deploy `timestamp`s before 2000-01-01 UTC or more than a
  day in the future are refused with the same 422 as an unparseable one.
  Deploys already stored with such a date stay, and their pages are bounded.

## v0.3.9 (2026-11-22)

Upgrading: run `railwatch upgrade` (or re-run install.sh) so the systemd
unit is rewritten. The server now reads its own network addresses over a
netlink socket, and the new unit allows `AF_NETLINK`; under an old unit it
cannot read them and refuses every uptime check and alert delivery until
the unit is rewritten (or the allow-private flags are set). After the
upgrade, a monitor pointed at the server's own public address reports
`blocked`, alerts that were stranded as `pending` are marked `failed` and
can be retried, and an identical alert rule is refused. Not verified
before release: the musl binary under the installed unit, and an
end-to-end check on a real host (an external monitor stays up; one on the
host's own public address reports `blocked`). Check both on the first
upgraded host.

**Security**
- Security: the "Logs" and "Users" links on a tenant page and the "View
  distributed trace" link on a request or job page can no longer be set
  from the URL. The environment pages passed every query parameter to the
  page, including the three the server meant to fill in itself
  (`_logs_path`, `_people_path`, `_environment_path`), so a link such as
  `.../tenants/x?_logs_path=https://evil.example/login` made a signed-in
  member's "Logs" button go to another site (in the Inertia JSON and the
  first-visit HTML alike). Query parameters starting with `_` are now
  dropped, and the server sets the three paths itself.
- Fixed: those links work again. The tenant page's "Logs" link opens this
  environment's logs filtered to the tenant (`tenant:<id>`) and "Users"
  opens its users page, both in the current time window; they were empty.
  The trace link is under the environment (`/apps/<a>/envs/<e>/traces/<id>`)
  instead of `/traces/<id>`, which did not exist.
- Security: uptime checks share their 8 slots between accounts in turn.
  The probe loop gave free slots to due monitors in ascending id and
  stopped at the first one it could not seat, and a check holds its slot
  for its whole timeout (up to 30 s) when the target never answers. So one
  account with more slow monitors than slots kept every monitor with a
  higher id, in any account, from ever being checked: a new monitor stayed
  `pending`, never opened an incident and never sent `monitor_down`. Free
  slots now go one monitor per account per round, the account that started
  a check least recently first, and within an account the monitor checked
  least recently first. The 8-slot limit and the timeouts are unchanged, so
  a busy server still delays checks, but no account's monitors wait behind
  another's indefinitely. Nothing to do.
- Security: one account's alerts can no longer delay or silently drop
  another account's. All accounts share one alert outbox, and each delivery
  pass took the 200 oldest due alerts from all of them; alert rules could be
  added any number of times, and each identical copy made its own alert for
  one event. So one account with many duplicate rules on a busy event could
  fill every pass ahead of the others. An alert that had no delivery attempt
  within an hour of being raised was then never claimed, and stayed
  `pending` forever with no error. Three changes:
  - Each pass now takes alerts from every account in turn (every account's
    oldest, then every account's second oldest, and so on), still at most 200.
  - Adding an alert rule that already exists (same application, event,
    filters and integration) is refused with "Event already has an identical
    rule for this application and integration". Existing duplicates are kept
    and still fire; delete them in Settings > Integrations.
  - The one-hour window is unchanged (it is Rails' reconcile window and keeps
    a restored or long-stopped server from sending a flood of stale alerts).
    An alert that ages out without an attempt is now marked `failed` with the
    error "Not delivered: the outbox did not reach it within an hour of being
    raised", and the number is logged as a warning. It shows on the Alerts
    page, where Retry sends it. On the first start after upgrading, alerts
    already stranded that way are marked failed the same way. Nothing to do,
    unless you want to retry them.
- Security: alert webhooks and uptime monitors refuse this server's own
  addresses. The address rule checked fixed reserved ranges only, so a
  public address configured on the server's own network interface passed.
  A request to it is delivered on the machine itself, so an account admin
  could point a monitor at it and learn which ports answer, and whether a
  response contains a given word, for services that a firewall outside the
  machine hides. Every address on the server's interfaces, and the host of
  `RAILWATCH_URL` when it is an IP address, is now refused for both, when a
  monitor or integration is saved and again at every check or delivery
  (refused checks are recorded with cause `blocked`).
  `RAILWATCH_ALLOW_PRIVATE_MONITOR_TARGETS` and
  `RAILWATCH_ALLOW_PRIVATE_ALERT_TARGETS` still allow them. Whether this was
  reachable depends on the host: it applies where the public address is on
  a local interface (common on VPS hosts and with host networking), not
  where the provider translates it outside the machine. A monitor already
  pointing at the server's own address now fails with `blocked`; to keep
  watching the server itself, set the monitor flag.   The server reads its own addresses over a netlink socket, so install.sh
  now adds `AF_NETLINK` to the unit's `RestrictAddressFamilies`; if they
  cannot be read, every target is refused rather than let through.
  `railwatch upgrade` re-runs the installer and rewrites the unit; a server
  whose unit is not rewritten refuses all monitor checks and alert
  deliveries until it is (or until the allow-private flags are set).

## v0.3.8 (2026-11-22)

Upgrading: the first start runs one control-database migration in place
(`security_watcher`), which only adds the security watcher's tables; an
older binary ignores them. The same start deletes watchdog rows of deleted
environments and named servers past the new cap of 500 per environment.
Deploys and source maps over their new limits are trimmed on that
environment's next write. Nothing to do.

**New, off by default**
- The security watcher (docs/security-watcher.md).
  With `security_watcher_file` set, it evaluates each application its
  policy enables every 15 s over the last 15 min, and also as soon as a
  `security.*` event arrives. Fixed detectors cover secret-file probes,
  scanner-shaped 4xx, scripts on browser pages, 401/403 and failed sign-in
  bursts, a spoofed app client, risky and repeated signups, new accounts
  probing privileged pages, and OAuth client registrations. There is one
  incident per client address, and its severity only rises. It sends
  `security_incident` alerts (open, escalate, close) and a daily
  `security_digest`. It runs in shadow mode by default, where alerts go
  only to the configured shadow integration. Incidents are listed by the
  new MCP tools `list_security_incidents` and `get_security_incident` and
  under `/api/v1/.../security_incidents`, all with the `security` scope.
  New control tables; an older binary ignores them.

**Fixes from the 2026-11-22 security audit**
- Security: the watchdog keeps at most 500 named servers per environment.
  Every distinct `server` on an ingested row became a row in the control
  database that every account shares, and nothing ever deleted those rows,
  not even deleting the environment. Each watchdog tick (every 10 s) read
  the whole table and ran one more query per row while holding the one
  control connection, so one ingest token that sent a few batches naming
  200,000 servers made every other account's ingest and dashboard wait
  seconds per tick. Servers past the cap now count for the environment as a
  whole (one warning in the log per environment), and that environment-wide
  entry keeps advancing with every later batch, so the environment is not
  reported silent while its watched servers report; the records themselves
  are stored as before. Rows not seen for a day are deleted, except up to
  500 per environment that are still marked silent (so a server back after
  a long outage still sends its recovery alert). Deleting an environment
  deletes its rows. On the first start after upgrading, rows of deleted
  environments and named servers past the cap (the least recently seen go)
  are deleted, and rows older than a day go on the first tick. Nothing to do.
- Security: `POST /ingest/deploys` and `POST /ingest/kamal` refuse a paused
  environment (409 `{"error":"environment is paused"}`) and one over its
  event quota (402 `{"error":"quota"}`), the same answers the source-map
  upload gives. They used to write to the control database in both states.
  An environment now keeps its 500 newest deploys (by `deployed_at`); saving
  a new one deletes the older ones in the same transaction. Before, every
  new deploy name was a new row of up to about 50 KB in the control
  database, kept forever and outside the disk budget. Deploy history is now
  limited to those 500: the pages and MCP tools read at most the newest
  100, and the API's deploy listing pages back no further than the 500th.
  An environment with more than 500
  deploys is trimmed the next time it records one, not at start. A deploy
  hook posting to a paused environment now gets a 409; the generated Kamal
  hook ignores it, as it ignores every failed call.
- Security: source-map uploads refuse an empty map (422), and an
  environment keeps at most 50,000 files and directories of source maps
  (the 200 MiB byte cap is unchanged). The byte cap did not see directories,
  so empty maps under deep filenames could create any number of them: 200
  uploads left 25,201 directories while every counter read 0. An upload
  that would pass the limit first deletes older deploys' maps, like the
  byte cap, and is refused (507) if it still would not fit. A filename too
  long to write once the map's temporary suffix is added (over 247 bytes)
  is refused (422) before any older deploy's maps are deleted; it used to
  fail with a 500 after pruning them. Existing maps
  are not trimmed at start; an environment over the limit is trimmed by its
  next upload.

**Dependencies**
- url 2.5.9 and form_urlencoded 1.2.3, for RUSTSEC-2026-0592
  (a stack overflow in `Url::origin()` on nested `blob:` URLs). Railwatch
  calls `origin()` only on the configured Google OAuth endpoint, never on a
  caller's URL; the upgrade keeps `cargo audit` clean.

## v0.3.7 (2026-11-21)

Upgrading: the first start runs one control-database migration in place
(`session_token`). It adds a nullable column and nothing on disk moves.
Sessions that exist at upgrade keep working with the cookie they have. If
you have used `railwatch env create` or `env import` on a server where
someone else could create accounts, check which account your environments
are in (see the `env create` entry below).

**Fixes from the 2026-11-21 security audit**
- Security: a password change, an email change and a new API token
  re-check, in the write itself, that the request's session still exists
  and (for the two changes) that the password its challenge was checked
  against is still the user's. Each request loaded the user at its start
  and wrote later, so a request already in flight when a password reset or
  a trusted proxy's takeover of an unverified address committed could set
  a password its sender knew, move the address, or mint a token after the
  old ones were deleted. Such a request is now refused as an invalid
  challenge (a token request is sent to sign in).
- Security: the session cookie now carries a random per-session token
  beside the session id (`sessions.token`, a new nullable column). The id
  is a counter, and a restore from backup puts the counter back while
  `secret_key_base` is kept, so a cookie from before a restore could open
  the session of whoever was given its id afterwards. Sessions that exist
  at upgrade keep working with the cookie they have; every new sign-in gets
  a token, and a cookie without one never opens a session that has one.
  Nothing to do on upgrade or on restore.
- Fixed: about one sign-in and one emailed link in a hundred did not work.
  A signed value is `<value>--<MAC>`, and it was split on the last `--`,
  but `-` is a character of the MAC's own encoding. A MAC that contained
  `--` was cut short and never verified: the session cookie signed nobody
  in (the next attempt did), and a password reset or email verification
  link was "invalid" from the moment it was sent. The format is unchanged;
  existing cookies and links keep working.
- Security: `railwatch env create` and `env import` no longer put an
  environment into an account a user owns. They looked their account up by
  the slug `default` (or `default-<N>d`), and a dashboard user could register
  that slug by naming an account "Default". The next environment the
  operator created from the command line then belonged to that user, who
  read everything sent to it. Dashboard accounts can no longer take those
  slugs, and the CLI only uses an account under that name that has no
  members, creating its own (`default-cli`) when a user already holds it.
  If you have used `env create` on a server where someone else could create
  accounts, check which account your environments are in (Settings >
  Applications in each account, or `railwatch env list`).
- Security: an email verification link only verifies the address it was
  sent to. The link was checked in one database call and `verified` was
  written in another, by user id alone. Replaying a link for an address you
  own while changing the account to an address you do not could, with the
  right timing, mark that second address verified. That defeats the owner's
  way of taking a squatted address back (a password reset only removes the
  squatter's sessions and tokens from an unverified row) and lets the
  owner's first Google sign-in link onto the squatter's account. The write
  now names the address the link proved.
- Security: a browser error's user agent needs the `security` scope
  everywhere. `get_issue`, `investigate_issue`, `GET /api/v1/issues/:id` and
  the exceptions of `GET /api/v1/.../executions/:id` returned an exception's
  stored `context` whole, and for a JavaScript error that includes
  `context.browser.user_agent`. A token without the scope got it there while
  every request row withheld the same value. That one key is now left out
  without the scope; the rest of the context is unchanged.
- Security (trusted proxy, off by default): for a request the proxy signs
  for an email that is already a user here, Settings > Sessions lists and
  ends only the proxy's own session row (it listed every session of that
  user with its user agent and IP address, and could end any of them), and
  deleting the user is refused through the proxy. Before this, a user who signs in with Google could be
  deleted through the proxy, from every account, because the proxy's
  freshly created session row counted as a recent authentication.
- Security (trusted proxy with open sign-up): when the proxy vouches for
  an address that an unverified user already holds, that user's password,
  sessions and tokens are replaced before the proxy's membership is
  attached, as a password reset does. Before this, someone who had
  registered a colleague's address kept their own sign-in and gained the
  colleague's role in the proxy's account.
- Security: a sign-in no longer holds the control database while it
  checks the password. The check is bcrypt, a few hundred milliseconds by
  design, and every ingest request and page waits on that one connection,
  so a handful of sign-in attempts at once could stall telemetry for every
  account. A password changed during the check ends that sign-in.

**Dependencies**
- rusqlite 0.43, sha2, md-5 and chacha20poly1305 0.11, hmac
  0.13, bcrypt 0.19, jsonwebtoken 12, croner 4, toml 1,
  base64 0.23, getrandom 0.4 and sigstore 0.16 (#99); lucide-react 1.74 and
  jsdom 31 (#82). Signed cookies, stored integration secrets and password
  hashes from earlier versions still read.

## v0.3.6 (2026-11-20)

Upgrading: no migrations and nothing on disk changes.

**Fixes from the second GA hunt**
- `/up` reads the control database at most once a second. It is public and
  comes before every rate limit, so a flood of health checks no longer
  becomes a flood of reads on the connection every account shares (second
  GA hunt, P1).
- A source-map upload that authenticated just before its environment was
  deleted is refused with 410 instead of recreating the deleted
  environment's directory (second GA hunt, P2).

**Dependencies**
- Frontend: Inertia 2.3.29, Tailwind 4.3.5, Vite 8.3.8, recharts 3.11.0 and
  other minor updates. CI actions: pnpm/action-setup, install-action (minor),
  cosign-installer and action-gh-release (patch) updates.

## v0.3.5 (2026-11-19)

Upgrading: the first start runs three control-database migrations in place
(`trusted_proxy`, `api_tokens.role_ceiling`, `retired_environment_slugs`).
They only add a table, a nullable column and a trigger, and nothing on disk
moves. An existing trusted proxy is bound to the server's lowest account,
the one it granted before. A recreated environment now gets a `-2` slug,
because a deleted environment's slug is never reused.

**Security fixes from the 2026-11-19 GA review**
- lettre 0.11.23 → 0.11.24 (RUSTSEC-2026-0560 to 0565). An exception
  message with a bare CR or LF could end an email alert's DATA early on a
  lenient SMTP relay and run its own SMTP commands on the server's session.
  Issue titles in email alerts and the weekly digest are now also put on one
  line, and an email integration's recipient must be one plain address
  (checked when it is set or the integration is enabled, so an older one
  can still be disabled or deleted).
- Trusted proxy (railwatch-sidecar): a proxied user stays in the proxy's
  account with the role the proxy signed. They can no longer switch into,
  create, delete or mint tokens for the user's other accounts, and an owner
  signed as `member` acts as a member. The proxy's account is now stored
  (`railwatch setup` binds the account it creates; an existing data dir is
  bound to its lowest account on upgrade). If it is deleted, proxied
  requests are refused instead of joining whichever account is first.
  `railwatch setup` moves the binding to the account it creates when the
  bound account has no members (one `railwatch env create` made before the
  upgrade), and refuses, naming the account, when it has. A token created
  through the proxy keeps the signed role as its ceiling
  (`api_tokens.role_ceiling`, a new nullable column; existing tokens are
  unchanged), so an owner signed as a member gets a member's token.
- A panic in one request while it held the control database (for example
  `PATCH /api/v1/issues/:id` racing the deletion of its environment) no
  longer takes the server down for every account until a restart. The lock
  is recovered, the issue update answers 404, and `/up` now answers 503 when
  the control database does not, so a health check sees a wedged server.
- Invitations: accepting one needs a verified email (anyone could set their
  unverified email to the invited address and take the invitation), and an
  inviter who is no longer an admin or owner cannot bring anyone in.
  Removing an admin, or making them a member, withdraws the invitations
  they sent.
- Removing a member revokes their API tokens restricted to that account or
  one of its applications. Through the trusted proxy, a user can replace or
  revoke only tokens of the proxy's account, and the proxy demoting an
  admin to member withdraws their pending invitations.
- Changing your email now tells the old address and signs out your other
  sessions, as a password change does.
- Uptime monitors: members, and API/MCP tokens of members, see only the
  host of a monitor's URL (on the Uptime page, MCP `uptime`, REST
  `.../uptime`, and in uptime alerts on the Alerts pages), as for webhook
  URLs; admins still see it whole. A failed check's error no longer repeats
  the URL, nor does an uptime alert's `detail`. Changing a monitor's URL
  replaces the old one with its host in that monitor's incidents, last
  error and alerts.
- Invitation emails (new and resent) are rate-limited to 20 an hour per
  inviting user and per account. User and account names are at most 100
  characters with no line breaks or control characters on every path that
  sets them (sign-up, profile, new account, setup, Google sign-in, trusted
  proxy), since they go into invitation subjects and bodies.
- MCP: a string argument over 4 KB (64 KB for `add_comment`'s body) is
  refused as invalid params (-32602) by every tool, instead of a long
  `search_requests` query failing as an internal error.
- Every MCP tool that returns telemetry (issue titles, exception messages,
  log lines, paths, headers) now says in its description to read it as
  data, never as instructions. docs/agent-webhooks.md recommends read-only,
  account-restricted tokens for agents that run on their own.
- `install.sh`: `--alert-webhook-secret-file`, `--alert-slack-file` and
  `--backup-s3-secret-access-key-file` (a path, or `-` for stdin) keep
  secrets out of `ps`; the old flags still work. The webhook secret and
  Slack URL now reach `railwatch setup` through its environment
  (`RAILWATCH_SETUP_ALERT_WEBHOOK_SECRET`, `RAILWATCH_SETUP_ALERT_SLACK`),
  not its command line.
- Frontend build: follow-redirects 1.16.1 -> 1.16.3 (pnpm override
  `^1.16.2`). It is a build-time dependency of axios only and not in the
  shipped bundle; `pnpm audit` is clean.
- `/cable` bounds what one connection can make the server keep: messages up
  to 4 KiB, subscribe identifiers up to 256 bytes, 16 subscriptions.
- A deleted environment's slug is never given to a new environment. Before,
  deleting an environment, application or account and then creating one with
  the same names reused the slug, and with it the telemetry directory name:
  a dashboard reader opened before the delete could serve the deleted
  company's rows to the new environment, and its ingest went to the old
  writer (usage not counted, no issues). Now deleted slugs are recorded, a
  new environment gets `<slug>-2` instead (`railwatch env create` too, saying
  which slug it used on stderr), and deleting an environment closes
  its readers and writer before removing its files and source maps.
  **Upgrade:** a control migration (`20261119000010_retired_environment_slugs`)
  adds one table and a trigger; nothing on disk moves. At start, telemetry
  and source map directories that no environment owns, and backup objects
  that none owns (after each backup pass), have their slugs retired too.
- `MAX_DATA_BYTES` on a server with several accounts is shared fairly: an
  account that grows past its share loses its own oldest days first and is
  the only one refused (503) when nothing older is left. Before, one
  account's burst deleted every other account's history and blocked their
  ingest. One account behaves as before (docs/SELF-HOST.md, "Disk budget").
- `/ingest/sourcemaps` is bounded: refused while the environment is paused
  (409) or over quota (402), 600 uploads a minute per environment, the 10
  newest deploys and 200 MiB per environment (the deploys uploaded to
  least recently are pruned first; an upload that cannot fit even then gets
  507 and prunes nothing). Uploads to one environment are serialised, so
  parallel uploads never fail on a deploy another one is pruning. Source maps
  count toward `MAX_DATA_BYTES`, and deleting an environment, application or
  account deletes them. Before, an ingest token could fill the disk with
  maps, paused or not, and they outlived their environment.
- Dashboard, API and MCP reads stop after 30 seconds per request (SQLite
  interrupts the query and the request fails), so one tenant's runaway query
  cannot hold the read connections that all tenants share.
- The per-address limits in front of `/ingest` (`RATE_LIMIT_IP`) and `/mcp`
  (300 a minute) count only requests that fail to authenticate. An
  authenticated request counts toward its environment (ingest) or token
  (MCP, 300 a minute). Before, customers sharing an egress address (a PaaS,
  CI, a NAT) used up each other's limit.
- A bare-binary install no longer leaves the data dir readable by other
  local users: every command creates directories 0700 and files 0600
  whatever the shell's umask (the installer and the Docker image already
  did). `railwatch doctor` warns about a data dir, control DB or telemetry
  directory that other users can read; `chmod -R go-rwx <data dir>` fixes
  one made by an older version.
- Grouping an exception into an issue, or changing an issue's status, no
  longer panics when the issue (or its environment) was deleted a moment
  earlier. That panic ran while holding the control database lock and could
  take the server down for every account. That batch now fails cleanly and
  is retried, and the status change does nothing.

## v0.3.4 (2026-11-18)

- The server builds for macOS again. Two Linux-only calls added in v0.3.1
  (`prctl` for transparent huge pages, and `RUSAGE_THREAD` in the ingest-floor
  bench) are now Linux-only, so the railwatch-sidecar gem's macOS builds work.
  Linux behaviour is unchanged. CI now type-checks every binary on macOS.

## v0.3.3 (2026-11-18)

**Security fixes from the 2026-11 review**
- `GET /api/v1/.../executions/:id` leaves out the client IP, user agent and
  `X-Forwarded-For` unless the token has the `security` scope, as MCP's
  `get_execution` already did.
- MCP `list_alerts` with a token restricted to one application lists only
  that application's alerts and issues.
- Integrations: members see only the host of a webhook URL (admins still see
  it whole), and delivery errors no longer include the destination URL.
- Without SMTP, the log line for an unsent email has the recipient and
  subject only, never the reset, verification or invitation link.
- Deleting an account, application or environment with issues, alerts or
  integrations no longer fails on a foreign key; everything under it goes.
- Adding a member always sends an invitation, also to someone who already
  has a user, and the reply no longer says whether they did.
- With open sign-up, a password reset to an address taken by someone
  else's unverified sign-up hands the account to the address's owner:
  verified, the other party's sessions and tokens removed.
- A password reset link is bound to the address it was sent to as well as
  the password: changing your email makes an earlier link stop working, so
  it can no longer verify the new address.
- `RAILWATCH_TRUST_PROXY`: one client-address rule for the dashboard, MCP
  and ingest. `X-Forwarded-For` is read only from a loopback or private
  peer (the proxy in front), and the client is its right-most entry, what
  that proxy saw. Private entries are not skipped, so a LAN client cannot
  pick its own rate-limit address. Name further proxies of a chain in the
  new `RAILWATCH_TRUSTED_PROXIES` (docs/SELF-HOST.md).
- Opening an email verification link is rate-limited (20 an hour per
  client) and no longer reads every user.
- Pages send `script-src 'self'` with the dark-mode script's hash,
  `connect-src 'self'` and `form-action 'self'` in their CSP.
- Alert delivery ignores `HTTPS_PROXY`/`ALL_PROXY`, so a proxy cannot route
  around the SSRF guard.
- `railwatch doctor` masks the SMTP username.

## v0.3.2 (2026-11-18)

- **Moving to a new host name**: `RAILWATCH_REDIRECT_HOSTS` lists old names
  whose pages 308 to `RAILWATCH_URL` (same path and query), while
  telemetry, the API, MCP and the live channel keep answering on them.
  Railwatch Cloud now lives at app.railwatch.dev, with railwatch.rebulk.com
  redirecting.

## v0.3.1 (2026-11-18)

- **Docker image**: `ghcr.io/rebulk/railwatch:vX.Y.Z` and `:latest`, for
  x86_64 and arm64, published by the release workflow from the release's
  own tarballs (checked against SHA256SUMS) and signed with cosign
  keyless. No shell, runs as uid 10001, data in `/data`, plain HTTP on
  :8790 for your proxy. docs/SELF-HOST.md, "Docker".
- install.sh: with no terminal to ask for the admin password (a
  container, cloud-init, CI), it now says to pass `--password-file` or
  `--password-stdin` instead of failing with "cannot open /dev/tty".
- Docs: the gem that runs this server inside a Rails app is now
  `railwatch-sidecar` (renamed from `railwatch-server`).

## v0.3.0 (2026-11-16)

This is the first release since railwatch.rebulk.com moved off Rails, and
since the decision that this is the one Railwatch server. The Rails app
(railwatch-cloud) is now a frozen reference.

**Memory and scale** (2 threads / 4 GiB: 250 apps -> 500; docs/SCALE.md)
- Memory per tenant is about 3.5x smaller: steady private memory per app
  fell from 8.8 to 2.5 MiB (10 -> 100 apps). At 500 apps on 2 threads /
  4 GiB the server holds steady at about 1.5 GiB of private memory, where
  v0.2.x was killed at the cap (docs/SCALE.md).
- Server memory is bounded: idle connections close, and readers and rollup
  accumulators are capped across tenants (#90).
- Each tenant's memory is fixed at the root. There is no per-batch
  savepoint, so private memory stays flat at 500 apps instead of growing
  until the cap (#92).
- WAL checkpoints move off the ingest writer to one background
  checkpointer thread, with a cap: past 8000 pages (32 MB) the writer
  checkpoints inline, as SQLite's autocheckpoint would. The cap is best
  effort: a long reader that pins frames, or a failed checkpoint, can
  leave a WAL above it, as with the autocheckpoint (#92, docs/PERF.md
  "Background checkpointer").
- No transparent huge pages for the server process: `PR_SET_THP_DISABLE`,
  the same as `MIMALLOC_ALLOW_THP=0`. On a THP-`always` host this about
  halves memory under ingest (#89).
- Faster ingest: parsing takes 9-12% less CPU per event (#89), and the
  writer thread's CPU per 1k events fell from 34.5 to 20.8 ms at one batch
  per transaction. At 50 apps the server took 17,211 events/s, against
  13,889 before (#92).
- Dashboard reads by day open only the day files inside the window, not
  every file the tenant has (#87).
- New tenant files make seven indexes partial, at 0.82 -> 0.79 GB per
  million events. Existing files are not altered (#86, DIFFERENCES #16).

**Features**
- Uptime monitors with incidents, alerts and a public status page (#75; also
  in v0.2.19).

**Security**
- rusqlite 0.41 and rustix 1.1.6 for two RustSec advisories (#84).

**Docs and benchmarks**
- Rails vs Rust: 3 runs each, the full server on both sides
  (docs/RAILS-VS-RUST.md, #88). App-count scale test on 2 threads / 4 GiB
  (docs/SCALE.md, #91).
- The marketing site moved to railwatch.dev as a static build (#79).

**Upgrading** from v0.2.x: `sudo railwatch upgrade`. Behind kamal-proxy,
copy the new binary to `bin/railwatch.new` first, then run `railwatch-swap`.
Without `railwatch.new` it only restarts the current binary
(deploy/kamal-proxy/README.md). The control DB gains the uptime tables (migration 4,
applied on start). Telemetry files need no migration.

## v0.2.19 (2026-11-01)
- Uptime monitors with incidents, alerts and a public status page (#75).

## v0.2.18 (2026-10-29)
- Filters fail visibly: `a|b` alternatives, errors for unknown keys and
  values, `get_execution` by id alone (#71).

## v0.2.17 (2026-10-28)
- Session journeys across tabs (#70).

Earlier releases: see the
[GitHub releases](https://github.com/Rebulk/railwatch-rs/releases).
