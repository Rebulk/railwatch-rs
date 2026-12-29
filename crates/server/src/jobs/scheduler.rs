//! The embedded server owns shutdown and the timers. A timer invokes a
//! named Laravel tick in its own application context and waits for it to
//! finish before running it again. Dispatch synchronously so a slow pass
//! cannot build a second queue of work ahead of the durable SQLite outbox.

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use laravel::container::{Inject, Registrar};
use laravel::queue::{Queueable, job};
use laravel::task::{self, Ticks};
use tokio::sync::watch;

use super::backup_watch::BackupWatch;
use super::{SCANS, TenantWork, detectors, environments, schedule, try_scan_targets, uptime, watchdog, weekly_digest};
use crate::alerts::{self, OutboxHealth};
use crate::control::Control;
use crate::followups::Background;
use crate::time;

// The application belongs to Control. Holding the worker strongly in its
// container would keep Control and the tenant sender alive past shutdown.
#[derive(Default)]
struct Active {
    worker: Mutex<Weak<Worker>>,
}

impl Active {
    fn get(&self) -> laravel::Result<Arc<Worker>> {
        self.worker.lock().unwrap().upgrade().ok_or_else(|| failed("scheduler is not running"))
    }
}

pub fn register(services: &mut Registrar) {
    services.instance(Active::default());
}

pub(super) fn failed(error: impl std::fmt::Display) -> laravel::Error {
    laravel::Error::msg(error.to_string())
}

fn deadman_error(error: reqwest::Error) -> reqwest::Error {
    error.without_url()
}

fn now_secs() -> i64 {
    time::now_micros() / 1_000_000
}

struct Worker {
    control: Arc<Control>,
    bg: Background,
    tenants_dir: PathBuf,
    probes: tokio::sync::Mutex<uptime::Probes>,
    outbox: OutboxHealth,
    silence: i64,
    deadman: Option<(String, reqwest::Client)>,
    last_ping: AtomicI64,
    backups: Option<Arc<BackupWatch>>,
}

impl Worker {
    async fn attach(control: Arc<Control>, bg: Background, tenants_dir: PathBuf, backups: Option<Arc<BackupWatch>>) -> Arc<Self> {
        let deadman = std::env::var("RAILWATCH_DEADMAN_URL")
            .ok()
            .filter(|u| !u.is_empty())
            .and_then(|url| reqwest::Client::builder().timeout(Duration::from_secs(10)).build().ok().map(|http| (url, http)));
        let worker = Arc::new(Self {
            control,
            bg,
            tenants_dir,
            probes: tokio::sync::Mutex::new(uptime::Probes::new()),
            outbox: OutboxHealth::default(),
            silence: watchdog::silence_secs(),
            deadman,
            last_ping: AtomicI64::new(0),
            backups,
        });
        let active = worker.control.application().resolve::<Active>().await;
        *active.worker.lock().unwrap() = Arc::downgrade(&worker);
        worker
    }

    fn send(&self, work: TenantWork) -> laravel::Result<()> {
        self.bg.work.send(work).map_err(|_| failed("tenant worker disconnected"))
    }

    async fn watchdog(&self) -> laravel::Result<()> {
        let (control, hb, silence) = (self.control.clone(), self.bg.heartbeats.clone(), self.silence);
        let stuck = task::spawn_blocking(move || {
            let conn = control.conn();
            watchdog::check(&conn, &hb, time::now_micros(), silence)?;
            // The check persisted the heartbeats. Older servers are no longer watched.
            hb.forget_before(time::now_micros() - watchdog::WATCH_WINDOW_SECS * 1_000_000);
            Ok::<_, rusqlite::Error>(alerts::outbox::stuck(&conn, 600).unwrap_or(true))
        })
        .await
        .map_err(failed)?
        .map_err(failed)?;

        let Some((url, http)) = &self.deadman else { return Ok(()) };
        let now = now_secs();
        if now - self.last_ping.load(Ordering::Relaxed) < 30 {
            return Ok(());
        }
        // If there have been commits in the last ten minutes, the newest
        // must be under two minutes old. Stop pinging for a wedged writer.
        let last_commit = self.bg.heartbeats.last_commit_micros.load(Ordering::Relaxed) / 1_000_000;
        let ingest_ok = last_commit == 0 || now - last_commit > 600 || now - last_commit <= 120;
        let outbox_ok = !stuck && now - self.outbox.last_pass.load(Ordering::Relaxed) <= 60;
        let target = if !outbox_ok {
            format!("{}/fail", url.trim_end_matches('/'))
        } else if ingest_ok {
            url.clone()
        } else {
            return Ok(());
        };
        self.last_ping.store(now, Ordering::Relaxed);
        if let Err(e) = http.get(target).send().await {
            tracing::warn!(error = %deadman_error(e), "dead-man ping failed");
        }
        Ok(())
    }
}

impl Worker {
    async fn backup_watch(&self) -> laravel::Result<()> {
        let Some(watch) = self.backups.clone() else { return Ok(()) };
        let control = self.control.clone();
        task::spawn_blocking(move || watch.check(&control.conn(), now_secs())).await.map_err(failed)?.map_err(failed)?;
        Ok(())
    }
}

#[derive(Queueable)]
struct DeliverAlerts;

#[job(name = "railwatch.deliver_alerts")]
impl DeliverAlerts {
    async fn handle(self, active: Inject<Active>) -> laravel::Result<()> {
        let worker = active.get()?;
        let n = alerts::deliver_pass(&worker.control, &worker.tenants_dir).await.map_err(failed)?;
        worker.outbox.last_pass.store(now_secs(), Ordering::Relaxed);
        if n > 0 {
            tracing::info!(alerts = n, "alerts delivered or retried");
        }
        Ok(())
    }
}

#[derive(Queueable)]
struct WeeklyDigest;

#[job(name = "railwatch.weekly_digest")]
impl WeeklyDigest {
    async fn handle(self, active: Inject<Active>) -> laravel::Result<()> {
        let worker = active.get()?;
        let report = weekly_digest::run_once(worker.control.clone(), worker.tenants_dir.clone(), time::now_micros()).await;
        if report.failed > 0 {
            return Err(failed(format!("{} weekly digest failures", report.failed)));
        }
        Ok(())
    }
}

#[derive(Copy, Clone, serde::Deserialize, serde::Serialize)]
enum Operation {
    Rollup,
    Drain,
    Scan(usize),
    Quota,
    Prune,
    AutoResolve,
}

#[derive(Queueable)]
struct Maintenance {
    operation: Operation,
}

#[job(name = "railwatch.maintenance")]
impl Maintenance {
    async fn handle(self, active: Inject<Active>) -> laravel::Result<()> {
        let worker = active.get()?;
        task::spawn_blocking(move || self.run(&worker, now_secs())).await.map_err(failed)?
    }

    fn run(self, worker: &Worker, now: i64) -> laravel::Result<()> {
        let control = &worker.control;
        match self.operation {
            Operation::Rollup => {
                let hour = now - now.rem_euclid(3600);
                for e in environments(control, None).map_err(failed)? {
                    if e.paused || e.last_seen_micros.is_none_or(|l| l <= (now - 7200) * 1_000_000) {
                        continue;
                    }
                    worker.send(TenantWork::Recompute { env: e.id, slug: e.slug.clone(), buckets: vec![hour, hour - 3600] })?;
                    let floor = now - e.retention_days * 86_400;
                    worker.send(TenantWork::RecomputeSessions {
                        env: e.id,
                        slug: e.slug,
                        buckets: vec![hour, hour - 3600],
                        retention_floor: floor - floor.rem_euclid(3600),
                    })?;
                }
            }
            // Both apply to all environments, including paused ones.
            Operation::Drain | Operation::Prune => {
                for e in environments(control, None).map_err(failed)? {
                    worker.send(if matches!(self.operation, Operation::Drain) {
                        TenantWork::Drain { env: e.id, slug: e.slug }
                    } else {
                        TenantWork::Prune { env: e.id, slug: e.slug }
                    })?;
                }
            }
            Operation::Scan(index) => {
                let scan = SCANS.get(index).ok_or_else(|| failed("unknown detector"))?;
                for (id, slug) in try_scan_targets(control, scan, now).map_err(failed)? {
                    let control = control.clone();
                    worker.send(TenantWork::With {
                        env: id,
                        slug,
                        f: Box::new(move |read, _write| {
                            let found = control.own_conn().map_err(|e| e.to_string()).and_then(|own| (scan.run)(&own, read, id, now));
                            if let Err(err) = found {
                                tracing::error!(task = scan.name, environment = id, error = %err, "detector failed");
                            }
                        }),
                    })?;
                }
            }
            Operation::Quota => {
                detectors::quota_check(&control.conn(), control.enforces_quota(), now).map_err(failed)?;
            }
            Operation::AutoResolve => {
                detectors::auto_resolve(&control.conn(), now).map_err(failed)?;
            }
        }
        Ok(())
    }
}

#[derive(Copy, Clone)]
enum Action {
    Maintain(Operation),
    Alerts,
    Digest,
    Watchdog,
    Backups,
    Probes,
}

#[derive(Copy, Clone)]
struct Recurring {
    name: &'static str,
    interval: Duration,
    immediate: bool,
    calendar: Option<&'static str>,
    action: Action,
}

fn recurring() -> impl Iterator<Item = Recurring> {
    use Action::*;
    use Operation::*;
    let every = |name, seconds, immediate, action| Recurring { name, interval: Duration::from_secs(seconds), immediate, calendar: None, action };
    [
        every("rollup_catchup", 300, false, Maintain(Rollup)),
        every("drain_ingest_followups", 60, false, Maintain(Drain)),
        every("quota_check", 900, false, Maintain(Quota)),
        every("uptime_probes", uptime::TICK.as_secs(), true, Probes),
        every("reconcile_alert_deliveries", 5, true, Alerts),
        every("watchdog", 10, true, Watchdog),
        every("backup_watch", 60, false, Backups),
        // An install that's regularly offline at 03:00 still needs a prune.
        Recurring { calendar: Some("every day at 3am"), ..every("prune_telemetry", 86_400, true, Maintain(Prune)) },
        Recurring { calendar: Some("every day at 4am"), ..every("auto_resolve_issues", 86_400, false, Maintain(AutoResolve)) },
        Recurring { calendar: Some(weekly_digest::SCHEDULE), ..every("weekly_digest", 7 * 86_400, false, Digest) },
    ]
    .into_iter()
    .chain(SCANS.iter().enumerate().map(move |(index, scan)| every(scan.name, scan.every_secs, false, Maintain(Scan(index)))))
}

pub fn ticks(ticks: &mut Ticks, _: &laravel::config::Config) {
    for entry in recurring() {
        let tick = ticks
            .every(entry.interval, move |active: Inject<Active>| async move {
                match entry.action {
                    Action::Maintain(operation) => Maintenance { operation }.dispatch_sync().await,
                    Action::Alerts => DeliverAlerts.dispatch_sync().await,
                    Action::Digest => WeeklyDigest.dispatch_sync().await,
                    Action::Watchdog => active.get()?.watchdog().await,
                    Action::Backups => active.get()?.backup_watch().await,
                    Action::Probes => {
                        let worker = active.get()?;
                        worker.probes.lock().await.run(&worker.control).await
                    }
                }
            })
            .name(entry.name);
        if entry.immediate {
            tick.immediately();
        }
    }
}

impl Recurring {
    async fn drive(self, worker: Arc<Worker>, mut shutdown: watch::Receiver<bool>) {
        let mut timer = tokio::time::interval(self.interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        if !self.immediate {
            timer.tick().await;
        }
        let mut immediate = self.immediate;
        loop {
            let wait = async {
                if let Some(calendar) = self.calendar {
                    if !immediate {
                        let next = schedule::next_after(calendar, now_secs()).expect("valid recurring UTC schedule");
                        // Recheck the wall clock hourly even for a weekly job.
                        while let remaining @ 1.. = next - now_secs() {
                            tokio::time::sleep(Duration::from_secs(remaining.min(3600) as u64)).await;
                        }
                    }
                    immediate = false;
                } else {
                    timer.tick().await;
                }
            };
            tokio::select! {
                biased;
                _ = shutdown.changed() => return,
                _ = wait => {}
            }
            // A shutdown in the middle of a job must let the job finish.
            if let Err(error) = worker.control.application().tick(self.name).await {
                tracing::error!(task = self.name, %error, "scheduled job failed");
            }
        }
    }
}

/// Runs inside the existing server process, with the same cancellation
/// signal as the listener. Waits for running passes before releasing the
/// last tenant work sender and allowing the rollup thread to drain.
pub async fn scheduler(control: Arc<Control>, bg: Background, tenants_dir: PathBuf, backups: Option<Arc<BackupWatch>>, shutdown: watch::Receiver<bool>) {
    let worker = Worker::attach(control, bg, tenants_dir, backups).await;
    let mut timers = tokio::task::JoinSet::new();
    for entry in recurring() {
        timers.spawn(entry.drive(worker.clone(), shutdown.clone()));
    }
    while let Some(result) = timers.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "scheduled task stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn deadman_failures_omit_the_ping_url() {
        let error = reqwest::Client::new().get("file:///private-path?key=private-query").send().await.unwrap_err();
        assert!(error.url().is_some());
        let sanitized = deadman_error(error);
        assert!(sanitized.url().is_none());
        assert!(!sanitized.to_string().contains("private"));
    }

    fn control() -> Arc<Control> {
        Arc::new(Control::open(std::path::Path::new(":memory:")).unwrap())
    }

    async fn attach(control: &Arc<Control>) -> (Arc<Worker>, mpsc::Receiver<TenantWork>) {
        let (work, receiver) = mpsc::channel();
        let bg = Background { work, heartbeats: Default::default() };
        let worker = Worker::attach(control.clone(), bg, PathBuf::new(), None).await;
        (worker, receiver)
    }

    #[tokio::test]
    async fn the_backup_tick_makes_the_alert() {
        let dir = std::env::temp_dir().join(format!("rw-backup-tick-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(crate::storage::backup::last_ok_path(&dir), format!("{}\n", now_secs() - 4_000)).unwrap();
        let c = control();
        let env = c.create("shop", &"0".repeat(64), 30).unwrap().id;
        c.with(|x| {
            x.execute_batch(&format!(
                "INSERT INTO integrations (id, account_id, created_at, enabled, kind, name, settings, updated_at)
                   SELECT 1, ap.account_id, 't', 1, 'webhook', 'x', '{{}}', 't' FROM environments e JOIN applications ap ON ap.id = e.application_id WHERE e.id = {env};
                 INSERT INTO alert_rules (application_id, created_at, event, filters, integration_id, updated_at)
                   SELECT application_id, 't', 'new_issue', '{{}}', 1, 't' FROM environments WHERE id = {env};"
            ))
        })
        .unwrap();
        let slug: String = c.with(|x| x.query_row("SELECT slug FROM accounts", [], |r| r.get(0))).unwrap();
        let watch = BackupWatch::new(dir.clone(), 300, Some(slug), Default::default(), now_secs() - 1_000);
        let (work, _receiver) = mpsc::channel();
        let _worker = Worker::attach(c.clone(), Background { work, heartbeats: Default::default() }, PathBuf::new(), Some(watch)).await;
        for _ in 0..2 {
            c.application().tick("backup_watch").await.unwrap();
        }
        let events: Vec<String> = c.with(|x| x.prepare("SELECT event FROM alerts")?.query_map([], |r| r.get(0))?.collect()).unwrap();
        assert_eq!(events, ["backups_stopped"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn laravel_jobs_preserve_paused_tenants_and_dispatch_both_rollups() {
        let c = control();
        let active = c.create("active", &"a".repeat(64), 30).unwrap().id;
        let paused = c.create("paused", &"b".repeat(64), 30).unwrap().id;
        c.conn()
            .execute("UPDATE environments SET last_seen_at = ?, paused_at = CASE WHEN id = ? THEN ?1 END", rusqlite::params![crate::control::now_db(), paused])
            .unwrap();
        let (_worker, rx) = attach(&c).await;
        let app = c.application();
        app.tick("prune_telemetry").await.unwrap();
        app.tick("drain_ingest_followups").await.unwrap();
        app.tick("rollup_catchup").await.unwrap();
        for id in [active, paused] {
            assert!(matches!(rx.try_recv(), Ok(TenantWork::Prune { env, .. }) if env == id));
        }
        for id in [active, paused] {
            assert!(matches!(rx.try_recv(), Ok(TenantWork::Drain { env, .. }) if env == id));
        }
        let TenantWork::Recompute { env, buckets, .. } = rx.try_recv().unwrap() else { panic!("expected rollup") };
        assert_eq!(env, active);
        assert_eq!(buckets, [buckets[0], buckets[0] - 3600]);
        assert!(matches!(rx.try_recv(), Ok(TenantWork::RecomputeSessions {env, buckets: periods, retention_floor, ..})
            if env == active && periods == buckets && retention_floor == buckets[0] - 30 * 86_400));
        assert!(rx.try_recv().is_err(), "a paused environment was scheduled for rollups");
    }

    /// The control connection is one lock for the whole server. A scan that
    /// held it while reading telemetry stopped everything else meanwhile.
    #[tokio::test]
    async fn a_scan_runs_while_the_control_connection_is_in_use() {
        let dir = std::env::temp_dir().join(format!("rw-scan-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Arc::new(Control::open(&dir.join("control.sqlite3")).unwrap());
        c.create("active", &"a".repeat(64), 30).unwrap();
        c.conn().execute("UPDATE environments SET last_seen_at = ?", [crate::control::now_db()]).unwrap();
        let (_worker, rx) = attach(&c).await;
        c.application().tick("scheduled_task_check").await.unwrap();
        let Ok(TenantWork::With { f, .. }) = rx.try_recv() else { panic!("expected the scan") };
        let in_use = c.conn();
        let (done, finished) = mpsc::channel();
        let file = dir.join("tenant.sqlite3");
        std::thread::spawn(move || {
            let (read, write) = (crate::tenants::open_tenant(&file).unwrap(), crate::tenants::open_tenant(&file).unwrap());
            f(&read, &write);
            done.send(()).unwrap();
        });
        assert!(finished.recv_timeout(Duration::from_secs(20)).is_ok(), "the scan waited for the shared connection");
        drop(in_use);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_scan_requires_matching_rules_and_dispatches_only_once_per_tenant() {
        let c = control();
        let active = c.create("active", &"a".repeat(64), 30).unwrap().id;
        c.create("unconfigured", &"b".repeat(64), 30).unwrap();
        for target in ["GET /", "GET /about"] {
            c.conn().execute(
                "INSERT INTO thresholds (environment_id, \"limit\", target, target_kind, created_at, updated_at) VALUES (?, 10, ?, 'route', '2026-01-01', '2026-01-01')",
                rusqlite::params![active, target],
            ).unwrap();
        }
        let (_worker, rx) = attach(&c).await;
        for scan in SCANS {
            c.application().tick(scan.name).await.unwrap();
        }
        assert!(matches!(rx.try_recv(), Ok(TenantWork::With { env, .. }) if env == active));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_stopped_scheduler_releases_its_sender_and_jobs_cannot_cross_applications() {
        let a = control();
        let b = control();
        a.create("first", &"a".repeat(64), 30).unwrap();
        b.create("second", &"b".repeat(64), 30).unwrap();
        let (first, rx) = attach(&a).await;
        let (second, other) = attach(&b).await;
        b.application().tick("drain_ingest_followups").await.unwrap();
        assert!(matches!(other.try_recv(), Ok(TenantWork::Drain { slug, .. }) if slug == "second"));
        drop(first);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)));
        assert!(a.application().tick("drain_ingest_followups").await.is_err());
        drop(other);
        assert!(b.application().tick("drain_ingest_followups").await.is_err());
        b.application().tick("reconcile_alert_deliveries").await.unwrap();
        assert!(second.outbox.last_pass.load(Ordering::Relaxed) > 0);
    }

    /// RAILWATCH_BENCH_SCANS=1 cargo test -p railwatch-server --lib detector_selection -- --nocapture
    #[test]
    fn detector_selection_matches_per_environment_checks_in_one_statement() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::atomic::AtomicUsize;
        use std::time::Instant;

        let c = control();
        c.create("active", &"a".repeat(64), 30).unwrap();
        c.conn()
            .execute_batch(
                r#"
            WITH RECURSIVE nums(i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM nums WHERE i < 1000)
            INSERT INTO environments (application_id, name, slug, token_digest, token_prefix, created_at, updated_at)
            SELECT 1, 'e'||i, 'e'||i, printf('%064x',i), 'test', '2026-12-01', '2026-12-01' FROM nums;
            INSERT INTO thresholds (environment_id, "limit", target_kind, created_at, updated_at)
            SELECT id, 1, 'route', '2026-12-01', '2026-12-01' FROM environments WHERE id % 10 = 0;
        "#,
            )
            .unwrap();
        let scan = SCANS.iter().find(|s| s.name == "performance_scan").unwrap();
        let baseline = || {
            environments(&c, None)
                .unwrap()
                .into_iter()
                .filter(|e| !e.paused && c.conn().query_row("SELECT EXISTS (SELECT 1 FROM thresholds WHERE environment_id = ?)", [e.id], |r| r.get(0)).unwrap())
                .map(|e| (e.id, e.slug))
                .collect::<Vec<_>>()
        };
        let current = || try_scan_targets(&c, scan, 0).unwrap();
        let expected = baseline();
        assert_eq!(expected.len(), 100);
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        c.conn()
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |_: TraceEvent<'_>| {
                    count.fetch_add(1, Ordering::Relaxed);
                }),
            )
            .unwrap();
        assert_eq!(current(), expected);
        c.conn().trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>).unwrap();
        assert_eq!(queries.load(Ordering::Relaxed), 1);

        if std::env::var_os("RAILWATCH_BENCH_SCANS").is_some() {
            // Both implementations are warm. Alternate which goes first.
            let mut samples = [Vec::new(), Vec::new()];
            for round in 0..50 {
                for i in [round % 2, (round + 1) % 2] {
                    let start = Instant::now();
                    let rows = if i == 0 { baseline() } else { current() };
                    samples[i].push(start.elapsed());
                    assert_eq!(rows, expected);
                }
            }
            for (name, mut times) in ["per environment", "single statement"].into_iter().zip(samples) {
                times.sort_unstable();
                eprintln!("{name}, 1000 environments, 50 runs, median {:?}, p95 {:?}", times[25], times[47]);
            }
        }
    }

    #[test]
    fn only_prune_runs_on_start_among_the_utc_calendar_jobs() {
        // 1970-01-01 was a Thursday. The first Monday is four days later.
        let times: Vec<_> = recurring().filter_map(|entry| Some((entry.name, entry.immediate, schedule::next_after(entry.calendar?, 0)?))).collect();
        assert_eq!(times, [("prune_telemetry", true, 3 * 3600), ("auto_resolve_issues", false, 4 * 3600), ("weekly_digest", false, 4 * 86_400 + 8 * 3600)]);
    }
}
