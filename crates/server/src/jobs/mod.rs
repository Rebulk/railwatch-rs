//! In-process Laravel ticks and synchronous queue jobs drive recurring work.
//! Ingest receipts and leased alert deliveries remain durable in SQLite. A
//! single tenant worker owns its read/write connections and serializes rollups,
//! grouping, drain and prune.
//!
//! | recurring.yml               | here                                       |
//! |-----------------------------|--------------------------------------------|
//! | rollup_catchup 5 min        | rollup_catchup: current + previous hour    |
//! | drain_ingest_followups 1 min| drain per environment                      |
//! | reconcile_alert_deliveries 1 min | delivery loop every 5 s (claims due rows, recovers leases, closes bursts) |
//! | performance_scan 5 min      | detect_performance per env with thresholds |
//! | anomaly_scan 5 min          | detect_anomalies per env with rules        |
//! | silent_host_check 5 min     | silent_hosts (Kamal expected_servers)      |
//! | scheduled_task_check 10 min | check_scheduled_tasks                      |
//! | release_health_check 10 min | release_health_check                       |
//! | prune_telemetry daily 3am   | prune per environment, 03:00 UTC and at start |
//! | auto_resolve_issues daily 4am | auto_resolve, 04:00 UTC                  |
//! | quota_check 15 min          | quota_check                                |
//! | weekly_digest every monday at 8am | weekly_digest::run_once, 08:00 UTC Mondays |
//! | (new) watchdog              | every 10 s; dead-man ping every 30 s       |
//! | (new) backup watch          | every 1 min: backups_stopped / _recovered  |
//! | (new) uptime probes         | due monitors every 1 s; rollups hourly     |
//!
//! Not ported (no counterpart needed): optimize/backup/restore-verification
//! (operational, Litestream-era), operations_status, Linear,
//! Solid Cable/Queue trims.

pub mod backup_watch;
pub mod detectors;
pub mod drain;
pub mod prune;
pub mod schedule;
mod scheduler;
pub use scheduler::{register, scheduler, ticks};
pub mod uptime;
pub mod watchdog;
pub mod weekly_digest;
pub mod worker;

/// The environment's retention: its account's retention_days, as Rails'
/// Environment delegates it. Read by the receipt drain and by prune.
pub fn retention_days(control: &rusqlite::Connection, environment_id: i64) -> rusqlite::Result<i64> {
    control.query_row(
        "SELECT a.retention_days FROM environments e JOIN applications ap ON ap.id = e.application_id \
         JOIN accounts a ON a.id = ap.account_id WHERE e.id = ?",
        [environment_id],
        |r| r.get(0),
    )
}

use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::Connection;

use crate::control::Control;
use crate::followups::{Background, Followup};
use crate::time;

type TenantFn = Box<dyn FnOnce(&Connection, &Connection) + Send>;

/// Work for the tenant worker thread.
pub enum TenantWork {
    Committed(Followup),
    Recompute {
        env: i64,
        slug: String,
        buckets: Vec<i64>,
    },
    RecomputeSessions {
        env: i64,
        slug: String,
        buckets: Vec<i64>,
        retention_floor: i64,
    },
    Drain {
        env: i64,
        slug: String,
    },
    Prune {
        env: i64,
        slug: String,
    },
    /// The disk budget deleted core day files (exceptions with them).
    Trimmed {
        env: i64,
        slug: String,
    },
    /// Day files were deleted: re-attach the union readers
    /// (Worker::reattach), then answer.
    Release(std::sync::mpsc::Sender<()>),
    /// Runs on the worker with the tenant's (read, write) connections.
    With {
        env: i64,
        slug: String,
        f: TenantFn,
    },
}

impl TenantWork {
    pub fn name(&self) -> &'static str {
        match self {
            TenantWork::Committed(_) => "committed",
            TenantWork::Recompute { .. } => "rollup_catchup",
            TenantWork::RecomputeSessions { .. } => "release_health_catchup",
            TenantWork::Drain { .. } => "drain",
            TenantWork::Prune { .. } => "prune",
            TenantWork::Trimmed { .. } => "disk_budget",
            TenantWork::Release(_) => "release_deleted",
            TenantWork::With { .. } => "detector",
        }
    }
}

pub struct Jobs {
    pub background: Background,
    pub threads: Vec<std::thread::JoinHandle<()>>,
}

/// Starts the worker thread and returns the handle the follow-ups use.
pub fn start(control: Arc<Control>, tenants_dir: PathBuf) -> Jobs {
    start_with(control, tenants_dir, crate::storage::retention::Tiers::default(), None)
}

/// `on_release`: after a prune deleted day files, closes the process's other
/// handles to them (worker.rs `on_release`).
pub fn start_with(control: Arc<Control>, tenants_dir: PathBuf, tiers: crate::storage::retention::Tiers, on_release: Option<Box<dyn Fn() + Send>>) -> Jobs {
    let (tx, rx) = std::sync::mpsc::channel();
    let heartbeats = Arc::new(watchdog::Heartbeats::default());
    if let Err(e) = heartbeats.restore(&control.conn()) {
        tracing::error!(error = %e, "watchdog: could not restore heartbeats");
    }
    let mut w = worker::Worker::new(control, tenants_dir);
    w.tiers = tiers;
    w.on_release = on_release;
    let t = std::thread::Builder::new().name("rollups".into()).spawn(move || w.run(rx)).expect("spawn worker");
    Jobs { background: Background { heartbeats, work: tx }, threads: vec![t] }
}

struct Env {
    id: i64,
    slug: String,
    retention_days: i64,
    last_seen_micros: Option<i64>,
    paused: bool,
}

fn environments(control: &Control, gate: Option<&str>) -> rusqlite::Result<Vec<Env>> {
    let c = control.conn();
    // Apply the detector's static predicate in the listing query, without
    // acquiring the control connection and preparing a statement per tenant.
    let filter = gate.unwrap_or("1");
    c.prepare(&format!(
        "SELECT e.id, e.slug, a.retention_days, e.last_seen_at, e.paused_at IS NOT NULL \
         FROM environments e JOIN applications ap ON ap.id = e.application_id JOIN accounts a ON a.id = ap.account_id WHERE {filter} ORDER BY e.id"
    ))
    .and_then(|mut s| {
        s.query_map([], |r| {
            let ls: Option<String> = r.get(3)?;
            Ok(Env {
                id: r.get(0)?,
                slug: r.get(1)?,
                retention_days: r.get(2)?,
                last_seen_micros: ls.and_then(|s| time::parse_db_time(&s)),
                paused: r.get::<_, i64>(4)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
    })
}

type DetectorFn = fn(&Connection, &Connection, i64, i64) -> Result<usize, String>;

/// A recurring.yml scan job and the per-environment detector it enqueues.
pub struct Scan {
    pub name: &'static str,
    pub every_secs: u64,
    /// The environment needs a row here (PerformanceScanJob's joins).
    gate: Option<&'static str>,
    /// The environment reported within this many seconds (last_seen_at).
    recent_secs: Option<i64>,
    /// `where(last_seen_at: t..)` includes t; `where("last_seen_at > ?", t)` does not.
    recent_inclusive: bool,
    pub run: DetectorFn,
}

pub const SCANS: &[Scan] = &[
    // PerformanceScanJob: Environment.active.joins(:thresholds)
    Scan {
        name: "performance_scan",
        every_secs: 300,
        gate: Some("e.id IN (SELECT environment_id FROM thresholds)"),
        recent_secs: None,
        recent_inclusive: false,
        run: detectors::detect_performance,
    },
    // AnomalyScanJob: Environment.active.joins(:anomaly_rules).where(enabled: true)
    Scan {
        name: "anomaly_scan",
        every_secs: 300,
        gate: Some("e.id IN (SELECT environment_id FROM anomaly_rules WHERE enabled = 1)"),
        recent_secs: None,
        recent_inclusive: false,
        run: detectors::detect_anomalies,
    },
    // SilentHostCheckJob: Environment.active.where(last_seen_at: 24.hours.ago..)
    Scan { name: "silent_host_check", every_secs: 300, gate: None, recent_secs: Some(86_400), recent_inclusive: true, run: detectors::silent_hosts },
    // ScheduledTaskScanJob: Environment.active.where("last_seen_at > ?", 1.day.ago)
    Scan {
        name: "scheduled_task_check",
        every_secs: 600,
        gate: None,
        recent_secs: Some(86_400),
        recent_inclusive: false,
        run: detectors::check_scheduled_tasks,
    },
    // ReleaseHealthCheckJob: Environment.active.where(last_seen_at: 24.hours.ago..)
    Scan { name: "release_health_check", every_secs: 600, gate: None, recent_secs: Some(86_400), recent_inclusive: true, run: detectors::release_health_check },
];

/// The environments `scan` runs its detector for at `now` (epoch seconds).
pub fn scan_targets(control: &Control, scan: &Scan, now: i64) -> Vec<(i64, String)> {
    try_scan_targets(control, scan, now).unwrap_or_else(|e| {
        tracing::error!(task = scan.name, error = %e, "could not list environments");
        vec![]
    })
}

fn try_scan_targets(control: &Control, scan: &Scan, now: i64) -> rusqlite::Result<Vec<(i64, String)>> {
    Ok(environments(control, scan.gate)?
        .into_iter()
        .filter(|e| {
            !e.paused
                && scan.recent_secs.is_none_or(|r| {
                    let since = (now - r) * 1_000_000;
                    e.last_seen_micros.is_some_and(|l| l > since || (scan.recent_inclusive && l == since))
                })
        })
        .map(|e| (e.id, e.slug))
        .collect())
}

#[cfg(test)]
mod retention_tests {
    use crate::control::{Control, create_account, create_environment, insert_application, insert_user, test_password};

    #[test]
    fn retention_is_read_from_the_account() {
        // drain and prune both read this; a malformed query stopped every receipt drain and every prune.
        let dir = std::env::temp_dir().join(format!("rw-retention-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        let app = c.tx(|tx| insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
        let (env, _) = c.tx(|tx| create_environment(tx, app, "production")).unwrap();
        c.with(|x| x.execute("UPDATE accounts SET retention_days = 14 WHERE id = ?", [account])).unwrap();
        assert_eq!(super::retention_days(&c.conn(), env).unwrap(), 14);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
