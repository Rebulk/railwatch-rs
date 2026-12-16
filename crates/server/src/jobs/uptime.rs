//! The uptime probe loop (uptime/mod.rs has the model, docs/uptime.md the
//! behaviour). Every TICK it reads the enabled monitors from the control DB
//! and starts a check for each one that is due and not already running,
//! at most MAX_CONCURRENT at a time, free slots going to accounts in turn
//! (`Turns`); a monitor is due `interval` after its
//! last check, plus up to a tenth of the interval of jitter, so monitors
//! added together do not stay in lockstep. After a restart the persisted
//! last check decides what is due: nothing is checked twice in a burst and
//! nothing waits more than one interval. Rollups and retention run hourly
//! and once at start (`uptime::maintain`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::control::Control;
use crate::time;
use crate::uptime::{self, probe};

pub const TICK: Duration = Duration::from_secs(1);
pub const MAX_CONCURRENT: usize = 8;
const MAINTAIN_EVERY_SECS: i64 = 3600;

/// Up to a tenth of `interval_secs`, in microseconds.
fn jitter(interval_secs: i64) -> i64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    (u64::from_le_bytes(b) % (interval_secs.max(1) as u64 * 100_000)) as i64
}

/// When each monitor is next due, kept across ticks (in memory: the
/// persisted last check rebuilds it after a restart).
#[derive(Default)]
pub struct Schedule {
    next: HashMap<i64, i64>,
}

impl Schedule {
    /// The monitors due at `now` (epoch micros), dropping removed ones.
    pub fn due(&mut self, monitors: &[uptime::Monitor], now: i64) -> Vec<i64> {
        let ids: HashSet<i64> = monitors.iter().map(|m| m.id).collect();
        self.next.retain(|id, _| ids.contains(id));
        let mut out = Vec::new();
        for m in monitors {
            let every = m.interval_seconds * 1_000_000;
            let next = *self.next.entry(m.id).or_insert_with(|| match m.last_checked_at {
                Some(last) if last + every > now => last + every + jitter(m.interval_seconds),
                // Never checked, or overdue: soon, spread over the first seconds.
                _ => now + jitter(m.interval_seconds.min(30)),
            });
            if next <= now {
                out.push(m.id);
            }
        }
        out
    }

    /// The check of `id` started at `now`: next one an interval later.
    pub fn started(&mut self, id: i64, interval_secs: i64, now: i64) {
        self.next.insert(id, now + interval_secs * 1_000_000 + jitter(interval_secs));
    }
}

/// Who gets a free slot first. One pool of MAX_CONCURRENT slots serves
/// every account, and a check may hold its slot for its whole timeout, so
/// the order decides who waits. Ascending id let one account's slow
/// monitors keep every monitor with a higher id (any account's) from ever
/// being checked. Due monitors take turns by account instead: one monitor
/// per account per round, the account that started a check least recently
/// first, and within an account the monitor started least recently first.
#[derive(Default)]
pub struct Turns {
    /// Increases with every start; 0 is never.
    seq: u64,
    monitor: HashMap<i64, u64>,
    account: HashMap<i64, u64>,
}

impl Turns {
    /// `due` in the order free slots go to; `account_of` maps a monitor to
    /// its account.
    pub fn order(&self, due: &[i64], account_of: &HashMap<i64, i64>) -> Vec<i64> {
        let mut groups: HashMap<i64, Vec<i64>> = HashMap::new();
        for &id in due {
            groups.entry(account_of.get(&id).copied().unwrap_or(0)).or_default().push(id);
        }
        let mut accounts: Vec<(i64, Vec<i64>)> = groups.into_iter().collect();
        for (_, ids) in &mut accounts {
            ids.sort_by_key(|id| (self.monitor.get(id).copied().unwrap_or(0), *id));
        }
        accounts.sort_by_key(|(a, _)| (self.account.get(a).copied().unwrap_or(0), *a));
        let mut out = Vec::with_capacity(due.len());
        let mut live: Vec<std::vec::IntoIter<i64>> = accounts.into_iter().map(|(_, ids)| ids.into_iter()).collect();
        // One monitor per account per round; an account leaves once it has
        // none left, so the work is linear in the due monitors.
        while !live.is_empty() {
            live.retain_mut(|ids| match ids.next() {
                Some(id) => {
                    out.push(id);
                    true
                }
                None => false,
            });
        }
        out
    }

    /// A check of `id` (of `account`) started.
    pub fn started(&mut self, id: i64, account: i64) {
        self.seq += 1;
        self.monitor.insert(id, self.seq);
        self.account.insert(account, self.seq);
    }

    /// Forgets monitors and accounts no longer listed.
    pub fn retain(&mut self, account_of: &HashMap<i64, i64>) {
        self.monitor.retain(|id, _| account_of.contains_key(id));
        let accounts: HashSet<i64> = account_of.values().copied().collect();
        self.account.retain(|a, _| accounts.contains(a));
    }
}

/// A delayed attempt must not keep checking a paused or replaced target.
fn current(db: &rusqlite::Connection, id: i64, version: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM uptime_monitors m JOIN environments e ON m.environment_id=e.id
         WHERE m.id=?1 AND m.updated_at=?2 AND m.enabled=1 AND e.paused_at IS NULL)",
        (id, version),
        |row| row.get(0),
    )
}

// Hold the same running slot for the whole check. Only the final attempt
// contributes latency and uptime. Never retry a policy refusal.
async fn check<A: Future<Output = probe::Outcome>, W: Future<Output = bool>>(
    id: i64,
    retry: bool,
    mut attempt: impl FnMut() -> A,
    mut wait_and_revalidate: impl FnMut() -> W,
) -> Option<probe::Outcome> {
    let mut result = attempt().await;
    if retry {
        for n in 1..=uptime::RETRIES {
            let Some(cause) = result.failure else { break };
            if cause == probe::Failure::Blocked {
                break;
            }
            tracing::info!(monitor = id, attempt = n, cause = cause.as_str(), status = result.status_code, "uptime: retrying failed probe");
            if !wait_and_revalidate().await {
                return None;
            }
            result = attempt().await;
        }
    }
    Some(result)
}

/// Per-server state retained across Laravel ticks. Each tick starts only
/// the probes that fit in the global limit, preserving the round-robin order.
pub(super) struct Probes {
    policy: probe::Policy,
    limit: Arc<tokio::sync::Semaphore>,
    running: Arc<Mutex<HashSet<i64>>>,
    schedule: Schedule,
    turns: Turns,
    last_maintain: i64,
}

impl Probes {
    pub(super) fn new() -> Self {
        Self {
            policy: probe::Policy::from_env(),
            limit: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT)),
            running: Default::default(),
            schedule: Schedule::default(),
            turns: Turns::default(),
            last_maintain: 0,
        }
    }

    pub(super) async fn run(&mut self, control: &Arc<Control>) -> laravel::Result<()> {
        let Self { policy, limit, running, schedule, turns, last_maintain } = self;
        let policy = *policy;
        let now = time::now_micros();
        let c = control.clone();
        let maintain = now / 1_000_000 - *last_maintain >= MAINTAIN_EVERY_SECS;
        let listed = laravel::task::spawn_blocking(move || {
            let conn = c.conn();
            if maintain {
                match uptime::maintain(&conn, now) {
                    Ok(m) if m.checks_deleted + m.days_deleted + m.incidents_deleted > 0 => {
                        tracing::info!(checks = m.checks_deleted, days = m.days_deleted, incidents = m.incidents_deleted, "uptime: pruned past retention")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::error!(error = %e, "uptime: rollup/retention failed"),
                }
            }
            Ok::<_, rusqlite::Error>((uptime::active_monitors(&conn)?, uptime::monitor_accounts(&conn)?))
        })
        .await;
        if maintain {
            *last_maintain = now / 1_000_000;
        }
        let (monitors, accounts) = listed.map_err(super::scheduler::failed)?.map_err(super::scheduler::failed)?;
        let by_id: HashMap<i64, &uptime::Monitor> = monitors.iter().map(|m| (m.id, m)).collect();
        turns.retain(&accounts);
        let due = schedule.due(&monitors, now);
        for id in turns.order(&due, &accounts) {
            if running.lock().unwrap().contains(&id) {
                continue;
            }
            // Full: the rest wait for a later tick, still due.
            let Ok(permit) = limit.clone().try_acquire_owned() else { break };
            let m = by_id[&id];
            schedule.started(id, m.interval_seconds, now);
            turns.started(id, accounts.get(&id).copied().unwrap_or(0));
            running.lock().unwrap().insert(id);
            let (c, req, run) = (control.clone(), m.request(), running.clone());
            let retry = m.retry_failures;
            let version = m.updated_at.clone();
            laravel::task::spawn(async move {
                let at = time::now_micros();
                let outcome = check(
                    id,
                    retry,
                    || probe::check(&req, policy),
                    || async {
                        tokio::time::sleep(Duration::from_secs(uptime::RETRY_DELAY_SECS as u64)).await;
                        let (db, version) = (c.clone(), version.clone());
                        match laravel::task::spawn_blocking(move || current(&db.conn(), id, &version)).await {
                            Ok(Ok(active)) => active,
                            error => {
                                tracing::error!(monitor = id, ?error, "uptime: could not revalidate monitor");
                                false
                            }
                        }
                    },
                )
                .await;
                let recorded = laravel::task::spawn_blocking(move || {
                    let Some(outcome) = outcome else { return Ok(None) };
                    let db = c.conn();
                    if !current(&db, id, &version)? {
                        return Ok(None);
                    }
                    uptime::record(&db, id, at, &outcome)
                })
                .await;
                match recorded {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::error!(monitor = id, error = %e, "uptime: could not record a check"),
                    Err(e) => tracing::error!(monitor = id, error = %e, "uptime: record task failed"),
                }
                run.lock().unwrap().remove(&id);
                drop(permit);
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_final_attempt_counts_and_stale_retries_stop() {
        use probe::Failure::{Blocked, Status, Timeout};
        for (retry, attempts, enabled, expected) in [
            (false, vec![Some(Timeout)], true, Some(Some(Timeout))),
            (true, vec![None], true, Some(None)),
            (true, vec![Some(Timeout), None], true, Some(None)),
            (true, vec![Some(Timeout), Some(Status), None], true, Some(None)),
            (true, vec![Some(Status), Some(Timeout), Some(Status)], true, Some(Some(Status))),
            (true, vec![Some(Blocked)], true, Some(Some(Blocked))),
            (true, vec![Some(Timeout)], false, None),
        ] {
            let mut outcomes = attempts.into_iter();
            let mut waits = 0;
            let result = check(
                1,
                retry,
                || std::future::ready(probe::Outcome { failure: outcomes.next().expect("unexpected attempt"), latency_ms: 1, detail: None, status_code: None }),
                || {
                    waits += 1;
                    std::future::ready(enabled)
                },
            )
            .await;
            assert_eq!(result.map(|o| o.failure), expected);
            assert_eq!(outcomes.len(), 0);
            assert!(waits <= 2);
        }
    }

    fn monitor(id: i64, interval: i64, last: Option<i64>) -> uptime::Monitor {
        uptime::Monitor {
            id,
            environment_id: 1,
            name: format!("m{id}"),
            url: "https://example.com".into(),
            method: "GET".into(),
            expected_status: None,
            keyword: None,
            timeout_seconds: 10,
            interval_seconds: interval,
            updated_at: String::new(),
            retry_failures: false,
            enabled: true,
            public: false,
            public_name: None,
            public_url: false,
            status: "up".into(),
            failures: 0,
            failing_since: None,
            last_checked_at: last,
            last_status_code: None,
            last_latency_ms: None,
            last_error: None,
        }
    }

    #[test]
    fn a_monitor_is_due_one_interval_after_its_last_check_with_bounded_jitter() {
        let now = 1_800_000_000_000_000;
        let mut s = Schedule::default();
        // Checked 10 s ago on a 60 s interval: not due for 50-56 s.
        let ms = [monitor(1, 60, Some(now - 10_000_000))];
        assert!(s.due(&ms, now).is_empty());
        assert!(s.due(&ms, now + 49_000_000).is_empty(), "never earlier than the interval");
        assert_eq!(s.due(&ms, now + 56_000_000), vec![1], "never later than interval + a tenth");
        s.started(1, 60, now + 56_000_000);
        assert!(s.due(&ms, now + 56_000_000).is_empty(), "started: the next one is an interval away");
        assert!(s.due(&ms, now + 115_000_000).is_empty());
        assert_eq!(s.due(&ms, now + 122_000_000), vec![1]);
    }

    #[test]
    fn free_slots_go_to_accounts_in_turn_and_to_the_monitor_started_least_recently() {
        let mut t = Turns::default();
        let account_of: HashMap<i64, i64> = (1..=10).map(|id| (id, 1)).chain([(11, 2), (12, 2)]).collect();
        let due: Vec<i64> = (1..=12).collect();
        assert_eq!(t.order(&due, &account_of)[..4], [1, 11, 2, 12]);
        for id in [1, 11, 2, 12, 3, 4] {
            t.started(id, account_of[&id]);
        }
        // Account 1 started a check last (4), so account 2 goes first. Account
        // 1's never-started monitors (5..10) come before 1, 2, 3, 4, which
        // follow in the order they started.
        assert_eq!(t.order(&due, &account_of), [11, 5, 12, 6, 7, 8, 9, 10, 1, 2, 3, 4]);
        t.retain(&HashMap::from([(5, 1)]));
        assert!(t.monitor.keys().all(|id| *id == 5) && !t.account.contains_key(&2), "removed monitors and accounts are forgotten");
    }

    #[test]
    fn after_a_restart_an_overdue_monitor_is_checked_within_seconds_and_a_removed_one_is_forgotten() {
        let now = 1_800_000_000_000_000;
        let mut s = Schedule::default();
        let ms = [monitor(1, 60, Some(now - 600_000_000)), monitor(2, 300, None)];
        assert!(s.due(&ms, now).is_empty(), "spread over the first seconds, not all at once");
        assert_eq!(s.due(&ms, now + 3_000_001).len(), 2, "overdue and never-checked monitors start within 3 s");
        s.due(&ms[..1], now);
        assert!(!s.next.contains_key(&2));
    }
}
