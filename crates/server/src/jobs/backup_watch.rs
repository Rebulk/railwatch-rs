//! Tells the server's operator when backups stop. The backup thread only
//! logs a failed pass, so a bucket that refused every upload went unnoticed
//! for as long as nobody read the log.
//!
//! It reads the time of the last successful pass, not the thread's errors, so
//! a pass that hangs or a thread that died counts too. One `backups_stopped`
//! alert when no pass has succeeded for `STOPPED_AFTER_SECS`, again each day
//! it lasts, and one `backups_recovered` to whoever was told.
//!
//! Backups are the whole server's, so only one account hears of them: the one
//! `RAILWATCH_OPERATOR_ACCOUNT` names, or the only account with members. It
//! needs no rule. With none for `backups_stopped`, the alert goes to every
//! integration the account's other alert rules use: an alert nobody has
//! switched on is how this went unnoticed.
//!
//! What was sent is read back from the alerts table, so a restart neither
//! repeats an alert nor forgets the recovery.

use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};

use crate::alerts::integration::KINDS;
use crate::alerts::{as_hash, outbox};
use crate::rjson::Value;
use crate::storage::backup::{self, LastError};
use crate::time;

pub const STOPPED: &str = "backups_stopped";
pub const RECOVERED: &str = "backups_recovered";
/// Twelve passes at the default interval.
const STOPPED_AFTER_SECS: i64 = 3600;
/// After a start, the first pass uploads every database again: it gets this
/// long before an old `backup-last-ok` counts.
const START_GRACE_SECS: i64 = 900;
const REMIND_SECS: i64 = 86_400;

pub struct BackupWatch {
    data_dir: PathBuf,
    interval_secs: i64,
    operator: Option<String>,
    last_error: LastError,
    started: i64,
}

impl BackupWatch {
    pub fn new(data_dir: PathBuf, interval_secs: u64, operator: Option<String>, last_error: LastError, started: i64) -> Arc<Self> {
        Arc::new(Self { data_dir, interval_secs: interval_secs as i64, operator, last_error, started })
    }

    /// Why nobody would be told, for the log at startup.
    pub fn unheard(&self, c: &Connection) -> rusqlite::Result<Option<String>> {
        Ok(match self.account(c)? {
            None => Some(match &self.operator {
                Some(slug) => format!("RAILWATCH_OPERATOR_ACCOUNT names no account: {slug:?}"),
                None => "set RAILWATCH_OPERATOR_ACCOUNT to the slug of the account to tell".into(),
            }),
            Some(id) if recipients(c, id)?.is_empty() => Some("the operator's account has no alert rule with an enabled integration".into()),
            Some(_) => None,
        })
    }

    fn account(&self, c: &Connection) -> rusqlite::Result<Option<i64>> {
        match &self.operator {
            Some(slug) => c.query_row("SELECT id FROM accounts WHERE slug = ?", [slug], |r| r.get(0)).optional(),
            None => c.query_row("SELECT MIN(account_id) FROM memberships HAVING COUNT(DISTINCT account_id) = 1", [], |r| r.get(0)).optional(),
        }
    }

    /// One look, at `now` (epoch seconds). Returns the alerts made.
    pub fn check(&self, c: &Connection, now: i64) -> rusqlite::Result<usize> {
        let last_ok = backup::last_ok(&self.data_dir);
        let since = last_ok.unwrap_or(self.started);
        let stopped = now - since > STOPPED_AFTER_SECS.max(3 * self.interval_secs) && now - self.started > START_GRACE_SECS;
        if !stopped && last_ok.is_none() {
            return Ok(0);
        }
        let Some(account) = self.account(c)? else { return Ok(0) };
        // A "Send test" alert says nothing about the backups.
        let newest = |event: &str| -> rusqlite::Result<Option<(i64, String)>> {
            c.prepare_cached(
                "SELECT a.id, a.created_at FROM alerts a JOIN integrations i ON i.id = a.integration_id \
                 WHERE i.account_id = ? AND a.event = ? AND json_extract(a.payload, '$.test') IS NULL ORDER BY a.id DESC LIMIT 1",
            )?
            .query_row(params![account, event], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
        };
        let recovered = newest(RECOVERED)?.map_or(0, |(id, _)| id);
        let open = newest(STOPPED)?.filter(|(id, _)| *id > recovered);
        if !stopped {
            // Between a restart and its first pass an old outage is not over.
            if open.is_none() || now - since > STOPPED_AFTER_SECS.max(3 * self.interval_secs) {
                return Ok(0);
            }
            let told: Vec<i64> = c
                .prepare_cached(
                    "SELECT DISTINCT a.integration_id FROM alerts a JOIN integrations i ON i.id = a.integration_id \
                     WHERE i.account_id = ? AND a.event = ? AND a.id > ? AND json_extract(a.payload, '$.test') IS NULL",
                )?
                .query_map(params![account, STOPPED, recovered], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let message = format!("Railwatch is being backed up again: the last backup succeeded at {} UTC.", minute(since));
            return self.tell(c, told.into_iter().map(|i| (None, i)).collect(), RECOVERED, message);
        }
        let reminded = |at: &str| time::parse_db_time(at).is_some_and(|t| now - t / 1_000_000 < REMIND_SECS);
        if open.is_some_and(|(_, at)| reminded(&at)) {
            return Ok(0);
        }
        let mut message = match last_ok {
            Some(t) => format!("Railwatch has not been backed up since {} UTC.", minute(t)),
            None => format!("No backup of Railwatch has succeeded since it started at {} UTC.", minute(self.started)),
        };
        match self.last_error.lock().unwrap().as_deref() {
            Some(e) => message.push_str(&format!(" The last try failed: {}", short(e))),
            None => message.push_str(" No try has failed since the server started, so a backup may be stuck."),
        }
        self.tell(c, recipients(c, account)?, STOPPED, message)
    }

    fn tell(&self, c: &Connection, to: Vec<(Option<i64>, i64)>, event: &str, message: String) -> rusqlite::Result<usize> {
        let payload = Value::Hash(as_hash(crate::rhash! { "message" => message.clone() }));
        // All or none: the next check reads one row as everyone having been told.
        let tx = c.unchecked_transaction()?;
        for (rule, integration) in &to {
            outbox::create(&tx, *rule, *integration, event, None, &payload, "pending", None)?;
        }
        tx.commit()?;
        if !to.is_empty() {
            tracing::warn!(event, integrations = to.len(), message, "backup watch");
        }
        Ok(to.len())
    }
}

/// (rule, integration): the account's `backups_stopped` rules, or without any
/// each integration its other rules use. One alert per integration, of the
/// kinds alerts are delivered to (an imported Linear one is not).
fn recipients(c: &Connection, account: i64) -> rusqlite::Result<Vec<(Option<i64>, i64)>> {
    let rules = |own: bool| -> rusqlite::Result<Vec<(Option<i64>, i64)>> {
        c.prepare_cached(
            "SELECT CASE WHEN ?2 THEN MIN(r.id) END, r.integration_id FROM alert_rules r \
             JOIN applications ap ON ap.id = r.application_id JOIN integrations i ON i.id = r.integration_id \
             WHERE ap.account_id = ?1 AND i.account_id = ?1 AND i.enabled = 1 AND i.kind IN (SELECT value FROM json_each(?4)) AND (NOT ?2 OR r.event = ?3) \
             GROUP BY r.integration_id ORDER BY r.integration_id",
        )?
        .query_map(params![account, own, STOPPED, serde_json::json!(KINDS).to_string()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
    };
    let own = rules(true)?;
    if own.is_empty() { rules(false) } else { Ok(own) }
}

fn minute(epoch: i64) -> String {
    time::utc_seconds_string(epoch).chars().take(16).collect()
}

/// An S3 error can carry the bucket's whole XML answer (key ids, the string
/// that was signed): only what comes before it leaves the server.
fn short(e: &str) -> String {
    let e = e.split('<').next().unwrap_or("").trim();
    if e.is_empty() { "see the server's log".into() } else { e.chars().take(300).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Control, create_account, insert_application, insert_user, test_password};

    const T0: i64 = 1_800_000_000;

    struct F {
        dir: PathBuf,
        c: Control,
        error: LastError,
    }

    impl F {
        fn new(name: &str) -> F {
            let dir = std::env::temp_dir().join(format!("rw-backup-watch-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let c = Control::open(&dir.join("control.sqlite3")).unwrap();
            F { dir, c, error: LastError::default() }
        }
        /// An account with a member, an application, and one enabled
        /// integration its `new_issue` rule uses.
        fn account(&self, name: &str) -> (i64, i64, i64) {
            let user = self.c.tx(|tx| insert_user(tx, name, &format!("{name}@example.com"), &test_password(), true)).unwrap();
            let account = self.c.tx(|tx| create_account(tx, name, user)).unwrap();
            let app = self.c.tx(|tx| insert_application(tx, account, "Shop", name, "SHOP", None, "main")).unwrap();
            let integ = self.integration(account);
            self.rule(app, integ, "new_issue");
            (account, app, integ)
        }
        fn integration(&self, account: i64) -> i64 {
            let c = self.c.conn();
            c.execute(
                "INSERT INTO integrations (account_id, created_at, enabled, kind, name, settings, updated_at) VALUES (?, 't', 1, 'webhook', 'x', '{}', 't')",
                [account],
            )
            .unwrap();
            c.last_insert_rowid()
        }
        fn rule(&self, app: i64, integ: i64, event: &str) {
            self.c
                .conn()
                .execute(
                    "INSERT INTO alert_rules (application_id, created_at, event, filters, integration_id, updated_at) VALUES (?, 't', ?, '{}', ?, 't')",
                    params![app, event, integ],
                )
                .unwrap();
        }
        fn watch(&self, operator: Option<&str>, started: i64) -> Arc<BackupWatch> {
            BackupWatch::new(self.dir.clone(), 300, operator.map(String::from), self.error.clone(), started)
        }
        fn ok_at(&self, t: i64) {
            std::fs::write(backup::last_ok_path(&self.dir), format!("{t}\n")).unwrap();
        }
        /// Alerts as (event, integration), and dates the newest `at`.
        fn sent(&self) -> Vec<(String, i64)> {
            let c = self.c.conn();
            c.prepare("SELECT event, integration_id FROM alerts ORDER BY id")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }
        fn check(&self, w: &BackupWatch, now: i64) -> usize {
            let c = self.c.conn();
            let before: i64 = c.query_row("SELECT COALESCE(MAX(id), 0) FROM alerts", [], |r| r.get(0)).unwrap();
            let n = w.check(&c, now).unwrap();
            c.execute("UPDATE alerts SET created_at = ? WHERE id > ?", params![time::utc_seconds_string(now), before]).unwrap();
            n
        }
        fn message(&self) -> String {
            self.c.conn().query_row("SELECT json_extract(payload, '$.message') FROM alerts ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap()
        }
    }

    impl Drop for F {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn it_tells_once_reminds_daily_and_says_when_it_is_over() {
        let f = F::new("cycle");
        let (_, _, integ) = f.account("acme");
        let w = f.watch(None, T0 - 86_400);
        f.ok_at(T0);
        assert_eq!(f.check(&w, T0 + 3600), 0, "an hour is not over yet");
        *f.error.lock().unwrap() = Some("1 environment(s) not backed up: 403 <Error><AWSAccessKeyId>AKIA</AWSAccessKeyId></Error>".into());
        assert_eq!(f.check(&w, T0 + 3601), 1);
        assert!(f.message().ends_with("The last try failed: 1 environment(s) not backed up: 403"), "{}", f.message());
        assert_eq!(f.check(&w, T0 + 7200), 0, "told already");
        // A restart keeps quiet too, before and after its grace.
        let again = f.watch(None, T0 + 7200);
        assert_eq!(f.check(&again, T0 + 7260), 0, "not taken for a recovery");
        assert_eq!(f.check(&again, T0 + 9000), 0);
        assert_eq!(f.check(&w, T0 + 3601 + 86_400), 1, "a day later");
        f.ok_at(T0 + 100_000);
        assert_eq!(f.check(&w, T0 + 100_060), 1);
        assert_eq!(f.check(&w, T0 + 100_120), 0);
        // The next outage is a new one, though within a day of the last.
        assert_eq!(f.check(&w, T0 + 103_700), 1);
        let events: Vec<String> = f.sent().into_iter().map(|(e, i)| (assert_eq!(i, integ), e).1).collect();
        assert_eq!(events, [STOPPED, STOPPED, RECOVERED, STOPPED]);
    }

    #[test]
    fn a_start_has_time_for_its_first_pass() {
        let f = F::new("start");
        f.account("acme");
        // Down for a day: the last backup is old, and nothing is wrong yet.
        f.ok_at(T0 - 86_400);
        let w = f.watch(None, T0);
        assert_eq!(f.check(&w, T0 + 60), 0);
        assert_eq!(f.check(&w, T0 + 901), 1);
        assert!(f.message().contains("may be stuck"), "{}", f.message());

        let f = F::new("never");
        f.account("acme");
        let w = f.watch(None, T0);
        assert_eq!(f.check(&w, T0 + 3600), 0);
        assert_eq!(f.check(&w, T0 + 3601), 1, "a first pass that never succeeds");
        assert!(f.message().starts_with("No backup of Railwatch has succeeded since it started"), "{}", f.message());
    }

    #[test]
    fn only_the_operators_account_is_told() {
        let f = F::new("operator");
        let (_, app, integ) = f.account("acme");
        assert_eq!(f.watch(None, T0).unheard(&f.c.conn()).unwrap(), None);
        let (_, other_app, other) = f.account("other");
        f.rule(other_app, other, STOPPED);
        f.ok_at(T0);
        // Two accounts and none named: nobody, and the start says so.
        let w = f.watch(None, T0);
        assert!(w.unheard(&f.c.conn()).unwrap().is_some());
        assert_eq!(f.check(&w, T0 + 4000), 0);
        assert!(f.watch(Some("nobody"), T0).unheard(&f.c.conn()).unwrap().unwrap().contains("nobody"));
        let slug: String = f.c.conn().query_row("SELECT slug FROM accounts WHERE name = 'acme'", [], |r| r.get(0)).unwrap();
        let w = f.watch(Some(&slug), T0);
        assert_eq!(f.check(&w, T0 + 4000), 1);
        assert_eq!(f.sent(), [(STOPPED.to_string(), integ)]);
        // A rule of its own takes the place of the others' integrations.
        let own = {
            let account: i64 = f.c.conn().query_row("SELECT account_id FROM integrations WHERE id = ?", [integ], |r| r.get(0)).unwrap();
            f.integration(account)
        };
        f.rule(app, own, STOPPED);
        assert_eq!(f.check(&w, T0 + 4000 + 86_400), 1);
        assert_eq!(f.sent().last().unwrap(), &(STOPPED.to_string(), own));
        // Both hear that it is over.
        f.ok_at(T0 + 100_000);
        assert_eq!(f.check(&w, T0 + 100_001), 2);
        // Neither one alerts are not delivered to nor a disabled one is a
        // way to tell anyone.
        assert_eq!(w.unheard(&f.c.conn()).unwrap(), None);
        for off in ["kind = 'linear'", "kind = 'webhook', enabled = 0"] {
            f.c.conn().execute(&format!("UPDATE integrations SET {off}"), []).unwrap();
            assert!(w.unheard(&f.c.conn()).unwrap().is_some(), "{off}");
        }
    }

    #[test]
    fn one_alert_that_cannot_be_written_leaves_none() {
        let f = F::new("atomic");
        let (account, app, _) = f.account("acme");
        let second = f.integration(account);
        f.rule(app, second, "new_issue");
        f.ok_at(T0);
        f.c.conn()
            .execute_batch(&format!("CREATE TRIGGER no BEFORE INSERT ON alerts WHEN NEW.integration_id = {second} BEGIN SELECT RAISE(ABORT, 'no'); END;"))
            .unwrap();
        let w = f.watch(None, T0);
        assert!(w.check(&f.c.conn(), T0 + 4000).is_err());
        assert!(f.sent().is_empty(), "the next check tells both");
        f.c.conn().execute_batch("DROP TRIGGER no").unwrap();
        assert_eq!(f.check(&w, T0 + 4060), 2);
    }
}
