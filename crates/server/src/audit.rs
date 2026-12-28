//! Who changed access to this server, and when: users, sign-ins, API
//! tokens, members, invitations, integrations and ingest tokens.
//!
//! Triggers on the control database write `audit_events`, so a change made
//! with `sqlite3` on the host is recorded like one made in the dashboard.
//! `Control::tx` then stamps the rows its own transaction wrote with the
//! request behind them. The transaction holds SQLite's write lock from
//! before its first row to its commit, so no other writer's row can be
//! among them. A row nobody stamped (`source` NULL) was written by
//! something other than this server.
//!
//! No secret is recorded, only which columns changed. Rows cannot be deleted,
//! or changed once stamped, by accident; someone with root on the host can
//! still drop the triggers.

use std::cell::RefCell;

use rusqlite::{Connection, params};

/// The request a change came from.
#[derive(Debug, Clone, Default)]
pub struct Actor {
    pub user_id: Option<i64>,
    pub email: Option<String>,
    pub session_id: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// "POST /settings/integrations" (`route`).
    pub request: String,
}

tokio::task_local! {
    static REQUEST: Actor;
}
thread_local! {
    static BLOCKING: RefCell<Option<Actor>> = const { RefCell::new(None) };
}

/// A request path fit to keep forever: without its query, and with anything
/// that is not plainly a word or a row id left out. `/invitations/{token}`
/// carries a credential, and so may a route added later.
pub fn route(path: &str) -> String {
    let plain = |s: &str| s.len() <= 24 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    path.split('/').take(12).map(|s| if plain(s) { s } else { "[hidden]" }).collect::<Vec<_>>().join("/")
}

/// Runs a request's handler with `actor` behind every write it makes.
pub async fn scope<F: Future>(actor: Actor, f: F) -> F::Output {
    REQUEST.scope(actor, f).await
}

/// The current request's actor, on its task or on a blocking thread it used.
pub fn current() -> Option<Actor> {
    BLOCKING.with(|b| b.borrow().clone()).or_else(|| REQUEST.try_with(Clone::clone).ok())
}

/// Carries `actor` onto a blocking thread, which has no task locals.
pub fn on_thread<T>(actor: Option<Actor>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Actor>);
    impl Drop for Restore {
        fn drop(&mut self) {
            // Threads are reused: also on a panic, never leave a request behind.
            BLOCKING.with(|b| *b.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(BLOCKING.with(|b| b.replace(actor)));
    f()
}

pub(crate) fn last_id(tx: &Connection) -> rusqlite::Result<i64> {
    tx.prepare_cached("SELECT COALESCE(MAX(id), 0) FROM audit_events")?.query_row([], |r| r.get(0))
}

/// Attributes the rows written since `before` in this transaction.
pub(crate) fn stamp(tx: &Connection, before: i64) -> rusqlite::Result<()> {
    if last_id(tx)? == before {
        return Ok(());
    }
    let actor = current().unwrap_or_else(|| Actor {
        // A background job, or a command such as `railwatch env create`.
        request: format!("railwatch {}", std::env::args().nth(1).unwrap_or_default()).trim_end().to_string(),
        ..Actor::default()
    });
    tx.execute(
        "UPDATE audit_events SET source = 'railwatch', actor_user_id = ?2, actor_email = ?3, actor_session_id = ?4, ip_address = ?5, user_agent = ?6, request = ?7
         WHERE id > ?1 AND source IS NULL",
        params![before, actor.user_id, actor.email, actor.session_id, actor.ip, actor.user_agent, actor.request],
    )?;
    Ok(())
}

const TABLE: &str = "
CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
  occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f', 'now')),
  action TEXT NOT NULL,
  subject_id INTEGER NOT NULL,
  account_id INTEGER,
  user_id INTEGER,
  label TEXT,
  detail TEXT NOT NULL DEFAULT '{}',
  source TEXT,
  actor_user_id INTEGER,
  actor_email TEXT,
  actor_session_id INTEGER,
  ip_address TEXT,
  user_agent TEXT,
  request TEXT
);
CREATE INDEX index_audit_events_on_account_id ON audit_events (account_id, id);
CREATE INDEX index_audit_events_on_user_id ON audit_events (user_id, id);
CREATE TRIGGER audit_events_keep BEFORE DELETE ON audit_events BEGIN
  SELECT RAISE(ABORT, 'audit events are never deleted');
END;
CREATE TRIGGER audit_events_stamp_once BEFORE UPDATE ON audit_events
WHEN OLD.source IS NOT NULL OR NEW.source IS NULL OR NEW.id IS NOT OLD.id OR NEW.occurred_at IS NOT OLD.occurred_at
  OR NEW.action IS NOT OLD.action OR NEW.subject_id IS NOT OLD.subject_id OR NEW.account_id IS NOT OLD.account_id
  OR NEW.user_id IS NOT OLD.user_id OR NEW.label IS NOT OLD.label OR NEW.detail IS NOT OLD.detail
BEGIN
  SELECT RAISE(ABORT, 'audit events are never changed');
END;
";

/// One audited table. `{r}` is NEW, or OLD for a delete.
struct Audited {
    table: &'static str,
    noun: &'static str,
    account: &'static str,
    user: &'static str,
    label: &'static str,
    /// json_object arguments describing the row. Never a secret or digest.
    detail: &'static str,
    /// Columns whose change matters. Bookkeeping (last_used_at, last_error)
    /// is left out: it changes on every use.
    columns: &'static [&'static str],
    /// (action, condition) for changes with a name of their own.
    named: &'static [(&'static str, &'static str)],
}

const APPLICATION_ACCOUNT: &str = "(SELECT account_id FROM applications WHERE id = {r}.application_id)";

const AUDITED: &[Audited] = &[
    Audited {
        table: "users",
        noun: "user",
        account: "NULL",
        user: "{r}.id",
        label: "{r}.email",
        detail: "'verified', {r}.verified, 'provider', {r}.provider",
        columns: &["email", "password_digest", "verified", "provider", "uid", "password_reset_sent_at"],
        named: &[("password_reset_requested", "NEW.password_reset_sent_at IS NOT OLD.password_reset_sent_at")],
    },
    Audited {
        table: "sessions",
        noun: "session",
        account: "NULL",
        user: "{r}.user_id",
        label: "(SELECT email FROM users WHERE id = {r}.user_id)",
        detail: "'ip_address', {r}.ip_address, 'user_agent', {r}.user_agent",
        columns: &["user_id", "token"],
        named: &[],
    },
    Audited {
        table: "api_tokens",
        noun: "api_token",
        account: "COALESCE({r}.account_id, (SELECT account_id FROM applications WHERE id = {r}.application_id))",
        user: "{r}.user_id",
        label: "{r}.name",
        detail: "'scopes', {r}.scopes, 'application_id', {r}.application_id, 'expires_at', {r}.expires_at, 'role_ceiling', {r}.role_ceiling",
        columns: &["user_id", "name", "scopes", "account_id", "application_id", "expires_at", "token_digest", "role_ceiling", "revoked_at"],
        named: &[("revoked", "OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL")],
    },
    Audited {
        table: "memberships",
        noun: "member",
        account: "{r}.account_id",
        user: "{r}.user_id",
        label: "(SELECT email FROM users WHERE id = {r}.user_id)",
        detail: "'role', {r}.role",
        columns: &["account_id", "user_id", "role"],
        named: &[],
    },
    Audited {
        table: "invitations",
        noun: "invitation",
        account: "{r}.account_id",
        user: "NULL",
        label: "{r}.email",
        detail: "'role', {r}.role, 'inviter_id', {r}.inviter_id",
        columns: &["account_id", "email", "role", "inviter_id", "token_digest", "accepted_at"],
        named: &[("accepted", "OLD.accepted_at IS NULL AND NEW.accepted_at IS NOT NULL")],
    },
    Audited {
        table: "integrations",
        noun: "integration",
        account: "{r}.account_id",
        user: "NULL",
        label: "{r}.name",
        detail: "'kind', {r}.kind, 'enabled', {r}.enabled",
        columns: &["account_id", "kind", "name", "enabled", "settings", "encrypted_settings"],
        named: &[],
    },
    Audited {
        table: "environments",
        noun: "environment",
        account: APPLICATION_ACCOUNT,
        user: "NULL",
        label: "{r}.slug",
        detail: "'application_id', {r}.application_id",
        columns: &["application_id", "token_digest", "sentry_token_digest"],
        named: &[],
    },
];

fn trigger(a: &Audited, action: &str, event: &str, when: &str, row: &str, changed: Option<String>) -> String {
    let detail = changed.map_or_else(|| a.detail.to_string(), |c| format!("{}, 'changed', {c}", a.detail));
    let when = if when.is_empty() { String::new() } else { format!("WHEN {when} ") };
    format!(
        "CREATE TRIGGER audit_{table}_{action} AFTER {event} ON {table} {when}BEGIN
           INSERT INTO audit_events (action, subject_id, account_id, user_id, label, detail)
           VALUES ('{noun}.{action}', {{r}}.id, {account}, {user}, {label}, json_object({detail}));
         END;\n",
        table = a.table,
        noun = a.noun,
        account = a.account,
        user = a.user,
        label = a.label,
    )
    .replace("{r}", row)
}

/// The migration: the table, and a trigger per kind of change.
pub(crate) fn create(tx: &Connection) -> rusqlite::Result<()> {
    let mut sql = TABLE.to_string();
    for a in AUDITED {
        let of = format!("UPDATE OF {}", a.columns.join(", "));
        let differs = a.columns.iter().map(|c| format!("NEW.{c} IS NOT OLD.{c}")).collect::<Vec<_>>().join(" OR ");
        // "token_digest,scopes": the names only.
        let changed = a.columns.iter().map(|c| format!("CASE WHEN NEW.{c} IS NOT OLD.{c} THEN '{c},' ELSE '' END")).collect::<Vec<_>>().join(" || ");
        let changed = format!("rtrim({changed}, ',')");
        sql += &trigger(a, "created", "INSERT", "", "NEW", None);
        sql += &trigger(a, "deleted", "DELETE", "", "OLD", None);
        let mut other = format!("({differs})");
        for (action, when) in a.named {
            sql += &trigger(a, action, &of, when, "NEW", Some(changed.clone()));
            other += &format!(" AND NOT ({when})");
        }
        sql += &trigger(a, "changed", &of, &other, "NEW", Some(changed));
    }
    tx.execute_batch(&sql)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_recorded_route_keeps_words_and_ids_and_no_token() {
        assert_eq!(super::route("/settings/invitations/12/resend"), "/settings/invitations/12/resend");
        assert_eq!(super::route("/auth/google_oauth2/callback"), "/auth/google_oauth2/callback");
        for _ in 0..50 {
            assert_eq!(super::route(&format!("/invitations/{}", crate::control::base58(32))), "/invitations/[hidden]");
        }
    }
}
