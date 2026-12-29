//! The control database (`control.sqlite3`): railwatch-cloud's primary
//! database minus billing (schema in control_schema/). Column names, value
//! formats (datetime(6) as "YYYY-MM-DD HH:MM:SS.ffffff", dates as
//! "YYYY-MM-DD", JSON as text) are Rails', so a Rails primary file can be
//! imported row for row (import_rails.rs).
//!
//! This file holds what ingest needs (Environment.authenticate, usage,
//! Kamal markers) plus the model rules the web app needs, named after the
//! Ruby models: Account#assign_slug, Application#assign_defaults,
//! Environment#assign_slug/#assign_token, User (has_secure_password),
//! Session, Membership, Invitation, ApiToken.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::control_schema::{self, SELF_HOSTED_PLAN, SELF_HOSTED_QUOTA};

pub(crate) mod validation;
pub use validation::{name_errors, password_errors, validate_application, validate_environment_name, validate_new_user};

/// What ingest needs of an environment (Environment + its account).
#[derive(Debug, Clone)]
pub struct Environment {
    pub id: i64,
    pub slug: String,
    pub paused: bool,
    /// Account#monthly_event_quota + additional_events_cap when the server
    /// enforces quota (`enforce_quota`); None otherwise.
    pub monthly_event_quota: Option<i64>,
    /// Account#events_this_month: the ledger, summed over the account.
    pub events_this_month: i64,
    pub usage_month: Option<String>,
    pub retention_days: i64,
    pub ingest_followup_gc_before: i64,
    pub raw_pruned_through: Option<i64>,
    /// The account it belongs to (the disk budget's share is per account).
    pub account_id: i64,
}

impl Environment {
    /// Account#quota_exhausted?. `events_this_month` is already the current
    /// month's ledger total, so the month argument only guards a stale read.
    pub fn quota_exhausted(&self, current_month: &str) -> bool {
        let used = if self.usage_month.as_deref() == Some(current_month) { self.events_this_month } else { 0 };
        self.monthly_event_quota.is_some_and(|q| used >= q)
    }

    /// Environment#ingest_floor in epoch seconds.
    pub fn ingest_floor(&self, now: f64) -> f64 {
        let retention = now - (self.retention_days * 86_400) as f64;
        match self.raw_pruned_through {
            Some(p) => retention.max(p as f64 / 1e6),
            None => retention,
        }
    }
}

pub struct Control {
    path: std::path::PathBuf,
    application: std::sync::OnceLock<laravel::Application>,
    conn: Mutex<Connection>,
    enforce_quota: bool,
    /// The integration-settings key and SMTP for alert delivery, set once
    /// at startup (`configure_alerting`). Unset (tests, CLI), integrations
    /// whose secrets are encrypted fail delivery visibly.
    alerting: std::sync::OnceLock<crate::alerts::integration::Alerting>,
    /// When `answers` last read the database, and whether it could.
    health: Mutex<Option<(std::time::Instant, bool)>>,
    health_reads: std::sync::atomic::AtomicU64,
}

pub fn digest(token: &str) -> String {
    crate::ingest::receipt_headers::hex(&Sha256::digest(token.as_bytes()))
}

/// `SecureRandom.base58(n)`
pub fn base58(n: usize) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out = String::with_capacity(n);
    let mut buf = [0u8; 64];
    while out.len() < n {
        getrandom::fill(&mut buf).expect("random");
        for b in buf {
            // Rejection sampling keeps every character uniform.
            if (b as usize) < 58 * 4 && out.len() < n {
                out.push(ALPHABET[b as usize % 58] as char);
            }
        }
    }
    out
}

/// `"rw_" + SecureRandom.base58(44)` (Environment#assign_token)
pub fn new_token() -> String {
    format!("rw_{}", base58(44))
}

/// `"rws_" + SecureRandom.base58(44)`: dedicated Sentry Envelope DSN key.
/// Authorizes ONLY `POST /api/{project_id}/envelope/` and never native
/// `/ingest*` write endpoints (deploys, Kamal markers, source maps).
pub fn new_sentry_token() -> String {
    format!("rws_{}", base58(44))
}

pub fn now_db() -> String {
    crate::time::quoted_date_micros(crate::time::now_micros())
}

/// "YYYY-MM-DD HH:MM:SS[.ffffff]" -> epoch micros (0 when unparseable).
fn micros(s: &str) -> i64 {
    crate::time::parse_db_time(s).unwrap_or(0)
}

/// Errors a model write can fail with: validation messages per attribute,
/// as `record.errors` (`{"name": ["can't be blank"]}`), or SQLite.
#[derive(Debug)]
pub enum ModelError {
    Invalid(Vec<(String, String)>),
    Sql(rusqlite::Error),
}

impl From<rusqlite::Error> for ModelError {
    fn from(e: rusqlite::Error) -> Self {
        ModelError::Sql(e)
    }
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ModelError::Invalid(errors) => {
                let parts: Vec<String> = errors.iter().map(|(k, m)| full_message(k, m)).collect();
                f.write_str(&parts.join(", "))
            }
            ModelError::Sql(e) => write!(f, "{e}"),
        }
    }
}

/// ActiveModel's full_message: "Name can't be blank".
pub fn full_message(attr: &str, message: &str) -> String {
    if attr == "base" {
        return message.to_string();
    }
    let human = attr.replace('_', " ");
    let mut c = human.chars();
    let human = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
    format!("{human} {message}")
}

pub type ModelResult<T> = Result<T, ModelError>;

fn invalid<T>(attr: &str, message: &str) -> ModelResult<T> {
    Err(ModelError::Invalid(vec![(attr.into(), message.into())]))
}

/// The longest user or account name (User.name's limit in the sign-up form).
/// Names go into email subjects and bodies (invitations), so they are short
/// and have no control characters.
pub const MAX_NAME_CHARS: usize = 100;

/// A name from elsewhere (an identity provider) made acceptable: control
/// characters become spaces, then it is cut to MAX_NAME_CHARS.
pub fn clean_name(name: &str) -> String {
    name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().chars().take(MAX_NAME_CHARS).collect::<String>().trim().to_string()
}

fn unique_violation(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE)
}

/// ActiveSupport's String#parameterize for the inputs people type as names:
/// ASCII letters and digits kept (lower-cased), every other run becomes one
/// "-", trimmed. (Rails transliterates accented Latin letters first; those
/// are dropped here. docs/DIFFERENCES.md.)
pub fn parameterize(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            if dash && !out.is_empty() {
                out.push('-');
            }
            dash = false;
            out.push(c.to_ascii_lowercase());
        } else {
            dash = true;
        }
    }
    out
}

/// URI::MailTo::EMAIL_REGEXP
pub fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else { return false };
    let local_ok = !local.is_empty() && local.bytes().all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b));
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = !domain.is_empty()
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-') && !l.ends_with('-'));
    local_ok && domain_ok
}

// Shared by the synchronous control tools and Laravel's request guard.
// The usage ledger is only needed on the write path when quotas are on.
macro_rules! environments {
    ($condition:literal, $quota:literal) => {
        concat!(
            "SELECT e.id, e.slug, e.paused_at IS NOT NULL, a.monthly_event_quota + a.additional_events_cap,
            CASE WHEN ",
            $quota,
            " THEN
              (SELECT COALESCE(SUM(m.events), 0) FROM ingest_usage_months m JOIN environments e2 ON e2.id = m.environment_id
                 JOIN applications ap2 ON ap2.id = e2.application_id WHERE ap2.account_id = a.id AND m.month = ?2)
            ELSE 0 END, a.retention_days, e.ingest_followup_gc_before, e.raw_pruned_through, a.id
            FROM environments e JOIN applications ap ON ap.id = e.application_id JOIN accounts a ON a.id = ap.account_id ",
            $condition
        )
    };
}

fn month_start(month: &str) -> String {
    format!("{month}-01")
}

impl Control {
    pub fn open(path: &Path) -> rusqlite::Result<Control> {
        Self::open_with(path, false)
    }

    pub fn open_with(path: &Path, enforce_quota: bool) -> rusqlite::Result<Control> {
        let mut conn = Self::connect(path)?;
        control_schema::migrate(&mut conn)?;
        Ok(Control {
            path: path.to_owned(),
            application: std::sync::OnceLock::new(),
            conn: Mutex::new(conn),
            enforce_quota,
            alerting: std::sync::OnceLock::new(),
            health: Mutex::new(None),
            health_reads: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn connect(path: &Path) -> rusqlite::Result<Connection> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch("PRAGMA journal_mode = wal; PRAGMA synchronous = normal; PRAGMA foreign_keys = on;")?;
        Ok(conn)
    }

    /// A connection of the caller's own, for background work that reads
    /// telemetry between its control reads and writes. `conn` is one lock
    /// for the whole server: held for such a read, it stopped sign-ins, MCP
    /// and `/up` for up to 95 seconds.
    ///
    /// It waits a minute for another writer, not five seconds: nobody is
    /// waiting for it, and a scan that gives up between recording an issue
    /// and firing its alert never fires it.
    pub fn own_conn(&self) -> rusqlite::Result<Connection> {
        let conn = Self::connect(&self.path)?;
        conn.busy_timeout(std::time::Duration::from_secs(60))?;
        Ok(conn)
    }

    /// One Laravel runtime per control database. Configure before starting
    /// background workers so HTTP and offline deliveries use the same settings.
    pub fn configure_application(&self, config: &crate::config::Config) -> &laravel::Application {
        self.application.get_or_init(|| crate::web::application(&config.url, config.smtp.as_ref(), &self.path))
    }

    pub fn application(&self) -> &laravel::Application {
        self.application.get_or_init(|| {
            let settings = self.alerting();
            crate::web::application(settings.map_or("http://localhost", |s| s.url.as_str()), settings.and_then(|s| s.smtp.as_ref()), &self.path)
        })
    }

    pub fn configure_alerting(&self, a: crate::alerts::integration::Alerting) {
        let _ = self.alerting.set(a);
    }

    pub fn alerting(&self) -> Option<&crate::alerts::integration::Alerting> {
        self.alerting.get()
    }

    /// Whether the database answers one small read, for `/up`. Read at most
    /// once a second: `/up` is public and comes before every rate limit, so
    /// a flood of it must not become a flood on the one connection every
    /// account shares (hunt 2, P1). A wedged database still fails within a
    /// second.
    ///
    /// The health lock is held across the check, the read and the store, so
    /// requests that find the answer stale wait for one read instead of
    /// each making their own.
    pub fn answers(&self) -> bool {
        const FRESH: std::time::Duration = std::time::Duration::from_secs(1);
        let mut health = self.health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, ok)) = *health
            && at.elapsed() < FRESH
        {
            return ok;
        }
        self.health_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ok = self.with(|c| c.query_row("SELECT count(*) FROM railwatch_migrations", [], |r| r.get::<_, i64>(0))).is_ok();
        *health = Some((std::time::Instant::now(), ok));
        ok
    }

    /// How many times `answers` has read the database (for tests).
    pub fn health_reads(&self) -> u64 {
        self.health_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        f(&self.conn())
    }

    /// A write that may fail validation, in one IMMEDIATE transaction.
    /// Changes to an audited table (audit.rs) go through here, never `with`:
    /// this is where they get the name of whoever made them.
    pub fn tx<T>(&self, f: impl FnOnce(&rusqlite::Transaction) -> ModelResult<T>) -> ModelResult<T> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before = crate::audit::last_id(&tx)?;
        let out = f(&tx)?;
        crate::audit::stamp(&tx, before)?;
        tx.commit()?;
        Ok(out)
    }

    /// `tx` for a write to an audited table that has nothing to validate.
    fn audited<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        self.tx(|tx| Ok(f(tx)?)).map_err(|e| match e {
            ModelError::Sql(e) => e,
            ModelError::Invalid(_) => unreachable!("nothing here validates"),
        })
    }

    fn ingest_row(&self, r: &rusqlite::Row, month: &str) -> rusqlite::Result<Environment> {
        Ok(Environment {
            id: r.get(0)?,
            slug: r.get(1)?,
            paused: r.get(2)?,
            monthly_event_quota: if self.enforce_quota { Some(r.get(3)?) } else { None },
            events_this_month: r.get(4)?,
            usage_month: Some(month.to_string()),
            retention_days: r.get(5)?,
            ingest_followup_gc_before: micros(&r.get::<_, String>(6)?),
            raw_pruned_through: r.get::<_, Option<String>>(7)?.map(|s| micros(&s)),
            account_id: r.get(8)?,
        })
    }

    /// Read through the Laravel pool without contending for the control
    /// writer. Native and envelope credentials use different indexed columns.
    pub(crate) async fn ingest_identity(&self, token: &str, sentry: bool) -> laravel::Result<Option<Environment>> {
        let connection = laravel::db::default_connection()?;
        let sql = if sentry { environments!("WHERE e.sentry_token_digest = ?1", "?3") } else { environments!("WHERE e.token_digest = ?1", "?3") };
        let month = month_of(crate::time::now_micros());
        let Some(row) = connection.query(sql).bind(digest(token)).bind(month_start(&month)).bind(self.enforce_quota).select_one().await? else {
            return Ok(None);
        };
        Ok(Some(Environment {
            id: row.try_get(0)?,
            slug: row.try_get(1)?,
            paused: row.try_get(2)?,
            monthly_event_quota: if self.enforce_quota { Some(row.try_get(3)?) } else { None },
            events_this_month: row.try_get(4)?,
            usage_month: Some(month),
            retention_days: row.try_get(5)?,
            ingest_followup_gc_before: micros(&row.try_get::<String>(6)?),
            raw_pruned_through: row.try_get::<Option<String>>(7)?.as_deref().map(micros),
            account_id: row.try_get(8)?,
        }))
    }

    /// Environment.authenticate (native ingest token `rw_...` only).
    pub fn authenticate(&self, token: &str) -> rusqlite::Result<Option<Environment>> {
        if token.is_empty() {
            return Ok(None);
        }
        let d = digest(token);
        let month = month_of(crate::time::now_micros());
        self.with(|c| {
            c.prepare_cached(environments!("WHERE e.token_digest = ?1", "1"))?
                .query_row(params![d, month_start(&month)], |r| self.ingest_row(r, &month))
                .optional()
        })
    }

    /// Authenticate a dedicated Sentry envelope DSN key (`rws_...` only).
    /// Never matches the native environment ingest token (`token_digest`).
    pub fn authenticate_sentry(&self, token: &str) -> rusqlite::Result<Option<Environment>> {
        if token.is_empty() {
            return Ok(None);
        }
        let d = digest(token);
        let month = month_of(crate::time::now_micros());
        self.with(|c| {
            c.prepare_cached(environments!("WHERE e.sentry_token_digest = ?1", "1"))?
                .query_row(params![d, month_start(&month)], |r| self.ingest_row(r, &month))
                .optional()
        })
    }

    /// Mint or rotate the dedicated Sentry envelope DSN key for an environment.
    pub fn rotate_sentry_token(&self, environment_id: i64) -> rusqlite::Result<String> {
        self.audited(|c| rotate_sentry_token(c, environment_id))
    }

    /// Mint or rotate the dedicated Sentry envelope DSN key for an environment
    /// identified by slug. Returns `None` if no environment has that slug.
    pub fn rotate_sentry_token_by_slug(&self, slug: &str) -> rusqlite::Result<Option<String>> {
        self.with(|c| {
            let token = new_sentry_token();
            let updated = c.execute(
                "UPDATE environments SET sentry_token_digest = ?, sentry_token_prefix = ?, updated_at = ? WHERE slug = ?",
                params![digest(&token), &token[..12], now_db(), slug],
            )?;
            Ok((updated > 0).then_some(token))
        })
    }

    pub fn find(&self, id: i64) -> rusqlite::Result<Option<Environment>> {
        let month = month_of(crate::time::now_micros());
        self.with(|c| {
            c.prepare_cached(environments!("WHERE e.id = ?1", "1"))?.query_row(params![id, month_start(&month)], |r| self.ingest_row(r, &month)).optional()
        })
    }

    /// `railwatch env create/import`: an environment named `slug` in the
    /// self-hosted account/application for that retention (created on
    /// first use), with the given token digest.
    ///
    /// A slug a deleted environment had is never reused: the environment gets
    /// the next free `<slug>-N`, as in the web UI (PR #107 review L6). The
    /// returned environment's `slug` is the one used; its name is `slug`.
    pub fn create(&self, slug: &str, token_digest: &str, retention_days: i64) -> rusqlite::Result<Environment> {
        validate_slug(slug).map_err(rusqlite::Error::InvalidParameterName)?;
        let id = self
            .tx(|tx| {
                let name = if retention_days == 30 { "default".to_string() } else { format!("default-{retention_days}d") };
                // The operator's own account for this retention: the one
                // under that slug that NO user is a member of. A server from
                // before create_account refused these slugs may hold a
                // user's account under one; that is never the operator's, and
                // the operator's is then made under the next free name.
                let account = match tx
                    .query_row(
                        "SELECT a.id FROM accounts a WHERE (a.slug = ?1 OR a.slug LIKE ?1 || '-cli%')
                           AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id) ORDER BY a.id LIMIT 1",
                        [&name],
                        |r| r.get(0),
                    )
                    .optional()?
                {
                    Some(id) => id,
                    None => {
                        let mut slug = name.clone();
                        for n in 1.. {
                            let taken: bool = tx.query_row("SELECT 1 FROM accounts WHERE slug = ?", [&slug], |_| Ok(true)).optional()?.unwrap_or(false);
                            if !taken {
                                break;
                            }
                            slug = if n == 1 { format!("{name}-cli") } else { format!("{name}-cli-{n}") };
                        }
                        insert_account(tx, &name, &slug, retention_days)?
                    }
                };
                let app = match tx.query_row("SELECT id FROM applications WHERE account_id = ? AND slug = 'default'", [account], |r| r.get(0)).optional()? {
                    Some(id) => id,
                    None => insert_application(tx, account, "default", "default", "APP", None, "main")?,
                };
                let retired = slug_retired(tx, slug)?;
                let used = if retired { free_slug(tx, slug)? } else { slug.to_string() };
                insert_environment(tx, app, slug, &used, token_digest, "rw_")
            })
            .map_err(|e| match e {
                ModelError::Sql(e) => e,
                ModelError::Invalid(m) => rusqlite::Error::InvalidParameterName(format!("{m:?}")),
            })?;
        Ok(self.find(id)?.expect("just created"))
    }

    pub fn list(&self) -> rusqlite::Result<Vec<Environment>> {
        let month = month_of(crate::time::now_micros());
        self.with(|c| {
            let mut s = c.prepare(environments!("ORDER BY e.id", "1"))?;
            s.query_map(params![rusqlite::types::Null, month_start(&month)], |r| self.ingest_row(r, &month))?.collect()
        })
    }

    /// Whether ingest is turned away over quota (`enforce_quota`).
    pub fn enforces_quota(&self) -> bool {
        self.enforce_quota
    }

    /// Environment#count_events!: the ledger row for the month, then the
    /// cached counter and last_seen_at, forward only (CACHE_FORWARD,
    /// LAST_SEEN_FORWARD), aggregated per second by followups.rs.
    pub fn count_events(&self, id: i64, month: &str, n: i64, last_seen: &str) -> rusqlite::Result<()> {
        let month = month_start(month);
        let now = now_db();
        self.with(|c| {
            c.prepare_cached(
                "INSERT INTO ingest_usage_months (environment_id, month, events, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT (environment_id, month) DO UPDATE SET events = events + excluded.events, updated_at = excluded.updated_at",
            )?
            .execute(params![id, month, n, now])?;
            c.prepare_cached(
                "UPDATE environments SET
                   events_this_month = CASE WHEN usage_month IS NULL OR usage_month < ?2 THEN ?3
                                            WHEN usage_month = ?2 THEN events_this_month + ?3
                                            ELSE events_this_month END,
                   usage_month = CASE WHEN usage_month IS NULL OR usage_month < ?2 THEN ?2 ELSE usage_month END,
                   last_seen_at = CASE WHEN last_seen_at IS NULL OR last_seen_at < ?4 THEN ?4 ELSE last_seen_at END
                 WHERE id = ?1",
            )?
            .execute(params![id, month, n, last_seen])?;
            Ok(())
        })
    }

    pub fn touch_last_seen(&self, id: i64, at: &str) -> rusqlite::Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE environments SET last_seen_at = CASE WHEN last_seen_at IS NULL OR last_seen_at < ?2 THEN ?2 ELSE last_seen_at END WHERE id = ?1",
                params![id, at],
            )?;
            Ok(())
        })
    }

    pub fn set_kamal(&self, id: i64, hosts_json: &str, config_json: &str) -> rusqlite::Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE environments SET expected_servers = ?2, kamal_config = ?3, updated_at = ?4 WHERE id = ?1",
                params![id, hosts_json, config_json, now_db()],
            )?;
            Ok(())
        })
    }

    /// A sign-in: User.authenticate_by, then the session row. The password
    /// check is bcrypt at cost 12, a few hundred milliseconds by design,
    /// and it runs with the control connection RELEASED. Every ingest
    /// request and every page takes that one connection, so a check made
    /// while holding it let a handful of anonymous sign-in attempts stall
    /// telemetry for every account.
    pub fn sign_in(&self, email: &str, password: &str, user_agent: Option<&str>, ip: Option<&str>) -> rusqlite::Result<Option<i64>> {
        self.sign_in_with(email, user_agent, ip, |digest| verify_password(password, digest))
    }

    /// `verify` is the password check, given the digest to check against
    /// (the dummy one when nobody has the address, so a miss costs what a
    /// hit costs).
    fn sign_in_with(&self, email: &str, user_agent: Option<&str>, ip: Option<&str>, verify: impl FnOnce(&str) -> bool) -> rusqlite::Result<Option<i64>> {
        let found = self.with(|c| find_user_by_email(c, email))?;
        self.finish_sign_in(found, user_agent, ip, verify)
    }

    pub(crate) fn finish_sign_in(
        &self,
        found: Option<User>,
        user_agent: Option<&str>,
        ip: Option<&str>,
        verify: impl FnOnce(&str) -> bool,
    ) -> rusqlite::Result<Option<i64>> {
        if !verify(found.as_ref().map_or(dummy_digest(), |u| u.password_digest.as_str())) {
            return Ok(None);
        }
        let Some(user) = found else { return Ok(None) };
        self.audited(|c| {
            // The connection was free while the password was checked: a
            // password change (or the user's deletion) in between ends
            // this sign-in, as it ends every other session.
            let current: Option<String> = c.query_row("SELECT password_digest FROM users WHERE id = ?", [user.id], |r| r.get(0)).optional()?;
            if current.as_deref() != Some(user.password_digest.as_str()) {
                return Ok(None);
            }
            create_session(c, user.id, user_agent, ip).map(Some)
        })
    }

    /// The shared connection for domain transactions. A panic while it was
    /// held (a handler bug) must not take the server down for everyone: the
    /// lock is recovered, not unwrapped. The connection itself is sound (a
    /// rusqlite Transaction rolls back when the panic drops it); anything
    /// a bare `BEGIN` left open is rolled back here.
    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        match self.conn.lock() {
            Ok(c) => c,
            Err(poisoned) => {
                self.conn.clear_poison();
                let c = poisoned.into_inner();
                if !c.is_autocommit() {
                    let _ = c.execute_batch("ROLLBACK");
                }
                tracing::error!("control database lock recovered after a panic");
                c
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inserts with the models' before_validation defaults.

/// Account.create!(name:) with assign_slug; a self-hosted plan, no billing.
pub fn insert_account(tx: &Connection, name: &str, slug: &str, retention_days: i64) -> ModelResult<i64> {
    let errors = name_errors(name);
    if !errors.is_empty() {
        return Err(ModelError::Invalid(errors));
    }
    let now = now_db();
    match tx.execute(
        "INSERT INTO accounts (name, slug, plan, monthly_event_quota, retention_days, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![name, slug, SELF_HOSTED_PLAN, SELF_HOSTED_QUOTA, retention_days, now],
    ) {
        Ok(_) => Ok(tx.last_insert_rowid()),
        Err(e) if unique_violation(&e) => invalid("slug", "has already been taken"),
        Err(e) => Err(e.into()),
    }
}

/// Account#assign_slug: name.parameterize, or 8 random hex characters; a
/// taken slug fails validation in Rails ("Slug has already been taken").
/// Here a numeric suffix is added instead, since every self-hosted user
/// names their account and collisions are ordinary (DIFFERENCES.md).
/// The slugs `railwatch env create` and `env import` look their account up
/// by (`Control::create`): "default", or "default-<N>d" for a retention of N
/// days. A dashboard user must never hold one. Whoever named an account
/// "Default" became the owner of the next environment the operator created
/// from the command line, and read everything sent to it.
pub fn cli_account_slug(slug: &str) -> bool {
    slug == "default"
        || slug.strip_prefix("default-").and_then(|rest| rest.strip_suffix('d')).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn create_account(tx: &Connection, name: &str, owner_id: i64) -> ModelResult<i64> {
    let base = Some(parameterize(name)).filter(|s| !s.is_empty()).unwrap_or_else(|| {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("random");
        crate::ingest::receipt_headers::hex(&b)
    });
    let mut slug = base.clone();
    for n in 2.. {
        let taken: bool = tx.query_row("SELECT 1 FROM accounts WHERE slug = ?", [&slug], |_| Ok(true)).optional()?.unwrap_or(false);
        if !taken && !cli_account_slug(&slug) {
            break;
        }
        slug = format!("{base}-{n}");
    }
    let id = insert_account(tx, name.trim(), &slug, 30)?;
    insert_membership(tx, id, owner_id, "owner")?;
    Ok(id)
}

pub fn insert_membership(tx: &Connection, account_id: i64, user_id: i64, role: &str) -> ModelResult<i64> {
    let now = now_db();
    tx.execute(
        "INSERT INTO memberships (account_id, user_id, role, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT (account_id, user_id) DO NOTHING",
        params![account_id, user_id, role, now],
    )?;
    Ok(tx.query_row("SELECT id FROM memberships WHERE account_id = ? AND user_id = ?", params![account_id, user_id], |r| r.get(0))?)
}

/// Application#assign_defaults + validations.
pub fn application_defaults(name: &str, issue_prefix: Option<&str>) -> (String, String) {
    let slug = parameterize(name);
    let prefix = issue_prefix.filter(|p| !p.is_empty()).map(str::to_string).unwrap_or_else(|| {
        let p: String = name.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase().chars().take(4).collect();
        if p.is_empty() { "APP".into() } else { p }
    });
    (slug, prefix)
}

pub fn insert_application(
    tx: &Connection,
    account_id: i64,
    name: &str,
    slug: &str,
    issue_prefix: &str,
    repository_url: Option<&str>,
    default_branch: &str,
) -> ModelResult<i64> {
    let errors = validate_application(name, slug, issue_prefix, repository_url);
    if !errors.is_empty() {
        return Err(ModelError::Invalid(errors));
    }
    let now = now_db();
    match tx.execute(
        "INSERT INTO applications (account_id, name, slug, issue_prefix, repository_url, default_branch, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![account_id, name, slug, issue_prefix, repository_url.filter(|u| !u.is_empty()), default_branch, now],
    ) {
        Ok(_) => {
            touch_account(tx, account_id)?;
            Ok(tx.last_insert_rowid())
        }
        Err(e) if unique_violation(&e) => invalid("slug", "has already been taken"),
        Err(e) => Err(e.into()),
    }
}

/// `belongs_to :account, touch: true`: the navigation cache key.
pub fn touch_account(tx: &Connection, account_id: i64) -> rusqlite::Result<()> {
    tx.execute("UPDATE accounts SET updated_at = ? WHERE id = ?", params![now_db(), account_id])?;
    Ok(())
}

pub fn touch_application(tx: &Connection, application_id: i64) -> rusqlite::Result<()> {
    let now = now_db();
    tx.execute("UPDATE applications SET updated_at = ? WHERE id = ?", params![now, application_id])?;
    tx.execute("UPDATE accounts SET updated_at = ? WHERE id = (SELECT account_id FROM applications WHERE id = ?)", params![now, application_id])?;
    Ok(())
}

pub fn insert_environment(tx: &Connection, application_id: i64, name: &str, slug: &str, token_digest: &str, token_prefix: &str) -> ModelResult<i64> {
    if let Some(m) = validate_environment_name(name) {
        return invalid("name", m);
    }
    validate_slug(slug).or_else(|_| invalid("slug", "is invalid"))?;
    if slug_retired(tx, slug)? {
        return invalid("slug", "was used by a deleted environment");
    }
    let taken_name: bool = tx
        .query_row("SELECT 1 FROM environments WHERE application_id = ? AND name = ?", params![application_id, name], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if taken_name {
        return invalid("name", "has already been taken");
    }
    let now = now_db();
    match tx.execute(
        "INSERT INTO environments (application_id, name, slug, token_digest, token_prefix, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![application_id, name, slug, token_digest, token_prefix, now],
    ) {
        Ok(_) => {
            touch_application(tx, application_id)?;
            Ok(tx.last_insert_rowid())
        }
        Err(e) if unique_violation(&e) => invalid("slug", "has already been taken"),
        Err(e) => Err(e.into()),
    }
}

/// Environment#assign_slug + #assign_token for a new environment of an
/// application: returns (id, plaintext token).
pub fn create_environment(tx: &Connection, application_id: i64, name: &str) -> ModelResult<(i64, String)> {
    let (id, token, _) = create_environment_with_slug(tx, application_id, name)?;
    Ok((id, token))
}

/// The web app provisions telemetry after commit using the exact slug
/// chosen in this transaction, without another trip to the control DB.
pub(crate) fn create_environment_with_slug(tx: &Connection, application_id: i64, name: &str) -> ModelResult<(i64, String, String)> {
    let (account_slug, app_slug): (String, String) =
        tx.query_row("SELECT a.slug, ap.slug FROM applications ap JOIN accounts a ON a.id = ap.account_id WHERE ap.id = ?", [application_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let slug = free_slug(tx, &format!("{account_slug}-{app_slug}-{name}"))?;
    let token = new_token();
    let id = insert_environment(tx, application_id, name, &slug, &digest(&token), &token[..12])?;
    Ok((id, token, slug))
}

/// Rotate only while the environment still belongs to this application and account.
pub fn rotate_token(tx: &Connection, account: i64, app: i64, id: i64) -> rusqlite::Result<Option<String>> {
    let token = new_token();
    let changed = tx.execute(
        "UPDATE environments SET token_digest = ?1, token_prefix = ?2, updated_at = ?3
         WHERE id = ?4 AND application_id = ?5 AND EXISTS (SELECT 1 FROM applications WHERE id = ?5 AND account_id = ?6)",
        params![digest(&token), &token[..12], now_db(), id, app, account],
    )?;
    Ok((changed == 1).then_some(token))
}

/// Mint or rotate an environment's dedicated Sentry envelope DSN key (`rws_...`).
/// Fails with `QueryReturnedNoRows` if no environment has `environment_id`.
pub fn rotate_sentry_token(tx: &Connection, environment_id: i64) -> rusqlite::Result<String> {
    let token = new_sentry_token();
    let updated = tx.execute(
        "UPDATE environments SET sentry_token_digest = ?, sentry_token_prefix = ?, updated_at = ? WHERE id = ?",
        params![digest(&token), &token[..12], now_db(), environment_id],
    )?;
    if updated == 0 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(token)
}

/// The longest environment slug (validate_slug).
const MAX_SLUG: usize = 128;

/// `base`, or `base-2`, `base-3`, ...: the first that no environment has and
/// none ever had (it names the telemetry on disk and in backups,
/// retired_environment_slugs). Cut so the suffix still fits MAX_SLUG (PR
/// #107 review L6: a long base failed as "slug is invalid").
pub fn free_slug(c: &Connection, base: &str) -> rusqlite::Result<String> {
    let cut = |n: usize| base[..base.len().min(n)].trim_end_matches('-').to_string();
    for n in 1.. {
        let slug = if n == 1 {
            cut(MAX_SLUG)
        } else {
            let suffix = format!("-{n}");
            format!("{}{suffix}", cut(MAX_SLUG - suffix.len()))
        };
        let live: bool = c.query_row("SELECT 1 FROM environments WHERE slug = ?", [&slug], |_| Ok(true)).optional()?.unwrap_or(false);
        if !live && !slug_retired(c, &slug)? {
            return Ok(slug);
        }
    }
    unreachable!()
}

/// Was `slug` an environment's that is gone (deleted, or found unowned on
/// disk or in the backup bucket)? Such a slug is never given out again.
pub fn slug_retired(c: &Connection, slug: &str) -> rusqlite::Result<bool> {
    Ok(c.query_row("SELECT 1 FROM retired_environment_slugs WHERE slug = ?", [slug], |_| Ok(true)).optional()?.unwrap_or(false))
}

/// Retires every name in `names` that no environment has: telemetry
/// directories and files, source map directories and backup objects left
/// by environments deleted before slugs were retired on delete. Idempotent;
/// returns how many were new.
pub fn retire_unowned(c: &Connection, names: impl IntoIterator<Item = String>) -> rusqlite::Result<usize> {
    let mut n = 0;
    for name in names {
        if validate_slug(&name).is_err() {
            continue;
        }
        n += c.execute(
            "INSERT OR IGNORE INTO retired_environment_slugs (slug, retired_at)
             SELECT ?1, ?2 WHERE NOT EXISTS (SELECT 1 FROM environments WHERE slug = ?1)",
            params![name, now_db()],
        )?;
    }
    Ok(n)
}

/// The environment slugs that names under `tenants_dir` and `sourcemaps_dir`
/// stand for: `<slug>/`, `<slug>.sqlite3` (+ -wal, -shm, .split).
pub fn storage_names(tenants_dir: &Path, sourcemaps_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for dir in [tenants_dir, sourcemaps_dir] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            out.push(name.split_once(".sqlite3").map_or(name.clone(), |(s, _)| s.to_string()));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Each environment slug's account, for the disk budget's per-account shares.
pub fn slug_accounts(c: &Connection) -> rusqlite::Result<std::collections::HashMap<String, i64>> {
    c.prepare("SELECT e.slug, ap.account_id FROM environments e JOIN applications ap ON ap.id = e.application_id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Slugs name tenant files and directories, so they must be path-safe.
pub fn validate_slug(slug: &str) -> Result<(), String> {
    if !slug.is_empty() && slug.len() <= 128 && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        Ok(())
    } else {
        Err(format!("invalid slug {slug:?}: use a-z, 0-9, - and _"))
    }
}

/// "YYYY-MM" of a UTC microsecond time; usage is counted per month.
pub fn month_of(micros: i64) -> String {
    crate::time::utc_seconds_string(micros.div_euclid(1_000_000))[..7].to_string()
}

// ---------------------------------------------------------------------------
// Users (has_secure_password: a bcrypt digest Rails can verify too).

/// ActiveModel::SecurePassword uses BCrypt::Engine.cost (12 in production).
pub const BCRYPT_COST: u32 = 12;
/// User: `validates :password, length: {minimum: 12}`.
pub const MIN_PASSWORD: usize = 12;
/// has_secure_password: passwords over 72 bytes are invalid.
pub const MAX_PASSWORD_BYTES: usize = 72;

pub fn hash_password(password: &str) -> String {
    // bcrypt crate writes $2b$; Ruby's bcrypt reads $2a$/$2b$/$2y$ alike.
    bcrypt::hash(password, BCRYPT_COST).expect("bcrypt")
}

pub fn verify_password(password: &str, digest: &str) -> bool {
    bcrypt::verify(password, digest).unwrap_or(false)
}

/// A digest to compare against when the user does not exist, so a miss
/// costs what a hit costs (authenticate_by's timing equalisation).
pub fn dummy_digest() -> &'static str {
    static D: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    D.get_or_init(|| hash_password(&base58(16)))
}

pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Control records use the imported Rails text timestamps. Map their names
/// explicitly so the ORM never rewrites them as native Timestamp columns.
#[laravel::model::model]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password_digest: String,
    pub verified: bool,
    pub provider: Option<String>,
    pub editor: String,
    pub editor_root: Option<String>,
    pub weekly_digest: bool,
    #[column("created_at")]
    pub registered_at: String,
    #[column("updated_at")]
    pub modified_at: String,
    #[serde(skip)]
    pub password_reset_sent_at: Option<String>,
}

const USER_COLUMNS: &str =
    "id, name, email, password_digest, verified, provider, editor, editor_root, weekly_digest, created_at, updated_at, password_reset_sent_at";

fn user_row(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        name: r.get(1)?,
        email: r.get(2)?,
        password_digest: r.get(3)?,
        verified: r.get(4)?,
        provider: r.get(5)?,
        editor: r.get(6)?,
        editor_root: r.get(7)?,
        weekly_digest: r.get(8)?,
        __connection: Default::default(),
        registered_at: r.get(9)?,
        modified_at: r.get(10)?,
        password_reset_sent_at: r.get(11)?,
    })
}

pub fn find_user(c: &Connection, id: i64) -> rusqlite::Result<Option<User>> {
    c.prepare_cached(&format!("SELECT {USER_COLUMNS} FROM users WHERE id = ?"))?.query_row([id], user_row).optional()
}

pub fn find_user_by_email(c: &Connection, email: &str) -> rusqlite::Result<Option<User>> {
    c.prepare_cached(&format!("SELECT {USER_COLUMNS} FROM users WHERE email = ?"))?.query_row([normalize_email(email)], user_row).optional()
}

/// Marks user `id` verified, but only while their address is still `email`,
/// the one a verification link proved. Whether it did.
///
/// The link is checked in one trip to the database and this runs in another,
/// and the account's address can change between them. A write by id alone
/// then verified an address nobody had proved: a link for an address you
/// own, replayed while you change the account to someone else's.
pub fn mark_email_verified(tx: &Connection, id: i64, email: &str) -> rusqlite::Result<bool> {
    Ok(tx.execute("UPDATE users SET verified = 1, updated_at = ? WHERE id = ? AND email = ?", params![now_db(), id, email])? == 1)
}

/// User.authenticate_by(email:, password:)
pub fn authenticate_by(c: &Connection, email: &str, password: &str) -> rusqlite::Result<Option<User>> {
    match find_user_by_email(c, email)? {
        Some(u) if verify_password(password, &u.password_digest) => Ok(Some(u)),
        Some(_) => Ok(None),
        None => {
            verify_password(password, dummy_digest());
            Ok(None)
        }
    }
}

/// User.create! for sign-up and setup. The caller validated, except the
/// name, which is checked here for every path (name_errors).
pub fn insert_user(tx: &Connection, name: &str, email: &str, password: &str, verified: bool) -> ModelResult<i64> {
    let errors = name_errors(name);
    if !errors.is_empty() {
        return Err(ModelError::Invalid(errors));
    }
    let now = now_db();
    match tx.execute(
        "INSERT INTO users (name, email, password_digest, verified, terms_accepted_at, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5)",
        params![name.trim(), normalize_email(email), hash_password(password), verified, now],
    ) {
        Ok(_) => Ok(tx.last_insert_rowid()),
        Err(e) if unique_violation(&e) => invalid("email", "has already been taken"),
        Err(e) => Err(e.into()),
    }
}

/// `after_update if: :password_digest_previously_changed?`: every other
/// session of the user is signed out.
pub fn set_password(tx: &Connection, user_id: i64, password: &str, keep_session: Option<i64>) -> rusqlite::Result<()> {
    tx.execute("UPDATE users SET password_digest = ?, updated_at = ? WHERE id = ?", params![hash_password(password), now_db(), user_id])?;
    tx.execute("DELETE FROM sessions WHERE user_id = ? AND id IS NOT ?", params![user_id, keep_session])?;
    Ok(())
}

/// The request still acts as who it loaded at its start: its session row
/// is still there and the user's, and (when given) the password digest the
/// request checked a password against is still the user's. A request reads
/// the user once and writes later; in between a password reset, a password
/// change or a trusted proxy's takeover of an unverified address
/// (proxy_auth::resolve) can replace the password and end every session.
/// A write that depends on that password check, or that mints a
/// credential, calls this in the transaction that performs it.
pub fn acting_as(c: &Connection, user_id: i64, session: Option<i64>, checked_digest: Option<&str>) -> rusqlite::Result<bool> {
    let Some(session) = session else { return Ok(false) };
    let live: Option<String> = c
        .query_row(
            "SELECT u.password_digest FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.user_id = ?",
            params![session, user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match (live, checked_digest) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(live), Some(checked)) => live == checked,
    })
}

/// A password change from Settings: the challenge was checked against
/// `checked_digest`. False (and nothing written) when the request no
/// longer acts as that user (`acting_as`). Call it in one transaction.
pub fn change_password(tx: &Connection, user_id: i64, session: Option<i64>, checked_digest: &str, password: &str) -> rusqlite::Result<bool> {
    if !acting_as(tx, user_id, session, Some(checked_digest))? {
        return Ok(false);
    }
    set_password(tx, user_id, password, session)?;
    Ok(true)
}

/// An email change from Settings, as `change_password`: the new address
/// stands unverified, and every other session of the user is signed out
/// (someone else's stolen one included). Call it in one transaction.
pub fn change_email(tx: &Connection, user_id: i64, session: Option<i64>, checked_digest: &str, email: &str) -> rusqlite::Result<bool> {
    if !acting_as(tx, user_id, session, Some(checked_digest))? {
        return Ok(false);
    }
    tx.execute("UPDATE users SET email = ?, verified = 0, updated_at = ? WHERE id = ?", params![email, now_db(), user_id])?;
    tx.execute("DELETE FROM sessions WHERE user_id = ? AND id IS NOT ?", params![user_id, session])?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Sessions

#[derive(Debug, Clone)]
pub struct Session {
    pub id: i64,
    pub user_id: i64,
    pub authenticated_at: Option<String>,
}

pub fn create_session(c: &Connection, user_id: i64, user_agent: Option<&str>, ip: Option<&str>) -> rusqlite::Result<i64> {
    let now = now_db();
    c.execute(
        "INSERT INTO sessions (user_id, user_agent, ip_address, authenticated_at, created_at, updated_at, token) VALUES (?1, ?2, ?3, ?4, ?4, ?4, ?5)",
        params![user_id, user_agent, ip, now, base58(32)],
    )?;
    Ok(c.last_insert_rowid())
}

/// What the `session_token` cookie carries for a session (signed by the
/// caller): "<id>.<token>". The id alone is not enough to name a session.
/// Ids are a counter, a restore from backup puts the counter back, and
/// `secret_key_base` is kept across a restore, so a cookie from before it
/// would open whoever was given its id afterwards. The token is random per
/// session, so a reused id never matches an outstanding cookie. None: no
/// such session.
pub fn session_cookie(c: &Connection, id: i64) -> rusqlite::Result<Option<String>> {
    let token: Option<Option<String>> = c.query_row("SELECT token FROM sessions WHERE id = ?", [id], |r| r.get(0)).optional()?;
    Ok(token.map(|t| t.map_or_else(|| id.to_string(), |t| format!("{id}.{t}"))))
}

/// The session a (verified) `session_token` cookie value names. A session
/// from before tokens (or an imported row) has none, and is opened by a bare
/// id only; a session with a token is never opened without it.
pub fn find_session_by_cookie(c: &Connection, value: &str) -> rusqlite::Result<Option<Session>> {
    let Some((id, given)) = session_parts(value) else { return Ok(None) };
    let stored: Option<Option<String>> = c.prepare_cached("SELECT token FROM sessions WHERE id = ?")?.query_row([id], |r| r.get(0)).optional()?;
    if stored.is_some_and(|token| session_matches(token.as_deref(), given)) { find_session(c, id) } else { Ok(None) }
}

pub(crate) fn session_parts(value: &str) -> Option<(i64, Option<&str>)> {
    let (id, token) = value.split_once('.').map_or((value, None), |(id, token)| (id, Some(token)));
    Some((id.parse().ok()?, token))
}

pub(crate) fn session_matches(stored: Option<&str>, given: Option<&str>) -> bool {
    use subtle::ConstantTimeEq;
    match (stored, given) {
        (Some(stored), Some(given)) => bool::from(stored.as_bytes().ct_eq(given.as_bytes())),
        (None, None) => true,
        _ => false,
    }
}

pub fn find_session(c: &Connection, id: i64) -> rusqlite::Result<Option<Session>> {
    c.prepare_cached("SELECT id, user_id, authenticated_at FROM sessions WHERE id = ?")?
        .query_row([id], |r| Ok(Session { id: r.get(0)?, user_id: r.get(1)?, authenticated_at: r.get(2)? }))
        .optional()
}

/// Session::RECENT_AUTHENTICATION_WINDOW (10 minutes).
pub fn recently_authenticated(s: &Session) -> bool {
    s.authenticated_at.as_deref().and_then(crate::time::parse_db_time).is_some_and(|t| crate::time::now_micros() - t < 600_000_000)
}

// ---------------------------------------------------------------------------
// Memberships / invitations / api tokens

pub const ROLES: [&str; 3] = ["owner", "admin", "member"];

pub fn membership_role(c: &Connection, account_id: i64, user_id: i64) -> rusqlite::Result<Option<String>> {
    c.prepare_cached("SELECT role FROM memberships WHERE account_id = ? AND user_id = ?")?.query_row(params![account_id, user_id], |r| r.get(0)).optional()
}

pub struct NewInvitation {
    pub id: i64,
    pub token: String,
}

/// Invitation.create!(email:, role:, inviter:): token base58(32), digest
/// stored, expires in 7 days.
pub fn create_invitation(tx: &Connection, account_id: i64, inviter_id: i64, email: &str, role: &str) -> ModelResult<NewInvitation> {
    let email = normalize_email(email);
    if email.is_empty() {
        return invalid("email", "can't be blank");
    }
    if !valid_email(&email) {
        return invalid("email", "is invalid");
    }
    if !["admin", "member"].contains(&role) {
        return invalid("role", "is not included in the list");
    }
    let token = base58(32);
    let now_us = crate::time::now_micros();
    let now = crate::time::quoted_date_micros(now_us);
    let expires = crate::time::quoted_date_micros(now_us + 7 * 86_400_000_000);
    match tx.execute(
        "INSERT INTO invitations (account_id, inviter_id, email, role, token_digest, expires_at, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![account_id, inviter_id, email, role, digest(&token), expires, now],
    ) {
        Ok(_) => Ok(NewInvitation { id: tx.last_insert_rowid(), token }),
        Err(e) if unique_violation(&e) => invalid("email", "already has a pending invitation"),
        Err(e) => Err(e.into()),
    }
}

#[derive(Debug, Clone)]
pub struct Invitation {
    pub id: i64,
    pub account_id: i64,
    pub inviter_id: i64,
    pub email: String,
    pub role: String,
}

/// Invitation.find_by_token (pending only).
pub fn find_invitation_by_token(c: &Connection, raw: &str) -> rusqlite::Result<Option<Invitation>> {
    if raw.is_empty() {
        return Ok(None);
    }
    c.query_row(
        "SELECT id, account_id, inviter_id, email, role FROM invitations WHERE token_digest = ? AND accepted_at IS NULL AND expires_at > ?",
        params![digest(raw), now_db()],
        |r| Ok(Invitation { id: r.get(0)?, account_id: r.get(1)?, inviter_id: r.get(2)?, email: r.get(3)?, role: r.get(4)? }),
    )
    .optional()
}

#[derive(Debug, PartialEq)]
pub enum AcceptError {
    RecipientMismatch,
    /// The user's address is not verified: anyone can set their email to an
    /// unused address with their own password, so an unverified match does
    /// not prove they own the invited mailbox.
    Unverified,
    Unavailable,
}

/// Invitation#accept!: the conditional UPDATE is the linearisation point.
/// Only for a user who verified the invited address, and only while the
/// inviter is still an admin or owner of the account.
pub fn accept_invitation(tx: &Connection, inv: &Invitation, user: &User, raw: &str) -> ModelResult<Result<(), AcceptError>> {
    if inv.email != normalize_email(&user.email) {
        return Ok(Err(AcceptError::RecipientMismatch));
    }
    if !user.verified {
        return Ok(Err(AcceptError::Unverified));
    }
    if !matches!(membership_role(tx, inv.account_id, inv.inviter_id)?.as_deref(), Some("owner" | "admin")) {
        return Ok(Err(AcceptError::Unavailable));
    }
    let now = now_db();
    let claimed = tx.execute(
        "UPDATE invitations SET accepted_at = ?1, updated_at = ?1 WHERE id = ?2 AND token_digest = ?3 AND accepted_at IS NULL AND expires_at > ?1",
        params![now, inv.id, digest(raw)],
    )?;
    if claimed != 1 {
        return Ok(Err(AcceptError::Unavailable));
    }
    insert_membership(tx, inv.account_id, user.id, &inv.role)?;
    Ok(Ok(()))
}

/// What a user loses with their place in an account (removed, or an admin
/// made a member): the invitations they sent there, so they cannot come
/// back through one, and (when removed) their tokens restricted to that
/// account or one of its applications.
pub fn withdraw_access(tx: &Connection, account_id: i64, user_id: i64, removed: bool) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM invitations WHERE account_id = ? AND inviter_id = ? AND accepted_at IS NULL", params![account_id, user_id])?;
    if removed {
        tx.execute(
            "UPDATE api_tokens SET revoked_at = ?1, updated_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL
               AND (account_id = ?3 OR application_id IN (SELECT id FROM applications WHERE account_id = ?3))",
            params![now_db(), user_id, account_id],
        )?;
    }
    Ok(())
}

/// ApiToken.issue!: "rwp_" + base58(40), SHA-256 digest stored.
pub fn issue_api_token(
    tx: &Connection,
    user_id: i64,
    name: &str,
    scopes: &[String],
    account_id: Option<i64>,
    application_id: Option<i64>,
    expires_at: Option<String>,
) -> ModelResult<(i64, String)> {
    const SCOPES: [&str; 5] = ["api", "mcp", "read", "write", "security"];
    if name.trim().is_empty() {
        return invalid("name", "can't be blank");
    }
    if name.chars().count() > 100 {
        return invalid("name", "is too long (maximum is 100 characters)");
    }
    if name.chars().any(char::is_control) {
        return invalid("name", "has control characters");
    }
    if scopes.is_empty() {
        return invalid("scopes", "can't be blank");
    }
    let unknown: Vec<&str> = scopes.iter().map(String::as_str).filter(|s| !SCOPES.contains(s)).collect();
    if !unknown.is_empty() {
        return invalid("scopes", &format!("contains unsupported values: {}", unknown.join(", ")));
    }
    let raw = format!("rwp_{}", base58(40));
    let now = now_db();
    let scopes_json = serde_json::to_string(scopes).expect("json");
    tx.execute(
        "INSERT INTO api_tokens (user_id, name, scopes, account_id, application_id, expires_at, token_digest, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
        params![user_id, name, scopes_json, account_id, application_id, expires_at, digest(&raw), now],
    )?;
    Ok((tx.last_insert_rowid(), raw))
}

/// A token made with `railwatch token create`, for a program that cannot
/// sign in. Always for one account, and for a user who is in it.
pub struct OperatorToken<'a> {
    pub name: &'a str,
    pub email: &'a str,
    /// The account's slug.
    pub account: &'a str,
    pub scopes: Vec<String>,
    /// It acts with at most this role (`api_tokens.role_ceiling`).
    pub role: &'a str,
    pub expires_days: Option<i64>,
}

pub fn issue_operator_token(tx: &Connection, new: &OperatorToken<'_>) -> ModelResult<(i64, String)> {
    if !["admin", "member"].contains(&new.role) {
        return invalid("role", "must be member or admin");
    }
    let Some(user) = find_user_by_email(tx, new.email)? else { return invalid("user", "does not exist") };
    let Some(account) = tx.query_row("SELECT id FROM accounts WHERE slug = ?", [new.account], |r| r.get::<_, i64>(0)).optional()? else {
        return invalid("account", "does not exist");
    };
    if membership_role(tx, account, user.id)?.is_none() {
        return invalid("user", "is not in that account");
    }
    let expires = new.expires_days.map(|d| crate::time::quoted_date_micros(crate::time::now_micros() + d * 86_400_000_000));
    let (id, token) = issue_api_token(tx, user.id, new.name, &new.scopes, Some(account), None, expires)?;
    tx.execute("UPDATE api_tokens SET role_ceiling = ? WHERE id = ?", params![new.role, id])?;
    Ok((id, token))
}

/// Whether an active token `id` was revoked.
pub fn revoke_api_token(tx: &Connection, id: i64) -> rusqlite::Result<bool> {
    Ok(tx.execute("UPDATE api_tokens SET revoked_at = ?1, updated_at = ?1 WHERE id = ?2 AND revoked_at IS NULL", params![now_db(), id])? == 1)
}

/// One line per token, for the operator. Never the token or its digest.
pub fn list_api_tokens(control: &Control) -> rusqlite::Result<Vec<String>> {
    control.with(|c| {
        c.prepare(
            // Quoted: a name with a line break must not look like two tokens.
            "SELECT t.id || '  ' || json_quote(t.name) || '  user=' || COALESCE(u.email, '?') || '  account=' || COALESCE(a.slug, 'all') || '  scopes=' || t.scopes
                    || '  role=' || COALESCE(t.role_ceiling, 'own') || '  created=' || t.created_at || '  last_used=' || COALESCE(t.last_used_at, 'never')
                    || CASE WHEN t.revoked_at IS NOT NULL THEN '  REVOKED ' || t.revoked_at WHEN t.expires_at IS NULL THEN '  no expiry' ELSE '  expires=' || t.expires_at END
             FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id LEFT JOIN accounts a ON a.id = t.account_id ORDER BY t.id",
        )?
        .query_map([], |r| r.get(0))?
        .collect()
    })
}

/// A throwaway password for fixture users (random, so no credential is
/// written into the source).
#[cfg(test)]
pub(crate) fn test_password() -> String {
    base58(16)
}

#[cfg(test)]
mod tests {
    /// `railwatch env create` picks its account by the slug "default". A
    /// dashboard user who named an account "Default" owned the next
    /// environment the operator made from the command line.
    #[test]
    fn the_cli_never_puts_an_environment_into_an_account_a_user_owns() {
        let dir = std::env::temp_dir().join(format!("rw-control-cli-account-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let mallory = c.tx(|tx| insert_user(tx, "Mallory", "mallory@example.com", &test_password(), false)).unwrap();
        let account_of = |c: &Control, env: i64| -> i64 {
            c.with(|x| {
                x.query_row("SELECT a.account_id FROM environments e JOIN applications a ON a.id = e.application_id WHERE e.id = ?", [env], |r| r.get(0))
            })
            .unwrap()
        };
        let members = |c: &Control, account: i64| -> i64 {
            c.with(|x| x.query_row("SELECT COUNT(*) FROM memberships WHERE account_id = ?", [account], |r| r.get(0))).unwrap()
        };

        // Today: a user cannot take the names the CLI looks up.
        for name in ["Default", "default", "Default 7d", "default-90d"] {
            let theirs = c.tx(|tx| create_account(tx, name, mallory)).unwrap();
            let slug: String = c.with(|x| x.query_row("SELECT slug FROM accounts WHERE id = ?", [theirs], |r| r.get(0))).unwrap();
            assert!(!cli_account_slug(&slug), "{name:?} became {slug:?}");
        }
        assert!(!cli_account_slug("defaults") && !cli_account_slug("default-d") && !cli_account_slug("default-7days") && !cli_account_slug("my-default"));

        // A server from before that rule: a user's account already holds the
        // slug. The CLI must not use it.
        let squatted = c.tx(|tx| insert_account(tx, "Default", "default", 30)).unwrap();
        c.tx(|tx| insert_membership(tx, squatted, mallory, "owner")).unwrap();
        let first = c.create("production", "digest-1", 30).unwrap();
        let operators = account_of(&c, first.id);
        assert_ne!(operators, squatted, "the operator's environment went into a user's account");
        assert_eq!(members(&c, operators), 0, "nobody was made a member of the operator's account");
        // And it finds its own account again, rather than making one per run.
        let second = c.create("staging", "digest-2", 30).unwrap();
        assert_eq!(account_of(&c, second.id), operators);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A verification link proves one address. If the account's address
    /// changed after the link was checked, the row must not become verified.
    #[tokio::test]
    async fn verifying_an_email_only_marks_the_address_the_link_proved() {
        let dir = std::env::temp_dir().join(format!("rw-control-verify-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let id = c.tx(|tx| insert_user(tx, "Mallory", "mine@example.com", &test_password(), false)).unwrap();
        let verified = |c: &Control| c.with(|x| x.query_row("SELECT verified FROM users WHERE id = ?", [id], |r| r.get::<_, bool>(0))).unwrap();

        // The link was checked against mine@example.com; then the account's
        // address changed before the write.
        c.with(|x| x.execute("UPDATE users SET email = 'theirs@example.com', verified = 0 WHERE id = ?", [id])).unwrap();
        assert!(!c.tx(|tx| Ok(mark_email_verified(tx, id, "mine@example.com")?)).unwrap(), "the address the link proved is gone");
        assert!(!verified(&c), "theirs@example.com was never proved");

        // The same link while the address is still the one it proved.
        c.with(|x| x.execute("UPDATE users SET email = 'mine@example.com' WHERE id = ?", [id])).unwrap();
        assert!(c.tx(|tx| Ok(mark_email_verified(tx, id, "mine@example.com")?)).unwrap());
        assert!(verified(&c));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GA hunt H1: a panic while a request holds the control connection
    /// (one handler's bug) must not fail every later request of every
    /// account; nor may a transaction it left open leak into the next.
    #[test]
    fn a_panic_holding_the_control_lock_does_not_break_the_next_request() {
        let dir = std::env::temp_dir().join(format!("rw-control-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.with::<()>(|x| {
                x.execute_batch(
                    "BEGIN IMMEDIATE; INSERT INTO users (name, email, password_digest, created_at, updated_at) VALUES ('x', 'x@x.test', 'd', 'x', 'x');",
                )?;
                panic!("a handler bug");
            })
        }));
        assert!(panicked.is_err());
        let users: i64 = c.with(|x| x.query_row("SELECT count(*) FROM users", [], |r| r.get(0))).expect("the next request works");
        assert_eq!(users, 0, "the half-done write was rolled back");
        assert!(c.conn().is_autocommit());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = c.tx::<()>(|_| panic!("inside a transaction"));
        }));
        assert!(panicked.is_err());
        c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).expect("writes work too");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    use super::*;

    fn temp() -> (std::path::PathBuf, Control) {
        let dir = std::env::temp_dir().join(format!("rw-control-{}-{}", std::process::id(), base58(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        (dir, c)
    }

    #[test]
    fn tokens_look_like_rails_tokens() {
        let t = new_token();
        assert_eq!(t.len(), 47);
        assert!(t.starts_with("rw_"));
        assert!(t[3..].bytes().all(|b| b.is_ascii_alphanumeric() && !b"0OIl".contains(&b)));
    }

    #[test]
    fn authenticate_by_digest_and_count_usage_into_the_ledger() {
        let (dir, c) = temp();
        let env = c.create("acme-web-production", &digest("rw_secret"), 30).unwrap();
        assert_eq!(c.authenticate("rw_secret").unwrap().unwrap().id, env.id);
        assert!(c.authenticate("rw_other").unwrap().is_none());
        assert!(c.authenticate("").unwrap().is_none());
        let month = month_of(crate::time::now_micros());
        c.count_events(env.id, &month, 5, "2026-10-13 00:00:00").unwrap();
        c.count_events(env.id, &month, 7, "2026-10-13 00:00:01").unwrap();
        assert_eq!(c.find(env.id).unwrap().unwrap().events_this_month, 12);
        // A charge for an older month goes to the ledger only.
        c.count_events(env.id, "2000-01", 1, "2000-01-01 00:00:00").unwrap();
        let cached: (i64, String) =
            c.with(|x| x.query_row("SELECT events_this_month, usage_month FROM environments WHERE id = ?", [env.id], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
        assert_eq!(cached, (12, format!("{month}-01")));
        assert!(c.create("../etc", "d", 30).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quota_is_the_accounts_and_only_enforced_when_configured() {
        let dir = std::env::temp_dir().join(format!("rw-control-q-{}", base58(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open_with(&dir.join("control.sqlite3"), true).unwrap();
        let a = c.create("a", &digest("rw_a"), 30).unwrap();
        let b = c.create("b", &digest("rw_b"), 30).unwrap();
        c.with(|x| x.execute("UPDATE accounts SET monthly_event_quota = 10", [])).unwrap();
        let month = month_of(crate::time::now_micros());
        c.count_events(a.id, &month, 6, "2026-10-13 00:00:00").unwrap();
        assert!(!c.find(b.id).unwrap().unwrap().quota_exhausted(&month));
        c.count_events(b.id, &month, 4, "2026-10-13 00:00:00").unwrap();
        assert!(c.find(a.id).unwrap().unwrap().quota_exhausted(&month), "sums every environment of the account");
        let off = Control::open(&dir.join("control.sqlite3")).unwrap();
        assert!(!off.find(a.id).unwrap().unwrap().quota_exhausted(&month));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn model_defaults_follow_the_ruby_models() {
        assert_eq!(parameterize("Acme Web!  2"), "acme-web-2");
        assert_eq!(application_defaults("Vossloh Tracks", None), ("vossloh-tracks".into(), "VOSS".into()));
        assert_eq!(application_defaults("!!", None).1, "APP");
        assert!(valid_email("a.b+c@example.co"));
        assert!(!valid_email("bad"));
        assert!(!valid_email("a@-x.com"));
        let (dir, c) = temp();
        let password = test_password();
        let user = c.tx(|tx| insert_user(tx, "Ada", " Ada@Example.com ", &password, false)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        let account2 = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        let slugs: Vec<String> =
            c.with(|x| x.prepare("SELECT slug FROM accounts WHERE id IN (?, ?) ORDER BY id")?.query_map([account, account2], |r| r.get(0))?.collect()).unwrap();
        assert_eq!(slugs, ["acme", "acme-2"]);
        let app = c.tx(|tx| insert_application(tx, account, "Web", "web", "WEB", None, "main")).unwrap();
        let (env, token) = c.tx(|tx| create_environment(tx, app, "production")).unwrap();
        let (slug, prefix): (String, String) =
            c.with(|x| x.query_row("SELECT slug, token_prefix FROM environments WHERE id = ?", [env], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
        assert_eq!((slug.as_str(), prefix.as_str()), ("acme-web-production", &token[..12]));
        assert!(matches!(c.tx(|tx| create_environment(tx, app, "production")), Err(ModelError::Invalid(e)) if e[0].1 == "has already been taken"));
        assert!(matches!(c.tx(|tx| create_environment(tx, app, "Prod")), Err(ModelError::Invalid(_))));
        let u = c.with(|x| authenticate_by(x, "ADA@example.com", &password)).unwrap().unwrap();
        assert_eq!(u.email, "ada@example.com");
        assert!(u.password_digest.starts_with("$2b$12$"));
        assert!(c.with(|x| authenticate_by(x, "ada@example.com", &format!("{password}x"))).unwrap().is_none());
        // A digest Ruby's bcrypt wrote (has_secure_password, cost 12, rw-baseline).
        let rails = "$2a$12$1EzDBnePTwOGg6V1MTqICOaxRDkMD1vVk5RM0fB6JBBMam5iMRCly";
        assert!(verify_password("correct horse battery staple", rails));
        assert!(!verify_password("correct horse battery stapl", rails));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A session is named by its id AND its random token. An id alone (what
    /// the cookie used to carry) names a session only if that session was
    /// created before tokens existed, so nobody is signed out by the upgrade
    /// and a reused id never opens a newer session.
    #[test]
    fn a_session_cookie_names_its_session_by_token_not_by_id_alone() {
        let dir = std::env::temp_dir().join(format!("rw-control-session-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let other = c.tx(|tx| insert_user(tx, "Bo", "bo@example.com", &test_password(), true)).unwrap();
        let open = |value: &str| c.with(|x| find_session_by_cookie(x, value)).unwrap().map(|s| (s.id, s.user_id));

        let id = c.with(|x| create_session(x, user, None, None)).unwrap();
        let cookie = c.with(|x| session_cookie(x, id)).unwrap().unwrap();
        let (cookie_id, token) = cookie.split_once('.').expect("id.token");
        assert_eq!((cookie_id, token.len()), (id.to_string().as_str(), 32));
        assert_eq!(open(&cookie), Some((id, user)));
        assert_eq!(open(&id.to_string()), None, "the id alone does not open a session that has a token");
        assert_eq!(open(&format!("{id}.{}", base58(32))), None, "nor does another token");
        assert_eq!(open(&format!("{id}.")), None);
        assert_eq!(open("not-a-number.x"), None);

        // The id is handed out again (a restore puts the counter back): the
        // old cookie names nobody, the new session has its own token.
        c.with(|x| x.execute_batch("DELETE FROM sessions; DELETE FROM sqlite_sequence WHERE name = 'sessions';")).unwrap();
        let again = c.with(|x| create_session(x, other, None, None)).unwrap();
        assert_eq!(again, id, "premise: the id is reused");
        assert_eq!(open(&cookie), None, "a cookie from before does not open whoever has the id now");
        let theirs = c.with(|x| session_cookie(x, again)).unwrap().unwrap();
        assert_eq!(open(&theirs), Some((again, other)));

        // A session from before the upgrade has no token: its old cookie
        // (the bare id) still opens it, and a token never does.
        c.with(|x| x.execute("UPDATE sessions SET token = NULL WHERE id = ?", [again])).unwrap();
        assert_eq!(c.with(|x| session_cookie(x, again)).unwrap().as_deref(), Some(again.to_string().as_str()));
        assert_eq!(open(&again.to_string()), Some((again, other)));
        assert_eq!(open(&theirs), None);
        assert_eq!(c.with(|x| session_cookie(x, again + 1)).unwrap(), None, "no such session, no cookie");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every ingest request and every page waits on the one control
    /// connection. A sign-in must not hold it for the length of a bcrypt
    /// check, or anonymous sign-in attempts stall telemetry for everyone.
    #[test]
    fn a_sign_in_checks_the_password_without_holding_the_control_connection() {
        let dir = std::env::temp_dir().join(format!("rw-control-sign-in-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let password = test_password();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &password, true)).unwrap();
        let sessions = || c.with(|x| x.query_row("SELECT count(*) FROM sessions", [], |r| r.get::<_, i64>(0))).unwrap();

        // While the password is being checked, another request gets the connection.
        let session = c
            .sign_in_with(" Ada@Example.com ", Some("a browser"), Some("203.0.113.9"), |digest| {
                assert!(c.conn.try_lock().is_ok(), "the control connection is held during the password check");
                verify_password(&password, digest)
            })
            .unwrap()
            .expect("the right password signs in");
        assert_eq!(c.with(|x| find_session(x, session)).unwrap().unwrap().user_id, user);

        // The public entry point is the same path.
        assert!(c.sign_in("ada@example.com", &password, None, None).unwrap().is_some());
        assert!(c.sign_in("ada@example.com", &format!("{password}x"), None, None).unwrap().is_none(), "a wrong password");
        assert_eq!(sessions(), 2, "and it left no session behind");

        // Nobody has the address: the dummy digest is still checked (a miss
        // costs what a hit costs), and nothing signs in even if it "matched".
        let mut checked = None;
        let missing = c.sign_in_with("nobody@example.com", None, None, |digest| {
            checked = Some(digest.to_string());
            true
        });
        assert_eq!((missing.unwrap(), checked.as_deref()), (None, Some(dummy_digest())));

        // The password changed while the old one was being checked: the
        // change ends this sign-in, as it ends every other session.
        let raced = c.sign_in_with("ada@example.com", None, None, |digest| {
            let ok = verify_password(&password, digest);
            c.tx(|tx| Ok(set_password(tx, user, &test_password(), None)?)).unwrap();
            ok
        });
        assert_eq!(raced.unwrap(), None);
        assert_eq!(sessions(), 0, "no session from the old password survives the change");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The previous holder of an address, and the request they started
    /// before a trusted proxy took the address over (proxy_auth::resolve):
    /// what that request loaded at its start, and the takeover.
    fn in_flight_across_a_takeover(c: &Control) -> (User, i64, String) {
        let owner = c.tx(|tx| insert_user(tx, "Owner", "owner@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", owner)).unwrap();
        c.tx(|tx| crate::web::proxy_auth::bind_account(tx, account)).unwrap();
        let known = test_password();
        let squatter = c.tx(|tx| insert_user(tx, "Lead", "lead@example.com", &known, false)).unwrap();
        let session = c.with(|x| create_session(x, squatter, Some("the registrant's browser"), None)).unwrap();
        // The request loads its user (Current), and its challenge checks
        // out against that digest...
        let loaded = c.with(|x| find_user(x, squatter)).unwrap().unwrap();
        assert!(verify_password(&known, &loaded.password_digest), "premise: the challenge passes against what the request loaded");
        // ...and the takeover commits before its write.
        let claims = crate::web::proxy_auth::Claims { email: "lead@example.com".into(), name: "Lead".into(), role: "admin".into(), exp: 0 };
        c.tx(|tx| crate::web::proxy_auth::resolve(tx, &claims)).unwrap();
        let after: String = c.with(|x| x.query_row("SELECT password_digest FROM users WHERE id = ?", [squatter], |r| r.get(0))).unwrap();
        (loaded, session, after)
    }

    /// A password change checks its challenge against the digest the
    /// request loaded, then writes. A takeover, a reset or another change
    /// in between must not be overwritten with a password the old holder
    /// knows.
    #[test]
    fn a_password_change_in_flight_across_a_takeover_is_refused_and_changes_nothing() {
        let (dir, c) = temp();
        let (loaded, session, after) = in_flight_across_a_takeover(&c);
        let theirs = test_password();
        assert!(!c.tx(|tx| Ok(change_password(tx, loaded.id, Some(session), &loaded.password_digest, &theirs)?)).unwrap());
        let digest: String = c.with(|x| x.query_row("SELECT password_digest FROM users WHERE id = ?", [loaded.id], |r| r.get(0))).unwrap();
        assert_eq!(digest, after, "the takeover's password stands");
        assert!(c.with(|x| authenticate_by(x, "lead@example.com", &theirs)).unwrap().is_none());

        // A valid change still works, keeps its own session and ends the others.
        let password = test_password();
        let ada = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &password, true)).unwrap();
        let mine = c.with(|x| create_session(x, ada, None, None)).unwrap();
        let other = c.with(|x| create_session(x, ada, None, None)).unwrap();
        let ada_user = c.with(|x| find_user(x, ada)).unwrap().unwrap();
        let new = test_password();
        assert!(c.tx(|tx| Ok(change_password(tx, ada, Some(mine), &ada_user.password_digest, &new)?)).unwrap());
        assert!(c.with(|x| authenticate_by(x, "ada@example.com", &new)).unwrap().is_some());
        assert!(c.with(|x| find_session(x, mine)).unwrap().is_some() && c.with(|x| find_session(x, other)).unwrap().is_none());

        // Two changes from one session with the same stale load: the second
        // one's digest is no longer the user's.
        assert!(!c.tx(|tx| Ok(change_password(tx, ada, Some(mine), &ada_user.password_digest, &test_password())?)).unwrap());
        assert!(c.with(|x| authenticate_by(x, "ada@example.com", &new)).unwrap().is_some(), "the first change stands");
        // A session ended in between (Settings > Sessions) refuses it too.
        let now = c.with(|x| find_user(x, ada)).unwrap().unwrap();
        c.with(|x| x.execute("DELETE FROM sessions WHERE id = ?", [mine])).unwrap();
        assert!(!c.tx(|tx| Ok(change_password(tx, ada, Some(mine), &now.password_digest, &test_password())?)).unwrap());
        assert!(c.with(|x| authenticate_by(x, "ada@example.com", &new)).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_email_change_in_flight_across_a_takeover_is_refused_and_changes_nothing() {
        let (dir, c) = temp();
        let (loaded, session, _) = in_flight_across_a_takeover(&c);
        assert!(!c.tx(|tx| Ok(change_email(tx, loaded.id, Some(session), &loaded.password_digest, "mine@evil.test")?)).unwrap());
        let now = c.with(|x| find_user(x, loaded.id)).unwrap().unwrap();
        assert_eq!((now.email.as_str(), now.verified), ("lead@example.com", true), "the vouched address stays, verified");

        // A valid change still works: unverified, other sessions ended.
        let ada = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let mine = c.with(|x| create_session(x, ada, None, None)).unwrap();
        let other = c.with(|x| create_session(x, ada, None, None)).unwrap();
        let ada_user = c.with(|x| find_user(x, ada)).unwrap().unwrap();
        assert!(c.tx(|tx| Ok(change_email(tx, ada, Some(mine), &ada_user.password_digest, "ada@new.test")?)).unwrap());
        let now = c.with(|x| find_user(x, ada)).unwrap().unwrap();
        assert_eq!((now.email.as_str(), now.verified), ("ada@new.test", false));
        assert!(c.with(|x| find_session(x, mine)).unwrap().is_some() && c.with(|x| find_session(x, other)).unwrap().is_none());

        // Its session ended in between: refused.
        c.with(|x| x.execute("DELETE FROM sessions WHERE id = ?", [mine])).unwrap();
        assert!(!c.tx(|tx| Ok(change_email(tx, ada, Some(mine), &now.password_digest, "ada@other.test")?)).unwrap());
        assert_eq!(c.with(|x| find_user(x, ada)).unwrap().unwrap().email, "ada@new.test");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Token issuance (profile_generate_token) asks `acting_as` in its
    /// transaction: a session the takeover ended mints nothing.
    #[test]
    fn a_session_ended_by_a_takeover_no_longer_acts_for_its_user() {
        let (dir, c) = temp();
        let (loaded, session, _) = in_flight_across_a_takeover(&c);
        assert!(!c.with(|x| acting_as(x, loaded.id, Some(session), None)).unwrap(), "the registrant's session is gone");
        let live = c.with(|x| create_session(x, loaded.id, None, None)).unwrap();
        assert!(c.with(|x| acting_as(x, loaded.id, Some(live), None)).unwrap(), "a live session of the user acts");
        let owner = c.with(|x| find_user_by_email(x, "owner@example.com")).unwrap().unwrap();
        assert!(!c.with(|x| acting_as(x, owner.id, Some(live), None)).unwrap(), "someone else's session never acts for a user");
        assert!(!c.with(|x| acting_as(x, loaded.id, None, None)).unwrap(), "nor does no session");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invitations_are_single_use_and_bound_to_their_recipient() {
        let (dir, c) = temp();
        let owner = c.tx(|tx| insert_user(tx, "Owner", "o@example.com", &test_password(), true)).unwrap();
        let other = c.tx(|tx| insert_user(tx, "Other", "x@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", owner)).unwrap();
        let inv = c.tx(|tx| create_invitation(tx, account, owner, "New@Example.com", "member")).unwrap();
        assert!(matches!(c.tx(|tx| create_invitation(tx, account, owner, "new@example.com", "member")), Err(ModelError::Invalid(_))));
        let found = c.with(|x| find_invitation_by_token(x, &inv.token)).unwrap().unwrap();
        let wrong = c.with(|x| find_user(x, other)).unwrap().unwrap();
        assert_eq!(c.tx(|tx| accept_invitation(tx, &found, &wrong, &inv.token)).unwrap(), Err(AcceptError::RecipientMismatch));
        let newbie = c.tx(|tx| insert_user(tx, "New", "new@example.com", &test_password(), true)).unwrap();
        let newbie = c.with(|x| find_user(x, newbie)).unwrap().unwrap();
        assert_eq!(c.tx(|tx| accept_invitation(tx, &found, &newbie, &inv.token)).unwrap(), Ok(()));
        assert_eq!(c.tx(|tx| accept_invitation(tx, &found, &newbie, &inv.token)).unwrap(), Err(AcceptError::Unavailable));
        assert_eq!(c.with(|x| membership_role(x, account, newbie.id)).unwrap().as_deref(), Some("member"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_are_present_short_and_on_one_line() {
        assert!(name_errors("Ada").is_empty());
        assert!(name_errors(&"é".repeat(MAX_NAME_CHARS)).is_empty());
        assert_eq!(name_errors(" ")[0].1, "can't be blank");
        assert!(name_errors(&"x".repeat(MAX_NAME_CHARS + 1))[0].1.contains("too long"));
        assert!(name_errors("a\r\nb")[0].1.contains("control"));
        assert_eq!(clean_name(" Ada\r\nLovelace\t"), "Ada  Lovelace");
        assert_eq!(clean_name(&"x".repeat(300)).len(), MAX_NAME_CHARS);
        let (dir, c) = temp();
        assert!(matches!(c.tx(|tx| insert_user(tx, "a\nb", "a@example.com", &test_password(), true)), Err(ModelError::Invalid(_))), "every path");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// GA hunt H3 and H2: the address must be verified (anyone can set
    /// their email to an unused address), and the inviter must still be an
    /// admin or owner of the account when it is accepted.
    #[test]
    fn an_invitation_needs_a_verified_recipient_and_an_inviter_still_in_charge() {
        let (dir, c) = temp();
        let owner = c.tx(|tx| insert_user(tx, "Owner", "o@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", owner)).unwrap();
        let inv = c.tx(|tx| create_invitation(tx, account, owner, "new@example.com", "admin")).unwrap();
        let found = c.with(|x| find_invitation_by_token(x, &inv.token)).unwrap().unwrap();
        let squatter = c.tx(|tx| insert_user(tx, "Eve", "new@example.com", &test_password(), false)).unwrap();
        let squatter = c.with(|x| find_user(x, squatter)).unwrap().unwrap();
        assert_eq!(c.tx(|tx| accept_invitation(tx, &found, &squatter, &inv.token)).unwrap(), Err(AcceptError::Unverified));
        assert_eq!(c.with(|x| membership_role(x, account, squatter.id)).unwrap(), None);

        let admin = c.tx(|tx| insert_user(tx, "Adam", "adam@example.com", &test_password(), true)).unwrap();
        c.tx(|tx| insert_membership(tx, account, admin, "admin")).unwrap();
        let inv = c.tx(|tx| create_invitation(tx, account, admin, "alt@example.com", "admin")).unwrap();
        let alt = c.tx(|tx| insert_user(tx, "Alt", "alt@example.com", &test_password(), true)).unwrap();
        let alt = c.with(|x| find_user(x, alt)).unwrap().unwrap();
        c.with(|x| x.execute("UPDATE memberships SET role = 'member' WHERE user_id = ?", [admin])).unwrap();
        let found = c.with(|x| find_invitation_by_token(x, &inv.token)).unwrap().unwrap();
        assert_eq!(c.tx(|tx| accept_invitation(tx, &found, &alt, &inv.token)).unwrap(), Err(AcceptError::Unavailable), "the inviter is no longer an admin");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotate_sentry_token_fails_when_environment_is_missing() {
        let (dir, c) = temp();
        assert!(matches!(c.rotate_sentry_token(999_999), Err(rusqlite::Error::QueryReturnedNoRows)));
        assert_eq!(c.rotate_sentry_token_by_slug("does-not-exist").unwrap(), None);

        let native = new_token();
        let env = c.create("sentry-rot", &digest(&native), 30).unwrap();
        let key = c.rotate_sentry_token_by_slug(&env.slug).unwrap().expect("rotated key");
        assert!(key.starts_with("rws_"));
        assert_eq!(c.authenticate_sentry(&key).unwrap().map(|e| e.id), Some(env.id));
        assert_eq!(c.authenticate(&key).unwrap().map(|e| e.id), None);
        assert_eq!(c.authenticate_sentry(&native).unwrap().map(|e| e.id), None);

        // Once the environment is deleted, both ID and slug rotations report missing.
        c.with(|x| x.execute("DELETE FROM environments WHERE id = ?", [env.id])).unwrap();
        assert!(matches!(c.rotate_sentry_token(env.id), Err(rusqlite::Error::QueryReturnedNoRows)));
        assert_eq!(c.rotate_sentry_token_by_slug(&env.slug).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
