//! Where an environment's rows live: which file a table's row goes to, and
//! the directory of day files.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::schema;

/// The kinds of file in an environment's directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    /// Long-lived rows: rollups, receipts, people, query shapes.
    Meta,
    /// Executions, exceptions and the other per-request rows (30 days by default).
    Core,
    /// The bulky child rows (7 days by default; exemplars move to Core).
    Detail,
    /// Log lines, one file a week: a small share of the bytes and worth
    /// keeping long after the queries of the same requests.
    Logs,
}

/// Child rows that make up most of a tenant file (queries and their four
/// indexes alone are ~50%, research/IMPROVEMENTS.md).
pub const DETAIL_TABLES: &[&str] = &["queries", "cache_events", "view_renders", "spans"];

/// Rows that must outlive any one day: the dedup state, the rollups, and
/// rows keyed by something other than time.
pub const META_TABLES: &[&str] = &["rollups", "release_health", "ingest_receipts", "people", "query_shapes", "export_destinations", "export_deliveries"];

impl Tier {
    pub fn of(table: &str) -> Tier {
        if META_TABLES.contains(&table) {
            Tier::Meta
        } else if DETAIL_TABLES.contains(&table) {
            Tier::Detail
        } else if table == "logs" {
            Tier::Logs
        } else {
            Tier::Core
        }
    }

    pub fn dir(self) -> &'static str {
        match self {
            Tier::Meta => "",
            Tier::Core => "core",
            Tier::Detail => "detail",
            Tier::Logs => "logs",
        }
    }

    /// Can a file of this tier hold rows of `table`? Core files also hold the
    /// exemplars' child rows, and detail files the logs written before logs
    /// had files of their own.
    pub fn holds(self, table: &str) -> bool {
        match (self, Tier::of(table)) {
            (Tier::Meta, t) => t == Tier::Meta,
            (Tier::Core, t) => t != Tier::Meta,
            (Tier::Detail, t) => matches!(t, Tier::Detail | Tier::Logs),
            (Tier::Logs, t) => t == Tier::Logs,
        }
    }

    /// Days a file of this tier covers, from the day it is named after.
    pub fn span_days(self) -> i64 {
        if self == Tier::Logs { 7 } else { 1 }
    }

    /// The name of the file that holds `day`: the day itself, or the Monday
    /// of its week. A year of daily log files would not fit
    /// SQLITE_MAX_ATTACHED next to the other tiers.
    pub fn file_day(self, day: &str) -> String {
        if self != Tier::Logs {
            return day.to_string();
        }
        // 1970-01-01 was a Thursday.
        let days = crate::time::parse_db_time(&format!("{day} 00:00:00")).unwrap_or(0).div_euclid(86_400_000_000);
        super::writer::shift_day(day, -(days + 3).rem_euclid(7))
    }

    /// The last day the file named `day` can hold rows of.
    pub fn last_day(self, day: &str) -> String {
        super::writer::shift_day(day, self.span_days() - 1)
    }
}

/// A week's log file past this size takes no new days: the disk budget
/// deletes whole files and never today's, so a server that logs gigabytes a
/// day needs them smaller than a week.
pub const LOG_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// SQLITE_MAX_ATTACHED (.cargo/config.toml): the most files a reader opens.
pub const MAX_FILES: usize = 125;

/// Log files stay weekly from this many files on, whatever their size, to
/// leave room under MAX_FILES.
const MANY_FILES: usize = 90;

/// The log file `day`'s rows go to: the newest of its week that starts by
/// then, a new one from `day` on when that is over `full` bytes, or the
/// week's first. A file that already has rows of `day` or later keeps taking
/// them, so none holds a row from the day the next one starts: the disk
/// budget goes by that to tell which files hold today's.
pub fn log_file(dir: &Path, day: &str, full: u64) -> String {
    let monday = Tier::Logs.file_day(day);
    match days(dir, Tier::Logs).into_iter().rfind(|d| *d >= monday && d.as_str() <= day) {
        Some(d) if d == day => d,
        Some(d) => {
            let path = day_path(dir, Tier::Logs, &d);
            let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
            let started = || {
                let _opening = opening();
                let c = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                c.query_row("SELECT EXISTS (SELECT 1 FROM logs WHERE occurred_at >= ?)", [day], |r| r.get::<_, bool>(0))
            };
            let roll = size(&path).max(size(&wal(&path))) >= full && all_files(dir).len() < MANY_FILES && !started().unwrap_or(true);
            if roll { day.to_string() } else { d }
        }
        None => monday,
    }
}

/// The tiers whose files are named after a day, in the order `all_files`
/// lists them.
pub const DAY_TIERS: [Tier; 3] = [Tier::Core, Tier::Detail, Tier::Logs];

/// The column that decides a day-file row's UTC day.
pub fn day_column(table: &str) -> &'static str {
    match table {
        "health_samples" => "sampled_at",
        "processes" => "booted_at",
        "ingest_batches" => "received_at",
        _ => "occurred_at",
    }
}

/// Every gem table whose rows go to day files, in schema order. These are
/// the tables whose id high-water marks meta's sqlite_sequence carries.
pub fn day_tables() -> Vec<&'static str> {
    static TABLES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    TABLES
        .get_or_init(|| {
            schema::schema()
                .ddl
                .iter()
                .filter(|(ty, name, _, sql)| ty == "table" && sql.is_some() && is_gem_table(name) && Tier::of(name) != Tier::Meta)
                .map(|(_, name, _, _)| &*Box::leak(name.clone().into_boxed_str()))
                .collect()
        })
        .clone()
}

fn is_gem_table(name: &str) -> bool {
    !(name.starts_with("sqlite_") || name.starts_with("logs_fts") || name == "schema_migrations" || name == "ar_internal_metadata")
}

/// "YYYY-MM-DD" from a stored datetime ("YYYY-MM-DD HH:MM:SS[.ffffff]"),
/// if it is one.
pub fn day_of(value: &str) -> Option<&str> {
    let d = value.get(0..10)?;
    let b = d.as_bytes();
    let ok = b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() });
    ok.then_some(d)
}

/// An environment's storage on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// The Rails layout: one file (`telemetry/<slug>.sqlite3`).
    Single(PathBuf),
    /// Per-day files under `telemetry/<slug>/`.
    Days(PathBuf),
}

impl Layout {
    /// The directory wins over a single file of the same slug (a split
    /// leaves the old file behind until it is removed).
    pub fn detect(tenants_dir: &Path, slug: &str) -> Option<Layout> {
        let dir = tenants_dir.join(slug);
        if dir.join("meta.sqlite3").is_file() {
            return Some(Layout::Days(dir));
        }
        let file = tenants_dir.join(format!("{slug}.sqlite3"));
        file.exists().then_some(Layout::Single(file))
    }

    pub fn days(tenants_dir: &Path, slug: &str) -> Layout {
        Layout::Days(tenants_dir.join(slug))
    }

    /// Total bytes on disk (files plus their -wal).
    pub fn bytes(&self) -> u64 {
        let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        match self {
            Layout::Single(f) => size(f) + size(&wal(f)),
            Layout::Days(d) => all_files(d).iter().map(|f| size(f) + size(&wal(f))).sum(),
        }
    }
}

fn wal(p: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", p.display()))
}

pub fn meta_path(dir: &Path) -> PathBuf {
    dir.join("meta.sqlite3")
}

pub fn day_path(dir: &Path, tier: Tier, day: &str) -> PathBuf {
    dir.join(tier.dir()).join(format!("{day}.sqlite3"))
}

/// The days that have a file in `tier`, oldest first.
pub fn days(dir: &Path, tier: Tier) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir.join(tier.dir()))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let day = name.strip_suffix(".sqlite3")?;
            (day.len() == 10 && day_of(day) == Some(day)).then(|| day.to_string())
        })
        .collect();
    out.sort();
    out
}

/// meta, then core days, detail days and log weeks (oldest first within a tier).
pub fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![meta_path(dir)];
    for tier in DAY_TIERS {
        out.extend(days(dir, tier).into_iter().map(|d| day_path(dir, tier, &d)));
    }
    out
}

/// The files a reader opens: all of them, less the oldest log files past
/// MAX_FILES. One file too many would fail every read of the environment.
pub fn readable_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = all_files(dir);
    let logs = files.iter().filter(|p| tier_of(p) == Tier::Logs).count();
    let extra = files.len().saturating_sub(MAX_FILES).min(logs);
    let first = files.len() - logs;
    files.drain(first..first + extra);
    files
}

/// The tier of one of `all_files`' paths, by its directory.
pub fn tier_of(path: &Path) -> Tier {
    DAY_TIERS.into_iter().find(|t| path.parent().is_some_and(|p| p.ends_with(t.dir()))).unwrap_or(Tier::Meta)
}

static OPENING: std::sync::RwLock<()> = std::sync::RwLock::new(());
static REWRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
static REPLACED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Held from opening a day file to the first read of it, by whatever opens
/// one: SQLite takes the -wal and -shm by name at that read, and
/// storage::compact must not put another file under the name in between.
/// Never while holding another, nor while waiting for meta's write lock.
pub fn opening() -> std::sync::RwLockReadGuard<'static, ()> {
    OPENING.read().unwrap_or_else(|e| e.into_inner())
}

/// For storage::compact: waits up to `wait` for every `opening` to end, and
/// keeps new ones out.
pub fn nobody_opening(wait: std::time::Duration) -> Option<std::sync::RwLockWriteGuard<'static, ()>> {
    let started = std::time::Instant::now();
    loop {
        match OPENING.try_write() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if started.elapsed() >= wait => return None,
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
}

/// Held by what writes to an old day file outside an ingest transaction
/// (exemplars, the index pass), from opening it to its last commit.
pub fn rewriting() -> &'static std::sync::Mutex<()> {
    &REWRITING
}

/// `rewriting`, waited for up to `wait`.
pub fn rewriting_within(wait: std::time::Duration) -> Option<std::sync::MutexGuard<'static, ()>> {
    let started = std::time::Instant::now();
    loop {
        match REWRITING.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if started.elapsed() >= wait => return None,
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
}

/// storage::compact put another file under a day's name.
pub fn replaced() {
    REPLACED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// How many times `replaced` ran, for who keeps day files open.
pub fn replacements() -> u64 {
    REPLACED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Opens (creating if needed) a gem-schema file for writing. Creation goes
/// through a temporary name and a rename, so a reader listing the directory
/// never attaches a file whose schema is half written.
pub fn open_or_create(path: &Path) -> rusqlite::Result<Connection> {
    if !path.exists() {
        let parent = path.parent().expect("day file has a parent");
        std::fs::create_dir_all(parent).map_err(io)?;
        let tmp = parent.join(format!(".{}.creating", path.file_name().unwrap().to_string_lossy()));
        let _ = std::fs::remove_file(&tmp);
        {
            let mut c = Connection::open(&tmp)?;
            schema::configure(&c)?;
            let now = crate::time::quoted_date_micros(crate::time::now_micros());
            schema::create_tenant(&mut c, &now)?;
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }
        // Closing the last connection removed the -wal and -shm.
        std::fs::rename(&tmp, path).map_err(io)?;
        if let Ok(d) = std::fs::File::open(parent) {
            let _ = d.sync_all();
        }
    }
    crate::tenants::open_tenant(path)
}

pub fn io(e: std::io::Error) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR), Some(e.to_string()))
}

/// Ensures the directory and its meta file exist (a new environment).
pub fn ensure(dir: &Path) -> rusqlite::Result<()> {
    open_or_create(&meta_path(dir)).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_cover_every_gem_table_once() {
        let day = day_tables();
        assert!(day.contains(&"executions") && day.contains(&"queries") && day.contains(&"sessions"));
        for t in META_TABLES {
            assert!(!day.contains(t));
            assert!(schema::schema().tables.contains_key(*t), "{t}");
        }
        assert_eq!(Tier::of("queries"), Tier::Detail);
        assert_eq!(Tier::of("logs"), Tier::Logs);
        assert_eq!(Tier::of("exceptions"), Tier::Core);
        assert_eq!(Tier::of("rollups"), Tier::Meta);
    }

    #[test]
    fn day_of_accepts_only_dates() {
        assert_eq!(day_of("2026-10-14 23:59:59.123456"), Some("2026-10-14"));
        assert_eq!(day_of("2026-10-1"), None);
        assert_eq!(day_of("../../etc/pas"), None);
    }

    #[test]
    fn logs_go_to_their_week_and_a_full_file_ends_early() {
        // 2026-10-12 is a Monday.
        for (day, file) in [("2026-10-11", "2026-10-05"), ("2026-10-12", "2026-10-12"), ("2026-10-18", "2026-10-12"), ("2027-01-01", "2026-12-28")] {
            assert_eq!(Tier::Logs.file_day(day), file);
        }
        assert_eq!(Tier::Detail.file_day("2026-10-14"), "2026-10-14");
        let dir = std::env::temp_dir().join(format!("rw-layout-logs-{}", crate::control::base58(8)));
        assert_eq!(log_file(&dir, "2026-10-14", 1), "2026-10-12", "none yet");
        open_or_create(&day_path(&dir, Tier::Logs, "2026-10-12")).unwrap();
        assert_eq!(log_file(&dir, "2026-10-14", LOG_FILE_BYTES), "2026-10-12");
        assert_eq!(log_file(&dir, "2026-10-14", 1), "2026-10-14", "full");
        assert_eq!(log_file(&dir, "2026-10-12", 1), "2026-10-12", "its own day stays together");
        // Full in the middle of the 14th: that day's rows stay in one file.
        let c = open_or_create(&day_path(&dir, Tier::Logs, "2026-10-12")).unwrap();
        c.execute("INSERT INTO logs (level, message, occurred_at) VALUES ('info', 'x', '2026-10-14 10:00:00')", []).unwrap();
        assert_eq!(log_file(&dir, "2026-10-14", 1), "2026-10-12");
        assert_eq!(log_file(&dir, "2026-10-15", 1), "2026-10-15");
        c.execute("DELETE FROM logs", []).unwrap();
        drop(c);
        open_or_create(&day_path(&dir, Tier::Logs, "2026-10-14")).unwrap();
        assert_eq!(log_file(&dir, "2026-10-16", LOG_FILE_BYTES), "2026-10-14");
        assert_eq!(log_file(&dir, "2026-10-13", LOG_FILE_BYTES), "2026-10-12", "a late row");
        assert_eq!(log_file(&dir, "2026-10-19", 1), "2026-10-19", "the next week");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reader_leaves_out_the_oldest_logs_past_the_file_limit() {
        let dir = std::env::temp_dir().join(format!("rw-layout-many-{}", crate::control::base58(8)));
        let touch = |tier: Tier, from: &str, n: i64, step: i64| {
            std::fs::create_dir_all(dir.join(tier.dir())).unwrap();
            for i in 0..n {
                std::fs::write(day_path(&dir, tier, &super::super::writer::shift_day(from, i * step)), "").unwrap();
            }
        };
        touch(Tier::Core, "2026-07-01", 91, 1);
        touch(Tier::Detail, "2026-09-22", 8, 1);
        // What the longest log_days keeps fits beside them.
        let weeks = (super::super::retention::MAX_LOG_DAYS + 7) / 7;
        touch(Tier::Logs, "2026-04-06", weeks, 7);
        assert_eq!(all_files(&dir).len(), MAX_FILES);
        assert_eq!(readable_files(&dir), all_files(&dir));
        touch(Tier::Logs, "2026-03-23", 2, 7);
        assert_eq!(all_files(&dir).len(), MAX_FILES + 2);
        let files = readable_files(&dir);
        assert_eq!(files.len(), MAX_FILES);
        assert_eq!(files[100], day_path(&dir, Tier::Logs, "2026-04-06"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
