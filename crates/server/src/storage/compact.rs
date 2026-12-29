//! Rewrites a finished day's core file with every table and index in order.
//!
//! Rows arrive live, so a day file grows as thirty B-trees at once and each
//! one's pages end up spread over the whole file. A read of one index then
//! costs a disk read for nearly every page of it, and memory-mapped, each of
//! those brings in 128 KB: listing a week's tenants read 3.4 GB to use
//! 240 MB of index (docs/PERF.md, "Finished days, rewritten"). `VACUUM INTO`
//! writes the same rows with each B-tree in one piece.
//!
//! A day is rewritten once, two UTC days after it began (backup::closed),
//! from a thread of its own and at half the disk's time. The copy replaces
//! the file by a rename, only if nothing was written to the day meanwhile:
//!
//! - every ingest transaction holds meta's write lock, and so does the swap;
//! - the other writers of old days (exemplars, the index pass) hold
//!   `layout::rewriting`, and so does the swap;
//! - nothing in this process is part way through opening a file
//!   (`layout::opening`): SQLite finds a database's -wal and -shm by name, so
//!   one opened across the swap would pair the old file with the new names.
//!
//! Connections that already have the old file open keep it, whole, until
//! they close; SQLite leaves the -wal and -shm of a file that moved alone.
//! The next transaction (`DayWriter::begin`) and the next checkout
//! (`reader::schema_changed`) open the new one. Anything unexpected leaves
//! the day as it was, to be tried again on the next pass.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

use super::layout::{self, Tier};

/// ar_internal_metadata key of a day that has been rewritten.
pub const DONE_KEY: &str = "railwatch_compacted";
/// A smaller file is read whole in a blink.
const MIN_BYTES: u64 = 16 << 20;
/// Left free on the disk beside the copy.
const SPARE_BYTES: u64 = 2 << 30;
const EVERY: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Rewritten: bytes before and after.
    Done { before: u64, after: u64 },
    /// Nothing to do.
    Skipped,
    /// Left as it was, and why; the next pass tries again.
    Later(&'static str),
}

/// A finished copy, and what the swap checks before it takes the day's place.
struct Copy {
    tmp: PathBuf,
    before: u64,
    after: u64,
    /// A connection to the original: `data_version` moves on any commit.
    watch: Connection,
    version: i64,
}

fn read_only(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
}

fn data_version(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row("PRAGMA data_version", [], |r| r.get(0))
}

fn done(c: &Connection) -> rusqlite::Result<bool> {
    c.query_row("SELECT EXISTS (SELECT 1 FROM ar_internal_metadata WHERE key = ?)", [DONE_KEY], |r| r.get(0))
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

fn len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Rewrites `day`'s core file in `dir`.
pub fn compact(dir: &Path, day: &str) -> rusqlite::Result<Outcome> {
    let path = layout::day_path(dir, Tier::Core, day);
    match copy(&path)? {
        Ok(c) => {
            let tmp = c.tmp.clone();
            let r = swap(dir, &path, c);
            // Renamed away when it took the day's place.
            let _ = std::fs::remove_file(&tmp);
            r
        }
        Err(outcome) => Ok(outcome),
    }
}

/// The copy, checked against the original; the outcome when there is none.
fn copy(path: &Path) -> rusqlite::Result<Result<Copy, Outcome>> {
    let before = len(path);
    if before < MIN_BYTES && !cfg!(test) {
        return Ok(Err(Outcome::Skipped));
    }
    let (watch, version, src) = {
        let _opening = layout::opening();
        let watch = read_only(path)?;
        if done(&watch)? {
            return Ok(Err(Outcome::Skipped));
        }
        for (name, _) in crate::schema::ADDED_INDEXES {
            if !crate::schema::has_index(&watch, "main", name)? {
                return Ok(Err(Outcome::Later("its added indexes are not built yet")));
            }
        }
        let src = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        src.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        // After the checkpoint: starting the WAL over moves it too.
        let version = data_version(&watch)?;
        (watch, version, src)
    };
    if super::budget::free_bytes(path.parent().unwrap_or(path)).is_some_and(|free| free < 2 * before + SPARE_BYTES) && !cfg!(test) {
        return Ok(Err(Outcome::Later("not enough free disk for a copy")));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // Hidden, as open_or_create's: layout::days lists no such name.
    let tmp = path.with_file_name(format!(".{name}.compacting"));
    let _ = std::fs::remove_file(&tmp);
    let r = (|| -> rusqlite::Result<Result<Copy, Outcome>> {
        let mut src = src;
        pace(&mut src)?;
        src.execute("VACUUM INTO ?1", [tmp.to_string_lossy()])?;
        drop(src);
        let mut to = Connection::open(&tmp)?;
        pace(&mut to)?;
        if let Err(what) = same(&watch, &to)? {
            // Written to meanwhile: not the copy's fault.
            if data_version(&watch)? != version {
                return Ok(Err(Outcome::Later("written to during the copy")));
            }
            return Err(layout::io(std::io::Error::other(format!("the copy differs: {what}"))));
        }
        let now = crate::time::quoted_date_micros(crate::time::now_micros());
        to.execute(
            "INSERT INTO ar_internal_metadata (key, value, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
            rusqlite::params![DONE_KEY, before.to_string(), now],
        )?;
        // As every day file is; the last connection to close removes the WAL.
        to.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        to.close().map_err(|(_, e)| e)?;
        let settle = || -> std::io::Result<()> {
            std::fs::set_permissions(&tmp, std::fs::metadata(path)?.permissions())?;
            std::fs::File::open(&tmp)?.sync_all()
        };
        settle().map_err(layout::io)?;
        super::backup::forget_pages(&tmp);
        Ok(Ok(Copy { tmp: tmp.clone(), before, after: len(&tmp), watch, version }))
    })();
    if !matches!(r, Ok(Ok(_))) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(beside(&tmp, suffix));
        }
    }
    r
}

/// Whether `b` has `a`'s schema and as many rows in every table, and is
/// sound; else what differs.
fn same(a: &Connection, b: &Connection) -> rusqlite::Result<Result<(), String>> {
    let schema = |c: &Connection| -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
        c.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
    };
    let objects = schema(a)?;
    if objects != schema(b)? {
        return Ok(Err("its schema".into()));
    }
    for (_, table, sql) in objects.iter().filter(|(ty, ..)| ty == "table") {
        // logs_fts reads through to logs; its own tables are counted.
        if sql.as_deref().is_some_and(|s| s.starts_with("CREATE VIRTUAL")) {
            continue;
        }
        // One instruction to SQLite, which `pace` cannot stop in: rests after.
        let count = |c: &Connection| {
            let started = Instant::now();
            let n = c.query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| r.get::<_, i64>(0));
            if !cfg!(test) {
                std::thread::sleep(started.elapsed());
            }
            n
        };
        let (x, y) = (count(a)?, count(b)?);
        if x != y {
            return Ok(Err(format!("{table} has {y} rows for {x}")));
        }
    }
    let check: String = b.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    Ok(if check == "ok" { Ok(()) } else { Err(check) })
}

/// Puts the copy in the day's place, if nothing was written to it since.
fn swap(dir: &Path, path: &Path, c: Copy) -> rusqlite::Result<Outcome> {
    let Some(_rewriting) = layout::rewriting_within(Duration::from_secs(10)) else { return Ok(Outcome::Later("another writer of old days is at work")) };
    let meta = crate::tenants::open_tenant(&layout::meta_path(dir))?;
    meta.execute_batch("BEGIN IMMEDIATE")?;
    let r = (|| -> rusqlite::Result<Outcome> {
        if !path.is_file() {
            return Ok(Outcome::Skipped);
        }
        // An empty WAL also means that a crash after the rename leaves none
        // of the old file's frames beside the new one.
        if data_version(&c.watch)? != c.version || len(&beside(path, "-wal")) > 0 {
            return Ok(Outcome::Later("written to since the copy"));
        }
        // Ingest waits on meta's lock meanwhile, so not for long.
        let Some(_nobody_opening) = layout::nobody_opening(Duration::from_millis(500)) else { return Ok(Outcome::Later("files are being opened")) };
        std::fs::rename(&c.tmp, path).map_err(layout::io)?;
        for suffix in ["-shm", "-wal"] {
            let _ = std::fs::remove_file(beside(path, suffix));
        }
        if let Some(d) = path.parent().and_then(|p| std::fs::File::open(p).ok()) {
            let _ = d.sync_all();
        }
        layout::replaced();
        super::reader::schema_changed();
        Ok(Outcome::Done { before: c.before, after: c.after })
    })();
    let _ = meta.execute_batch("ROLLBACK");
    r
}

/// Has the connection's statements rest for as long as they work.
fn pace(c: &mut Connection) -> rusqlite::Result<()> {
    const WORK: Duration = Duration::from_millis(50);
    let mut since = Instant::now();
    c.progress_handler(
        10_000,
        Some(move || {
            let worked = since.elapsed();
            if worked >= WORK {
                if !cfg!(test) {
                    std::thread::sleep(worked);
                }
                since = Instant::now();
            }
            false
        }),
    )
}

/// Rewrites every finished day that has not been, newest first. Returns how
/// many it rewrote. `on_replaced` runs after each: old handles hold the
/// replaced file's space.
pub fn pass(tenants_dir: &Path, now_micros: i64, on_replaced: &dyn Fn()) -> usize {
    let mut days: Vec<(String, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(tenants_dir).into_iter().flatten().flatten() {
        let dir = e.path();
        if !e.file_type().is_ok_and(|t| t.is_dir()) || !layout::meta_path(&dir).is_file() {
            continue;
        }
        // What a pass that a crash cut short left behind.
        for f in std::fs::read_dir(dir.join(Tier::Core.dir())).into_iter().flatten().flatten() {
            if f.file_name().to_string_lossy().contains(".sqlite3.compacting") {
                let _ = std::fs::remove_file(f.path());
            }
        }
        days.extend(layout::days(&dir, Tier::Core).into_iter().filter(|d| super::backup::closed(d, now_micros)).map(|d| (d, dir.clone())));
    }
    days.sort_by(|a, b| b.cmp(a));
    let mut n = 0;
    for (day, dir) in days {
        let started = Instant::now();
        match compact(&dir, &day) {
            Ok(Outcome::Done { before, after }) => {
                n += 1;
                on_replaced();
                tracing::info!(dir = %dir.display(), day, before, after, ms = started.elapsed().as_millis() as u64, "rewrote a finished day");
            }
            Ok(Outcome::Skipped) => {}
            Ok(Outcome::Later(why)) => tracing::info!(dir = %dir.display(), day, why, "a finished day is not rewritten yet"),
            Err(_) if !layout::day_path(&dir, Tier::Core, &day).is_file() => {}
            Err(e) => tracing::warn!(dir = %dir.display(), day, error = %e, "could not rewrite a finished day; it stays as it is"),
        }
    }
    n
}

/// `pass` every hour, on a thread of its own. RAILWATCH_COMPACT_DAYS=off
/// leaves every day as it is.
pub fn spawn(tenants_dir: PathBuf, on_replaced: Box<dyn Fn() + Send>) {
    if std::env::var("RAILWATCH_COMPACT_DAYS").as_deref() == Ok("off") {
        return;
    }
    let _ = std::thread::Builder::new().name("compact-days".into()).spawn(move || {
        // After the start's own reads (the index pass, the first backup).
        std::thread::sleep(Duration::from_secs(120));
        loop {
            pass(&tenants_dir, crate::time::now_micros(), &*on_replaced);
            std::thread::sleep(EVERY);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::writer::DayWriter;

    const DAY: &str = "2026-10-14";

    fn tenant(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rw-compact-{name}-{}", crate::control::base58(8)));
        layout::ensure(&dir).unwrap();
        let path = layout::day_path(&dir, Tier::Core, DAY);
        let c = layout::open_or_create(&path).unwrap();
        c.execute_batch("BEGIN").unwrap();
        for i in 0..2_000 {
            add(&c, i);
            c.execute("INSERT INTO logs (id, level, message, occurred_at) VALUES (?1, 'info', ?2, ?3)", rusqlite::params![i, format!("line {i}"), at(i)])
                .unwrap();
        }
        c.execute("INSERT INTO logs_fts (rowid, message) SELECT id, message FROM logs", []).unwrap();
        c.execute_batch("COMMIT").unwrap();
        // The environment's marks, above which a writer that opens it undoes
        // rows as an uncommitted transaction's.
        let meta = crate::tenants::open_tenant(&layout::meta_path(&dir)).unwrap();
        for t in ["executions", "logs"] {
            mark(&meta, t, 2_000);
        }
        (dir, path)
    }

    fn at(i: i64) -> String {
        format!("{DAY} {:02}:{:02}:{:02}", i / 3600 % 24, i / 60 % 60, i % 60)
    }

    fn add(c: &Connection, i: i64) {
        c.execute(
            "INSERT INTO executions (id, execution_id, kind, name, group_hash, status, occurred_at, duration, user_ref, app_tenant, detail) \
             VALUES (?1, ?2, 'request', 'GET /x', 'g', 200, ?3, 5, ?4, 't', '{\"path\":\"/x\"}')",
            rusqlite::params![i, format!("e{i}"), at(i), format!("u{}", i * 7919 % 97)],
        )
        .unwrap();
    }

    fn mark(meta: &Connection, table: &str, id: i64) {
        meta.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table]).unwrap();
        meta.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)", rusqlite::params![table, id]).unwrap();
    }

    /// One late request through the ingest writer's own transaction.
    fn late(w: &mut DayWriter, i: i64) {
        use crate::ingest::writer::Target;
        w.begin().unwrap();
        let f = w.route_at("executions", &at(0)).unwrap();
        add(w.conn(f), i);
        mark(w.meta(), "executions", i);
        w.commit().unwrap();
    }

    /// Other tests open files too: a swap may have to be tried again.
    fn rewrite(dir: &Path) {
        for _ in 0..50 {
            match compact(dir, DAY).unwrap() {
                Outcome::Done { .. } => return,
                Outcome::Later("files are being opened") => {}
                other => panic!("{other:?}"),
            }
        }
        panic!("never swapped");
    }

    fn count(c: &Connection) -> i64 {
        c.query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn a_rewritten_day_has_the_same_rows_in_order_and_is_rewritten_once() {
        let (dir, path) = tenant("same");
        let dump = |c: &Connection| -> Vec<String> {
            let mut q = c.prepare("SELECT id || execution_id || occurred_at || user_ref || detail FROM executions ORDER BY id").unwrap();
            q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        let before = dump(&read_only(&path).unwrap());
        rewrite(&dir);
        let c = read_only(&path).unwrap();
        assert_eq!(dump(&c), before);
        let hits: i64 =
            c.query_row("SELECT COUNT(*) FROM logs WHERE id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH '\"line\"')", [], |r| r.get(0)).unwrap();
        assert_eq!(hits, 2_000, "full-text search still finds them");
        assert_eq!(c.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)).unwrap(), "wal");
        // An index's leaves follow one another in the file.
        let (leaves, jumps): (i64, i64) = c
            .query_row(
                "SELECT COUNT(*), SUM(d != 1) FROM (SELECT pageno - LAG(pageno) OVER (ORDER BY path) AS d FROM dbstat WHERE name = 'idx_executions_people' AND pagetype = 'leaf')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(leaves >= 10 && jumps <= 2, "{jumps} jumps among {leaves} leaves");
        assert_eq!(compact(&dir, DAY).unwrap(), Outcome::Skipped, "once");
        assert_eq!(layout::days(&dir, Tier::Core), [DAY]);
        let left: Vec<_> =
            std::fs::read_dir(path.parent().unwrap()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains("compacting")).collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A row that arrives between the copy and the swap is not lost: the
    /// copy is dropped.
    #[test]
    fn a_day_written_to_meanwhile_stays_as_it_is() {
        let (dir, path) = tenant("raced");
        let mut w = DayWriter::open(&dir).unwrap();
        let Ok(c) = copy(&path).unwrap() else { panic!("a copy") };
        late(&mut w, 5_000);
        assert_eq!(swap(&dir, &path, c).unwrap(), Outcome::Later("written to since the copy"));
        assert_eq!(count(&read_only(&path).unwrap()), 2_001);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A writer and a reader that had the old file open: the writer's next
    /// row goes to the new file, the reader's open one stays whole and does
    /// not take the new file's WAL with it when it closes.
    #[test]
    fn connections_to_the_old_file_move_to_the_new_one() {
        let (dir, path) = tenant("open");
        let mut w = DayWriter::open(&dir).unwrap();
        late(&mut w, 5_000);
        let (old, mut attached) = crate::storage::reader::open(&dir).unwrap();
        assert_eq!(count(&old), 2_001);
        // As the background checkpoint would have.
        crate::tenants::open_tenant(&path).unwrap().query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).unwrap();
        rewrite(&dir);
        assert_eq!(count(&old), 2_001, "the old file, whole");
        late(&mut w, 5_001);
        assert!(len(&beside(&path, "-wal")) > 0);
        assert_eq!(count(&read_only(&path).unwrap()), 2_002, "written to the new file");
        assert!(crate::storage::reader::refresh(&old, &dir, &mut attached).unwrap(), "the reader notices");
        assert_eq!(count(&old), 2_002);
        drop(old);
        assert!(len(&beside(&path, "-wal")) > 0, "still the new file's WAL");
        drop(w);
        assert_eq!(count(&read_only(&path).unwrap()), 2_002);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Ingest, readers that come and go, and rewrite after rewrite, all at
    /// once: every row is there at the end and nothing died on the way.
    #[test]
    fn rewriting_under_load_loses_nothing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dir, path) = tenant("load");
        let stop = AtomicBool::new(false);
        let (written, rewrites) = std::thread::scope(|s| {
            let writer = s.spawn(|| {
                let mut w = DayWriter::open(&dir).unwrap();
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    late(&mut w, 10_000 + n);
                    n += 1;
                    // Longer and longer gaps: a slow machine's copy fits in one too.
                    std::thread::sleep(Duration::from_millis(if n % 40 == 0 { 400 + 5 * n as u64 } else { 1 }));
                    if n % 20 == 0 {
                        w = DayWriter::open(&dir).unwrap();
                    }
                }
                n
            });
            for _ in 0..3 {
                s.spawn(|| {
                    let mut last = 0;
                    while !stop.load(Ordering::Relaxed) {
                        let (c, mut attached) = crate::storage::reader::open(&dir).unwrap();
                        for _ in 0..5 {
                            let n = count(&c);
                            assert!(n >= last, "rows went missing: {n} after {last}");
                            last = n;
                            crate::storage::reader::refresh(&c, &dir, &mut attached).unwrap();
                        }
                    }
                });
            }
            let started = Instant::now();
            let mut rewrites = 0;
            while rewrites < 4 && started.elapsed() < Duration::from_secs(40) {
                // A checkpoint empties the WAL when no reader is in the way.
                let _ = crate::tenants::open_tenant(&path).and_then(|c| c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())));
                if matches!(compact(&dir, DAY), Ok(Outcome::Done { .. })) {
                    rewrites += 1;
                    let _g = layout::rewriting().lock().unwrap();
                    crate::tenants::open_tenant(&path).unwrap().execute("DELETE FROM ar_internal_metadata WHERE key = ?", [DONE_KEY]).unwrap();
                }
            }
            stop.store(true, Ordering::Relaxed);
            (writer.join().unwrap(), rewrites)
        });
        assert!(rewrites >= 2, "{rewrites} rewrites while {written} rows came in");
        let c = read_only(&path).unwrap();
        assert_eq!(count(&c), 2_000 + written, "after {rewrites} rewrites");
        assert_eq!(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
