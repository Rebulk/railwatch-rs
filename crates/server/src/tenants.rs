//! One writer per tenant file. Requests map and validate on their own tasks
//! (in parallel), then hand the prepared batch to the tenant's writer over a
//! channel. The writer owns the only write connection to the file. It
//! coalesces whatever is queued (up to MAX_COALESCE_BATCHES batches or
//! MAX_COALESCE_ROWS rows) into one `BEGIN IMMEDIATE` transaction, commits,
//! and only then answers each request. The batches go in without savepoints;
//! if one fails, the transaction rolls back and the group is written again
//! with a SAVEPOINT per batch, so the failing batch rolls back alone.
//!
//! The writer is a dedicated OS thread (rusqlite is blocking); it is opened
//! lazily on the first batch and closes itself after `idle` without work.
//! Reads that the ingest path needs (a receipt lookup) also go through it, so
//! they see exactly what has committed.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension};
use tokio::sync::oneshot;

use crate::followups::{Followup, FollowupSender};
use crate::ingest::batch::Prepared;
use crate::ingest::writer::{WriteError, Written};
use crate::schema;
use crate::storage::Layout;
use crate::storage::store::Store;
use crate::storage::writer as storage_writer;

pub const MAX_COALESCE_BATCHES: usize = 64;
pub const MAX_COALESCE_ROWS: usize = 20_000;

/// A writer with no batch for this long frees its connections' page caches
/// (Store::quiet): a cache fills to cache_size per file under load and,
/// without this, stays full for as long as the writer runs. Longer than the
/// gap between a steady app's batches, which would otherwise start cold.
const QUIET: Duration = Duration::from_secs(30);

/// A writer that is never quiet (a typical app sends a health batch every
/// few seconds) still frees its caches this often, between transactions:
/// otherwise every live tenant's caches only grow (docs/PERF.md, "Memory per
/// tenant"). Pages come back through mmap, so a busy writer refills cheaply.
pub const TRIM: Duration = Duration::from_secs(10);

/// A stored receipt, as Telemetry::IngestReceipt.lookup returns it.
#[derive(Debug, Clone)]
pub struct StoredReceipt {
    pub body_sha256: String,
    pub metadata_sha256: String,
    pub ack: String,
    pub committed_at: String,
}

pub enum Job {
    Write {
        batch: Box<Prepared>,
        /// Environment#ingest_followup_gc_before, re-read by the caller
        /// just before sending (Batch#write_receipt! reads it in the txn).
        gc_floor_micros: i64,
        reply: oneshot::Sender<Result<Written, WriteError>>,
    },
    LookupReceipt {
        producer_id: String,
        delivery_id: String,
        reply: oneshot::Sender<Result<Option<StoredReceipt>, String>>,
    },
    /// Close cached day files that were deleted (Tenants::release_deleted).
    Release {
        reply: std::sync::mpsc::Sender<()>,
    },
    /// The environment is being deleted (Tenants::forget): finish what is
    /// queued, close every connection, then answer and exit.
    Stop {
        reply: std::sync::mpsc::Sender<()>,
    },
}

#[derive(Clone)]
pub struct Tenants {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    idle: Duration,
    /// slug -> (generation, sender); the generation tells a writer that
    /// exits on idle whether the map still points at it.
    writers: Mutex<HashMap<String, (u64, Sender<Job>)>>,
    generation: std::sync::atomic::AtomicU64,
    /// Slugs of environments deleted while this process ran (`forget`): a
    /// batch that authenticated just before the delete must not start a
    /// writer, which would create the directory again.
    forgotten: Mutex<std::collections::HashSet<String>>,
    /// Tests: runs once at the top of `send`'s next loop turn (M4's race).
    #[cfg(test)]
    before_lookup: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    followups: Mutex<Option<FollowupSender>>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// The disk budget's estimate, which every commit adds to.
    disk: Arc<crate::storage::budget::State>,
}

impl Tenants {
    pub fn new(dir: PathBuf, idle: Duration, followups: FollowupSender) -> Tenants {
        std::fs::create_dir_all(&dir).expect("create telemetry dir");
        Tenants {
            inner: Arc::new(Inner {
                dir,
                idle,
                writers: Mutex::new(HashMap::new()),
                generation: Default::default(),
                forgotten: Default::default(),
                #[cfg(test)]
                before_lookup: Default::default(),
                followups: Mutex::new(Some(followups)),
                threads: Mutex::new(Vec::new()),
                disk: Default::default(),
            }),
        }
    }

    /// The disk budget's state (storage::budget): the writers count what
    /// they commit into it, ingest reads it.
    pub fn disk(&self) -> Arc<crate::storage::budget::State> {
        self.inner.disk.clone()
    }

    pub fn dir(&self) -> PathBuf {
        self.inner.dir.clone()
    }

    /// The environment's single file (the Rails layout).
    pub fn path(&self, slug: &str) -> PathBuf {
        self.inner.dir.join(format!("{slug}.sqlite3"))
    }

    /// Where the environment's telemetry is, if it has any yet.
    pub fn layout(&self, slug: &str) -> Option<Layout> {
        Layout::detect(&self.inner.dir, slug)
    }

    /// Creates the environment's storage if it does not exist yet
    /// (Environment's after_create_commit): a per-day directory.
    pub fn ensure(&self, slug: &str) -> rusqlite::Result<()> {
        match self.layout(slug) {
            Some(_) => Ok(()),
            None => crate::storage::layout::ensure(&self.inner.dir.join(slug)),
        }
    }

    /// Hands a job to the tenant's writer, starting one if none is running.
    pub fn send(&self, env_id: i64, slug: &str, mut job: Job) {
        loop {
            #[cfg(test)]
            if let Some(hook) = self.inner.before_lookup.lock().unwrap().take() {
                hook();
            }
            let (generation, tx) = {
                let mut writers = self.inner.writers.lock().unwrap();
                // Under the lock `forget` takes, so a delete between two
                // turns of this loop (or before the first) is always seen,
                // and no writer is started for a deleted environment (PR #107
                // review M4: it recreated its files).
                if self.inner.forgotten.lock().unwrap().contains(slug) {
                    drop(writers);
                    return fail(job, "environment deleted".into());
                }
                writers.entry(slug.to_string()).or_insert_with(|| self.spawn(env_id, slug)).clone()
            };
            match tx.send(job) {
                Ok(()) => return,
                // The writer exited on idle between our lookup and the send;
                // forget it and start another.
                Err(mpsc::SendError(j)) => {
                    job = j;
                    let mut writers = self.inner.writers.lock().unwrap();
                    if writers.get(slug).is_some_and(|(g, _)| *g == generation) {
                        writers.remove(slug);
                    }
                }
            }
        }
    }

    fn spawn(&self, env_id: i64, slug: &str) -> (u64, Sender<Job>) {
        let (tx, rx) = mpsc::channel();
        let dir = self.inner.dir.clone();
        let inner = self.inner.clone();
        let slug = slug.to_string();
        let generation = self.inner.generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let followups = self.inner.followups.lock().unwrap().clone().expect("tenants already shut down");
        let handle = std::thread::Builder::new()
            .name(format!("writer-{slug}"))
            .spawn(move || {
                run_writer(env_id, &slug, &dir, rx, inner.idle, &followups, &inner.disk);
                drop(followups);
                // Unregister, unless a newer writer already took our place.
                let mut writers = inner.writers.lock().unwrap();
                if writers.get(&slug).is_some_and(|(g, _)| *g == generation) {
                    writers.remove(&slug);
                }
            })
            .expect("spawn writer thread");
        let mut threads = self.inner.threads.lock().unwrap();
        threads.retain(|h| !h.is_finished());
        threads.push(handle);
        (generation, tx)
    }

    /// Has every running writer close its cached day files that were
    /// deleted (retention, the disk budget), so their space comes back now
    /// rather than at that writer's next batch. Waits up to `wait` in all;
    /// a writer that is mid-batch answers after it (and drops them anyway
    /// at its next transaction).
    pub fn release_deleted(&self, wait: Duration) {
        let senders: Vec<Sender<Job>> = self.inner.writers.lock().unwrap().values().map(|(_, tx)| tx.clone()).collect();
        let deadline = Instant::now() + wait;
        let replies: Vec<_> = senders
            .into_iter()
            .filter_map(|tx| {
                let (reply, rx) = std::sync::mpsc::channel();
                tx.send(Job::Release { reply }).ok().map(|_| rx)
            })
            .collect();
        for rx in replies {
            let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }

    /// The environment `slug` is being deleted: its writer is unregistered
    /// and stops once it has answered what is queued (its channel closes),
    /// and this waits up to `wait` for it, so its connections to the files
    /// are closed before they are removed. A batch sent later starts a new
    /// writer, which finds no environment row to authenticate against.
    pub fn forget(&self, slug: &str, wait: Duration) {
        let removed = {
            let mut writers = self.inner.writers.lock().unwrap();
            self.inner.forgotten.lock().unwrap().insert(slug.to_string());
            writers.remove(slug)
        };
        let Some((_, tx)) = removed else { return };
        let (reply, rx) = std::sync::mpsc::channel();
        if tx.send(Job::Stop { reply }).is_ok() {
            drop(tx);
            if rx.recv_timeout(wait).is_err() {
                tracing::warn!(tenant = slug, "the deleted environment's writer did not stop in time; its files are removed anyway");
            }
        }
    }

    /// Graceful shutdown: close every channel, then wait for the writers to
    /// drain what was already queued.
    pub fn shutdown(&self) {
        self.inner.writers.lock().unwrap().clear();
        self.inner.followups.lock().unwrap().take();
        let handles: Vec<_> = std::mem::take(&mut *self.inner.threads.lock().unwrap());
        for h in handles {
            let _ = h.join();
        }
    }
}

pub fn open_tenant(path: &Path) -> rusqlite::Result<Connection> {
    let _opening = crate::storage::layout::opening();
    let fresh = !path.exists();
    let mut conn = Connection::open(path)?;
    schema::configure(&conn)?;
    // The per-batch SAVEPOINT makes every statement keep a statement journal;
    // with the default temp_store those are files in /var/tmp (etilqs_*), and
    // writing them was ~35% of the server's CPU under load (perf, 2026-10-13).
    // A journal only lives for one batch's savepoint, so memory is cheap.
    conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
    // A batch dirties more pages than cache_size holds (one leaf per random
    // index key); with spilling on, SQLite wrote them to the WAL mid-
    // transaction and re-read them at COMMIT to rewrite checksums, ~30% of
    // the writer once the file outgrew the cache (docs/PERF.md #3). Only the
    // committing frames count either way, so durability is unchanged; the
    // cost is a transaction's dirty pages held in memory until commit.
    conn.execute_batch("PRAGMA cache_spill = OFF;")?;
    let has_schema: bool =
        conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'", [], |_| Ok(true)).optional()?.unwrap_or(false);
    if fresh || !has_schema {
        let now = crate::time::quoted_date_micros(crate::time::now_micros());
        schema::create_tenant(&mut conn, &now)?;
    } else {
        schema::add_missing_columns(&conn)?;
    }
    conn.set_prepared_statement_cache_capacity(256);
    Ok(conn)
}

/// Every tenant file under `tenants_dir` (single files and every file of a
/// per-day directory) gets the schema::ADDED_COLUMNS it lacks. Runs once at
/// startup, before any reader attaches: a union reader's views read every
/// day file, and one file short a column fails every page of that
/// environment. Returns the files changed.
///
/// A missing `tenants_dir` is a fresh install. Any other failure (a
/// directory or entry it cannot read, a file it cannot open) is logged and
/// skipped, so that environment's pages fail until it is fixed while the
/// rest are unaffected; it is never silently passed over. Only regular files
/// and directories are followed: the layout (storage/layout.rs) has no
/// symlinks, and following one could widen a file outside `tenants_dir`.
pub fn add_missing_columns_everywhere(tenants_dir: &Path) -> usize {
    let mut files = Vec::new();
    for (path, kind) in regular_entries(tenants_dir) {
        match kind {
            Kind::Dir => per_day_files(&path, &mut files),
            Kind::File if path.extension().is_some_and(|x| x == "sqlite3") => files.push(path),
            Kind::File => {}
        }
    }
    let widen = |path: &Path| {
        Connection::open(path).and_then(|c| {
            schema::configure(&c)?;
            schema::add_missing_columns(&c)
        })
    };
    let mut changed = 0;
    let mut failed = Vec::new();
    for path in files {
        match widen(&path) {
            Ok(0) => {}
            Ok(_) => changed += 1,
            Err(e) => {
                tracing::warn!(file = %path.display(), error = %e, "cannot add the new telemetry columns yet; retrying");
                failed.push(path);
            }
        }
    }
    // A per-day file left narrow fails every visits page of its environment
    // until it is widened, and nothing else widens an old day file. So a
    // file that failed (typically a lock held past busy_timeout) gets more
    // tries before the server takes traffic.
    for _ in 0..STARTUP_WIDEN_RETRIES {
        if failed.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        let mut still = Vec::new();
        for path in failed {
            match widen(&path) {
                Ok(n) => changed += usize::from(n > 0),
                Err(_) => still.push(path),
            }
        }
        failed = still;
    }
    // Still narrow: start serving anyway (other environments must not wait
    // on one locked file) and keep trying in the background, so the
    // environment's visits pages come back on their own once the lock clears.
    if !failed.is_empty() {
        for path in &failed {
            tracing::error!(file = %path.display(), "cannot add the new telemetry columns; that environment's visits fail to read until a background retry succeeds");
        }
        let _ = std::thread::Builder::new().name("widen-retry".into()).spawn(|| widen_until_done(failed, BACKGROUND_WIDEN_EVERY));
    }
    changed
}

/// Further passes over files the startup sweep could not widen, before the
/// server starts serving.
const STARTUP_WIDEN_RETRIES: u32 = 3;
/// How often a file still narrow after startup is tried again.
const BACKGROUND_WIDEN_EVERY: Duration = Duration::from_secs(30);

/// Widens every file in `paths`, trying the ones that fail again every
/// `every`, until none is left. A file that disappears (retention, the disk
/// budget) is dropped, not retried.
pub fn widen_until_done(mut paths: Vec<PathBuf>, every: Duration) {
    while !paths.is_empty() {
        std::thread::sleep(every);
        paths.retain(|path| {
            // Never create: a day retention deletes between two retries must
            // not come back as an empty file (no tables), which every union
            // reader of that environment would then fail on.
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX | rusqlite::OpenFlags::SQLITE_OPEN_URI;
            let _rewriting = crate::storage::layout::rewriting().lock().unwrap_or_else(|e| e.into_inner());
            let result = Connection::open_with_flags(path, flags).and_then(|c| {
                schema::configure(&c)?;
                schema::add_missing_columns(&c)
            });
            match result {
                Ok(_) => {
                    tracing::info!(file = %path.display(), "added the new telemetry columns");
                    // Readers built while this file was narrow rebuild their views.
                    crate::storage::reader::schema_changed();
                    false
                }
                Err(_) if !path.exists() => false,
                Err(_) => true,
            }
        });
    }
}

/// Builds schema::ADDED_INDEXES in the existing core day files that lack
/// them, on a thread of its own, one file at a time, newest day first:
/// once at start, then every INDEX_EVERY, until a pass finds nothing left
/// to build and no day still too recent for one. Returns at once.
///
/// Only closed days (storage::backup::closed: two UTC days old): a build
/// holds the file's write lock, and today's and yesterday's take ingest's
/// writes all day. They read through `json_extract` until they close, and
/// a later pass builds theirs then; every file created after the upgrade
/// has the index from the start (schema::create_tenant). A late record (up
/// to 30 days old, ingest/batch.rs) for a day being built waits for the
/// build, a few seconds on a large file, inside busy_timeout (5 s); past it
/// the batch is answered 503 and the gem retries it. Single-file (Rails
/// layout) tenants are never altered here: their one file is always being
/// written, and they read without the index.
///
/// A file that fails (its lock held past busy_timeout, a checkpoint a
/// reader kept busy) is logged and tried again on the next pass; until
/// then it answers the same without the index.
pub fn add_missing_indexes_in_background(tenants_dir: PathBuf) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("request-index".into())
        .spawn(move || {
            loop {
                let pass = add_missing_indexes(&tenants_dir, crate::time::now_micros(), INDEX_PAUSE);
                if pass.built > 0 || pass.failed > 0 {
                    tracing::info!(built = pass.built, failed = pass.failed, seconds = pass.seconds, "built the added indexes in existing day files");
                }
                if pass.failed == 0 && pass.waiting == 0 {
                    return;
                }
                std::thread::sleep(INDEX_EVERY);
            }
        })
        .ok()
}

/// The pause between two files' builds, so a long pass does not hold the
/// disk or a core for minutes on end.
const INDEX_PAUSE: Duration = Duration::from_millis(500);
/// How often the background build looks again while some day still lacks
/// the index (one closing, or one that failed).
const INDEX_EVERY: Duration = Duration::from_secs(3600);

#[derive(Debug, Default, Clone, PartialEq)]
pub struct IndexPass {
    pub built: usize,
    pub failed: usize,
    /// Days without the index that are not closed yet: a later pass builds them.
    pub waiting: usize,
    /// Seconds spent building (pauses excluded).
    pub seconds: f64,
}

/// `add_missing_indexes_in_background`'s pass, run in the calling thread.
pub fn add_missing_indexes(tenants_dir: &Path, now_micros: i64, pause: Duration) -> IndexPass {
    let mut files = Vec::new();
    for (path, kind) in regular_entries(tenants_dir) {
        if !matches!(kind, Kind::Dir) {
            continue;
        }
        let mut all = Vec::new();
        per_day_files(&path, &mut all);
        let core = path.join(crate::storage::layout::Tier::Core.dir());
        files.extend(all.into_iter().filter(|f| f.parent() == Some(core.as_path())));
    }
    // Newest first: the days a short window reads.
    files.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    let mut pass = IndexPass::default();
    let lacks = |p: &Path| {
        let _opening = crate::storage::layout::opening();
        let ro = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Connection::open_with_flags(p, ro)
            .and_then(|c| {
                for (name, _) in schema::ADDED_INDEXES {
                    if !schema::has_index(&c, "main", name)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .unwrap_or(false)
    };
    let (files, open): (Vec<PathBuf>, Vec<PathBuf>) =
        files.into_iter().partition(|f| f.file_stem().and_then(|s| s.to_str()).is_some_and(|day| crate::storage::backup::closed(day, now_micros)));
    pass.waiting = open.iter().filter(|f| lacks(f)).count();
    for path in files {
        // Never create: a day retention just deleted must not come back empty.
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let started = Instant::now();
        let _rewriting = crate::storage::layout::rewriting().lock().unwrap_or_else(|e| e.into_inner());
        let result = Connection::open_with_flags(&path, flags).and_then(|c| {
            schema::configure(&c)?;
            let built = schema::add_missing_indexes(&c)?;
            // The build went through the WAL (about four times the index's
            // size), and the readers that keep the file open stop closing
            // this connection from checkpointing it: copy it back and empty
            // it now, or every built day keeps that WAL until it is deleted.
            // Also when an earlier pass built the index but its checkpoint
            // was kept busy (a WAL left behind).
            let wal = std::fs::metadata(format!("{}-wal", path.display())).map_or(0, |m| m.len());
            // (busy, frames in the WAL, frames copied): busy is 1 when a
            // reader stopped it, and the WAL is left as it was.
            let busy = if built > 0 || wal > 0 { c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0))? != 0 } else { false };
            Ok((built, busy))
        });
        match result {
            // Nothing built; a WAL left by an earlier pass's busy checkpoint
            // was tried again (busy or not, nothing more to do here).
            Ok((0, _)) => continue,
            Ok((_, busy)) => {
                pass.built += 1;
                pass.seconds += started.elapsed().as_secs_f64();
                // Readers attached before the build rebuild their views with
                // the hint on this file's branch.
                crate::storage::reader::schema_changed();
                // The index is there, but its WAL is not emptied: counted as
                // failed so another pass comes, which checkpoints it again.
                if busy {
                    pass.failed += 1;
                    tracing::warn!(file = %path.display(), "built the request index, but a reader kept its WAL checkpoint busy; trying again later");
                }
            }
            Err(_) if !path.exists() => continue,
            Err(e) => {
                pass.failed += 1;
                tracing::warn!(file = %path.display(), error = %e, "cannot build the request index yet; that day reads without it until a later pass");
            }
        }
        drop(_rewriting);
        std::thread::sleep(pause);
    }
    pass
}

enum Kind {
    File,
    Dir,
}

/// The regular files and directories directly in `dir`, by `DirEntry::file_type`
/// (which does not follow symlinks). A missing `dir` is empty; every other
/// error is logged.
fn regular_entries(dir: &Path) -> Vec<(PathBuf, Kind)> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::error!(dir = %dir.display(), error = %e, "cannot list tenant files for the new telemetry columns");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                tracing::error!(dir = %dir.display(), error = %e, "cannot read a tenant directory entry");
                continue;
            }
        };
        match entry.file_type() {
            Ok(t) if t.is_file() => out.push((entry.path(), Kind::File)),
            Ok(t) if t.is_dir() => out.push((entry.path(), Kind::Dir)),
            Ok(_) => tracing::warn!(path = %entry.path().display(), "not a regular file or directory: skipped"),
            Err(e) => tracing::error!(path = %entry.path().display(), error = %e, "cannot read a tenant entry's type"),
        }
    }
    out
}

/// A per-day tenant directory's meta file and day files, as
/// storage::layout::all_files lists them, but through regular_entries.
fn per_day_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let meta = crate::storage::layout::meta_path(dir);
    match std::fs::symlink_metadata(&meta) {
        Ok(m) if m.file_type().is_file() => files.push(meta),
        // Not a per-day tenant (no meta file), or meta is not a regular file.
        Ok(_) => return,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::error!(file = %meta.display(), error = %e, "cannot read a tenant's meta file");
            return;
        }
    }
    for tier in crate::storage::layout::DAY_TIERS {
        let tier_dir = dir.join(tier.dir());
        // read_dir follows a symlinked tier directory, so check it first.
        match std::fs::symlink_metadata(&tier_dir) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                tracing::warn!(path = %tier_dir.display(), "not a regular directory: skipped");
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::error!(path = %tier_dir.display(), error = %e, "cannot read a tenant's tier directory");
                continue;
            }
        }
        let mut days: Vec<PathBuf> = regular_entries(&tier_dir)
            .into_iter()
            .filter_map(|(path, kind)| {
                let day = path.file_name()?.to_str()?.strip_suffix(".sqlite3")?;
                (matches!(kind, Kind::File) && day.len() == 10 && crate::storage::layout::day_of(day) == Some(day)).then_some(path)
            })
            .collect();
        days.sort();
        files.extend(days);
    }
}

fn run_writer(env_id: i64, slug: &str, dir: &Path, rx: Receiver<Job>, idle: Duration, followups: &FollowupSender, disk: &crate::storage::budget::State) {
    let mut store = match Store::open(dir, slug) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(tenant = slug, error = %e, "cannot open tenant file");
            // Answer what is already queued, then exit: the spawn wrapper
            // unregisters this writer, so the next job starts a new one that
            // opens the file again. Answering until the senders went away
            // never ended (the registry holds a sender), so one transient
            // failure (a lock held past busy_timeout while the new columns
            // were added) refused that tenant's ingest until a restart.
            while let Ok(job) = rx.try_recv() {
                fail(job, format!("cannot open tenant: {e}"));
            }
            return;
        }
    };
    tracing::debug!(tenant = slug, "writer opened");
    let mut last_job = Instant::now();
    let mut trimmed = Instant::now();
    let mut quiet = false;
    loop {
        // Wakes after QUIET without work to let go of what the batches left
        // cached (Store::quiet), then again to close idle day files, and
        // exits after `idle`.
        let wait = if quiet { storage_writer::FILE_IDLE.min(idle) } else { QUIET.min(idle) };
        let first = match rx.recv_timeout(wait) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => {
                if last_job.elapsed() >= idle {
                    tracing::debug!(tenant = slug, "writer idle, closing");
                    return;
                }
                store.quiet();
                crate::memory::collect_thread();
                quiet = true;
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        last_job = Instant::now();
        quiet = false;
        let mut jobs = vec![first];
        let mut rows = row_count(&jobs[0]);
        while jobs.len() < MAX_COALESCE_BATCHES && rows < MAX_COALESCE_ROWS {
            match rx.try_recv() {
                Ok(job) => {
                    rows += row_count(&job);
                    jobs.push(job);
                }
                Err(_) => break,
            }
        }
        let stops: Vec<_> = jobs.iter().filter_map(|j| if let Job::Stop { reply } = j { Some(reply.clone()) } else { None }).collect();
        process(env_id, slug, &mut store, jobs, followups, disk);
        // What a rolled back transaction wrote.
        disk.wrote(store.take_written());
        if !stops.is_empty() {
            // Closed before answering: the caller removes the files next.
            drop(store);
            // Anything queued behind the stop is refused; the environment is gone.
            while let Ok(job) = rx.try_recv() {
                fail(job, "environment deleted".into());
            }
            for reply in stops {
                let _ = reply.send(());
            }
            tracing::debug!(tenant = slug, "writer stopped: environment deleted");
            return;
        }
        if trimmed.elapsed() >= TRIM {
            store.quiet();
            crate::memory::collect_thread();
            trimmed = Instant::now();
        }
    }
}

fn row_count(job: &Job) -> usize {
    match job {
        Job::Write { batch, .. } => batch.row_count().max(1),
        Job::LookupReceipt { .. } | Job::Release { .. } | Job::Stop { .. } => 0,
    }
}

fn fail(job: Job, message: String) {
    match job {
        Job::Write { reply, .. } => {
            let _ = reply.send(Err(WriteError::Internal(message)));
        }
        Job::LookupReceipt { reply, .. } => {
            let _ = reply.send(Err(message));
        }
        Job::Release { reply } | Job::Stop { reply } => {
            let _ = reply.send(());
        }
    }
}

/// A Job::Write taken apart: the batch, its gc floor, where to answer.
type WriteJob = (Box<Prepared>, i64, oneshot::Sender<Result<Written, WriteError>>);

type Pending = (oneshot::Sender<Result<Written, WriteError>>, Result<Written, WriteError>, Option<Followup>);

fn process(env_id: i64, slug: &str, store: &mut Store, jobs: Vec<Job>, followups: &FollowupSender, disk: &crate::storage::budget::State) {
    // Lookups first: they read committed state, which is all there is
    // between transactions.
    let mut writes = Vec::new();
    for job in jobs {
        match job {
            Job::LookupReceipt { producer_id, delivery_id, reply } => {
                let _ = reply.send(lookup_receipt(store.meta(), &producer_id, &delivery_id).map_err(|e| e.to_string()));
            }
            Job::Release { reply } => {
                store.drop_deleted();
                let _ = reply.send(());
            }
            // Answered by run_writer once the store is closed.
            Job::Stop { .. } => {}
            w @ Job::Write { .. } => writes.push(w),
        }
    }
    if writes.is_empty() {
        return;
    }
    let started = Instant::now();
    let mut writes: Vec<WriteJob> = writes
        .into_iter()
        .map(|job| match job {
            Job::Write { batch, gc_floor_micros, reply } => (batch, gc_floor_micros, reply),
            Job::LookupReceipt { .. } | Job::Release { .. } | Job::Stop { .. } => unreachable!(),
        })
        .collect();
    let begin = store.begin();
    let lock_ms = started.elapsed().as_millis() as u64;
    if let Err(e) = begin {
        refuse(writes, &e);
        return;
    }
    // Fast path: no savepoint per batch. All or nothing, so a batch that
    // fails sends the whole group to the guarded path below.
    let mut results: Vec<Result<Written, WriteError>> = Vec::with_capacity(writes.len());
    for (batch, gc_floor_micros, _) in writes.iter_mut() {
        match store.write_unguarded(batch, *gc_floor_micros) {
            Ok(w) => results.push(Ok(w)),
            Err(e) => {
                tracing::debug!(tenant = slug, error = ?e, "a batch failed; writing the group again with a savepoint per batch");
                results.clear();
                break;
            }
        }
    }
    if results.len() < writes.len() {
        // Guarded path: a SAVEPOINT per batch, so the failing batch rolls
        // back alone and the others commit (tests/ingest_http.rs).
        GUARDED_GROUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        store.rollback();
        if let Err(e) = store.begin() {
            refuse(writes, &e);
            return;
        }
        for (batch, gc_floor_micros, _) in writes.iter_mut() {
            results.push(store.write(batch, *gc_floor_micros));
        }
    }
    let mut pending: Vec<Pending> = Vec::new();
    for ((batch, _, reply), result) in writes.into_iter().zip(results) {
        let followup = result.as_ref().ok().map(|w| Followup::from_batch(env_id, slug, &batch, w));
        tracing::debug!(tenant = slug, records = batch.record_count, ok = result.is_ok(), "batch written");
        pending.push((reply, result, followup));
    }
    let n = pending.len();
    match store.commit() {
        Ok(()) => {
            // Before any answer: a sender that has its answer sends again, and
            // that batch must be admitted against a total that has this one.
            disk.wrote(store.take_written());
            for (reply, result, followup) in pending {
                if let Some(f) = followup {
                    followups.send(f);
                }
                let _ = reply.send(result);
            }
        }
        Err(e) => {
            store.rollback();
            tracing::error!(tenant = slug, error = %e, "commit failed");
            for (reply, _, _) in pending {
                let _ = reply.send(Err(WriteError::Internal(format!("commit failed: {e}"))));
            }
        }
    }
    tracing::debug!(tenant = slug, batches = n, lock_ms, ms = started.elapsed().as_millis() as u64, "transaction committed");
}

/// Groups written again with a savepoint per batch because one batch of
/// the group failed (process).
pub static GUARDED_GROUPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The transaction could not start: every batch of the group is answered
/// with the error (503 busy, else 500).
fn refuse(writes: Vec<WriteJob>, e: &rusqlite::Error) {
    let busy = matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DatabaseBusy);
    for (_, _, reply) in writes {
        let _ = reply.send(Err(if busy { WriteError::Busy } else { WriteError::Internal(e.to_string()) }));
    }
}

fn lookup_receipt(conn: &Connection, producer_id: &str, delivery_id: &str) -> rusqlite::Result<Option<StoredReceipt>> {
    conn.prepare_cached("SELECT body_sha256, metadata_sha256, ack, committed_at FROM ingest_receipts WHERE producer_id = ? AND delivery_id = ? LIMIT 1")?
        .query_row([producer_id, delivery_id], |r| {
            Ok(StoredReceipt { body_sha256: r.get(0)?, metadata_sha256: r.get(1)?, ack: r.get(2)?, committed_at: r.get(3)? })
        })
        .optional()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rjson::Value;

    /// PR #107 review M4: a batch that is past its first check when the
    /// environment is deleted (here: forget runs just before send looks up
    /// the writer) is refused, and no writer recreates the deleted files.
    #[test]
    fn a_batch_racing_the_delete_never_starts_a_writer_for_it() {
        let dir = std::env::temp_dir().join(format!("rw-m4-{}", crate::control::base58(8)));
        let (tx, _rx) = crate::followups::channel();
        let tenants = Tenants::new(dir.clone(), Duration::from_secs(300), tx);
        let t2 = tenants.clone();
        let d2 = dir.clone();
        *tenants.inner.before_lookup.lock().unwrap() = Some(Box::new(move || {
            t2.forget("gone-web-production", Duration::from_secs(1));
            let _ = std::fs::remove_dir_all(d2.join("gone-web-production"));
        }));
        let (reply, rx) = oneshot::channel();
        tenants.send(1, "gone-web-production", Job::LookupReceipt { producer_id: "p".into(), delivery_id: "d".into(), reply });
        assert!(rx.blocking_recv().unwrap().is_err(), "refused");
        std::thread::sleep(Duration::from_millis(100));
        assert!(!dir.join("gone-web-production").exists(), "no writer recreated the directory");
        tenants.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A batch of one query (its sql filed in query_shapes) and one log;
    /// `poisoned` gives it the bignum Dropped header, which passes mapping
    /// and fails the ingest_batches insert after its rows went in.
    fn batch(i: usize, poisoned: bool) -> Box<Prepared> {
        let all: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/wire_fixtures.json")).unwrap();
        let now = crate::time::now_micros() as f64 / 1e6;
        let sql = format!("SELECT {i} FROM widgets");
        let group: String = <md5::Md5 as md5::Digest>::digest(format!("primary,{sql}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let mut q = all["query"].clone();
        q["timestamp"] = serde_json::json!(now);
        q["execution_id"] = serde_json::json!(format!("exec-{i}"));
        q["sql"] = serde_json::json!(sql);
        q["_group"] = serde_json::json!(group);
        let mut l = all["log"].clone();
        l["timestamp"] = serde_json::json!(now);
        l["message"] = serde_json::json!(format!("m{i}"));
        let body = format!("{q}\n{l}\n");
        let records = crate::ingest::payload::parse_bytes(body.as_bytes(), false).unwrap();
        let meta = crate::ingest::batch::Meta {
            dropped_by_client: if poisoned { Value::BigInt("99999999999999999999".into()) } else { Value::Int(0) },
            backpressure_factor: 1.0,
            bytes: Value::Int(body.len() as i64),
            gem_version: Some(b"0.9.1".to_vec()),
            received_at_micros: crate::time::now_micros(),
        };
        let p = crate::ingest::batch::map_all(records, 0.0, meta, None);
        assert!(p.rejections.is_empty(), "{:?}", p.rejections);
        Box::new(p)
    }

    fn count(dir: &Path, slug: &str, table: &str) -> i64 {
        let c = crate::dashboard::pool::open_tenant_reader(dir, slug).unwrap();
        c.query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| r.get(0)).unwrap()
    }

    /// One coalesced group of 8 batches, the 3rd and 6th poisoned, through
    /// `process` (the writer thread's transaction), on both layouts.
    fn a_group_with_poisoned_batches(single: bool) {
        let dir = std::env::temp_dir().join(format!("rw-group-{}", crate::control::base58(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let slug = "e1";
        if single {
            drop(open_tenant(&dir.join(format!("{slug}.sqlite3"))).unwrap());
        }
        let mut store = Store::open(&dir, slug).unwrap();
        assert_eq!(matches!(store, Store::Single(_)), single);
        let (followups, mut followups_rx) = crate::followups::channel();
        let poisoned = [2, 5];
        let mut replies = Vec::new();
        let jobs: Vec<Job> = (0..8)
            .map(|i| {
                let (reply, rx) = oneshot::channel();
                replies.push(rx);
                Job::Write { batch: batch(i, poisoned.contains(&i)), gc_floor_micros: 0, reply }
            })
            .collect();
        let guarded = GUARDED_GROUPS.load(std::sync::atomic::Ordering::Relaxed);
        process(1, slug, &mut store, jobs, &followups, &Default::default());
        assert!(GUARDED_GROUPS.load(std::sync::atomic::Ordering::Relaxed) > guarded, "the group took the guarded path");
        for (i, rx) in replies.into_iter().enumerate() {
            let r = rx.blocking_recv().unwrap();
            if poisoned.contains(&i) {
                assert!(matches!(r, Err(WriteError::Internal(ref m)) if m.contains("out of range")), "batch {i}: {r:?}");
            } else {
                assert_eq!(r.unwrap().accepted, 2, "batch {i}");
            }
        }
        drop(store);
        assert_eq!(count(&dir, slug, "ingest_batches"), 6, "only the good batches' ledger rows");
        assert_eq!(count(&dir, slug, "queries"), 6, "the poisoned batches' rows rolled back");
        assert_eq!(count(&dir, slug, "logs"), 6);
        // The retry wrote the good batches' query text: the first pass had
        // already moved it out of their rows (with_query_shapes).
        assert_eq!(count(&dir, slug, "query_shapes"), 6, "each good batch's shape, written once");
        let c = crate::dashboard::pool::open_tenant_reader(&dir, slug).unwrap();
        let blank: i64 = c.query_row("SELECT COUNT(*) FROM queries WHERE sql = ''", [], |r| r.get(0)).unwrap();
        assert_eq!(blank, 6, "the rows point at their shape");
        let ids: Vec<i64> = c.prepare("SELECT id FROM queries ORDER BY id").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(ids.len(), 6);
        drop(c);
        let mut n = 0;
        while followups_rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 6, "a follow-up per committed batch, none for the failed ones");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_poisoned_batch_in_a_group_fails_alone_and_the_rest_commit_per_day() {
        a_group_with_poisoned_batches(false);
    }

    #[test]
    fn a_poisoned_batch_in_a_group_fails_alone_and_the_rest_commit_single_file() {
        a_group_with_poisoned_batches(true);
    }

    /// No batch fails: one pass, no savepoints, every batch committed.
    #[test]
    fn a_clean_group_commits_on_the_fast_path() {
        let dir = std::env::temp_dir().join(format!("rw-group-{}", crate::control::base58(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, "e1").unwrap();
        let (followups, _rx) = crate::followups::channel();
        let mut replies = Vec::new();
        let jobs: Vec<Job> = (0..8)
            .map(|i| {
                let (reply, rx) = oneshot::channel();
                replies.push(rx);
                Job::Write { batch: batch(i, false), gc_floor_micros: 0, reply }
            })
            .collect();
        process(1, "e1", &mut store, jobs, &followups, &Default::default());
        for rx in replies {
            assert_eq!(rx.blocking_recv().unwrap().unwrap().accepted, 2);
        }
        drop(store);
        assert_eq!(count(&dir, "e1", "queries"), 8);
        assert_eq!(count(&dir, "e1", "ingest_batches"), 8);
        assert_eq!(count(&dir, "e1", "query_shapes"), 8);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
