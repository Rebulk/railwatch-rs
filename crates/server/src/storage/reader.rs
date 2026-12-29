//! Reading a per-day tenant as if it were one file.
//!
//! The connection's main database is an empty in-memory one. meta and every
//! day file are ATTACHed read-only, and each gem table gets a TEMP view of
//! the same name that is the UNION ALL of that table in every file that can
//! hold its rows. The dashboard's SQL runs unchanged against the views:
//! SQLite pushes WHERE terms (and usually ORDER BY ... LIMIT) into each
//! branch, so every file uses its own indexes. `logs_fts` is a view too
//! (`rowid`, the hidden table column and `message`), which keeps MATCH,
//! `rowid IN (...)` and snippet() working.
//!
//! Detail tables read the detail files *and* the core files, which hold the
//! exemplars' child rows once a detail day is gone (exemplars.rs). Logs read
//! their own weekly files and both of those (Tier::holds).
//!
//! INDEXED BY / NOT INDEXED cannot name a view; `strip_index_hints` removes
//! them, and each branch's planner picks its own index.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use super::layout::{self, Tier};

/// Which files a reader has attached, to notice a new or deleted day, and
/// the schema generation its views were built at.
pub type Attached = (Vec<PathBuf>, u64);

/// Bumped when a file's columns change after readers may already have built
/// views over it (tenants::widen_until_done). A union view is `SELECT *`
/// expanded when it is created, so a reader built while one file was still
/// narrow keeps failing after that file is widened unless it rebuilds; the
/// attached file list alone does not change.
static SCHEMA_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn schema_changed() {
    SCHEMA_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

pub fn schema_generation() -> u64 {
    SCHEMA_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// A union reader's page cache across all its attached files, in KiB, and
/// the least any one file gets. Pages are read through mmap, so the cache
/// barely matters for page time: on a 30-day tenant (62 files) the 261
/// page cases took 3.2-3.4 s with 64 KiB per file and with 4 MB.
const CACHE_KIB: i64 = 4_000;
const MIN_FILE_CACHE_KIB: i64 = 64;

/// Prepared statements a pooled union reader keeps. Each one is compiled
/// over every file's branch of its views, so 256 of them held 31 MB per
/// reader on a 30-day tenant; 64 cover the pages' hot statements.
pub const STATEMENT_CACHE: usize = 64;

pub fn open(dir: &Path) -> rusqlite::Result<(Connection, Attached)> {
    let conn = Connection::open_with_flags("file::memory:", OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
    let attached = attach_all(&conn, dir)?;
    // Bench diagnostic, unset by default: RW_SQL_TRACE=1 prints every
    // statement a union reader runs, binds expanded, as one `SQLTRACE` line
    // on stderr (the index audit, bench/storage/index_audit.py).
    let mut conn = conn;
    if std::env::var_os("RW_SQL_TRACE").is_some() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        conn.trace_v2(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(|e: TraceEvent<'_>| {
                if let TraceEvent::Profile(s, d) = e {
                    let sql = s.expanded_sql().unwrap_or_else(|| s.sql().into_owned());
                    eprintln!("SQLTRACE {:.3} {}", d.as_secs_f64() * 1e3, sql.replace('\n', " "));
                }
            }),
        )?;
    }
    Ok((conn, attached))
}

/// The files a reader of `dir` should have attached right now.
pub fn wanted(dir: &Path) -> Vec<PathBuf> {
    layout::all_files(dir)
}

/// Re-attaches if the directory's files changed since `attached`, or a
/// file's columns did (schema_changed).
pub fn refresh(conn: &Connection, dir: &Path, attached: &mut Attached) -> rusqlite::Result<bool> {
    let now = wanted(dir);
    if now == attached.0 && schema_generation() == attached.1 {
        return Ok(false);
    }
    conn.flush_prepared_statement_cache();
    let names: Vec<String> = conn
        .prepare("SELECT name FROM pragma_database_list WHERE name NOT IN ('main', 'temp')")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let views: Vec<String> =
        conn.prepare("SELECT name FROM temp.sqlite_master WHERE type = 'view'")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    for v in views {
        conn.execute_batch(&format!("DROP VIEW temp.\"{v}\""))?;
    }
    for n in names {
        conn.execute_batch(&format!("DETACH DATABASE \"{n}\""))?;
    }
    *attached = attach_all(conn, dir)?;
    Ok(true)
}

fn attach_all(conn: &Connection, dir: &Path) -> rusqlite::Result<Attached> {
    // Read before the views are built: a widen racing this build bumps the
    // generation after, so the next refresh rebuilds.
    let generation = schema_generation();
    // Until the views are built, which reads every file's schema.
    let _opening = layout::opening();
    let order = layout::all_files(dir);
    let meta = layout::meta_path(dir);
    let uri = |p: &Path| format!("file:{}?mode=ro", p.display().to_string().replace('?', "%3f").replace('#', "%23"));
    conn.execute("ATTACH DATABASE ?1 AS m", [uri(&meta)])?;
    let mut attached = vec![meta];
    // The day files' aliases, in the order a view reads them.
    let mut aliases: Vec<(Tier, String)> = Vec::new();
    // A day file deleted (retention, the disk budget) after it was listed
    // fails to attach: it is skipped, as if listed a moment later.
    let attach = |alias: &str, p: &Path| match conn.execute(&format!("ATTACH DATABASE ?1 AS {alias}"), [uri(p)]) {
        Ok(_) => Ok(true),
        Err(_) if !p.exists() => Ok(false),
        Err(e) => Err(e),
    };
    for tier in READ_ORDER {
        for (i, d) in layout::days(dir, tier).iter().enumerate() {
            let p = layout::day_path(dir, tier, d);
            let alias = format!("{}{i}", alias_letter(tier));
            if attach(&alias, &p)? {
                aliases.push((tier, alias));
                attached.push(p);
            }
        }
    }
    // As `wanted` lists them, for `refresh` to compare.
    attached.sort_by_key(|p| order.iter().position(|o| o == p));
    // mmap per attached file, as the single-file reader does (pool.rs). Each
    // attached file has its own page cache, so the budget is split over
    // them: 4 MB apiece was 62 MB per pooled reader on a 30-day tenant
    // (docs/PERF.md, "Bounded memory").
    let kib = (CACHE_KIB / (1 + aliases.len()) as i64).max(MIN_FILE_CACHE_KIB);
    for a in std::iter::once("m").chain(aliases.iter().map(|(_, a)| a.as_str())) {
        conn.execute_batch(&format!("PRAGMA \"{a}\".mmap_size = 17179869184; PRAGMA \"{a}\".cache_size = -{kib};"))?;
    }
    let sources = |table: &str| -> Vec<&String> {
        if Tier::of(table) == Tier::Meta { vec![] } else { aliases.iter().filter(|(t, _)| t.holds(table)).map(|(_, a)| a).collect() }
    };
    for table in tables() {
        let sources = sources(table);
        let sql = if Tier::of(table) == Tier::Meta || sources.is_empty() {
            // No day file yet: the (empty) table in meta keeps the columns.
            format!("CREATE TEMP VIEW \"{table}\" AS SELECT * FROM m.\"{table}\"")
        } else {
            let parts: Vec<String> = sources.iter().map(|a| format!("SELECT * FROM {a}.\"{table}\"")).collect();
            format!("CREATE TEMP VIEW \"{table}\" AS {}", parts.join(" UNION ALL "))
        };
        conn.execute_batch(&sql)?;
    }
    // A hinted view per hint the dashboard uses: the same union with the
    // hint on every branch, so the per-day plan is the one the hint picks
    // in a single file (see `rewrite_index_hints`).
    for (table, hint) in HINTED {
        let sources = sources(table);
        let h = hint.map_or("NOT INDEXED".to_string(), |i| format!("INDEXED BY {i}"));
        // An index this server adds (schema::ADDED_INDEXES) is missing from
        // files made before it and not yet migrated: their branch goes
        // without the hint (INDEXED BY a missing index is an error) and
        // reads the same rows through its own plan.
        let added = hint.is_some_and(|i| crate::schema::ADDED_INDEXES.iter().any(|(n, _)| *n == i));
        let branch = |a: &str| -> rusqlite::Result<String> {
            if !added || crate::schema::has_index(conn, a, hint.unwrap_or_default())? {
                return Ok(format!("SELECT * FROM {a}.\"{table}\" {h}"));
            }
            let instead = crate::schema::hint_without(conn, a, hint.unwrap_or_default())?;
            Ok(format!("SELECT * FROM {a}.\"{table}\"{}", instead.map_or(String::new(), |i| format!(" INDEXED BY {i}"))))
        };
        let parts: Vec<String> = if sources.is_empty() { vec![branch("m")?] } else { sources.iter().map(|a| branch(a)).collect::<rusqlite::Result<_>>()? };
        conn.execute_batch(&format!("CREATE TEMP VIEW \"{}\" AS {}", hinted_view(table, *hint), parts.join(" UNION ALL ")))?;
    }
    let fts_sources = sources("logs");
    let fts = if fts_sources.is_empty() {
        "SELECT rowid AS rowid, \"logs_fts\" AS \"logs_fts\", message FROM m.\"logs_fts\"".to_string()
    } else {
        fts_sources
            .iter()
            .map(|a| format!("SELECT rowid AS rowid, \"logs_fts\" AS \"logs_fts\", message FROM {a}.\"logs_fts\""))
            .collect::<Vec<_>>()
            .join(" UNION ALL ")
    };
    conn.execute_batch(&format!("CREATE TEMP VIEW \"logs_fts\" AS {fts}"))?;
    Ok((attached, generation))
}

/// The order a view reads its files in.
const READ_ORDER: [Tier; 3] = [Tier::Logs, Tier::Detail, Tier::Core];

/// The first letter of an attached file's alias (`c3`, `d0`, `l1`).
fn alias_letter(tier: Tier) -> char {
    match tier {
        Tier::Meta => 'm',
        Tier::Core => 'c',
        Tier::Detail => 'd',
        Tier::Logs => 'l',
    }
}

/// Every gem table a page can read (meta and day tables alike).
fn tables() -> Vec<&'static str> {
    let mut t: Vec<&'static str> = layout::META_TABLES.to_vec();
    t.extend(layout::day_tables());
    t
}

/// A union reader's main database is in memory (no file name).
pub fn is_union(conn: &Connection) -> bool {
    conn.path().is_none_or(str::is_empty)
}

/// One attached day file a table's rows can be in: its schema alias (`c3`,
/// `d0`, `l1`) and its day (`YYYY-MM-DD`, from the file name; the first of
/// the week for a log file).
#[derive(Debug, Clone, PartialEq)]
pub struct Branch {
    pub alias: String,
    pub day: String,
    pub tier: Tier,
}

impl Branch {
    /// The last day the file covers.
    pub fn last_day(&self) -> String {
        self.tier.last_day(&self.day)
    }

    /// Does the file cover a day of [from_day, to_day]?
    fn touches(&self, from_day: &str, to_day: &str) -> bool {
        self.day.as_str() <= to_day && self.last_day().as_str() >= from_day
    }
}

/// The attached day files `table` reads from, as its view unions them
/// (READ_ORDER; core files hold the exemplars of detail tables). Empty for a meta
/// table, or before any day file exists.
pub fn branches(conn: &Connection, table: &str) -> rusqlite::Result<Vec<Branch>> {
    let tier = Tier::of(table);
    if tier == Tier::Meta {
        return Ok(vec![]);
    }
    let mut files: Vec<Branch> = conn
        .prepare_cached("SELECT name, file FROM pragma_database_list")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(|r| {
            let (alias, file) = match r {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let t = READ_ORDER.into_iter().find(|t| alias.starts_with(alias_letter(*t)))?;
            if !alias[1..].bytes().all(|b| b.is_ascii_digit()) || !t.holds(table) {
                return None;
            }
            let day = Path::new(&file).file_stem()?.to_str()?.to_string();
            Some(Ok(Branch { alias, day, tier: t }))
        })
        .collect::<rusqlite::Result<_>>()?;
    files.sort_by_key(|b| (READ_ORDER.iter().position(|t| *t == b.tier), b.alias[1..].parse::<usize>().unwrap_or(0)));
    Ok(files)
}

/// The branches whose day can hold a row with occurred_at in [lo, hi] (epoch
/// micros). The writer puts every row in the file of its own occurred_at's
/// day (writer.rs `route`, `day_of`; split and exemplars keep it), so a file
/// of another day has none: a 7-day read paged in every file of the 30 days
/// kept. Only for tables whose day column is occurred_at
/// (layout::day_column). When no file's day is in the window, the newest
/// file stays as the one branch, so the statement keeps its shape (and
/// finds no row there either).
pub fn within(files: Vec<Branch>, table: &str, (lo, hi): (i64, i64)) -> Vec<Branch> {
    if layout::day_column(table) != "occurred_at" {
        return files;
    }
    let (from_day, to_day) = (crate::time::quoted_date_micros(lo)[..10].to_string(), crate::time::quoted_date_micros(hi)[..10].to_string());
    let newest = files.iter().max_by(|a, b| a.day.cmp(&b.day)).cloned();
    let kept: Vec<Branch> = files.into_iter().filter(|f| f.touches(&from_day, &to_day)).collect();
    if kept.is_empty() { newest.into_iter().collect() } else { kept }
}

/// `cond_sql` for one day file: `logs_fts` (filter_query's full-text term)
/// names that file's own index. A log's FTS entry is always in the file that
/// holds the log (ingest, exemplars and export index per file), so the
/// pairing returns the same rows, and the whole union of FTS indexes is not
/// re-run inside every file's branch.
pub fn pair_fts(cond_sql: &str, alias: &str) -> String {
    cond_sql.replace("FROM logs_fts WHERE", &format!("FROM {alias}.logs_fts WHERE"))
}

/// A statement over `table` as one branch per day file it reads,
/// `(b1) UNION ALL (b2) ...`: `branch(file, covered, cond)` writes each, with
/// `cond` the WHERE clause whose FTS term is paired to that file and
/// `covered` when [lo, hi] (epoch micros, the statement's own occurred_at
/// bounds) spans the file's whole day. `binds` repeat per branch. None when
/// there is no day file (the view, over meta's empty table, is as cheap).
///
/// Every file whose day [lo, hi] touches is read (`within`), so the rows are
/// the view's rows; what this buys is that a page's ORDER BY ... LIMIT and
/// GROUP BY run inside each file on its own indexes, instead of over the
/// union's rows. `covered` only picks a plan (an index hint). `cond_sql` must
/// bound occurred_at to [lo, hi].
pub fn per_file(
    conn: &Connection,
    table: &str,
    (lo, hi): (i64, i64),
    cond_sql: &str,
    binds: &[rusqlite::types::Value],
    branch: impl Fn(&Branch, bool, &str) -> String,
) -> rusqlite::Result<Option<(String, Vec<rusqlite::types::Value>)>> {
    let files = within(branches(conn, table)?, table, (lo, hi));
    if files.is_empty() {
        return Ok(None);
    }
    let (from_day, to_day) = (crate::time::quoted_date_micros(lo)[..10].to_string(), crate::time::quoted_date_micros(hi)[..10].to_string());
    let mut all = Vec::with_capacity(binds.len() * files.len());
    let parts: Vec<String> = files
        .iter()
        .map(|f| {
            all.extend_from_slice(binds);
            format!("SELECT * FROM ({})", branch(f, f.day > from_day && f.last_day() < to_day, &pair_fts(cond_sql, &f.alias)))
        })
        .collect();
    Ok(Some((parts.join(" UNION ALL "), all)))
}

/// `?i` -> `?{i + by}` for every numbered parameter (none sit in string
/// literals in the dashboard's SQL).
fn renumber(sql: &str, by: usize) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut rest = sql;
    while let Some(i) = rest.find('?') {
        out.push_str(&rest[..=i]);
        rest = &rest[i + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            out.push_str(&(rest[..digits].parse::<usize>().unwrap() + by).to_string());
            rest = &rest[digits..];
        }
    }
    out.push_str(rest);
    out
}

/// An aggregate over a day table's rows, computed per day file and combined:
/// `inner` is one file's statement with `{t}` where the table goes (each
/// branch reads `<file>."table" AS "table"`, so qualified column names
/// resolve), `outer` combines the branches, read as `{u}`. `binds` are the
/// inner statement's, numbered `?1`... and repeated per branch. `window`
/// (epoch micros) is the occurred_at range `inner` reads: only the files of
/// its days are read (`within`). None on a single file or before any day
/// file exists: run the plain statement.
///
/// Through the views, SQLite runs an aggregate over the union's rows (it
/// does not push GROUP BY or COUNT into the branches), materializing every
/// file's matching rows first: COUNT(*) over 7 days 4 -> 26 ms per-day.
pub fn aggregate(
    conn: &Connection,
    table: &str,
    window: (i64, i64),
    inner: &str,
    outer: &str,
    binds: &[rusqlite::types::Value],
) -> rusqlite::Result<Option<Vec<crate::dashboard::db::Rec>>> {
    aggregate_over(conn, table, window, None, inner, outer, binds)
}

/// The indexes `aggregate_hinted` names: `inside` in the files whose day
/// the window [lo, hi] (epoch micros) touches, `outside` (one that leads
/// with occurred_at, or with kind and occurred_at) in the others.
pub struct Hint<'a> {
    pub window: (i64, i64),
    pub inside: &'a str,
    pub outside: &'a str,
}

/// `aggregate` with `INDEXED BY` on every branch (`hint.window` is the
/// statement's occurred_at range). In the window's files a
/// covering index filtered on occurred_at beats the planner's occurred_at
/// range, which reads every row of the range from the table (people@7d
/// 111 -> 20 ms, the tenants' log counts 222 -> 49 ms). In the others the
/// range is empty, but without ANALYZE stats the planner can take an index
/// that does not lead with occurred_at and read it whole (the tenants' job
/// counts, 23 files: 569 -> 56 ms cold). A hint picks a plan; every file is
/// read either way. A file without an index this server adds
/// (schema::ADDED_INDEXES) reads without the hint, as its branch of the
/// hinted view does (attach_all).
pub fn aggregate_hinted(
    conn: &Connection,
    table: &str,
    hint: Hint<'_>,
    inner: &str,
    outer: &str,
    binds: &[rusqlite::types::Value],
) -> rusqlite::Result<Option<Vec<crate::dashboard::db::Rec>>> {
    aggregate_over(conn, table, hint.window, Some(hint), inner, outer, binds)
}

fn aggregate_over(
    conn: &Connection,
    table: &str,
    window: (i64, i64),
    hint: Option<Hint<'_>>,
    inner: &str,
    outer: &str,
    binds: &[rusqlite::types::Value],
) -> rusqlite::Result<Option<Vec<crate::dashboard::db::Rec>>> {
    if !is_union(conn) {
        return Ok(None);
    }
    let files = within(branches(conn, table)?, table, window);
    if files.is_empty() {
        return Ok(None);
    }
    let days =
        hint.as_ref().map(|h| (crate::time::quoted_date_micros(h.window.0)[..10].to_string(), crate::time::quoted_date_micros(h.window.1)[..10].to_string()));
    let n = binds.len();
    let parts: Vec<String> = files
        .iter()
        .enumerate()
        .map(|(k, f)| {
            let index = match (&hint, &days) {
                (Some(h), Some((from_day, to_day))) => Some(if f.touches(from_day, to_day) { h.inside } else { h.outside }),
                _ => None,
            };
            let added = |i: &str| crate::schema::ADDED_INDEXES.iter().any(|(a, _)| *a == i);
            let hinted = match index {
                Some(i) if !added(i) || crate::schema::has_index(conn, &f.alias, i)? => format!(" INDEXED BY {i}"),
                Some(i) => crate::schema::hint_without(conn, &f.alias, i)?.map_or(String::new(), |i| format!(" INDEXED BY {i}")),
                None => String::new(),
            };
            // ?i -> this branch's own slot, in one pass over the SQL.
            let sql = renumber(&inner.replace("{t}", &format!("{}.\"{table}\" AS \"{table}\"{hinted}", f.alias)), k * n);
            Ok(format!("SELECT * FROM ({sql})"))
        })
        .collect::<rusqlite::Result<_>>()?;
    let all: Vec<rusqlite::types::Value> = (0..files.len()).flat_map(|_| binds.iter().cloned()).collect();
    let sql = outer.replace("{u}", &format!("({})", parts.join(" UNION ALL ")));
    crate::dashboard::db::query_as_is(conn, &sql, rusqlite::params_from_iter(all.iter())).map(Some)
}

/// The index hints the dashboard's SQL carries (dashboard::filter_query,
/// tenant): (table, Some(index)) for `INDEXED BY index`, None for `NOT
/// INDEXED`. Each gets a hinted view in attach_all. cursor_page's
/// `idx_queries_slowest` is left out on purpose: it walks a whole file's
/// queries by duration to find a window, which pays in one big file but, in
/// every day file, costs more than each file's own occurred_at plan (queries@1h
/// 1.9 -> 9.9 ms with it). `idx_queries_explained` is the API's explained groups.
/// `idx_executions_people`, `idx_executions_kind_tenant_cursor` and
/// `index_executions_on_kind_and_occurred_at` are filter_query::seek's.
/// `idx_executions_requests` is the security reads' (schema::ADDED_INDEXES),
/// `idx_executions_sessions` and `idx_visits_sessions` a session journey's.
const HINTED: &[(&str, Option<&str>)] = &[
    ("executions", Some("index_executions_on_group_hash_and_occurred_at")),
    ("executions", Some("idx_executions_with_preview")),
    ("executions", Some("idx_executions_tenant_summary")),
    ("executions", None),
    ("queries", Some("idx_queries_explained")),
    ("executions", Some("idx_executions_people")),
    ("executions", Some("idx_executions_kind_tenant_cursor")),
    ("executions", Some("index_executions_on_kind_and_occurred_at")),
    ("executions", Some(crate::schema::REQUEST_INDEX)),
    ("executions", Some(crate::schema::NOTABLE_INDEX)),
    ("executions", Some(crate::schema::STATUS_INDEX)),
    ("exceptions", Some(crate::schema::BROWSER_INDEX)),
    ("executions", Some(crate::schema::SESSION_INDEX)),
    ("visits", Some(crate::schema::VISIT_SESSION_INDEX)),
];

fn hinted_view(table: &str, hint: Option<&str>) -> String {
    format!("{table}__{}", hint.unwrap_or("not_indexed"))
}

/// Turns `"t" [alias] INDEXED BY i` / `"t" [alias] NOT INDEXED` into the
/// hinted view `"t__i" AS alias` (alias defaults to "t", so qualified column
/// names still resolve). Views cannot take the hint themselves; stripping it
/// instead left SQLite free to pick another index in every day file, which
/// made the hinted pages 3-11x slower than on a single file (docs/PERF.md
/// #5). A hint with no hinted view is stripped.
pub fn rewrite_index_hints(sql: &str) -> std::borrow::Cow<'_, str> {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#""(\w+)"(\s+\w+)?\s+(?:INDEXED BY (\w+)|NOT INDEXED)"#).unwrap());
    if !sql.contains("INDEXED") {
        return sql.into();
    }
    // A hint on an attached file's own table (`c3.executions`, unquoted)
    // is meant for that file and kept: masked while the views' hints go.
    static FILE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\b([cdl]\d+\.\w+) INDEXED BY").unwrap());
    let masked = FILE.replace_all(sql, "$1 \u{1}BY");
    let rewritten = RE.replace_all(&masked, |c: &regex::Captures<'_>| {
        let table = &c[1];
        let hint = c.get(3).map(|m| m.as_str());
        let alias = c.get(2).map_or_else(|| format!("\"{table}\""), |a| a.as_str().trim().to_string());
        if HINTED.iter().any(|(t, h)| *t == table && *h == hint) {
            format!("\"{}\" AS {alias}", hinted_view(table, hint))
        } else {
            format!("\"{table}\"{}", c.get(2).map_or("", |a| a.as_str()))
        }
    });
    strip_index_hints(&rewritten).replace('\u{1}', "INDEXED ").into()
}

/// Removes `INDEXED BY <name>` and `NOT INDEXED`, which cannot name a view.
pub fn strip_index_hints(sql: &str) -> std::borrow::Cow<'_, str> {
    if !sql.contains("INDEXED") {
        return sql.into();
    }
    let mut out = String::with_capacity(sql.len());
    let mut rest = sql;
    while let Some(i) = rest.find("INDEXED") {
        let before = &rest[..i];
        let after = &rest[i + "INDEXED".len()..];
        if let Some(stripped) = before.strip_suffix("NOT ") {
            out.push_str(stripped.trim_end());
            rest = after;
        } else if let Some(name) = after.strip_prefix(" BY ") {
            out.push_str(before.trim_end());
            let end = name.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(name.len());
            rest = &name[end..];
        } else {
            out.push_str(before);
            out.push_str("INDEXED");
            rest = after;
        }
    }
    out.push_str(rest);
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::layout::{day_path, meta_path, open_or_create};

    #[test]
    fn within_keeps_the_window_days_only() {
        let b = |alias: &str, day: &str| Branch { alias: alias.into(), day: day.into(), tier: Tier::Core };
        let files = vec![b("c0", "2026-10-12"), b("c1", "2026-10-13"), b("c2", "2026-10-14"), b("c3", "2026-10-15")];
        let t = |s: &str| crate::time::parse_db_time(s).unwrap();
        let days = |f: Vec<Branch>| f.into_iter().map(|b| b.day).collect::<Vec<_>>();
        // Edges inclusive: a window ending at midnight reads that day's file.
        assert_eq!(days(within(files.clone(), "executions", (t("2026-10-13 23:00:00"), t("2026-10-14 00:00:00")))), ["2026-10-13", "2026-10-14"]);
        // Nothing in range: the newest file alone keeps the statement's shape.
        assert_eq!(days(within(files.clone(), "queries", (t("2026-09-01 00:00:00"), t("2026-09-02 00:00:00")))), ["2026-10-15"]);
        // Tables whose day column is not occurred_at are left alone.
        assert_eq!(within(files.clone(), "processes", (t("2026-10-13 00:00:00"), t("2026-10-13 01:00:00"))).len(), 4);
    }

    #[test]
    fn renumbers_parameters_once() {
        assert_eq!(renumber("a = ?1 AND b BETWEEN ?2 AND ?3 OR c = ?12", 3), "a = ?4 AND b BETWEEN ?5 AND ?6 OR c = ?15");
    }

    #[test]
    fn strips_hints() {
        assert_eq!(strip_index_hints("FROM \"queries\" INDEXED BY idx_queries_slowest WHERE x"), "FROM \"queries\" WHERE x");
        assert_eq!(strip_index_hints("FROM \"executions\" NOT INDEXED WHERE"), "FROM \"executions\" WHERE");
        assert_eq!(strip_index_hints("e2 INDEXED BY index_a_b\n WHERE"), "e2\n WHERE");
    }

    #[test]
    fn rewrites_hints_to_hinted_views() {
        assert_eq!(rewrite_index_hints("FROM \"queries\" INDEXED BY idx_queries_slowest WHERE x"), "FROM \"queries\" WHERE x");
        assert_eq!(rewrite_index_hints("FROM \"executions\" NOT INDEXED WHERE"), "FROM \"executions__not_indexed\" AS \"executions\" WHERE");
        assert_eq!(
            rewrite_index_hints("FROM \"executions\" e2 INDEXED BY index_executions_on_group_hash_and_occurred_at\n WHERE"),
            "FROM \"executions__index_executions_on_group_hash_and_occurred_at\" AS e2\n WHERE"
        );
    }

    #[test]
    fn unions_days_and_sees_new_files() {
        let dir = std::env::temp_dir().join(format!("rw-reader-{}", crate::control::base58(8)));
        open_or_create(&meta_path(&dir)).unwrap();
        for (day, id) in [("2026-10-13", 1), ("2026-10-14", 2)] {
            let c = open_or_create(&day_path(&dir, Tier::Core, day)).unwrap();
            c.execute(
                "INSERT INTO executions (id, execution_id, kind, name, occurred_at, duration) VALUES (?, ?, 'request', 'GET /', ?, 1.0)",
                rusqlite::params![id, format!("e{id}"), format!("{day} 12:00:00")],
            )
            .unwrap();
            let d = open_or_create(&day_path(&dir, Tier::Detail, day)).unwrap();
            d.execute(
                "INSERT INTO logs (id, level, message, occurred_at) VALUES (?, 'info', ?, ?)",
                rusqlite::params![id, format!("hello {day}"), format!("{day} 12:00:00")],
            )
            .unwrap();
            d.execute("INSERT INTO logs_fts (rowid, message) SELECT id, message FROM logs", []).unwrap();
        }
        let (conn, mut attached) = open(&dir).unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM executions WHERE occurred_at >= '2026-10-13'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
        let ids: Vec<i64> = conn
            .prepare("SELECT logs.id FROM logs WHERE logs.id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH '\"hello\"*') ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(ids, vec![1, 2]);
        // Other tests running meanwhile may change a schema of their own.
        let generation = attached.1;
        assert!(!refresh(&conn, &dir, &mut attached).unwrap() || attached.1 != generation);
        open_or_create(&day_path(&dir, Tier::Core, "2026-10-15")).unwrap();
        assert!(refresh(&conn, &dir, &mut attached).unwrap());
        assert_eq!(attached.0.len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Logs are read from their weekly files, from the detail files they
    /// were in before those and from the exemplars in core; a window reads
    /// only the files that can hold its days.
    #[test]
    fn logs_are_read_from_every_file_that_can_hold_them() {
        let dir = std::env::temp_dir().join(format!("rw-reader-logs-{}", crate::control::base58(8)));
        open_or_create(&meta_path(&dir)).unwrap();
        for (id, tier, file, at) in [
            (1, Tier::Core, "2026-10-01", "2026-10-01 10:00:00"),
            (2, Tier::Detail, "2026-10-10", "2026-10-10 10:00:00"),
            (3, Tier::Logs, "2026-10-05", "2026-10-11 10:00:00"),
            (4, Tier::Logs, "2026-10-12", "2026-10-14 10:00:00"),
        ] {
            let c = open_or_create(&day_path(&dir, tier, file)).unwrap();
            c.execute("INSERT INTO logs (id, level, message, occurred_at) VALUES (?, 'info', 'hello', ?)", rusqlite::params![id, at]).unwrap();
            c.execute("INSERT INTO logs_fts (rowid, message) SELECT id, message FROM logs", []).unwrap();
        }
        let (conn, mut attached) = open(&dir).unwrap();
        assert_eq!(attached.0, wanted(&dir));
        let generation = attached.1;
        assert!(!refresh(&conn, &dir, &mut attached).unwrap() || attached.1 != generation);
        let ids = |sql: &str| -> Vec<i64> { conn.prepare(sql).unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect() };
        assert_eq!(ids("SELECT id FROM logs ORDER BY id"), vec![1, 2, 3, 4]);
        assert_eq!(ids("SELECT id FROM logs WHERE id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH 'hello') ORDER BY id"), vec![1, 2, 3, 4]);
        // Sunday 10-11 is in the file named after Monday 10-05.
        let at = |s: &str| crate::time::parse_db_time(s).unwrap();
        let day = (at("2026-10-11 00:00:00"), at("2026-10-11 23:59:59"));
        let files: Vec<String> = within(branches(&conn, "logs").unwrap(), "logs", day).into_iter().map(|b| b.day).collect();
        assert_eq!(files, vec!["2026-10-05"]);
        assert!(branches(&conn, "queries").unwrap().iter().all(|b| b.tier != Tier::Logs));
        assert!(branches(&conn, "executions").unwrap().iter().all(|b| b.tier == Tier::Core));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A day file the disk budget deletes between the directory listing and
    /// its ATTACH is skipped, not an error: the worker re-attached on every
    /// batch's follow-up, and failed while a burst was being trimmed.
    #[test]
    fn a_day_deleted_after_listing_is_skipped() {
        let dir = std::env::temp_dir().join(format!("rw-reader-gone-{}", crate::control::base58(8)));
        open_or_create(&meta_path(&dir)).unwrap();
        for day in ["2026-10-13", "2026-10-14"] {
            open_or_create(&day_path(&dir, Tier::Core, day)).unwrap();
        }
        // Listed, then gone: a name with no file behind it.
        std::fs::remove_file(day_path(&dir, Tier::Core, "2026-10-13")).unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), day_path(&dir, Tier::Core, "2026-10-13")).unwrap();
        let (conn, attached) = open(&dir).unwrap();
        assert_eq!(attached.0, vec![meta_path(&dir), day_path(&dir, Tier::Core, "2026-10-14")]);
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM executions", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
