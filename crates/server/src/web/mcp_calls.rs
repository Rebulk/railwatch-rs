//! What the MCP tools cost their callers: one line per tool call in
//! `<data_dir>/mcp-calls/<yyyy-mm>.jsonl`, and `railwatch mcp-calls`, which
//! sums them up. It answers which tools are slow, stopped, refused or cut
//! short in real use, across restarts and upgrades (a container's log goes
//! with the container).
//!
//! A line holds the tool, its argument *names*, the window, the time, the
//! size and what came of it. Never an argument's value: a query names people,
//! paths and tenants.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Map, Value, json};

/// Monthly files kept, the current one included.
const KEEP_FILES: usize = 4;
const WINDOWS: &[&str] = &["1h", "6h", "24h", "7d", "30d"];

static DIR: OnceLock<PathBuf> = OnceLock::new();

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("mcp-calls")
}

/// Records this process's calls under `data_dir` from now on (serve).
pub fn record_to(data_dir: &Path) {
    let dir = dir(data_dir);
    match std::fs::create_dir_all(&dir) {
        Ok(()) => _ = DIR.set(dir),
        Err(e) => tracing::warn!(error = %e, "MCP calls are not recorded"),
    }
}

pub(super) struct Call<'a> {
    pub tool: &'a str,
    pub args: &'a Map<String, Value>,
    /// ok, cut (over the result cap), refused (the arguments), timeout or error.
    pub outcome: &'static str,
    pub took: Duration,
    pub bytes: usize,
}

/// Best effort: a call never fails because it could not be recorded.
pub(super) fn record(call: &Call<'_>, now_micros: i64) {
    if let Some(dir) = DIR.get()
        && let Err(e) = append(dir, call, now_micros)
    {
        tracing::warn!(error = %e, "could not record an MCP call");
    }
}

fn append(dir: &Path, call: &Call<'_>, now_micros: i64) -> std::io::Result<()> {
    let at = crate::time::iso8601(now_micros.div_euclid(1_000_000));
    // Only names the tool has: an unknown one is the caller's own text.
    let known = super::definitions().tools.iter().find(|t| t["name"] == call.tool);
    let args: Vec<&String> = call.args.keys().filter(|k| known.is_some_and(|t| t["inputSchema"]["properties"].get(k.as_str()).is_some())).collect();
    let window = call.args.get("window").and_then(Value::as_str).filter(|w| WINDOWS.contains(w));
    let mut line = json!({"at": at, "tool": call.tool, "args": args, "window": window, "outcome": call.outcome,
        "ms": call.took.as_millis() as u64, "bytes": call.bytes})
    .to_string();
    line.push('\n');
    let file = dir.join(format!("{}.jsonl", &at[..7]));
    let new = !file.exists();
    // One write of one short line to a file opened for append: calls on
    // other threads cannot land inside it.
    std::fs::OpenOptions::new().create(true).append(true).open(&file)?.write_all(line.as_bytes())?;
    if new {
        for old in files(dir)?.iter().rev().skip(KEEP_FILES) {
            std::fs::remove_file(old)?;
        }
    }
    Ok(())
}

/// The monthly files, oldest first.
fn files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    out.sort();
    Ok(out)
}

#[derive(Default)]
struct Tally {
    ms: Vec<u64>,
    bytes: Vec<u64>,
    outcomes: BTreeMap<String, usize>,
}

/// `railwatch mcp-calls`: the last `days`, a row per tool and window, the
/// most time spent first.
pub fn report(data_dir: &Path, days: i64, now_micros: i64) -> std::io::Result<String> {
    let since = crate::time::iso8601(now_micros.div_euclid(1_000_000) - days * 86_400);
    let mut tallies: BTreeMap<(String, String), Tally> = BTreeMap::new();
    let files = match files(&dir(data_dir)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        f => f?,
    };
    for file in files.iter().filter(|f| f.file_stem().and_then(|s| s.to_str()).is_some_and(|month| month >= &since[..7])) {
        for line in std::fs::read_to_string(file)?.lines() {
            // A line cut by a full disk or a power loss is skipped.
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            if v["at"].as_str().is_none_or(|at| at < since.as_str()) {
                continue;
            }
            let t = tallies.entry((v["tool"].as_str().unwrap_or("?").into(), v["window"].as_str().unwrap_or("-").into())).or_default();
            t.ms.push(v["ms"].as_u64().unwrap_or(0));
            t.bytes.push(v["bytes"].as_u64().unwrap_or(0));
            *t.outcomes.entry(v["outcome"].as_str().unwrap_or("?").into()).or_default() += 1;
        }
    }
    let mut rows: Vec<_> = tallies.into_iter().collect();
    rows.sort_by_key(|(_, t)| std::cmp::Reverse(t.ms.iter().sum::<u64>()));
    let at = |v: &[u64], p: usize| v[(v.len() * p / 100).min(v.len() - 1)];
    let calls: usize = rows.iter().map(|(_, t)| t.ms.len()).sum();
    let mut out = format!("{calls} MCP tool calls in the last {days} days\n");
    if calls == 0 {
        return Ok(out);
    }
    out.push_str(&format!(
        "{:<24} {:>6} {:>6} {:>8} {:>8} {:>8} {:>8} {:>8}  not ok\n",
        "tool", "window", "calls", "p50 ms", "p95 ms", "max ms", "p50 KB", "p95 KB"
    ));
    for ((tool, window), mut t) in rows {
        t.ms.sort_unstable();
        t.bytes.sort_unstable();
        let bad: Vec<String> = t.outcomes.iter().filter(|(o, _)| *o != "ok").map(|(o, n)| format!("{o} {n}")).collect();
        let kb = |p| at(&t.bytes, p) as f64 / 1024.0;
        out.push_str(&format!(
            "{tool:<24} {window:>6} {:>6} {:>8} {:>8} {:>8} {:>8.1} {:>8.1}  {}\n",
            t.ms.len(),
            at(&t.ms, 50),
            at(&t.ms, 95),
            at(&t.ms, 100),
            kb(50),
            kb(95),
            bad.join(", ")
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_000_000 * SECOND;
    const SECOND: i64 = 1_000_000;
    const DAY: i64 = 86_400 * SECOND;

    fn call(dir: &Path, tool: &str, args: Value, outcome: &'static str, ms: u64, at: i64) {
        let call = Call { tool, args: args.as_object().unwrap(), outcome, took: Duration::from_millis(ms), bytes: 2048 };
        append(dir, &call, at).unwrap();
    }

    #[test]
    fn calls_are_summed_up_without_what_was_asked() {
        let data = std::env::temp_dir().join(format!("rw-mcp-calls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        assert_eq!(report(&data, 7, NOW).unwrap(), "0 MCP tool calls in the last 7 days\n");
        let d = dir(&data);
        std::fs::create_dir_all(&d).unwrap();
        for ms in [10, 20, 9_000] {
            call(&d, "query_requests", json!({"q": "user:ada@example.com", "window": "7d", "ada@example.com": 1}), "ok", ms, NOW);
        }
        call(&d, "query_requests", json!({"window": "ada@example.com"}), "refused", 1, NOW);
        call(&d, "list_issues", json!({}), "ok", 5, NOW - 8 * DAY);
        let text: String = files(&d).unwrap().iter().map(|f| std::fs::read_to_string(f).unwrap()).collect();
        assert!(!text.contains("ada"), "{text}");
        assert!(text.contains(r#""args":["q","window"]"#), "{text}");
        let r = report(&data, 7, NOW).unwrap();
        assert!(r.starts_with("4 MCP tool calls"), "{r}");
        let rows: Vec<Vec<&str>> = r.lines().skip(2).map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(rows[0], ["query_requests", "7d", "3", "20", "9000", "9000", "2.0", "2.0"]);
        assert_eq!(rows[1], ["query_requests", "-", "1", "1", "1", "1", "2.0", "2.0", "refused", "1"]);
        assert!(report(&data, 9, NOW).unwrap().contains("list_issues"));
        // Old months go when a new one starts.
        for m in 1..=6 {
            call(&d, "list_issues", json!({}), "ok", 5, NOW + m * 31 * DAY);
        }
        assert_eq!(files(&d).unwrap().len(), KEEP_FILES);
        std::fs::remove_dir_all(&data).unwrap();
    }

    /// Through a real call, as the server makes it: the file is named after
    /// the month and the report finds the call in its window.
    #[test]
    fn a_tool_call_is_recorded_in_its_month() {
        use super::super::tests::{NOW, seeded};
        let f = seeded("calls");
        record_to(&f.dir);
        f.tool("list_applications", json!({}));
        let names: Vec<String> = files(&dir(&f.dir)).unwrap().iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["2026-10.jsonl"]);
        assert!(report(&f.dir, 1, NOW).unwrap().contains("list_applications"));
        assert!(report(&f.dir, 1, NOW + 2 * DAY).unwrap().starts_with("0 MCP tool calls"));
    }
}
