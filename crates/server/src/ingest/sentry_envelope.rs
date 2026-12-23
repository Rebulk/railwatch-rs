//! Sentry Envelope wire parser and v1 `exception` record mapper.
//!
//! Decodes `POST /api/{project_id}/envelope/` payloads (optionally gzipped) into
//! Railwatch's native v1 `exception` records so issues, grouping, alerts,
//! dashboard views and MCP tools work unchanged without any schema changes.

use serde_json::{Map as JsonMap, Value as JsonValue};
use sha2::{Digest, Sha256};

use crate::ingest::bounded_gzip::{self, GzipError};
use crate::ingest::payload::{MAX_BYTES, MAX_RECORDS};
use crate::rhash;
use crate::rjson::{self, Value};

/// Maximum depth of nested exception `cause` objects (stays well below
/// `rjson`'s 100-level nesting limit).
const MAX_CAUSE_DEPTH: usize = 10;
/// Maximum stack frames kept per exception record.
const MAX_FRAMES: usize = 256;
const MAX_LINES_PER_SIDE: usize = 10;
const MAX_CONTEXT_LINES: usize = 1024; // surrounding source lines across the entire envelope
/// Maximum breadcrumbs included in the serialized `context` JSON string.
const MAX_BREADCRUMBS: usize = 50;
/// Target ceiling for the serialized `context` string (column limit is 65,536).
const CONTEXT_SOFT_LIMIT: usize = 60 * 1024;
/// Maximum number of parts in an expanded fingerprint.
const MAX_FINGERPRINT_PARTS: usize = 64;
/// Maximum cumulative byte length across all parts in an expanded fingerprint.
const MAX_FINGERPRINT_BYTES: usize = 16 * 1024;
/// Maximum length of an extracted `User-Agent` header stored under
/// `context.browser.user_agent` (stripped for readers without `security` scope).
const MAX_USER_AGENT_BYTES: usize = 512;
/// Safe, non-credential, non-client-identifying request headers kept in
/// `context.request.headers`.
const SAFE_REQUEST_HEADERS: [&str; 5] = ["accept", "content-type", "host", "origin", "x-request-id"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    Malformed(String),
    TooLarge(String),
}

impl EnvelopeError {
    pub fn message(&self) -> &str {
        match self {
            EnvelopeError::Malformed(m) | EnvelopeError::TooLarge(m) => m,
        }
    }
}

/// The parsed result of a single Sentry envelope request.
#[derive(Debug)]
pub struct ParsedEnvelope {
    pub event_id: Option<String>,
    pub sdk: Option<String>,
    pub records: Vec<Value>,
    pub skipped_items: usize,
}

#[derive(Default)]
struct EnvelopeHeader {
    event_id: Option<String>,
    sent_at: Option<f64>,
    sdk: Option<String>,
    trace_id: Option<String>,
}

struct MappedFrame {
    file: Option<String>,
    line: Option<i64>,
    function: Option<String>,
    in_app: bool,
    value: Value,
}

/// Parses a Sentry envelope (optionally gzip-compressed) into Railwatch v1
/// `exception` records.
pub fn parse_bytes(raw: &[u8], gzip: bool, received_at_secs: f64) -> Result<ParsedEnvelope, EnvelopeError> {
    if raw.is_empty() {
        return Err(EnvelopeError::Malformed("empty envelope".into()));
    }
    let owned;
    let body: &[u8] = if gzip {
        owned = bounded_gzip::inflate(raw, MAX_BYTES).map_err(|e| match e {
            GzipError::TooLarge(m) => EnvelopeError::TooLarge(m),
            GzipError::Malformed(m) | GzipError::SizeMismatch(m) => EnvelopeError::Malformed(format!("bad gzip: {m}")),
        })?;
        &owned
    } else {
        if raw.len() > MAX_BYTES {
            return Err(EnvelopeError::TooLarge("payload too large".into()));
        }
        raw
    };

    if body.iter().all(u8::is_ascii_whitespace) {
        return Err(EnvelopeError::Malformed("empty envelope".into()));
    }

    // Line 1: envelope header JSON object.
    let (header_line, mut pos) = next_line(body, 0);
    let header_val: JsonValue = serde_json::from_slice(header_line).map_err(|e| EnvelopeError::Malformed(format!("bad envelope header: {e}")))?;
    let Some(header_obj) = header_val.as_object() else {
        return Err(EnvelopeError::Malformed("envelope header must be a JSON object".into()));
    };
    let header = parse_envelope_header(header_obj)?;
    let mut response_event_id: Option<String> = None;

    let mut records = Vec::new();
    let mut skipped_items = 0usize;
    let mut remaining_lines = MAX_CONTEXT_LINES;
    let mut item_count = 0usize;

    while pos < body.len() {
        // Skip blank lines between items or trailing newlines.
        while pos < body.len() && matches!(body[pos], b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= body.len() {
            break;
        }
        if item_count >= MAX_RECORDS {
            return Err(EnvelopeError::Malformed("too many envelope items".into()));
        }
        item_count += 1;

        let (item_hdr_line, after_hdr) = next_line(body, pos);
        if item_hdr_line.iter().all(u8::is_ascii_whitespace) {
            pos = after_hdr;
            continue;
        }
        let item_hdr_val: JsonValue = serde_json::from_slice(item_hdr_line).map_err(|e| EnvelopeError::Malformed(format!("bad item header: {e}")))?;
        let Some(item_hdr) = item_hdr_val.as_object() else {
            return Err(EnvelopeError::Malformed("item header must be a JSON object".into()));
        };
        let Some(item_type) = item_hdr.get("type").and_then(JsonValue::as_str) else {
            return Err(EnvelopeError::Malformed("item header missing type".into()));
        };

        let payload: &[u8] = match item_hdr.get("length") {
            Some(v) if !v.is_null() => {
                let Some(len_u64) = v.as_u64() else {
                    return Err(EnvelopeError::Malformed("invalid item length".into()));
                };
                let len = usize::try_from(len_u64).map_err(|_| EnvelopeError::Malformed("invalid item length".into()))?;
                let end = after_hdr.checked_add(len).filter(|&e| e <= body.len()).ok_or_else(|| EnvelopeError::Malformed("truncated item payload".into()))?;
                let slice = &body[after_hdr..end];
                pos = consume_optional_newline(body, end);
                slice
            }
            _ => {
                let (line, next) = next_line(body, after_hdr);
                pos = next;
                line
            }
        };

        if item_type == "event" {
            let event_val: JsonValue = serde_json::from_slice(payload).map_err(|e| EnvelopeError::Malformed(format!("bad event payload: {e}")))?;
            let Some(event_obj) = event_val.as_object() else {
                return Err(EnvelopeError::Malformed("event payload must be a JSON object".into()));
            };
            let payload_event_id = parse_event_id(event_obj, "invalid event_id")?;
            if let (Some(h), Some(p)) = (header.event_id.as_deref(), payload_event_id.as_deref())
                && h != p
            {
                return Err(EnvelopeError::Malformed("envelope header event_id does not match event payload event_id".into()));
            }
            let resolved_event_id = payload_event_id.or_else(|| header.event_id.clone()).unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
            let record = map_event(event_obj, &header, &resolved_event_id, received_at_secs, &mut remaining_lines)?;
            if response_event_id.is_none() {
                response_event_id = Some(resolved_event_id);
            }
            records.push(record);
        } else {
            skipped_items += 1;
        }
    }

    Ok(ParsedEnvelope { event_id: response_event_id, sdk: header.sdk, records, skipped_items })
}

fn next_line(body: &[u8], start: usize) -> (&[u8], usize) {
    match body[start..].iter().position(|&b| b == b'\n') {
        Some(rel) => {
            let end = start + rel;
            let line = strip_cr(&body[start..end]);
            (line, end + 1)
        }
        None => (strip_cr(&body[start..]), body.len()),
    }
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn consume_optional_newline(body: &[u8], pos: usize) -> usize {
    if body.get(pos) == Some(&b'\r') && body.get(pos + 1) == Some(&b'\n') {
        pos + 2
    } else if body.get(pos) == Some(&b'\n') {
        pos + 1
    } else {
        pos
    }
}

/// Parse an optional `event_id` field, distinguishing absent/`null` from a
/// supplied invalid type or blank/non-identifier value.
fn parse_event_id(obj: &JsonMap<String, JsonValue>, err_msg: &str) -> Result<Option<String>, EnvelopeError> {
    match obj.get("event_id") {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) if is_valid_identifier(s) => Ok(Some(s.clone())),
        _ => Err(EnvelopeError::Malformed(err_msg.into())),
    }
}

fn parse_envelope_header(obj: &JsonMap<String, JsonValue>) -> Result<EnvelopeHeader, EnvelopeError> {
    let event_id = parse_event_id(obj, "invalid envelope header event_id")?;
    let sent_at = obj.get("sent_at").and_then(parse_timestamp);
    let sdk = obj.get("sdk").and_then(format_sdk);
    let trace_id = obj.get("trace").and_then(|t| t.get("trace_id")?.as_str()).filter(|s| is_valid_identifier(s)).map(str::to_owned);
    Ok(EnvelopeHeader { event_id, sent_at, sdk, trace_id })
}

fn format_sdk(sdk: &JsonValue) -> Option<String> {
    let obj = sdk.as_object()?;
    let name = non_blank_str(obj.get("name"))?;
    let combined = match non_blank_str(obj.get("version")) {
        Some(ver) => format!("{name}/{ver}"),
        None => name,
    };
    Some(truncate_chars(&combined, 128))
}

fn map_event(
    event: &JsonMap<String, JsonValue>,
    header: &EnvelopeHeader,
    event_id: &str,
    received_at_secs: f64,
    remaining_lines: &mut usize,
) -> Result<Value, EnvelopeError> {
    let timestamp = event.get("timestamp").and_then(parse_timestamp).or(header.sent_at).unwrap_or(received_at_secs);
    let deploy = non_blank_str(event.get("release"));
    let server = non_blank_str(event.get("server_name"));
    let tags = normalize_tags(event.get("tags"));
    let tenant = tag_str(&tags, "org").or_else(|| tag_str(&tags, "tenant"));
    let user = extract_user_ref(event.get("user"));

    let execution_id = Some(event_id.to_string());
    let trace_id = event
        .get("contexts")
        .and_then(|c| c.get("trace"))
        .and_then(|t| t.get("trace_id")?.as_str())
        .filter(|s| is_valid_identifier(s))
        .map(str::to_owned)
        .or_else(|| header.trace_id.clone())
        .or_else(|| tag_str(&tags, "trace_id").filter(|s| is_valid_identifier(s)));
    let execution_preview = non_blank_str(event.get("transaction")).or_else(|| non_blank_str(event.get("culprit")));

    let exceptions = extract_exception_values(event);
    let (class, message, handled, cause, raw_frames) = if let Some(outermost) = exceptions.last().copied() {
        let class = non_blank_str(outermost.get("type")).unwrap_or_else(|| "Error".into());
        let message = non_blank_str(outermost.get("value")).or_else(|| extract_event_message(event)).unwrap_or_default();
        let handled = outermost.get("mechanism").and_then(|m| m.get("handled")).and_then(JsonValue::as_bool).unwrap_or(false);
        let cause = build_cause_chain(&exceptions[..exceptions.len() - 1]);
        let frames = outermost.get("stacktrace").and_then(|s| s.get("frames")).and_then(JsonValue::as_array).or_else(|| event_stacktrace_frames(event));
        (class, message, handled, cause, frames)
    } else {
        let class = "Message".to_string();
        let message = extract_event_message(event).unwrap_or_default();
        let frames = event_stacktrace_frames(event);
        (class, message, true, Value::Nil, frames)
    };

    let severity = normalize_severity(event.get("level").and_then(JsonValue::as_str));
    let mapped_frames = map_frames(raw_frames, remaining_lines);

    // Culprit location: first in-app frame with a file, else first frame with a file, else event.culprit.
    let culprit_frame = mapped_frames.iter().find(|f| f.in_app && f.file.is_some()).or_else(|| mapped_frames.iter().find(|f| f.file.is_some()));
    let (file, line, culprit_function) = match culprit_frame {
        Some(f) => (f.file.clone(), f.line, f.function.clone()),
        None => (non_blank_str(event.get("culprit")), None, None),
    };

    let (fingerprint, fingerprint_source) = build_fingerprint(event, &class, &message, file.as_deref(), line, culprit_function.as_deref())?;
    let group = group_hash(&fingerprint);
    let context = build_context_json(event, &tags, Some(event_id));

    let frames_value = Value::Array(mapped_frames.into_iter().map(|f| f.value).collect());
    let fp_value = Value::Array(fingerprint.into_iter().map(Value::from).collect());

    Ok(rhash! {
        "v" => 1i64,
        "t" => "exception",
        "timestamp" => timestamp,
        "deploy" => deploy,
        "server" => server,
        "_group" => group,
        "execution_id" => execution_id,
        "trace_id" => trace_id,
        "execution_preview" => execution_preview,
        "class" => class,
        "message" => message,
        "handled" => handled,
        "severity" => severity,
        "source" => "sentry_envelope",
        "file" => file,
        "line" => line,
        "frames" => frames_value,
        "cause" => cause,
        "context" => context,
        "user" => user,
        "tenant" => tenant,
        "fingerprint" => fp_value,
        "fingerprint_source" => fingerprint_source,
    })
}

fn extract_exception_values(event: &JsonMap<String, JsonValue>) -> Vec<&JsonMap<String, JsonValue>> {
    let Some(exc) = event.get("exception") else {
        return Vec::new();
    };
    let arr = exc.get("values").and_then(JsonValue::as_array).or_else(|| exc.as_array());
    arr.map(|items| items.iter().filter_map(JsonValue::as_object).collect()).unwrap_or_default()
}

fn build_cause_chain(causes: &[&JsonMap<String, JsonValue>]) -> Value {
    // Sentry orders exception.values oldest-cause first; wrapping from oldest
    // to immediate leaves the immediate cause on top and deeper causes nested
    // under `cause`.
    let mut nested = Value::Nil;
    let start = causes.len().saturating_sub(MAX_CAUSE_DEPTH);
    for exc in &causes[start..] {
        let class = non_blank_str(exc.get("type")).unwrap_or_else(|| "Error".into());
        let message = non_blank_str(exc.get("value")).unwrap_or_default();
        let mut h = rjson::Hash::new();
        h.insert(b"class".to_vec(), Value::from(class));
        h.insert(b"message".to_vec(), Value::from(message));
        if !nested.is_nil() {
            h.insert(b"cause".to_vec(), nested);
        }
        nested = Value::Hash(h);
    }
    nested
}

fn extract_event_message(event: &JsonMap<String, JsonValue>) -> Option<String> {
    if let Some(logentry) = event.get("logentry").and_then(JsonValue::as_object)
        && let Some(m) = non_blank_str(logentry.get("formatted")).or_else(|| non_blank_str(logentry.get("message")))
    {
        return Some(m);
    }
    match event.get("message") {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(JsonValue::Object(m)) => non_blank_str(m.get("formatted")).or_else(|| non_blank_str(m.get("message"))),
        _ => None,
    }
}

fn event_stacktrace_frames(event: &JsonMap<String, JsonValue>) -> Option<&Vec<JsonValue>> {
    if let Some(frames) = event.get("stacktrace").and_then(|s| s.get("frames")).and_then(JsonValue::as_array) {
        return Some(frames);
    }
    let threads = event.get("threads").and_then(|t| t.get("values")).and_then(JsonValue::as_array)?;
    let chosen = threads
        .iter()
        .find(|t| t.get("crashed").and_then(JsonValue::as_bool) == Some(true))
        .or_else(|| threads.iter().find(|t| t.get("current").and_then(JsonValue::as_bool) == Some(true)))
        .or_else(|| threads.first())?;
    chosen.get("stacktrace").and_then(|s| s.get("frames")).and_then(JsonValue::as_array)
}

fn map_frames(raw_frames: Option<&Vec<JsonValue>>, remaining_lines: &mut usize) -> Vec<MappedFrame> {
    let Some(raw) = raw_frames else {
        return Vec::new();
    };
    // Sentry orders stacktrace frames oldest-caller first; Railwatch expects
    // raising frame first (`frames[0]`).
    raw.iter()
        .rev()
        .filter_map(JsonValue::as_object)
        .take(MAX_FRAMES)
        .map(|f| {
            let file = non_blank_str(f.get("filename")).or_else(|| non_blank_str(f.get("abs_path"))).or_else(|| non_blank_str(f.get("module")));
            let line = f.get("lineno").and_then(JsonValue::as_i64).filter(|&n| n >= 0);
            let function = non_blank_str(f.get("function")).or_else(|| non_blank_str(f.get("raw_function")));
            let in_app = f.get("in_app").and_then(JsonValue::as_bool).unwrap_or(true);
            let code = build_frame_code(f, line, remaining_lines);

            let mut h = rjson::Hash::new();
            h.insert(b"file".to_vec(), Value::from(file.clone()));
            h.insert(b"line".to_vec(), Value::from(line));
            h.insert(b"function".to_vec(), Value::from(function.clone()));
            h.insert(b"in_app".to_vec(), Value::Bool(in_app));
            if let Some(code_hash) = code {
                h.insert(b"code".to_vec(), Value::Hash(code_hash));
            }
            MappedFrame { file, line, function, in_app, value: Value::Hash(h) }
        })
        .collect()
}

fn build_frame_code(frame: &JsonMap<String, JsonValue>, line: Option<i64>, remaining: &mut usize) -> Option<rjson::Hash> {
    let lineno = line.filter(|&n| n > 0)?;
    let pre = frame.get("pre_context").and_then(JsonValue::as_array);
    let ctx = frame.get("context_line").and_then(JsonValue::as_str);
    let post = frame.get("post_context").and_then(JsonValue::as_array);
    if pre.is_none() && ctx.is_none() && post.is_none() {
        return None;
    }
    let mut code = rjson::Hash::new();
    if let Some(lines) = pre {
        let take = lines.len().min(MAX_LINES_PER_SIDE).min(*remaining);
        *remaining -= take;
        let lines = &lines[lines.len() - take..];
        let count = take as i64;
        for (idx, item) in lines.iter().enumerate() {
            if let Some(s) = item.as_str() {
                let n = lineno - (count - idx as i64);
                if n > 0 {
                    code.insert(n.to_string().into_bytes(), Value::from(s));
                }
            }
        }
    }
    if let Some(s) = ctx {
        code.insert(lineno.to_string().into_bytes(), Value::from(s));
    }
    if let Some(lines) = post {
        let take = lines.len().min(MAX_LINES_PER_SIDE).min(*remaining);
        *remaining -= take;
        for (idx, item) in lines[..take].iter().enumerate() {
            if let Some(s) = item.as_str() {
                let Some(n) = lineno.checked_add(1 + idx as i64) else { break };
                code.insert(n.to_string().into_bytes(), Value::from(s));
            }
        }
    }
    (!code.is_empty()).then_some(code)
}

fn build_fingerprint(
    event: &JsonMap<String, JsonValue>,
    class: &str,
    message: &str,
    file: Option<&str>,
    line: Option<i64>,
    function: Option<&str>,
) -> Result<(Vec<String>, &'static str), EnvelopeError> {
    let default_fp = || -> Vec<String> {
        let mut parts = vec![class.to_string()];
        if let Some(f) = file {
            parts.push(f.to_string());
            if let Some(func) = function {
                parts.push(func.to_string());
            } else if let Some(l) = line {
                parts.push(l.to_string());
            }
        } else {
            let first_line = message.lines().next().unwrap_or("").trim();
            if !first_line.is_empty() {
                parts.push(truncate_chars(first_line, 200));
            }
        }
        parts
    };

    if let Some(raw_fp) = event.get("fingerprint").and_then(JsonValue::as_array) {
        let mut resolved = Vec::new();
        let mut default_cache: Option<(Vec<String>, usize)> = None;
        let mut total_parts: usize = 0;
        let mut total_bytes: usize = 0;
        let mut raw_items: usize = 0;
        let mut saw_non_default = false;

        for v in raw_fp {
            let item = match v {
                JsonValue::String(s) if !s.is_empty() => s.as_str(),
                JsonValue::Number(_) | JsonValue::Bool(_) => "",
                _ => continue,
            };
            let owned_scalar;
            let item_str = if item.is_empty() {
                owned_scalar = match v {
                    JsonValue::Number(n) => n.to_string(),
                    JsonValue::Bool(b) => b.to_string(),
                    _ => unreachable!(),
                };
                owned_scalar.as_str()
            } else {
                item
            };

            raw_items += 1;
            if item_str == "{{ default }}" {
                let (parts, bytes) = default_cache.get_or_insert_with(|| {
                    let parts = default_fp();
                    let bytes = parts.iter().map(String::len).sum();
                    (parts, bytes)
                });
                let next_parts = total_parts.checked_add(parts.len()).ok_or_else(|| EnvelopeError::Malformed("fingerprint exceeds maximum size".into()))?;
                let next_bytes = total_bytes.checked_add(*bytes).ok_or_else(|| EnvelopeError::Malformed("fingerprint exceeds maximum size".into()))?;
                if next_parts > MAX_FINGERPRINT_PARTS || next_bytes > MAX_FINGERPRINT_BYTES {
                    return Err(EnvelopeError::Malformed("fingerprint exceeds maximum size".into()));
                }
                total_parts = next_parts;
                total_bytes = next_bytes;
                resolved.extend(parts.iter().cloned());
            } else {
                saw_non_default = true;
                let next_parts = total_parts.checked_add(1).ok_or_else(|| EnvelopeError::Malformed("fingerprint exceeds maximum size".into()))?;
                let next_bytes = total_bytes.checked_add(item_str.len()).ok_or_else(|| EnvelopeError::Malformed("fingerprint exceeds maximum size".into()))?;
                if next_parts > MAX_FINGERPRINT_PARTS || next_bytes > MAX_FINGERPRINT_BYTES {
                    return Err(EnvelopeError::Malformed("fingerprint exceeds maximum size".into()));
                }
                total_parts = next_parts;
                total_bytes = next_bytes;
                resolved.push(item_str.to_string());
            }
        }

        if raw_items > 0 {
            let source = if raw_items == 1 && !saw_non_default { "default" } else { "custom" };
            return Ok((resolved, source));
        }
    }

    Ok((default_fp(), "default"))
}

/// Deterministic 32-char lowercase hex group hash (passes `mapper::is_group_hash`).
fn group_hash(fingerprint: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sentry_envelope\0");
    for part in fingerprint {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn normalize_tags(tags: Option<&JsonValue>) -> JsonMap<String, JsonValue> {
    let mut out = JsonMap::new();
    match tags {
        Some(JsonValue::Object(obj)) => {
            for (k, v) in obj {
                if !v.is_null() {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        Some(JsonValue::Array(pairs)) => {
            for pair in pairs {
                if let Some(arr) = pair.as_array()
                    && arr.len() >= 2
                    && let Some(k) = arr[0].as_str()
                    && !arr[1].is_null()
                {
                    out.insert(k.to_string(), arr[1].clone());
                }
            }
        }
        _ => {}
    }
    out
}

fn tag_str(tags: &JsonMap<String, JsonValue>, key: &str) -> Option<String> {
    scalar_to_string(tags.get(key))
}

fn extract_user_ref(user: Option<&JsonValue>) -> Option<String> {
    let obj = user?.as_object()?;
    // Never fall back to `ip_address`: `user_ref` is returned to read tokens
    // without the `security` scope.
    for key in ["id", "email", "username"] {
        if let Some(v) = scalar_to_string(obj.get(key)) {
            return Some(v);
        }
    }
    None
}

fn sanitize_user(user: &JsonMap<String, JsonValue>) -> Option<JsonMap<String, JsonValue>> {
    let mut out = JsonMap::new();
    for (k, v) in user {
        // Omit client IP fields so unprivileged readers never see them in `context`.
        if k.eq_ignore_ascii_case("ip_address") || k.eq_ignore_ascii_case("ip") {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    (!out.is_empty()).then_some(out)
}

/// Strip embedded `userinfo@`, `?query`, and `#fragment` from a request URL so
/// URL-borne credentials or tokens are never persisted in exception context.
fn sanitize_url(raw: &str) -> String {
    let without_frag = raw.split('#').next().unwrap_or(raw);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let prefix_end = if let Some(idx) = without_query.find("://") {
        Some(idx + 3)
    } else if without_query.starts_with("//") {
        Some(2)
    } else {
        None
    };
    if let Some(scheme_end) = prefix_end {
        let rest = &without_query[scheme_end..];
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, ""),
        };
        if let Some((_, host)) = authority.rsplit_once('@') {
            return format!("{}{host}{path}", &without_query[..scheme_end]);
        }
    }
    without_query.to_string()
}

/// Keep only safe diagnostic request fields (`method`, sanitized `url`, and an
/// allowlist of non-credential, non-client-identifying headers). Credentials
/// (`cookies`, `Cookie`, `Authorization`, `data`, `env`, `query_string`, etc.)
/// are never persisted. `User-Agent`, if present, is returned separately so it
/// can be stored under `context.browser.user_agent`, where Railwatch's
/// `security` scope filter strips it for unprivileged tokens.
fn sanitize_request(req: &JsonMap<String, JsonValue>) -> (Option<JsonMap<String, JsonValue>>, Option<String>) {
    let mut out = JsonMap::new();
    if let Some(method) = non_blank_str(req.get("method")) {
        out.insert("method".into(), JsonValue::String(method));
    }
    if let Some(url) = non_blank_str(req.get("url")) {
        let clean = sanitize_url(&url);
        if !clean.is_empty() {
            out.insert("url".into(), JsonValue::String(clean));
        }
    }

    let mut safe_headers = JsonMap::new();
    let mut user_agent: Option<String> = None;
    let mut visit_header = |k: &str, v: &JsonValue| {
        let Some(val) = scalar_to_string(Some(v)) else { return };
        if k.eq_ignore_ascii_case("user-agent") {
            if user_agent.is_none() {
                user_agent = Some(truncate_chars(&val, MAX_USER_AGENT_BYTES));
            }
            return;
        }
        if SAFE_REQUEST_HEADERS.iter().any(|allowed| k.eq_ignore_ascii_case(allowed)) {
            safe_headers.insert(k.to_string(), JsonValue::String(val));
        }
    };

    match req.get("headers") {
        Some(JsonValue::Object(obj)) => {
            for (k, v) in obj {
                visit_header(k, v);
            }
        }
        Some(JsonValue::Array(pairs)) => {
            for pair in pairs {
                if let Some(arr) = pair.as_array()
                    && arr.len() >= 2
                    && let Some(k) = arr[0].as_str()
                {
                    visit_header(k, &arr[1]);
                }
            }
        }
        _ => {}
    }

    if !safe_headers.is_empty() {
        out.insert("headers".into(), JsonValue::Object(safe_headers));
    }

    ((!out.is_empty()).then_some(out), user_agent)
}

fn build_context_json(event: &JsonMap<String, JsonValue>, tags: &JsonMap<String, JsonValue>, event_id: Option<&str>) -> Option<String> {
    let mut ctx = JsonMap::new();
    if !tags.is_empty() {
        ctx.insert("tags".into(), JsonValue::Object(tags.clone()));
    }
    if let Some(extra) = event.get("extra").and_then(JsonValue::as_object)
        && !extra.is_empty()
    {
        ctx.insert("extra".into(), JsonValue::Object(extra.clone()));
    }
    if let Some(user) = event.get("user").and_then(JsonValue::as_object)
        && let Some(clean_user) = sanitize_user(user)
    {
        ctx.insert("user".into(), JsonValue::Object(clean_user));
    }
    if let Some(req) = event.get("request").and_then(JsonValue::as_object) {
        let (clean_req, user_agent) = sanitize_request(req);
        if let Some(clean_req) = clean_req {
            ctx.insert("request".into(), JsonValue::Object(clean_req));
        }
        if let Some(ua) = user_agent {
            let mut browser = JsonMap::new();
            browser.insert("user_agent".into(), JsonValue::String(ua));
            ctx.insert("browser".into(), JsonValue::Object(browser));
        }
    }
    if let Some(contexts) = event.get("contexts").and_then(JsonValue::as_object)
        && !contexts.is_empty()
    {
        ctx.insert("contexts".into(), JsonValue::Object(contexts.clone()));
    }
    if let Some(bc) = extract_breadcrumbs(event.get("breadcrumbs")) {
        ctx.insert("breadcrumbs".into(), bc);
    }
    for key in ["environment", "platform", "transaction", "logger"] {
        if let Some(s) = non_blank_str(event.get(key)) {
            ctx.insert(key.into(), JsonValue::String(s));
        }
    }
    if let Some(sdk) = event.get("sdk").and_then(JsonValue::as_object)
        && !sdk.is_empty()
    {
        ctx.insert("sdk".into(), JsonValue::Object(sdk.clone()));
    }
    if let Some(id) = event_id {
        ctx.insert("event_id".into(), JsonValue::String(id.to_string()));
    }
    if ctx.is_empty() {
        return None;
    }

    // Keep serialized context valid JSON under exceptions.context's 64 KiB cap.
    let mut serialized = serde_json::to_string(&ctx).ok()?;
    for drop_key in ["breadcrumbs", "contexts", "extra", "request"] {
        if serialized.len() <= CONTEXT_SOFT_LIMIT {
            break;
        }
        if ctx.remove(drop_key).is_some()
            && let Ok(s) = serde_json::to_string(&ctx)
        {
            serialized = s;
        }
    }
    if serialized.len() > CONTEXT_SOFT_LIMIT {
        let mut minimal = JsonMap::new();
        minimal.insert("truncated".into(), JsonValue::Bool(true));
        if let Some(id) = event_id {
            minimal.insert("event_id".into(), JsonValue::String(id.to_string()));
        }
        return serde_json::to_string(&minimal).ok();
    }
    Some(serialized)
}

fn extract_breadcrumbs(bc: Option<&JsonValue>) -> Option<JsonValue> {
    let arr = match bc? {
        JsonValue::Array(a) => a,
        JsonValue::Object(o) => o.get("values")?.as_array()?,
        _ => return None,
    };
    if arr.is_empty() {
        return None;
    }
    let start = arr.len().saturating_sub(MAX_BREADCRUMBS);
    Some(JsonValue::Array(arr[start..].to_vec()))
}

fn normalize_severity(level: Option<&str>) -> &'static str {
    match level.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("fatal") => "fatal",
        Some("error") => "error",
        Some("warning" | "warn") => "warning",
        Some("info") => "info",
        Some("debug") => "debug",
        _ => "error",
    }
}

fn parse_timestamp(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        JsonValue::String(s) => parse_iso_timestamp(s),
        _ => None,
    }
}

fn parse_iso_timestamp(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 / 1e9);
    }
    // Python / older Sentry SDKs occasionally emit naive UTC timestamps without a trailing 'Z'.
    let with_z = format!("{trimmed}Z");
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&with_z) {
        return Some(dt.timestamp() as f64 + dt.timestamp_subsec_nanos() as f64 / 1e9);
    }
    None
}

fn non_blank_str(v: Option<&JsonValue>) -> Option<String> {
    v.and_then(JsonValue::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string)
}

fn scalar_to_string(v: Option<&JsonValue>) -> Option<String> {
    match v? {
        JsonValue::String(s) if !s.trim().is_empty() => Some(s.clone()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Matches `mapper::is_identifier`: 1..=36 printable non-whitespace ASCII bytes.
fn is_valid_identifier(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=36).contains(&b.len()) && b.iter().all(|c| (0x21..=0x7e).contains(c))
}

fn truncate_chars(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::mapper;
    use flate2::write::GzEncoder;
    use std::io::Write;

    const NOW: f64 = 1_767_225_600.0;

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn header_trace_is_bounded_before_mapping_events() {
        for len in [36, 37] {
            let h = serde_json::json!({"trace":{"trace_id":"a".repeat(len)}});
            assert_eq!(parse_envelope_header(h.as_object().unwrap()).unwrap().trace_id.is_some(), len == 36);
        }
    }

    #[test]
    fn frame_context_keeps_nearest_lines_and_shares_the_envelope_budget() {
        let frame = serde_json::json!({"lineno": 100, "pre_context": vec!["pre"; 50], "post_context": vec!["post"; 50], "context_line":"here"});
        let mut remaining = MAX_CONTEXT_LINES;
        let mapped = map_frames(Some(&vec![frame; MAX_FRAMES]), &mut remaining);
        let Value::Hash(code) = mapped[0].value.get("code") else { panic!() };
        assert_eq!(code.len(), 2 * MAX_LINES_PER_SIDE + 1);
        assert_eq!(mapped[0].value.get("code").get("99"), &Value::from("pre"));
        assert_eq!(mapped[0].value.get("code").get("101"), &Value::from("post"));
        assert_eq!(remaining, 0);
        let Value::Hash(code) = mapped.last().unwrap().value.get("code") else { panic!() };
        assert_eq!(code.len(), 1);
    }

    #[test]
    fn parses_rust_sentry_crate_length_delimited_envelope_with_cause_chain() {
        let event = serde_json::json!({
            "event_id": "9ec79c33ec9942ab8353589fcb2e04dc",
            "timestamp": 1767225590.5,
            "platform": "rust",
            "level": "error",
            "release": "my-app@2.4.1",
            "server_name": "api-1.prod",
            "environment": "production",
            "transaction": "POST /orders",
            "tags": { "org": "acme-corp", "region": "us-east" },
            "user": { "id": "usr_42", "email": "alice@acme.test" },
            "extra": { "order_id": 9876 },
            "contexts": {
                "trace": {
                    "trace_id": "4c79f60c11214eb38604f4ae0781bfb2",
                    "span_id": "fa90fdead5f74053"
                }
            },
            "exception": {
                "values": [
                    {
                        "type": "std::io::Error",
                        "value": "connection reset by peer"
                    },
                    {
                        "type": "OrderCheckoutError",
                        "value": "failed to charge card",
                        "mechanism": { "type": "generic", "handled": false },
                        "stacktrace": {
                            "frames": [
                                {
                                    "filename": "tokio/src/runtime/task.rs",
                                    "lineno": 120,
                                    "function": "tokio::runtime::poll",
                                    "in_app": false
                                },
                                {
                                    "filename": "src/orders/checkout.rs",
                                    "lineno": 88,
                                    "function": "orders::checkout::charge",
                                    "in_app": true,
                                    "pre_context": ["    let client = stripe();"],
                                    "context_line": "    client.charge(order)?;",
                                    "post_context": ["    Ok(())"]
                                }
                            ]
                        }
                    }
                ]
            }
        });
        let event_bytes = serde_json::to_vec(&event).unwrap();
        let header = r#"{"event_id":"9ec79c33ec9942ab8353589fcb2e04dc","sent_at":"2026-01-01T00:00:00Z","sdk":{"name":"sentry.rust","version":"0.34.0"}}"#;
        let item_header = format!(r#"{{"type":"event","length":{}}}"#, event_bytes.len());
        let mut envelope = Vec::new();
        envelope.extend_from_slice(header.as_bytes());
        envelope.push(b'\n');
        envelope.extend_from_slice(item_header.as_bytes());
        envelope.push(b'\n');
        envelope.extend_from_slice(&event_bytes);
        envelope.push(b'\n');

        let parsed = parse_bytes(&envelope, false, NOW).unwrap();
        assert_eq!(parsed.event_id.as_deref(), Some("9ec79c33ec9942ab8353589fcb2e04dc"));
        assert_eq!(parsed.sdk.as_deref(), Some("sentry.rust/0.34.0"));
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.skipped_items, 0);

        let rec = &parsed.records[0];
        // Must pass Railwatch's native mapper validation and mapping cleanly!
        mapper::validate_record(rec).expect("native mapper validation");
        let mapped = mapper::row_for(rec, &mut Vec::new()).unwrap().expect("mapped row");
        assert_eq!(mapped.table, "exceptions");

        assert_eq!(rec.get("v"), &Value::Int(1));
        assert_eq!(rec.get("t"), &Value::from("exception"));
        assert_eq!(rec.get("class"), &Value::from("OrderCheckoutError"));
        assert_eq!(rec.get("message"), &Value::from("failed to charge card"));
        assert_eq!(rec.get("handled"), &Value::Bool(false));
        assert_eq!(rec.get("severity"), &Value::from("error"));
        assert_eq!(rec.get("source"), &Value::from("sentry_envelope"));
        assert_eq!(rec.get("deploy"), &Value::from("my-app@2.4.1"));
        assert_eq!(rec.get("server"), &Value::from("api-1.prod"));
        assert_eq!(rec.get("file"), &Value::from("src/orders/checkout.rs"));
        assert_eq!(rec.get("line"), &Value::Int(88));
        assert_eq!(rec.get("user"), &Value::from("usr_42"));
        assert_eq!(rec.get("tenant"), &Value::from("acme-corp"));
        assert_eq!(rec.get("execution_id"), &Value::from("9ec79c33ec9942ab8353589fcb2e04dc"));
        assert_eq!(rec.get("trace_id"), &Value::from("4c79f60c11214eb38604f4ae0781bfb2"));
        assert_eq!(rec.get("fingerprint_source"), &Value::from("default"));

        // Frames are reversed so raising frame is first.
        let Value::Array(frames) = rec.get("frames") else { panic!("frames array") };
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].get("file"), &Value::from("src/orders/checkout.rs"));
        assert_eq!(frames[0].get("line"), &Value::Int(88));
        assert_eq!(frames[0].get("in_app"), &Value::Bool(true));
        assert_eq!(frames[0].get("code").get("87"), &Value::from("    let client = stripe();"));
        assert_eq!(frames[0].get("code").get("88"), &Value::from("    client.charge(order)?;"));
        assert_eq!(frames[0].get("code").get("89"), &Value::from("    Ok(())"));
        assert_eq!(frames[1].get("in_app"), &Value::Bool(false));

        // Cause chain preserves earlier exception.
        assert_eq!(rec.get("cause").get("class"), &Value::from("std::io::Error"));
        assert_eq!(rec.get("cause").get("message"), &Value::from("connection reset by peer"));

        // Context is a JSON string containing tags, extra, user, etc.
        let Value::Str(ctx_bytes) = rec.get("context") else { panic!("context string") };
        let ctx: JsonValue = serde_json::from_slice(ctx_bytes).unwrap();
        assert_eq!(ctx["tags"]["org"], "acme-corp");
        assert_eq!(ctx["extra"]["order_id"], 9876);
        assert_eq!(ctx["user"]["email"], "alice@acme.test");
    }

    #[test]
    fn parses_sentry_react_newline_delimited_browser_payload() {
        let envelope = concat!(
            r#"{"event_id":"a1b2c3d4e5f64789a0b1c2d3e4f5a6b7","sent_at":"2026-01-01T00:00:05.250Z","sdk":{"name":"sentry.javascript.react","version":"8.20.0"}}"#,
            "\n",
            r#"{"type":"event"}"#,
            "\n",
            r#"{"event_id":"a1b2c3d4e5f64789a0b1c2d3e4f5a6b7","platform":"javascript","level":"error","release":"web@1.9.0","request":{"url":"https://app.example.com/cart","headers":{"User-Agent":"Mozilla/5.0"}},"tags":[["tenant","beta-org"]],"fingerprint":["cart-crash"],"exception":{"values":[{"type":"TypeError","value":"Cannot read properties of undefined (reading 'total')","mechanism":{"type":"onerror","handled":false},"stacktrace":{"frames":[{"filename":"https://app.example.com/assets/cart.js","lineno":42,"function":"CartSummary","in_app":true}]}}]}}"#,
            "\n"
        );

        let parsed = parse_bytes(envelope.as_bytes(), false, NOW).unwrap();
        assert_eq!(parsed.records.len(), 1);
        let rec = &parsed.records[0];
        mapper::validate_record(rec).unwrap();
        mapper::row_for(rec, &mut Vec::new()).unwrap().unwrap();

        assert_eq!(rec.get("class"), &Value::from("TypeError"));
        assert_eq!(rec.get("file"), &Value::from("https://app.example.com/assets/cart.js"));
        assert_eq!(rec.get("line"), &Value::Int(42));
        assert_eq!(rec.get("tenant"), &Value::from("beta-org"));
        assert_eq!(rec.get("fingerprint_source"), &Value::from("custom"));
        assert_eq!(rec.get("fingerprint"), &Value::Array(vec![Value::from("cart-crash")]));

        let Value::Str(ctx_bytes) = rec.get("context") else { panic!("context string") };
        let ctx: JsonValue = serde_json::from_slice(ctx_bytes).unwrap();
        assert_eq!(ctx["request"]["url"], "https://app.example.com/cart");
        assert!(ctx["request"].get("headers").is_none(), "User-Agent is moved out of request.headers");
        assert_eq!(ctx["browser"]["user_agent"], "Mozilla/5.0");
        assert_eq!(ctx["tags"]["tenant"], "beta-org");
    }

    #[test]
    fn parses_message_only_event_and_skips_non_event_items() {
        let session = br#"{"sid":"s1","init":true,"started":"2026-01-01T00:00:00Z","status":"ok"}"#;
        let attachment = b"raw\nbinary\nattachment\0bytes";
        let event = br#"{"event_id":"11112222333344445555666677778888","level":"warning","logentry":{"formatted":"Cache miss rate exceeded 80%"}}"#;

        let mut env = Vec::new();
        env.extend_from_slice(b"{}\n");
        env.extend_from_slice(format!(r#"{{"type":"session","length":{}}}"#, session.len()).as_bytes());
        env.push(b'\n');
        env.extend_from_slice(session);
        env.push(b'\n');
        env.extend_from_slice(format!(r#"{{"type":"attachment","length":{}}}"#, attachment.len()).as_bytes());
        env.push(b'\n');
        env.extend_from_slice(attachment);
        env.push(b'\n');
        env.extend_from_slice(b"{\"type\":\"client_report\"}\n{\"timestamp\":1767225600,\"discarded_events\":[]}\n");
        env.extend_from_slice(b"{\"type\":\"transaction\"}\n{\"type\":\"transaction\",\"transaction\":\"/home\"}\n");
        env.extend_from_slice(b"{\"type\":\"check_in\"}\n{\"check_in_id\":\"abc\",\"monitor_slug\":\"nightly\",\"status\":\"ok\"}\n");
        env.extend_from_slice(format!(r#"{{"type":"event","length":{}}}"#, event.len()).as_bytes());
        env.push(b'\n');
        env.extend_from_slice(event);

        let parsed = parse_bytes(&gz(&env), true, NOW).unwrap();
        assert_eq!(parsed.event_id.as_deref(), Some("11112222333344445555666677778888"));
        assert_eq!(parsed.skipped_items, 5);
        assert_eq!(parsed.records.len(), 1);

        let rec = &parsed.records[0];
        mapper::validate_record(rec).unwrap();
        assert_eq!(rec.get("class"), &Value::from("Message"));
        assert_eq!(rec.get("message"), &Value::from("Cache miss rate exceeded 80%"));
        assert_eq!(rec.get("severity"), &Value::from("warning"));
        assert_eq!(rec.get("handled"), &Value::Bool(true));
        assert_eq!(rec.get("timestamp"), &Value::Float(NOW));
    }

    #[test]
    fn rejects_malformed_envelopes_and_bad_gzip() {
        assert!(matches!(parse_bytes(b"", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"   \n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"not-json\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"[]\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"{}\n{bad}\n{}\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"{}\n{\"length\":5}\nabcde\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"{}\n{\"type\":\"event\",\"length\":50}\n{}\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"{}\n{\"type\":\"event\"}\nnot-json\n", false, NOW), Err(EnvelopeError::Malformed(_))));
        assert!(matches!(parse_bytes(b"not gzip", true, NOW), Err(EnvelopeError::Malformed(_))));
    }

    #[test]
    fn nests_three_level_cause_chain_with_immediate_cause_first() {
        let event = serde_json::json!({
            "event_id": "aaaa1111bbbb2222cccc3333dddd4444",
            "exception": {
                "values": [
                    { "type": "DnsError", "value": "nxdomain" },
                    { "type": "HttpConnectError", "value": "connect failed" },
                    { "type": "WebhookDeliveryError", "value": "delivery aborted" }
                ]
            }
        });
        let raw = format!("{{\"event_id\":\"aaaa1111bbbb2222cccc3333dddd4444\"}}\n{{\"type\":\"event\"}}\n{}\n", event);
        let parsed = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        let rec = &parsed.records[0];
        mapper::validate_record(rec).unwrap();
        assert_eq!(rec.get("class"), &Value::from("WebhookDeliveryError"));
        assert_eq!(rec.get("cause").get("class"), &Value::from("HttpConnectError"));
        assert_eq!(rec.get("cause").get("cause").get("class"), &Value::from("DnsError"));
    }

    #[test]
    fn event_id_matches_stored_record_and_rejects_mismatches() {
        // Header and payload disagree -> rejected.
        let mismatch = concat!(
            r#"{"event_id":"11111111111111111111111111111111"}"#,
            "\n",
            r#"{"type":"event"}"#,
            "\n",
            r#"{"event_id":"22222222222222222222222222222222","message":"boom"}"#,
            "\n"
        );
        assert!(matches!(parse_bytes(mismatch.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));

        // Invalid event_id (whitespace, empty, non-string, or too long) -> rejected
        // rather than silently falling back to header/generated IDs.
        let invalid_hdr = "{\"event_id\":\"bad id with spaces\"}\n{\"type\":\"event\"}\n{\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(invalid_hdr.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
        let numeric_hdr = "{\"event_id\":42}\n{\"type\":\"event\"}\n{\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(numeric_hdr.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
        let blank_hdr = "{\"event_id\":\"   \"}\n{\"type\":\"event\"}\n{\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(blank_hdr.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
        let invalid_payload = "{}\n{\"type\":\"event\"}\n{\"event_id\":\"bad id\",\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(invalid_payload.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
        let numeric_payload_with_valid_hdr =
            "{\"event_id\":\"11111111111111111111111111111111\"}\n{\"type\":\"event\"}\n{\"event_id\":42,\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(numeric_payload_with_valid_hdr.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
        let empty_payload_with_valid_hdr =
            "{\"event_id\":\"11111111111111111111111111111111\"}\n{\"type\":\"event\"}\n{\"event_id\":\"\",\"message\":\"boom\"}\n";
        assert!(matches!(parse_bytes(empty_payload_with_valid_hdr.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));

        // Explicit null is treated as absent and falls back to header ID.
        let null_payload_with_valid_hdr =
            "{\"event_id\":\"11111111111111111111111111111111\"}\n{\"type\":\"event\"}\n{\"event_id\":null,\"message\":\"boom\"}\n";
        let parsed_null = parse_bytes(null_payload_with_valid_hdr.as_bytes(), false, NOW).unwrap();
        assert_eq!(parsed_null.event_id.as_deref(), Some("11111111111111111111111111111111"));
        assert_eq!(parsed_null.records[0].get("execution_id"), &Value::from("11111111111111111111111111111111"));

        // Truncated context fallback still preserves event_id.
        let huge_tag_event = serde_json::json!({
            "event_id": "99999999999999999999999999999999",
            "tags": { "blob": "x".repeat(62 * 1024) },
            "message": "oversized tags"
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{huge_tag_event}\n");
        let parsed_trunc = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        let Value::Str(ctx_bytes) = parsed_trunc.records[0].get("context") else { panic!("context") };
        let ctx: JsonValue = serde_json::from_slice(ctx_bytes).unwrap();
        assert_eq!(ctx, serde_json::json!({"truncated": true, "event_id": "99999999999999999999999999999999"}));

        // Neither header nor payload carries event_id -> generated once and stored on record.
        let missing_id = "{}\n{\"type\":\"event\"}\n{\"message\":\"no id\"}\n";
        let parsed = parse_bytes(missing_id.as_bytes(), false, NOW).unwrap();
        let id = parsed.event_id.as_deref().expect("generated event_id");
        assert_eq!(id.len(), 32);
        let rec = &parsed.records[0];
        mapper::validate_record(rec).unwrap();
        assert_eq!(rec.get("execution_id"), &Value::from(id));
        let Value::Str(ctx_bytes) = rec.get("context") else { panic!("context") };
        let ctx: JsonValue = serde_json::from_slice(ctx_bytes).unwrap();
        assert_eq!(ctx["event_id"], id);

        // Session-only envelope with header event_id produces no records and no response event_id.
        let session_only = "{\"event_id\":\"11111111111111111111111111111111\"}\n{\"type\":\"session\"}\n{\"sid\":\"s1\"}\n";
        let parsed = parse_bytes(session_only.as_bytes(), false, NOW).unwrap();
        assert!(parsed.records.is_empty());
        assert_eq!(parsed.event_id, None);
    }

    #[test]
    fn bounds_fingerprint_expansion_while_preserving_normal_fingerprints() {
        // Single {{ default }} stays "default" and unchanged.
        let single_default = serde_json::json!({
            "event_id": "11111111111111111111111111111111",
            "fingerprint": ["{{ default }}"],
            "exception": {"values": [{"type": "Err", "value": "msg", "stacktrace": {"frames": [{"filename": "src/a.rs", "lineno": 10, "function": "run", "in_app": true}]}}]}
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{single_default}\n");
        let parsed = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        assert_eq!(parsed.records[0].get("fingerprint_source"), &Value::from("default"));
        assert_eq!(parsed.records[0].get("fingerprint"), &Value::Array(vec![Value::from("Err"), Value::from("src/a.rs"), Value::from("run")]));

        // Single {{ default }} plus custom tag stays "custom".
        let custom_with_default = serde_json::json!({
            "event_id": "22222222222222222222222222222222",
            "fingerprint": ["{{ default }}", "checkout"],
            "exception": {"values": [{"type": "Err", "value": "msg", "stacktrace": {"frames": [{"filename": "src/a.rs", "lineno": 10, "function": "run", "in_app": true}]}}]}
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{custom_with_default}\n");
        let parsed = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        assert_eq!(parsed.records[0].get("fingerprint_source"), &Value::from("custom"));
        assert_eq!(
            parsed.records[0].get("fingerprint"),
            &Value::Array(vec![Value::from("Err"), Value::from("src/a.rs"), Value::from("run"), Value::from("checkout")])
        );

        // Repeated {{ default }} exceeding part budget is rejected.
        let many_parts = serde_json::json!({
            "event_id": "33333333333333333333333333333333",
            "fingerprint": vec!["{{ default }}"; 30],
            "exception": {"values": [{"type": "Err", "value": "msg", "stacktrace": {"frames": [{"filename": "src/a.rs", "lineno": 10, "function": "run", "in_app": true}]}}]}
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{many_parts}\n");
        assert!(matches!(parse_bytes(raw.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));

        // Repeated {{ default }} exceeding byte budget with long file path is rejected.
        let long_file = format!("src/{}.rs", "a".repeat(1024));
        let many_bytes = serde_json::json!({
            "event_id": "44444444444444444444444444444444",
            "fingerprint": vec!["{{ default }}"; 20],
            "exception": {"values": [{"type": "Err", "value": "msg", "stacktrace": {"frames": [{"filename": long_file, "lineno": 10, "function": "run", "in_app": true}]}}]}
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{many_bytes}\n");
        assert!(matches!(parse_bytes(raw.as_bytes(), false, NOW), Err(EnvelopeError::Malformed(_))));
    }

    #[test]
    fn omits_client_ip_and_scrubs_request_credentials_and_gates_user_agent() {
        // IP-only user never becomes user_ref and is omitted from context.user.
        let ip_only = serde_json::json!({
            "event_id": "55555555555555555555555555555555",
            "user": { "ip_address": "203.0.113.42" },
            "message": "ip only"
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{ip_only}\n");
        let parsed = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        let rec = &parsed.records[0];
        assert_eq!(rec.get("user"), &Value::Nil);
        let Value::Str(ctx_bytes) = rec.get("context") else { panic!("context") };
        let ctx: JsonValue = serde_json::from_slice(ctx_bytes).unwrap();
        assert!(ctx.get("user").is_none(), "ip-only user must not be persisted: {ctx}");
        assert!(!ctx.to_string().contains("203.0.113.42"));

        // Explicit user ID maps to user_ref while ip_address is stripped; request
        // credentials are dropped and User-Agent moves under browser.user_agent.
        let full = serde_json::json!({
            "event_id": "66666666666666666666666666666666",
            "user": { "id": "usr_9", "email": "dev@example.test", "ip_address": "198.51.100.9" },
            "request": {
                "method": "POST",
                "url": "https://alice:hunter2@api.example.test/v1/checkout?api_key=secret#frag",
                "query_string": "api_key=secret",
                "cookies": "session=supersecret",
                "data": { "password": "pw" },
                "env": { "REMOTE_ADDR": "198.51.100.9" },
                "headers": {
                    "Cookie": "session=supersecret",
                    "Authorization": "Bearer topsecret",
                    "X-Api-Key": "secret-key",
                    "X-Forwarded-For": "198.51.100.9",
                    "User-Agent": "Mozilla/5.0 (PrivateUA)",
                    "Content-Type": "application/json",
                    "X-Request-Id": "req-123"
                }
            },
            "message": "request failure"
        });
        let raw = format!("{{}}\n{{\"type\":\"event\"}}\n{full}\n");
        let parsed = parse_bytes(raw.as_bytes(), false, NOW).unwrap();
        let rec = &parsed.records[0];
        assert_eq!(rec.get("user"), &Value::from("usr_9"));

        let Value::Str(ctx_bytes) = rec.get("context") else { panic!("context") };
        let ctx_text = std::str::from_utf8(ctx_bytes).unwrap();
        for forbidden in ["198.51.100.9", "hunter2", "supersecret", "topsecret", "secret-key", "api_key", "password", "REMOTE_ADDR"] {
            assert!(!ctx_text.contains(forbidden), "sensitive value {forbidden:?} leaked into stored context: {ctx_text}");
        }

        let mut ctx: JsonValue = serde_json::from_str(ctx_text).unwrap();
        assert_eq!(ctx["user"], serde_json::json!({"id": "usr_9", "email": "dev@example.test"}));
        assert_eq!(ctx["request"]["method"], "POST");
        assert_eq!(ctx["request"]["url"], "https://api.example.test/v1/checkout");
        assert_eq!(ctx["request"]["headers"], serde_json::json!({"Content-Type": "application/json", "X-Request-Id": "req-123"}));
        assert_eq!(ctx["browser"]["user_agent"], "Mozilla/5.0 (PrivateUA)");

        // Unprivileged readers strip browser.user_agent via Railwatch's security filter.
        crate::web::strip_personal_context(&mut ctx);
        assert!(!ctx.to_string().contains("PrivateUA"), "unprivileged context must strip User-Agent: {ctx}");
        assert_eq!(ctx["request"]["method"], "POST");
        assert_eq!(ctx["request"]["url"], "https://api.example.test/v1/checkout");

        // Scheme-relative URLs (`//user:pass@host/path`) must also strip userinfo.
        assert_eq!(sanitize_url("//alice:secret@api.example.test/v1/path?tok=1#frag"), "//api.example.test/v1/path");
        assert_eq!(sanitize_url("//alice:secret@api.example.test"), "//api.example.test");
    }
}
