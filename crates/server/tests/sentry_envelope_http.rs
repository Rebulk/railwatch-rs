//! End-to-end HTTP integration tests for the Sentry Envelope ingest adapter
//! (`POST /api/{project_id}/envelope/` and `OPTIONS` CORS preflight).

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::write::GzEncoder;
use railwatch_server::control::{self, Control};
use railwatch_server::followups;
use railwatch_server::http::{self, AppState};
use railwatch_server::ingest::payload::MAX_BYTES;
use railwatch_server::rate_limit::FixedWindow;
use railwatch_server::tenants::Tenants;
use serde_json::{Value, json};

struct Server {
    addr: SocketAddr,
    dir: TempDir,
    control: Arc<Control>,
    token: String,
    env_id: i64,
}

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rand_suffix() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).unwrap();
    u64::from_le_bytes(b)
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(body).unwrap();
    e.finish().unwrap()
}

fn start(ip_limit: u64, env_limit: u64) -> Server {
    let dir = std::env::temp_dir().join(format!("rw-sentry-{}-{}", std::process::id(), rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    let control = Arc::new(Control::open_with(&dir.join("control.sqlite3"), true).unwrap());
    let token = control::new_token();
    let env = control.create("test-env", &control::digest(&token), 30).unwrap();
    let (std_listener, addr) = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        l.set_nonblocking(true).unwrap();
        (l, a)
    };
    let c2 = control.clone();
    let d2 = dir.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let (tx, rx) = followups::channel();
            let tenants = Tenants::new(d2.join("telemetry"), Duration::from_secs(60), tx);
            let disk = tenants.disk();
            let jobs = railwatch_server::jobs::start(c2.clone(), d2.join("telemetry"));
            let state = Arc::new(AppState {
                control: c2.clone(),
                tenants,
                ip_limit: FixedWindow::new(ip_limit),
                env_limit: FixedWindow::new(env_limit),
                trust_proxy: true,
                trusted_proxies: Vec::new(),
                sourcemaps_dir: d2.join("sourcemaps"),
                cpu: Arc::new(tokio::sync::Semaphore::new(4)),
                disk,
            });
            tokio::spawn(followups::run_with(c2, rx, None, Some(jobs.background.clone())));
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            axum::serve(listener, http::router(state).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
    });
    Server { addr, dir: TempDir(dir), control, token, env_id: env.id }
}

fn request(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let hs = lines.filter_map(|l| l.split_once(": ").map(|(a, b)| (a.to_ascii_lowercase(), b.to_string()))).collect();
    (status, hs, buf[split + 4..].to_vec())
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

impl Server {
    fn tenant(&self) -> rusqlite::Connection {
        railwatch_server::dashboard::pool::open_tenant_reader(&self.dir.0.join("telemetry"), "test-env").unwrap()
    }

    fn wait_for_issues(&self, min_count: i64) -> i64 {
        let started = Instant::now();
        loop {
            let n: i64 = self
                .control
                .with(|c| c.query_row("SELECT COUNT(*) FROM issues WHERE environment_id = ? AND status = 'open'", [self.env_id], |r| r.get(0)))
                .unwrap();
            if n >= min_count || started.elapsed() > Duration::from_secs(10) {
                return n;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn build_sentry_envelope(event_id: &str, class: &str, msg: &str, file: &str, line: i64, org: &str) -> Vec<u8> {
    let event = json!({
        "event_id": event_id,
        "timestamp": now(),
        "platform": "rust",
        "level": "error",
        "release": "backend@1.4.0",
        "server_name": "worker-2",
        "tags": { "org": org },
        "user": { "id": "user-77", "email": "dev@example.test" },
        "request": { "url": "https://api.example.test/v1/checkout", "method": "POST" },
        "exception": {
            "values": [
                { "type": "SqlError", "value": "database locked" },
                {
                    "type": class,
                    "value": msg,
                    "mechanism": { "type": "generic", "handled": false },
                    "stacktrace": {
                        "frames": [
                            {
                                "filename": file,
                                "lineno": line,
                                "function": "checkout::submit",
                                "in_app": true
                            }
                        ]
                    }
                }
            ]
        }
    });
    let event_bytes = serde_json::to_vec(&event).unwrap();
    let header = json!({
        "event_id": event_id,
        "sdk": { "name": "sentry.rust", "version": "0.34.0" }
    });
    let item_header = json!({ "type": "event", "length": event_bytes.len() });
    let mut out = Vec::new();
    out.extend_from_slice(serde_json::to_string(&header).unwrap().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(serde_json::to_string(&item_header).unwrap().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&event_bytes);
    out.push(b'\n');
    out
}

#[test]
fn x_sentry_auth_header_ingests_exception_and_creates_open_issue() {
    let s = start(0, 0);
    let body = build_sentry_envelope("9ec79c33ec9942ab8353589fcb2e04dc", "CheckoutFailed", "payment gateway timeout", "src/checkout.rs", 42, "acme");
    let auth = format!("Sentry sentry_version=7, sentry_client=sentry.rust/0.34.0, sentry_key={}", s.token);
    let (status, headers, resp) =
        request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", auth), ("Content-Type", "application/x-sentry-envelope".into())], &body);
    assert_eq!(status, 200);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));
    let parsed: Value = serde_json::from_slice(&resp).unwrap();
    assert_eq!(parsed, json!({"id": "9ec79c33ec9942ab8353589fcb2e04dc"}));

    // Verify exception landed in the tenant database with all mapped fields.
    let tenant = s.tenant();
    let row: (String, String, String, String, String, String, i64, String, String, String, String) = tenant
        .query_row("SELECT class_name, message, source, deploy, server, file, line, user_ref, app_tenant, cause, context FROM exceptions", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?))
        })
        .unwrap();
    assert_eq!(row.0, "CheckoutFailed");
    assert_eq!(row.1, "payment gateway timeout");
    assert_eq!(row.2, "sentry_envelope");
    assert_eq!(row.3, "backend@1.4.0");
    assert_eq!(row.4, "worker-2");
    assert_eq!(row.5, "src/checkout.rs");
    assert_eq!(row.6, 42);
    assert_eq!(row.7, "user-77");
    assert_eq!(row.8, "acme");
    let cause: Value = serde_json::from_str(&row.9).unwrap();
    assert_eq!(cause, json!({"class": "SqlError", "message": "database locked"}));
    let ctx: Value = serde_json::from_str(&row.10).unwrap();
    assert_eq!(ctx["request"]["url"], "https://api.example.test/v1/checkout");

    // Verify background grouping created an open issue in control DB.
    assert_eq!(s.wait_for_issues(1), 1);
    let (title, culprit, occurrences): (String, Option<String>, i64) = s
        .control
        .with(|c| {
            c.query_row("SELECT title, culprit, occurrences FROM issues WHERE environment_id = ? AND status = 'open'", [s.env_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
        })
        .unwrap();
    assert_eq!(title, "CheckoutFailed: payment gateway timeout");
    assert_eq!(culprit.as_deref(), Some("src/checkout.rs:42"));
    assert_eq!(occurrences, 1);
}

#[test]
fn query_sentry_key_with_gzip_and_bearer_auth_work_and_group_occurrences() {
    let s = start(0, 0);
    let body1 = build_sentry_envelope("11111111111111111111111111111111", "TypeError", "Cannot read properties of null (order #1)", "src/App.tsx", 99, "beta");
    let path = format!("/api/production/envelope?sentry_version=7&sentry_key={}", s.token);
    let (status, headers, resp) =
        request(s.addr, "POST", &path, &[("Content-Encoding", "gzip".into()), ("Content-Type", "text/plain;charset=UTF-8".into())], &gzip(&body1));
    assert_eq!(status, 200);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));
    assert_eq!(serde_json::from_slice::<Value>(&resp).unwrap(), json!({"id": "11111111111111111111111111111111"}));
    assert_eq!(s.wait_for_issues(1), 1);

    // A second occurrence of the same exception via Authorization: Bearer groups into the same issue!
    let body2 = build_sentry_envelope("22222222222222222222222222222222", "TypeError", "Cannot read properties of null (order #2)", "src/App.tsx", 99, "beta");
    let (status, _, _) = request(s.addr, "POST", "/api/1/envelope/", &[("Authorization", format!("Bearer {}", s.token))], &body2);
    assert_eq!(status, 200);

    let started = Instant::now();
    let occurrences = loop {
        let n: i64 = s.control.with(|c| c.query_row("SELECT occurrences FROM issues WHERE environment_id = ?", [s.env_id], |r| r.get(0))).unwrap();
        if n >= 2 || started.elapsed() > Duration::from_secs(10) {
            break n;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(occurrences, 2, "identical class + file + function groups into the same issue");
    let count: i64 = s.tenant().query_row("SELECT COUNT(*) FROM exceptions", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 2);
}

#[test]
fn cors_preflight_auth_errors_size_limits_and_malformed_envelopes() {
    let s = start(5, 0);

    // Unauthenticated CORS preflight OPTIONS succeeds with 204 and CORS headers.
    let (status, headers, body) =
        request(s.addr, "OPTIONS", "/api/1/envelope/", &[("Origin", "https://app.example.com".into()), ("Access-Control-Request-Method", "POST".into())], b"");
    assert_eq!(status, 204);
    assert!(body.is_empty());
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));
    assert!(header_val(&headers, "access-control-allow-methods").unwrap_or("").contains("POST"));
    assert!(header_val(&headers, "access-control-allow-headers").unwrap_or("").contains("X-Sentry-Auth"));

    // Missing or invalid token returns 401 with CORS header.
    let (status, headers, _) = request(s.addr, "POST", "/api/1/envelope/", &[], b"{}\n");
    assert_eq!(status, 401);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));

    let (status, _, _) = request(s.addr, "POST", "/api/1/envelope/?sentry_key=rw_badtoken", &[], b"{}\n");
    assert_eq!(status, 401);

    // Body > MAX_BYTES returns 413.
    let (status, headers, _) =
        request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token))], &vec![b'x'; MAX_BYTES + 1]);
    assert_eq!(status, 413);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));

    // Gzip bomb (small compressed body that inflates past MAX_BYTES) returns 413.
    let bomb = gzip(&vec![b' '; MAX_BYTES + 1024]);
    assert!(bomb.len() < 100 * 1024, "compressed bomb is tiny");
    let (status, headers, _) =
        request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token)), ("Content-Encoding", "gzip".into())], &bomb);
    assert_eq!(status, 413);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));

    // Bad-token attempts count toward IP rate limit and return 429 once full.
    let s_rl = start(2, 0);
    let bad = |xff: &str| request(s_rl.addr, "POST", "/api/1/envelope/?sentry_key=rw_bad", &[("X-Forwarded-For", xff.into())], b"{}\n").0;
    assert_eq!([bad("198.51.100.7"), bad("198.51.100.7"), bad("198.51.100.7")], [401, 401, 429]);

    // Malformed envelope returns 400.
    let (status, headers, body) =
        request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token))], b"not valid json\n");
    assert_eq!(status, 400);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));
    let err: Value = serde_json::from_slice(&body).unwrap();
    assert!(err["error"].as_str().unwrap().contains("bad envelope header"), "{err}");

    // Bad gzip returns 400.
    let (status, _, _) = request(
        s.addr,
        "POST",
        "/api/1/envelope/",
        &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token)), ("Content-Encoding", "gzip".into())],
        b"not gzip",
    );
    assert_eq!(status, 400);

    // Session-only envelope returns 200 without creating exceptions.
    let session_only = b"{\"sent_at\":\"2026-01-01T00:00:00Z\"}\n{\"type\":\"session\"}\n{\"sid\":\"s1\",\"status\":\"ok\"}\n";
    let (status, _, resp) = request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token))], session_only);
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&resp).unwrap(), json!({"id": ""}));

    // Paused environment answers 200 and stores nothing.
    s.control.conn().execute("UPDATE environments SET paused_at = '2026-01-01 00:00:00' WHERE id = ?", [s.env_id]).unwrap();
    let valid = build_sentry_envelope("33333333333333333333333333333333", "PausedError", "ignored", "src/main.rs", 1, "acme");
    let (status, _, resp) = request(s.addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={}", s.token))], &valid);
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_slice::<Value>(&resp).unwrap()["reason"], "paused");
    assert_eq!(s.wait_for_issues(0), 0);
}

#[test]
fn full_mounted_server_routes_sentry_envelope_past_web_api() {
    let dir = std::env::temp_dir().join(format!("rw-sentry-mounted-{}-{}", std::process::id(), rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = TempDir(dir.clone());
    let mut cfg = railwatch_server::config::Config::load().expect("config");
    cfg.data_dir = dir.clone();
    cfg.base_path.clear();
    cfg.secret_key_base = Some("a".repeat(64));
    let control = Arc::new(Control::open_with(&cfg.control_path(), true).unwrap());
    let token = control::new_token();
    control.create("mounted-env", &control::digest(&token), 30).unwrap();

    let (std_listener, addr) = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        l.set_nonblocking(true).unwrap();
        (l, a)
    };
    let c2 = control.clone();
    let cfg2 = cfg.clone();
    let d2 = dir.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let (tx, rx) = followups::channel();
            let tenants = Tenants::new(cfg2.tenants_dir(), Duration::from_secs(60), tx);
            let disk = tenants.disk();
            let hub = railwatch_server::web::cable::Hub::new();
            let jobs = railwatch_server::jobs::start(c2.clone(), cfg2.tenants_dir());
            tokio::spawn(followups::run_with(c2.clone(), rx, Some(hub.clone()), Some(jobs.background.clone())));
            let ingest_state = Arc::new(AppState {
                control: c2.clone(),
                tenants: tenants.clone(),
                ip_limit: FixedWindow::new(0),
                env_limit: FixedWindow::new(0),
                trust_proxy: false,
                trusted_proxies: Vec::new(),
                sourcemaps_dir: d2.join("sourcemaps"),
                cpu: Arc::new(tokio::sync::Semaphore::new(4)),
                disk,
            });
            let web_state = Arc::new(railwatch_server::web::WebState::new(c2, cfg2, tenants, hub).expect("web state"));
            let app = railwatch_server::web::mounted("", railwatch_server::web::router(web_state), http::router(ingest_state))
                .into_make_service_with_connect_info::<SocketAddr>();
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });

    let body = build_sentry_envelope("44444444444444444444444444444444", "MountedError", "boom", "src/lib.rs", 7, "acme");
    let (status, headers, resp) = request(addr, "POST", "/api/1/envelope/", &[("X-Sentry-Auth", format!("Sentry sentry_key={token}"))], &body);
    assert_eq!(status, 200);
    assert_eq!(header_val(&headers, "access-control-allow-origin"), Some("*"));
    assert_eq!(serde_json::from_slice::<Value>(&resp).unwrap(), json!({"id": "44444444444444444444444444444444"}));

    // /api/v1 still routes to the REST API (returns 401 JSON without an API token).
    let (api_status, _, _) = request(addr, "GET", "/api/v1/me", &[], b"");
    assert_eq!(api_status, 401);
}
