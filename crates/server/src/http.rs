//! The ingest HTTP API, mounted without any page middleware. Ports of
//! railwatch-cloud's Ingest::BaseController, RecordsController,
//! DeploysController and KamalController, plus the middleware in front of
//! them (IngestRequestBodyLimit, IngestRequestRateLimit). Status codes and
//! JSON bodies are the Rails ones; JSON bodies are encoded as Rails renders
//! them (html entities escaped).
//!
//! Order per request, as in Rails: body limit (413) -> IP limit (429) ->
//! route (404) -> authenticate (401) -> environment limit (429) -> action
//! (only a 404 or 401 counts toward the IP limit),
//! with the disk floor (503, storage::budget) before any action that writes.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use laravel::auth::{Authenticatable, RequestGuard};
use laravel::http::middleware::{LimitBody, LimitUploads, Timeout};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::control::{Control, Environment};
use crate::ingest::batch::{self, Meta};
use crate::ingest::payload::{self, MAX_BYTES};
use crate::ingest::receipt_headers::{self, ReceiptHeaders};
use crate::ingest::sentry_envelope::{self, EnvelopeError};
use crate::ingest::writer::WriteError;
use crate::rate_limit::FixedWindow;
use crate::rhash;
use crate::rjson::{self, Value, ruby};
use crate::tenants::{Job, Tenants};

pub struct Config {
    pub data_dir: PathBuf,
    pub rate_limit_ip: u64,
    pub rate_limit_env: u64,
    pub trust_proxy: bool,
}

pub struct AppState {
    pub control: Arc<Control>,
    pub tenants: Tenants,
    pub ip_limit: FixedWindow<IpAddr>,
    pub env_limit: FixedWindow<i64>,
    pub trust_proxy: bool,
    /// RAILWATCH_TRUSTED_PROXIES: further proxies of a chain (client_address).
    pub trusted_proxies: Vec<IpNet>,
    pub sourcemaps_dir: PathBuf,
    /// Bounds parse+map (CPU-bound) to one batch per core. Without it every
    /// in-flight request runs on the blocking pool at once and they all
    /// finish late together: p99 1.2 s at 32 in flight vs 0.13 s at 8.
    pub cpu: Arc<tokio::sync::Semaphore>,
    /// The disk budget's state (storage::budget, `Tenants::disk`): under
    /// min_free_bytes, or over max_data_bytes with nothing left to trim,
    /// writes are refused with 503.
    pub disk: Arc<crate::storage::budget::State>,
}

/// Expose just the ingestion and health routes at the root, even when
/// the web/API group is mounted elsewhere. Keep the query (Sentry DSN)
/// when canonicalizing a Rails format suffix or trailing slash.
pub async fn router(state: Arc<AppState>) -> Router {
    let app = state.control.application();
    app.boot().await.expect("boot Railwatch ingestion");
    let kernel = app.clone().into_router();
    Router::new().fallback(move |mut req: Request| {
        let kernel = kernel.clone();
        let ip = client_ip(&state, &req);
        req.extensions_mut().insert(ClientAddress(ip));
        req.extensions_mut().insert(state.clone());
        async move {
            let path = req.uri().path();
            if path != "/up" && !ingest_path(path) {
                return StatusCode::NOT_FOUND.into_response();
            }
            let canonical = canonical_path(path);
            if canonical != path {
                let mut uri = req.uri().clone().into_parts();
                let mut target = canonical.to_owned();
                if let Some(query) = req.uri().query() {
                    target.push('?');
                    target.push_str(query);
                }
                uri.path_and_query = Some(target.parse().expect("valid request target"));
                *req.uri_mut() = axum::http::Uri::from_parts(uri).expect("valid URI");
            }
            normalize_wire_method(&mut req);
            kernel.oneshot(req).await.unwrap_or_else(|never| match never {})
        }
    })
}

/// Rails renders `render json:` with Active Support's escaping encoder.
fn json(status: StatusCode, value: Value) -> Response {
    let body = rjson::generate_escaped(&value).expect("response JSON is always valid UTF-8");
    (status, [(header::CONTENT_TYPE, "application/json; charset=utf-8")], body).into_response()
}

fn with_retry_after(mut r: Response, seconds: u64) -> Response {
    r.headers_mut().insert(header::RETRY_AFTER, seconds.into());
    r
}

fn rate_limited() -> Response {
    with_retry_after(json(StatusCode::TOO_MANY_REQUESTS, rhash! {"error" => "rate limit exceeded", "retry_after" => 60i64}), 60)
}

fn internal_error() -> Response {
    json(StatusCode::INTERNAL_SERVER_ERROR, rhash! {"error" => "internal server error"})
}

fn busy() -> Response {
    with_retry_after(json(StatusCode::SERVICE_UNAVAILABLE, rhash! {"error" => "database busy", "retry_after" => 15i64}), 15)
}

/// Below min_free_bytes, or over max_data_bytes: the gem keeps the batch
/// and retries later.
fn disk_refused(why: crate::storage::budget::Refusal) -> Response {
    let error = match why {
        crate::storage::budget::Refusal::LowSpace => "disk almost full",
        crate::storage::budget::Refusal::OverBudget => "telemetry over max_data_bytes",
    };
    with_retry_after(json(StatusCode::SERVICE_UNAVAILABLE, rhash! {"error" => error, "retry_after" => 60i64}), 60)
}

fn too_large() -> Response {
    json(StatusCode::PAYLOAD_TOO_LARGE, rhash! {"error" => "body too large"})
}

fn bad_request(message: impl Into<String>) -> Response {
    json(StatusCode::BAD_REQUEST, rhash! {"error" => message.into()})
}

fn is_sentry_envelope_path(path: &str) -> bool {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let Some(rest) = trimmed.strip_prefix("/api/") else {
        return false;
    };
    let Some((project_id, tail)) = rest.split_once('/') else {
        return false;
    };
    // `/api/v1/*` is reserved for Railwatch's REST API (`web::api::routes`).
    tail == "envelope"
        && !project_id.is_empty()
        && project_id != "v1"
        && project_id.len() <= 128
        && project_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn ingest_path(path: &str) -> bool {
    path == "/ingest" || path.starts_with("/ingest.") || path.starts_with("/ingest/") || is_sentry_envelope_path(path)
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Records,
    Ping,
    Deploys,
    Kamal,
    Sourcemaps,
    SentryEnvelope,
}

// The gem accepts .format and one trailing slash. Sourcemaps only
// accept a trailing slash. Unknown paths still pass through the IP limit.
fn canonical_path(path: &str) -> &str {
    let path = path.strip_suffix('/').unwrap_or(path);
    let base = match path.rsplit_once('.') {
        Some((b, f)) if !f.contains('/') && !f.is_empty() && b != "/ingest/sourcemaps" => b,
        _ => path,
    };
    // No valid ingest path has escapes. Keep malformed bytes away from
    // Laravel's UTF-8 parameter decoder so the counted fallback sees them.
    if base.starts_with("/ingest.") || base == "/ingest/" || base.contains('%') { "/ingest/unknown" } else { base }
}

const ENDPOINTS: &[(&str, Method, Action)] = &[
    ("/ingest", Method::POST, Action::Records),
    ("/ingest/ping", Method::GET, Action::Ping),
    ("/ingest/deploys", Method::POST, Action::Deploys),
    ("/ingest/kamal", Method::POST, Action::Kamal),
    ("/ingest/sourcemaps", Method::POST, Action::Sourcemaps),
    ("/api/{project_id}/envelope", Method::POST, Action::SentryEnvelope),
];

// Laravel's any() omits TRACE and CONNECT. Railwatch (like the Rails
// client contract) handles method misses in the endpoint, including the
// ingest limit and the API's format-specific 404 page.
pub(crate) const WIRE_METHODS: &[Method] =
    &[Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::OPTIONS, Method::TRACE, Method::CONNECT];

/// Laravel only dispatches standard methods. Map an extension method
/// to the same unsupported-method handler as TRACE on these wire routes.
pub(crate) fn normalize_wire_method(req: &mut Request) {
    if !WIRE_METHODS.contains(req.method()) {
        *req.method_mut() = Method::TRACE;
    }
}

pub(crate) fn routes(route: &mut laravel::routing::Router) {
    // read_bounded enforces both wire and decompressed sizes. The gem
    // needs the committed receipt even if a slow write takes over 30s.
    route.middleware((LimitBody::none(), LimitUploads::none(), Timeout::none())).group(|route| {
        route.on(WIRE_METHODS, "/up", health);
        for &(path, ref method, action) in ENDPOINTS {
            // An unsupported method is a counted 404, including HEAD on ping.
            route.on(WIRE_METHODS, path, move |Extension(state): Extension<Arc<AppState>>, req: Request| async move {
                let selected = (req.method() == method).then_some(action);
                let sentry = action == Action::SentryEnvelope;
                let response = dispatch(state, req, selected, sentry).await;
                if sentry { with_sentry_cors(response) } else { response }
            });
        }
        route.on(WIRE_METHODS, "/ingest/{*rest}", |Extension(state): Extension<Arc<AppState>>, req: Request| dispatch(state, req, None, false));
    });
}

fn with_sentry_cors(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("Retry-After"));
    r
}

fn sentry_preflight() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    let h = r.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("POST, OPTIONS"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Content-Encoding, Authorization, X-Sentry-Auth, Sentry-Trace, Baggage, X-Requested-With"),
    );
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
    r
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .map(|v| v.as_bytes())
        .and_then(|v| v.strip_prefix(b"Bearer "))
        .filter(|t| !t.is_empty() && !t.iter().any(|b| b.is_ascii_whitespace()))
        .and_then(|t| std::str::from_utf8(t).ok())
        .map(str::to_string)
}

fn sentry_header_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("x-sentry-auth")?.to_str().ok()?.trim();
    // Strip optional case-insensitive `Sentry ` scheme prefix.
    let params = match raw.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("sentry") => rest.trim(),
        _ => raw,
    };
    for part in params.split(',') {
        let Some((k, v)) = part.split_once('=') else { continue };
        if k.trim().eq_ignore_ascii_case("sentry_key") {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
            if !v.is_empty() && !v.bytes().any(|b| b.is_ascii_whitespace()) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn sentry_query_token(query: Option<&str>) -> Option<String> {
    let q = query?;
    for (k, v) in form_urlencoded::parse(q.as_bytes()) {
        if k == "sentry_key" && !v.is_empty() && !v.bytes().any(|b| b.is_ascii_whitespace()) {
            return Some(v.into_owned());
        }
    }
    None
}

fn sentry_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    sentry_header_token(headers).or_else(|| bearer_token(headers)).or_else(|| sentry_query_token(query))
}

impl Authenticatable for Environment {
    type Id = i64;
    fn auth_id(&self) -> i64 {
        self.id
    }
    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct IngestGuard(Action);

impl RequestGuard for IngestGuard {
    type User = Environment;
    async fn user(&self, request: &mut laravel::http::Request) -> laravel::Result<Option<Environment>> {
        let sentry = self.0 == Action::SentryEnvelope;
        let token = if sentry { sentry_token(request.headers(), request.uri().query()) } else { bearer_token(request.headers()) };
        let Some(token) = token.filter(|value| !value.is_empty()) else { return Ok(None) };
        let state = request.extension::<Arc<AppState>>().expect("ingest state");
        state.control.ingest_identity(&token, sentry).await
    }
}

async fn health(Extension(state): Extension<Arc<AppState>>, req: Request) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        // Healthy only if the control database answers (one small read),
        // so a wedged process fails its health check and gets restarted.
        let control = state.control.clone();
        if !matches!(tokio::task::spawn_blocking(move || control.answers()).await, Ok(true)) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!DOCTYPE html><html><body style=\"background-color: green\"></body></html>",
        )
            .into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn dispatch(state: Arc<AppState>, req: Request, action: Option<Action>, is_sentry: bool) -> Response {
    // IngestRequestBodyLimit: a declared length over the cap is refused
    // before anything else.
    let declared: Option<u64> = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    if declared.is_some_and(|n| n > MAX_BYTES as u64) {
        return too_large();
    }

    // IngestRequestRateLimit, keyed by the client address. Only requests
    // that fail to authenticate (no route, no or a wrong token) count, so
    // tenants sharing an egress address (a PaaS, CI, a NAT) never use up
    // each other's; authenticated ones count per environment below.
    let ip = crate::rate_limit::network(client_ip(&state, &req));
    if state.ip_limit.full(&ip) {
        return rate_limited();
    }

    // Browser Sentry SDKs send an unauthenticated CORS preflight before POSTing.
    if is_sentry && *req.method() == Method::OPTIONS {
        return sentry_preflight();
    }

    let Some(action) = action else {
        state.ip_limit.exceeded(&ip);
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut request = laravel::http::Request::from_http(req);
    let env = match IngestGuard(action).user(&mut request).await {
        Ok(env) => env,
        Err(error) => {
            tracing::error!(%error, "ingest environment lookup failed");
            return internal_error();
        }
    };
    let (parts, body) = request.into_http().into_parts();
    let headers = parts.headers;
    let Some(env) = env else {
        state.ip_limit.exceeded(&ip);
        return StatusCode::UNAUTHORIZED.into_response();
    };

    if state.env_limit.exceeded(&env.id) {
        return rate_limited();
    }
    if action != Action::Ping
        && let Err(why) = state.disk.admit(env.account_id).await
    {
        return disk_refused(why);
    }

    // The body, capped while reading (a client may lie about its length or
    // send it chunked).
    let raw = match read_bounded(body).await {
        Ok(b) => b,
        Err(BodyError::TooLarge) => return too_large(),
        Err(BodyError::Io) => return bad_request("bad request"),
    };

    match action {
        Action::Records => records(&state, env, &headers, raw, declared).await,
        Action::Ping => json(StatusCode::OK, rhash! {"ok" => true, "environment" => env.slug.clone(), "retention_days" => env.retention_days}),
        Action::Deploys => deploys(&state, env, &headers, &raw).await,
        Action::Kamal => kamal(&state, env, &headers, &raw).await,
        Action::Sourcemaps => sourcemaps(&state, env, &headers, raw).await,
        Action::SentryEnvelope => sentry_envelope_ingest(&state, env, &headers, raw, declared).await,
    }
}

// Resolve the address at the socket boundary. Laravel sanitizes forwarded
// headers before middleware, while Railwatch has its own trusted-hop policy.
#[derive(Clone, Copy)]
pub(crate) struct ClientAddress(pub IpAddr);

fn client_ip(state: &AppState, req: &Request) -> IpAddr {
    client_address(req, state.trust_proxy, &state.trusted_proxies)
}

/// The client address of a request, for the web pages and ingest alike.
/// Without `trust_proxy`: the TCP peer. With it, X-Forwarded-For is read
/// only when the peer is the proxy in front (loopback or a private
/// address), so a client that reaches the port directly cannot choose its
/// own address. The client is then the RIGHT-MOST entry: the address that
/// proxy saw and appended. Every entry to its left was written by someone
/// else (the client included) and is never believed, even when it is
/// private: a LAN client's own entry must not be skipped as "a proxy", or
/// the forged public address before it would become its identity.
///
/// `trusted_proxies` (RAILWATCH_TRUSTED_PROXIES) names the further proxies
/// of a chain (a CDN, then Caddy): right-most entries that are one of them
/// are skipped, and the next one is the client. Never inferred from "is
/// private".
pub fn client_address(req: &Request, trust_proxy: bool, trusted_proxies: &[IpNet]) -> IpAddr {
    if let Some(ClientAddress(ip)) = req.extensions().get::<ClientAddress>() {
        return *ip;
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()).unwrap_or(IpAddr::from([127, 0, 0, 1]));
    if !trust_proxy || !req.headers().contains_key("x-forwarded-for") {
        return canonical(peer);
    }
    let xff = req.headers().get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
    forwarded_client(peer, Some(xff.as_str()), trusted_proxies)
}

fn forwarded_client(peer: IpAddr, xff: Option<&str>, trusted_proxies: &[IpNet]) -> IpAddr {
    let peer = canonical(peer);
    let Some(xff) = xff.filter(|_| local(&peer) || in_any(&peer, trusted_proxies)) else { return peer };
    let hops: Vec<IpAddr> =
        xff.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| s.parse().ok().map(canonical)).collect::<Option<Vec<_>>>().unwrap_or_default();
    hops.iter().rev().find(|ip| !in_any(ip, trusted_proxies)).copied().unwrap_or(peer)
}

/// A network a proxy may be on: an address with its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpNet {
    /// `10.0.0.5`, `10.0.0.0/8`, `fd00::/8`.
    pub fn parse(s: &str) -> Option<IpNet> {
        let (a, p) = s.trim().split_once('/').map_or((s.trim(), None), |(a, p)| (a, Some(p)));
        let addr = canonical(a.parse().ok()?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse().ok().filter(|p: &u8| *p <= max)?,
            None => max,
        };
        Some(IpNet { addr, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let keep = |bits: u32| if self.prefix == 0 { 0 } else { !0u128 << (bits - u32::from(self.prefix)) };
        match (self.addr, canonical(*ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = keep(32) as u32;
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = keep(128);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn in_any(ip: &IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|n| n.contains(ip))
}

/// An IPv4-mapped IPv6 address (a dual-stack socket's view of an IPv4
/// peer) as the IPv4 address it is.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Loopback and private networks: where the proxy in front connects from.
fn local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

enum BodyError {
    TooLarge,
    Io,
}

async fn read_bounded(body: Body) -> Result<Bytes, BodyError> {
    use http_body_util::BodyExt;
    let limited = http_body_util::Limited::new(body, MAX_BYTES);
    match limited.collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() => Err(BodyError::TooLarge),
        Err(_) => Err(BodyError::Io),
    }
}

struct RequestHeaders<'a>(&'a HeaderMap);

impl receipt_headers::Headers for RequestHeaders<'_> {
    fn header(&self, suffix: &str) -> Option<&[u8]> {
        self.0.get(format!("x-railwatch-{suffix}")).map(|v| v.as_bytes())
    }
}

fn ingest_header<'a>(headers: &'a HeaderMap, suffix: &str) -> Option<&'a [u8]> {
    headers.get(format!("x-railwatch-{suffix}")).map(|v| v.as_bytes())
}

fn current_month() -> String {
    crate::control::month_of(crate::time::now_micros())
}

// ---------------------------------------------------------------------------
// RecordsController#create

async fn records(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: Bytes, declared: Option<u64>) -> Response {
    let receipt = match ReceiptHeaders::from(&RequestHeaders(headers)) {
        Ok(r) => r,
        Err(e) => return bad_request(e.0),
    };
    let gzip = payload::gzip(headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()));
    match receipt {
        None => create_direct(state, env, headers, raw, gzip, declared).await,
        Some(r) => create_receipted(state, env, headers, raw, gzip, declared, r).await,
    }
}

fn meta(headers: &HeaderMap, declared: Option<u64>) -> Meta {
    Meta {
        dropped_by_client: batch::string_to_i(ingest_header(headers, "Dropped").unwrap_or(b"")),
        backpressure_factor: batch::normalize_backpressure_factor(ingest_header(headers, "Backpressure-Factor")),
        bytes: Value::Int(declared.map(|n| n as i64).unwrap_or(0)),
        gem_version: ingest_header(headers, "Version").map(<[u8]>::to_vec),
        received_at_micros: crate::time::now_micros(),
    }
}

async fn create_direct(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: Bytes, gzip: bool, declared: Option<u64>) -> Response {
    if env.paused {
        return json(StatusCode::OK, rhash! {"accepted" => 0i64, "rejected" => 0i64, "reason" => "paused"});
    }
    if env.quota_exhausted(&current_month()) {
        return json(StatusCode::PAYMENT_REQUIRED, rhash! {"accepted" => 0i64, "rejected" => 0i64, "reason" => "quota"});
    }
    let meta = meta(headers, declared);
    let floor = env.ingest_floor(meta.received_at());
    let permit = state.cpu.clone().acquire_owned().await.expect("cpu semaphore closed");
    let prepared = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let records = payload::parse_bytes(&raw, gzip)?;
        Ok::<_, payload::Malformed>(batch::map_all(records, floor, meta, None))
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(m)) => return bad_request(m.0),
        Err(_) => return internal_error(),
    };
    let rejections = prepared.rejections.clone();
    match write(state, &env, prepared).await {
        Ok(w) => {
            json(StatusCode::OK, rhash! {"accepted" => w.accepted, "rejected" => rejections.len(), "rejections" => batch::rejections_value(&rejections, 10)})
        }
        Err(e) => write_error(&env, e),
    }
}

fn write_error(env: &Environment, e: WriteError) -> Response {
    match e {
        WriteError::Busy => {
            tracing::warn!(env = env.slug, "ingest busy");
            busy()
        }
        WriteError::Expired => json(StatusCode::GONE, rhash! {"error" => "delivery id is too old to accept"}),
        WriteError::Internal(m) => {
            tracing::error!(env = env.slug, error = m, "ingest failed");
            internal_error()
        }
        WriteError::DuplicateReceipt => internal_error(),
    }
}

async fn write(state: &Arc<AppState>, env: &Environment, prepared: batch::Prepared) -> Result<crate::ingest::writer::Written, WriteError> {
    // Batch#write_receipt! re-reads the floor inside the transaction; the
    // control row is read here, right before the hand-off.
    let gc_floor = match prepared.receipt {
        Some(_) => {
            // Re-read the watermark alone. Repeating authentication's
            // account-wide monthly usage sum here delayed large tenants.
            let id = env.id;
            match laravel::db::query!("SELECT ingest_followup_gc_before FROM environments WHERE id = {id}").scalar::<String>().await {
                Ok(Some(floor)) => crate::time::parse_db_time(&floor).unwrap_or(0),
                Ok(None) => return Err(WriteError::Internal("environment vanished".into())),
                Err(e) => return Err(WriteError::Internal(e.to_string())),
            }
        }
        None => 0,
    };
    let (tx, rx) = oneshot::channel();
    state.tenants.send(env.id, &env.slug, Job::Write { batch: Box::new(prepared), gc_floor_micros: gc_floor, reply: tx });
    rx.await.unwrap_or_else(|_| Err(WriteError::Internal("writer stopped".into())))
}

#[allow(clippy::too_many_arguments)]
async fn create_receipted(
    state: &Arc<AppState>,
    env: Environment,
    headers: &HeaderMap,
    raw: Bytes,
    gzip: bool,
    declared: Option<u64>,
    receipt: ReceiptHeaders,
) -> Response {
    let digest = receipt_headers::hex(&Sha256::digest(&raw));
    if digest != receipt.body_sha256 {
        return bad_request("body digest mismatch");
    }
    // A delivery already committed is acknowledged before anything that
    // could turn it away.
    match lookup(state, &env, &receipt).await {
        Ok(Some(stored)) => return acknowledge_duplicate(stored, &receipt),
        Ok(None) => {}
        Err(_) => return internal_error(),
    }
    if let Some(refusal) = refuse_new(&env, &receipt) {
        return refusal;
    }
    let meta = meta(headers, declared);
    let floor = env.ingest_floor(meta.received_at());
    let attrs = receipt.to_attributes();
    let permit = state.cpu.clone().acquire_owned().await.expect("cpu semaphore closed");
    let prepared = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let records = payload::parse_bytes(&raw, gzip)?;
        Ok::<_, payload::Malformed>(batch::map_all(records, floor, meta, Some(attrs)))
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(m)) => return bad_request(m.0),
        Err(_) => return internal_error(),
    };
    let rejections = prepared.rejections.clone();
    match write(state, &env, prepared).await {
        Ok(w) => {
            let stored = rhash! {"accepted" => w.accepted, "rejected" => rejections.len(), "rejections" => batch::rejections_value(&rejections, 10)};
            json(StatusCode::OK, ack(&stored, "committed", &receipt, w.committed_at_micros.map(crate::time::iso8601_6)))
        }
        // Two senders raced with the same delivery: the winner's receipt
        // is the answer.
        Err(WriteError::DuplicateReceipt) => match lookup(state, &env, &receipt).await {
            Ok(Some(stored)) => acknowledge_duplicate(stored, &receipt),
            _ => internal_error(),
        },
        Err(e) => write_error(&env, e),
    }
}

async fn lookup(state: &Arc<AppState>, env: &Environment, r: &ReceiptHeaders) -> Result<Option<crate::tenants::StoredReceipt>, String> {
    let (tx, rx) = oneshot::channel();
    state.tenants.send(env.id, &env.slug, Job::LookupReceipt { producer_id: r.producer_id.clone(), delivery_id: r.delivery_id.clone(), reply: tx });
    rx.await.unwrap_or_else(|_| Err("writer stopped".into()))
}

fn acknowledge_duplicate(stored: crate::tenants::StoredReceipt, r: &ReceiptHeaders) -> Response {
    if stored.body_sha256 != r.body_sha256 || stored.metadata_sha256 != r.metadata_sha256 {
        return json(StatusCode::CONFLICT, rhash! {"error" => "delivery id already used for different content"});
    }
    let ack_value = rjson::parse(stored.ack.as_bytes()).unwrap_or(Value::Nil);
    let committed = crate::time::parse_db_time(&stored.committed_at).map(crate::time::iso8601_6);
    json(StatusCode::OK, ack(&ack_value, "already_committed", r, committed))
}

/// RecordsController#refuse_new: permanent reasons first.
fn refuse_new(env: &Environment, r: &ReceiptHeaders) -> Option<Response> {
    let now = crate::time::now_micros();
    if r.too_new(now) {
        let body = rhash! {"disposition" => "deferred", "reason" => "clock skew", "accepted" => 0i64, "rejected" => 0i64};
        return Some(with_retry_after(json(StatusCode::SERVICE_UNAVAILABLE, body), receipt_headers::MAX_FUTURE_SECONDS as u64));
    }
    if r.too_old(now) || r.created_at_micros() < env.ingest_followup_gc_before {
        return Some(json(StatusCode::GONE, rhash! {"error" => "delivery id is too old to accept"}));
    }
    if env.paused {
        return Some(json(StatusCode::OK, rhash! {"disposition" => "deferred", "reason" => "paused", "accepted" => 0i64, "rejected" => 0i64}));
    }
    if env.quota_exhausted(&current_month()) {
        return Some(json(StatusCode::PAYMENT_REQUIRED, rhash! {"disposition" => "deferred", "reason" => "quota", "accepted" => 0i64, "rejected" => 0i64}));
    }
    None
}

/// RecordsController#ack
fn ack(stored: &Value, disposition: &str, r: &ReceiptHeaders, committed_at: Option<String>) -> Value {
    let int = |v: &Value| match v {
        Value::Int(i) => *i,
        _ => 0,
    };
    let rejections = match stored.get("rejections") {
        Value::Array(a) => Value::Array(a.iter().take(10).cloned().collect()),
        Value::Nil => Value::Array(vec![]),
        other => Value::Array(vec![other.clone()]),
    };
    rhash! {
        "disposition" => disposition,
        "producer_id" => r.producer_id.clone(),
        "delivery_id" => r.delivery_id.clone(),
        "body_sha256" => r.body_sha256.clone(),
        "metadata_sha256" => r.metadata_sha256.clone(),
        "committed_at" => committed_at,
        "accepted" => int(stored.get("accepted")),
        "rejected" => int(stored.get("rejected")),
        "rejections" => rejections,
    }
}

// ---------------------------------------------------------------------------
// Deploys, Kamal, Sourcemaps

/// ActionDispatch's JSON params: the body parsed as a Hash when the request
/// says it is JSON. Anything else is no params.
fn json_params(headers: &HeaderMap, raw: &[u8]) -> Result<Value, Box<Response>> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.contains("json") || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Hash(rjson::Hash::new()));
    }
    match rjson::parse(raw) {
        Ok(v @ Value::Hash(_)) => Ok(v),
        // A JSON array lands under params[:_json]; nothing the controllers read.
        Ok(_) => Ok(Value::Hash(rjson::Hash::new())),
        Err(_) => Err(Box::new(bad_request("bad request"))),
    }
}

/// BaseController#bounded_string
fn bounded_string(value: &Value, length: usize) -> String {
    let s = ruby::to_s(value);
    let s = crate::ingest::mapper::sanitize_string(&s);
    let s = if s.len() <= length {
        s
    } else {
        let cut = &s[..length];
        let valid = std::str::from_utf8(cut).map(|_| cut.len()).unwrap_or_else(|e| e.valid_up_to());
        cut[..valid].to_vec()
    };
    // Parameters arrive as Strings; a Hash or Array to_s is its inspect.
    String::from_utf8(s).unwrap_or_default()
}

fn presence(s: String) -> Option<String> {
    if ruby::blank(s.as_bytes()) { None } else { Some(s) }
}

async fn deploys(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: &[u8]) -> Response {
    if let Some(refused) = not_ingesting(&env) {
        return refused;
    }
    let params = match json_params(headers, raw) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    // params.require(:deploy): missing or blank is ParameterMissing, a 400.
    if !params.get("deploy").present() {
        return bad_request("param is missing or the value is empty or invalid: deploy");
    }
    let deploy = bounded_string(params.get("deploy"), 128);
    if ruby::blank(deploy.as_bytes()) {
        return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "Deploy can't be blank"});
    }
    let opt = |k: &str, n: usize| presence(bounded_string(params.get(k), n));
    let url = opt("url", 1024);
    // An explicit timestamp sets deployed_at; without one save_deploy keeps
    // an existing deploy's and stamps a new one now.
    let deployed_at = if params.get("timestamp").present() {
        match deploy_time(&bounded_string(params.get("timestamp"), 64), crate::time::now_micros()) {
            Some(t) => Some(t),
            None => return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "Deployed at can't be blank"}),
        }
    } else {
        None
    };
    if let Some(u) = &url
        && !web_url(u)
    {
        return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "Url must be a single http:// or https:// URL"});
    }
    let commits: Vec<Value> = match params.get("commits") {
        Value::Array(list) => list
            .iter()
            .take(50)
            .filter_map(|c| {
                let sha = bounded_string(c.get("sha"), 64);
                if ruby::blank(sha.as_bytes()) {
                    return None;
                }
                Some(rhash! {
                    "sha" => sha,
                    "author" => presence(bounded_string(c.get("author"), 120)),
                    "message" => presence(bounded_string(c.get("message"), 500)),
                    "at" => presence(bounded_string(c.get("at"), 64)),
                })
            })
            .collect(),
        _ => vec![],
    };
    let mut detail = rjson::Hash::new();
    for k in ["performer", "destination", "service"] {
        if let Some(v) = presence(bounded_string(params.get(k), 255)) {
            detail.insert(k.as_bytes().to_vec(), Value::from(v));
        }
    }
    let record = DeployRecord {
        deploy: deploy.clone(),
        r#ref: opt("ref", 128),
        name: opt("name", 255),
        url,
        server: opt("server", 255),
        deployed_at,
        previous_ref: opt("previous_ref", 128),
        commits,
        detail: Value::Hash(detail),
    };
    let control = state.control.clone();
    let env_id = env.id;
    match tokio::task::spawn_blocking(move || save_deploy(&control, env_id, record)).await {
        Ok(Ok(())) => json(StatusCode::CREATED, rhash! {"ok" => true, "deploy" => deploy}),
        _ => internal_error(),
    }
}

struct DeployRecord {
    deploy: String,
    r#ref: Option<String>,
    name: Option<String>,
    url: Option<String>,
    server: Option<String>,
    /// None: keep the existing deploy's, or now for a new one.
    deployed_at: Option<i64>,
    previous_ref: Option<String>,
    commits: Vec<Value>,
    detail: Value,
}

/// Deploys an environment keeps in the control database every account
/// shares. Readers take the newest 10 to 100 (the deploys page 100, the API
/// and MCP 50); older ones are deleted when a new one is saved.
pub const MAX_DEPLOYS_PER_ENVIRONMENT: i64 = 500;

/// Deploy find_or_initialize_by + save!, with its before_validation hooks
/// (assign_previous_ref, trim_commits), keeping only the environment's
/// MAX_DEPLOYS_PER_ENVIRONMENT newest.
fn save_deploy(control: &Control, env_id: i64, mut d: DeployRecord) -> rusqlite::Result<()> {
    use rusqlite::OptionalExtension;
    let mut guard = control.conn();
    let conn = guard.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let deployed_at = match d.deployed_at {
        Some(t) => crate::time::quoted_date_micros(t),
        None => conn
            .query_row("SELECT deployed_at FROM deploys WHERE environment_id = ? AND deploy = ?", rusqlite::params![env_id, d.deploy], |r| r.get(0))
            .optional()?
            .unwrap_or_else(|| crate::time::quoted_date_micros(crate::time::now_micros())),
    };
    if d.previous_ref.is_none() {
        d.previous_ref = conn
            .query_row(
                "SELECT ref FROM deploys WHERE environment_id = ? AND deployed_at < ? AND deploy != ? ORDER BY deployed_at DESC LIMIT 1",
                rusqlite::params![env_id, deployed_at, d.deploy],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
    }
    if let Some(prev) = d.previous_ref.as_deref().filter(|p| !p.is_empty())
        && let Some(i) = d.commits.iter().position(|c| ruby::to_s(c.get("sha")).starts_with(prev.as_bytes()))
    {
        d.commits.truncate(i);
    }
    let now = crate::time::quoted_date_micros(crate::time::now_micros());
    let commits = rjson::generate(&Value::Array(d.commits)).unwrap_or_else(|_| "[]".into());
    let detail = rjson::generate(&d.detail).unwrap_or_else(|_| "{}".into());
    conn.execute(
        "INSERT INTO deploys (environment_id, deploy, ref, name, url, server, previous_ref, deployed_at, commits, detail, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
         ON CONFLICT (environment_id, deploy) DO UPDATE SET ref = excluded.ref, name = excluded.name, url = excluded.url,
           server = excluded.server, previous_ref = excluded.previous_ref, deployed_at = excluded.deployed_at,
           commits = excluded.commits, detail = excluded.detail, updated_at = excluded.updated_at",
        rusqlite::params![env_id, d.deploy, d.r#ref, d.name, d.url, d.server, d.previous_ref, deployed_at, commits, detail, now],
    )?;
    conn.execute(
        "DELETE FROM deploys WHERE environment_id = ?1 AND id NOT IN
           (SELECT id FROM deploys WHERE environment_id = ?1 ORDER BY deployed_at DESC, id DESC LIMIT ?2)",
        rusqlite::params![env_id, MAX_DEPLOYS_PER_ENVIRONMENT],
    )?;
    conn.execute("UPDATE environments SET last_seen_at = ? WHERE id = ?", rusqlite::params![now, env_id])?;
    conn.commit()
}

/// Time.zone.parse for the shapes deploy hooks send (ISO 8601 with or
/// without offset, "YYYY-MM-DD HH:MM[:SS]"). nil for anything unparseable.
/// A subset of Ruby's Date._parse; see docs/DIFFERENCES.md.
fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let (main, offset_secs) = split_offset(s);
    let main = main.replace('T', " ");
    let (date, time) = main.split_once(' ').unwrap_or((main.as_str(), "00:00:00"));
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let mi: i64 = t.next().unwrap_or("0").parse().ok()?;
    let se: i64 = t.next().unwrap_or("0").parse().ok()?;
    if h > 24 || mi > 59 || se > 60 {
        return None;
    }
    let usec: i64 = if frac.is_empty() {
        0
    } else {
        let digits: String = frac.chars().take(6).collect();
        format!("{digits:0<6}").parse().ok()?
    };
    // Any i64 year parses; keep days_from_civil's own arithmetic in range
    // and let the checked steps below refuse what doesn't fit in micros.
    if y.unsigned_abs() > 1_000_000_000 {
        return None;
    }
    let days = crate::time::days_from_civil(y, m, day);
    let secs = days.checked_mul(86_400)?.checked_add(h * 3600 + mi * 60 + se)?.checked_sub(offset_secs)?;
    secs.checked_mul(1_000_000)?.checked_add(usec)
}

/// Earliest deploy `timestamp` accepted: 2000-01-01 00:00 UTC, in micros.
const EARLIEST_DEPLOY: i64 = 946_684_800_000_000;

/// A deploy `timestamp`: parseable and between 2000 and a day past `now`.
/// Deploys may be backfilled, so the floor is generous, but the release page
/// reads (and charts) the window from a deploy to the next one, so a year
/// 0001 or 9999 deploy is refused like an unparseable one.
fn deploy_time(s: &str, now: i64) -> Option<i64> {
    parse_time(s).filter(|t| (EARLIEST_DEPLOY..=now.saturating_add(86_400_000_000)).contains(t))
}

/// Splits a trailing "Z", " UTC" or "+hh:mm"/"-hh:mm" off. Byte-safe: the
/// input is client text and may hold multibyte characters anywhere.
fn split_offset(s: &str) -> (&str, i64) {
    if let Some(stripped) = s.strip_suffix('Z').or_else(|| s.strip_suffix(" UTC")) {
        return (stripped, 0);
    }
    if let Some(cut) = s.len().checked_sub(6)
        && cut > 0
        && let [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] = s.as_bytes()[cut..]
        && [h1, h2, m1, m2].iter().all(u8::is_ascii_digit)
    {
        let h = ((h1 - b'0') * 10 + (h2 - b'0')) as i64;
        let m = ((m1 - b'0') * 10 + (m2 - b'0')) as i64;
        let sign = if sign == b'-' { -1 } else { 1 };
        // The six bytes are ASCII, so `cut` is a char boundary.
        return (&s[..cut], sign * (h * 3600 + m * 60));
    }
    (s, 0)
}

/// Deploy#url_is_a_web_address: one http(s) URL with a host, no spaces.
pub(crate) fn web_url(u: &str) -> bool {
    if u.chars().any(char::is_whitespace) {
        return false;
    }
    let rest = if let Some(r) = u.strip_prefix("http://") {
        r
    } else if let Some(r) = u.strip_prefix("https://") {
        r
    } else {
        let lower = u.to_ascii_lowercase();
        match lower.split_once("://") {
            Some(("http" | "https", _)) => &u[u.find("://").unwrap() + 3..],
            _ => return false,
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    !host.is_empty()
}

async fn kamal(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: &[u8]) -> Response {
    if let Some(refused) = not_ingesting(&env) {
        return refused;
    }
    let params = match json_params(headers, raw) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let list = |v: &Value, length: usize| -> Vec<String> {
        let items: Vec<Value> = match v {
            Value::Nil => vec![],
            Value::Array(a) => a.clone(),
            other => vec![other.clone()],
        };
        let mut out: Vec<String> =
            items.iter().take(100).map(|i| bounded_string(i, length).trim().to_string()).filter(|s| !ruby::blank(s.as_bytes())).collect();
        let mut seen = std::collections::HashSet::new();
        out.retain(|s| seen.insert(s.clone()));
        out.sort();
        out
    };
    let string = |k: &str, n: usize| presence(bounded_string(params.get(k), n));
    let hosts = list(params.get("hosts"), 255);
    let to_values = |v: &[String]| Value::Array(v.iter().cloned().map(Value::from).collect());
    let config = rhash! {
        "version" => string("version", 128),
        "roles" => to_values(&list(params.get("roles"), 64)),
        "performer" => string("performer", 255),
        "destination" => string("destination", 128),
        "service" => string("service", 255),
        "recorded_at" => string("recorded_at", 64),
        "hosts" => to_values(&hosts),
        "command" => string("command", 64),
        "subcommand" => string("subcommand", 64),
        "received_at" => crate::time::iso8601(crate::time::now_micros().div_euclid(1_000_000)),
    };
    let hosts_json = rjson::generate(&to_values(&hosts)).unwrap_or_else(|_| "[]".into());
    let config_json = rjson::generate(&config).unwrap_or_else(|_| "{}".into());
    let control = state.control.clone();
    let id = env.id;
    let now = crate::time::quoted_date_micros(crate::time::now_micros());
    let saved = tokio::task::spawn_blocking(move || {
        control.set_kamal(id, &hosts_json, &config_json)?;
        control.touch_last_seen(id, &now)
    })
    .await;
    match saved {
        Ok(Ok(())) => json(StatusCode::CREATED, rhash! {"ok" => true, "hosts" => to_values(&hosts)}),
        _ => internal_error(),
    }
}

/// The refusal for an environment that is paused or over its quota, for
/// the actions that write outside the telemetry batch path (deploy and
/// Kamal markers, source maps): nothing is stored in either state.
fn not_ingesting(env: &Environment) -> Option<Response> {
    if env.paused {
        return Some(json(StatusCode::CONFLICT, rhash! {"error" => "environment is paused"}));
    }
    if env.quota_exhausted(&current_month()) {
        return Some(json(StatusCode::PAYMENT_REQUIRED, rhash! {"error" => "quota"}));
    }
    None
}

/// Not in railwatch-cloud. The gem (Railwatch::SourceMaps#upload_file) posts
/// one map per request with X-Railwatch-Deploy and X-Railwatch-Filename, and
/// requires `{ok: true, filename:, bytes:}` back.
async fn sourcemaps(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: Bytes) -> Response {
    const MAX: usize = 10 * 1024 * 1024;
    let text = |k: &str| ingest_header(headers, k).and_then(|v| std::str::from_utf8(v).ok()).map(str::to_string);
    let (Some(deploy), Some(filename)) = (text("Deploy"), text("Filename")) else {
        return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "X-Railwatch-Deploy and X-Railwatch-Filename are required"});
    };
    if raw.len() > MAX {
        return too_large();
    }
    let safe = |s: &str| {
        !s.is_empty()
            && s.len() <= 255
            && !s.starts_with('/')
            && s.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
            && !s.chars().any(|c| c == '\\' || c.is_control())
    };
    if !safe(&deploy) || deploy.contains('/') || !safe(&filename) {
        return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "invalid deploy or filename"});
    }
    // An empty map maps nothing, and would let a deep filename make
    // directories the byte cap does not see.
    if raw.is_empty() {
        return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "the source map is empty"});
    }
    // As /ingest: nothing is stored for a paused environment or one over
    // its quota, and uploads have their own, lower, rate (GA review
    // 2026-11-19, security #2).
    if let Some(refused) = not_ingesting(&env) {
        return refused;
    }
    if crate::storage::sourcemaps::rate_limit().exceeded(&env.id) {
        return rate_limited();
    }
    use crate::storage::sourcemaps::{MAX_DEPLOYS, MAX_ENV_BYTES, MAX_ENV_ENTRIES, Refused, store};
    let bytes = raw.len();
    match store(&state.sourcemaps_dir, &env.slug, &deploy, &filename, raw, MAX_ENV_BYTES, MAX_DEPLOYS, MAX_ENV_ENTRIES).await {
        Ok(Ok(())) => json(StatusCode::CREATED, rhash! {"ok" => true, "filename" => filename, "bytes" => bytes}),
        Ok(Err(Refused::TooMuch)) => json(StatusCode::INSUFFICIENT_STORAGE, rhash! {"error" => "source maps for this deploy exceed the environment's limit"}),
        Ok(Err(Refused::Deleted)) => json(StatusCode::GONE, rhash! {"error" => "this environment was deleted"}),
        Ok(Err(Refused::NameTooLong)) => json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => "invalid deploy or filename"}),
        Err(_) => internal_error(),
    }
}

// ---------------------------------------------------------------------------
// Sentry Envelope ingest (POST /api/{project_id}/envelope/)

async fn sentry_envelope_ingest(state: &Arc<AppState>, env: Environment, headers: &HeaderMap, raw: Bytes, declared: Option<u64>) -> Response {
    if env.paused {
        return json(StatusCode::OK, rhash! {"id" => Value::Nil, "reason" => "paused"});
    }
    if env.quota_exhausted(&current_month()) {
        return json(StatusCode::PAYMENT_REQUIRED, rhash! {"error" => "quota"});
    }
    let gzip = payload::gzip(headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()));
    let received_at_micros = crate::time::now_micros();
    let received_at_secs = received_at_micros as f64 / 1e6;
    let floor = env.ingest_floor(received_at_secs);
    let byte_count = declared.unwrap_or(raw.len() as u64) as i64;
    let permit = state.cpu.clone().acquire_owned().await.expect("cpu semaphore closed");
    let parsed = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let envelope = sentry_envelope::parse_bytes(&raw, gzip, received_at_secs)?;
        if envelope.records.is_empty() {
            return Ok::<_, EnvelopeError>((String::new(), None));
        }
        let event_id = envelope.event_id.unwrap_or_default();
        let meta = Meta {
            dropped_by_client: Value::Int(0),
            backpressure_factor: 1.0,
            bytes: Value::Int(byte_count),
            gem_version: envelope.sdk.map(String::into_bytes),
            received_at_micros,
        };
        Ok((event_id, Some(batch::map_all(envelope.records, floor, meta, None))))
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(EnvelopeError::TooLarge(_))) => return too_large(),
        Ok(Err(EnvelopeError::Malformed(m))) => return bad_request(m),
        Err(_) => return internal_error(),
    };
    let (event_id, prepared) = parsed;
    if let Some(prepared) = prepared {
        let rejections = prepared.rejections.clone();
        match write(state, &env, prepared).await {
            Ok(w) if w.accepted == 0 => {
                let reason = rejections.first().map(|r| r.reason.as_str()).unwrap_or("event rejected");
                return json(StatusCode::UNPROCESSABLE_ENTITY, rhash! {"error" => reason});
            }
            Ok(_) => {}
            Err(e) => return write_error(&env, e),
        }
    }
    json(StatusCode::OK, rhash! {"id" => event_id})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One rule for every per-IP limit: only the proxy that connects (a
    /// loopback or private peer) may say who the client is, and what it says
    /// is the RIGHT-MOST entry, the address it saw. Further proxies of a chain
    /// are skipped only when configured.
    #[test]
    fn the_client_is_the_address_the_proxy_in_front_saw() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let none: &[IpNet] = &[];
        let proxy = ip("127.0.0.1");
        // One proxy: what it appended.
        assert_eq!(forwarded_client(proxy, Some("198.51.100.1"), none), ip("198.51.100.1"));
        // A client's own X-Forwarded-For is to the left of what the proxy appended.
        assert_eq!(forwarded_client(proxy, Some("1.2.3.4, 198.51.100.1"), none), ip("198.51.100.1"));
        // A peer that is not a proxy reached us directly: its header is its own.
        assert_eq!(forwarded_client(ip("203.0.113.9"), Some("1.2.3.4"), none), ip("203.0.113.9"));
        assert_eq!(forwarded_client(ip("::ffff:203.0.113.9"), Some("1.2.3.4"), none), ip("203.0.113.9"));
        assert_eq!(forwarded_client(ip("::ffff:127.0.0.1"), Some("198.51.100.1"), none), ip("198.51.100.1"));
        // trust_proxy off, or no usable header: the peer.
        assert_eq!(forwarded_client(proxy, None, none), proxy);
        assert_eq!(forwarded_client(proxy, Some("unknown"), none), proxy);
        assert_eq!(forwarded_client(proxy, Some("garbage, 198.51.100.1"), none), proxy, "a header with junk in it is not believed at all");
    }

    /// The review's case: a LAN client sends `X-Forwarded-For: 198.51.100.77`
    /// and the proxy appends the client's own private address. The client is
    /// that private address, never the public one it wrote, or it could pick
    /// a fresh rate-limit identity on every request.
    #[test]
    fn a_lan_client_cannot_choose_its_rate_limit_identity() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let none: &[IpNet] = &[];
        assert_eq!(forwarded_client(ip("127.0.0.1"), Some("198.51.100.77, 192.168.1.20"), none), ip("192.168.1.20"));
        assert_eq!(forwarded_client(ip("10.0.0.2"), Some("198.51.100.78, 10.0.0.9"), none), ip("10.0.0.9"));
    }

    /// A chain (CDN -> Caddy -> Railwatch): the inner proxies are named, so
    /// their entries are skipped and the next one is the client. Nothing is
    /// skipped just for being private.
    #[test]
    fn named_proxies_of_a_chain_are_skipped() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let chain = [IpNet::parse("10.0.0.0/8").unwrap()];
        assert_eq!(forwarded_client(ip("127.0.0.1"), Some("1.2.3.4, 198.51.100.1, 10.0.0.2"), &chain), ip("198.51.100.1"));
        // A configured proxy may connect directly, from a public address.
        let cdn = [IpNet::parse("203.0.113.0/24").unwrap()];
        assert_eq!(forwarded_client(ip("203.0.113.5"), Some("198.51.100.1"), &cdn), ip("198.51.100.1"));
        // Every entry a named proxy: the peer.
        assert_eq!(forwarded_client(ip("127.0.0.1"), Some("10.0.0.3, 10.0.0.2"), &chain), ip("127.0.0.1"));
        // Without the chain named, the right-most entry is still the client.
        assert_eq!(forwarded_client(ip("127.0.0.1"), Some("198.51.100.1, 10.0.0.2"), &[]), ip("10.0.0.2"));
    }

    #[test]
    fn proxy_networks_parse_and_match() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let n = IpNet::parse("10.1.0.0/16").unwrap();
        assert!(n.contains(&ip("10.1.200.3")) && !n.contains(&ip("10.2.0.1")) && !n.contains(&ip("::1")));
        assert!(IpNet::parse("10.0.0.5").unwrap().contains(&ip("10.0.0.5")));
        assert!(!IpNet::parse("10.0.0.5").unwrap().contains(&ip("10.0.0.6")));
        assert!(IpNet::parse("fd00::/8").unwrap().contains(&ip("fd12::1")));
        assert!(IpNet::parse("0.0.0.0/0").unwrap().contains(&ip("198.51.100.1")));
        assert_eq!(IpNet::parse("10.0.0.0/33"), None);
        assert_eq!(IpNet::parse("nope"), None);
    }

    #[test]
    fn routes_like_rails() {
        fn route(method: &Method, path: &str) -> Option<Action> {
            let path = if is_sentry_envelope_path(path) { "/api/{project_id}/envelope" } else { canonical_path(path) };
            ENDPOINTS.iter().find(|(p, m, _)| *p == path && m == method).map(|(_, _, a)| *a)
        }
        assert!(route(&Method::POST, "/ingest/sourcemaps.json").is_none());
        assert!(route(&Method::POST, "/ingest//").is_none());
        assert!(route(&Method::POST, "/ingest.json/invalid").is_none());
        assert!(route(&Method::POST, "/ingest") == Some(Action::Records));
        assert!(route(&Method::POST, "/ingest/") == Some(Action::Records));
        assert!(route(&Method::POST, "/ingest.json") == Some(Action::Records));
        assert!(route(&Method::GET, "/ingest").is_none());
        assert!(route(&Method::GET, "/ingest/ping") == Some(Action::Ping));
        assert!(route(&Method::POST, "/ingest/ping").is_none());
        assert!(route(&Method::POST, "/ingest/deploys/") == Some(Action::Deploys));
        assert!(route(&Method::POST, "/ingest/nope").is_none());
        assert!(route(&Method::POST, "/api/1/envelope") == Some(Action::SentryEnvelope));
        assert!(route(&Method::POST, "/api/1/envelope/") == Some(Action::SentryEnvelope));
        assert!(route(&Method::POST, "/api/my-app_prod/envelope/") == Some(Action::SentryEnvelope));
        assert!(route(&Method::POST, "/api/v1/envelope").is_none());
        assert!(route(&Method::POST, "/api/v1/envelope/").is_none());
        assert!(!is_sentry_envelope_path("/api/v1/envelope/"));
        assert!(route(&Method::GET, "/api/1/envelope/").is_none());
        assert!(route(&Method::POST, "/api//envelope/").is_none());
        assert!(route(&Method::POST, "/api/1/store/").is_none());
    }

    #[test]
    fn extracts_sentry_tokens_from_header_bearer_and_query() {
        let mut h = HeaderMap::new();
        h.insert("x-sentry-auth", HeaderValue::from_static("Sentry sentry_version=7, sentry_client=sentry.rust/0.34, sentry_key=rw_from_header"));
        assert_eq!(sentry_token(&h, Some("sentry_key=rw_from_query")).as_deref(), Some("rw_from_header"));

        let mut h_quoted = HeaderMap::new();
        h_quoted.insert("x-sentry-auth", HeaderValue::from_static("sentry sentry_key=\"rw_quoted\""));
        assert_eq!(sentry_token(&h_quoted, None).as_deref(), Some("rw_quoted"));

        let mut h_bearer = HeaderMap::new();
        h_bearer.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer rw_from_bearer"));
        assert_eq!(sentry_token(&h_bearer, Some("sentry_key=rw_from_query")).as_deref(), Some("rw_from_bearer"));

        let empty = HeaderMap::new();
        assert_eq!(sentry_token(&empty, Some("sentry_version=7&sentry_key=rw_from_query")).as_deref(), Some("rw_from_query"));
        assert_eq!(sentry_token(&empty, Some("sentry_key=")), None);
        assert_eq!(sentry_token(&empty, None), None);
    }

    #[test]
    fn deploy_urls_and_times() {
        assert!(web_url("https://ci.example.com/runs/1"));
        assert!(!web_url("javascript:alert(1)"));
        assert!(!web_url("https://?x"));
        assert!(!web_url("https://a b"));
        assert_eq!(parse_time("2026-10-13T10:00:00Z"), Some(1_791_885_600_000_000));
        assert_eq!(parse_time("2026-10-13 10:00"), Some(1_791_885_600_000_000));
        assert_eq!(parse_time("2026-10-13T12:00:00+02:00"), Some(1_791_885_600_000_000));
        assert_eq!(parse_time("garbage"), None);
        // Client text: multibyte anywhere must not panic (security-b PoC).
        for t in [
            "\u{20ac}a\u{20ac}",
            "aa\u{20ac}\u{20ac}a",
            "\u{1F600}\u{1F600}",
            "a\u{1F600}aa\u{1F600}",
            "2026-10-13 10:00:00.\u{20ac}\u{20ac}\u{20ac}",
            "+\u{20ac}:00",
            "2026-10-13T10:00+\u{e9}:0",
        ] {
            assert_eq!(parse_time(t), None, "{t:?}");
        }
        assert_eq!(parse_time("2026-10-13 10:00:00.123\u{20ac}"), None);
        // A 19-digit year used to wrap; out-of-range years are unparseable.
        assert_eq!(parse_time("9223372036854775807-01-01"), None);
        assert_eq!(parse_time("-9223372036854775808-01-01"), None);
        assert_eq!(parse_time("300000-01-01"), None);
        assert_eq!(parse_time("2026-10-13T10:00:00.5-01:30"), Some(1_791_885_600_000_000 + 5_400_000_000 + 500_000));
    }

    // A deploy may be backfilled, but not to year 0001 or past tomorrow: its
    // window (deployed_at .. next deploy or now) is what the release page
    // reads and charts.
    #[test]
    fn deploy_timestamps_outside_2000_to_tomorrow_are_refused() {
        let now = 1_791_885_600_000_000; // 2026-10-13 10:00 UTC
        let at = |s: &str| deploy_time(s, now);
        assert_eq!(at("2026-10-13T10:00:00Z"), Some(now));
        assert_eq!(at("2000-01-01T00:00:00Z"), Some(EARLIEST_DEPLOY));
        assert_eq!(at("2026-10-14T10:00:00Z"), Some(now + 86_400_000_000), "a day of clock skew");
        assert_eq!(at("1999-12-31T23:59:59Z"), None);
        assert_eq!(at("0001-01-01T00:00:00Z"), None);
        assert_eq!(at("2026-10-14T10:00:01Z"), None);
        assert_eq!(at("9999-12-31T00:00:00Z"), None);
        assert_eq!(at("garbage"), None);
    }
}
