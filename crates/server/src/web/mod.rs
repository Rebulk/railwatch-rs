//! The web app: railwatch-cloud's browser side (ApplicationController,
//! InertiaController, the cloud-only controllers) over the control DB,
//! rendering the real React pages with Laravel Rust and Inertia.
//!
//! Per request, in order: the session middleware (`session.rs`) decrypts
//! the session cookie, resolves Current (session, user, account), checks
//! CSRF on non-GET, and writes cookies back; the Inertia layer runs
//! inside it; handlers (`controllers.rs`, `env_pages.rs`) render pages or
//! redirect with flash.

pub mod alerts;
pub mod api;
pub mod assets;
pub mod cable;
pub mod controllers;
pub mod cookies;
pub mod dashboard_bridge;
pub mod digest_mailer;
pub mod document;
pub mod env_pages;
pub mod google_oauth2;
mod identity;
pub mod inertia;
pub mod integrations;
pub mod issues;
pub mod mailer;
pub mod mcp;
pub(crate) mod mcp_summary;

#[cfg(test)]
pub(crate) fn strip_personal_context(context: &mut serde_json::Value) {
    mcp::security::strip_personal_context(context);
}
pub mod params;
pub mod proxy_auth;
pub mod redirect_host;
pub mod session;
pub mod sessions_oauth;
pub mod status_page;
pub mod uptime;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{OriginalUri, Request};
use laravel::http::middleware::{ConvertEmptyStringsToNull, HandleCors, LimitBody, LimitUploads, SpoofMethods, Timeout, TrimStrings, TrustHosts};
use tower::ServiceExt;

use crate::config::{Config, Signup};
use crate::control::Control;
use crate::rate_limit::FixedWindow;
use crate::tenants::Tenants;

pub struct WebState {
    pub control: Arc<Control>,
    pub config: Config,
    pub keys: cookies::Keys,
    pub tenants: Tenants,
    /// Read-only connections to tenant files for the dashboard pages; ingest
    /// writes through `tenants`' writer threads, so a slow page never holds
    /// the write lock.
    pub readers: crate::dashboard::pool::ReadPools,
    /// Signs telemetry cursors (CursorPage); derived from secret_key_base.
    pub cursor_key: crate::dashboard::CursorKey,
    pub mailer: Option<mailer::Mailer>,
    /// SessionsController: 30 sign-in attempts per 5 minutes per IP.
    pub sign_in_limit: FixedWindow<IpAddr>,
    /// Rust-only: 10 failed sign-ins per 5 minutes per submitted email
    /// (lower-cased). Only failures count, and the right password always
    /// signs in, so knowing someone's email does not let you lock them out;
    /// a full bucket logs a warning (sessions::sign_in_create).
    pub sign_in_email_limit: FixedWindow<String>,
    /// UsersController: 10 sign-ups an hour per IP.
    pub sign_up_limit: FixedWindow<IpAddr>,
    /// PasswordResets/EmailVerifications: 20 an hour per IP.
    pub email_limit: FixedWindow<IpAddr>,
    /// Opening an email verification link (unauthenticated): 20 an hour per IP.
    pub verification_limit: FixedWindow<IpAddr>,
    /// Provisioning (accounts/applications/environments): 30/hour/user.
    pub provisioning_limit: FixedWindow<i64>,
    /// IntegrationsController#send_test: 5 a minute per user.
    pub send_test_limit: FixedWindow<i64>,
    /// Invitation emails (new and resent): 20 an hour per inviting user,
    /// and 20 an hour per account, so they cannot mail-bomb a list
    /// through the server's SMTP identity.
    pub invitation_user_limit: FixedWindow<i64>,
    pub invitation_account_limit: FixedWindow<i64>,
    /// Encrypts integration secrets (alerts::integration).
    pub settings_cipher: crate::alerts::integration::SettingsCipher,
    /// McpController's preauth-ip limit: 300 a minute per IP, before the
    /// token lookup.
    pub mcp_preauth_limit: FixedWindow<IpAddr>,
    /// /api/v1 requests that do not authenticate: 300 a minute per IP.
    pub api_preauth_limit: FixedWindow<IpAddr>,
    /// Api::BaseController's rate_limit: 600 a minute per user, per controller.
    pub api_rate_limit: FixedWindow<(&'static str, i64)>,
    /// Every page's Content-Security-Policy (document::content_security_policy).
    pub csp: axum::http::HeaderValue,
}

impl WebState {
    pub fn new(control: Arc<Control>, config: Config, tenants: Tenants) -> Result<WebState, String> {
        let secret = config.secret()?;
        let keys = cookies::Keys::new(&secret);
        let cursor_key = crate::dashboard::CursorKey(cursor_key_bytes(&secret));
        let readers = crate::dashboard::pool::ReadPools::with_max(tenants.dir(), crate::dashboard::pool::PER_TENANT, config.max_read_connections);
        control.configure_application(&config);
        let mailer = config.smtp.as_ref().map(|_| mailer::Mailer::for_app(control.application())).transpose()?;
        let google_origin = config.google.as_ref().and_then(|g| {
            let u = reqwest::Url::parse(&google_oauth2::endpoints(g).authorize).ok()?;
            Some(u.origin().ascii_serialization())
        });
        let csp = axum::http::HeaderValue::from_str(&document::content_security_policy(google_origin.as_deref()))
            .map_err(|_| "google_issuer: not usable in a Content-Security-Policy".to_string())?;
        Ok(WebState {
            control,
            keys,
            readers,
            cursor_key,
            tenants,
            mailer,
            sign_in_limit: FixedWindow::with_window(30, Duration::from_secs(300)),
            sign_in_email_limit: FixedWindow::with_window(10, Duration::from_secs(300)),
            sign_up_limit: FixedWindow::with_window(10, Duration::from_secs(3600)),
            email_limit: FixedWindow::with_window(20, Duration::from_secs(3600)),
            verification_limit: FixedWindow::with_window(20, Duration::from_secs(3600)),
            provisioning_limit: FixedWindow::with_window(30, Duration::from_secs(3600)),
            send_test_limit: FixedWindow::with_window(5, Duration::from_secs(60)),
            invitation_user_limit: FixedWindow::with_window(20, Duration::from_secs(3600)),
            invitation_account_limit: FixedWindow::with_window(20, Duration::from_secs(3600)),
            settings_cipher: crate::alerts::integration::SettingsCipher::new(&secret),
            mcp_preauth_limit: mcp::preauth_limit(),
            api_preauth_limit: mcp::preauth_limit(),
            api_rate_limit: api::rate_limit(),
            csp,
            config,
        })
    }

    pub fn signup_open(&self) -> bool {
        self.config.signup == Signup::Open
    }

    /// The client address: ingest's rule (http::client_address).
    pub fn client_ip(&self, req: &Request) -> IpAddr {
        crate::http::client_address(req, self.config.trust_proxy, &self.config.trusted_proxies)
    }

    /// Runs a blocking control-DB closure off the async runtime.
    pub async fn db<T: Send + 'static>(self: &Arc<Self>, f: impl FnOnce(&Control) -> T + Send + 'static) -> T {
        let control = self.control.clone();
        let actor = crate::audit::current();
        tokio::task::spawn_blocking(move || crate::audit::on_thread(actor, || f(&control))).await.expect("control DB task panicked")
    }
}

/// Everything browser-facing. The ingest router (http.rs) handles /ingest,
/// /up and is the fallback for anything this one does not route.
pub async fn router(state: Arc<WebState>) -> Router {
    with_fallback(state, Router::new()).await
}

/// The HTTP kernel and services used by the dashboard and workers.
pub fn application(url: &str, smtp: Option<&crate::config::Smtp>, path: &std::path::Path) -> laravel::Application {
    let path = path.to_owned();
    // The embedded dashboard uses Railwatch configuration even when started
    // from another application's directory. Never load that app's .env.
    let builder = laravel::Application::configure()
        .with_config(move |config, _| {
            use laravel::config::database::{ConnectionConfig, SqliteOptions, SqliteSynchronous};
            // Use the same file as Control, including paths with URL metacharacters.
            // Only Control::open creates or migrates the file. Readers use WAL.
            let options = SqliteOptions::new().filename(path).foreign_keys(true).busy_timeout(Duration::from_secs(5));
            config.database.default = "control".into();
            config.database.add_connection("control", ConnectionConfig::sqlite(options.clone().read_only(true)).max_connections(4));
            // Single-statement model mutations share one connection. SQLite
            // serializes them with Control's IMMEDIATE domain transactions.
            let writer = options.synchronous(SqliteSynchronous::Normal);
            config.database.add_connection("control_writes", ConnectionConfig::sqlite(writer).max_connections(1));
        })
        .with_services(crate::jobs::register)
        .with_services(cable::register)
        .with_events(cable::events)
        .with_ticks(crate::jobs::ticks)
        .replace_env(Default::default())
        .with_env("APP_URL", url)
        .with_env("CACHE_STORE", "memory")
        .with_middleware(|middleware, _| {
            // Railwatch handles virtual hosts, parses Rack parameters and
            // checks CSRF against the original HTTP method.
            middleware.web(|web| {
                *web = laravel::http::MiddlewareGroup::new()
                    .with(redirect_host::RedirectHost)
                    .with(proxy_auth::VerifyProxy)
                    .with(session::BrowserSession)
                    .with(laravel::http::layer(inertia::layer()));
            });
            middleware.api(|api| {
                // API and MCP handlers cap their own reads and encode a
                // protocol-specific response on overflow.
                api.append(redirect_host::RedirectHost).append(proxy_auth::VerifyProxy).append(LimitBody::none()).append(LimitUploads::none());
            });
            middleware.remove::<HandleCors>().remove::<TrustHosts>().remove::<SpoofMethods>().remove::<TrimStrings>().remove::<ConvertEmptyStringsToNull>();
        })
        .with_routing(|routing, _| {
            routing.routes(crate::http::routes);
            routing.api_prefix("").api(|route| {
                // A blocking mutation cannot be cancelled by dropping the HTTP
                // future. Never tell a client to retry a still-committing write.
                route.middleware(Timeout::none()).group(|route| {
                    mcp::routes(route);
                    api::routes(route);
                });
                status_page::routes(route);
                route.get("/cable", cable::upgrade);
                route.get("/vite/{*path}", controllers::asset);
                route.get("/source", || async { (axum::http::StatusCode::SEE_OTHER, [(axum::http::header::LOCATION, crate::SOURCE_URL)]) });
                route.get("/icon.png", controllers::icon);
                route.get("/icon.svg", controllers::icon);
                // The embedded client beacons visits. Railwatch does not
                // monitor itself, so acknowledge them without recording.
                route.post("/railwatch/beacon", || async { axum::http::StatusCode::NO_CONTENT });
                route.post("/beacon", || async { axum::http::StatusCode::NO_CONTENT });
            });
            routing.web(|route| {
                controllers::routes(route);
                env_pages::routes(route);
                issues::routes(route);
                alerts::routes(route);
                integrations::routes(route);
                sessions_oauth::routes(route);
                uptime::routes(route);
            });
        });
    mailer::configure(builder, smtp).create()
}

/// Include the Laravel web and API groups only. Framework-internal
/// endpoints and working-directory files are not part of Railwatch.
pub fn mounted_routes(app: &laravel::Application) -> impl Iterator<Item = &laravel::routing::RouteInfo> {
    let mounted = std::any::type_name::<proxy_auth::VerifyProxy>();
    // Laravel 0.5 lists the implicit fallback alongside registered routes. It must not shadow root ingestion.
    app.routes().iter().filter(move |route| route.uri != "/{fallback}" && route.middleware.iter().any(|name| name == mounted))
}

async fn with_fallback(state: Arc<WebState>, fallback: Router) -> Router {
    let app = state.control.application();
    app.boot().await.expect("boot Railwatch dashboard");
    // Unmatched paths belong to the ingest service. Never serve public/
    // from the working directory of a self-hosted binary.
    let mut paths = matchit::Router::new();
    for path in mounted_routes(app).map(|r| &r.uri).collect::<std::collections::BTreeSet<_>>() {
        if path != "/beacon" || !state.config.base_path.is_empty() {
            paths.insert(path.clone(), ()).expect("valid Railwatch route");
        }
    }
    let paths = Arc::new(paths);
    let pages = app.clone().into_router();
    Router::new().fallback(move |mut request: Request| {
        let service = if paths.at(request.uri().path()).is_ok() {
            api::prepare_wire_request(&mut request);
            let ip = state.client_ip(&request);
            if state.config.trust_proxy {
                mcp::capture_scheme(&mut request);
            }
            request.extensions_mut().insert(crate::http::ClientAddress(ip));
            request.extensions_mut().insert(state.clone());
            pages.clone()
        } else {
            fallback.clone()
        };
        service.oneshot(request)
    })
}

/// Only browser routes move under the mount. The ingest service always
/// sees the original root path and never receives proxy credentials.
pub async fn mounted(state: Arc<WebState>, fallback: Router) -> Router {
    let fallback = fallback.layer(axum::middleware::map_request(|mut req: Request| async move {
        // A dashboard mount can overlap an ingest prefix (e.g. /api).
        // Undo nest's path stripping before the ingest service dispatches.
        if let Some(OriginalUri(uri)) = req.extensions().get::<OriginalUri>().cloned() {
            *req.uri_mut() = uri;
        }
        req.headers_mut().remove(proxy_auth::HEADER);
        req
    }));
    let base_path = state.config.base_path.clone();
    if base_path.is_empty() {
        with_fallback(state, fallback).await
    } else {
        let pages = with_fallback(state, fallback.clone()).await;
        Router::new().nest(&base_path, pages).fallback_service(fallback)
    }
}

/// The telemetry cursor signing key (CursorPage's message_verifier).
pub fn cursor_key_bytes(secret: &[u8]) -> Vec<u8> {
    hmac_derive(secret, b"telemetry_cursor")
}

/// HMAC-SHA256(secret, purpose): a per-purpose key, like Rails'
/// key_generator.generate_key(purpose).
fn hmac_derive(secret: &[u8], purpose: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret).expect("hmac key");
    m.update(purpose);
    m.finalize().into_bytes().to_vec()
}
