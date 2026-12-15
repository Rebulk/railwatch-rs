//! Laravel Inertia responses with Railwatch's encrypted cookie session.
//! The first-party adapter's session hook lets us keep existing sessions
//! and skip consuming redirect data on speculative page loads.
//!
//! Flash, as the Rails app sends it (checked against rw-baseline):
//! - the `flash` shared prop is always `{alert, warning, notice}`, nulls
//!   included (InertiaController's inertia_share);
//! - the page object's own `flash` field carries only the set `notice` and
//!   `alert` (inertia_rails' default flash_keys); Inertia writes it from the
//!   session keys it reads.
//!
//! The redirect's flash is stored in the session under `flash` (all three
//! keys) and Inertia's own key (`inertia.flash_data`, notice/alert); a
//! prefetch never consumes either (kit's prefetch+flash fix: Inertia gets no
//! session for a prefetch, and the shared prop is read without taking).

use std::sync::Arc;

use ::inertia::axum::InertiaLayer;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use laravel::{db, inertia};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::WebState;
use super::assets;
use super::document;
use super::session::{Current, Outgoing, SessionHandle, csrf_token};

/// The Rails flash for the next request, in the session.
const FLASH: &str = "flash";

pub fn config() -> inertia::Config {
    inertia::Config::new().version_with(|| assets::manifest().version.clone()).root_view(document::render).all_errors(true)
}

fn is_prefetch(parts: &Parts) -> bool {
    ["purpose", "sec-purpose", "x-moz"].iter().any(|n| parts.headers.get(*n).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"prefetch")))
}

pub fn layer() -> InertiaLayer {
    InertiaLayer::new(config()).session(|parts: &Parts| {
        if is_prefetch(parts) {
            return None;
        }
        parts.extensions.get::<SessionHandle>().cloned()
    })
}

/// What a handler needs to answer like a Rails controller.
pub struct Ctx {
    pub state: Arc<WebState>,
    pub current: Arc<Current>,
    pub session: SessionHandle,
    pub outgoing: Outgoing,
    pub inertia: inertia::Inertia,
    pub prefetch: bool,
    pub path: String,
    pub referer: Option<String>,
}

impl FromRequestParts<()> for Ctx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &()) -> Result<Self, Self::Rejection> {
        let missing = || (StatusCode::INTERNAL_SERVER_ERROR, "web layers missing").into_response();
        Ok(Ctx {
            state: parts.extensions.get::<Arc<WebState>>().cloned().ok_or_else(missing)?,
            current: parts.extensions.get::<Arc<Current>>().cloned().ok_or_else(missing)?,
            session: parts.extensions.get::<SessionHandle>().cloned().ok_or_else(missing)?,
            outgoing: parts.extensions.get::<Outgoing>().cloned().ok_or_else(missing)?,
            inertia: inertia::Inertia::from_request_parts(parts, state).await.map_err(|_| missing())?,
            prefetch: is_prefetch(parts),
            path: parts.uri.path().to_string(),
            referer: parts.headers.get(header::REFERER).and_then(|v| v.to_str().ok()).map(str::to_string),
        })
    }
}

/// A 302 with flash/errors for the next page (`redirect_to path, notice:`,
/// `inertia: {errors: ...}`).
#[derive(Default)]
pub struct Redirect {
    pub to: String,
    pub notice: Option<String>,
    pub alert: Option<String>,
    pub errors: Option<Vec<(String, String)>>,
    pub clear_history: bool,
    /// Extra one-request values (`flash[:new_token]`).
    pub extra: Map<String, Value>,
}

impl Redirect {
    pub fn to(path: impl Into<String>) -> Redirect {
        Redirect { to: path.into(), ..Default::default() }
    }
    pub fn notice(mut self, m: impl Into<String>) -> Self {
        self.notice = Some(m.into());
        self
    }
    pub fn alert(mut self, m: impl Into<String>) -> Self {
        self.alert = Some(m.into());
        self
    }
    pub fn errors(mut self, e: Vec<(String, String)>) -> Self {
        self.errors = Some(e);
        self
    }
    pub fn error(self, field: &str, message: &str) -> Self {
        self.errors(vec![(field.into(), message.into())])
    }
    pub fn clear_history(mut self) -> Self {
        self.clear_history = true;
        self
    }
    pub fn with(mut self, key: &str, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }
}

/// The path of a Referer, when redirecting to it stays on this site: a
/// single leading `/`. `//host` and `/\host` are protocol-relative to a
/// browser (it treats `\` as `/`), so they are refused, as are control
/// characters (a browser strips tab/CR/LF before parsing).
fn local_path(referer: &str) -> Option<&str> {
    let path = referer.split_once("://").map(|(_, rest)| rest.find('/').map_or("/", |i| &rest[i..])).unwrap_or(referer);
    let b = path.as_bytes();
    let ok = b.first() == Some(&b'/') && !matches!(b.get(1), Some(b'/' | b'\\')) && !b.iter().any(u8::is_ascii_control);
    ok.then_some(path)
}

/// `path` without the `base` prefix (`/railwatch/issues` -> `/issues`);
/// None when it is not under it.
fn unprefixed<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if base.is_empty() {
        return Some(path);
    }
    let rest = path.strip_prefix(base)?;
    match rest.as_bytes() {
        [] => Some("/"),
        // `/railwatch//evil.example` is not a path under the base either.
        [b'/', b'/' | b'\\', ..] => None,
        [b'/', ..] => Some(rest),
        _ => None,
    }
}

impl Ctx {
    pub fn user_id(&self) -> i64 {
        self.current.user.as_ref().map(|u| u.id).expect("authenticated route")
    }

    pub fn account_id(&self) -> i64 {
        self.current.account.as_ref().map(|a| a.id).expect("account route")
    }

    /// `redirect_back_or_to`. A site path, like `fallback`: the Referer's
    /// path with the base path taken off (one outside it is not ours).
    pub fn back_or(&self, fallback: &str) -> String {
        let base = self.state.config.base_path.as_str();
        self.referer.as_deref().and_then(local_path).and_then(|p| unprefixed(p, base)).map_or_else(|| fallback.to_string(), str::to_string)
    }

    pub fn redirect(&self, r: Redirect) -> Response {
        let mut flash = Map::new();
        flash.insert("alert".into(), r.alert.clone().map_or(Value::Null, Value::String));
        flash.insert("warning".into(), Value::Null);
        flash.insert("notice".into(), r.notice.clone().map_or(Value::Null, Value::String));
        for (k, v) in r.extra {
            flash.insert(k, v);
        }
        self.session.put(FLASH, Value::Object(flash));
        if let Some(n) = r.notice {
            self.inertia.flash("notice", n);
        }
        if let Some(a) = r.alert {
            self.inertia.flash("alert", a);
        }
        if let Some(errors) = r.errors {
            let mut v = inertia::ValidationErrors::new();
            for (field, message) in errors {
                v.add(field, message);
            }
            self.inertia.with_errors(v);
        }
        if r.clear_history {
            self.inertia.clear_history();
        }
        // Handlers redirect to site paths (`/dashboard`); the browser needs
        // them under the base path. Absolute URLs (Google, /source's repo)
        // go as they are.
        let to = if r.to.starts_with('/') { self.state.config.page_path(&r.to) } else { r.to };
        let mut res = (StatusCode::FOUND, [(header::LOCATION, to)]).into_response();
        res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        res
    }

    /// A one-request value set by the previous redirect (`flash[:key]`),
    /// read without consuming (render takes the whole flash).
    pub fn flash_value(&self, key: &str) -> Option<Value> {
        self.session.get(FLASH)?.get(key).cloned().filter(|v| !v.is_null())
    }

    /// Renders `component` with InertiaController's shared props plus
    /// `extra_shared` (EnvironmentScoped's) and the page's own props.
    pub async fn render(&self, component: &str, props: Value, extra_shared: Option<Value>) -> Response {
        self.render_with_navigation(component, props, extra_shared, None).await
    }

    /// Dashboard rows already contain the sidebar data. Keep them typed
    /// until Inertia decides whether the client needs the once prop.
    pub(super) async fn render_with_navigation(
        &self,
        component: &str,
        props: Value,
        extra_shared: Option<Value>,
        navigation: Option<Vec<NavigationApplication>>,
    ) -> Response {
        let shared = self.shared_props(navigation);
        for (k, v) in shared {
            self.inertia.share(k, v);
        }
        if let Some(Value::Object(extra)) = extra_shared {
            for (k, v) in extra {
                self.inertia.share(k, v);
            }
        }
        let mut page = inertia::Props::new();
        if let Value::Object(m) = props {
            for (k, v) in m {
                page.insert(k, v);
            }
        }
        let csrf = csrf_token(&self.session);
        let page =
            self.inertia.render(component, page).with_view_data(document::CSRF, csrf).with_view_data(document::BASE_PATH, self.state.config.base_path.clone());
        laravel::http::IntoResponse::into_response(page).into_http()
    }

    fn shared_props(&self, navigation: Option<Vec<NavigationApplication>>) -> inertia::Props {
        let cur = &self.current;
        let user = cur.user.as_ref().map(|u| {
            json!({"id": u.id, "email": u.email, "name": u.name, "created_at": t_json(&u.registered_at), "updated_at": t_json(&u.modified_at),
                   "verified": u.verified, "provider": u.provider, "editor": u.editor, "editor_root": u.editor_root})
        });
        let session = cur.session.as_ref().map(|s| json!({"id": s.id, "recently_authenticated": crate::control::recently_authenticated(s)}));
        // Rails' flash: the previous redirect's, consumed by this render
        // (not by a prefetch, whose page may never be shown).
        let flash = if self.prefetch { self.session.get(FLASH) } else { self.session.take(FLASH) };
        let flash = flash.and_then(|f| f.as_object().cloned()).unwrap_or_default();
        let pick = |k: &str| flash.get(k).cloned().filter(Value::is_string).unwrap_or(Value::Null);
        let account = cur.account.as_ref().map(|a| json!({"id": a.id, "name": a.name, "slug": a.slug, "plan": a.plan}));
        let user_id = cur.user.as_ref().map(|u| u.id);
        let account_id = cur.account.as_ref().map(|a| a.id);
        // A trusted proxy's request sees only the proxy's account.
        let only = cur.is_proxied().then(|| account_id.unwrap_or(0));
        let nav_key = match &cur.account {
            Some(a) => format!("navigation-{}-{}", a.id, rails_to_f(&a.updated_at)),
            None => "navigation-guest".to_string(),
        };
        inertia::props! {
            auth => json!({"user": user, "session": session}),
            account => account,
            accounts => inertia::try_lazy(move || account_options(user_id, only)),
            flash => json!({"alert": pick("alert"), "warning": pick("warning"), "notice": pick("notice")}),
            google_oauth => self.state.config.google.is_some(),
            applications => navigation_prop(account_id, nav_key, navigation),
        }
    }
}

#[derive(db::FromRow, Serialize)]
struct AccountOption {
    id: i64,
    name: String,
}

async fn account_options(user_id: Option<i64>, only: Option<i64>) -> laravel::Result<Vec<AccountOption>> {
    let Some(user_id) = user_id else { return Ok(Vec::new()) };
    db::query!(
        "SELECT a.id, a.name FROM accounts a JOIN memberships m ON m.account_id = a.id
         WHERE m.user_id = {user_id} AND ({only} IS NULL OR a.id = {only}) ORDER BY a.name"
    )
    .select_as()
    .await
}

fn navigation_prop(account_id: Option<i64>, key: String, navigation: Option<Vec<NavigationApplication>>) -> inertia::Prop {
    inertia::try_lazy(move || async move {
        match (account_id, navigation) {
            (None, _) => Ok(Vec::new()),
            (Some(_), Some(apps)) => Ok(apps),
            (Some(id), None) => navigation_applications(id, false).await,
        }
    })
    .once_as(key)
    .until(std::time::Duration::from_secs(30))
}

#[derive(Serialize)]
pub(super) struct NavigationApplication {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub issue_prefix: String,
    pub environments: Vec<NavigationEnvironment>,
}

#[derive(Serialize)]
pub(super) struct NavigationEnvironment {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub last_seen_at: Option<String>,
    pub paused: bool,
    #[serde(skip)]
    pub events_this_month: i64,
    #[serde(skip)]
    pub open_issues: i64,
}

/// One account-scoped read, including applications with no environments.
/// Only the dashboard evaluates the indexed open-issue count. No control
/// connection stays checked out while its telemetry files are read.
pub(super) async fn navigation_applications(account_id: i64, dashboard: bool) -> laravel::Result<Vec<NavigationApplication>> {
    #[derive(db::FromRow)]
    struct NavigationRow {
        id: i64,
        name: String,
        slug: String,
        issue_prefix: String,
        environment_id: Option<i64>,
        environment_name: Option<String>,
        environment_slug: Option<String>,
        last_seen_at: Option<String>,
        paused: bool,
        events_this_month: Option<i64>,
        open_issues: i64,
    }
    let rows = db::query!(
        "SELECT a.id, a.name, a.slug, a.issue_prefix, e.id AS environment_id, e.name AS environment_name, e.slug AS environment_slug,
                e.last_seen_at, e.paused_at IS NOT NULL AS paused, e.events_this_month,
                CASE WHEN {dashboard} AND e.id IS NOT NULL THEN
                    (SELECT COUNT(*) FROM issues i WHERE i.environment_id = e.id AND i.status = 'open')
                ELSE 0 END AS open_issues
         FROM applications a LEFT JOIN environments e ON e.application_id = a.id
         WHERE a.account_id = {account_id}
         ORDER BY a.name, a.id, e.name"
    )
    .select_as::<NavigationRow>()
    .await?;
    let mut apps: Vec<NavigationApplication> = Vec::new();
    for row in rows {
        if apps.last().is_none_or(|app| app.id != row.id) {
            apps.push(NavigationApplication { id: row.id, name: row.name, slug: row.slug, issue_prefix: row.issue_prefix, environments: Vec::new() });
        }
        if let Some(id) = row.environment_id {
            let missing = || laravel::Error::msg("incomplete dashboard environment");
            apps.last_mut().expect("application row").environments.push(NavigationEnvironment {
                id,
                name: row.environment_name.ok_or_else(missing)?,
                slug: row.environment_slug.ok_or_else(missing)?,
                last_seen_at: row.last_seen_at.as_deref().map(t_json),
                paused: row.paused,
                events_this_month: row.events_this_month.ok_or_else(missing)?,
                open_issues: row.open_issues,
            });
        }
    }
    Ok(apps)
}

/// `TimeWithZone#as_json` of a datetime(6) column: ISO 8601 with
/// milliseconds and Z ("2026-10-13T18:11:17.778Z").
pub fn t_json(db: &str) -> String {
    match crate::time::parse_db_time(db) {
        Some(us) => {
            let secs = us.div_euclid(1_000_000);
            format!("{}.{:03}Z", crate::time::utc_seconds_string(secs).replacen(' ', "T", 1), us.rem_euclid(1_000_000) / 1000)
        }
        None => db.to_string(),
    }
}

pub fn t_json_opt(db: Option<String>) -> Value {
    db.map_or(Value::Null, |t| Value::String(t_json(&t)))
}

/// `Time#to_f` as Ruby prints it in the navigation cache key.
fn rails_to_f(db: &str) -> String {
    let us = crate::time::parse_db_time(db).unwrap_or(0);
    let mut s = format!("{:.6}", us as f64 / 1e6);
    while s.ends_with('0') && !s.ends_with(".0") {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn navigation_skips_excluded_props_but_surfaces_a_failed_read() {
        use axum::http::{HeaderMap, Method};
        let response = |extras: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            headers.insert("x-inertia", "true".parse().unwrap());
            for &(name, value) in extras {
                headers.insert(name, value.parse().unwrap());
            }
            let request = ::inertia::Request::new(Method::GET, &"/monitoring/issues".parse().unwrap(), headers);
            let inertia = ::inertia::Inertia::new(::inertia::Config::new(), request);
            inertia.share("applications", navigation_prop(Some(7), "navigation-7-1.0".into(), None));
            inertia.render("issues/index", ::inertia::props! { issues => ["one"] })
        };
        // The database has no application tables. An accidental read fails.
        let app = crate::web::application("https://rw.example.com", None, std::path::Path::new(":memory:"));
        app.scope(async || {
            let once = response(&[("x-inertia-except-once-props", "navigation-7-1.0")]).into_page().await.unwrap();
            assert_eq!(once.url, "/monitoring/issues");
            assert!(!once.props.contains_key("applications"));
            assert_eq!(once.metadata.once_props["navigation-7-1.0"].prop, "applications");
            let partial = response(&[("x-inertia-partial-component", "issues/index"), ("x-inertia-partial-data", "issues")]).into_page().await.unwrap();
            assert!(!partial.props.contains_key("applications"));
            assert!(response(&[]).into_page().await.is_err());
            assert!(response(&[("x-inertia-except-once-props", "navigation-7-0.0")]).into_page().await.is_err());
        })
        .await;
    }

    #[test]
    fn back_paths_stay_on_site() {
        assert_eq!(local_path("https://rw.example/issues?status=open"), Some("/issues?status=open"));
        assert_eq!(local_path("https://rw.example"), Some("/"));
        assert_eq!(local_path("/alerts"), Some("/alerts"));
        for bad in [
            "https://rw.example//evil.example/x",
            "https://rw.example/\\evil.example",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "evil.example",
            "https://rw.example/a\nb",
        ] {
            assert_eq!(local_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn back_paths_lose_the_base_path_or_are_refused() {
        assert_eq!(unprefixed("/railwatch/issues?s=1", "/railwatch"), Some("/issues?s=1"));
        assert_eq!(unprefixed("/railwatch", "/railwatch"), Some("/"));
        assert_eq!(unprefixed("/railwatchx/issues", "/railwatch"), None, "a sibling path is not under the base");
        assert_eq!(unprefixed("/admin", "/railwatch"), None, "the host app's own pages are not ours to redirect to");
        assert_eq!(unprefixed("/issues", ""), Some("/issues"));
        assert_eq!(unprefixed("/railwatch//evil.example", "/railwatch"), None, "protocol-relative once the base is off");
        assert_eq!(unprefixed("/railwatch/\\evil.example", "/railwatch"), None);
    }

    #[test]
    fn times_render_as_rails_as_json() {
        assert_eq!(t_json("2026-10-13 18:11:17.778703"), "2026-10-13T18:11:17.778Z");
        assert_eq!(t_json("2026-10-13 18:11:17"), "2026-10-13T18:11:17.000Z");
        assert_eq!(rails_to_f("2026-10-13 19:19:55.627209"), "1791919195.627209");
        assert_eq!(rails_to_f("2026-10-13 19:19:55"), "1791919195.0");
    }
}
