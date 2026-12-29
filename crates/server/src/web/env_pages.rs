//! The environment pages (`/apps/:application_id/envs/:environment_id/...`):
//! EnvironmentScoped (find the environment in the current account, share
//! `environment`, `window`, `range`, `step`, `steps`, `saved_views`) around
//! one page function per controller action.
//!
//! Laravel reads the account-scoped control rows. Telemetry page functions
//! use the specialized per-environment readers in dashboard/pages.
//!
//! Saved views (SavedViewsController) are control rows and live here.

#![allow(clippy::result_large_err)]

use axum::extract::{Path, RawQuery};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use laravel::db;
use laravel::routing::Router;
#[cfg(test)]
use rusqlite::params;
use serde_json::{Value, json};

use super::inertia::{Ctx, Redirect, t_json_opt};
use super::params::Params;
use crate::control::now_db;

/// (path under the environment, component) for every telemetry page the
/// gem's frontend has, in railwatch-cloud's routes.rb order.
pub const PAGES: &[(&str, &str)] = &[
    ("/", "overview/show"),
    ("/requests", "requests/index"),
    ("/requests/routes/{group_hash}", "requests/route"),
    ("/jobs", "jobs/index"),
    ("/jobs/classes/{group_hash}", "jobs/klass"),
    ("/scheduled_tasks", "scheduled_tasks/index"),
    ("/commands", "commands/index"),
    ("/requests/{id}", "executions/show"),
    ("/jobs/{id}", "executions/show"),
    ("/scheduled_tasks/{id}", "executions/show"),
    ("/commands/{id}", "executions/show"),
    ("/executions/{id}", "executions/show"),
    ("/queries", "queries/index"),
    ("/queries/{id}", "queries/show"),
    ("/spans", "spans/index"),
    ("/spans/{id}", "spans/show"),
    ("/profiles", "profiles/index"),
    ("/profiles/{id}", "profiles/show"),
    ("/traces/{trace_id}", "traces/show"),
    ("/views", "view_renders/index"),
    ("/transactions", "transactions/index"),
    ("/deprecations", "deprecations/index"),
    ("/exceptions", "exceptions/index"),
    ("/cache", "cache_events/index"),
    ("/mail", "mails/index"),
    ("/notifications", "notifications/index"),
    ("/broadcasts", "broadcasts/index"),
    ("/outgoing_requests", "outgoing_requests/index"),
    ("/llm", "llm_calls/index"),
    ("/storage", "storage_ops/index"),
    ("/logs", "logs/index"),
    ("/users", "people/index"),
    ("/users/{id}", "people/show"),
    ("/deploys", "deploys/index"),
    ("/deploys/{id}", "deploys/show"),
    ("/releases", "releases/index"),
    ("/releases/{id}", "releases/show"),
    ("/visits", "visits/index"),
    // This server's own (docs/sessions.md); `sessions/` is the sign-in page.
    ("/sessions", "browser_sessions/index"),
    ("/sessions/{id}", "browser_sessions/show"),
    ("/processes", "processes/index"),
    ("/tenants", "tenants/index"),
    ("/tenants/{id}", "tenants/show"),
    ("/thresholds", "thresholds/index"),
    ("/alerts", "alerts/index"),
    ("/usage", "usage/show"),
];

pub fn routes(route: &mut Router) {
    for &(path, component) in PAGES {
        let full = if path == "/" { "/apps/{app}/envs/{env}".to_string() } else { format!("/apps/{{app}}/envs/{{env}}{path}") };
        route.get(&full, move |cx: Ctx, Path(segments): Path<Vec<(String, String)>>, RawQuery(q): RawQuery| page(cx, component, segments, q));
    }
    route.post("/apps/{app}/envs/{env}/saved_views", saved_view_create);
    route.on(&[Method::PATCH, Method::PUT], "/apps/{app}/envs/{env}/saved_views/{id}", saved_view_update);
    route.delete("/apps/{app}/envs/{env}/saved_views/{id}", saved_view_destroy);
}

/// EnvironmentScoped#set_environment + #environment_props.
pub struct Scoped {
    pub id: i64,
    pub slug: String,
    pub application_id: i64,
    pub props: Value,
}

/// The dashboard never needs the ingest token digest or other environment
/// settings. Read the public fields and the owning app in one scoped query.
async fn find_environment(account: i64, app: i64, env: i64) -> laravel::Result<Option<Scoped>> {
    #[derive(db::FromRow)]
    struct EnvironmentRow {
        id: i64,
        name: String,
        slug: String,
        application_id: i64,
        application_name: String,
        issue_prefix: String,
        last_seen_at: Option<String>,
        paused: bool,
        token_prefix: String,
        repository_url: Option<String>,
        default_branch: String,
    }
    let row = db::query!(
        "SELECT e.id, e.name, e.slug, e.application_id, ap.name AS application_name, ap.issue_prefix,
                e.last_seen_at, e.paused_at IS NOT NULL AS paused, e.token_prefix, ap.repository_url, ap.default_branch
         FROM environments e JOIN applications ap ON ap.id = e.application_id
         WHERE e.id = {env} AND ap.id = {app} AND ap.account_id = {account}"
    )
    .select_one_as::<EnvironmentRow>()
    .await?;
    Ok(row.map(|r| Scoped {
        id: r.id,
        application_id: r.application_id,
        props: json!({"id": r.id, "name": r.name, "slug": r.slug, "application_id": r.application_id,
                      "application_name": r.application_name, "issue_prefix": r.issue_prefix,
                      "last_seen_at": t_json_opt(r.last_seen_at), "paused": r.paused, "token_prefix": r.token_prefix,
                      "repository_url": r.repository_url, "default_branch": r.default_branch}),
        slug: r.slug,
    }))
}

pub(crate) async fn scope(cx: &Ctx, app: i64, env: i64) -> Result<Scoped, Response> {
    if cx.current.user.is_none() {
        return Err(cx.redirect(Redirect::to("/sign_in")));
    }
    let Some(account) = cx.current.account.as_ref().map(|a| a.id) else {
        return Err(cx.redirect(Redirect::to("/accounts/new").notice("Create an account to get started")));
    };
    match find_environment(account, app, env).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err((StatusCode::NOT_FOUND, "Not Found").into_response()),
        Err(e) => {
            tracing::error!(error = %e, "environment lookup failed");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response())
        }
    }
}

/// Window, range, and step props shared by the environment pages.
pub fn window_props(p: &Params, now: i64) -> Value {
    // The same window and step the page's data uses (dashboard::PageContext),
    // so a custom ?from=&to= range is what the frontend is told, not 24h.
    let opt = |k: &str| Some(p.s(k)).filter(|v| !v.is_empty());
    let (window, from, to, step) = (opt("window"), opt("from"), opt("to"), opt("step"));
    let w = crate::dashboard::window::Window::parse(window.as_deref(), from.as_deref(), to.as_deref(), now);
    let step = crate::dashboard::window::step_key(w.from, w.to, step.as_deref());
    json!({"window": w.key, "range": w.to_h(), "step": step, "steps": crate::dashboard::window::steps_for(w.from, w.to)})
}

#[laravel::model::model(table = "saved_views", connection = "control_writes")]
struct SavedView {
    id: i64,
    environment_id: i64,
    #[column("created_at")]
    created: String,
    #[column("updated_at")]
    modified: String,
    name: String,
    page: String,
    #[column("query")]
    filter_query: Option<String>,
    window: Option<String>,
    params: String,
    pinned: bool,
    shared: bool,
    user_id: i64,
}

/// SavedView.props_for(environment, user). Only called after the account
/// and both path IDs have been checked by `scope`.
async fn saved_views(scoped: &Scoped, user: i64, base_path: &str) -> laravel::Result<Vec<Value>> {
    let (app, env) = (scoped.application_id, scoped.id);
    let views = db::query!(
        "SELECT id, environment_id, created_at, updated_at, name, page, query, \"window\", params, pinned, shared, user_id FROM saved_views
         WHERE environment_id = {env} AND (shared = 1 OR user_id = {user}) ORDER BY name"
    )
    .select_as::<SavedView>()
    .await?;
    Ok(views
        .into_iter()
        .map(|view| {
            let extra: Value = serde_json::from_str(&view.params).unwrap_or_else(|_| json!({}));
            let path = saved_view_path(app, env, &view.page, view.window.as_deref(), view.filter_query.as_deref(), &extra);
            json!({"id": view.id, "name": view.name, "page": view.page, "query": view.filter_query, "window": view.window,
               "params": extra, "pinned": view.pinned, "shared": view.shared, "mine": view.user_id == user,
               "url": format!("{base_path}{path}")})
        })
        .collect())
}

/// SavedView::PAGE_PATHS -> the index path with window, q and params.
pub fn saved_view_path(app: i64, env: i64, page: &str, window: Option<&str>, query: Option<&str>, extra: &Value) -> String {
    let segment = match page {
        "view_renders" => "views",
        "cache_events" => "cache",
        "mails" => "mail",
        "llm_calls" => "llm",
        "storage_ops" => "storage",
        "people" => "users",
        p => p,
    };
    let mut q = form_urlencoded::Serializer::new(String::new());
    if let Some(w) = window.filter(|w| !w.is_empty()) {
        q.append_pair("window", w);
    }
    if let Some(s) = query.filter(|s| !s.is_empty()) {
        q.append_pair("q", s);
    }
    for (k, v) in extra.as_object().into_iter().flatten() {
        q.append_pair(k, v.as_str().map_or_else(|| v.to_string(), str::to_string).as_str());
    }
    let q = q.finish();
    let base = format!("/apps/{app}/envs/{env}/{segment}");
    if q.is_empty() { base } else { format!("{base}?{q}") }
}

pub const SAVED_VIEW_PAGES: [&str; 16] = [
    "requests",
    "jobs",
    "scheduled_tasks",
    "commands",
    "exceptions",
    "queries",
    "spans",
    "logs",
    "visits",
    "people",
    "tenants",
    "llm_calls",
    "outgoing_requests",
    "cache_events",
    "mails",
    "notifications",
];

/// Fetch the page's control data and tenant telemetry, mapping dashboard
/// errors to the HTTP status codes the Inertia client expects.
async fn props_for(cx: &Ctx, component: &str, scoped: &Scoped, params: &Params, segments: &[(String, String)]) -> Result<Value, Response> {
    use super::dashboard_bridge::{DbControl, page_fn};
    use crate::dashboard::{PageError, pool};
    // alerts/index is control rows only (web/alerts.rs).
    if component == "alerts/index" {
        let (account, env, q) = (cx.account_id(), scoped.id, params.s("q"));
        let admin = super::alerts::viewer_is_admin(cx).await;
        return match super::alerts::rows(account, Some(env), &q, admin).await {
            Ok(rows) => Ok(super::alerts::props(rows, &q)),
            Err(e) => {
                tracing::error!(error = %e, "alerts failed");
                Err((StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response())
            }
        };
    }
    let Some(f) = page_fn(component) else { return Ok(json!({})) };
    let env = scoped.id;
    // params[:x] for the query string and the route's own segments, as Rails merges them.
    // A `_`-prefixed key is the router's (`_environment_path`, `_logs_path`,
    // `_people_path`: paths the page functions render as links), never the
    // client's, so the query string cannot set one.
    let mut p: crate::dashboard::Params =
        params.0.iter().filter(|(k, _)| !k.starts_with('_')).map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_string))).collect();
    for (k, v) in segments {
        if k != "app" && k != "env" {
            p.insert(k.clone(), v.clone());
        }
    }
    let mut ctx = crate::dashboard::PageContext::new(env, crate::time::now_micros(), p, cx.state.cursor_key.clone());
    router_paths(&mut ctx, &cx.state.config.base_path, scoped.application_id, env, component);
    let state = cx.state.clone();
    let slug = scoped.slug.clone();
    // Read the specialized dashboard snapshot and telemetry on one blocking
    // task. Release the control DB lock before opening any tenant files.
    let result = laravel::task::spawn_blocking(move || {
        let control = state.control.with(|x| DbControl::load(x, env))?;
        let reader = state.readers.get(&slug).map_err(PageError::Sql)?;
        f(&reader, &ctx, &control)
    })
    .await
    .unwrap_or_else(|e| Err(PageError::Unprocessable(format!("page task failed: {e}"))));
    match result {
        Ok(v) if component == "usage/show" => usage_control_props(cx, scoped, v).await,
        Ok(v) if component == "overview/show" => uptime_overview_props(scoped, v).await,
        Ok(v) => Ok(v),
        Err(PageError::NotFound) => Err((StatusCode::NOT_FOUND, "Not Found").into_response()),
        Err(PageError::Unprocessable(m)) => Err((StatusCode::UNPROCESSABLE_ENTITY, m).into_response()),
        Err(PageError::Sql(e)) if pool::timed_out(&e) => {
            tracing::warn!(component, "page stopped at the query time limit");
            Err((StatusCode::SERVICE_UNAVAILABLE, format!("{} Choose a shorter window.", pool::TIMED_OUT)).into_response())
        }
        Err(PageError::Sql(e)) => {
            tracing::error!(component, error = %e, "page query failed");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response())
        }
    }
}

/// The paths the page functions take from the router (docs/DIFFERENCES.md,
/// "URL helpers"): `_environment_path` for executions#show's trace link, and
/// tenants#show's `_logs_path` (logs filtered to the tenant) and
/// `_people_path`, both in the current window like TenantsController#links.
fn router_paths(ctx: &mut crate::dashboard::PageContext, base_path: &str, app: i64, env: i64, component: &str) {
    let env_path = format!("{base_path}/apps/{app}/envs/{env}");
    if component == "tenants/show" {
        let window = |q: &mut form_urlencoded::Serializer<String>| {
            if ctx.window.is_custom() {
                q.append_pair("from", &crate::time::iso8601_6(ctx.window.from)).append_pair("to", &crate::time::iso8601_6(ctx.window.to));
            } else {
                q.append_pair("window", &ctx.window.key);
            }
        };
        let mut logs = form_urlencoded::Serializer::new(String::new());
        window(&mut logs);
        logs.append_pair("q", &crate::dashboard::filter_query::token("tenant", &ctx.param_s("id")));
        let mut people = form_urlencoded::Serializer::new(String::new());
        window(&mut people);
        let (logs, people) = (format!("{env_path}/logs?{}", logs.finish()), format!("{env_path}/users?{}", people.finish()));
        ctx.params.insert("_logs_path".into(), logs);
        ctx.params.insert("_people_path".into(), people);
    }
    ctx.params.insert("_environment_path".into(), env_path);
}

/// The overview's uptime stat (Rust-only): how many enabled monitors are
/// up and down, null without monitors so the stat stays hidden.
async fn uptime_overview_props(scoped: &Scoped, mut props: Value) -> Result<Value, Response> {
    #[derive(db::FromRow)]
    struct MonitorStatus {
        status: String,
    }
    let env = scoped.id;
    let monitors =
        db::query!("SELECT status FROM uptime_monitors WHERE environment_id = {env} AND enabled = 1").select_as::<MonitorStatus>().await.map_err(|e| {
            tracing::error!(error = %e, "uptime summary failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
        })?;
    let statuses: Vec<_> = monitors.iter().map(|m| m.status.as_str()).collect();
    let total = statuses.len();
    let down = statuses.iter().filter(|s| **s == "down").count();
    let overall = crate::uptime::overall(&statuses);
    props["uptime"] = if total == 0 { Value::Null } else { json!({"monitors": total, "down": down, "status": overall}) };
    Ok(props)
}

/// UsageController#show's control half: `account` (plan, quota, cap,
/// retention, the account's events this month), `environment_events`,
/// `db_bytes`. The quota is null when this server does not enforce one.
async fn usage_control_props(cx: &Ctx, scoped: &Scoped, mut props: Value) -> Result<Value, Response> {
    #[derive(db::FromRow)]
    struct Usage {
        account_events: i64,
        environment_events: i64,
    }
    let Some(account) = cx.current.account.as_ref() else { return Ok(props) };
    let (account_id, env) = (account.id, scoped.id);
    let month = format!("{}-01", crate::control::month_of(crate::time::now_micros()));
    // Both counts use the same snapshot, including the empty-month case.
    let Usage { account_events, environment_events } = db::query!(
        "SELECT COALESCE(SUM(m.events), 0) AS account_events,
                COALESCE(SUM(m.events) FILTER (WHERE m.environment_id = {env}), 0) AS environment_events
         FROM ingest_usage_months m JOIN environments e ON e.id = m.environment_id
         JOIN applications ap ON ap.id = e.application_id WHERE ap.account_id = {account_id} AND m.month = {month}"
    )
    .select_one_as::<Usage>()
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "usage counts failed");
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
    })?
    .expect("an aggregate without GROUP BY returns a row");
    let quota = if cx.state.config.enforce_quota { Some(account.monthly_event_quota) } else { None };
    props["account"] = json!({"plan": account.plan, "monthly_event_quota": quota, "additional_events_cap": account.additional_events_cap,
                              "retention_days": account.retention_days, "events_this_month": account_events});
    props["environment_events"] = json!(environment_events);
    props["db_bytes"] = cx.state.tenants.layout(&scoped.slug).map_or(Value::Null, |l| json!(l.bytes()));
    Ok(props)
}

async fn page(cx: Ctx, component: &'static str, segments: Vec<(String, String)>, q: Option<String>) -> Response {
    let seg = |k: &str| segments.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.parse::<i64>().ok());
    let (Some(app), Some(env)) = (seg("app"), seg("env")) else { return (StatusCode::NOT_FOUND, "Not Found").into_response() };
    let scoped = match scope(&cx, app, env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let params = match Params::from_query(q.as_deref()) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let views = match saved_views(&scoped, cx.user_id(), &cx.state.config.base_path).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "saved views failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response();
        }
    };
    let mut shared = window_props(&params, crate::time::now_micros());
    shared["environment"] = scoped.props.clone();
    shared["saved_views"] = Value::Array(views);
    let props = match props_for(&cx, component, &scoped, &params, &segments).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    cx.render(component, props, Some(shared)).await
}

// ---------------------------------------------------------------------------
// SavedViewsController

async fn saved_view_create(cx: Ctx, Path((app, env)): Path<(i64, i64)>, p: Params) -> Response {
    let scoped = match scope(&cx, app, env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let fallback = format!("/apps/{}/envs/{}", scoped.application_id, scoped.id);
    let name = p.s("name");
    let page = p.s("page");
    let errors = crate::control::validation::saved_view_errors(&name, &page, SAVED_VIEW_PAGES);
    if !errors.is_empty() {
        return cx.redirect(Redirect::to(cx.back_or(&fallback)).errors(errors));
    }
    let query = p.presence("query");
    let window = p.presence("window").map(|w| w.chars().take(8).collect::<String>());
    let extra = p.get("params").filter(|v| v.is_object()).cloned().unwrap_or(json!({}));
    let pinned = p.bool("pinned").unwrap_or(true);
    let shared = p.bool("shared").unwrap_or(true);
    let user = cx.user_id();
    let now = now_db();
    let r = SavedView::create()
        .environment_id(env)
        .user_id(user)
        .name(name)
        .page(page)
        .filter_query(query)
        .window(window)
        .params(extra.to_string())
        .pinned(pinned)
        .shared(shared)
        .created(now.clone())
        .modified(now)
        .await;
    match r {
        Ok(_) => cx.redirect(Redirect::to(cx.back_or(&fallback)).notice("View saved")),
        Err(e) => {
            tracing::error!(error = %e, "saving a view failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
        }
    }
}

/// Its owner, or an account admin, may change a view.
async fn editable(cx: &Ctx, env: i64, id: i64) -> Result<(), Response> {
    let user = cx.user_id();
    let account = cx.account_id();
    #[derive(db::FromRow)]
    struct ViewAccess {
        owner: i64,
        role: String,
    }
    let access = db::query!(
        "SELECT v.user_id AS owner, m.role FROM saved_views v
         JOIN environments e ON e.id = v.environment_id
         JOIN applications ap ON ap.id = e.application_id
         JOIN memberships m ON m.account_id = ap.account_id AND m.user_id = {user}
         WHERE v.id = {id} AND v.environment_id = {env} AND ap.account_id = {account}"
    )
    .select_one_as::<ViewAccess>()
    .await;
    match access {
        Ok(None) => Err((StatusCode::NOT_FOUND, "Not Found").into_response()),
        Ok(Some(view)) => {
            if view.owner == user || matches!(cx.current.effective_role(Some(view.role)).as_deref(), Some("owner" | "admin")) {
                Ok(())
            } else {
                Err(StatusCode::FORBIDDEN.into_response())
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "saved view lookup failed");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response())
        }
    }
}

async fn saved_view_update(cx: Ctx, Path((app, env, id)): Path<(i64, i64, i64)>, p: Params) -> Response {
    let scoped = match scope(&cx, app, env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = editable(&cx, env, id).await {
        return r;
    }
    let fallback = format!("/apps/{}/envs/{}", scoped.application_id, scoped.id);
    let name = p.has("name").then(|| p.s("name"));
    if name.as_ref().is_some_and(|n| n.trim().is_empty()) {
        return cx.redirect(Redirect::to(cx.back_or(&fallback)).error("name", "can't be blank"));
    }
    let pinned = p.bool("pinned");
    let shared = p.bool("shared");
    let mut update = SavedView::query().filter(SavedView::id.eq(id) & SavedView::environment_id.eq(env)).update().modified(now_db());
    if let Some(name) = name {
        update = update.name(name);
    }
    if let Some(pinned) = pinned {
        update = update.pinned(pinned);
    }
    if let Some(shared) = shared {
        update = update.shared(shared);
    }
    let r = update.await;
    match r {
        Ok(_) => cx.redirect(Redirect::to(cx.back_or(&fallback)).notice("View updated")),
        Err(e) => {
            tracing::error!(error = %e, "updating a view failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
        }
    }
}

async fn saved_view_destroy(cx: Ctx, Path((app, env, id)): Path<(i64, i64, i64)>) -> Response {
    let scoped = match scope(&cx, app, env).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = editable(&cx, env, id).await {
        return r;
    }
    let fallback = format!("/apps/{}/envs/{}", scoped.application_id, scoped.id);
    match SavedView::query().filter(SavedView::id.eq(id) & SavedView::environment_id.eq(env)).delete().await {
        Ok(_) => cx.redirect(Redirect::to(cx.back_or(&fallback)).notice("View deleted")),
        Err(e) => {
            tracing::error!(error = %e, "deleting a view failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_presets_and_steps_match_the_gem() {
        let p = Params::from_query(Some("window=7d&step=1d")).unwrap();
        let w = window_props(&p, 1_791_900_000_000_000);
        assert_eq!(w["window"], "7d");
        assert_eq!(w["step"], "1d");
        assert_eq!(w["steps"], json!(["1h", "6h", "1d"]));
        let d = window_props(&Params::default(), 1_791_900_000_000_000);
        assert_eq!((d["window"].as_str(), d["step"].as_str()), (Some("24h"), Some("1h")));
        assert_eq!(d["steps"], json!(["5m", "15m", "1h", "6h"]));
    }

    /// A custom range is reported as itself, as the data uses it, so the
    /// frontend keeps it on navigation instead of falling back to 24h.
    #[test]
    fn a_custom_range_is_reported_as_custom() {
        let p = Params::from_query(Some("from=2026-10-01T00:00:00Z&to=2026-10-03T00:00:00Z")).unwrap();
        let w = window_props(&p, 1_791_900_000_000_000);
        assert_eq!(w["window"], "custom");
        assert_eq!(w["range"]["from"], "2026-10-01T00:00:00.000000Z");
        assert_eq!(w["range"]["to"], "2026-10-03T00:00:00.000000Z");
        assert_eq!(w["step"], "1h");
    }

    #[tokio::test]
    async fn laravel_reads_scope_the_environment_and_order_only_visible_views() {
        use crate::control::{Control, create_account, create_environment, insert_application, insert_membership, insert_user, test_password};
        let dir = std::env::temp_dir().join(format!("rw-views-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let control = Control::open(&dir.join("control.sqlite3")).unwrap();
        let (account, app, production, user) = control
            .tx(|tx| {
                let user = insert_user(tx, "Alice", "alice@example.test", &test_password(), true)?;
                let other = insert_user(tx, "Bob", "bob@example.test", &test_password(), true)?;
                let account = create_account(tx, "Shop", user)?;
                insert_membership(tx, account, other, "member")?;
                let app = insert_application(tx, account, "Store", "store", "STR", None, "main")?;
                let (production, _) = create_environment(tx, app, "production")?;
                let (staging, _) = create_environment(tx, app, "staging")?;
                tx.execute("UPDATE environments SET paused_at = '2026-03-04', last_seen_at = '2026-03-04 09:10:11.123456' WHERE id = ?", [production])?;
                for (env, owner, name, shared) in [
                    (production, user, "Mine", false),
                    (production, other, "Everyone", true),
                    (production, other, "Other private", false),
                    (staging, user, "Other environment", true),
                ] {
                    tx.execute(
                        r#"INSERT INTO saved_views (environment_id, user_id, name, shared, page, "window", query, params, pinned, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'people', '7d', 'a b', '{"sort":"p95"}', 1, '2026-03-04', '2026-03-04')"#,
                        params![env, owner, name, shared],
                    )?;
                }
                Ok((account, app, production, user))
            })
            .unwrap();
        control
            .application()
            .scope(async || {
                assert!(find_environment(account + 1, app, production).await.unwrap().is_none());
                assert!(find_environment(account, app + 1, production).await.unwrap().is_none());
                let scoped = find_environment(account, app, production).await.unwrap().unwrap();
                assert_eq!(scoped.props["paused"], true);
                assert_eq!(scoped.props["last_seen_at"], "2026-03-04T09:10:11.123Z");
                assert_eq!(scoped.props["application_name"], "Store");
                assert!(scoped.props.get("token_digest").is_none());
                let views = saved_views(&scoped, user, "/railwatch").await.unwrap();
                assert_eq!(views.len(), 2);
                assert_eq!(views[0]["name"], "Everyone");
                assert_eq!(views[0]["mine"], false);
                assert_eq!(views[1]["name"], "Mine");
                assert_eq!(views[1]["mine"], true);
                assert_eq!(views[1]["shared"], false);
                assert_eq!(views[1]["url"], format!("/railwatch/apps/{app}/envs/{production}/users?window=7d&q=a+b&sort=p95"));
            })
            .await;
        drop(control);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn saved_view_urls_use_the_index_route() {
        assert_eq!(saved_view_path(1, 2, "people", Some("7d"), Some("a b"), &json!({"sort": "p95"})), "/apps/1/envs/2/users?window=7d&q=a+b&sort=p95");
        assert_eq!(saved_view_path(1, 2, "logs", None, None, &json!({})), "/apps/1/envs/2/logs");
    }
}
