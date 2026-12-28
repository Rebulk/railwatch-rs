//! Settings::IntegrationsController and Settings::AlertRulesController
//! (railwatch-cloud @ 464f0fd): where alerts go, and which events send them.
//! Props, flash texts, validation messages and redirect targets are Rails'.
//! Not here: Linear (OAuth, sync, webhook health), so `linear_oauth_enabled`
//! is always false and the `linear` kind is not offered.

#![allow(clippy::result_large_err)]

use axum::extract::Path;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use laravel::db;
use laravel::routing::Router;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};

use super::controllers::{guard, internal, not_found, require_account, require_admin};
use super::inertia::{Ctx, NavigationApplication, Redirect, navigation_applications, t_json_opt};
use super::params::Params;
use crate::alerts::integration::{self, Integration, SettingsCipher};
use crate::alerts::rules;

const INDEX: &str = "/settings/integrations";
/// Issue::KINDS, Issue::PRIORITIES
const ISSUE_KINDS: [&str; 3] = ["exception", "performance", "anomaly"];
const PRIORITIES: [&str; 4] = ["low", "normal", "high", "urgent"];

pub fn routes(route: &mut Router) {
    route.get(INDEX, index);
    route.post(INDEX, create);
    route.on(&[Method::PATCH, Method::PUT], "/settings/integrations/{id}", update);
    route.delete("/settings/integrations/{id}", destroy);
    route.post("/settings/integrations/{id}/send_test", send_test);
    route.post("/settings/alert_rules", rule_create);
    route.delete("/settings/alert_rules/{id}", rule_destroy);
}

fn cipher(cx: &Ctx) -> SettingsCipher {
    cx.state.settings_cipher.clone()
}

/// `params.fetch(:settings, {}).permit(:to, :webhook_url, :url, :secret, :api_key, :team_id)`
fn permitted_settings(p: &Params) -> Map<String, Value> {
    let Some(Value::Object(given)) = p.get("settings") else { return Map::new() };
    ["to", "webhook_url", "url", "secret", "api_key", "team_id"]
        .iter()
        .filter_map(|k| match given.get(*k) {
            Some(v @ (Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null)) => Some((k.to_string(), v.clone())),
            _ => None,
        })
        .collect()
}

fn blank(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Bool(b) => !b,
        _ => false,
    }
}

/// IntegrationsController#integration_props: never the secrets themselves.
/// `admin`: the viewer can manage integrations; anyone else sees only the
/// host of a webhook URL (its path or query may be a credential).
fn integration_props(i: &Integration, admin: bool) -> Value {
    let mut settings: Map<String, Value> = i
        .settings
        .iter()
        .filter(|(k, _)| !["secret", "webhook_url", "api_key", "access_token", "refresh_token"].contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if i.kind == "slack" {
        settings.insert("webhook_url".into(), json!("configured"));
    }
    let mut destination = i.destination();
    if i.kind == "webhook" && !admin {
        let host = |u: &str| reqwest::Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_string));
        destination = destination.as_deref().and_then(host);
        if let Some(Value::String(u)) = settings.get("url") {
            let h = host(u).map_or(Value::Null, Value::String);
            settings.insert("url".into(), h);
        }
    }
    if i.kind == "linear" && ["api_key", "access_token"].iter().any(|k| i.settings.get(*k).is_some_and(|v| !blank(v))) {
        settings.insert("credential".into(), json!("configured"));
    }
    json!({
        "id": i.id, "kind": i.kind, "name": i.name, "enabled": i.enabled,
        "destination": destination, "last_delivered_at": t_json_opt(i.last_delivered_at.clone()),
        "last_received_at": t_json_opt(i.last_received_at.clone()), "last_synced_at": t_json_opt(i.last_synced_at.clone()),
        // A secret this server cannot decrypt is the integration's problem
        // to show, ahead of any older delivery error.
        "last_error": i.settings_error.clone().or_else(|| i.last_error.clone()),
        "settings": settings,
        "webhook_health": Value::Null,
    })
}

async fn alert_rules_props(account: i64) -> laravel::Result<Vec<Value>> {
    #[derive(db::FromRow)]
    struct AlertRule {
        id: i64,
        event: String,
        application: String,
        application_id: i64,
        integration: String,
        integration_id: i64,
        filters: String,
    }

    let rules = db::query!(
        "SELECT r.id, r.event, ap.name AS application, r.application_id, i.name AS integration, r.integration_id, r.filters
         FROM alert_rules r JOIN applications ap ON ap.id = r.application_id
         JOIN integrations i ON i.id = r.integration_id AND i.account_id = ap.account_id
         WHERE ap.account_id = {account} ORDER BY r.id"
    )
    .select_as::<AlertRule>()
    .await?;
    Ok(rules
        .into_iter()
        .map(|r| {
            let filters: Value = serde_json::from_str(&r.filters).unwrap_or_else(|_| json!({}));
            json!({
                "id": r.id, "event": r.event, "application": r.application, "application_id": r.application_id,
                "integration": r.integration, "integration_id": r.integration_id, "filters": filters,
            })
        })
        .collect())
}

/// The sidebar's ordered application tree also supplies both selectors.
/// Keep an empty list for applications that have no environments yet.
async fn index_props(account: i64, integrations: Vec<Value>) -> laravel::Result<(Value, Vec<NavigationApplication>)> {
    let (alert_rules, apps) = tokio::try_join!(alert_rules_props(account), navigation_applications(account, false))?;
    let mut environment_options = Map::new();
    let mut application_options = Vec::with_capacity(apps.len());
    for app in &apps {
        application_options.push(json!({"id": app.id, "name": app.name}));
        let envs = app.environments.iter().map(|e| json!({"id": e.id, "name": e.name})).collect();
        environment_options.insert(app.id.to_string(), Value::Array(envs));
    }
    let mut props = json!({
        "issue_kinds": ISSUE_KINDS, "priorities": PRIORITIES,
        "events": rules::EVENTS, "kinds": integration::KINDS,
        "linear_oauth_enabled": false,
    });
    props["integrations"] = Value::Array(integrations);
    props["alert_rules"] = Value::Array(alert_rules);
    props["application_options"] = Value::Array(application_options);
    props["environment_options"] = Value::Object(environment_options);
    Ok((props, apps))
}

async fn index(cx: Ctx) -> Response {
    let account = guard!(require_account(&cx));
    let user = cx.user_id();
    let cipher = cipher(&cx);
    let current = cx.current.clone();
    // Keep the role check and the decrypted destination projection under
    // the same control lock. A concurrent demotion must not split them.
    let integrations = cx
        .state
        .db(move |c| {
            c.with(|x| {
                let admin = matches!(current.effective_role(crate::control::membership_role(x, account, user)?).as_deref(), Some("owner" | "admin"));
                Ok(integration::for_account(x, Some(&cipher), account)?.iter().map(|i| integration_props(i, admin)).collect())
            })
        })
        .await;
    let integrations = match integrations {
        Ok(rows) => rows,
        Err(e) => return internal(e),
    };
    match index_props(account, integrations).await {
        Ok((props, apps)) => cx.render_with_navigation("settings/integrations/index", props, None, Some(apps)).await,
        Err(e) => internal(e),
    }
}

/// `require_verified_user`: 403 unless the current user verified their email.
fn require_verified(cx: &Ctx) -> Result<(), Response> {
    if cx.current.user.as_ref().is_some_and(|u| u.verified) { Ok(()) } else { Err(StatusCode::FORBIDDEN.into_response()) }
}

async fn create(cx: Ctx, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(require_verified(&cx));
    let (kind, name, settings) = (p.s("kind"), p.s("name"), permitted_settings(&p));
    let errors = integration::validate(&kind, &name, &settings);
    if !errors.is_empty() {
        return cx.redirect(Redirect::to(INDEX).errors(errors));
    }
    let cipher = cipher(&cx);
    match cx.state.db(move |c| c.tx(|x| Ok(integration::insert(x, &cipher, account, &kind, &name, &settings)?))).await {
        Ok(_) => cx.redirect(Redirect::to(INDEX).notice("Integration added")),
        Err(e) => internal(e),
    }
}

/// Name and enabled toggle, plus rotation of the destination itself.
/// Settings are merged, never replaced; a blank value leaves the existing
/// one alone (the form never sees the current secret).
async fn update(cx: Ctx, Path(id): Path<i64>, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(require_verified(&cx));
    let cipher = cipher(&cx);
    let c2 = cipher.clone();
    let found = match cx.state.db(move |c| c.with(|x| integration::find_in_account(x, Some(&c2), account, id))).await {
        Ok(Some(i)) => i,
        Ok(None) => return not_found(),
        Err(e) => return internal(e),
    };
    if let Some(e) = &found.settings_error {
        // Merging into settings we cannot read would silently drop the
        // unreadable half; the operator re-creates the integration instead.
        return cx.redirect(Redirect::to(INDEX).alert(format!("Could not update {}: {e}", found.name)));
    }
    let name = if p.has("name") { p.s("name") } else { found.name.clone() };
    let enabled = if p.has("enabled") { p.bool("enabled").unwrap_or(false) } else { found.enabled };
    let mut settings = found.settings.clone();
    let given = permitted_settings(&p);
    let sets_recipient = given.get("to").is_some_and(|v| !blank(v));
    for (k, v) in given {
        if !blank(&v) {
            settings.insert(k, v);
        }
    }
    let mut errors = integration::validate(&found.kind, &name, &settings);
    // A recipient saved before it was checked does not stop an admin from
    // disabling, renaming or deleting the integration; only setting it, or
    // turning it back on, must pass.
    if !sets_recipient && !(enabled && !found.enabled) {
        errors.retain(|(_, m)| m != integration::RECIPIENT_INVALID);
    }
    if !errors.is_empty() {
        return cx.redirect(Redirect::to(INDEX).errors(errors));
    }
    match cx.state.db(move |c| c.tx(|x| Ok(integration::update(x, &cipher, &found, &name, enabled, &settings)?))).await {
        Ok(()) => cx.redirect(Redirect::to(INDEX).notice("Integration updated")),
        Err(e) => internal(e),
    }
}

async fn destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let exists: bool =
                    tx.query_row("SELECT EXISTS (SELECT 1 FROM integrations WHERE id = ? AND account_id = ?)", params![id, account], |r| r.get(0))?;
                if exists {
                    integration::destroy(tx, id)?;
                }
                Ok(exists)
            })
        })
        .await;
    match r {
        Ok(true) => cx.redirect(Redirect::to(INDEX).notice("Integration removed")),
        Ok(false) => not_found(),
        Err(e) => internal(e),
    }
}

/// One clearly labelled synthetic alert, delivered now; the answer
/// (including the failure) comes back in the flash. 5 per minute per user.
async fn send_test(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(require_verified(&cx));
    if cx.state.send_test_limit.exceeded(&cx.user_id()) {
        return cx.redirect(Redirect::to(INDEX).alert("Too many test deliveries. Try again in a minute."));
    }
    let name = match cx
        .state
        .db(move |c| {
            c.with(|x| x.query_row("SELECT name FROM integrations WHERE id = ? AND account_id = ?", params![id, account], |r| r.get::<_, String>(0)).optional())
        })
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return not_found(),
        Err(e) => return internal(e),
    };
    match crate::alerts::deliver_test(&cx.state.control, id).await {
        Ok("skipped") => cx.redirect(Redirect::to(INDEX).alert(format!("{name} is disabled, so nothing was sent."))),
        Ok(_) => cx.redirect(Redirect::to(INDEX).notice(format!("Test alert delivered to {name}."))),
        Err(e) => cx.redirect(Redirect::to(INDEX).alert(format!("Test delivery to {name} failed: {e}"))),
    }
}

/// AlertRulesController#filters: unknown kinds and priorities are dropped,
/// never stored, so a bad value cannot widen or silence a rule.
fn rule_filters(p: &Params) -> Map<String, Value> {
    let given = match p.get("filters") {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    let strings = |k: &str| -> Vec<String> {
        match given.get(k) {
            Some(Value::Array(a)) => a.iter().map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string)).collect(),
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Number(n)) => vec![n.to_string()],
            _ => vec![],
        }
    };
    let mut out = Map::new();
    // compact_blank.map(&:to_i): "abc".to_i is 0, as Ruby's.
    let ids: Vec<i64> = strings("environment_ids").iter().filter(|s| !s.trim().is_empty()).map(|s| ruby_to_i(s)).collect();
    if !ids.is_empty() {
        out.insert("environment_ids".into(), json!(ids));
    }
    let kinds: Vec<String> = strings("kinds").into_iter().filter(|k| ISSUE_KINDS.contains(&k.as_str())).collect();
    if !kinds.is_empty() {
        out.insert("kinds".into(), json!(kinds));
    }
    let min = given.get("min_priority").and_then(Value::as_str).unwrap_or("");
    if PRIORITIES.contains(&min) {
        out.insert("min_priority".into(), json!(min));
    }
    if let Some(t) = given.get("title_pattern").and_then(Value::as_str).filter(|t| !t.trim().is_empty()) {
        out.insert("title_pattern".into(), json!(t));
    }
    out
}

/// String#to_i: leading whitespace, optional sign, digits; else 0.
fn ruby_to_i(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let n: i64 = digits.bytes().take_while(u8::is_ascii_digit).fold(0i64, |a, b| a.saturating_mul(10).saturating_add((b - b'0') as i64));
    if neg { -n } else { n }
}

/// AlertRule's validations: event inclusion, valid_title_pattern.
fn rule_errors(event: &str, filters: &Map<String, Value>) -> Vec<(String, String)> {
    let mut errors = Vec::new();
    if !rules::EVENTS.contains(&event) {
        errors.push(("event".into(), "is not included in the list".into()));
    }
    if let Some(pattern) = filters.get("title_pattern").and_then(Value::as_str) {
        if pattern.chars().count() > rules::TITLE_PATTERN_MAX_LENGTH {
            errors.push(("filters".into(), format!("title pattern is too long (maximum is {} characters)", rules::TITLE_PATTERN_MAX_LENGTH)));
        } else if rules::regular_expression_pattern(pattern)
            && let Err(e) = rules::title_regex(&pattern[1..pattern.len() - 1])
        {
            errors.push(("filters".into(), format!("title pattern is not a valid regular expression: {e}")));
        }
    }
    errors
}

/// Whether the application already has this exact rule (event, filters and
/// integration). Each copy of a rule makes its own alert for one event, so
/// copies only multiply what the shared outbox has to deliver.
/// Filters compare as parsed JSON objects: an imported rule's stored text can
/// be formatted differently ("{ }") from what this form writes ("{}").
pub fn identical_rule_exists(x: &Connection, application_id: i64, integration_id: i64, event: &str, filters: &Map<String, Value>) -> rusqlite::Result<bool> {
    let mut s = x.prepare_cached("SELECT filters FROM alert_rules WHERE application_id = ? AND integration_id = ? AND event = ?")?;
    let stored = s.query_map(params![application_id, integration_id, event], |r| r.get::<_, String>(0))?;
    let wanted = Value::Object(filters.clone());
    for text in stored {
        if serde_json::from_str::<Value>(&text?).unwrap_or_else(|_| json!({})) == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inserts an alert rule (the setup CLI uses it too).
pub fn insert_rule(x: &Connection, application_id: i64, integration_id: i64, event: &str, filters: &Map<String, Value>) -> rusqlite::Result<i64> {
    let now = crate::control::now_db();
    x.execute(
        "INSERT INTO alert_rules (application_id, created_at, event, filters, integration_id, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        params![application_id, now, event, Value::Object(filters.clone()).to_string(), integration_id, now],
    )?;
    Ok(x.last_insert_rowid())
}

async fn rule_create(cx: Ctx, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    let (Some(app), Some(integ)) = (p.i64("application_id"), p.i64("integration_id")) else { return not_found() };
    let event = p.s("event");
    let filters = rule_filters(&p);
    enum Out {
        NotFound,
        Invalid(Vec<(String, String)>),
        Created,
    }
    let r = cx
        .state
        .db(move |c| {
            c.with(|x| {
                let ok_app: bool =
                    x.query_row("SELECT EXISTS (SELECT 1 FROM applications WHERE id = ? AND account_id = ?)", params![app, account], |r| r.get(0))?;
                let ok_int: bool =
                    x.query_row("SELECT EXISTS (SELECT 1 FROM integrations WHERE id = ? AND account_id = ?)", params![integ, account], |r| r.get(0))?;
                if !(ok_app && ok_int) {
                    return Ok(Out::NotFound);
                }
                let errors = rule_errors(&event, &filters);
                if !errors.is_empty() {
                    return Ok(Out::Invalid(errors));
                }
                if identical_rule_exists(x, app, integ, &event, &filters)? {
                    return Ok(Out::Invalid(vec![("event".into(), "already has an identical rule for this application and integration".into())]));
                }
                insert_rule(x, app, integ, &event, &filters)?;
                Ok(Out::Created)
            })
        })
        .await;
    match r {
        Ok(Out::Created) => cx.redirect(Redirect::to(INDEX).notice("Alert rule added")),
        Ok(Out::Invalid(e)) => cx.redirect(Redirect::to(INDEX).errors(e)),
        Ok(Out::NotFound) => not_found(),
        Err(e) => internal(e),
    }
}

/// `destroy`: the rule and its alerts (dependent: :destroy).
async fn rule_destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM alert_rules r JOIN applications ap ON ap.id = r.application_id WHERE r.id = ? AND ap.account_id = ?)",
                    params![id, account],
                    |r| r.get(0),
                )?;
                if exists {
                    tx.execute("UPDATE alerts SET summary_alert_id = NULL WHERE summary_alert_id IN (SELECT id FROM alerts WHERE alert_rule_id = ?)", [id])?;
                    tx.execute("DELETE FROM alerts WHERE alert_rule_id = ?", [id])?;
                    tx.execute("DELETE FROM alert_rules WHERE id = ?", [id])?;
                }
                Ok(exists)
            })
        })
        .await;
    match r {
        Ok(true) => cx.redirect(Redirect::to(INDEX).notice("Alert rule removed")),
        Ok(false) => not_found(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn integration_selectors_and_rules_share_two_account_scoped_reads() {
        use crate::control::{Control, create_environment, insert_account, insert_application};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let dir = std::env::temp_dir().join(format!("rw-integrations-{}", crate::control::base58(12)));
        std::fs::create_dir_all(&dir).unwrap();
        let control = Control::open(&dir.join("control.sqlite3")).unwrap();
        let (account, shop, archive, dev, prod, rule_id, second_id, integration_id) = control
            .tx(|x| {
                let account = insert_account(x, "Acme", "acme", 30)?;
                let other = insert_account(x, "Other", "other", 30)?;
                let shop = insert_application(x, account, "Shop", "shop", "SHOP", None, "main")?;
                let archive = insert_application(x, account, "Archive", "archive", "OLD", None, "main")?;
                let outside = insert_application(x, other, "Else", "else", "ELSE", None, "main")?;
                let (prod, _) = create_environment(x, shop, "production")?;
                let (dev, _) = create_environment(x, shop, "dev")?;
                create_environment(x, outside, "private")?;
                let cipher = SettingsCipher::new(b"test");
                let integration_id = integration::insert(x, &cipher, account, "email", "Ops", &Map::new())?;
                let foreign = integration::insert(x, &cipher, other, "email", "Other team", &Map::new())?;
                let filters = Map::from_iter([("environment_ids".into(), json!([dev]))]);
                let rule_id = insert_rule(x, shop, integration_id, "new_issue", &filters)?;
                insert_rule(x, outside, foreign, "new_issue", &Map::new())?;
                // Imported rows can associate an application with a destination
                // from another account. Neither direction may expose its name.
                insert_rule(x, shop, foreign, "new_issue", &Map::new())?;
                insert_rule(x, outside, integration_id, "new_issue", &Map::new())?;
                let second_id = insert_rule(x, archive, integration_id, "regressed_issue", &Map::new())?;
                x.execute("UPDATE alert_rules SET filters = 'legacy' WHERE id = ?", [second_id])?;
                Ok((account, shop, archive, dev, prod, rule_id, second_id, integration_id))
            })
            .unwrap();
        let (props, apps) = control
            .application()
            .scope(async || {
                let reads = Arc::new(AtomicUsize::new(0));
                let seen = reads.clone();
                db::listen(move |query| {
                    if query.read {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                });
                let page = index_props(account, Vec::new()).await.unwrap();
                assert_eq!(reads.load(Ordering::Relaxed), 2, "one rule query and one application/environment query");
                page
            })
            .await;
        assert_eq!(apps.iter().map(|app| app.id).collect::<Vec<_>>(), [archive, shop]);
        assert_eq!(props["application_options"], json!([{"id": archive, "name": "Archive"}, {"id": shop, "name": "Shop"}]));
        assert_eq!(
            props["environment_options"],
            json!({
                (archive.to_string()): [],
                (shop.to_string()): [{"id": dev, "name": "dev"}, {"id": prod, "name": "production"}],
            })
        );
        assert_eq!(
            props["alert_rules"],
            json!([{
                "id": rule_id, "event": "new_issue", "application": "Shop", "application_id": shop,
                "integration": "Ops", "integration_id": integration_id, "filters": {"environment_ids": [dev]},
            }, {
                "id": second_id, "event": "regressed_issue", "application": "Archive", "application_id": archive,
                "integration": "Ops", "integration_id": integration_id, "filters": {},
            }])
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rule_filters_drop_unknown_values_instead_of_widening_the_rule() {
        let p = Params(
            json!({"filters": {"environment_ids": ["3", "", "x7"], "kinds": ["exception", "bogus"], "min_priority": "critical", "title_pattern": "  "}})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(Value::Object(rule_filters(&p)), json!({"environment_ids": [3, 0], "kinds": ["exception"]}));
    }

    #[test]
    fn rule_validation_matches_alert_rule() {
        assert_eq!(rule_errors("nope", &Map::new()), vec![("event".to_string(), "is not included in the list".to_string())]);
        let long = Map::from_iter([("title_pattern".to_string(), json!("a".repeat(257)))]);
        assert!(rule_errors("new_issue", &long)[0].1.contains("maximum is 256"));
        let bad = Map::from_iter([("title_pattern".to_string(), json!("/(unclosed/"))]);
        assert!(rule_errors("new_issue", &bad)[0].1.starts_with("title pattern is not a valid regular expression"));
        assert!(rule_errors("silent_environment", &Map::new()).is_empty(), "the watchdog events are selectable");
    }

    #[test]
    fn integration_props_never_carry_secrets() {
        let i = Integration {
            id: 1,
            account_id: 1,
            kind: "webhook".into(),
            name: "Hook".into(),
            enabled: true,
            settings: json!({"url": "https://example.com/h", "secret": "s3cret"}).as_object().unwrap().clone(),
            settings_error: None,
            last_delivered_at: None,
            last_received_at: None,
            last_synced_at: None,
            last_error: None,
        };
        let p = integration_props(&i, true);
        assert!(!p.to_string().contains("s3cret"));
        assert_eq!(p["destination"], "https://example.com/h", "the destination is shown to an admin, as Rails does");
        let s =
            Integration { kind: "slack".into(), settings: json!({"webhook_url": "https://hooks.slack.com/services/T/B1/x"}).as_object().unwrap().clone(), ..i };
        assert_eq!(integration_props(&s, true)["settings"], json!({"webhook_url": "configured"}));
    }

    /// A webhook URL often carries its own credential (`?token=...`): a
    /// member who cannot edit integrations sees only where it goes.
    #[test]
    fn members_see_only_the_host_of_a_webhook_url() {
        let i = Integration {
            id: 1,
            account_id: 1,
            kind: "webhook".into(),
            name: "Hook".into(),
            enabled: true,
            settings: json!({"url": "https://example.com/hook?token=t0ps3cret"}).as_object().unwrap().clone(),
            settings_error: None,
            last_delivered_at: None,
            last_received_at: None,
            last_synced_at: None,
            last_error: None,
        };
        let member = integration_props(&i, false);
        assert!(!member.to_string().contains("t0ps3cret"), "{member}");
        assert_eq!((member["destination"].as_str(), member["settings"]["url"].as_str()), (Some("example.com"), Some("example.com")));
        let admin = integration_props(&i, true);
        assert_eq!(admin["destination"], "https://example.com/hook?token=t0ps3cret", "an admin manages it, so sees it whole");
    }
}
