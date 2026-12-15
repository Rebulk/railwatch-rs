//! AlertsController (railwatch-cloud @ 464f0fd): fired-alert history,
//! account-wide at /alerts and per environment, and retry.
//!
//! One deliberate difference (docs/DIFFERENCES.md): the environment page
//! also lists issue-less alerts whose payload names that environment
//! (`environment_id`: silent_environment, environment_recovered,
//! silent_host, crash_free_drop, quota). Rails filters the env page through
//! the alert's issue, so those only showed account-wide; here "my app went
//! silent" is on the page of the app that went silent.

#![allow(clippy::result_large_err)]

use axum::extract::{Path, RawQuery};
use axum::response::Response;
use laravel::db::{self, col};
use laravel::routing::Router;
use rusqlite::params;
use serde_json::{Value, json};

use super::controllers::{Membership, guard, internal, not_found, require_account};
use super::inertia::{Ctx, Redirect, t_json, t_json_opt};
use super::params::Params;
use crate::alerts::rules;

/// Alert::STATUSES
pub const STATUSES: [&str; 7] = ["pending", "delivering", "sent", "failed", "skipped", "collapsed", "summarized"];

pub fn routes(route: &mut Router) {
    route.get("/alerts", index);
    route.post("/alerts/{id}/retry", retry);
}

#[derive(db::FromRow)]
struct AlertRow {
    id: i64,
    event: String,
    status: String,
    sent_at: Option<String>,
    error: Option<String>,
    payload: String,
    created_at: String,
    integration_kind: String,
    integration_name: String,
    issue_id: Option<i64>,
    issue_key: Option<String>,
    issue_title: Option<String>,
}

impl AlertRow {
    fn props(self, admin: bool) -> Value {
        let mut payload: Value = serde_json::from_str(&self.payload).unwrap_or_else(|_| json!({}));
        if !admin && let Some(url) = payload.get("url").and_then(Value::as_str).map(str::to_string) {
            let shown = crate::uptime::shown_url(&url, false);
            // Older probe errors could repeat the full URL in the detail.
            for key in ["message", "detail"] {
                if let Some(Value::String(m)) = payload.get_mut(key) {
                    *m = crate::uptime::shown_text(m, &url, false);
                }
            }
            payload["url"] = shown.map_or(Value::Null, Value::String);
        }
        let issue = self.issue_id.map(|id| json!({"id": id, "key": self.issue_key, "title": self.issue_title}));
        json!({
            "id": self.id, "event": self.event, "status": self.status,
            "sent_at": t_json_opt(self.sent_at), "error": self.error, "payload": payload,
            "created_at": t_json(&self.created_at),
            "integration": {"kind": self.integration_kind, "name": self.integration_name},
            "issue": issue,
        })
    }
}

/// Scope through the integration so test alerts with no rule are included.
/// Issue-less alerts identify their environment in the payload.
pub(super) async fn rows(account: i64, environment: Option<i64>, q: &str, admin: bool) -> laravel::Result<Vec<Value>> {
    let parsed = crate::dashboard::filter_query::parse(Some(q));
    let event = parsed.field("event").filter(|e| rules::EVENTS.contains(e));
    let status = parsed.field("status").filter(|s| STATUSES.contains(s));
    let alerts = db::table("alerts as a")
        .join("integrations as i", col("i.id").eq(col("a.integration_id")))
        .left_join("issues as s", col("s.id").eq(col("a.issue_id")))
        .left_join("applications as ap", col("ap.id").eq(col("s.application_id")))
        .select([
            "a.id",
            "a.event",
            "a.status",
            "a.sent_at",
            "a.error",
            "a.payload",
            "a.created_at",
            "i.kind as integration_kind",
            "i.name as integration_name",
            "s.id as issue_id",
            "s.title as issue_title",
        ])
        .add_select([db::raw!("ap.issue_prefix || '-' || s.number").alias("issue_key")])
        .filter(col("i.account_id").eq(account))
        // The two foreign keys do not enforce that a linked issue belongs
        // to the integration's account. Never display a mismatched row.
        .filter(col("a.issue_id").is_null() | col("ap.account_id").eq(col("i.account_id")))
        .when_some(environment, |query, env| {
            query.filter(col("s.environment_id").eq(env) | db::raw!("a.issue_id IS NULL AND json_extract(a.payload, '$.environment_id') = {env}"))
        })
        .when_some(event, |query, event| query.filter(col("a.event").eq(event)))
        .when_some(status, |query, status| query.filter(col("a.status").eq(status)))
        .order_by(col("a.created_at").desc())
        .order_by(col("a.id").desc())
        .limit(200)
        .get::<AlertRow>()
        .await?;
    Ok(alerts.into_iter().map(|row| row.props(admin)).collect())
}

pub fn props(alerts: Vec<Value>, q: &str) -> Value {
    json!({"alerts": alerts, "q": q, "statuses": STATUSES})
}

async fn index(cx: Ctx, RawQuery(q): RawQuery) -> Response {
    let account = guard!(require_account(&cx));
    let q = Params::from_query(q.as_deref()).s("q");
    let admin = viewer_is_admin(&cx).await;
    match rows(account, None, &q, admin).await {
        Ok(alerts) => cx.render("alerts/index", props(alerts, &q), None).await,
        Err(e) => internal(e),
    }
}

/// Whether the signed-in viewer manages the current account.
pub(crate) async fn viewer_is_admin(cx: &Ctx) -> bool {
    let (Some(user), Some(account)) = (cx.current.user.as_ref().map(|u| u.id), cx.current.account.as_ref().map(|a| a.id)) else { return false };
    let role = match Membership::role_for(account, user).await {
        Ok(role) => role,
        Err(error) => {
            tracing::error!(%error, "could not verify the viewer's membership");
            return false;
        }
    };
    can_manage(role.as_deref(), cx.current.proxy_role.as_deref())
}

/// The proxy can cap an existing membership. It cannot supply a missing
/// membership or override a demotion between sign-in and rendering.
fn can_manage(role: Option<&str>, proxy_role: Option<&str>) -> bool {
    let admin = |role: &str| matches!(role, "owner" | "admin");
    role.is_some_and(admin) && proxy_role.is_none_or(admin)
}

async fn retry(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_account(&cx));
    let r = cx
        .state
        .db(move |c| {
            c.with(|x| {
                let owned: bool = x.query_row(
                    "SELECT EXISTS (SELECT 1 FROM alerts a JOIN integrations i ON i.id = a.integration_id WHERE a.id = ? AND i.account_id = ?)",
                    params![id, account],
                    |r| r.get(0),
                )?;
                if !owned {
                    return Ok(None);
                }
                crate::alerts::outbox::retry(x, id).map(Some)
            })
        })
        .await;
    let back = cx.back_or("/alerts");
    match r {
        Ok(Some(true)) => cx.redirect(Redirect::to(back).notice("Retrying alert")),
        Ok(Some(false)) => cx.redirect(Redirect::to(back).alert("Only failed alerts can be retried")),
        Ok(None) => not_found(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Control, create_account, create_environment, insert_application, insert_user, test_password};

    #[test]
    fn full_urls_require_an_admin_membership_and_a_permitting_proxy_role() {
        assert!(can_manage(Some("owner"), None));
        assert!(can_manage(Some("admin"), Some("admin")));
        assert!(!can_manage(Some("owner"), Some("member")));
        assert!(!can_manage(Some("member"), Some("admin")));
        assert!(!can_manage(None, Some("admin")));
        assert!(!can_manage(Some("admin"), Some("unknown")));
    }

    #[tokio::test]
    async fn env_page_lists_its_issue_alerts_and_its_issueless_watchdog_alerts_only() {
        let dir = std::env::temp_dir().join(format!("rw-alerts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        let other = c.tx(|tx| create_account(tx, "Other", user)).unwrap();
        let app = c.tx(|tx| insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
        let (prod, _) = c.tx(|tx| create_environment(tx, app, "production")).unwrap();
        let (staging, _) = c.tx(|tx| create_environment(tx, app, "staging")).unwrap();
        c.with(|x| {
            x.execute_batch(&format!(
                "INSERT INTO integrations (id, account_id, kind, name, settings, created_at, updated_at) VALUES (1, {account}, 'webhook', 'Hook', '{{}}', 't', 't'), (2, {other}, 'webhook', 'Theirs', '{{}}', 't', 't');
                 INSERT INTO issues (id, application_id, environment_id, number, title, group_hash, first_seen_at, last_seen_at, created_at, updated_at)
                   VALUES (1, {app}, {prod}, 7, 'Boom', 'g1', 't', 't', 't', 't'), (2, {app}, {staging}, 8, 'Bust', 'g2', 't', 't', 't', 't');
                 INSERT INTO alerts (id, event, integration_id, issue_id, payload, status, created_at, updated_at) VALUES
                   (1, 'new_issue', 1, 1, '{{}}', 'sent', '2026-10-14 01:00:00', 't'),
                   (2, 'new_issue', 1, 2, '{{}}', 'sent', '2026-10-14 01:01:00', 't'),
                   (3, 'silent_environment', 1, NULL, '{{\"environment_id\":{prod},\"message\":\"web-1 in production has sent nothing\"}}', 'failed', '2026-10-14 01:02:00', 't'),
                   (4, 'silent_environment', 1, NULL, '{{\"environment_id\":{staging}}}', 'sent', '2026-10-14 01:03:00', 't'),
                   (5, 'new_issue', 1, NULL, '{{\"test\":true}}', 'sent', '2026-10-14 01:04:00', 't'),
                   (6, 'quota', 2, NULL, '{{\"environment_id\":{prod}}}', 'sent', '2026-10-14 01:05:00', 't'),
                   (7, 'new_issue', 2, 1, '{{}}', 'sent', '2026-10-14 01:05:00', 't');"
            ))
        })
        .unwrap();
        c.application()
            .scope(async || {
                let ids = |v: Vec<Value>| v.iter().map(|a| a["id"].as_i64().unwrap()).collect::<Vec<_>>();
                assert_eq!(
                    ids(rows(account, Some(prod), "", true).await.unwrap()),
                    [3, 1],
                    "prod's issue alert + its silence; not staging's, not the test, not another account's"
                );
                assert_eq!(ids(rows(account, None, "", true).await.unwrap()), [5, 4, 3, 2, 1], "account-wide: every alert of this account's integrations");
                assert_eq!(ids(rows(other, None, "", true).await.unwrap()), [6], "an integration must not expose another account's issue");
                assert_eq!(ids(rows(account, None, "status:failed", true).await.unwrap()), [3]);
                assert_eq!(ids(rows(account, Some(prod), "event:new_issue status:sent", true).await.unwrap()), [1]);
                assert_eq!(
                    ids(rows(account, None, "event:silent_environment status:bogus", true).await.unwrap()),
                    [4, 3],
                    "unknown status is ignored, as Rails"
                );
                let one = rows(account, Some(prod), "", true).await.unwrap();
                assert_eq!(one[1]["issue"], json!({"id": 1, "key": "SHOP-7", "title": "Boom"}));
                assert_eq!(one[0]["issue"], Value::Null);
                assert_eq!(one[0]["integration"], json!({"kind": "webhook", "name": "Hook"}));
                // alerts/index.tsx dereferences p.alerts and p.statuses; missing keys blank the page.
                let p = props(one, "status:failed");
                assert_eq!((p["q"].as_str(), p["statuses"].as_array().map(Vec::len)), (Some("status:failed"), Some(7)));
            })
            .await;
        drop(c);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
