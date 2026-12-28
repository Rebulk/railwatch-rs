//! `list_audit_events`: who changed access to the caller's accounts, and
//! when (audit.rs). For owners and admins only.

use rusqlite::params_from_iter;
use rusqlite::types::Value as Sql;
use serde_json::{Value, json};

use super::{Args, Mcp, R, clamp};

const HIDDEN: &str = "ip addresses and user agents are left out: they are shown to a token with the security scope (Settings > Profile > API & MCP tokens).";
const OUTSIDE: &str = "outside_railwatch: written straight to the database, not through Railwatch. Railwatch cannot know who did it; compare occurred_at with the server's SSH logins.";

impl Mcp<'_> {
    pub(super) fn list_audit_events(&self, a: &Args) -> R<String> {
        let (accounts, binds) = self.accounts_sql();
        let accounts: Vec<i64> = self.env.control.with(|c| c.prepare(&accounts)?.query_map(params_from_iter(binds), |r| r.get(0))?.collect())?;
        let admin: Vec<i64> = accounts.into_iter().filter(|id| self.token.is_admin_of(self.env.control, *id)).collect();
        if admin.is_empty() || self.token.application_id.is_some() {
            return Ok(json!({"events": [], "note": "The audit trail is for account owners and admins, with a token that is not limited to one application."})
                .to_string());
        }
        // Integers read from the database, so safe to write into the SQL.
        let admin = admin.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        // A sign-in or an unrestricted token belongs to a person, not an
        // account. An admin sees those of people who are in no account but
        // theirs, so nobody learns what a shared member does elsewhere.
        let mut sql = format!(
            "SELECT id, occurred_at, action, subject_id, account_id, user_id, label, detail, source, actor_user_id, actor_email, ip_address, user_agent, request
             FROM audit_events e WHERE (e.account_id IN ({admin}) OR (e.account_id IS NULL AND (e.user_id = ?1 OR (
               EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = e.user_id AND m.account_id IN ({admin}))
               AND NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = e.user_id AND m.account_id NOT IN ({admin}))))))"
        );
        let mut binds: Vec<Sql> = vec![self.token.user_id.into()];
        let action = a.s("action");
        if !action.is_empty() {
            // "api_token" is every token event; "api_token.created" just that.
            binds.push(action.into());
            let n = binds.len();
            sql.push_str(&format!(" AND (e.action = ?{n} OR substr(e.action, 1, length(?{n}) + 1) = ?{n} || '.')"));
        }
        if a.get("outside_only").as_bool() == Some(true) {
            sql.push_str(" AND e.source IS NULL");
        }
        if let Some(before) = a.get("before_id").as_i64() {
            binds.push(before.into());
            sql.push_str(&format!(" AND e.id < ?{}", binds.len()));
        }
        sql.push_str(&format!(" ORDER BY e.id DESC LIMIT {}", clamp(a.get("limit"), 50, 200)?));
        let addresses = self.token.allows(super::security::SECURITY_SCOPE);
        let events: Vec<Value> = self.env.control.with(|c| {
            c.prepare(&sql)?
                .query_map(params_from_iter(binds), |r| {
                    let mut detail: Value = serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or(Value::Null);
                    if let (false, Some(d)) = (addresses, detail.as_object_mut()) {
                        d.remove("ip_address");
                        d.remove("user_agent");
                    }
                    let through = r.get::<_, Option<String>>(8)?.is_some();
                    let mut event = json!({
                        "id": r.get::<_, i64>(0)?, "occurred_at": super::super::inertia::t_json(&r.get::<_, String>(1)?), "action": r.get::<_, String>(2)?,
                        "subject_id": r.get::<_, i64>(3)?, "account_id": r.get::<_, Option<i64>>(4)?, "user_id": r.get::<_, Option<i64>>(5)?,
                        "label": r.get::<_, Option<String>>(6)?, "detail": detail,
                        "source": if through { "railwatch" } else { "outside_railwatch" },
                        "actor": {"user_id": r.get::<_, Option<i64>>(9)?, "email": r.get::<_, Option<String>>(10)?, "request": r.get::<_, Option<String>>(13)?},
                    });
                    if addresses {
                        event["actor"]["ip_address"] = json!(r.get::<_, Option<String>>(11)?);
                        event["actor"]["user_agent"] = json!(r.get::<_, Option<String>>(12)?);
                    }
                    Ok(event)
                })?
                .collect()
        })?;
        let mut out = json!({"events": events, "sources": OUTSIDE});
        if !addresses {
            out["note"] = json!(HIDDEN);
        }
        Ok(out.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::seeded;
    use crate::audit::{Actor, on_thread};
    use crate::control::{create_account, insert_membership, insert_user, issue_api_token, test_password};
    use serde_json::json;

    /// 2026-12-15: four tokens were inserted with sqlite3 on the host, and it
    /// took server logs and git history to work out where they came from.
    #[test]
    fn a_token_written_straight_to_the_database_is_told_apart_from_one_made_in_the_app() {
        let f = seeded("audit-outside");
        let actor =
            Actor { user_id: Some(1), email: Some("ada@example.com".into()), ip: Some("192.0.2.7".into()), request: "POST /x".into(), ..Actor::default() };
        on_thread(Some(actor), || f.c.tx(|tx| issue_api_token(tx, 1, "in-app", &["mcp".into()], None, None, None))).unwrap();
        // Another connection, as the sqlite3 command is.
        let path: String = f.c.with(|c| c.query_row("SELECT file FROM pragma_database_list WHERE name = 'main'", [], |r| r.get(0))).unwrap();
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(
                "INSERT INTO api_tokens (user_id, name, scopes, account_id, token_digest, created_at, updated_at) VALUES (1, 'warren-space', '[\"mcp\", \"read\"]', 1, 'top-secret-digest', 'x', 'x');
                 UPDATE api_tokens SET revoked_at = 'x' WHERE name = 'warren-space';",
            )
            .unwrap();
        // A later write through the app must not claim the outside rows.
        f.c.tx(|tx| issue_api_token(tx, 1, "later", &["mcp".into()], None, None, None)).unwrap();

        let v = f.tool("list_audit_events", json!({"action": "api_token"}));
        let seen: Vec<_> = v["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["label"].as_str().unwrap(), e["action"].as_str().unwrap(), e["source"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen[..4],
            [
                ("later", "api_token.created", "railwatch"),
                ("warren-space", "api_token.revoked", "outside_railwatch"),
                ("warren-space", "api_token.created", "outside_railwatch"),
                ("in-app", "api_token.created", "railwatch"),
            ]
        );
        assert_eq!(v["events"][3]["actor"]["email"], "ada@example.com");
        assert_eq!(v["events"][3]["actor"]["request"], "POST /x");
        assert!(!v.to_string().contains("192.0.2.7"), "addresses need the security scope");
        assert!(!v.to_string().contains("top-secret-digest"), "no credential, not even its digest");
        assert_eq!(f.tool("list_audit_events", json!({"outside_only": true}))["events"].as_array().unwrap().len(), 2);
        f.grant_security();
        assert!(f.tool("list_audit_events", json!({}))["events"].to_string().contains("192.0.2.7"));
    }

    #[test]
    fn using_a_token_is_not_a_change_and_events_cannot_be_rewritten() {
        let f = seeded("audit-fixed");
        let count = || f.c.with(|c| c.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get::<_, i64>(0))).unwrap();
        let before = count();
        f.tool("list_applications", json!({}));
        assert!(
            f.c.with(|c| c.query_row("SELECT last_used_at IS NOT NULL FROM api_tokens", [], |r| r.get::<_, bool>(0))).unwrap(),
            "premise: the use was recorded"
        );
        assert_eq!(count(), before);
        for sql in ["DELETE FROM audit_events", "UPDATE audit_events SET actor_email = 'eve@example.com'", "UPDATE audit_events SET source = NULL"] {
            assert!(f.c.with(|c| c.execute(sql, [])).is_err(), "{sql}");
        }
    }

    #[test]
    fn only_admins_read_it_and_only_for_their_own_accounts() {
        let f = seeded("audit-scope");
        let (eve, other) =
            f.c.tx(|tx| {
                let eve = insert_user(tx, "Eve", "eve@example.com", &test_password(), true)?;
                Ok((eve, create_account(tx, "Other", eve)?))
            })
            .unwrap();
        f.c.tx(|tx| issue_api_token(tx, eve, "theirs", &["mcp".into()], Some(other), None, None)).unwrap();
        // Eve is also in Ada's account: her global events are still not Ada's.
        f.c.tx(|tx| insert_membership(tx, 1, eve, "member")).unwrap();
        f.c.tx(|tx| issue_api_token(tx, eve, "global", &["mcp".into()], None, None, None)).unwrap();
        let v = f.tool("list_audit_events", json!({}));
        let labels: Vec<_> = v["events"].as_array().unwrap().iter().filter(|e| e["action"] == "api_token.created").map(|e| e["label"].clone()).collect();
        assert_eq!(labels, ["t"], "{v}");
        f.c.tx(|tx| Ok(tx.execute("UPDATE memberships SET role = 'member' WHERE account_id = 1", [])?)).unwrap();
        assert_eq!(f.tool("list_audit_events", json!({}))["events"], json!([]));
    }
}
