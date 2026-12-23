//! Laravel request guard for existing Railwatch sessions. Public pages
//! accept guests too, so BrowserSession invokes it before CSRF and Inertia
//! instead of redirecting every unauthenticated request.

use super::{
    WebState, proxy_auth,
    session::{Account, find_account},
};
use crate::control::{self, Session, User};
use laravel::auth::{Authenticatable, RequestGuard};
use laravel::db::{self, FromRow};
use laravel::http::Request;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Identity {
    pub user: User,
    pub session: Session,
    pub account: Option<Account>,
}

impl Authenticatable for Identity {
    type Id = i64;
    fn auth_id(&self) -> i64 {
        self.user.id
    }
    // The request guard authenticates a signed cookie or proxy assertion.
    // A password is checked only by the sign-in and confirmation flows.
    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

pub(super) struct BrowserGuard {
    pub cookie: Option<String>,
    pub preferred: Option<i64>,
}

impl RequestGuard for BrowserGuard {
    type User = Identity;
    async fn user(&self, request: &mut Request) -> laravel::Result<Option<Identity>> {
        if let Some(proxy_auth::Proxied(claims)) = request.extension::<proxy_auth::Proxied>().cloned() {
            let state = request.extension::<Arc<WebState>>().expect("web state");
            // Provisioning and membership binding must remain one transaction.
            // Never fall through to a browser cookie on a rejected assertion.
            let result = state
                .db(move |control| {
                    control.tx(|tx| {
                        let (session, user, bound) = proxy_auth::resolve(tx, &claims)?;
                        let account = find_account(tx, user.id, Some(bound))?.filter(|a| a.id == bound);
                        Ok(Identity { session, user, account })
                    })
                })
                .await;
            return match result {
                Ok(identity) => Ok(Some(identity)),
                Err(control::ModelError::Sql(error)) => Err(error.into()),
                Err(control::ModelError::Invalid(reasons)) => {
                    tracing::warn!(?reasons, "trusted proxy request refused");
                    Err(laravel::abort(403))
                }
            };
        }
        let Some((session_id, given)) = self.cookie.as_deref().and_then(control::session_parts) else { return Ok(None) };
        let preferred = self.preferred;
        // One snapshot and one pool round trip for all three records. A
        // user without memberships can still sign in to create an account.
        let Some(row) = db::query!(
            "SELECT s.token, s.authenticated_at, u.id, u.email, u.name, u.password_digest,
                    u.verified, u.provider, u.editor, u.editor_root, u.weekly_digest,
                    u.created_at, u.updated_at, u.password_reset_sent_at,
                    a.id AS account_id, a.name AS account_name, a.slug, a.plan,
                    a.updated_at AS account_updated_at, a.monthly_event_quota,
                    a.additional_events_cap, a.retention_days, a.auto_resolve_after_days
             FROM sessions s JOIN users u ON u.id = s.user_id
             LEFT JOIN accounts a ON a.id = (
                 SELECT m.account_id FROM memberships m WHERE m.user_id = u.id
                 ORDER BY m.account_id = {preferred} DESC, m.account_id LIMIT 1
             )
             WHERE s.id = {session_id}"
        )
        .select_one()
        .await?
        else {
            return Ok(None);
        };
        let stored: Option<String> = row.try_get("token")?;
        if !control::session_matches(stored.as_deref(), given) {
            return Ok(None);
        }
        let user = User::from_row(&row)?;
        let session = Session { id: session_id, user_id: user.id, authenticated_at: row.try_get("authenticated_at")? };
        let account = match row.try_get::<Option<i64>>("account_id")? {
            None => None,
            Some(id) => Some(Account {
                id,
                name: row.try_get("account_name")?,
                slug: row.try_get("slug")?,
                plan: row.try_get("plan")?,
                updated_at: row.try_get("account_updated_at")?,
                monthly_event_quota: row.try_get("monthly_event_quota")?,
                additional_events_cap: row.try_get("additional_events_cap")?,
                retention_days: row.try_get("retention_days")?,
                auto_resolve_after_days: row.try_get("auto_resolve_after_days")?,
            }),
        };
        Ok(Some(Identity { session, user, account }))
    }
}

#[laravel::model::model(table = "sessions", connection = "control_writes")]
struct SessionToken {
    id: i64,
    user_id: i64,
    #[serde(skip)]
    token: Option<String>,
}

pub(super) async fn revoke_session(id: i64, user: i64) -> laravel::Result<u64> {
    SessionToken::query().filter(SessionToken::id.eq(id) & SessionToken::user_id.eq(user)).delete().await
}

pub(super) async fn session_cookie(id: i64) -> laravel::Result<Option<String>> {
    Ok(SessionToken::find(id).await?.map(|session| session.token.map_or_else(|| id.to_string(), |token| format!("{id}.{token}"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn guard_reads_the_exact_control_file_and_observes_committed_session_changes() {
        let dir = std::env::temp_dir().join(format!("rw-session-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let control = control::Control::open(&dir.join("control ?#1.sqlite3")).unwrap();
        let id = control
            .tx(|tx| {
                let user = control::insert_user(tx, "Alice", "alice@example.test", &control::test_password(), true)?;
                Ok(control::create_session(tx, user, None, None)?)
            })
            .unwrap();
        control
            .application()
            .scope(async || {
                let mut request = Request::from_http(axum::extract::Request::default());
                let signed = session_cookie(id).await.unwrap().unwrap();
                let guard = |cookie| BrowserGuard { cookie: Some(cookie), preferred: None };
                let current = guard(signed);
                let bare = guard(id.to_string());
                let identity = current.user(&mut request).await.unwrap().unwrap();
                assert_eq!(identity.user.email, "alice@example.test");
                assert!(identity.account.is_none());
                assert!(serde_json::to_value(&identity.user).unwrap().get("password_digest").is_none());
                assert!(bare.user(&mut request).await.unwrap().is_none());
                control
                    .tx(|tx| {
                        tx.execute("UPDATE sessions SET token=NULL WHERE id=?", [id])?;
                        Ok(())
                    })
                    .unwrap();
                assert!(current.user(&mut request).await.unwrap().is_none());
                assert!(bare.user(&mut request).await.unwrap().is_some());
                assert_eq!(revoke_session(id, identity.user.id + 1).await.unwrap(), 0);
                assert_eq!(revoke_session(id, identity.user.id).await.unwrap(), 1);
                assert!(control.with(|tx| control::session_cookie(tx, id)).unwrap().is_none());
                assert!(bare.user(&mut request).await.unwrap().is_none());
                assert!(session_cookie(id).await.unwrap().is_none());
            })
            .await;
        drop(control);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
