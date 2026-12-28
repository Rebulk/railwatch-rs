//! The cloud-only controllers, ported from railwatch-cloud @ 464f0fd:
//! SessionsController, UsersController, Identity::PasswordResets/
//! EmailVerifications, InvitationsController, HomeController,
//! DashboardController, AccountsController, ApplicationsController,
//! EnvironmentsController, and Settings::{Profiles, Passwords, Emails,
//! Sessions, Members, Invitations}. Routes, redirect targets, flash texts
//! and props are the Rails ones.
//!
//! Not here: Google sign-in (sessions_oauth.rs), integrations/alert rules and
//! issues (p2-rollups' tables), usage (an environment page), docs, MCP.

// Guards return the response to send instead (a redirect, a 403), as a
// before_action halts the chain; boxing it buys nothing on this path.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use laravel::db;
use laravel::routing::Router;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::WebState;
use super::assets;
use super::inertia::{Ctx, Redirect, navigation_applications, t_json, t_json_opt};
use super::mailer;
use super::params::Params;
use crate::control::{self, AcceptError, ModelError, now_db};

pub fn routes(route: &mut Router) {
    route.get("/", home);
    route.get("/sign_in", sign_in_new);
    route.post("/sign_in", sign_in_create);
    route.get("/sign_up", sign_up_new);
    route.post("/sign_up", sign_up_create);
    route.delete("/sessions/{id}", session_destroy);
    route.delete("/users", user_destroy);
    route.get("/identity/email_verification", email_verification_show);
    route.post("/identity/email_verification", email_verification_create);
    route.get("/identity/password_reset/new", password_reset_new);
    route.get("/identity/password_reset/edit", password_reset_edit);
    route.post("/identity/password_reset", password_reset_create);
    route.on(&[Method::PATCH, Method::PUT], "/identity/password_reset", password_reset_update);
    route.get("/invitations/{token}", invitation_show);
    route.get("/dashboard", dashboard);
    route.get("/accounts/new", account_new);
    route.post("/accounts", account_create);
    route.delete("/accounts/{id}", account_destroy);
    route.post("/accounts/{id}/switch", account_switch);
    route.get("/apps/new", application_new);
    route.post("/apps", application_create);
    route.get("/apps/{app}", application_show);
    route.on(&[Method::PATCH, Method::PUT], "/apps/{app}", application_update);
    route.delete("/apps/{app}", application_destroy);
    route.get("/apps/{app}/edit", application_edit);
    route.get("/apps/{app}/envs/new", environment_new);
    route.post("/apps/{app}/envs", environment_create);
    route.get("/apps/{app}/envs/{env}/edit", environment_edit);
    route.on(&[Method::PATCH, Method::PUT], "/apps/{app}/envs/{env}", environment_update);
    route.delete("/apps/{app}/envs/{env}", environment_destroy);
    route.post("/apps/{app}/envs/{env}/rotate_token", environment_rotate_token);
    route.post("/apps/{app}/envs/{env}/pause", environment_pause);
    route.get("/settings/profile", profile_show);
    route.on(&[Method::PATCH, Method::PUT], "/settings/profile", profile_update);
    route.post("/settings/profile/generate_mcp_token", profile_generate_token);
    route.delete("/settings/profile/revoke_mcp_token", profile_revoke_token);
    route.get("/settings/password", password_show);
    route.on(&[Method::PATCH, Method::PUT], "/settings/password", password_update);
    route.get("/settings/email", email_show);
    route.on(&[Method::PATCH, Method::PUT], "/settings/email", email_update);
    route.get("/settings/sessions", sessions_index);
    route.get("/settings/appearance", appearance);
    route.get("/settings/members", members_index);
    route.post("/settings/members", members_create);
    route.on(&[Method::PATCH, Method::PUT], "/settings/members/{id}", members_update);
    route.delete("/settings/members/{id}", members_destroy);
    route.post("/settings/members/{id}/transfer_ownership", members_transfer);
    route.delete("/settings/invitations/{id}", invitation_destroy);
    route.post("/settings/invitations/{id}/resend", invitation_resend);
}

pub async fn asset(Path(path): Path<String>, headers: HeaderMap) -> Response {
    assets::serve(&path, &headers).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn icon(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    assets::serve(uri.path().trim_start_matches('/'), &headers).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

// ---------------------------------------------------------------------------
// Guards (ApplicationController's before_actions)

pub(crate) fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
}

pub(crate) fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

/// `authenticate`
pub(crate) fn authenticate(cx: &Ctx) -> Result<(), Response> {
    if cx.current.user.is_some() { Ok(()) } else { Err(cx.redirect(Redirect::to("/sign_in"))) }
}

/// `require_no_authentication`
fn require_no_authentication(cx: &Ctx) -> Result<(), Response> {
    if cx.current.user.is_some() { Err(cx.redirect(Redirect::to("/").notice("You are already signed in"))) } else { Ok(()) }
}

/// `authenticate` + `require_account`
pub(crate) fn require_account(cx: &Ctx) -> Result<i64, Response> {
    authenticate(cx)?;
    match &cx.current.account {
        Some(a) => Ok(a.id),
        None => Err(cx.redirect(Redirect::to("/accounts/new").notice("Create an account to get started"))),
    }
}

#[laravel::model::model]
pub(super) struct Membership {
    id: i64,
    account_id: i64,
    user_id: i64,
    role: String,
}

impl Membership {
    pub(super) async fn role_for(account: i64, user: i64) -> laravel::Result<Option<String>> {
        Ok(Self::query().filter(Self::account_id.eq(account) & Self::user_id.eq(user)).first().await?.map(|m| m.role))
    }
}

/// `require_account_admin`: 403 unless owner/admin.
pub(crate) async fn require_admin(cx: &Ctx) -> Result<i64, Response> {
    let account = require_account(cx)?;
    let user = cx.user_id();
    let role = Membership::role_for(account, user).await.map_err(internal)?;
    let role = cx.current.effective_role(role);
    if matches!(role.as_deref(), Some("owner" | "admin")) { Ok(account) } else { Err(StatusCode::FORBIDDEN.into_response()) }
}

/// A trusted proxy's request stays in the proxy's account: no new account,
/// no other account (proxy_auth).
fn refuse_proxied(cx: &Ctx) -> Result<(), Response> {
    if cx.current.is_proxied() { Err((StatusCode::FORBIDDEN, "Not available through the trusted proxy").into_response()) } else { Ok(()) }
}

/// The one session a trusted proxy's request may see or end: its own row
/// (proxy_auth::SESSION_AGENT). None for a normal sign-in, which sees all of
/// the user's sessions. A matched email is an existing user, and their own
/// sign-ins (with user agent and IP address) belong to them, not to whoever
/// the fronting app vouched for.
fn own_session_only(cx: &Ctx) -> Option<i64> {
    cx.current.is_proxied().then(|| cx.current.session.as_ref().map(|s| s.id).unwrap_or(0))
}

fn rate_limited(cx: &Ctx, limit: &crate::rate_limit::FixedWindow<std::net::IpAddr>, to: &str, alert: &str) -> Result<(), Response> {
    let ip: std::net::IpAddr = cx.current.ip.parse().unwrap_or(std::net::IpAddr::from([127, 0, 0, 1]));
    if limit.exceeded(&ip) { Err(cx.redirect(Redirect::to(to).alert(alert))) } else { Ok(()) }
}

/// The invitation throttle (WebState::invitation_*_limit): one more email
/// for this user and account, or a redirect back saying to wait.
fn invitations_limited(cx: &Ctx, account: i64) -> Result<(), Response> {
    // Both are counted, so neither several admins nor several accounts get around it.
    let by_user = cx.state.invitation_user_limit.exceeded(&cx.user_id());
    let by_account = cx.state.invitation_account_limit.exceeded(&account);
    if by_user || by_account { Err(cx.redirect(Redirect::to("/settings/members").alert("Too many invitations sent. Try again later."))) } else { Ok(()) }
}

/// The provisioning throttle (30/hour per user), `provisioning_rate_limited`.
fn provisioning(cx: &Ctx) -> Result<(), Response> {
    if cx.state.provisioning_limit.exceeded(&cx.user_id()) {
        Err(cx.redirect(Redirect::to(cx.back_or("/dashboard")).alert("Too many resources created. Try again later.")))
    } else {
        Ok(())
    }
}

macro_rules! guard {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return r,
        }
    };
}
pub(crate) use guard;

pub(crate) fn model_errors(e: ModelError) -> Result<Vec<(String, String)>, Response> {
    match e {
        ModelError::Invalid(v) => Ok(v),
        ModelError::Sql(e) => Err(internal(e)),
    }
}

// ---------------------------------------------------------------------------
// Signed tokens (generates_token_for): password reset and email
// verification links. `<user id>.<expiry epoch>.<HMAC>`; the reset token
// also binds the current password digest, so it dies once used.

fn signed_token(cx: &Ctx, purpose: &str, user_id: i64, bind: &str, ttl_secs: i64) -> String {
    let exp = crate::time::now_micros() / 1_000_000 + ttl_secs;
    let value = format!("{user_id}.{exp}");
    format!("{value}.{}", cx.state.keys.signature(purpose, &format!("{value}.{bind}")))
}

fn verify_token(cx: &Ctx, purpose: &str, token: &str, bind_for: impl Fn(i64) -> Option<String>) -> Option<i64> {
    let mut parts = token.splitn(3, '.');
    let (id, exp, mac) = (parts.next()?.parse::<i64>().ok()?, parts.next()?.parse::<i64>().ok()?, parts.next()?);
    if exp < crate::time::now_micros() / 1_000_000 {
        return None;
    }
    let bind = bind_for(id)?;
    let value = format!("{id}.{exp}.{bind}");
    use base64::Engine;
    let cookie = format!("{}--{mac}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&value));
    cx.state.keys.verify(purpose, &cookie).map(|_| id)
}

/// The one user a signed token names (its leading id), and `column` of
/// theirs to verify it against: never the whole users table.
async fn token_user(token: &str) -> Option<(i64, String)> {
    let id: i64 = token.split('.').next()?.parse().ok()?;
    control::User::find(id).await.ok().flatten().map(|user| (user.id, user.email))
}

/// What a password reset link is bound to: the password (bcrypt's salt,
/// `password_salt.last(10)`, characters 19..29) AND the address it was sent
/// to. A link stops working when either changes, so one requested for your
/// own address cannot verify an address you change to afterwards.
pub fn reset_bind(digest: &str, email: &str) -> String {
    format!("{}:{}", digest.get(19..29).unwrap_or(digest), email)
}

// ---------------------------------------------------------------------------
// Home, sign in/up/out

async fn home(cx: Ctx) -> Response {
    // HomeController renders the marketing page; self-hosted, the root is
    // the dashboard (or sign-in).
    if cx.current.user.is_some() { cx.redirect(Redirect::to("/dashboard")) } else { cx.redirect(Redirect::to("/sign_in")) }
}

async fn sign_in_new(cx: Ctx) -> Response {
    guard!(require_no_authentication(&cx));
    cx.render("sessions/new", json!({}), None).await
}

async fn sign_in_create(cx: Ctx, p: Params) -> Response {
    guard!(rate_limited(&cx, &cx.state.sign_in_limit, "/sign_in", "Too many sign-in attempts. Try again in a few minutes."));
    guard!(require_no_authentication(&cx));
    let (email, password) = (p.s("email"), p.s("password"));
    // Failures are counted per email, but never refuse: a refusal would let
    // anyone who knows an address keep its owner out, and a different answer
    // would say the bucket is full. The password is always checked (bcrypt,
    // same cost either way), so the right one signs in and a wrong one gets
    // the usual "incorrect", full bucket or not. Only the per-IP limit above
    // refuses outright.
    let email_key = email.trim().to_lowercase();
    let ua = cx.current.user_agent.clone();
    let ip = cx.current.ip.clone();
    // The bcrypt check runs with the control connection released (Control::sign_in).
    let found = match control::User::query().filter(control::User::email.eq(email_key.clone())).first().await {
        Ok(found) => found,
        Err(e) => return internal(e),
    };
    let result = cx.state.db(move |c| c.finish_sign_in(found, ua.as_deref(), Some(&ip), |digest| control::verify_password(&password, digest))).await;
    match result {
        Ok(Some(session)) => {
            cx.outgoing.sign_in(session);
            cx.redirect(Redirect::to("/dashboard").notice("Signed in successfully"))
        }
        Ok(None) => {
            if cx.state.sign_in_email_limit.exceeded(&email_key) {
                tracing::warn!(ip = %cx.current.ip, "repeated failed sign-ins for one email (password guessing or a forgotten password)");
            }
            cx.redirect(Redirect::to("/sign_in").alert("That email or password is incorrect"))
        }
        Err(e) => internal(e),
    }
}

async fn sign_up_new(cx: Ctx) -> Response {
    guard!(require_no_authentication(&cx));
    if !cx.state.signup_open() {
        return cx.redirect(Redirect::to("/sign_in").alert("Sign-up is by invitation only. Ask an account owner to invite you."));
    }
    cx.render("users/new", json!({}), None).await
}

async fn sign_up_create(cx: Ctx, p: Params) -> Response {
    if cx.state.sign_up_limit.exceeded(&cx.current.ip.parse().unwrap_or(std::net::IpAddr::from([127, 0, 0, 1]))) {
        return cx.redirect(Redirect::to("/sign_up").alert("Too many sign-up attempts. Try again later."));
    }
    guard!(require_no_authentication(&cx));
    let token = p.s("invitation_token");
    // Where a failed attempt goes back to: the invitation page keeps its
    // props (Rails redirects to sign_up_path, which loses them).
    let back = if token.is_empty() { "/sign_up".to_string() } else { format!("/invitations/{token}") };
    if p.bool("terms") != Some(true) {
        return cx.redirect(Redirect::to(back).error("terms", "Accept the Terms of Service and Privacy Policy to continue"));
    }
    let (name, email, password) = (p.s("name"), control::normalize_email(&p.s("email")), p.s("password"));
    let confirmation = p.get("password_confirmation").map(|_| p.s("password_confirmation"));
    let errors = control::validate_new_user(&name, &email, &password, confirmation.as_deref());
    let open = cx.state.signup_open();
    let ua = cx.current.user_agent.clone();
    let ip = cx.current.ip.clone();
    enum Outcome {
        Invalid(Vec<(String, String)>),
        Joined { session: i64, account: i64, name: String },
        Created { session: i64, user: i64 },
        Closed,
        Unavailable,
    }
    let outcome = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let invitation = control::find_invitation_by_token(tx, &token)?.filter(|i| i.email == email);
                if invitation.is_none() && !open {
                    return Ok(Outcome::Closed);
                }
                if !errors.is_empty() {
                    return Ok(Outcome::Invalid(errors));
                }
                let user_id = match control::insert_user(tx, &name, &email, &password, invitation.is_some()) {
                    Ok(id) => id,
                    Err(ModelError::Invalid(e)) => return Ok(Outcome::Invalid(e)),
                    Err(e) => return Err(e),
                };
                let session = control::create_session(tx, user_id, ua.as_deref(), Some(&ip))?;
                match invitation {
                    Some(inv) => {
                        let user = control::find_user(tx, user_id)?.expect("just created");
                        match control::accept_invitation(tx, &inv, &user, &token)? {
                            Ok(()) => {
                                let account_name: String = tx.query_row("SELECT name FROM accounts WHERE id = ?", [inv.account_id], |r| r.get(0))?;
                                Ok(Outcome::Joined { session, account: inv.account_id, name: account_name })
                            }
                            Err(_) => Err(ModelError::Invalid(vec![])), // roll back; reported below
                        }
                    }
                    None => Ok(Outcome::Created { session, user: user_id }),
                }
            })
            .or_else(|e| match e {
                ModelError::Invalid(v) if v.is_empty() => Ok(Outcome::Unavailable),
                e => Err(e),
            })
        })
        .await;
    match outcome {
        Ok(Outcome::Invalid(e)) => cx.redirect(Redirect::to(back).errors(e)),
        Ok(Outcome::Closed) => cx.redirect(Redirect::to("/sign_in").alert("Sign-up is by invitation only. Ask an account owner to invite you.")),
        Ok(Outcome::Unavailable) => cx.redirect(Redirect::to("/sign_up").error("base", "That invitation has expired or was already used.")),
        Ok(Outcome::Joined { session, account, name }) => {
            cx.outgoing.sign_in(session);
            cx.outgoing.set_account(Some(account));
            cx.redirect(Redirect::to("/dashboard").notice(format!("Welcome! You've joined {name}")))
        }
        Ok(Outcome::Created { session, user }) => {
            cx.outgoing.sign_in(session);
            send_verification(&cx, user).await;
            cx.redirect(Redirect::to("/dashboard").notice("Welcome! You have signed up successfully"))
        }
        Err(e) => match model_errors(e) {
            Ok(v) => cx.redirect(Redirect::to("/sign_up").errors(v)),
            Err(r) => r,
        },
    }
}

async fn send_verification(cx: &Ctx, user_id: i64) {
    let Ok(Some(user)) = control::User::find(user_id).await else { return };
    let sid = signed_token(cx, "email_verification", user.id, &user.email, 2 * 86_400);
    mailer::deliver_later(cx.state.mailer.as_ref(), mailer::email_verification(&cx.state.config.pages_url(), &user.email, &sid)).await;
}

async fn session_destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    guard!(authenticate(&cx));
    // Through the trusted proxy the user's own sign-ins are not this
    // request's to end: only the proxy's session row is.
    if own_session_only(&cx).is_some_and(|own| own != id) {
        return not_found();
    }
    let user = cx.user_id();
    let deleted = cx.state.db(move |c| c.tx(|tx| Ok(super::identity::revoke_session(tx, id, user)?))).await;
    match deleted {
        Ok(0) => not_found(),
        Ok(_) => {
            if cx.current.session.as_ref().map(|s| s.id) == Some(id) {
                cx.outgoing.sign_out();
            }
            cx.redirect(Redirect::to("/settings/sessions").notice("That session has been logged out").clear_history())
        }
        Err(e) => internal(e),
    }
}

/// UsersController#destroy
async fn user_destroy(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    // Deleting the user removes them from every account, and a proxied
    // request acts in the proxy's account only.
    guard!(refuse_proxied(&cx));
    let user = cx.current.user.clone().expect("authenticated");
    let uid = user.id;
    let blocking = match sole_owned_accounts(uid, None).await {
        Ok(b) => b,
        Err(e) => return internal(e),
    };
    if !blocking.is_empty() {
        let names = to_sentence(&blocking.iter().map(|(_, n)| n.clone()).collect::<Vec<_>>());
        return cx.redirect(Redirect::to("/settings/profile").error("account_ownership", &format!("Transfer or delete {names} before deleting your user.")));
    }
    // UsersController#deletion_confirmation_valid?
    let confirmed = if user.provider.as_deref().is_some_and(|p| !p.is_empty()) {
        p.s("confirmation").to_lowercase() == user.email.to_lowercase() && destructive_authentication(&cx, "").await
    } else {
        destructive_authentication(&cx, &p.s("password_challenge")).await
    };
    if !confirmed {
        return cx.redirect(Redirect::to("/settings/profile").error("password_challenge", "Confirm your identity before deleting your user."));
    }
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                tx.execute("DELETE FROM sessions WHERE user_id = ?", [uid])?;
                tx.execute("DELETE FROM api_tokens WHERE user_id = ?", [uid])?;
                tx.execute("DELETE FROM memberships WHERE user_id = ?", [uid])?;
                tx.execute("DELETE FROM saved_views WHERE user_id = ?", [uid])?;
                tx.execute("DELETE FROM invitations WHERE inviter_id = ?", [uid])?;
                tx.execute("DELETE FROM users WHERE id = ?", [uid])?;
                Ok(())
            })
        })
        .await;
    match r {
        Ok(()) => {
            cx.outgoing.sign_out();
            cx.redirect(Redirect::to("/").notice("Your user has been deleted").clear_history())
        }
        Err(e) => internal(e),
    }
}

async fn sole_owned_accounts(user: i64, pinned: Option<i64>) -> laravel::Result<Vec<(i64, String)>> {
    db::query!(
        "SELECT a.id, a.name FROM accounts a JOIN memberships m ON m.account_id = a.id AND m.user_id = {user} AND m.role = 'owner'
         WHERE ({pinned} IS NULL OR a.id = {pinned})
           AND NOT EXISTS (SELECT 1 FROM memberships o WHERE o.account_id = a.id AND o.role = 'owner' AND o.user_id != {user})"
    )
    .select_as()
    .await
}

fn to_sentence(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

/// `destructive_authentication_valid?`: a user with a linked provider
/// (Google) confirms through it, so only a recent Google round-trip counts
/// (sessions_oauth's reauthentication), never the password.
async fn destructive_authentication(cx: &Ctx, password: &str) -> bool {
    // The proxy's session row is new whenever proxy_auth::resolve had to
    // create it, which says nothing about the person: it is never a recent
    // authentication.
    if cx.current.is_proxied() {
        return false;
    }
    let Some(user) = cx.current.user.clone() else { return false };
    if user.provider.as_deref().is_some_and(|p| !p.is_empty()) {
        return cx.current.session.as_ref().is_some_and(control::recently_authenticated);
    }
    let password = password.to_string();
    let session = cx.current.session.as_ref().map(|s| s.id);
    let valid = tokio::task::spawn_blocking(move || control::verify_password(&password, &user.password_digest)).await.unwrap_or(false);
    if valid && let Some(id) = session {
        let now = now_db();
        let stamp = async {
            let writer = db::connection("control_writes")?;
            db::query!(writer, "UPDATE sessions SET authenticated_at = {now}, updated_at = {now} WHERE id = {id}").update().await
        }
        .await;
        if let Err(error) = stamp {
            tracing::error!(%error, "could not record recent authentication");
        }
    }
    valid
}

// ---------------------------------------------------------------------------
// Identity

async fn email_verification_show(cx: Ctx, p: Params) -> Response {
    guard!(rate_limited(&cx, &cx.state.verification_limit, "/settings/email", "Too many verification attempts. Try again later."));
    let sid = p.s("sid");
    let proven = match token_user(&sid).await {
        Some((uid, email)) => verify_token(&cx, "email_verification", &sid, |id| (id == uid).then(|| email.clone())).map(|id| (id, email)),
        None => None,
    };
    // The link proves ONE address; the write names it (mark_email_verified),
    // because the account's address can change between the check and here.
    let verified = match proven {
        Some((id, email)) => cx.state.db(move |c| c.tx(|tx| Ok(control::mark_email_verified(tx, id, &email)?))).await.unwrap_or(false),
        None => false,
    };
    if verified {
        cx.redirect(Redirect::to("/").notice("Thank you for verifying your email address"))
    } else {
        cx.redirect(Redirect::to("/settings/email").alert("That email verification link is invalid"))
    }
}

async fn email_verification_create(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    guard!(rate_limited(&cx, &cx.state.email_limit, "/settings/email", "Too many verification emails requested. Try again later."));
    send_verification(&cx, cx.user_id()).await;
    cx.redirect(Redirect::to(cx.back_or("/")).notice("We sent a verification email to your email address"))
}

async fn password_reset_new(cx: Ctx) -> Response {
    cx.render("identity/password_resets/new", json!({}), None).await
}

async fn reset_user(cx: &Ctx, sid: &str) -> Option<control::User> {
    let id: i64 = sid.split('.').next()?.parse().ok()?;
    let user = control::User::find(id).await.ok().flatten()?;
    verify_token(cx, "password_reset", sid, |tid| (tid == user.id).then(|| reset_bind(&user.password_digest, &user.email)))?;
    Some(user)
}

async fn password_reset_edit(cx: Ctx, p: Params) -> Response {
    let sid = p.s("sid");
    match reset_user(&cx, &sid).await {
        Some(u) => cx.render("identity/password_resets/edit", json!({"email": u.email, "sid": sid}), None).await,
        None => cx.redirect(Redirect::to("/identity/password_reset/new").alert("That password reset link is invalid")),
    }
}

/// Claim the cooldown and read the current password binding atomically.
fn claim_password_reset(tx: &Connection, email: &str) -> rusqlite::Result<Option<(i64, String, String)>> {
    let now = crate::time::now_micros();
    let cutoff = crate::time::quoted_date_micros(now - 600_000_000);
    let sent = crate::time::quoted_date_micros(now);
    tx.query_row(
        "UPDATE users SET password_reset_sent_at = ?1
         WHERE email = ?2 AND (password_reset_sent_at IS NULL OR password_reset_sent_at <= ?3)
         RETURNING id, email, password_digest",
        params![sent, email, cutoff],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
}

/// Always the same answer: whether the address exists is not for a
/// stranger to learn. One email per 10 minutes per user (claim by UPDATE).
/// An unverified user gets one too: with open sign-up anyone can register
/// an address they do not own, and the reset is how its owner takes it back
/// (password_reset_update).
async fn password_reset_create(cx: Ctx, p: Params) -> Response {
    guard!(rate_limited(&cx, &cx.state.email_limit, "/identity/password_reset/new", "Too many password reset requests. Try again later."));
    let email = control::normalize_email(&p.s("email"));
    let claimed = cx.state.db(move |c| c.tx(|tx| Ok(claim_password_reset(tx, &email)?))).await;
    match claimed {
        Ok(Some((id, email, digest))) => {
            let sid = signed_token(&cx, "password_reset", id, &reset_bind(&digest, &email), 20 * 60);
            mailer::deliver_later(cx.state.mailer.as_ref(), mailer::password_reset(&cx.state.config.pages_url(), &email, &sid)).await;
        }
        Ok(None) => {}
        Err(e) => return internal(e),
    }
    cx.redirect(Redirect::to("/sign_in").notice("If that address has an account, check your email for reset instructions"))
}

async fn password_reset_update(cx: Ctx, p: Params) -> Response {
    let sid = p.s("sid");
    let Some(user) = reset_user(&cx, &sid).await else {
        return cx.redirect(Redirect::to("/identity/password_reset/new").alert("That password reset link is invalid"));
    };
    let (password, confirmation) = (p.s("password"), p.s("password_confirmation"));
    let errors = control::validation::confirmed_password_errors(&password, &confirmation);
    if !errors.is_empty() {
        return cx.redirect(Redirect::to(format!("/identity/password_reset/edit?sid={sid}")).errors(errors));
    }
    // The link reached the mailbox, which proves the address. An unverified
    // user may have been someone else's sign-up with it: verified now, and
    // whoever signed up loses their sessions (set_password) and tokens.
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                // The link checked above is re-checked against the row inside
                // the write: an email or password change in between ends it.
                let (digest, email): (String, String) =
                    tx.query_row("SELECT password_digest, email FROM users WHERE id = ?", [user.id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                if reset_bind(&digest, &email) != reset_bind(&user.password_digest, &user.email) {
                    return Ok(false);
                }
                control::set_password(tx, user.id, &password, None)?;
                if !user.verified {
                    tx.execute("UPDATE users SET verified = 1, updated_at = ? WHERE id = ?", params![now_db(), user.id])?;
                    tx.execute("DELETE FROM api_tokens WHERE user_id = ?", [user.id])?;
                }
                Ok(true)
            })
        })
        .await;
    match r {
        Ok(true) => cx.redirect(Redirect::to("/sign_in").notice("Your password was reset successfully. Please sign in")),
        Ok(false) => cx.redirect(Redirect::to("/identity/password_reset/new").alert("That password reset link is invalid")),
        Err(e) => internal(e),
    }
}

// ---------------------------------------------------------------------------
// Invitations

async fn invitation_show(cx: Ctx, Path(token): Path<String>) -> Response {
    let digest = control::digest(&token);
    let now = now_db();
    let found = db::query!(
        "SELECT i.id, i.account_id, i.inviter_id, i.email, i.role, a.name, u.name
         FROM invitations i JOIN accounts a ON a.id = i.account_id JOIN users u ON u.id = i.inviter_id
         WHERE i.token_digest = {digest} AND i.accepted_at IS NULL AND i.expires_at > {now}"
    )
    .select_one_as::<(i64, i64, i64, String, String, String, String)>()
    .await;
    let (inv, account, inviter) = match found {
        Ok(Some((id, account_id, inviter_id, email, role, account, inviter))) => {
            (control::Invitation { id, account_id, inviter_id, email, role }, account, inviter)
        }
        Ok(None) => return cx.redirect(Redirect::to("/sign_in").alert("That invitation has expired or was already used.")),
        Err(e) => return internal(e),
    };
    if cx.current.is_proxied() {
        return cx.redirect(Redirect::to("/dashboard").alert("Invitations to other accounts cannot be accepted through the app you signed in with."));
    }
    match cx.current.user.clone() {
        Some(user) => {
            let account_id = inv.account_id;
            let accepted = cx.state.db(move |c| c.tx(|tx| control::accept_invitation(tx, &inv, &user, &token))).await;
            match accepted {
                Ok(Ok(())) => {
                    cx.outgoing.set_account(Some(account_id));
                    cx.redirect(Redirect::to("/dashboard").notice(format!("You've joined {account}")))
                }
                Ok(Err(AcceptError::RecipientMismatch)) => {
                    cx.redirect(Redirect::to("/dashboard").alert("This invitation was sent to a different email address."))
                }
                Ok(Err(AcceptError::Unverified)) => {
                    cx.redirect(Redirect::to("/settings/email").alert("Verify your email address first, then open the invitation link again."))
                }
                Ok(Err(AcceptError::Unavailable)) => cx.redirect(Redirect::to("/dashboard").alert("That invitation has expired or was already used.")),
                Err(e) => internal(e),
            }
        }
        None => cx.render("users/new", json!({"invitation": {"token": token, "email": inv.email, "account": account, "inviter": inviter}}), None).await,
    }
}

// ---------------------------------------------------------------------------
// Dashboard

async fn dashboard(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    let Some(account) = cx.current.account.clone() else { return cx.redirect(Redirect::to("/accounts/new")) };
    let apps = match navigation_applications(account.id, true).await {
        Ok(apps) if apps.is_empty() => return cx.redirect(Redirect::to("/apps/new")),
        Ok(apps) => apps,
        Err(e) => return internal(e),
    };
    let recent_issues = match dashboard_recent_issues(account.id).await {
        Ok(issues) => issues,
        Err(e) => return internal(e),
    };
    let tenants = cx.state.config.tenants_dir();
    let enforce_quota = cx.state.config.enforce_quota;
    // File reads can block. Both Laravel queries have already released
    // their connections, and no writer lock is taken for the sparklines.
    let result = tokio::task::spawn_blocking(move || {
        let mut total = 0i64;
        let mut overview = Vec::with_capacity(apps.len());
        for app in &apps {
            let envs: Vec<Value> = app
                .environments
                .iter()
                .map(|env| {
                    total += env.events_this_month;
                    let (sparkline, error_rate) = request_sparkline(&tenants, &env.slug);
                    json!({"id": env.id, "name": env.name, "last_seen_at": env.last_seen_at, "paused": env.paused, "open_issues": env.open_issues,
                       "events_this_month": env.events_this_month, "request_sparkline": sparkline, "error_rate": error_rate})
                })
                .collect();
            overview.push(json!({"id": app.id, "name": app.name, "slug": app.slug, "issue_prefix": app.issue_prefix, "environments": envs}));
        }
        let props = json!({
            "overview_apps": overview,
            "recent_issues": recent_issues,
            // Self-hosted installations default to no quota.
            "usage": {"events_this_month": total, "quota": if enforce_quota { Some(account.monthly_event_quota) } else { None }, "plan": account.plan},
        });
        (props, apps)
    })
    .await;
    match result {
        Ok((props, apps)) => cx.render_with_navigation("dashboard/index", props, None, Some(apps)).await,
        Err(e) => internal(e),
    }
}

/// DashboardController#index's recent_issues: the account's open issues,
/// most recently seen first, 10 of them.
async fn dashboard_recent_issues(account_id: i64) -> laravel::Result<Vec<Value>> {
    use laravel::db;
    #[derive(db::FromRow)]
    struct RecentIssue {
        id: i64,
        key: String,
        title: String,
        kind: String,
        last_seen_at: Option<String>,
        occurrences: i64,
        application: String,
        environment: String,
    }
    let issues = db::query!(
        "SELECT i.id, ap.issue_prefix || '-' || i.number AS key, i.title, i.kind, i.last_seen_at, i.occurrences,
                ap.name AS application, e.name AS environment
         FROM issues i JOIN applications ap ON ap.id = i.application_id JOIN environments e ON e.id = i.environment_id AND e.application_id = ap.id
         WHERE ap.account_id = {account_id} AND i.status = 'open' ORDER BY i.last_seen_at DESC LIMIT 10"
    )
    .select_as::<RecentIssue>()
    .await?;
    Ok(issues
        .into_iter()
        .map(|i| {
            json!({"id": i.id, "key": i.key, "title": i.title, "kind": i.kind, "last_seen_at": t_json_opt(i.last_seen_at),
               "occurrences": i.occurrences, "application": i.application, "environment": i.environment})
        })
        .collect())
}

/// DashboardController#environment_row's sparkline and error rate: the
/// last 24 hours of request rollups, 24 hourly buckets (Aggregations.
/// sparkline with coarsen 1). Read-only; a missing file reads as empty.
fn request_sparkline(tenants: &std::path::Path, slug: &str) -> (Vec<i64>, f64) {
    let now = crate::time::now_micros();
    let from = now - 24 * 3_600_000_000;
    let base = from.div_euclid(3_600_000_000) * 3_600_000_000;
    let mut buckets = vec![0i64; 24];
    let (mut count, mut errors) = (0i64, 0i64);
    // Rollups live in the single file, or in a per-day tenant's meta.
    let path = match crate::storage::Layout::detect(tenants, slug) {
        Some(crate::storage::Layout::Days(dir)) => crate::storage::layout::meta_path(&dir),
        _ => tenants.join(format!("{slug}.sqlite3")),
    };
    let mut read = || -> rusqlite::Result<()> {
        let c = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut s = c.prepare("SELECT bucket, count, error_count FROM rollups WHERE record_type = 'request' AND bucket >= ? AND bucket <= ?")?;
        let rows = s.query_map(params![crate::time::quoted_date_micros(base), crate::time::quoted_date_micros(now)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (b, n, e) = row?;
            let i = (crate::time::parse_db_time(&b).unwrap_or(base) - base) / 3_600_000_000;
            if let Some(slot) = buckets.get_mut(i as usize) {
                *slot += n;
            }
            count += n;
            errors += e;
        }
        Ok(())
    };
    if path.exists()
        && let Err(e) = read()
    {
        tracing::warn!(path = %path.display(), error = %e, "sparkline read failed");
    }
    (buckets, if count == 0 { 0.0 } else { errors as f64 / count as f64 })
}

// ---------------------------------------------------------------------------
// Accounts

async fn account_new(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    guard!(refuse_proxied(&cx));
    cx.render("accounts/new", json!({}), None).await
}

async fn account_create(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    guard!(refuse_proxied(&cx));
    guard!(provisioning(&cx));
    let name = p.s("name");
    let user = cx.user_id();
    match cx.state.db(move |c| c.tx(|tx| control::create_account(tx, &name, user))).await {
        Ok(id) => {
            cx.outgoing.set_account(Some(id));
            cx.redirect(Redirect::to("/apps/new").notice("Welcome to Railwatch. Add your first application."))
        }
        Err(e) => match model_errors(e) {
            Ok(v) => cx.redirect(Redirect::to("/accounts/new").errors(v)),
            Err(r) => r,
        },
    }
}

async fn account_switch(cx: Ctx, Path(id): Path<i64>) -> Response {
    guard!(authenticate(&cx));
    guard!(refuse_proxied(&cx));
    let user = cx.user_id();
    match Membership::role_for(id, user).await {
        Ok(Some(_)) => {
            cx.outgoing.set_account(Some(id));
            cx.redirect(Redirect::to("/dashboard"))
        }
        Ok(None) => not_found(),
        Err(e) => internal(e),
    }
}

/// AccountsController#destroy: deletes the account, its applications,
/// environments and their telemetry files (DestroyAccountJob, inline).
async fn account_destroy(cx: Ctx, Path(id): Path<i64>, p: Params) -> Response {
    guard!(authenticate(&cx));
    // Only an owner deletes an account, and a proxy never signs for one.
    guard!(refuse_proxied(&cx));
    let user = cx.user_id();
    let found = db::query!(
        "SELECT m.role, a.name FROM accounts a JOIN memberships m ON m.account_id = a.id
         WHERE a.id = {id} AND m.user_id = {user}"
    )
    .select_one_as::<(String, String)>()
    .await;
    let (role, name) = match found {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return internal(e),
    };
    if role != "owner" {
        return StatusCode::FORBIDDEN.into_response();
    }
    if p.s("confirmation") != name {
        return cx.redirect(Redirect::to("/settings/members").error("confirmation", "Enter the account name exactly to confirm deletion."));
    }
    if !destructive_authentication(&cx, &p.s("password_challenge")).await {
        return cx.redirect(Redirect::to("/settings/members").error("password_challenge", "Confirm your identity before deleting this account."));
    }
    let slugs = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let slugs: Vec<String> = tx
                    .prepare("SELECT e.slug FROM environments e JOIN applications a ON a.id = e.application_id WHERE a.account_id = ?")?
                    .query_map([id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                delete_account_rows(tx, id)?;
                Ok(slugs)
            })
        })
        .await;
    let slugs = match slugs {
        Ok(s) => s,
        Err(e) => return internal(e),
    };
    destroy_tenants(&cx.state, slugs).await;
    let next = db::query!("SELECT a.id FROM accounts a JOIN memberships m ON m.account_id = a.id WHERE m.user_id = {user} ORDER BY a.id LIMIT 1")
        .scalar::<i64>()
        .await
        .ok()
        .flatten();
    cx.outgoing.set_account(next);
    cx.redirect(Redirect::to(if next.is_some() { "/dashboard" } else { "/accounts/new" }).notice(format!("{name} and its telemetry are being deleted")))
}

fn delete_account_rows(tx: &rusqlite::Connection, id: i64) -> rusqlite::Result<()> {
    let apps: Vec<i64> = tx.prepare("SELECT id FROM applications WHERE account_id = ?")?.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    for app in apps {
        delete_application_rows(tx, app)?;
    }
    let integrations: Vec<i64> =
        tx.prepare("SELECT id FROM integrations WHERE account_id = ?")?.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    for i in integrations {
        crate::alerts::integration::destroy(tx, i)?;
    }
    tx.execute("DELETE FROM invitations WHERE account_id = ?", [id])?;
    tx.execute("DELETE FROM api_tokens WHERE account_id = ?", [id])?;
    tx.execute("DELETE FROM memberships WHERE account_id = ?", [id])?;
    tx.execute("DELETE FROM accounts WHERE id = ?", [id])?;
    Ok(())
}

/// The issues `filter` selects (an SQL condition on `issues` with one `?`)
/// and what hangs off them: alerts, comments, activities. An issue elsewhere
/// that was merged into one of them is reopened, its target gone.
fn delete_issue_rows(tx: &rusqlite::Connection, filter: &str, id: i64) -> rusqlite::Result<()> {
    let ids = format!("SELECT id FROM issues WHERE {filter}");
    tx.execute(
        &format!("UPDATE issues SET merged_into_id = NULL, status = 'open' WHERE merged_into_id IN ({ids}) AND NOT ({filter})"),
        rusqlite::params![id, id],
    )?;
    tx.execute(&format!("UPDATE alerts SET summary_alert_id = NULL WHERE summary_alert_id IN (SELECT id FROM alerts WHERE issue_id IN ({ids}))"), [id])?;
    for table in ["alerts", "comments", "issue_activities"] {
        tx.execute(&format!("DELETE FROM {table} WHERE issue_id IN ({ids})"), [id])?;
    }
    tx.execute(&format!("UPDATE issues SET merged_into_id = NULL WHERE {filter}"), [id])?;
    tx.execute(&format!("DELETE FROM issues WHERE {filter}"), [id])?;
    Ok(())
}

fn delete_environment_rows(tx: &rusqlite::Connection, env: i64) -> rusqlite::Result<()> {
    delete_issue_rows(tx, "environment_id = ?", env)?;
    for table in ["deploys", "saved_views", "ingest_usage_months", "ingest_followup_receipts", "anomaly_rules", "thresholds", "environment_heartbeats"] {
        tx.execute(&format!("DELETE FROM {table} WHERE environment_id = ?"), [env])?;
    }
    tx.execute("DELETE FROM environments WHERE id = ?", [env])?;
    Ok(())
}

fn delete_application_rows(tx: &rusqlite::Connection, app: i64) -> rusqlite::Result<()> {
    let envs: Vec<i64> =
        tx.prepare("SELECT id FROM environments WHERE application_id = ?")?.query_map([app], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    delete_issue_rows(tx, "application_id = ?", app)?;
    tx.execute("UPDATE alerts SET summary_alert_id = NULL WHERE summary_alert_id IN (SELECT id FROM alerts WHERE alert_rule_id IN (SELECT id FROM alert_rules WHERE application_id = ?))", [app])?;
    tx.execute("DELETE FROM alerts WHERE alert_rule_id IN (SELECT id FROM alert_rules WHERE application_id = ?)", [app])?;
    tx.execute("DELETE FROM alert_rules WHERE application_id = ?", [app])?;
    for e in envs {
        delete_environment_rows(tx, e)?;
    }
    tx.execute("UPDATE api_tokens SET application_id = NULL, revoked_at = COALESCE(revoked_at, ?) WHERE application_id = ?", params![now_db(), app])?;
    tx.execute("DELETE FROM applications WHERE id = ?", [app])?;
    Ok(())
}

/// Environment#destroy_telemetry_database: the file and its -wal/-shm, or
/// a per-day tenant's whole directory.
/// `destroy_tenant` for each slug, on the blocking pool: stopping a busy
/// writer waits up to 5 s each, which must not hold an async worker (PR #107
/// review L3).
pub async fn destroy_tenants(state: &Arc<WebState>, slugs: Vec<String>) {
    let state = state.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || slugs.iter().for_each(|s| destroy_tenant(&state, s))).await {
        tracing::error!(error = %e, "deleting telemetry failed");
    }
}

fn destroy_tenant(state: &WebState, slug: &str) {
    // Every open handle goes first (GA review 2026-11-19 T1): a pooled
    // reader or a running writer kept the deleted files open after the delete.
    state.readers.forget(slug);
    state.tenants.forget(slug, std::time::Duration::from_secs(5));
    crate::storage::sourcemaps::destroy(&state.config.data_dir.join("sourcemaps"), slug);
    if let Some(crate::storage::Layout::Days(dir)) = state.tenants.layout(slug) {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => tracing::info!(path = %dir.display(), "telemetry directory deleted"),
            Err(e) => tracing::error!(path = %dir.display(), error = %e, "could not delete telemetry directory"),
        }
    }
    let path = state.tenants.path(slug);
    for suffix in ["", "-wal", "-shm"] {
        let p = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        match std::fs::remove_file(&p) {
            Ok(()) => tracing::info!(path = %p.display(), "telemetry file deleted"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::error!(path = %p.display(), error = %e, "could not delete telemetry file"),
        }
    }
}

// ---------------------------------------------------------------------------
// Applications

async fn application_new(cx: Ctx) -> Response {
    guard!(require_account(&cx));
    cx.render("applications/new", json!({}), None).await
}

async fn application_create(cx: Ctx, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(provisioning(&cx));
    let name = p.s("name");
    let (slug, prefix) = control::application_defaults(&name, p.presence("issue_prefix").as_deref());
    let repo = p.presence("repository_url");
    let branch = p.presence("default_branch").unwrap_or_else(|| "main".into());
    let env_name = p.presence("environment_name").unwrap_or_else(|| "production".into());
    let created = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let app = control::insert_application(tx, account, name.trim(), &slug, &prefix, repo.as_deref(), &branch)?;
                let (env, token, slug) = control::create_environment_with_slug(tx, app, &env_name)?;
                Ok((app, env, token, slug))
            })
        })
        .await;
    match created {
        Ok((app, env, token, slug)) => {
            ensure_tenant(&cx.state, slug).await;
            cx.redirect(Redirect::to(format!("/apps/{app}")).notice("Application created").with("new_token", json!({"environment_id": env, "token": token})))
        }
        Err(e) => match model_errors(e) {
            Ok(v) => cx.redirect(Redirect::to("/apps/new").errors(v)),
            Err(r) => r,
        },
    }
}

/// Environment's after_create_commit: the tenant file exists from the start.
async fn ensure_tenant(state: &WebState, slug: String) {
    let tenants = state.tenants.clone();
    let result = tokio::task::spawn_blocking(move || {
        if let Err(e) = tenants.ensure(&slug) {
            tracing::error!(tenant = slug, error = %e, "could not create the telemetry file");
        }
    })
    .await;
    if let Err(error) = result {
        tracing::error!(%error, "telemetry provisioning task failed");
    }
}

#[laravel::model::model(table = "applications")]
struct App {
    id: i64,
    account_id: i64,
    name: String,
    slug: String,
    issue_prefix: String,
    issues_count: i64,
    repository_url: Option<String>,
    default_branch: String,
}

impl App {
    fn props(&self) -> Value {
        json!({"id": self.id, "name": self.name, "slug": self.slug, "issue_prefix": self.issue_prefix, "issues_count": self.issues_count,
               "repository_url": self.repository_url, "default_branch": self.default_branch})
    }
}

async fn find_app(account: i64, id: i64) -> Result<App, Response> {
    App::query().filter(App::account_id.eq(account)).find(id).await.map_err(internal)?.ok_or_else(not_found)
}

async fn application_show(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_account(&cx));
    let app = guard!(find_app(account, id).await);
    #[derive(db::FromRow)]
    struct EnvironmentSummary {
        id: i64,
        name: String,
        slug: String,
        token_prefix: String,
        last_seen_at: Option<String>,
        paused: bool,
        events_this_month: i64,
        deploys_count: i64,
    }
    let rows = db::query!(
        "SELECT e.id, e.name, e.slug, e.token_prefix, e.last_seen_at, e.paused_at IS NOT NULL AS paused, e.events_this_month,
                (SELECT count(*) FROM deploys d WHERE d.environment_id = e.id) AS deploys_count
         FROM environments e JOIN applications a ON a.id = e.application_id
         WHERE e.application_id = {id} AND a.account_id = {account} ORDER BY e.name"
    )
    .select_as::<EnvironmentSummary>()
    .await;
    let envs: Vec<_> = guard!(rows.map_err(internal))
        .into_iter()
        .map(|e| {
            json!({"id": e.id, "name": e.name, "slug": e.slug, "token_prefix": e.token_prefix, "last_seen_at": t_json_opt(e.last_seen_at),
               "paused": e.paused, "events_this_month": e.events_this_month, "deploys_count": e.deploys_count, "open_issues": 0})
        })
        .collect();
    // ApplicationsController#new_token: only on the page of its environment.
    let new_token = cx.flash_value("new_token").and_then(|t| {
        let env = t.get("environment_id")?.as_i64()?;
        envs.iter().any(|e| e["id"].as_i64() == Some(env)).then(|| t.get("token").cloned()).flatten()
    });
    cx.render("applications/show", json!({"application": app.props(), "environments": envs, "new_token": new_token, "issues_open": 0}), None).await
}

async fn application_edit(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_account(&cx));
    let app = guard!(find_app(account, id).await);
    let auto = cx.current.account.as_ref().and_then(|a| a.auto_resolve_after_days);
    cx.render("applications/edit", json!({"application": app.props(), "auto_resolve_after_days": auto}), None).await
}

async fn application_update(cx: Ctx, Path(id): Path<i64>, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    let app = guard!(find_app(account, id).await);
    let name = if p.has("name") { p.s("name") } else { app.name.clone() };
    let prefix = if p.has("issue_prefix") { p.s("issue_prefix") } else { app.issue_prefix.clone() };
    let repo = if p.has("repository_url") { p.presence("repository_url") } else { app.repository_url.clone() };
    let branch = if p.has("default_branch") { p.s("default_branch") } else { app.default_branch.clone() };
    let auto = p.has("auto_resolve_after_days").then(|| p.i64("auto_resolve_after_days"));
    let mut errors = control::validate_application(&name, &app.slug, &prefix, repo.as_deref());
    if branch.trim().is_empty() {
        errors.push(("default_branch".into(), "can't be blank".into()));
    }
    if !errors.is_empty() {
        return cx.redirect(Redirect::to(format!("/apps/{id}/edit")).errors(errors));
    }
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                if let Some(days) = auto {
                    tx.execute("UPDATE accounts SET auto_resolve_after_days = ? WHERE id = ?", params![days, account])?;
                }
                tx.execute(
                    "UPDATE applications SET name = ?, issue_prefix = ?, repository_url = ?, default_branch = ?, updated_at = ? WHERE id = ?",
                    params![name, prefix, repo, branch, now_db(), id],
                )?;
                control::touch_account(tx, account)?;
                Ok(())
            })
        })
        .await;
    match r {
        Ok(()) => cx.redirect(Redirect::to(format!("/apps/{id}")).notice("Application updated")),
        Err(e) => internal(e),
    }
}

async fn application_destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(find_app(account, id).await);
    let slugs = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let slugs: Vec<String> =
                    tx.prepare("SELECT slug FROM environments WHERE application_id = ?")?.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
                delete_application_rows(tx, id)?;
                control::touch_account(tx, account)?;
                Ok(slugs)
            })
        })
        .await;
    match slugs {
        Ok(slugs) => {
            destroy_tenants(&cx.state, slugs).await;
            cx.redirect(Redirect::to("/dashboard").notice("Application deleted"))
        }
        Err(e) => internal(e),
    }
}

// ---------------------------------------------------------------------------
// Environments (settings; the telemetry pages are env_pages.rs)

async fn environment_new(cx: Ctx, Path(app): Path<i64>) -> Response {
    let account = guard!(require_account(&cx));
    let a = guard!(find_app(account, app).await);
    cx.render("environments/new", json!({"application": {"id": a.id, "name": a.name}}), None).await
}

async fn environment_create(cx: Ctx, Path(app): Path<i64>, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(provisioning(&cx));
    guard!(find_app(account, app).await);
    let name = p.s("name");
    match cx.state.db(move |c| c.tx(|tx| control::create_environment_with_slug(tx, app, &name))).await {
        Ok((env, token, slug)) => {
            ensure_tenant(&cx.state, slug).await;
            cx.redirect(
                Redirect::to(format!("/apps/{app}"))
                    .notice("Environment created. Copy the token now; it is shown once.")
                    .with("new_token", json!({"environment_id": env, "token": token})),
            )
        }
        Err(e) => match model_errors(e) {
            Ok(v) => cx.redirect(Redirect::to(format!("/apps/{app}/envs/new")).errors(v)),
            Err(r) => r,
        },
    }
}

/// The environment of an application of the current account.
async fn find_env(account: i64, app: i64, id: i64) -> Result<(String, bool), Response> {
    db::query!(
        "SELECT e.slug, e.paused_at IS NOT NULL FROM environments e JOIN applications a ON a.id = e.application_id
         WHERE e.id = {id} AND e.application_id = {app} AND a.account_id = {account}"
    )
    .select_one_as::<(String, bool)>()
    .await
    .map_err(internal)?
    .ok_or_else(not_found)
}

#[derive(db::FromRow)]
struct EnvironmentSettings {
    id: i64,
    name: String,
    slug: String,
    token_prefix: String,
    paused_at: Option<String>,
    expected_servers: String,
    kamal_config: String,
    crash_free_threshold: Option<f64>,
    application_name: String,
}

async fn environment_settings(account: i64, app: i64, id: i64) -> laravel::Result<Option<EnvironmentSettings>> {
    db::query!(
        "SELECT e.id, e.name, e.slug, e.token_prefix, e.paused_at, e.expected_servers, e.kamal_config,
                e.crash_free_threshold, a.name AS application_name
         FROM environments e JOIN applications a ON a.id = e.application_id
         WHERE a.account_id = {account} AND a.id = {app} AND e.id = {id}"
    )
    .select_one_as()
    .await
}

async fn environment_edit(cx: Ctx, Path((app, id)): Path<(i64, i64)>) -> Response {
    let account = guard!(require_account(&cx));
    let e = match environment_settings(account, app, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(err) => return internal(err),
    };
    let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap_or(Value::Null);
    let env = json!({"id": e.id, "name": e.name, "slug": e.slug, "token_prefix": e.token_prefix,
                     "paused_at": t_json_opt(e.paused_at), "expected_servers": parse(&e.expected_servers),
                     "kamal_config": parse(&e.kamal_config), "crash_free_threshold": e.crash_free_threshold, "application_id": app});
    let expected: Vec<String> = env["expected_servers"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
    let silent = if expected.is_empty() {
        Vec::new()
    } else {
        let state = cx.state.clone();
        match tokio::task::spawn_blocking(move || silent_servers(&state, &e.slug, &expected)).await {
            Ok(servers) => servers,
            Err(err) => return internal(err),
        }
    };
    cx.render("environments/edit", json!({"application": {"id": app, "name": e.application_name}, "environment": env, "silent_servers": silent}), None).await
}

/// Environment#silent_servers: expected servers with no health sample or
/// execution in the last 10 minutes.
fn silent_servers(state: &WebState, slug: &str, expected: &[String]) -> Vec<String> {
    let since = crate::time::quoted_date_micros(crate::time::now_micros() - 600_000_000);
    let seen = || -> rusqlite::Result<std::collections::HashSet<String>> {
        if state.tenants.layout(slug).is_none() {
            return Ok(Default::default());
        }
        let c = state.readers.get(slug)?;
        let mut out = std::collections::HashSet::new();
        let mut s = c.prepare("SELECT DISTINCT server FROM health_samples WHERE sampled_at >= ?")?;
        for v in s.query_map([&since], |r| r.get::<_, Option<String>>(0))? {
            out.extend(v?);
        }
        for kind in ["request", "job_attempt", "scheduled_task", "command", "channel_action"] {
            let mut s = c.prepare_cached("SELECT DISTINCT server FROM executions WHERE kind = ? AND occurred_at >= ?")?;
            for v in s.query_map(params![kind, &since], |r| r.get::<_, Option<String>>(0))? {
                out.extend(v?);
            }
        }
        Ok(out)
    };
    let seen = seen().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "silent servers: telemetry read failed");
        Default::default()
    });
    expected.iter().filter(|s| !seen.contains(*s)).cloned().collect()
}

async fn environment_update(cx: Ctx, Path((app, id)): Path<(i64, i64)>, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(find_env(account, app, id).await);
    let name = p.has("name").then(|| p.s("name"));
    // normalize_expected_servers: a textarea string or an array.
    let servers = p.get("expected_servers").map(|v| {
        let list: Vec<String> = match v {
            Value::Array(a) => a.iter().map(|s| s.as_str().map_or_else(|| s.to_string(), str::to_string)).collect(),
            other => other.as_str().unwrap_or("").split(|c: char| c.is_whitespace() || c == ',').map(str::to_string).collect(),
        };
        let mut list: Vec<String> = list.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        list.sort();
        list.dedup();
        serde_json::to_string(&list).expect("json")
    });
    let threshold = p.has("crash_free_threshold").then(|| p.s("crash_free_threshold").trim().parse::<f64>().ok());
    // Rails ignores a failed update here (no error shown); an invalid name
    // is simply not saved.
    let name = name.filter(|n| control::validate_environment_name(n).is_none());
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                if let Some(n) = name {
                    let taken: bool = tx
                        .query_row("SELECT 1 FROM environments WHERE application_id = ? AND name = ? AND id != ?", params![app, n, id], |_| Ok(true))
                        .optional()?
                        .unwrap_or(false);
                    if !taken {
                        tx.execute("UPDATE environments SET name = ? WHERE id = ?", params![n, id])?;
                    }
                }
                if let Some(s) = servers {
                    tx.execute("UPDATE environments SET expected_servers = ? WHERE id = ?", params![s, id])?;
                }
                if let Some(t) = threshold {
                    tx.execute("UPDATE environments SET crash_free_threshold = ? WHERE id = ?", params![t, id])?;
                }
                tx.execute("UPDATE environments SET updated_at = ? WHERE id = ?", params![now_db(), id])?;
                control::touch_application(tx, app)?;
                Ok(())
            })
        })
        .await;
    match r {
        Ok(()) => cx.redirect(Redirect::to(format!("/apps/{app}")).notice("Environment updated")),
        Err(e) => internal(e),
    }
}

async fn environment_destroy(cx: Ctx, Path((app, id)): Path<(i64, i64)>) -> Response {
    let account = guard!(require_admin(&cx).await);
    let (slug, _) = guard!(find_env(account, app, id).await);
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                delete_environment_rows(tx, id)?;
                control::touch_application(tx, app)?;
                Ok(())
            })
        })
        .await;
    match r {
        Ok(()) => {
            destroy_tenants(&cx.state, vec![slug]).await;
            cx.redirect(Redirect::to(format!("/apps/{app}")).notice("Environment and its telemetry deleted"))
        }
        Err(e) => internal(e),
    }
}

async fn environment_rotate_token(cx: Ctx, Path((app, id)): Path<(i64, i64)>) -> Response {
    let account = guard!(require_admin(&cx).await);
    match cx.state.db(move |c| c.tx(|tx| Ok(control::rotate_token(tx, account, app, id)?))).await {
        Ok(None) => not_found(),
        Ok(Some(token)) => cx.redirect(
            Redirect::to(format!("/apps/{app}"))
                .notice("Token rotated. Update RAILWATCH_TOKEN in the app.")
                .with("new_token", json!({"environment_id": id, "token": token})),
        ),
        Err(e) => internal(e),
    }
}

async fn environment_pause(cx: Ctx, Path((app, id)): Path<(i64, i64)>) -> Response {
    let account = guard!(require_admin(&cx).await);
    let (_, paused) = guard!(find_env(account, app, id).await);
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let at = if paused { None } else { Some(now_db()) };
                tx.execute("UPDATE environments SET paused_at = ?, updated_at = ? WHERE id = ?", params![at, now_db(), id])?;
                control::touch_application(tx, app)?;
                Ok(())
            })
        })
        .await;
    match r {
        Ok(()) => cx.redirect(Redirect::to(format!("/apps/{app}")).notice(if paused { "Ingest resumed" } else { "Ingest paused" })),
        Err(e) => internal(e),
    }
}

// ---------------------------------------------------------------------------
// Settings

async fn appearance(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    cx.render("settings/appearance", json!({}), None).await
}

const EXPIRY_CHOICES: [&str; 5] = ["0", "7", "30", "90", "365"];

/// The caller supplies the proxy account when the request is bound to one.
/// Keep that restriction in SQL, including on the account names.
async fn profile_tokens(uid: i64, pinned: Option<i64>) -> laravel::Result<Vec<Value>> {
    #[derive(db::FromRow)]
    struct Token {
        id: i64,
        name: String,
        scopes: String,
        expires_at: Option<String>,
        last_used_at: Option<String>,
        revoked_at: Option<String>,
        created_at: String,
        app: Option<String>,
        app_account: Option<String>,
        account: Option<String>,
    }
    let rows = db::query!(
        "SELECT t.id, t.name, t.scopes, t.expires_at, t.last_used_at, t.revoked_at, t.created_at,
                ap.name AS app, apa.name AS app_account, a.name AS account
         FROM api_tokens t LEFT JOIN applications ap ON ap.id = t.application_id
         LEFT JOIN accounts apa ON apa.id = ap.account_id LEFT JOIN accounts a ON a.id = t.account_id
         WHERE t.user_id = {uid} AND ({pinned} IS NULL OR t.account_id = {pinned} OR ap.account_id = {pinned})
         ORDER BY t.created_at DESC"
    )
    .select_as::<Token>()
    .await?;
    Ok(rows
        .into_iter()
        .map(|t| {
            let restriction = match (t.app, t.app_account, t.account) {
                (Some(app), Some(acct), _) => format!("Application: {acct} / {app}"),
                (_, _, Some(acct)) => format!("Account: {acct}"),
                _ => "All my accounts and applications".to_string(),
            };
            json!({"id": t.id, "name": t.name, "scopes": serde_json::from_str::<Value>(&t.scopes).unwrap_or(Value::Null),
               "restriction": restriction, "expires_at": t_json_opt(t.expires_at), "last_used_at": t_json_opt(t.last_used_at),
               "revoked_at": t_json_opt(t.revoked_at), "created_at": t_json(&t.created_at)})
        })
        .collect())
}

/// One ordered read includes accounts without applications.
async fn token_targets(uid: i64, pinned: Option<i64>) -> laravel::Result<Vec<Value>> {
    let rows = db::query!(
        "SELECT a.id, a.name, ap.id AS app_id, ap.name AS app_name
         FROM accounts a JOIN memberships m ON m.account_id = a.id
         LEFT JOIN applications ap ON ap.account_id = a.id
         WHERE m.user_id = {uid} AND ({pinned} IS NULL OR a.id = {pinned})
         ORDER BY a.name, a.id, ap.name, ap.id"
    )
    .select_as::<(i64, String, Option<i64>, Option<String>)>()
    .await?;
    let mut targets = if pinned.is_some() { vec![] } else { vec![json!({"value": "", "label": "All my accounts and applications"})] };
    let mut previous = None;
    for (id, name, app_id, app_name) in rows {
        if previous != Some(id) {
            targets.push(json!({"value": format!("account:{id}"), "label": format!("Account: {name}")}));
            previous = Some(id);
        }
        if let (Some(aid), Some(aname)) = (app_id, app_name) {
            targets.push(json!({"value": format!("application:{aid}"), "label": format!("Application: {name} / {aname}")}));
        }
    }
    Ok(targets)
}

async fn profile_show(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    let user = cx.current.user.as_ref().expect("authenticated");
    let uid = user.id;
    let pinned = cx.current.is_proxied().then(|| cx.current.account.as_ref().map(|a| a.id).unwrap_or(0));
    let (tokens, targets, accounts) =
        guard!(tokio::try_join!(profile_tokens(uid, pinned), token_targets(uid, pinned), sole_owned_accounts(uid, pinned)).map_err(internal));
    let blocking = accounts.into_iter().map(|(id, name)| json!({"id": id, "name": name})).collect();
    let mut props = json!({"mcp_token": cx.flash_value("generated_api_token"),
                           "token_scopes": ["api", "mcp", "read", "write", "security"], "weekly_digest": user.weekly_digest,
                           "mcp_url": format!("{}/mcp", cx.state.config.pages_url())});
    // Move the already-rendered lists into the page without re-serializing
    // every application target for users with many accounts.
    props["api_tokens"] = Value::Array(tokens);
    props["token_targets"] = Value::Array(targets);
    props["deletion"]["blocking_accounts"] = Value::Array(blocking);
    cx.render("settings/profiles/show", props, None).await
}

async fn profile_update(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    let user = cx.current.user.clone().expect("authenticated");
    let name = if p.has("name") { p.s("name") } else { user.name.clone() };
    let editor = if p.has("editor") { p.s("editor") } else { user.editor.clone() };
    let root = if p.has("editor_root") { p.presence("editor_root") } else { user.editor_root.clone() };
    let digest = if p.has("weekly_digest") { p.bool("weekly_digest").unwrap_or(false) } else { user.weekly_digest };
    let errors = control::validation::profile_errors(&name, &editor);
    if !errors.is_empty() {
        return cx.redirect(Redirect::to("/settings/profile").errors(errors));
    }
    let uid = user.id;
    let now = now_db();
    let writer = guard!(db::connection("control_writes").map_err(internal));
    let r = db::query!(
        writer,
        "UPDATE users SET name = {name}, editor = {editor}, editor_root = {root}, weekly_digest = {digest}, updated_at = {now} WHERE id = {uid}"
    )
    .update()
    .await;
    match r {
        Ok(_) => cx.redirect(Redirect::to("/settings/profile").notice("Your profile has been updated")),
        Err(e) => internal(e),
    }
}

/// An api_tokens row a request may replace or revoke, with ?3 the trusted
/// proxy's account (NULL for a native sign-in: any of the user's tokens):
/// through the proxy, only tokens restricted to that account or an
/// application in it, never one for the user's other accounts.
macro_rules! token_in_bound {
    () => {
        "(?3 IS NULL OR account_id = ?3 OR application_id IN (SELECT id FROM applications WHERE account_id = ?3))"
    };
}

async fn profile_generate_token(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    let uid = cx.user_id();
    let restriction = p.s("restriction");
    let expiry = p.presence("expires_in_days");
    if expiry.as_deref().is_some_and(|d| !EXPIRY_CHOICES.contains(&d)) {
        return cx.redirect(Redirect::to("/settings/profile").error("expires_in_days", "is not supported"));
    }
    let expires_at =
        expiry.and_then(|d| d.parse::<i64>().ok()).filter(|d| *d > 0).map(|d| crate::time::quoted_date_micros(crate::time::now_micros() + d * 86_400_000_000));
    let name = p.presence("name").unwrap_or_else(|| "API & MCP token".into());
    let scopes = if p.has("scopes_present") { p.strings("scopes") } else { ["api", "mcp", "read", "write"].map(String::from).to_vec() };
    let replace = p.i64("replace_token_id");
    // Through the trusted proxy: a token for the proxy's account (or an
    // application in it) only, never one for all of the user's accounts.
    let pinned = cx.current.is_proxied().then(|| cx.current.account.as_ref().map(|a| a.id).unwrap_or(0));
    // ...and with no more than the role the proxy signed, whatever the
    // user's own membership is (an owner signed as a member).
    let ceiling = cx.current.proxy_role.clone();
    let session = cx.current.session.as_ref().map(|s| s.id);
    enum Out {
        Bad,
        Gone,
        Ok(String, bool),
        Invalid(Vec<(String, String)>),
    }
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                // A request in flight across a password reset or a proxy
                // takeover (both end every session and delete the tokens)
                // must not mint a fresh one.
                if !control::acting_as(tx, uid, session, None)? {
                    return Ok(Out::Gone);
                }
                let (kind, id) = restriction.split_once(':').map_or((restriction.as_str(), ""), |(k, i)| (k, i));
                let id: Option<i64> = id.parse().ok();
                let (account, app) = match kind {
                    "" => (None, None),
                    "account" => match id.filter(|a| control::membership_role(tx, *a, uid).ok().flatten().is_some()) {
                        Some(a) => (Some(a), None),
                        None => return Ok(Out::Bad),
                    },
                    "application" => {
                        let ok: Option<i64> = match id {
                            Some(a) => tx
                                .query_row(
                                    "SELECT ap.id FROM applications ap JOIN memberships m ON m.account_id = ap.account_id WHERE ap.id = ? AND m.user_id = ?",
                                    params![a, uid],
                                    |r| r.get(0),
                                )
                                .optional()?,
                            None => None,
                        };
                        match ok {
                            Some(a) => (None, Some(a)),
                            None => return Ok(Out::Bad),
                        }
                    }
                    _ => return Ok(Out::Bad),
                };
                if let Some(bound) = pinned {
                    let in_bound = match (account, app) {
                        (Some(a), _) => a == bound,
                        (None, Some(a)) => tx.query_row("SELECT account_id = ? FROM applications WHERE id = ?", params![bound, a], |r| r.get(0))?,
                        (None, None) => false,
                    };
                    if !in_bound {
                        return Ok(Out::Bad);
                    }
                }
                if let Some(rid) = replace {
                    let mine: bool = tx
                        .query_row(
                            concat!("SELECT 1 FROM api_tokens WHERE id = ?1 AND user_id = ?2 AND ", token_in_bound!()),
                            params![rid, uid, pinned],
                            |_| Ok(true),
                        )
                        .optional()?
                        .unwrap_or(false);
                    if !mine {
                        return Ok(Out::Bad);
                    }
                }
                let raw = match control::issue_api_token(tx, uid, &name, &scopes, account, app, expires_at) {
                    Ok((id, raw)) => {
                        if let Some(role) = &ceiling {
                            tx.execute("UPDATE api_tokens SET role_ceiling = ? WHERE id = ?", params![role, id])?;
                        }
                        raw
                    }
                    Err(ModelError::Invalid(e)) => return Ok(Out::Invalid(e)),
                    Err(e) => return Err(e),
                };
                if let Some(rid) = replace {
                    tx.execute("UPDATE api_tokens SET revoked_at = ?1, updated_at = ?1 WHERE id = ?2", params![now_db(), rid])?;
                }
                Ok(Out::Ok(raw, replace.is_some()))
            })
        })
        .await;
    match r {
        Ok(Out::Ok(raw, replaced)) => cx.redirect(
            Redirect::to("/settings/profile")
                .notice(if replaced {
                    "API token regenerated. The previous token is revoked. Copy the new one now; it is shown once."
                } else {
                    "API token generated. Copy it now; it is shown once."
                })
                .with("generated_api_token", Value::String(raw)),
        ),
        Ok(Out::Bad) => cx.redirect(Redirect::to("/settings/profile").error("restriction", "is not accessible")),
        Ok(Out::Gone) => cx.redirect(Redirect::to("/sign_in")),
        Ok(Out::Invalid(e)) => cx.redirect(Redirect::to("/settings/profile").errors(e)),
        Err(e) => internal(e),
    }
}

async fn profile_revoke_token(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    let uid = cx.user_id();
    let Some(id) = p.i64("token_id") else { return not_found() };
    let pinned = cx.current.is_proxied().then(|| cx.current.account.as_ref().map(|a| a.id).unwrap_or(0));
    let sql = concat!("UPDATE api_tokens SET revoked_at = ?4, updated_at = ?4 WHERE id = ?1 AND user_id = ?2 AND ", token_in_bound!());
    match cx.state.db(move |c| c.tx(|tx| Ok(tx.execute(sql, params![id, uid, pinned, now_db()])?))).await {
        Ok(0) => not_found(),
        Ok(_) => cx.redirect(Redirect::to("/settings/profile").notice("API token revoked.")),
        Err(e) => internal(e),
    }
}

async fn password_show(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    cx.render("settings/passwords/show", json!({}), None).await
}

async fn password_update(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    let user = cx.current.user.clone().expect("authenticated");
    let (password, confirmation, challenge) = (p.s("password"), p.s("password_confirmation"), p.s("password_challenge"));
    let mut errors = Vec::new();
    if !control::verify_password(&challenge, &user.password_digest) {
        errors.push(("password_challenge".to_string(), "is invalid".to_string()));
    }
    errors.extend(control::validation::confirmed_password_errors(&password, &confirmation));
    if !errors.is_empty() {
        return cx.redirect(Redirect::to("/settings/password").errors(errors));
    }
    let keep = cx.current.session.as_ref().map(|s| s.id);
    // The challenge was checked against the digest this request loaded; the
    // write re-checks it (and the session) under the same lock, so a
    // password reset or a proxy takeover in between is not undone.
    match cx.state.db(move |c| c.tx(|x| Ok(control::change_password(x, user.id, keep, &user.password_digest, &password)?))).await {
        Ok(true) => cx.redirect(Redirect::to("/settings/password").notice("Your password has been changed")),
        Ok(false) => cx.redirect(Redirect::to("/settings/password").error("password_challenge", "is invalid")),
        Err(e) => internal(e),
    }
}

async fn email_show(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    cx.render("settings/emails/show", json!({}), None).await
}

async fn email_update(cx: Ctx, p: Params) -> Response {
    guard!(authenticate(&cx));
    let user = cx.current.user.clone().expect("authenticated");
    let email = control::normalize_email(&p.s("email"));
    let mut errors = Vec::new();
    if !control::verify_password(&p.s("password_challenge"), &user.password_digest) {
        errors.push(("password_challenge".to_string(), "is invalid".to_string()));
    }
    errors.extend(control::validation::email_errors(&email));
    if !errors.is_empty() {
        return cx.redirect(Redirect::to("/settings/email").errors(errors));
    }
    if email == user.email {
        return cx.redirect(Redirect::to("/settings/email"));
    }
    let uid = user.id;
    let keep = cx.current.session.as_ref().map(|s| s.id);
    let new_email = email.clone();
    let checked = user.password_digest.clone();
    // Like a password change, an email change ends the user's other
    // sessions (someone else's stolen one included), in one transaction
    // that re-checks the session and the digest the challenge was checked
    // against (control::change_email).
    let r = cx.state.db(move |c| c.tx(|x| Ok(control::change_email(x, uid, keep, &checked, &email)?))).await;
    match r {
        Ok(false) => cx.redirect(Redirect::to("/settings/email").error("password_challenge", "is invalid")),
        Ok(true) => {
            // The old address hears about it, so a change it did not make is noticed.
            mailer::deliver_later(cx.state.mailer.as_ref(), mailer::email_changed(&user.email, &new_email)).await;
            send_verification(&cx, uid).await;
            cx.redirect(Redirect::to("/settings/email").notice("Your email has been changed"))
        }
        Err(ModelError::Sql(rusqlite::Error::SqliteFailure(f, _))) if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE => {
            cx.redirect(Redirect::to("/settings/email").error("email", "has already been taken"))
        }
        Err(e) => internal(e),
    }
}

async fn sessions_index(cx: Ctx) -> Response {
    guard!(authenticate(&cx));
    let uid = cx.user_id();
    let only = own_session_only(&cx);
    #[derive(db::FromRow)]
    struct SessionSummary {
        id: i64,
        user_agent: Option<String>,
        ip_address: Option<String>,
        created_at: String,
    }
    let rows = db::query!(
        "SELECT id, user_agent, ip_address, created_at FROM sessions
         WHERE user_id = {uid} AND ({only} IS NULL OR id = {only}) ORDER BY created_at DESC"
    )
    .select_as::<SessionSummary>()
    .await;
    let sessions: Vec<_> = guard!(rows.map_err(internal))
        .into_iter()
        .map(|s| json!({"id": s.id, "user_agent": s.user_agent, "ip_address": s.ip_address, "created_at": t_json(&s.created_at)}))
        .collect();
    cx.render("settings/sessions/index", json!({"sessions": sessions}), None).await
}

async fn members_index(cx: Ctx) -> Response {
    let account = guard!(require_account(&cx));
    let uid = cx.user_id();
    #[derive(db::FromRow, serde::Serialize)]
    struct Member {
        id: i64,
        name: String,
        email: String,
        role: String,
        user_id: i64,
    }
    let members = db::query!(
        "SELECT m.id, u.name, u.email, m.role, m.user_id FROM memberships m JOIN users u ON u.id = m.user_id
         WHERE m.account_id = {account} ORDER BY m.id"
    )
    .select_as::<Member>()
    .await;
    let members = guard!(members.map_err(internal));
    let owner = !cx.current.is_proxied() && members.iter().any(|m| m.user_id == uid && m.role == "owner");
    let now = now_db();
    let invitations = db::query!(
        "SELECT id, email, role, expires_at FROM invitations
         WHERE account_id = {account} AND accepted_at IS NULL AND expires_at > {now} ORDER BY created_at"
    )
    .select_as::<(i64, String, String, String)>()
    .await;
    let invitations: Vec<_> = guard!(invitations.map_err(internal))
        .into_iter()
        .map(|(id, email, role, expires)| json!({"id": id, "email": email, "role": role, "expires_at": t_json(&expires)}))
        .collect();
    cx.render(
        "settings/members/index",
        json!({"members": members, "invitations": invitations, "roles": control::ROLES,
               "ownership": {"current_user_id": uid, "can_transfer": owner, "can_delete_account": owner}}),
        None,
    )
    .await
}

async fn members_create(cx: Ctx, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(invitations_limited(&cx, account));
    let email = control::normalize_email(&p.s("email"));
    let role = Some(p.s("role")).filter(|r| r == "admin" || r == "member").unwrap_or_else(|| "member".into());
    let inviter = cx.current.user.clone().expect("authenticated");
    let account_name = cx.current.account.as_ref().map(|a| a.name.clone()).unwrap_or_default();
    enum Out {
        Invited(control::NewInvitation),
        Invalid(Vec<(String, String)>),
    }
    let e2 = email.clone();
    // Always an invitation the person accepts, even when they already have
    // a user here: joining an account is their choice, and the same answer
    // either way does not tell the admin who has an account.
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| match control::create_invitation(tx, account, inviter.id, &e2, &role) {
                Ok(inv) => Ok(Out::Invited(inv)),
                Err(ModelError::Invalid(e)) => Ok(Out::Invalid(e)),
                Err(e) => Err(e),
            })
        })
        .await;
    match r {
        Ok(Out::Invited(inv)) => {
            let user = cx.current.user.as_ref().map(|u| u.name.clone()).unwrap_or_default();
            mailer::deliver_later(cx.state.mailer.as_ref(), mailer::invite(&cx.state.config.pages_url(), &email, &user, &account_name, &inv.token)).await;
            cx.redirect(Redirect::to("/settings/members").notice(format!("Invitation sent to {email}")))
        }
        Ok(Out::Invalid(e)) => cx.redirect(Redirect::to("/settings/members").errors(e)),
        Err(e) => internal(e),
    }
}

async fn members_update(cx: Ctx, Path(id): Path<i64>, p: Params) -> Response {
    let account = guard!(require_admin(&cx).await);
    let role = p.s("role");
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let current: Option<String> =
                    tx.query_row("SELECT role FROM memberships WHERE id = ? AND account_id = ?", params![id, account], |r| r.get(0)).optional()?;
                match current.as_deref() {
                    None => Ok(None),
                    Some("owner") => Ok(Some(true)),
                    Some(was) => {
                        if role == "admin" || role == "member" {
                            tx.execute("UPDATE memberships SET role = ?, updated_at = ? WHERE id = ?", params![role, now_db(), id])?;
                            if was == "admin" && role == "member" {
                                let user: i64 = tx.query_row("SELECT user_id FROM memberships WHERE id = ?", [id], |r| r.get(0))?;
                                control::withdraw_access(tx, account, user, false)?;
                            }
                        }
                        Ok(Some(false))
                    }
                }
            })
        })
        .await;
    match r {
        Ok(None) => not_found(),
        Ok(Some(true)) => cx.redirect(Redirect::to("/settings/members").alert("Owners keep the owner role")),
        Ok(Some(false)) => cx.redirect(Redirect::to("/settings/members").notice("Role updated")),
        Err(e) => internal(e),
    }
}

async fn members_destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let role: Option<String> =
                    tx.query_row("SELECT role FROM memberships WHERE id = ? AND account_id = ?", params![id, account], |r| r.get(0)).optional()?;
                match role.as_deref() {
                    None => Ok(None),
                    Some("owner") => Ok(Some(true)),
                    Some(_) => {
                        let user: i64 = tx.query_row("SELECT user_id FROM memberships WHERE id = ?", [id], |r| r.get(0))?;
                        tx.execute("DELETE FROM memberships WHERE id = ?", [id])?;
                        control::withdraw_access(tx, account, user, true)?;
                        Ok(Some(false))
                    }
                }
            })
        })
        .await;
    match r {
        Ok(None) => not_found(),
        Ok(Some(true)) => cx.redirect(Redirect::to("/settings/members").alert("Owners cannot be removed")),
        Ok(Some(false)) => cx.redirect(Redirect::to("/settings/members").notice("Member removed")),
        Err(e) => internal(e),
    }
}

/// Account#transfer_ownership!: the new owner becomes owner, the old one
/// admin, in one transaction.
async fn members_transfer(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_account(&cx));
    // Ownership moves only by the owner's own sign-in, never by a proxy's claim.
    guard!(refuse_proxied(&cx));
    let uid = cx.user_id();
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                let target: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT m.user_id, u.name FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.id = ? AND m.account_id = ?",
                        params![id, account],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((target_user, name)) = target else { return Ok(Err(None)) };
                if control::membership_role(tx, account, uid)?.as_deref() != Some("owner") {
                    return Ok(Err(Some("Only an owner can transfer ownership")));
                }
                if target_user == uid {
                    return Ok(Err(Some("Choose another account member")));
                }
                let now = now_db();
                tx.execute("UPDATE memberships SET role = 'owner', updated_at = ? WHERE id = ?", params![now, id])?;
                tx.execute("UPDATE memberships SET role = 'admin', updated_at = ? WHERE account_id = ? AND user_id = ?", params![now, account, uid])?;
                Ok(Ok(name))
            })
        })
        .await;
    match r {
        Ok(Ok(name)) => cx.redirect(Redirect::to("/settings/members").notice(format!("Ownership transferred to {name}"))),
        Ok(Err(None)) => not_found(),
        Ok(Err(Some(m))) => cx.redirect(Redirect::to("/settings/members").alert(m)),
        Err(e) => internal(e),
    }
}

async fn invitation_destroy(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    match cx.state.db(move |c| c.tx(|tx| Ok(tx.execute("DELETE FROM invitations WHERE id = ? AND account_id = ?", params![id, account])?))).await {
        Ok(0) => not_found(),
        Ok(_) => cx.redirect(Redirect::to("/settings/members").notice("Invitation withdrawn")),
        Err(e) => internal(e),
    }
}

/// Invitation#resend!: a new token, 7 more days, the email again.
async fn invitation_resend(cx: Ctx, Path(id): Path<i64>) -> Response {
    let account = guard!(require_admin(&cx).await);
    guard!(invitations_limited(&cx, account));
    let token = control::base58(32);
    let digest = control::digest(&token);
    let now = now_db();
    let expires = crate::time::quoted_date_micros(crate::time::now_micros() + 7 * 86_400_000_000);
    // Only send mail for a still-pending invitation whose token we rotated.
    let r = cx
        .state
        .db(move |c| {
            c.tx(|tx| {
                Ok(tx
                    .query_row(
                        "UPDATE invitations SET token_digest = ?1, expires_at = ?2, updated_at = ?3
                         WHERE id = ?4 AND account_id = ?5 AND accepted_at IS NULL AND expires_at > ?3
                         RETURNING email",
                        params![digest, expires, now, id, account],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?)
            })
        })
        .await;
    match r {
        Ok(Some(email)) => {
            let inviter = cx.current.user.as_ref().map(|u| u.name.clone()).unwrap_or_default();
            let account_name = cx.current.account.as_ref().map(|a| a.name.clone()).unwrap_or_default();
            mailer::deliver_later(cx.state.mailer.as_ref(), mailer::invite(&cx.state.config.pages_url(), &email, &inviter, &account_name, &token)).await;
            cx.redirect(Redirect::to("/settings/members").notice("Invitation resent"))
        }
        Ok(None) => not_found(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Control, create_account, create_environment, insert_application, insert_user, test_password};

    #[tokio::test]
    async fn settings_writes_claim_one_reset_and_rotate_only_the_owned_environment() {
        let dir = std::env::temp_dir().join(format!("rw-settings-write-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let email = "ada@example.test";
        let (user, account, app, (env, token, slug)) = c
            .tx(|tx| {
                let user = insert_user(tx, "Ada", email, &test_password(), true)?;
                let account = create_account(tx, "Store", user)?;
                let app = insert_application(tx, account, "Site", "site", "SITE", None, "main")?;
                Ok((user, account, app, control::create_environment_with_slug(tx, app, "production")?))
            })
            .unwrap();
        let claim = |email: &str| c.tx(|tx| Ok(claim_password_reset(tx, email)?)).unwrap();
        let rotate = |account, app| c.tx(|tx| Ok(control::rotate_token(tx, account, app, env)?)).unwrap();
        c.application()
            .scope(async || {
                assert!(claim("missing@example.test").is_none());
                let (one, two) = (claim(email), claim(email));
                let claims: Vec<_> = [one, two].into_iter().flatten().collect();
                assert_eq!(claims.len(), 1);
                assert_eq!(claims[0].0, user);
                assert_eq!(claims[0].1, email);
                assert!(rotate(account + 1, app).is_none());
                assert!(rotate(account, app + 1).is_none());
                assert_eq!(c.authenticate(&token).unwrap().unwrap().slug, slug);
                let rotated = rotate(account, app).unwrap();
                assert!(c.authenticate(&token).unwrap().is_none());
                assert_eq!(c.authenticate(&rotated).unwrap().unwrap().id, env);
            })
            .await;
        drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn settings_batch_targets_and_scope_environment_details() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = std::env::temp_dir().join(format!("rw-settings-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let (user, empty, account, app, other, env) = c
            .tx(|tx| {
                let user = insert_user(tx, "Ada", "ada@example.test", &test_password(), true)?;
                let empty = create_account(tx, "Acme", user)?;
                let account = create_account(tx, "Acme", user)?;
                let app = insert_application(tx, account, "Store", "store", "STR", None, "main")?;
                let other = insert_application(tx, account, "Website", "website", "WEB", None, "main")?;
                let (env, _) = create_environment(tx, app, "production")?;
                Ok((user, empty, account, app, other, env))
            })
            .unwrap();
        c.application()
            .scope(async || {
                let reads = Arc::new(AtomicUsize::new(0));
                let seen = reads.clone();
                laravel::db::listen(move |query| {
                    if query.read {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                });
                let targets = token_targets(user, None).await.unwrap();
                assert_eq!(reads.load(Ordering::Relaxed), 1);
                assert_eq!(
                    targets.iter().map(|v| v["value"].as_str().unwrap()).collect::<Vec<_>>(),
                    ["".to_owned(), format!("account:{empty}"), format!("account:{account}"), format!("application:{app}"), format!("application:{other}")]
                );
                assert_eq!(token_targets(user, Some(account)).await.unwrap(), targets[2..]);
                assert!(token_targets(user + 1, Some(account)).await.unwrap().is_empty());
                assert_eq!(sole_owned_accounts(user, Some(empty)).await.unwrap(), [(empty, "Acme".to_owned())]);
                assert!(environment_settings(empty, app, env).await.unwrap().is_none());
                assert!(environment_settings(account, other, env).await.unwrap().is_none());
                let row = environment_settings(account, app, env).await.unwrap().unwrap();
                assert_eq!((row.name.as_str(), row.application_name.as_str()), ("production", "Store"));
            })
            .await;
        drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn dashboard_counts_and_lists_only_open_issues_of_the_account() {
        let dir = std::env::temp_dir().join(format!("rw-dash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        let other = c.tx(|tx| create_account(tx, "Other", user)).unwrap();
        let app = c.tx(|tx| insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
        let app2 = c.tx(|tx| insert_application(tx, other, "Else", "else", "ELSE", None, "main")).unwrap();
        let (env, _) = c.tx(|tx| create_environment(tx, app, "production")).unwrap();
        let (env2, _) = c.tx(|tx| create_environment(tx, app2, "production")).unwrap();
        c.with(|x| {
            for (a, e, n, status, seen) in [(app, env, 1, "open", "03:01"), (app, env, 2, "open", "03:05"), (app, env, 3, "resolved", "03:09"), (app2, env2, 1, "open", "03:09")] {
                x.execute(
                    "INSERT INTO issues (application_id, environment_id, number, title, status, group_hash, first_seen_at, last_seen_at, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'Boom', ?4, 'g' || ?3, '2026-10-14 03:00:00', '2026-10-14 ' || ?5 || ':00', '2026-10-14 03:00:00', '2026-10-14 03:00:00')",
                    rusqlite::params![a, e, n, status, seen],
                )?;
            }
            Ok(())
        })
        .unwrap();
        c.tx(|tx| insert_application(tx, account, "Archive", "archive", "OLD", None, "main")).unwrap();
        let (dev, _) = c.tx(|tx| create_environment(tx, app, "dev")).unwrap();
        c.with(|x| {
            x.execute(
                "UPDATE environments SET events_this_month = 9, last_seen_at = '2026-10-14 03:09:00.123456', paused_at = '2026-10-14 03:10:00' WHERE id = ?",
                [dev],
            )
        })
        .unwrap();
        let (apps, recent) = c
            .application()
            .scope(async || {
                use std::sync::atomic::{AtomicUsize, Ordering};
                let reads = Arc::new(AtomicUsize::new(0));
                let seen = reads.clone();
                laravel::db::listen(move |query| {
                    if query.read {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                });
                let apps = navigation_applications(account, true).await.unwrap();
                let recent = dashboard_recent_issues(account).await.unwrap();
                assert_eq!(reads.load(Ordering::Relaxed), 2, "one overview and one recent-issues query, independent of environment count");
                let sidebar = navigation_applications(account, false).await.unwrap();
                assert_eq!(serde_json::to_value(&apps).unwrap(), serde_json::to_value(&sidebar).unwrap());
                (apps, recent)
            })
            .await;
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "Archive");
        assert!(apps[0].environments.is_empty());
        let envs = &apps[1].environments;
        assert_eq!(envs.len(), 2);
        assert_eq!((envs[0].id, envs[0].events_this_month, envs[0].open_issues), (dev, 9, 0));
        assert_eq!(
            serde_json::to_value(&envs[0]).unwrap(),
            json!({
                "id": dev, "name": "dev", "slug": envs[0].slug, "last_seen_at": "2026-10-14T03:09:00.123Z", "paused": true,
            })
        );
        assert_eq!((envs[1].id, envs[1].open_issues), (env, 2));
        let keys: Vec<&str> = recent.iter().map(|i| i["key"].as_str().unwrap()).collect();
        assert_eq!(keys, ["SHOP-2", "SHOP-1"], "open only, this account only, latest first");
        assert_eq!((recent[0]["application"].as_str(), recent[0]["environment"].as_str()), (Some("Shop"), Some("production")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An account, application or environment with issues, comments,
    /// alerts, rules and integrations deletes cleanly (every row under it
    /// goes, and its tokens stop working) instead of failing on a foreign
    /// key and leaving it all behind.
    #[test]
    fn deleting_an_account_application_or_environment_with_issues_and_alerts_removes_everything_under_it() {
        let dir = std::env::temp_dir().join(format!("rw-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Control::open(&dir.join("control.sqlite3")).unwrap();
        let user = c.tx(|tx| insert_user(tx, "Ada", "ada@example.com", &test_password(), true)).unwrap();
        let account = c.tx(|tx| create_account(tx, "Acme", user)).unwrap();
        // One application with everything that can hang off it.
        let populate = |name: &str, slug: &str| -> (i64, i64) {
            let app = c.tx(|tx| insert_application(tx, account, name, slug, &slug.to_uppercase(), None, "main")).unwrap();
            let (env, _) = c.tx(|tx| create_environment(tx, app, "production")).unwrap();
            c.with(|x| {
                for n in [1, 2] {
                    x.execute(
                        "INSERT INTO issues (application_id, environment_id, number, title, status, group_hash, first_seen_at, last_seen_at, created_at, updated_at)
                         VALUES (?1, ?2, ?3, 'Boom', 'open', 'g' || ?3, '2026-10-14 03:00:00', '2026-10-14 03:00:00', '2026-10-14 03:00:00', '2026-10-14 03:00:00')",
                        rusqlite::params![app, env, n],
                    )?;
                }
                let issue = x.last_insert_rowid();
                x.execute("UPDATE issues SET status = 'merged', merged_into_id = ? WHERE application_id = ? AND id != ?", rusqlite::params![issue, app, issue])?;
                x.execute(
                    "INSERT INTO comments (issue_id, body, user_id, created_at, updated_at) VALUES (?, 'x', ?, '2026-10-14', '2026-10-14')",
                    rusqlite::params![issue, user],
                )?;
                x.execute("INSERT INTO issue_activities (issue_id, kind, user_id, created_at) VALUES (?, 'status', ?, '2026-10-14')", rusqlite::params![issue, user])?;
                x.execute(
                    "INSERT INTO integrations (account_id, created_at, enabled, kind, name, settings, updated_at) VALUES (?, '2026-01-01', 1, 'webhook', ?, '{}', '2026-01-01')",
                    rusqlite::params![account, name],
                )?;
                let integ = x.last_insert_rowid();
                x.execute(
                    "INSERT INTO alert_rules (application_id, created_at, event, filters, integration_id, updated_at) VALUES (?, '2026-01-01', 'new_issue', '{}', ?, '2026-01-01')",
                    rusqlite::params![app, integ],
                )?;
                let rule = x.last_insert_rowid();
                x.execute(
                    "INSERT INTO alerts (alert_rule_id, created_at, event, integration_id, issue_id, status, updated_at) VALUES (?, '2026-01-01', 'new_issue', ?, ?, 'sent', '2026-01-01')",
                    rusqlite::params![rule, integ, issue],
                )?;
                x.execute(
                    "INSERT INTO anomaly_rules (environment_id, metric, target_kind, created_at, updated_at) VALUES (?, 'p95', 'route', '2026-01-01', '2026-01-01')",
                    [env],
                )?;
                x.execute(
                    "INSERT INTO thresholds (environment_id, \"limit\", target_kind, created_at, updated_at) VALUES (?, 1.0, 'route', '2026-01-01', '2026-01-01')",
                    [env],
                )?;
                x.execute("INSERT INTO environment_heartbeats (environment_id, server, last_seen_micros) VALUES (?, 'web-1', 1)", [env])?;
                Ok(())
            })
            .unwrap();
            (app, env)
        };
        let count = |sql: &str, id: i64| -> i64 { c.with(|x| x.query_row(sql, [id], |r| r.get(0))).unwrap() };

        let (_, env) = populate("Env", "env");
        c.tx(|tx| Ok(delete_environment_rows(tx, env)?)).expect("an environment with issues deletes");
        assert_eq!(count("SELECT COUNT(*) FROM issues WHERE environment_id = ?", env), 0);
        // No foreign key ties the watchdog's rows to it (audit 2026-11-22).
        assert_eq!(count("SELECT COUNT(*) FROM environment_heartbeats WHERE environment_id = ?", env), 0, "its watchdog rows go too");

        let (app, _) = populate("Shop", "shop");
        let scopes: Vec<String> = ["api", "read"].iter().map(|s| s.to_string()).collect();
        c.tx(|tx| crate::control::issue_api_token(tx, user, "app", &scopes, None, Some(app), None)).unwrap();
        c.tx(|tx| Ok(delete_application_rows(tx, app)?)).expect("an application with issues and alerts deletes");
        assert_eq!(count("SELECT COUNT(*) FROM issues WHERE application_id = ?", app), 0);
        assert_eq!(count("SELECT COUNT(*) FROM alert_rules WHERE application_id = ?", app), 0);
        assert_eq!(count("SELECT COUNT(*) FROM api_tokens WHERE name = 'app' AND revoked_at IS NULL AND ?", 1), 0, "its token is revoked");

        populate("Admin", "admin");
        c.tx(|tx| crate::control::issue_api_token(tx, user, "acct", &scopes, Some(account), None, None)).unwrap();
        c.tx(|tx| Ok(delete_account_rows(tx, account)?)).expect("an account with issues, alerts and integrations deletes");
        for table in [
            "accounts",
            "applications",
            "environments",
            "issues",
            "comments",
            "issue_activities",
            "alerts",
            "alert_rules",
            "integrations",
            "anomaly_rules",
            "thresholds",
            "environment_heartbeats",
        ] {
            assert_eq!(count(&format!("SELECT COUNT(*) FROM {table} WHERE ? = ?1"), 1), 0, "{table} is empty");
        }
        assert_eq!(count("SELECT COUNT(*) FROM api_tokens WHERE account_id = ?", account), 0, "its tokens are gone");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
