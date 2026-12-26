//! `/cable`: the Action Cable WebSocket protocol (actioncable-v1-json),
//! enough of it for the gem's frontend (`@rails/actioncable` 7.2, hooks/
//! use-live.ts) to work unmodified:
//!
//! - the handshake selects subprotocol `actioncable-v1-json`; a request
//!   from another origin, or without a valid signed `session_token` cookie,
//!   gets `{"type":"disconnect","reason":"unauthorized","reconnect":false}`
//!   and is closed (ApplicationCable::Connection#connect);
//! - `{"type":"welcome"}`, then `{"type":"ping","message":<epoch s>}` every
//!   3 s (the client drops a connection silent for 6 s);
//! - `{"command":"subscribe","identifier":"{\"channel\":\"EnvironmentChannel\",\"id\":N}"}`
//!   is confirmed (`confirm_subscription`) when the session still exists
//!   and its user is a member of the environment's account, rejected
//!   otherwise (EnvironmentChannel#subscribed); `unsubscribe` stops it;
//! - each broadcast to stream `environment_<id>` (Rails' name; the
//!   frontend never sees it) arrives as `{"identifier":...,"message":
//!   {"event":"ingested","at":...,"counts":{...}}}`, re-authorized before
//!   it is sent (EnvironmentChannel#transmit_authorized).
//!
//! Limits (the protocol only needs small commands): a message or frame is
//! at most MAX_MESSAGE_BYTES (the connection is closed past it), an
//! identifier at most MAX_IDENTIFIER_BYTES, and a connection holds at most
//! MAX_SUBSCRIPTIONS; a subscribe past either is rejected, never stored.
//!
//! Broadcasts come from the ingest commit path (followups.rs), at most one
//! per environment every 2 s (Ingest::Batch::THROTTLE_WINDOW). They are a
//! "data changed, refetch" ping, not the data.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use laravel::auth::{Authenticatable, RequestGuard};
use laravel::axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use laravel::axum::response::Response;
use laravel::broadcast::Broadcast;
use laravel::container::{Inject, Registrar};
use laravel::event::{Dispatcher, Event};
use laravel::http::Request;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::WebState;
use super::cookies;

/// The largest WebSocket message or frame a client may send.
pub const MAX_MESSAGE_BYTES: usize = 4096;
/// The longest subscribe identifier kept (the frontend's is ~40 bytes).
pub const MAX_IDENTIFIER_BYTES: usize = 256;
/// Subscriptions per connection (one page subscribes to one environment).
pub const MAX_SUBSCRIPTIONS: usize = 16;

pub const THROTTLE: Duration = Duration::from_secs(2);
const PING_EVERY: Duration = Duration::from_secs(3);

/// The same private Laravel broadcast feeds Action Cable in this process.
/// Only public fields are sent to clients. The environment is a routing key.
#[derive(Event)]
#[event(broadcast(private = "environment_{env_id}", name = "ingested", immediately))]
struct Ingested {
    env_id: i64,
    pub at: String,
    pub counts: serde_json::Map<String, Value>,
}

pub(super) fn register(services: &mut Registrar) {
    services.instance(Hub::default());
}

pub(super) fn events(events: &mut Dispatcher, _: &laravel::config::Config) {
    events.listen(publish);
}

type Update = (u64, Arc<Value>);

/// Laravel's built-in Reverb transport speaks Pusher. This local listener
/// shares one payload among the authorized Action Cable subscriptions for
/// the environment, without waking sockets that watch other environments.
async fn publish(event: Event<Ingested>, hub: Inject<Hub>) -> laravel::Result<()> {
    let mut payload = event.broadcast_with()?;
    payload["event"] = json!(event.broadcast_as());
    let message = Arc::new(payload);
    let channels = hub.channels.lock().unwrap();
    if let Some(subscribers) = channels.subscribers.get(&event.env_id) {
        for (&key, tx) in subscribers {
            // A slow or disconnected browser must not block ingest. These
            // are refresh hints, so it can pick up the next one.
            let _ = tx.try_send((key, message.clone()));
        }
    }
    Ok(())
}

#[derive(Default)]
struct Channels {
    subscribers: HashMap<i64, HashMap<u64, mpsc::Sender<Update>>>,
    last: HashMap<i64, Instant>,
    next: u64,
}

#[derive(Default)]
pub(crate) struct Hub {
    channels: Mutex<Channels>,
}

/// Each subscribe gets a fresh key so a queued message can never be routed
/// to a replacement subscription, even for the same client identifier.
struct Subscription<'a> {
    hub: &'a Hub,
    env: i64,
    key: u64,
}

impl Drop for Subscription<'_> {
    fn drop(&mut self) {
        let mut channels = self.hub.channels.lock().unwrap();
        if let Some(subscribers) = channels.subscribers.get_mut(&self.env) {
            subscribers.remove(&self.key);
            if subscribers.is_empty() {
                channels.subscribers.remove(&self.env);
                channels.last.remove(&self.env);
            }
        }
    }
}

impl Hub {
    fn subscribe(&self, env: i64, tx: &mpsc::Sender<Update>) -> Subscription<'_> {
        let mut channels = self.channels.lock().unwrap();
        let key = channels.next;
        channels.next += 1;
        channels.subscribers.entry(env).or_default().insert(key, tx.clone());
        Subscription { hub: self, env, key }
    }

    /// Skip all serialization and framework dispatch on the hot path when
    /// nobody watches this environment or its throttle window is still open.
    pub(crate) async fn ingested(&self, app: &laravel::Application, env_id: i64, counts: &[(String, i64)]) -> laravel::Result<bool> {
        {
            let mut channels = self.channels.lock().unwrap();
            let now = Instant::now();
            if !channels.subscribers.contains_key(&env_id) || channels.last.get(&env_id).is_some_and(|t| now.duration_since(*t) < THROTTLE) {
                return Ok(false);
            }
            channels.last.insert(env_id, now);
        }
        let counts = counts.iter().map(|(key, count)| (key.clone(), json!(count))).collect();
        let at = crate::time::iso8601(crate::time::now_micros().div_euclid(1_000_000));
        app.scope(async || Ingested { env_id, counts, at }.dispatch().await).await?;
        Ok(true)
    }
}

/// Retain just the IDs needed to authorize the connection, including the
/// required account for a trusted proxy.
#[derive(Clone, Copy)]
struct Viewer {
    session_id: i64,
    user_id: i64,
    only: Option<i64>,
}

impl Authenticatable for Viewer {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.user_id
    }
    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct CableGuard;

impl RequestGuard for CableGuard {
    type User = Viewer;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<Viewer>> {
        if !super::session::same_origin(request.headers()) {
            return Ok(None);
        }
        let state = request.extension::<Arc<WebState>>().expect("web state");
        if let Some(super::proxy_auth::Proxied(claims)) = request.extension::<super::proxy_auth::Proxied>().cloned() {
            // Resolve the signed role and bound account in the same transaction
            // as the dashboard. Never fall back to a cookie for proxy requests.
            return Ok(state
                .db(move |control| {
                    control.tx(|tx| super::proxy_auth::resolve(tx, &claims)).ok().map(|(s, u, account)| Viewer {
                        session_id: s.id,
                        user_id: u.id,
                        only: Some(account),
                    })
                })
                .await);
        }
        let jar = cookies::parse(request.headers());
        let cookie = cookies::get(&jar, cookies::SESSION_TOKEN).and_then(|c| state.keys.verify(cookies::SESSION_TOKEN, c));
        let Some((session_id, given)) = cookie.as_deref().and_then(crate::control::session_parts) else { return Ok(None) };
        let Some(row) = laravel::db::query!("SELECT token, user_id FROM sessions WHERE id = {session_id}").select_one().await? else {
            return Ok(None);
        };
        let stored: Option<String> = row.try_get("token")?;
        if !crate::control::session_matches(stored.as_deref(), given) {
            return Ok(None);
        }
        Ok(Some(Viewer { session_id, user_id: row.try_get("user_id")?, only: None }))
    }
}

pub(super) async fn upgrade(hub: Inject<Hub>, ws: WebSocketUpgrade, mut request: Request) -> Response {
    let state = request.extension::<Arc<WebState>>().expect("web state");
    let app = state.control.application().clone();
    let user = CableGuard.user(&mut request).await.unwrap_or_else(|error| {
        tracing::error!(%error, "cable session lookup failed");
        None
    });
    ws.protocols(["actioncable-v1-json"])
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| run(socket, app, hub, user))
}

fn text(v: Value) -> Message {
    Message::Text(Utf8Bytes::from(v.to_string()))
}

/// EnvironmentChannel#authorized?, within `only` (a proxied connection's account).
async fn authorized(app: &laravel::Application, session_id: i64, user_id: i64, only: Option<i64>, env_id: i64) -> bool {
    // The upgrade outlives the request. Use a fresh application scope for
    // each check so a long-lived connection sees session and membership changes.
    app.scope(async || {
        laravel::db::query!(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = {session_id} AND user_id = {user_id})
                  AND EXISTS (SELECT 1 FROM environments e JOIN applications ap ON ap.id = e.application_id
                              JOIN memberships m ON m.account_id = ap.account_id
                              WHERE e.id = {env_id} AND m.user_id = {user_id} AND ({only} IS NULL OR ap.account_id = {only}))"
        )
        .scalar::<bool>()
        .await
    })
    .await
    .is_ok_and(|authorized| authorized == Some(true))
}

async fn run(socket: WebSocket, app: laravel::Application, hub: Inject<Hub>, user: Option<Viewer>) {
    let (mut tx, mut rx) = socket.split();
    let Some(Viewer { session_id, user_id, only }) = user else {
        let _ = tx.send(text(json!({"type": "disconnect", "reason": "unauthorized", "reconnect": false}))).await;
        let _ = tx.close().await;
        return;
    };
    if tx.send(text(json!({"type": "welcome"}))).await.is_err() {
        return;
    }
    let (updates, mut events) = mpsc::channel(1024);
    let mut subs: HashMap<String, Subscription<'_>> = HashMap::new();
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ping.tick() => {
                let now = crate::time::now_micros() / 1_000_000;
                if tx.send(text(json!({"type": "ping", "message": now}))).await.is_err() { return; }
            }
            msg = rx.next() => {
                let Some(Ok(msg)) = msg else { return };
                let Message::Text(t) = msg else {
                    if matches!(msg, Message::Close(_)) { return; }
                    continue;
                };
                let Ok(cmd) = serde_json::from_str::<Value>(t.as_str()) else { continue };
                let identifier = cmd["identifier"].as_str().unwrap_or("").to_string();
                let id: Value = serde_json::from_str(&identifier).unwrap_or(Value::Null);
                match cmd["command"].as_str() {
                    Some("subscribe") => {
                        let env = (id["channel"] == "EnvironmentChannel")
                            .then(|| id["id"].as_i64().or_else(|| id["id"].as_str().and_then(|s| s.parse().ok())))
                            .flatten();
                        let room = identifier.len() <= MAX_IDENTIFIER_BYTES && (subs.len() < MAX_SUBSCRIPTIONS || subs.contains_key(&identifier));
                        let ok = match env.filter(|_| room) {
                            Some(e) => authorized(&app, session_id, user_id, only, e).await,
                            None => false,
                        };
                        let reply = if ok {
                            subs.insert(identifier.clone(), hub.subscribe(env.expect("checked"), &updates));
                            "confirm_subscription"
                        } else {
                            "reject_subscription"
                        };
                        if tx.send(text(json!({"identifier": identifier, "type": reply}))).await.is_err() { return; }
                    }
                    Some("unsubscribe") => { subs.remove(&identifier); }
                    _ => {}
                }
            }
            ev = events.recv() => {
                let Some((key, message)) = ev else { return };
                let Some((identifier, sub)) = subs.iter().find(|(_, sub)| sub.key == key) else { continue };
                let (identifier, env) = (identifier.clone(), sub.env);
                let still = authorized(&app, session_id, user_id, only, env).await;
                let reply = if still {
                    json!({"identifier": identifier, "message": message.as_ref()})
                } else {
                    subs.remove(&identifier);
                    json!({"identifier": identifier, "type": "reject_subscription"})
                };
                if tx.send(text(reply)).await.is_err() { return; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn laravel_broadcasts_private_updates_only_to_subscribed_environments() {
        let control = crate::control::Control::open(std::path::Path::new(":memory:")).unwrap();
        let app = control.application();
        let hub = app.resolve::<Hub>().await;
        let broadcasts = app.scope(async || laravel::broadcast::fake()).await;
        let (a, mut first) = mpsc::channel(8);
        let (b, mut second) = mpsc::channel(8);
        let sub = hub.subscribe(1, &a);
        let _other = hub.subscribe(2, &b);
        assert!(!hub.ingested(app, 3, &[]).await.unwrap(), "no subscribers");
        assert!(hub.ingested(app, 1, &[("request".into(), 3)]).await.unwrap());
        assert!(!hub.ingested(app, 1, &[("request".into(), 1)]).await.unwrap(), "within 2 s");
        assert!(second.try_recv().is_err());
        assert!(hub.ingested(app, 2, &[]).await.unwrap(), "another environment is independent");
        let (key, msg) = first.try_recv().unwrap();
        assert_eq!(key, sub.key);
        assert_eq!(msg["event"], "ingested");
        assert_eq!(msg["counts"]["request"], 3);
        assert!(msg["at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(msg.as_object().unwrap().len(), 3);
        assert!(first.try_recv().is_err());
        assert!(second.try_recv().is_ok());
        broadcasts.assert_broadcasted_times::<Ingested>(2);
        broadcasts.assert_broadcasted_where::<Ingested>(|event| {
            event.channels == ["private-environment_1"] && !event.queued && event.payload["counts"]["request"] == 3 && event.payload.get("env_id").is_none()
        });
        drop(sub);
        assert!(!hub.channels.lock().unwrap().subscribers.contains_key(&1));
        assert!(!hub.channels.lock().unwrap().last.contains_key(&1));
    }
}
