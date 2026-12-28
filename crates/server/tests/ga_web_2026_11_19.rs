//! Regression tests for the 2026-11-19 GA reviews (tenancy, security and
//! hunt), the web side, over the real `web::router` and real HTTP.
//!
//! One server per test, each in its own data dir; Config::load reads
//! process-global env, so the tests take a lock around it.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use railwatch_server::config::Config;
use railwatch_server::control::{self, Control};
use railwatch_server::followups;
use railwatch_server::tenants::Tenants;
use railwatch_server::web::{self, WebState, proxy_auth};
use serde_json::{Value, json};

const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PROXY_SECRET: &[u8] = b"proxy-secret-proxy-secret-proxy-secret-0123";
static ENV: Mutex<()> = Mutex::new(());

struct Server {
    addr: SocketAddr,
    control: Arc<Control>,
    dir: std::path::PathBuf,
    /// Every recipient and message the SMTP server received.
    mail: Inbox,
    _rt: tokio::runtime::Runtime,
}

impl Server {
    /// Waits (briefly: mail is sent in the background) for `n` mails.
    fn mails(&self, n: usize) -> Vec<(String, String)> {
        for _ in 0..200 {
            if self.mail.lock().unwrap().len() >= n {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.mail.lock().unwrap().clone()
    }
}

/// (recipient, message) of every mail sent.
type Inbox = Arc<Mutex<Vec<(String, String)>>>;

/// A minimal SMTP server: records (RCPT TO, DATA) of every mail.
fn smtp_sink(rt: &tokio::runtime::Runtime) -> (u16, Inbox) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mail = Arc::new(Mutex::new(Vec::new()));
    let out = mail.clone();
    rt.spawn(async move {
        loop {
            let Ok((c, _)) = listener.accept().await else { return };
            let out = out.clone();
            tokio::spawn(async move {
                let (r, mut w) = c.into_split();
                let mut lines = BufReader::new(r).lines();
                let _ = w.write_all(b"220 sink\r\n").await;
                let (mut to, mut data, mut body) = (String::new(), false, String::new());
                while let Ok(Some(line)) = lines.next_line().await {
                    if data {
                        if line == "." {
                            data = false;
                            out.lock().unwrap().push((std::mem::take(&mut to), std::mem::take(&mut body)));
                            let _ = w.write_all(b"250 ok\r\n").await;
                        } else {
                            body.push_str(&line);
                            body.push('\n');
                        }
                        continue;
                    }
                    let u = line.to_ascii_uppercase();
                    let reply: &[u8] = if u.starts_with("EHLO") {
                        b"250 sink\r\n"
                    } else if u.starts_with("RCPT TO:") {
                        to = line[8..].trim().trim_matches(['<', '>']).to_string();
                        b"250 ok\r\n"
                    } else if u.starts_with("DATA") {
                        data = true;
                        b"354 go\r\n"
                    } else if u.starts_with("QUIT") {
                        let _ = w.write_all(b"221 bye\r\n").await;
                        return;
                    } else {
                        b"250 ok\r\n"
                    };
                    let _ = w.write_all(reply).await;
                }
            });
        }
    });
    (port, mail)
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `proxy`: with trusted proxy auth on (PROXY_SECRET).
fn start(name: &str, signup: &str, proxy: bool) -> Server {
    let dir = std::env::temp_dir().join(format!("rw-ga1119-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("proxy_secret");
    std::fs::write(&secret_file, PROXY_SECRET).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let (smtp_port, mail) = smtp_sink(&rt);
    let cfg = {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var("RAILWATCH_SMTP_ADDRESS", "127.0.0.1");
            std::env::set_var("RAILWATCH_SMTP_PORT", smtp_port.to_string());
            std::env::set_var("RAILWATCH_SMTP_SECURITY", "none");
            std::env::set_var("RAILWATCH_DATA_DIR", dir.to_str().unwrap());
            std::env::set_var("RAILWATCH_SECRET_KEY_BASE", SECRET);
            std::env::set_var("RAILWATCH_URL", "http://127.0.0.1");
            std::env::set_var("RAILWATCH_SIGNUP", signup);
            std::env::set_var("RAILWATCH_TRUST_PROXY", "0");
            std::env::remove_var("RAILWATCH_TRUSTED_PROXIES");
            std::env::remove_var("RAILWATCH_BASE_PATH");
            if proxy {
                std::env::set_var("RAILWATCH_TRUSTED_PROXY_SECRET_FILE", secret_file.to_str().unwrap());
            } else {
                std::env::remove_var("RAILWATCH_TRUSTED_PROXY_SECRET_FILE");
            }
            std::env::remove_var("RAILWATCH_CONFIG");
        }
        Config::load().expect("config")
    };
    let control = Arc::new(Control::open(&cfg.control_path()).expect("control"));
    let addr = rt.block_on(async {
        let (tx, _rx) = followups::channel();
        let tenants = Tenants::new(cfg.tenants_dir(), Duration::from_secs(300), tx);
        let state = Arc::new(WebState::new(control.clone(), cfg.clone(), tenants).expect("web state"));
        let app = web::router(state.clone()).await.into_make_service_with_connect_info::<SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    });
    Server { addr, control, dir, mail, _rt: rt }
}

#[derive(Debug)]
struct Res {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Res {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn location(&self) -> &str {
        self.header("location").unwrap_or("")
    }

    /// The Inertia page object of an HTML response.
    fn page(&self) -> Value {
        let start = self.body.find("type=\"application/json\">").map(|i| i + 24).expect("an Inertia page");
        let end = self.body[start..].find("</script>").unwrap() + start;
        serde_json::from_str(&self.body[start..end].replace("\\/", "/")).unwrap()
    }
}

/// A cookie jar over raw sockets. `proxy`: the claims a trusted proxy
/// signs on every request this browser sends (email, role).
#[derive(Default)]
struct Browser {
    jar: HashMap<String, String>,
    proxy: Option<(String, String)>,
}

impl Browser {
    fn proxied(email: &str, role: &str) -> Browser {
        Browser { jar: HashMap::new(), proxy: Some((email.into(), role.into())) }
    }

    fn request(&mut self, s: &Server, method: &str, path: &str, form: Option<&str>, extra: &[(&str, &str)]) -> Res {
        let mut c = TcpStream::connect(s.addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let body = form.unwrap_or("");
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n", s.addr, body.len());
        if !self.jar.is_empty() {
            let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            head.push_str(&format!("Cookie: {}\r\n", cookies.join("; ")));
        }
        if form.is_some() {
            head.push_str(&format!("Content-Type: application/x-www-form-urlencoded\r\nOrigin: http://{}\r\n", s.addr));
        }
        if let Some((email, role)) = &self.proxy {
            let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + 60;
            let h = proxy_auth::sign(PROXY_SECRET, &json!({"email": email, "name": "Proxied", "role": role, "exp": exp}));
            head.push_str(&format!("{}: {h}\r\n", proxy_auth::HEADER));
        }
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        c.write_all(format!("{head}\r\n{body}").as_bytes()).unwrap();
        let mut buf = Vec::new();
        let _ = c.read_to_end(&mut buf);
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("a response");
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        let mut headers = vec![];
        for line in head.split("\r\n").skip(1) {
            let Some((k, v)) = line.split_once(':') else { continue };
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("set-cookie") {
                let pair = v.split(';').next().unwrap();
                let (name, value) = pair.split_once('=').unwrap();
                if value.is_empty() || v.contains("Max-Age=0") {
                    self.jar.remove(name);
                } else {
                    self.jar.insert(name.to_string(), value.to_string());
                }
            }
            headers.push((k.to_string(), v));
        }
        Res { status, headers, body: String::from_utf8_lossy(&buf[split + 4..]).to_string() }
    }

    fn get(&mut self, s: &Server, path: &str) -> Res {
        self.request(s, "GET", path, None, &[])
    }

    /// A form request with the page's CSRF token, as Inertia sends it.
    fn send(&mut self, s: &Server, method: &str, path: &str, form: &str) -> Res {
        let token = self.csrf(s);
        self.request(s, method, path, Some(form), &[("X-CSRF-Token", &token)])
    }

    fn post(&mut self, s: &Server, path: &str, form: &str) -> Res {
        self.send(s, "POST", path, form)
    }

    fn csrf(&mut self, s: &Server) -> String {
        let mut r = self.get(s, "/sign_in");
        if r.status == 302 {
            r = self.get(s, "/settings/profile");
        }
        let i = r.body.find("name=\"csrf-token\" content=\"").map(|i| i + 27).expect("csrf meta");
        r.body[i..i + r.body[i..].find('"').unwrap()].to_string()
    }

    fn sign_in(&mut self, s: &Server, email: &str, password: &str) {
        let r = self.post(s, "/sign_in", &format!("email={}&password={}", enc(email), enc(password)));
        assert_eq!((r.status, r.location()), (302, "/dashboard"), "{email} signs in");
    }

    /// Follows a redirect to the page that shows its flash.
    fn flash_after(&mut self, s: &Server, r: &Res) -> Value {
        let mut to = r.location().to_string();
        loop {
            let r = self.get(s, &to);
            match r.status {
                302 => to = r.location().to_string(),
                200 => return r.page()["props"]["flash"].clone(),
                other => panic!("{other} at {to}"),
            }
        }
    }
}

fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn user(s: &Server, name: &str, email: &str, password: &str, verified: bool) -> i64 {
    s.control.tx(|tx| control::insert_user(tx, name, email, password, verified)).unwrap()
}

fn one<T: rusqlite::types::FromSql>(s: &Server, sql: &str, p: impl rusqlite::Params) -> T {
    s.control.with(|x| x.query_row(sql, p, |r| r.get(0))).unwrap()
}

// ---------------------------------------------------------------------------
// Tenancy T3: trusted proxy identities

/// The server as `railwatch setup` leaves it for the sidecar: the host
/// account, bound to the proxy, plus an unrelated company that signed up
/// on its own. Returns (host account, other account, other app, boss's password).
fn proxy_fixture(s: &Server) -> (i64, i64, i64, String) {
    let password = control::base58(16);
    let owner = user(s, "Owner", "owner@host.test", &password, true);
    let host = s.control.tx(|tx| control::create_account(tx, "HostApp", owner)).unwrap();
    s.control.tx(|tx| proxy_auth::bind_account(tx, host)).unwrap();
    s.control.tx(|tx| control::insert_application(tx, host, "Host", "host", "HOST", None, "main")).unwrap();
    let boss = user(s, "Boss", "boss@other.test", &password, true);
    let other = s.control.tx(|tx| control::create_account(tx, "OtherCo", boss)).unwrap();
    let other_app = s.control.tx(|tx| control::insert_application(tx, other, "Other", "other", "OTH", None, "main")).unwrap();
    (host, other, other_app, password)
}

/// A proxy signature for an email that also owns another account acts in
/// the proxy's account only: it cannot switch into, open, manage, delete,
/// or mint a token for the user's other account, and it never acts as an
/// owner of anything.
#[test]
fn a_proxied_identity_stays_in_the_proxys_account_with_the_claimed_role() {
    let s = start("t3-pin", "open", true);
    let (host, other, other_app, _) = proxy_fixture(&s);
    let mut b = Browser::proxied("boss@other.test", "member");

    let dash = b.get(&s, "/dashboard");
    assert_eq!(dash.status, 200, "{}", dash.body);
    let props = &dash.page()["props"];
    assert_eq!(props["account"]["id"], host, "the proxy's account, not the user's own");
    assert_eq!(props["accounts"], json!([{"id": host, "name": "HostApp"}]), "the menu lists the proxy's account only");

    let r = b.post(&s, &format!("/accounts/{other}/switch"), "");
    assert_eq!(r.status, 403, "no switching out of the proxy's account");
    assert_eq!(b.get(&s, &format!("/apps/{other_app}")).status, 404, "the other account's application is not reachable");
    let members = b.get(&s, "/settings/members");
    assert_eq!(members.status, 200);
    let emails: Vec<String> = members.page()["props"]["members"].as_array().unwrap().iter().map(|m| m["email"].as_str().unwrap().to_string()).collect();
    assert!(emails.contains(&"owner@host.test".to_string()), "the host account's members, not OtherCo's: {emails:?}");
    assert_eq!(b.post(&s, "/accounts", "name=Mine").status, 403, "no new account through the proxy");
    let r = b.send(&s, "DELETE", &format!("/accounts/{other}"), "confirmation=OtherCo&password_challenge=x");
    assert_eq!(r.status, 403, "no deleting accounts through the proxy");
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM accounts WHERE id = ?", [other]), 1);

    // Tokens: only for the proxy's account.
    let profile = b.get(&s, "/settings/profile");
    let targets: Vec<String> = profile.page()["props"]["token_targets"].as_array().unwrap().iter().map(|t| t["value"].as_str().unwrap().to_string()).collect();
    assert!(targets.iter().all(|t| t == &format!("account:{host}") || t.starts_with("application:")), "{targets:?}");
    for restriction in ["", &format!("account:{other}"), &format!("application:{other_app}")] {
        b.post(&s, "/settings/profile/generate_mcp_token", &format!("restriction={}", enc(restriction)));
    }
    let tokens: i64 = one(&s, "SELECT count(*) FROM api_tokens WHERE user_id = (SELECT id FROM users WHERE email = 'boss@other.test')", []);
    assert_eq!(tokens, 0, "no unrestricted token and none for the other account");
    b.post(&s, "/settings/profile/generate_mcp_token", &format!("restriction=account%3A{host}"));
    let tokens: Vec<Option<i64>> = s
        .control
        .with(|x| {
            x.prepare("SELECT account_id FROM api_tokens WHERE user_id = (SELECT id FROM users WHERE email = 'boss@other.test')")?
                .query_map([], |r| r.get(0))?
                .collect()
        })
        .unwrap();
    assert_eq!(tokens, vec![Some(host)], "one for the proxy's account is fine");

    // The claimed role, not the user's role elsewhere: a member cannot manage.
    assert_eq!(b.post(&s, "/settings/members", "email=x%40y.test&role=admin").status, 403, "signed as member: no invitations");
    // Signed as admin they manage the host account, never the other one.
    let mut admin = Browser::proxied("boss@other.test", "admin");
    let r = admin.post(&s, "/settings/members", "email=x%40y.test&role=member");
    assert_eq!(r.status, 302);
    let invited_into: i64 = one(&s, "SELECT account_id FROM invitations WHERE email = 'x@y.test'", []);
    assert_eq!(invited_into, host);
}

/// The host account's owner, signed by the proxy as a member, acts as a
/// member: the proxy's claim, not the database's ownership, is what the
/// request carries. Ownership itself does not change.
#[test]
fn a_proxied_owner_signed_as_member_cannot_act_as_owner() {
    let s = start("t3-owner", "open", true);
    let (host, _, _, _) = proxy_fixture(&s);
    let mut b = Browser::proxied("owner@host.test", "member");
    let members = b.get(&s, "/settings/members");
    assert_eq!(members.page()["props"]["ownership"]["can_delete_account"], false, "{}", members.page()["props"]["ownership"]);
    assert_eq!(b.post(&s, "/settings/members", "email=x%40y.test&role=member").status, 403, "acts as a member");
    let r = b.send(&s, "DELETE", &format!("/accounts/{host}"), "confirmation=HostApp&password_challenge=x");
    assert_eq!(r.status, 403);
    let role: String =
        one(&s, "SELECT role FROM memberships WHERE account_id = ? AND user_id = (SELECT id FROM users WHERE email = 'owner@host.test')", [host]);
    assert_eq!(role, "owner", "the proxy never demotes the owner");
}

/// When the proxy's account is deleted, a proxied request is refused; it is
/// never joined to whichever account now has the lowest id.
#[test]
fn a_proxy_whose_account_is_gone_is_refused_instead_of_joining_the_next_account() {
    let s = start("t3-gone", "open", true);
    let (host, other, _, _) = proxy_fixture(&s);
    s.control
        .with(|x| {
            x.execute_batch(&format!(
                "DELETE FROM applications WHERE account_id = {host}; DELETE FROM memberships WHERE account_id = {host}; DELETE FROM accounts WHERE id = {host};"
            ))
        })
        .unwrap();

    let mut b = Browser::proxied("random-host-user@app.test", "admin");
    let r = b.get(&s, "/dashboard");
    assert_eq!(r.status, 403, "refused: {}", r.body);
    let mcp = b.request(&s, "POST", "/mcp", Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#), &[("Content-Type", "application/json")]);
    assert_eq!(mcp.status, 401, "MCP has nobody to be: {}", mcp.body);
    let joined: i64 = one(
        &s,
        "SELECT count(*) FROM memberships WHERE account_id = ? AND user_id IN (SELECT id FROM users WHERE email = 'random-host-user@app.test')",
        [other],
    );
    assert_eq!(joined, 0, "never auto-joined to another account");
}

/// MCP through the proxy is limited to the bound account. Here that is
/// not the lowest account id (an account created before setup bound the
/// proxy, as after an import), so "the first account" never decides.
#[test]
fn proxied_mcp_sees_only_the_bound_account_not_the_first_one() {
    let s = start("t3-mcp", "open", true);
    let password = control::base58(16);
    let boss = user(&s, "Boss", "boss@other.test", &password, true);
    let other = s.control.tx(|tx| control::create_account(tx, "OtherCo", boss)).unwrap();
    s.control.tx(|tx| control::insert_application(tx, other, "Other", "other", "OTH", None, "main")).unwrap();
    let owner = user(&s, "Owner", "owner@host.test", &password, true);
    let host = s.control.tx(|tx| control::create_account(tx, "HostApp", owner)).unwrap();
    s.control.tx(|tx| control::insert_application(tx, host, "Host", "host", "HOST", None, "main")).unwrap();
    s.control.with(|x| x.execute("DELETE FROM trusted_proxy", [])).ok();
    s.control.tx(|tx| proxy_auth::bind_account(tx, host)).unwrap();
    assert!(other < host);

    let mut b = Browser::proxied("boss@other.test", "admin");
    let r = b.request(
        &s,
        "POST",
        "/mcp",
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_applications","arguments":{}}}"#),
        &[("Content-Type", "application/json")],
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("HOST") || r.body.contains("host"), "{}", r.body);
    assert!(!r.body.contains("OTH") && !r.body.contains("OtherCo"), "the user's own account is not the proxy's: {}", r.body);
    let joined: i64 = one(&s, "SELECT count(*) FROM memberships WHERE account_id = ? AND user_id = ?", [host, boss]);
    assert_eq!(joined, 1, "joined the bound account");
}

// ---------------------------------------------------------------------------
// Hunt H2, tenancy I2: what a removed member keeps

/// Acme with Alice (owner) and Adam (admin, signed in as `adam`).
fn acme(s: &Server) -> (i64, i64, i64, String) {
    let password = control::base58(16);
    let alice = user(s, "Alice", "alice@acme.test", &password, true);
    let account = s.control.tx(|tx| control::create_account(tx, "Acme", alice)).unwrap();
    let adam = user(s, "Adam", "adam@acme.test", &password, true);
    s.control.tx(|tx| control::insert_membership(tx, account, adam, "admin")).unwrap();
    (account, alice, adam, password)
}

/// A removed admin's pending invitations go with them, so they cannot come
/// back (as admin) through an invitation they sent to an address they own.
#[test]
fn removing_an_admin_withdraws_the_invitations_they_sent() {
    let s = start("h2-remove", "open", false);
    let (account, _, adam, password) = acme(&s);
    let mut a = Browser::default();
    a.sign_in(&s, "adam@acme.test", &password);
    assert_eq!(a.post(&s, "/settings/members", "email=alt%40evil.test&role=admin").status, 302);
    let mails = s.mails(1);
    let link = mails.iter().find(|(to, _)| to == "alt@evil.test").map(|(_, b)| b.clone()).expect("the invitation mail");
    let token = link.split("/invitations/").nth(1).unwrap().split_whitespace().next().unwrap().trim_end_matches('=').to_string();
    let found = s.control.with(|x| control::find_invitation_by_token(x, &token)).unwrap();
    assert!(found.is_some(), "the token from the mail is the invitation's: {link}");

    let mut alice = Browser::default();
    alice.sign_in(&s, "alice@acme.test", &password);
    let membership: i64 = one(&s, "SELECT id FROM memberships WHERE account_id = ? AND user_id = ?", [account, adam]);
    assert_eq!(alice.send(&s, "DELETE", &format!("/settings/members/{membership}"), "").status, 302);
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM invitations WHERE inviter_id = ?", [adam]), 0, "withdrawn with him");

    // The address he controls signs up with the invitation: no way in.
    let mut alt = Browser::default();
    let r = alt.get(&s, &format!("/invitations/{token}"));
    assert_eq!(r.status, 302, "an unknown invitation: {}", r.body);
    let p = control::base58(16);
    alt.post(&s, "/sign_up", &format!("name=Alt&email=alt%40evil.test&password={p}&password_confirmation={p}&terms=1&invitation_token={token}"));
    let joined: i64 =
        one(&s, "SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.email = 'alt@evil.test' AND m.account_id = ?", [account]);
    assert_eq!(joined, 0, "not back in Acme");
}

/// Making an admin a member also withdraws the invitations they sent.
#[test]
fn demoting_an_admin_withdraws_the_invitations_they_sent() {
    let s = start("h2-demote", "open", false);
    let (account, alice, adam, password) = acme(&s);
    s.control.tx(|tx| control::create_invitation(tx, account, adam, "alt@evil.test", "admin")).unwrap();
    s.control.tx(|tx| control::create_invitation(tx, account, alice, "keep@acme.test", "member")).unwrap();
    let mut b = Browser::default();
    b.sign_in(&s, "alice@acme.test", &password);
    let membership: i64 = one(&s, "SELECT id FROM memberships WHERE account_id = ? AND user_id = ?", [account, adam]);
    assert_eq!(b.send(&s, "PATCH", &format!("/settings/members/{membership}"), "role=member").status, 302);
    let left: Vec<String> = s.control.with(|x| x.prepare("SELECT email FROM invitations")?.query_map([], |r| r.get(0))?.collect()).unwrap();
    assert_eq!(left, ["keep@acme.test"], "only the demoted admin's are withdrawn");
}

/// A removed member's tokens restricted to that account (or one of its
/// applications) are revoked; their other tokens are untouched.
#[test]
fn removing_a_member_revokes_their_tokens_for_that_account() {
    let s = start("i2-tokens", "open", false);
    let (account, _, adam, password) = acme(&s);
    let app = s.control.tx(|tx| control::insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
    let own = s.control.tx(|tx| control::create_account(tx, "AdamCo", adam)).unwrap();
    let scopes: Vec<String> = ["api", "read"].map(String::from).to_vec();
    let issue = |acc: Option<i64>, ap: Option<i64>| s.control.tx(|tx| control::issue_api_token(tx, adam, "t", &scopes, acc, ap, None)).unwrap().0;
    let (for_account, for_app, for_own, everywhere) = (issue(Some(account), None), issue(None, Some(app)), issue(Some(own), None), issue(None, None));

    let mut b = Browser::default();
    b.sign_in(&s, "alice@acme.test", &password);
    let membership: i64 = one(&s, "SELECT id FROM memberships WHERE account_id = ? AND user_id = ?", [account, adam]);
    assert_eq!(b.send(&s, "DELETE", &format!("/settings/members/{membership}"), "").status, 302);
    let revoked = |id: i64| one::<bool>(&s, "SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id = ?", [id]);
    assert_eq!((revoked(for_account), revoked(for_app)), (true, true), "Acme's tokens are revoked");
    assert_eq!((revoked(for_own), revoked(everywhere)), (false, false), "his own account's and his unrestricted token stay");
}

// ---------------------------------------------------------------------------
// Hunt H3: an invitation needs the invited mailbox

/// Setting your email to the invited address (allowed with your own
/// password, unverified) does not let you accept the invitation.
#[test]
fn an_unverified_email_change_cannot_claim_an_invitation() {
    let s = start("h3", "open", false);
    let (account, alice, _, _) = acme(&s);
    let inv = s.control.tx(|tx| control::create_invitation(tx, account, alice, "newhire@corp.test", "admin")).unwrap();
    let eve_password = control::base58(16);
    user(&s, "Eve", "eve@evil.test", &eve_password, true);
    let mut eve = Browser::default();
    eve.sign_in(&s, "eve@evil.test", &eve_password);
    let r = eve.send(&s, "PATCH", "/settings/email", &format!("email=newhire%40corp.test&password_challenge={eve_password}"));
    assert_eq!(r.status, 302);
    let r = eve.get(&s, &format!("/invitations/{}", inv.token));
    assert_eq!(r.status, 302);
    let joined: i64 =
        one(&s, "SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.email = 'newhire@corp.test' AND m.account_id = ?", [account]);
    assert_eq!(joined, 0, "Eve is not in Acme");
    assert_eq!(one::<Option<String>>(&s, "SELECT accepted_at FROM invitations WHERE id = ?", [inv.id]), None, "the invitation is still the real hire's");
}

// ---------------------------------------------------------------------------
// Security PLAUSIBLE 3: email change

/// Changing the email tells the old address and signs out the user's other
/// sessions (a stolen one included); the session that made the change stays.
#[test]
fn an_email_change_notifies_the_old_address_and_ends_other_sessions() {
    let s = start("email-change", "open", false);
    let password = control::base58(16);
    user(&s, "Ada", "ada@example.com", &password, true);
    let mut stolen = Browser::default();
    stolen.sign_in(&s, "ada@example.com", &password);
    let mut b = Browser::default();
    b.sign_in(&s, "ada@example.com", &password);
    let r = b.send(&s, "PATCH", "/settings/email", &format!("email=ada2%40example.com&password_challenge={password}"));
    assert_eq!(r.status, 302);
    let mails = s.mails(2);
    let old = mails.iter().find(|(to, _)| to == "ada@example.com").expect("the old address is told");
    assert!(old.1.contains("ada2@example.com"), "{}", old.1);
    assert!(mails.iter().any(|(to, _)| to == "ada2@example.com"), "the new address gets its verification link");
    assert_eq!(stolen.get(&s, "/dashboard").location(), "/sign_in", "the other session is signed out");
    assert_ne!(b.get(&s, "/settings/email").status, 302, "the changing session stays");
}

// ---------------------------------------------------------------------------
// Hunt H4: /cable limits

/// A WebSocket client over a raw socket: masked text frames out, server
/// frames in. Enough of RFC 6455 for /cable.
struct Ws(TcpStream);

impl Ws {
    fn open(s: &Server, cookies: &HashMap<String, String>) -> Ws {
        Self::open_with(s, cookies, "")
    }

    fn open_with(s: &Server, cookies: &HashMap<String, String>, extra: &str) -> Ws {
        let mut c = TcpStream::connect(s.addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let cookie: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let req = format!(
            "GET /cable HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: actioncable-v1-json\r\nCookie: {}\r\n{extra}\r\n",
            s.addr,
            cookie.join("; ")
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
        Ws(c)
    }

    fn send(&mut self, text: &str) -> std::io::Result<()> {
        let p = text.as_bytes();
        let mut f = vec![0x81];
        match p.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n if n < 65536 => {
                f.push(0x80 | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(0x80 | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mask = [1u8, 2, 3, 4];
        f.extend_from_slice(&mask);
        f.extend(p.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.0.write_all(&f)
    }

    /// The next text message that is not a ping; None once the server
    /// closed (a close frame, or the connection ended). A read that times
    /// out is a failure, never taken for a close.
    fn recv(&mut self) -> Option<Value> {
        loop {
            let mut h = [0u8; 2];
            self.read(&mut h)?;
            let mut len = (h[1] & 0x7f) as usize;
            if len == 126 {
                let mut l = [0u8; 2];
                self.read(&mut l)?;
                len = u16::from_be_bytes(l) as usize;
            } else if len == 127 {
                let mut l = [0u8; 8];
                self.read(&mut l)?;
                len = u64::from_be_bytes(l) as usize;
            }
            let mut p = vec![0u8; len];
            self.read(&mut p)?;
            match h[0] & 0x0f {
                0x8 => return None,
                0x1 => {
                    let v: Value = serde_json::from_slice(&p).expect("a JSON message");
                    if v["type"] != "ping" {
                        return Some(v);
                    }
                }
                _ => {}
            }
        }
    }

    /// Some(()) with `buf` filled; None when the server ended the connection.
    fn read(&mut self, buf: &mut [u8]) -> Option<()> {
        use std::io::ErrorKind::*;
        match self.0.read_exact(buf) {
            Ok(()) => Some(()),
            Err(e) if matches!(e.kind(), UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe) => None,
            Err(e) => panic!("reading the socket: {e} (a timeout is not a close)"),
        }
    }
}

#[test]
fn cable_keeps_a_proxied_member_in_the_bound_account() {
    let s = start("cable-proxy", "open", true);
    let (host, _, other_app, _) = proxy_fixture(&s);
    let host_app = one(&s, "SELECT id FROM applications WHERE account_id = ?", [host]);
    let (bound, _) = s.control.tx(|tx| control::create_environment(tx, host_app, "production")).unwrap();
    let (other, _) = s.control.tx(|tx| control::create_environment(tx, other_app, "production")).unwrap();
    let exp = railwatch_server::time::now_micros() / 1_000_000 + 60;
    let signature = proxy_auth::sign(PROXY_SECRET, &json!({"email":"boss@other.test","name":"Boss","role":"member","exp":exp}));
    let headers = format!("{}: {signature}\r\n", proxy_auth::HEADER);
    let mut ws = Ws::open_with(&s, &HashMap::new(), &headers);
    assert_eq!(ws.recv().unwrap()["type"], "welcome");
    for (env, expected) in [(bound, "confirm_subscription"), (other, "reject_subscription")] {
        let identifier = json!({"channel": "EnvironmentChannel", "id": env}).to_string();
        ws.send(&json!({"command": "subscribe", "identifier": identifier}).to_string()).unwrap();
        assert_eq!(ws.recv().unwrap()["type"], expected);
    }
}

/// Send committed batches through the Laravel listener and check the
/// actual wire messages, including reauthorization after session removal.
#[test]
fn cable_delivers_committed_counts_and_rechecks_access_before_transmitting() {
    let s = start("cable-ingested", "open", false);
    let (account, alice, _, password) = acme(&s);
    let app = s.control.tx(|tx| control::insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
    let mut browser = Browser::default();
    browser.sign_in(&s, "alice@acme.test", &password);
    let mut ws = Ws::open(&s, &browser.jar);
    assert_eq!(ws.recv().unwrap()["type"], "welcome");

    let mut subscribe = |name: &str| {
        let (env, _) = s.control.tx(|tx| control::create_environment(tx, app, name)).unwrap();
        let identifier = json!({"channel": "EnvironmentChannel", "id": env}).to_string();
        ws.send(&json!({"command": "subscribe", "identifier": identifier}).to_string()).unwrap();
        assert_eq!(ws.recv().unwrap()["type"], "confirm_subscription");
        (env, identifier)
    };
    let (env, first) = subscribe("production");
    let (other, second) = subscribe("staging");
    let commit = |env_id| {
        let (tx, rx) = followups::channel();
        tx.send(followups::Followup {
            env_id,
            slug: s.control.find(env_id).unwrap().unwrap().slug,
            accepted: 3,
            committed_at_micros: railwatch_server::time::now_micros(),
            rollup_buckets: vec![],
            session_buckets: vec![],
            exception_ids: vec![],
            counts: vec![("request".into(), 3)],
            receipted: false,
            rolled_ids: vec![],
            servers: vec![],
            security_events: false,
        });
        drop(tx);
        s._rt.block_on(followups::run_with(s.control.clone(), rx, true, None));
    };

    commit(env);
    let update = ws.recv().unwrap();
    assert_eq!(update["identifier"], first);
    assert_eq!(update["message"]["event"], "ingested");
    assert_eq!(update["message"]["counts"], json!({"request":3}));
    assert!(update["message"]["at"].as_str().unwrap().ends_with('Z'));
    s.control.with(|c| c.execute("DELETE FROM sessions WHERE user_id = ?", [alice])).unwrap();
    commit(other);
    assert_eq!(ws.recv().unwrap(), json!({"type":"reject_subscription","identifier": second}));
}

/// One socket cannot pile up subscriptions: an identifier is at most 256
/// bytes, a connection holds at most 16, and a message over 4 KiB closes it.
#[test]
fn cable_subscriptions_per_connection_are_bounded() {
    let s = start("h4-cable", "open", false);
    let (account, _, _, password) = acme(&s);
    let app = s.control.tx(|tx| control::insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
    let (env, _) = s.control.tx(|tx| control::create_environment(tx, app, "production")).unwrap();
    let mut b = Browser::default();
    b.sign_in(&s, "alice@acme.test", &password);
    let mut ws = Ws::open(&s, &b.jar);
    assert_eq!(ws.recv().unwrap()["type"], "welcome");
    let subscribe = |pad: &str| {
        let identifier = json!({"channel": "EnvironmentChannel", "id": env, "pad": pad}).to_string();
        json!({"command": "subscribe", "identifier": identifier}).to_string()
    };
    let mut confirmed = 0;
    for i in 0..20 {
        ws.send(&subscribe(&i.to_string())).unwrap();
        if ws.recv().unwrap()["type"] == "confirm_subscription" {
            confirmed += 1;
        }
    }
    assert_eq!(confirmed, 16, "at most 16 subscriptions per connection");
    let mut ws = Ws::open(&s, &b.jar);
    assert_eq!(ws.recv().unwrap()["type"], "welcome");
    ws.send(&subscribe(&"x".repeat(300))).unwrap();
    assert_eq!(ws.recv().unwrap()["type"], "reject_subscription", "a long identifier is not kept");
    ws.send(&subscribe("ok")).unwrap();
    assert_eq!(ws.recv().unwrap()["type"], "confirm_subscription", "the connection still works");
    let _ = ws.send(&subscribe(&"x".repeat(100_000)));
    // recv panics on a timeout (10 s, Ws::open), so None is a real close.
    assert_eq!(ws.recv(), None, "a 100 KB message closes the connection");
}

// ---------------------------------------------------------------------------
// Security 4: uptime monitor URLs

/// A health-check URL often carries a credential. Members, and tokens of
/// members, see only its host on the page, through MCP and the API, and in
/// the uptime alerts' payload; admins see it whole.
#[test]
fn members_see_only_the_host_of_an_uptime_monitor_url() {
    use railwatch_server::uptime::{self, MonitorInput};
    let s = start("sec4-uptime", "open", false);
    let (account, _, adam, password) = acme(&s);
    let mallory = user(&s, "Mallory", "mallory@acme.test", &password, true);
    s.control.tx(|tx| control::insert_membership(tx, account, mallory, "member")).unwrap();
    let app = s.control.tx(|tx| control::insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
    let (env, _) = s.control.tx(|tx| control::create_environment(tx, app, "production")).unwrap();
    let url = "https://example.com/health?token=MONITORSECRET";
    let monitor = s.control.with(|x| uptime::insert(x, env, &MonitorInput { name: "Health".into(), url: url.into(), ..Default::default() })).unwrap().unwrap();
    // A failed check whose error, incident and alert repeat the URL, as they did.
    let error = format!("error sending request for url ({url})");
    s.control.with(|x| x.execute("UPDATE uptime_monitors SET last_error = ? WHERE id = ?", rusqlite::params![error, monitor])).unwrap();
    s.control
        .with(|x| {
            x.execute("INSERT INTO uptime_incidents (monitor_id, started_at, cause, detail) VALUES (?, 1, 'connect', ?)", rusqlite::params![monitor, error])
        })
        .unwrap();
    let integration = s
        .control
        .tx(|tx| {
            Ok(railwatch_server::alerts::integration::insert(
                tx,
                &railwatch_server::alerts::integration::SettingsCipher::new(SECRET.as_bytes()),
                account,
                "email",
                "Ops",
                &serde_json::from_value(json!({"to": "ops@acme.test"})).unwrap(),
            )?)
        })
        .unwrap();
    s.control
        .with(|x| {
            x.execute(
                "INSERT INTO alerts (event, integration_id, payload, status, created_at, updated_at) VALUES ('monitor_down', ?, ?, 'sent', '2026-11-19 00:00:00', 'x')",
                rusqlite::params![integration, json!({"monitor": "Health", "url": url, "environment_id": env, "message": format!("Health (production) is down. {url}")}).to_string()],
            )
        })
        .unwrap();
    let scopes: Vec<String> = ["api", "mcp", "read"].map(String::from).to_vec();
    let (_, member_token) = s.control.tx(|tx| control::issue_api_token(tx, mallory, "t", &scopes, None, None, None)).unwrap();
    let (_, admin_token) = s.control.tx(|tx| control::issue_api_token(tx, adam, "t", &scopes, None, None, None)).unwrap();

    let page = |email: &str, path: &str| {
        let mut b = Browser::default();
        b.sign_in(&s, email, &password);
        let r = b.get(&s, path);
        assert_eq!(r.status, 200, "{path}");
        r.page()["props"].to_string()
    };
    let api = |token: &str| {
        let mut b = Browser::default();
        let r = b.request(&s, "GET", &format!("/api/v1/applications/{app}/environments/{env}/uptime"), None, &[("Authorization", &format!("Bearer {token}"))]);
        assert_eq!(r.status, 200, "{}", r.body);
        r.body
    };
    let mcp = |token: &str| {
        let mut b = Browser::default();
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "uptime", "arguments": {"application": "shop", "environment": "production"}}}).to_string();
        let r = b.request(&s, "POST", "/mcp", Some(&body), &[("Content-Type", "application/json"), ("Authorization", &format!("Bearer {token}"))]);
        assert_eq!(r.status, 200, "{}", r.body);
        r.body
    };
    let uptime_page = format!("/apps/{app}/envs/{env}/uptime");
    for (what, seen) in [
        ("page", page("mallory@acme.test", &uptime_page)),
        ("alerts page", page("mallory@acme.test", "/alerts")),
        ("env alerts page", page("mallory@acme.test", &format!("/apps/{app}/envs/{env}/alerts"))),
        ("REST", api(&member_token)),
        ("MCP", mcp(&member_token)),
    ] {
        assert!(!seen.contains("MONITORSECRET"), "a member sees the monitor's secret on the {what}: {seen}");
        assert!(seen.contains("example.com"), "and still sees which host it checks on the {what}");
    }
    assert!(page("adam@acme.test", &uptime_page).contains("MONITORSECRET"), "an admin sees the URL whole");
    assert!(api(&admin_token).contains("MONITORSECRET") && mcp(&admin_token).contains("MONITORSECRET"), "so does an admin's token");
}

// ---------------------------------------------------------------------------
// Security 8: invitations as a mail relay

/// Invitations and resends together: 20 an hour per inviting user, and 20
/// an hour per account whoever sends them.
#[test]
fn invitation_emails_are_rate_limited_per_user_and_per_account() {
    let s = start("sec8-limit", "open", false);
    let (_, _, _, password) = acme(&s);
    let mut alice = Browser::default();
    alice.sign_in(&s, "alice@acme.test", &password);
    let invite = |b: &mut Browser, i: usize| {
        let r = b.post(&s, "/settings/members", &format!("email=v{i}%40victim.test&role=member"));
        b.flash_after(&s, &r)["alert"].as_str().unwrap_or("").to_string()
    };
    let limited = "Too many invitations sent. Try again later.";
    for i in 0..19 {
        assert_ne!(invite(&mut alice, i), limited, "invitation {i}");
    }
    let last: i64 = one(&s, "SELECT max(id) FROM invitations", []);
    let resent = alice.post(&s, &format!("/settings/invitations/{last}/resend"), "");
    assert_ne!(alice.flash_after(&s, &resent)["alert"], limited, "a resend counts too");
    assert_eq!(invite(&mut alice, 99), limited, "the 21st email in an hour");
    assert_eq!(alice.post(&s, &format!("/settings/invitations/{last}/resend"), "").status, 302);
    let mut adam = Browser::default();
    adam.sign_in(&s, "adam@acme.test", &password);
    assert_eq!(invite(&mut adam, 100), limited, "another admin of the same account is limited too");
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM invitations", []), 19);
    assert!(s.mails(20).len() <= 20, "at most 20 mails went out");
}

#[test]
fn only_an_updated_pending_invitation_can_be_resent() {
    let s = start("resend-withdrawn", "open", false);
    let (_, _, _, password) = acme(&s);
    let mut alice = Browser::default();
    alice.sign_in(&s, "alice@acme.test", &password);
    assert_eq!(alice.post(&s, "/settings/members", "email=guest%40example.test&role=member").status, 302);
    let id: i64 = one(&s, "SELECT max(id) FROM invitations", []);
    let path = format!("/settings/invitations/{id}");
    let digest = || one::<String>(&s, "SELECT token_digest FROM invitations WHERE id = ?", [id]);
    let before = digest();
    assert_eq!(alice.post(&s, &format!("{path}/resend"), "").status, 302);
    assert_ne!(digest(), before);
    assert_eq!(s.mails(2).len(), 2);
    assert_eq!(alice.send(&s, "DELETE", &path, "").status, 302);
    assert_eq!(alice.post(&s, &format!("{path}/resend"), "").status, 404);
    assert_eq!(s.mail.lock().unwrap().len(), 2);
}

/// A user's or account's name goes into invitation subjects and bodies:
/// it is at most 100 characters with no control characters, on every path
/// that sets it.
#[test]
fn user_and_account_names_are_short_and_have_no_control_characters() {
    let s = start("sec8-names", "open", false);
    let (_, _, _, password) = acme(&s);
    let long = "Your bank: URGENT verify at https://evil.test/login ".repeat(3);
    for bad in [long.as_str(), "Ops\r\nBcc: x@evil.test", "tab\there"] {
        let mut b = Browser::default();
        let p = control::base58(16);
        let r = b.post(&s, "/sign_up", &format!("name={}&email=new%40x.test&password={p}&password_confirmation={p}&terms=1", enc(bad)));
        assert_ne!(r.location(), "/dashboard", "sign-up with name {bad:?}");
        let mut alice = Browser::default();
        alice.sign_in(&s, "alice@acme.test", &password);
        alice.send(&s, "PATCH", "/settings/profile", &format!("name={}", enc(bad)));
        alice.post(&s, "/accounts", &format!("name={}", enc(bad)));
    }
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM users WHERE email = 'new@x.test'", []), 0);
    assert_eq!(one::<String>(&s, "SELECT name FROM users WHERE email = 'alice@acme.test'", []), "Alice", "the profile kept its name");
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM accounts", []), 1, "no account with such a name");
    let mut alice = Browser::default();
    alice.sign_in(&s, "alice@acme.test", &password);
    alice.send(&s, "PATCH", "/settings/profile", &format!("name={}", enc(&"é".repeat(100))));
    assert_eq!(one::<String>(&s, "SELECT name FROM users WHERE email = 'alice@acme.test'", []), "é".repeat(100), "100 characters is fine");
}

// ---------------------------------------------------------------------------
// PR #106 review

/// The email change and the sign-out of other sessions are one
/// transaction: if signing out fails, the email is not changed either.
#[test]
fn an_email_change_that_cannot_sign_out_other_sessions_changes_nothing() {
    let s = start("email-tx", "open", false);
    let password = control::base58(16);
    user(&s, "Ada", "ada@example.com", &password, true);
    let mut other = Browser::default();
    other.sign_in(&s, "ada@example.com", &password);
    let mut b = Browser::default();
    b.sign_in(&s, "ada@example.com", &password);
    s.control.with(|x| x.execute_batch("CREATE TRIGGER no_sign_out BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'refused'); END")).unwrap();
    let r = b.send(&s, "PATCH", "/settings/email", &format!("email=ada2%40example.com&password_challenge={password}"));
    assert_eq!(r.status, 500);
    assert_eq!(one::<String>(&s, "SELECT email FROM users", []), "ada@example.com", "rolled back with the failed sign-out");
}

/// A token made through the trusted proxy acts with no more than the
/// signed role: the host's owner, signed as a member, gets a token that
/// sees uptime monitor URLs as a member does (host only).
#[test]
fn a_token_made_through_the_proxy_keeps_the_signed_role() {
    use railwatch_server::uptime::{self, MonitorInput};
    let s = start("pr106-ceiling", "open", true);
    let (host, _, _, _) = proxy_fixture(&s);
    let app: i64 = one(&s, "SELECT id FROM applications WHERE account_id = ?", [host]);
    let (env, _) = s.control.tx(|tx| control::create_environment(tx, app, "production")).unwrap();
    s.control
        .with(|x| {
            uptime::insert(x, env, &MonitorInput { name: "Health".into(), url: "https://example.com/up?token=MONITORSECRET".into(), ..Default::default() })
        })
        .unwrap()
        .unwrap();
    let mut owner = Browser::proxied("owner@host.test", "member");
    let r =
        owner.post(&s, "/settings/profile/generate_mcp_token", &format!("restriction=account%3A{host}&scopes_present=1&scopes%5B%5D=api&scopes%5B%5D=read"));
    assert_eq!(r.location(), "/settings/profile");
    let page = owner.get(&s, "/settings/profile").page();
    let raw = page["props"]["mcp_token"].as_str().unwrap_or_else(|| panic!("the new token is shown once: {}", page["props"]["flash"])).to_string();
    let mut b = Browser::default();
    let body =
        b.request(&s, "GET", &format!("/api/v1/applications/{app}/environments/{env}/uptime"), None, &[("Authorization", &format!("Bearer {raw}"))]).body;
    assert!(body.contains("example.com") && !body.contains("MONITORSECRET"), "an owner's token made as a member acts as a member: {body}");
    let ceiling: Option<String> = one(&s, "SELECT role_ceiling FROM api_tokens", []);
    assert_eq!(ceiling.as_deref(), Some("member"));
}

/// A monitor_down alert keeps the probe error in `detail` too, and an
/// incident keeps the error it opened with: a member sees neither URL, the
/// current one or one the monitor had before its URL was changed.
#[test]
fn old_and_current_monitor_urls_stay_out_of_alert_and_incident_details() {
    use railwatch_server::uptime::{self, MonitorInput};
    let s = start("pr106-detail", "open", false);
    let (account, _, _, password) = acme(&s);
    let mallory = user(&s, "Mallory", "mallory@acme.test", &password, true);
    s.control.tx(|tx| control::insert_membership(tx, account, mallory, "member")).unwrap();
    let app = s.control.tx(|tx| control::insert_application(tx, account, "Shop", "shop", "SHOP", None, "main")).unwrap();
    let (env, _) = s.control.tx(|tx| control::create_environment(tx, app, "production")).unwrap();
    let old = "https://example.com/health?token=OLDSECRET";
    let cur = "https://example.com/health?token=NEWSECRET";
    let m = MonitorInput { name: "Health".into(), url: old.into(), ..Default::default() };
    let monitor = s.control.with(|x| uptime::insert(x, env, &m)).unwrap().unwrap();
    let integration = s
        .control
        .tx(|tx| {
            Ok(railwatch_server::alerts::integration::insert(
                tx,
                &railwatch_server::alerts::integration::SettingsCipher::new(SECRET.as_bytes()),
                account,
                "email",
                "Ops",
                &serde_json::from_value(json!({"to": "ops@acme.test"})).unwrap(),
            )?)
        })
        .unwrap();
    let error = |u: &str| format!("error sending request for url ({u})");
    let alert = |u: &str| {
        let payload = json!({"monitor": "Health", "monitor_id": monitor, "url": u, "environment_id": env, "detail": error(u), "message": format!("Health is down: {}", error(u))});
        s.control
            .with(|x| {
                x.execute(
                    "INSERT INTO alerts (event, integration_id, payload, status, created_at, updated_at) VALUES ('monitor_down', ?, ?, 'sent', '2026-11-19 00:00:00', 'x')",
                    rusqlite::params![integration, payload.to_string()],
                )
            })
            .unwrap();
    };
    alert(old);
    s.control
        .with(|x| {
            x.execute(
                "INSERT INTO uptime_incidents (monitor_id, started_at, ended_at, cause, detail) VALUES (?, 1, 2, 'connect', ?)",
                rusqlite::params![monitor, error(old)],
            )
        })
        .unwrap();
    // The URL changes, as the edit form does it.
    s.control.with(|x| uptime::update(x, monitor, &MonitorInput { url: cur.into(), ..m.clone() }, 3)).unwrap();
    alert(cur);
    s.control
        .with(|x| {
            x.execute(
                "INSERT INTO uptime_incidents (monitor_id, started_at, cause, detail) VALUES (?, 4, 'connect', ?)",
                rusqlite::params![monitor, error(cur)],
            )
        })
        .unwrap();

    let mut b = Browser::default();
    b.sign_in(&s, "mallory@acme.test", &password);
    for path in ["/alerts".to_string(), format!("/apps/{app}/envs/{env}/uptime")] {
        let seen = b.get(&s, &path).page()["props"].to_string();
        assert!(!seen.contains("OLDSECRET") && !seen.contains("NEWSECRET"), "{path}: {seen}");
        assert!(seen.contains("example.com"), "{path}");
    }
}

// ---------------------------------------------------------------------------
// PR #106 review, second pass

/// An email integration saved before its recipient was checked ("Ops
/// <ops@x>") can still be disabled or renamed without retyping it; setting
/// a new recipient or turning it back on is what must pass the check.
#[test]
fn an_integration_with_a_recipient_from_before_the_check_can_still_be_disabled() {
    let s = start("pr106-legacy-to", "open", false);
    let (account, _, _, password) = acme(&s);
    let cipher = railwatch_server::alerts::integration::SettingsCipher::new(SECRET.as_bytes());
    let id = s
        .control
        .tx(|tx| {
            Ok(railwatch_server::alerts::integration::insert(
                tx,
                &cipher,
                account,
                "email",
                "Ops",
                &serde_json::from_value(json!({"to": "ops@acme.test"})).unwrap(),
            )?)
        })
        .unwrap();
    s.control.with(|x| x.execute("UPDATE integrations SET settings = json_set(settings, '$.to', 'Ops <ops@acme.test>') WHERE id = ?", [id])).unwrap();
    let mut b = Browser::default();
    b.sign_in(&s, "alice@acme.test", &password);
    let enabled = || one::<bool>(&s, "SELECT enabled FROM integrations WHERE id = ?", [id]);
    let r = b.send(&s, "PATCH", &format!("/settings/integrations/{id}"), "enabled=false&name=Old+ops");
    assert_eq!(b.flash_after(&s, &r)["notice"], "Integration updated");
    assert!(!enabled(), "disabled without retyping the recipient");
    let r = b.send(&s, "PATCH", &format!("/settings/integrations/{id}"), "enabled=true");
    assert_ne!(b.flash_after(&s, &r)["notice"], "Integration updated");
    assert!(!enabled(), "but not turned back on with it");
    let r = b.send(&s, "PATCH", &format!("/settings/integrations/{id}"), "settings%5Bto%5D=Ops+%3Cops%40acme.test%3E");
    assert_ne!(b.flash_after(&s, &r)["notice"], "Integration updated", "nor set to such a value");
    let r = b.send(&s, "PATCH", &format!("/settings/integrations/{id}"), "enabled=true&settings%5Bto%5D=ops%40acme.test");
    assert_eq!(b.flash_after(&s, &r)["notice"], "Integration updated");
    assert!(enabled());
}

/// The audit trail names the person and request behind a change made in the
/// dashboard, on the paths that write through different helpers.
#[test]
fn the_audit_trail_names_who_changed_access_and_from_which_page() {
    let s = start("audit-trail", "open", false);
    let (_, _, _, password) = acme(&s);
    let mut b = Browser::default();
    b.sign_in(&s, "alice@acme.test", &password);
    let last = |action: &str| -> (Option<String>, Option<String>, Option<String>, bool) {
        s.control
            .with(|x| {
                x.query_row(
                    "SELECT source, actor_email, request, ip_address IS NOT NULL FROM audit_events WHERE action = ? ORDER BY id DESC LIMIT 1",
                    [action],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
            })
            .unwrap()
    };
    let by = |email: Option<&str>, request: &str| (Some("railwatch".to_string()), email.map(String::from), Some(request.to_string()), true);
    assert_eq!(last("session.created"), by(None, "POST /sign_in"), "nobody is signed in yet; the event's label is who signed in");
    let alice = Some("alice@acme.test");
    b.post(&s, "/settings/profile/generate_mcp_token", "restriction=&name=mine");
    assert_eq!(last("api_token.created"), by(alice, "POST /settings/profile/generate_mcp_token"));
    let token: i64 = one(&s, "SELECT max(id) FROM api_tokens", []);
    b.send(&s, "DELETE", "/settings/profile/revoke_mcp_token", &format!("token_id={token}"));
    assert_eq!(last("api_token.revoked"), by(alice, "DELETE /settings/profile/revoke_mcp_token"));
    b.post(&s, "/settings/integrations", "kind=email&name=Ops&settings%5Bto%5D=ops%40acme.test");
    assert_eq!(last("integration.created"), by(alice, "POST /settings/integrations"));
    let session: i64 = one(&s, "SELECT max(id) FROM sessions", []);
    b.send(&s, "DELETE", &format!("/sessions/{session}"), "");
    assert_eq!(last("session.deleted"), by(alice, &format!("DELETE /sessions/{session}")));
    assert_eq!(one::<i64>(&s, "SELECT count(*) FROM audit_events WHERE source IS NULL", []), 0, "nothing the server did looks like an outside write");
}

/// Resolving a proxied request creates the user before any handler runs; the
/// trail still says who came, from where. An invitation link's token is a
/// credential and is not kept.
#[test]
fn the_audit_trail_covers_proxied_users_and_hides_invitation_tokens() {
    let s = start("audit-proxy", "open", true);
    let (host, _, _, password) = proxy_fixture(&s);
    let mut b = Browser::proxied("New.Person@app.test", "member");
    assert_eq!(b.get(&s, "/dashboard").status, 200);
    for action in ["user.created", "member.created", "session.created"] {
        let row = s
            .control
            .with(|x| {
                x.query_row(
                    "SELECT source, actor_email, request, ip_address IS NOT NULL FROM audit_events WHERE action = ? ORDER BY id DESC LIMIT 1",
                    [action],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?, r.get::<_, bool>(3)?)),
                )
            })
            .unwrap();
        assert_eq!(row, ("railwatch".into(), Some("new.person@app.test".into()), "GET /dashboard".into(), true), "{action}");
    }

    let owner: i64 = one(&s, "SELECT id FROM users WHERE email = 'owner@host.test'", []);
    user(&s, "Guest", "guest@else.test", &password, true);
    let inv = s.control.tx(|tx| control::create_invitation(tx, host, owner, "guest@else.test", "member")).unwrap();
    let mut guest = Browser::default();
    guest.sign_in(&s, "guest@else.test", &password);
    guest.get(&s, &format!("/invitations/{}", inv.token));
    let request: String = one(&s, "SELECT request FROM audit_events WHERE action = 'invitation.accepted'", []);
    assert_eq!(request, "GET /invitations/[hidden]");
}

/// Through the trusted proxy a user may revoke or replace only tokens of
/// the proxy's account (or an app in it), not one they made for another
/// account; signed in natively they still manage all their tokens.
#[test]
fn a_proxied_request_cannot_revoke_or_replace_the_users_tokens_for_other_accounts() {
    let s = start("pr106-revoke", "open", true);
    let (host, other, _, password) = proxy_fixture(&s);
    let boss: i64 = one(&s, "SELECT id FROM users WHERE email = 'boss@other.test'", []);
    let scopes: Vec<String> = ["api", "read"].map(String::from).to_vec();
    let issue = |acc: i64| s.control.tx(|tx| control::issue_api_token(tx, boss, "t", &scopes, Some(acc), None, None)).unwrap().0;
    let (theirs, ours) = (issue(other), issue(host));
    let revoked = |id: i64| one::<bool>(&s, "SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id = ?", [id]);
    let mut b = Browser::proxied("boss@other.test", "admin");
    // Nor does the profile page show anything of OtherCo: not its tokens, not
    // its name as an account blocking deletion.
    let profile = b.get(&s, "/settings/profile");
    assert_eq!(profile.status, 200, "{}", profile.body);
    let props = &profile.page()["props"];
    let listed: Vec<i64> = props["api_tokens"].as_array().unwrap().iter().map(|t| t["id"].as_i64().unwrap()).collect();
    assert_eq!(listed, vec![ours], "only the proxy's account's token is listed");
    assert!(!profile.body.contains("OtherCo"), "OtherCo's name is not in the proxied profile");
    b.send(&s, "DELETE", "/settings/profile/revoke_mcp_token", &format!("token_id={theirs}"));
    b.post(&s, "/settings/profile/generate_mcp_token", &format!("restriction=account%3A{host}&replace_token_id={theirs}"));
    assert!(!revoked(theirs), "OtherCo's token is out of the proxy's reach");
    b.send(&s, "DELETE", "/settings/profile/revoke_mcp_token", &format!("token_id={ours}"));
    assert!(revoked(ours), "the proxy's own account's token can be revoked");
    let mut native = Browser::default();
    native.sign_in(&s, "boss@other.test", &password);
    native.send(&s, "DELETE", "/settings/profile/revoke_mcp_token", &format!("token_id={theirs}"));
    assert!(revoked(theirs), "signed in directly, the user manages it");
}

#[test]
fn inertia_visits_preserve_redirect_data_until_the_next_render() {
    let server = start("inertia-visits", "open", false);
    let mut browser = Browser::default();
    // Framework-internal endpoints must never join the browser routes.
    for method in ["GET", "POST"] {
        let other = browser.request(&server, method, "/_workflow/resume", None, &[]);
        assert_eq!(other.status, 404);
        assert!(other.header("set-cookie").is_none());
    }
    let initial = browser.get(&server, "/sign_up");
    assert_eq!(initial.status, 200);
    assert!(initial.body.contains(r#"<script data-page="app" type="application/json">"#));
    let page = initial.page();
    let version = page["version"].as_str().unwrap();
    let visit = [("X-Inertia", "true"), ("X-Inertia-Version", version)];
    let invalid = browser.post(&server, "/sign_up", "terms=0");
    assert_eq!(invalid.location(), "/sign_up");
    let stale = browser.request(&server, "GET", "/sign_up", None, &[visit[0], ("X-Inertia-Version", "old")]);
    assert_eq!(stale.status, 409);
    assert!(stale.header("X-Inertia-Location").unwrap().ends_with("/sign_up"));
    let prefetch = browser.request(&server, "GET", "/sign_up", None, &[visit[0], visit[1], ("Purpose", "prefetch")]);
    assert_eq!(prefetch.status, 200);
    let next = browser.request(&server, "GET", "/sign_up", None, &visit);
    assert_eq!(next.header("X-Inertia"), Some("true"));
    let page: Value = serde_json::from_str(&next.body).unwrap();
    assert_eq!(page["props"]["errors"]["terms"], json!(["Accept the Terms of Service and Privacy Policy to continue"]));
    let after = browser.get(&server, "/sign_up").page();
    assert_eq!(after["props"]["errors"], json!({}));

    let redirect = browser.post(&server, "/sign_in", "email=guest%40example.test&password=wrong");
    let next = browser.request(&server, "GET", redirect.location(), None, &visit);
    let page: Value = serde_json::from_str(&next.body).unwrap();
    assert_eq!(page["flash"]["alert"], "That email or password is incorrect");
    assert_eq!(page["props"]["flash"]["alert"], page["flash"]["alert"]);
    assert!(browser.get(&server, "/sign_in").page()["flash"]["alert"].is_null());
}
