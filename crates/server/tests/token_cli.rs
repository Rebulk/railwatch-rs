//! `railwatch token`: tokens made on the server, without a dashboard
//! sign-in, that the audit trail can explain.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use railwatch_server::control::{self, Control};

fn run(dir: &Path, args: &[&str]) -> (Output, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_railwatch"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("RAILWATCH_DATA_DIR", dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let (out, err) = (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned());
    (o, out, err)
}

#[test]
fn an_operator_makes_and_revokes_a_token_and_the_trail_says_why() {
    let dir = std::env::temp_dir().join(format!("rw-token-cli-{}", control::base58(8)));
    std::fs::create_dir_all(&dir).unwrap();
    // Open all along, as the running server has it.
    let c = Control::open(&dir.join("control.sqlite3")).unwrap();
    let ada = c.tx(|tx| control::insert_user(tx, "Ada", "ada@example.com", &control::base58(16), true)).unwrap();
    c.tx(|tx| control::create_account(tx, "Acme", ada)).unwrap();
    c.tx(|tx| control::insert_user(tx, "Eve", "eve@example.com", &control::base58(16), true)).unwrap();
    let create = |extra: &[&str]| run(&dir, &[&["token", "create", "space"], extra].concat());
    let count = || c.with(|x| x.query_row("SELECT COUNT(*) FROM api_tokens", [], |r| r.get::<_, i64>(0))).unwrap();

    for (args, why) in [
        (vec!["--user", "ada@example.com", "--account", "acme"], "--reason is required"),
        (vec!["--user", "ada@example.com", "--account", "acme", "--reason", "a\nb"], "one line"),
        (vec!["--user", "eve@example.com", "--account", "acme", "--reason", "x"], "not in that account"),
        (vec!["--user", "ada@example.com", "--account", "nope", "--reason", "x"], "does not exist"),
        (vec!["--user", "ada@example.com", "--account", "acme", "--reason", "x", "--scopes", "mcp,root"], "unsupported"),
        (vec!["--user", "ada@example.com", "--account", "acme", "--reason", "x", "--role", "owner"], "member or admin"),
        (vec!["--user", "ada@example.com", "--account", "acme", "--reason", "x", "--expires-days", "0"], "1 to 3650"),
    ] {
        let (o, out, err) = create(&args);
        assert!(!o.status.success() && out.is_empty() && err.contains(why), "{args:?}: {out} {err}");
    }
    assert_eq!(count(), 0, "a refusal leaves nothing behind");

    let (o, out, err) = create(&["--user", "ada@example.com", "--account", "acme", "--reason", "Ada: for the build agent"]);
    assert!(o.status.success(), "{err}");
    let token = out.trim();
    assert!(token.starts_with("rwp_") && !err.contains(token), "the token alone on stdout, never on stderr");
    let row = c
        .with(|x| {
            x.query_row(
                "SELECT id, scopes, role_ceiling, expires_at > datetime('now', '+89 days') AND expires_at < datetime('now', '+91 days') FROM api_tokens WHERE token_digest = ?",
                [control::digest(token)],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, bool>(3)?)),
            )
        })
        .unwrap();
    assert_eq!((row.1.as_str(), row.2.as_str(), row.3), (r#"["mcp","read"]"#, "member", true));

    let (_, listed, _) = run(&dir, &["token", "list"]);
    assert!(listed.contains("\"space\"  user=ada@example.com  account=acme"), "{listed}");
    assert!(!listed.contains(token) && !listed.contains(&control::digest(token)), "{listed}");

    // A name from before names were checked cannot pass for another row.
    c.with(|x| {
        x.execute("INSERT INTO api_tokens (user_id, name, token_digest, created_at, updated_at) VALUES (1, 'a' || char(10) || '99  deploy', 'd', 'x', 'x')", [])
    })
    .unwrap();
    assert_eq!(run(&dir, &["token", "list"]).1.lines().count(), 2);

    let id = row.0.to_string();
    assert!(run(&dir, &["token", "revoke", &id, "--reason", "Ada: done"]).0.status.success());
    assert!(run(&dir, &["token", "revoke", &id, "--reason", "Ada: done"]).2.contains("no active token"));

    let trail: Vec<(String, Option<String>, Option<String>)> = c
        .with(|x| {
            x.prepare(
                "SELECT action, source, request FROM audit_events WHERE action IN ('api_token.created', 'api_token.revoked') AND label = 'space' ORDER BY id",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
        })
        .unwrap();
    let through = Some("railwatch".to_string());
    assert_eq!(
        trail,
        [
            ("api_token.created".into(), through.clone(), Some("railwatch token create: Ada: for the build agent".into())),
            ("api_token.revoked".into(), through, Some("railwatch token revoke: Ada: done".into())),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
