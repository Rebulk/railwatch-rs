//! Account mail and weekly digests are Laravel mailables. The SMTP
//! transport shares a connection pool across web requests and workers.
//! Without SMTP, only the recipient and subject may be logged. The body
//! can contain a password reset, verification or invitation link.

use std::time::Duration;

use laravel::Application;
use laravel::config::mail::MailerConfig;
use laravel::foundation::ApplicationBuilder;
use laravel::mail::{self, Address, Email, Mailable, Message, SentMessage, Transport};
use lettre::address::Envelope;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use tokio::sync::watch;

use crate::config::Smtp;

#[derive(Clone)]
pub struct Mailer {
    app: Application,
}

#[derive(Clone)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub text: String,
}

impl Mailable for Mail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(Message::new().to(&self.to).subject(&self.subject).text(self.text.as_str()))
    }
}

#[derive(Clone)]
struct SmtpTransport {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
}

impl SmtpTransport {
    fn new(s: &Smtp) -> Result<Self, String> {
        let from: Mailbox = s.from.parse().map_err(|e| format!("smtp_from {:?}: {e}", s.from))?;
        let tls = || TlsParameters::new(s.address.clone()).map_err(|e| e.to_string());
        let mut b = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&s.address).port(s.port).timeout(Some(Duration::from_secs(30))).tls(
            match s.security.as_str() {
                "tls" => Tls::Wrapper(tls()?),
                "none" => Tls::None,
                _ => Tls::Required(tls()?),
            },
        );
        if let (Some(u), Some(p)) = (&s.username, &s.password) {
            b = b.credentials(Credentials::new(u.clone(), p.clone()));
        }
        let mut sender = Address::new(from.email.to_string());
        if let Some(name) = from.name {
            sender = sender.with_name(name);
        }
        Ok(Self { transport: b.build(), from: sender })
    }
}

impl Transport for SmtpTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        // Laravel renders the MIME message without Bcc. Include all
        // recipients in the SMTP envelope, including blind copies.
        let recipients = email.to().iter().chain(email.cc()).chain(email.bcc()).map(|a| a.email().parse()).collect::<Result<Vec<_>, _>>()?;
        let envelope = Envelope::new(Some(email.from().email().parse()?), recipients)?;
        let mime = email.to_mime().await?;
        self.transport.send_raw(&envelope, &mime).await?;
        Ok(SentMessage::default())
    }
}

// Keep errors available to doctor and WebState without making an absent
// SMTP configuration a startup error for self-hosted installations.
type Driver = Result<SmtpTransport, String>;

// This server owns its listeners, so Laravel's standalone server never
// runs its shutdown hooks. Each admitted background email holds a receiver
// until its task finishes, even if it fails or is cancelled.
struct Pending(watch::Sender<()>);

pub fn configure(builder: ApplicationBuilder, smtp: Option<&Smtp>) -> ApplicationBuilder {
    let driver = smtp.ok_or_else(|| "SMTP is not configured".to_string()).and_then(SmtpTransport::new);
    builder
        .with_config(move |config, _| {
            // Never fall back to Laravel's log mailer, even for a direct send.
            config.mail.mailers.clear();
            config.mail.default = "smtp".into();
            config.mail.add_mailer("smtp", MailerConfig::custom("smtp"));
            if let Ok(smtp) = &driver {
                config.mail.from = smtp.from.clone();
            }
            config.set(driver).set(Pending(watch::Sender::new(())));
        })
        .with_services(|app| {
            app.mail().extend("smtp", async |app, _| app.config().section::<Driver>().clone().map_err(laravel::Error::msg));
        })
}

impl Mailer {
    /// Standalone SMTP client for the doctor command.
    pub fn new(s: &Smtp) -> Result<Self, String> {
        let builder = Application::configure().replace_env(Default::default()).with_env("CACHE_STORE", "memory");
        Self::for_app(&configure(builder, Some(s)).create())
    }

    pub fn for_app(app: &Application) -> Result<Self, String> {
        app.config().get::<Driver>().ok_or("SMTP is not configured")?.as_ref().map_err(Clone::clone)?;
        Ok(Self { app: app.clone() })
    }

    /// Connects and says EHLO (`railwatch doctor`).
    pub async fn check(&self) -> Result<(), String> {
        let smtp = self.app.config().section::<Driver>().as_ref().map_err(Clone::clone)?;
        match smtp.transport.test_connection().await {
            Ok(true) => Ok(()),
            Ok(false) => Err("server did not accept the connection".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub async fn send<M: Mailable + Clone>(&self, message: &M) -> Result<(), String> {
        self.app.boot().await.map_err(|e| e.to_string())?;
        self.app.scope(async || mail::send(message.clone()).await.map(drop)).await.map_err(|e| e.to_string())
    }
}

/// Wait for background sends after the HTTP listeners have drained.
pub async fn drain(app: &Application) {
    let pending = &app.config().section::<Pending>().0;
    if tokio::time::timeout(Duration::from_secs(30), pending.closed()).await.is_err() {
        tracing::warn!(remaining = pending.receiver_count(), "timed out draining background email");
    }
}

/// Log only recipient and subject when SMTP is disabled. The body holds
/// a sign-in or invitation link and must never reach the log.
pub async fn deliver_later(mailer: Option<&Mailer>, mail: Mail) {
    let Some(mailer) = mailer else {
        tracing::warn!(to = mail.to, subject = mail.subject, "SMTP is not configured; email not sent");
        return;
    };
    let app = &mailer.app;
    if let Err(e) = app.boot().await {
        tracing::error!(to = mail.to, error = %e, "could not start email delivery");
        return;
    }
    let pending = app.config().section::<Pending>().0.subscribe();
    let to = mail.to.clone();
    let result = app
        .scope(async || {
            laravel::task::background(async move {
                let _pending = pending;
                let subject = mail.subject.clone();
                let recipient = mail.to.clone();
                match mail::send(mail).await {
                    Ok(_) => tracing::info!(to = recipient, subject, "email sent"),
                    Err(e) => tracing::error!(to = recipient, subject, error = %e, "email delivery failed"),
                }
                Ok(())
            })
        })
        .await;
    if let Err(e) = result {
        tracing::error!(to, error = %e, "could not start email delivery");
    }
}

/// Telemetry text (an issue title is an exception message the monitored
/// app's users can choose) on one line before it goes into a mail body:
/// every CR and LF becomes a space, so no line break in it reaches SMTP.
pub fn one_line(s: &str) -> String {
    s.replace("\r\n", " ").replace(['\r', '\n'], " ")
}

pub fn password_reset(base_url: &str, to: &str, sid: &str) -> Mail {
    Mail {
        to: to.into(),
        subject: "Reset your password".into(),
        text: format!(
            "Someone asked to reset the password for {to} on Railwatch.\n\nReset it here (the link works for 20 minutes):\n{base_url}/identity/password_reset/edit?sid={sid}\n\nIf it was not you, ignore this email.\n"
        ),
    }
}

pub fn email_verification(base_url: &str, to: &str, sid: &str) -> Mail {
    Mail {
        to: to.into(),
        subject: "Verify your email".into(),
        text: format!("Confirm that {to} is your email address for Railwatch:\n{base_url}/identity/email_verification?sid={sid}\n"),
    }
}

/// To the old address after an email change.
pub fn email_changed(old: &str, new: &str) -> Mail {
    Mail {
        to: old.into(),
        subject: "Your Railwatch email address was changed".into(),
        text: format!(
            "The email address of your Railwatch user was changed from {old} to {new}, and your other sessions were signed out.\n\nIf you did not do this, reset your password and contact your Railwatch administrator.\n"
        ),
    }
}

pub fn invite(base_url: &str, to: &str, inviter: &str, account: &str, token: &str) -> Mail {
    Mail {
        to: to.into(),
        subject: format!("{inviter} invited you to {account} on Railwatch"),
        text: format!(
            "{inviter} invited you to join {account} on Railwatch.\n\nAccept the invitation (it expires in 7 days):\n{base_url}/invitations/{token}\n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn laravel_renders_account_and_digest_mail_with_the_self_hosted_sender() {
        use crate::web::digest_mailer::{self, DigestMail};

        let smtp = Smtp {
            address: "127.0.0.1".into(),
            port: 25,
            security: "none".into(),
            username: None,
            password: None,
            from: "Railwatch <railwatch@localhost>".into(),
        };
        let m = Mailer::new(&smtp).unwrap();
        let fake = m.app.scope(async || mail::fake()).await;
        let reset = password_reset("https://rw.example.com", "ada@example.com", "s3cr3t-sid");
        let digest = digest_mailer::weekly("https://rw.example.com", "Ada", "ada@example.com", "Acme", &[]);
        deliver_later(Some(&m), reset.clone()).await;
        drain(&m.app).await;
        m.send(&digest).await.unwrap();
        fake.assert_sent_where::<Mail>(|sent| {
            sent.from().email() == "railwatch@localhost"
                && sent.from().name() == Some("Railwatch")
                && sent.has_to(&reset.to)
                && sent.subject() == reset.subject
                && sent.text() == Some(reset.text.as_str())
                && sent.html().is_none()
        });
        fake.assert_sent_where::<DigestMail>(|sent| {
            sent.has_to(&digest.to)
                && sent.subject() == digest.subject
                && sent.text() == Some(digest.text.as_str())
                && sent.html() == Some(digest.html.as_str())
        });
    }

    #[tokio::test]
    async fn missing_smtp_never_falls_back_to_the_log_mailer() {
        let app = crate::web::application("https://rw.example.com", None, std::path::Path::new(":memory:"));
        assert!(Mailer::for_app(&app).is_err());
        assert!(!app.config().mail.mailers.contains_key("log"));
        let reset = password_reset("https://rw.example.com", "ada@example.com", "s3cr3t-sid");
        let error = app.scope(async || mail::send(reset).await.unwrap_err()).await.to_string();
        assert!(error.contains("SMTP is not configured"), "{error}");
        assert!(!error.contains("s3cr3t-sid"));
    }

    #[test]
    fn telemetry_text_is_put_on_one_line() {
        assert_eq!(one_line("a\r.\r\nMAIL FROM:<x@evil.test>\nb\rc"), "a . MAIL FROM:<x@evil.test> b c");
        assert_eq!(one_line("plain"), "plain");
    }

    /// Without SMTP the mail is logged, not sent: anyone who reads the log
    /// must not be able to reset a password or accept an invitation with
    /// what it says.
    #[tokio::test]
    async fn unsent_mail_logs_the_recipient_and_subject_but_never_the_link() {
        let out = Captured::default();
        let w = out.clone();
        let subscriber = tracing_subscriber::fmt().with_writer(move || w.clone()).with_ansi(false).finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        deliver_later(None, password_reset("https://rw.example.com", "ada@example.com", "s3cr3t-sid")).await;
        deliver_later(None, invite("https://rw.example.com", "bob@example.com", "Ada", "Acme", "inv-t0ken")).await;
        let log = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("ada@example.com") && log.contains("Reset your password") && log.contains("bob@example.com"), "{log}");
        assert!(!log.contains("s3cr3t-sid") && !log.contains("inv-t0ken"), "{log}");
    }
}
