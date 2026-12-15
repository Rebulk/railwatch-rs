//! Laravel rules shared by the dashboard, model writes and CLI. Keep
//! the Rails field names, validation order and first-error semantics.

use std::sync::LazyLock;

use futures_util::FutureExt;
use laravel::validation::{Field, Rule, RuleError, Rules, ValidationError, ValidationRule};

use super::{MAX_NAME_CHARS, MAX_PASSWORD_BYTES, MIN_PASSWORD, valid_email};

/// Local-only rules run inside synchronous SQLite transactions as well
/// as web handlers and the CLI. They never query a database or yield.
/// Preserve Laravel's declaration order for the existing Inertia errors.
pub(crate) fn form_errors<const N: usize>(rules: &Rules, values: [(&str, serde_json::Value); N]) -> Vec<(String, String)> {
    let input = values.into_iter().map(|(key, value)| (key.to_owned(), value)).collect();
    match rules.validate(&input).now_or_never().expect("control validation rules must be synchronous") {
        Ok(()) => Vec::new(),
        Err(ValidationError::Invalid(errors)) => {
            errors.errors().iter().flat_map(|(field, messages)| messages.iter().map(move |message| (field.clone(), message.clone()))).collect()
        }
        Err(ValidationError::Failed(e)) => panic!("control validation rule failed: {e}"),
    }
}

/// Rails distinguishes an empty string from one made up of whitespace
/// or NULs. Laravel normally skips non-presence rules for all of these.
struct ExactText(fn(&str) -> bool, String);

impl ValidationRule for ExactText {
    fn implicit(&self) -> bool {
        true
    }

    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        if field.value.and_then(|v| v.as_str()).is_some_and(self.0) { Ok(()) } else { Err(RuleError::invalid(self.1.clone())) }
    }
}

fn exact_text(check: fn(&str) -> bool, error: impl Into<String>) -> Rule {
    Rule::custom(ExactText(check, error.into()))
}

pub(crate) fn nonempty() -> Rule {
    exact_text(|s| !s.is_empty(), "can't be blank")
}

fn name_rules() -> [Rule; 4] {
    [
        Rule::bail(),
        nonempty(),
        exact_text(|s| s.chars().count() <= MAX_NAME_CHARS, format!("is too long (maximum is {MAX_NAME_CHARS} characters)")),
        exact_text(|s| !s.chars().any(char::is_control), "can't contain line breaks or control characters"),
    ]
}

/// A user's or account's name: present, at most MAX_NAME_CHARS, no control
/// characters (a line break included).
pub fn name_errors(name: &str) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> = LazyLock::new(|| Rules::new().field("name", name_rules()));
    form_errors(&RULES, [("name", name.trim().into())])
}

pub fn validate_application(name: &str, slug: &str, issue_prefix: &str, repository_url: Option<&str>) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> = LazyLock::new(|| {
        Rules::new()
            .field("name", [nonempty()])
            .field(
                "slug",
                [Rule::bail(), nonempty(), exact_text(|s| s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'), "is invalid")],
            )
            .field(
                "issue_prefix",
                [
                    nonempty(),
                    exact_text(|s| s.chars().count() <= 8, "is too long (maximum is 8 characters)"),
                    exact_text(|s| s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()), "is invalid"),
                ],
            )
            .field(
                "repository_url",
                [exact_text(
                    |url| {
                        url.trim().is_empty()
                            || ((url.starts_with("http://") || url.starts_with("https://"))
                                && !url.chars().any(char::is_whitespace)
                                && url.split_once("://").is_some_and(|(_, r)| !r.is_empty()))
                    },
                    "must be a single http:// or https:// URL",
                )],
            )
    });
    form_errors(
        &RULES,
        [
            ("name", name.trim().into()),
            ("slug", slug.into()),
            ("issue_prefix", issue_prefix.into()),
            ("repository_url", repository_url.unwrap_or_default().into()),
        ],
    )
}

/// Environment name validation: presence, format /\A[a-z0-9_-]+\z/.
pub fn validate_environment_name(name: &str) -> Option<&'static str> {
    static RULES: LazyLock<Rules> =
        LazyLock::new(|| Rules::new().field("name", [Rule::required(), Rule::regex(r"\A[a-z0-9_-]+\z").expect("environment name regex")]));
    if name.is_empty() {
        return Some("can't be blank");
    }
    (!form_errors(&RULES, [("name", name.into())]).is_empty()).then_some("is invalid")
}

fn email_rules() -> [Rule; 3] {
    [Rule::bail(), nonempty(), exact_text(valid_email, "is invalid")]
}

pub(crate) fn email_errors(email: &str) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> = LazyLock::new(|| Rules::new().field("email", email_rules()));
    form_errors(&RULES, [("email", email.into())])
}

pub(crate) fn profile_errors(name: &str, editor: &str) -> Vec<(String, String)> {
    const EDITORS: [&str; 7] = ["github", "gitlab", "vscode", "cursor", "zed", "rubymine", "textmate"];
    static RULES: LazyLock<Rules> = LazyLock::new(|| Rules::new().field("name", name_rules()).field("editor", inclusion(EDITORS)));
    form_errors(&RULES, [("name", name.trim().into()), ("editor", editor.into())])
}

pub(crate) fn inclusion(values: impl IntoIterator<Item = &'static str>) -> [Rule; 2] {
    const INVALID: &str = "is not included in the list";
    [Rule::required().message(INVALID), Rule::one_of(values).message(INVALID)]
}

pub(crate) fn saved_view_errors(name: &str, page: &str, pages: impl IntoIterator<Item = &'static str>) -> Vec<(String, String)> {
    let rules = Rules::new()
        .field(
            "name",
            [
                Rule::bail(),
                exact_text(|s| !s.trim().is_empty(), "can't be blank"),
                exact_text(|s| s.chars().count() <= 80, "is too long (maximum is 80 characters)"),
            ],
        )
        .field("page", inclusion(pages));
    form_errors(&rules, [("name", name.into()), ("page", page.into())])
}

fn confirmation_rule() -> Rule {
    Rule::accepted().message("doesn't match Password")
}

pub(crate) fn confirmed_password_errors(password: &str, confirmation: &str) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> = LazyLock::new(|| Rules::new().field("password_confirmation", [confirmation_rule()]));
    let mut errors = form_errors(&RULES, [("password_confirmation", (password == confirmation).into())]);
    errors.extend(password_errors(password));
    errors
}

/// User validations for sign-up / password change; email normalised.
pub fn validate_new_user(name: &str, email: &str, password: &str, confirmation: Option<&str>) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> =
        LazyLock::new(|| Rules::new().field("password_confirmation", [confirmation_rule()]).field("name", name_rules()).field("email", email_rules()));
    let mut errors = form_errors(
        &RULES,
        [("password_confirmation", confirmation.is_none_or(|c| c == password).into()), ("name", name.trim().into()), ("email", email.into())],
    );
    errors.extend(password_errors(password));
    errors
}

/// Validate the two lengths without copying the password into form data.
/// The minimum counts Unicode scalar values, bcrypt's limit counts bytes.
pub fn password_errors(password: &str) -> Vec<(String, String)> {
    static RULES: LazyLock<Rules> = LazyLock::new(|| {
        Rules::new()
            .field(
                "characters",
                [
                    Rule::bail(),
                    Rule::min_value(1).message("can't be blank"),
                    Rule::min_value(MIN_PASSWORD).message("is too short (minimum is :min characters)"),
                ],
            )
            .field("bytes", [Rule::max_value(MAX_PASSWORD_BYTES).message("is too long (maximum is :max bytes)")])
    });
    form_errors(&RULES, [("characters", password.chars().count().into()), ("bytes", password.len().into())])
        .into_iter()
        .map(|(_, message)| ("password".into(), message))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(field: &str, message: &str) -> (String, String) {
        (field.into(), message.into())
    }

    #[test]
    fn signup_keeps_the_first_error_per_field_in_display_order() {
        assert_eq!(
            validate_new_user("  ", "", "", Some("other")),
            [
                error("password_confirmation", "doesn't match Password"),
                error("name", "can't be blank"),
                error("email", "can't be blank"),
                error("password", "can't be blank"),
            ]
        );
        assert!(validate_new_user("Ada", "ada+dev@example.test", "abcdefghijkl", None).is_empty());
        assert_eq!(name_errors(&format!("{}\0", "é".repeat(100))), [error("name", "is too long (maximum is 100 characters)")]);
        assert_eq!(name_errors("\0"), [error("name", "can't contain line breaks or control characters")]);
        assert_eq!(email_errors(" "), [error("email", "is invalid")]);
        assert_eq!(profile_errors("Ada", ""), [error("editor", "is not included in the list")]);
    }

    #[test]
    fn credentials_keep_whitespace_and_the_independent_character_and_byte_bounds() {
        assert!(password_errors(&" ".repeat(12)).is_empty());
        assert!(password_errors(&"é".repeat(36)).is_empty());
        assert_eq!(password_errors(&"é".repeat(37)), [error("password", "is too long (maximum is 72 bytes)")]);
        assert_eq!(
            confirmed_password_errors(&"é".repeat(11), ""),
            [error("password_confirmation", "doesn't match Password"), error("password", "is too short (minimum is 12 characters)"),]
        );
    }

    #[test]
    fn application_reports_both_prefix_errors_and_preserves_optional_repository_semantics() {
        assert_eq!(
            validate_application("  ", " ", "invalid-9", Some("https://x y")),
            [
                error("name", "can't be blank"),
                error("slug", "is invalid"),
                error("issue_prefix", "is too long (maximum is 8 characters)"),
                error("issue_prefix", "is invalid"),
                error("repository_url", "must be a single http:// or https:// URL"),
            ]
        );
        assert_eq!(validate_application("A", "a", "", None), [error("issue_prefix", "can't be blank")]);
        assert!(validate_application("A", "a-b", "ABC123", Some("  ")).is_empty());
        assert!(validate_application("A", "a-b", "ABC123", Some("https://git.example.com/p")).is_empty());
        assert_eq!(validate_environment_name(""), Some("can't be blank"));
        assert_eq!(validate_environment_name(" "), Some("is invalid"));
        assert_eq!(validate_environment_name("prod_1-us"), None);
        assert!(super::super::validate_slug(&"a".repeat(128)).is_ok());
        for bad in ["../x", "x\n", "山", &"a".repeat(129)] {
            assert!(super::super::validate_slug(bad).is_err());
        }
    }
}
