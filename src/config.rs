//! The package's settings, read from `HONEYPOT_*` environment variables.

use std::fmt;
use std::str::FromStr;

use laravel::config::Section;
use laravel::time::ExactDuration;

/// How the middleware answers a submission that looks like spam: `HONEYPOT_RESPOND_WITH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RespondWith {
    /// Fail with a `422` [`SpamError`](crate::SpamError), which your error handler may render.
    #[default]
    Unprocessable,
    /// Answer with an empty `200` page, so the bot can't tell it was caught.
    Blank,
}

impl FromStr for RespondWith {
    type Err = InvalidRespondWith;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "422" => Ok(Self::Unprocessable),
            "blank" | "200" => Ok(Self::Blank),
            _ => Err(InvalidRespondWith(value.to_owned())),
        }
    }
}

impl fmt::Display for RespondWith {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unprocessable => "422",
            Self::Blank => "blank",
        })
    }
}

/// The error for a `HONEYPOT_RESPOND_WITH` that isn't `422`, `blank`, or `200`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` must be 422 or blank")]
pub struct InvalidRespondWith(pub String);

/// The package's configuration section. Applications may change it in `with_config`.
#[derive(Debug, Clone, Section)]
pub struct HoneypotConfig {
    /// Turn the protection on. When off, the view function renders nothing and the middleware lets
    /// every request through.
    #[env("HONEYPOT_ENABLED", default = true)]
    pub enabled: bool,
    /// The start of the honeypot field's name.
    #[env("HONEYPOT_NAME_PREFIX", default = "my_name")]
    pub name_prefix: String,
    /// Add random characters to the honeypot field's name on every render.
    #[env("HONEYPOT_RANDOMIZE", default = true)]
    pub randomize_name: bool,
    /// The name of the field that holds the encrypted timestamp.
    #[env("HONEYPOT_VALID_FROM_NAME", default = "valid_from")]
    pub valid_from_name: String,
    /// How long after rendering a form may be submitted. Zero turns the timing check off.
    #[env("HONEYPOT_SECONDS", seconds, default = 1)]
    pub seconds: ExactDuration,
    /// How the middleware answers spam.
    #[env("HONEYPOT_RESPOND_WITH")]
    pub respond_with: RespondWith,
    /// Reject submissions that don't carry the honeypot fields at all.
    #[env("HONEYPOT_REQUIRE_ON_ALL_FORMS", default = false)]
    pub require_on_all_forms: bool,
}

/// Whether `name` may name a form field without escaping.
fn is_field_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

impl HoneypotConfig {
    /// Checks the settings, as the provider does at boot.
    ///
    /// # Errors
    ///
    /// Returns a message describing the first invalid setting.
    pub fn check(&self) -> Result<(), String> {
        if !is_field_name(&self.name_prefix) {
            return Err(format!(
                "honeypot: the field name prefix `{}` must start with a letter and hold only letters, digits, _ and -",
                self.name_prefix
            ));
        }
        if !is_field_name(&self.valid_from_name) {
            return Err(format!(
                "honeypot: the timestamp field name `{}` must start with a letter and hold only letters, digits, _ and -",
                self.valid_from_name
            ));
        }
        if self.valid_from_name == self.name_prefix
            || self.valid_from_name.starts_with(&format!("{}_", self.name_prefix))
        {
            return Err(format!(
                "honeypot: the timestamp field `{}` would look like a honeypot field: give HONEYPOT_VALID_FROM_NAME a name that doesn't start with `{}`",
                self.valid_from_name, self.name_prefix
            ));
        }
        Ok(())
    }
}
