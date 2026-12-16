//! Deciding whether a submission looks like spam.

use std::fmt;

use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::HoneypotConfig;

/// Why a submission looks like spam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The honeypot field has a value, which only bots give it.
    Filled,
    /// The form came back sooner than `HONEYPOT_SECONDS` after it was rendered.
    TooFast,
    /// The timestamp field is missing, or can't be decrypted with the application's key.
    InvalidTimestamp,
    /// The submission has no honeypot fields while `HONEYPOT_REQUIRE_ON_ALL_FORMS` is on.
    Missing,
}

impl Reason {
    /// The reason's name, such as `too_fast`, as the Go package spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filled => "filled",
            Self::TooFast => "too_fast",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::Missing => "missing",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.trim().to_owned(),
        other => other.to_string(),
    }
}

/// Inspects a submission's input and returns why it looks like spam, or `None` when it doesn't.
/// The middleware calls it, and you may call it for input that doesn't pass through it.
///
/// # Panics
///
/// Panics outside the application's context.
#[must_use]
pub fn check(input: &Map<String, Value>) -> Option<Reason> {
    let config = laravel::config().section::<HoneypotConfig>().clone();
    if !config.enabled {
        return None;
    }
    let prefix = format!("{}_", config.name_prefix);
    let mut found = false;
    let mut filled = false;
    for (key, value) in input {
        if *key == config.valid_from_name {
            continue;
        }
        if *key == config.name_prefix || (config.randomize_name && key.starts_with(&prefix)) {
            found = true;
            filled |= !text(value).is_empty();
        }
    }
    let valid_from = input.get(&config.valid_from_name);
    if !found && valid_from.is_none() {
        return config.require_on_all_forms.then_some(Reason::Missing);
    }
    if filled {
        return Some(Reason::Filled);
    }
    let Some(Value::String(payload)) = valid_from else {
        return Some(Reason::InvalidTimestamp);
    };
    let rendered = laravel::crypt::decrypt_string(payload)
        .ok()
        .and_then(|millis| millis.parse::<i64>().ok())
        .and_then(|millis| Timestamp::from_millisecond(millis).ok());
    let Some(rendered) = rendered else {
        return Some(Reason::InvalidTimestamp);
    };
    let age = laravel::now().timestamp().duration_since(rendered);
    let minimum = i64::try_from(config.seconds.as_millis()).unwrap_or(i64::MAX);
    (age.as_millis() < i128::from(minimum)).then_some(Reason::TooFast)
}
