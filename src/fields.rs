//! The hidden fields of a protected form.

use serde::Serialize;

use crate::config::HoneypotConfig;

/// The names and value of a form's hidden honeypot fields, for markup you write yourself, such
/// as an Inertia form. They serialize with spatie/laravel-honeypot's names:
/// `{"enabled": true, "nameFieldName": "my_name_x7Kq2mFa9bQ1", "validFromFieldName": "valid_from", "encryptedValidFrom": "eyJpdiI6..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fields {
    /// Whether the protection is on. When off, a form may leave the fields out.
    pub enabled: bool,
    /// The honeypot field's name. The form sends it empty.
    pub name_field_name: String,
    /// The name of the field that sends `encrypted_valid_from`.
    pub valid_from_field_name: String,
    /// The encrypted time the fields were made.
    pub encrypted_valid_from: String,
}

/// Returns fresh fields for one form, encrypting the current time with the application's key.
///
/// # Errors
///
/// Fails when the application has no usable `APP_KEY`.
///
/// # Panics
///
/// Panics outside the application's context.
pub fn fields() -> laravel::Result<Fields> {
    let config = laravel::config().section::<HoneypotConfig>().clone();
    let mut fields = Fields {
        enabled: config.enabled,
        name_field_name: config.name_prefix.clone(),
        valid_from_field_name: config.valid_from_name.clone(),
        encrypted_valid_from: String::new(),
    };
    if !config.enabled {
        return Ok(fields);
    }
    if config.randomize_name {
        fields.name_field_name = format!("{}_{}", config.name_prefix, laravel::str::random(12));
    }
    let now = laravel::now().timestamp().as_millisecond();
    fields.encrypted_valid_from = laravel::crypt::encrypt_string(&now.to_string())?;
    Ok(fields)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Returns the hidden fields as HTML for a form, or nothing while the protection is off. Views
/// call it as `{{ honeypot() }}`.
///
/// # Errors
///
/// Fails when the application has no usable `APP_KEY`.
pub fn html() -> laravel::Result<String> {
    let fields = fields()?;
    if !fields.enabled {
        return Ok(String::new());
    }
    let name = escape(&fields.name_field_name);
    Ok(format!(
        "<div id=\"{name}_wrap\" style=\"display:none\" aria-hidden=\"true\">\
         <input id=\"{name}\" name=\"{name}\" type=\"text\" value=\"\" autocomplete=\"nope\" tabindex=\"-1\">\
         <input name=\"{}\" type=\"text\" value=\"{}\" autocomplete=\"off\" tabindex=\"-1\">\
         </div>",
        escape(&fields.valid_from_field_name),
        escape(&fields.encrypted_valid_from)
    ))
}
