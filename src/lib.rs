//! Spam protection for [Laravel Rust](https://github.com/laravel/rust-framework) forms, in the
//! spirit of `spatie/laravel-honeypot`.
//!
//! Each protected form carries a hidden honeypot field with a randomized name, which only bots
//! fill in, and the encrypted time the form was rendered. [`ProtectAgainstSpam`] rejects a
//! submission whose honeypot is filled, whose timestamp is missing or tampered with, or that
//! arrives sooner than `HONEYPOT_SECONDS` after rendering, and dispatches [`SpamDetected`].
//!
//! ```no_run
//! use laravel::Application;
//!
//! Application::configure().with_providers(|providers| {
//!     providers.add(crenspire_honeypot::HoneypotServiceProvider);
//! });
//! ```
//!
//! ```html
//! <form method="POST" action="/contact">
//!     {{ csrf_field() }}
//!     {{ honeypot() }}
//! </form>
//! ```
//!
//! # Configuration
//!
//! [`HoneypotConfig`] reads `HONEYPOT_ENABLED` (`true`), `HONEYPOT_NAME_PREFIX` (`my_name`),
//! `HONEYPOT_RANDOMIZE` (`true`), `HONEYPOT_VALID_FROM_NAME` (`valid_from`), `HONEYPOT_SECONDS`
//! (`1`), `HONEYPOT_RESPOND_WITH` (`422` or `blank`), and `HONEYPOT_REQUIRE_ON_ALL_FORMS`
//! (`false`).
//!
//! The package targets Laravel Rust 0.4, which is in beta, and may need changes when the framework
//! releases breaking changes.

#![warn(missing_docs)]

mod check;
mod config;
mod fields;
mod middleware;
mod spam;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use self::check::{Reason, check};
pub use self::config::{HoneypotConfig, InvalidRespondWith, RespondWith};
pub use self::fields::{Fields, fields, html};
pub use self::middleware::ProtectAgainstSpam;
#[cfg(feature = "inertia")]
pub use self::middleware::ShareWithInertia;
pub use self::spam::{SpamDetected, SpamError};

/// The package's service provider. Register it in `src/app.rs` with `with_providers`.
///
/// It reads [`HoneypotConfig`] and, with the `minijinja` feature, adds the `honeypot()` and
/// `honeypot_fields()` view functions. Boot fails on an invalid setting.
#[derive(Debug, Clone, Copy, Default)]
pub struct HoneypotServiceProvider;

impl ServiceProvider for HoneypotServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        #[cfg(feature = "minijinja")]
        app.views().minijinja(|environment| {
            use laravel::view::minijinja::{Error, ErrorKind, Value};

            let failed = |error: laravel::Error| Error::new(ErrorKind::InvalidOperation, error.to_string());
            environment.add_function("honeypot", move || -> Result<Value, Error> {
                html().map(Value::from_safe_string).map_err(failed)
            });
            environment.add_function("honeypot_fields", move || -> Result<Value, Error> {
                fields().map(|fields| Value::from_serialize(&fields)).map_err(failed)
            });
        });
        #[cfg(not(feature = "minijinja"))]
        let _ = app;
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config()
            .section::<HoneypotConfig>()
            .check()
            .map_err(|message| laravel::abort_with(500, message))
    }
}
