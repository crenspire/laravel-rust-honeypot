//! The middleware that rejects spam, and the one that shares the fields with Inertia pages.

use laravel::http::{IntoResponse, Method, Middleware, Next, Request, Response};
use serde_json::{Map, Value};

use crate::check::check;
use crate::config::{HoneypotConfig, RespondWith};
use crate::spam::{SpamDetected, SpamError};

/// Rejects form submissions that look like spam. Attach it to the routes (or groups) that
/// receive protected forms:
///
/// ```no_run
/// use crenspire_honeypot::ProtectAgainstSpam;
/// # use laravel::routing::Router;
/// # async fn store() {}
///
/// # fn routes(route: &mut Router) {
/// route.post("/contact", store).middleware(ProtectAgainstSpam);
/// # }
/// ```
///
/// It checks requests with input (every method but `GET`, `HEAD`, and `OPTIONS`), dispatches
/// [`SpamDetected`] for each one it rejects, and answers as `HONEYPOT_RESPOND_WITH` says. It
/// reads the request's body, so attach it to routes or groups rather than globally.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProtectAgainstSpam;

impl Middleware for ProtectAgainstSpam {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config().section::<HoneypotConfig>().clone();
        if !config.enabled || matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
            return Ok(next.run(request).await);
        }

        request.load_input().await?;
        let Ok(input) = request.parse::<Map<String, Value>>() else {
            // Input that doesn't parse is the handler's to reject.
            return Ok(next.run(request).await);
        };
        let Some(reason) = check(&input) else {
            return Ok(next.run(request).await);
        };

        let spam = SpamDetected {
            reason,
            method: request.method().to_string(),
            path: request.path().to_owned(),
            ip: request.ip().to_string(),
            user_agent: request.header("user-agent").map(str::to_owned),
        };
        if let Err(error) = spam.dispatch().await {
            laravel::report(error);
        }

        match config.respond_with {
            RespondWith::Blank => Ok("".with_header("content-type", "text/html; charset=utf-8")),
            RespondWith::Unprocessable => Err(SpamError { reason }.into()),
        }
    }
}

/// Shares fresh honeypot fields with every Inertia page as the `honeypot` prop. Append it to the
/// `web` group after Inertia's middleware; on routes without Inertia it does nothing:
///
/// ```no_run
/// use crenspire_honeypot::ShareWithInertia;
/// # use laravel::Application;
/// # struct HandleInertiaRequests;
/// # impl laravel::inertia::Middleware for HandleInertiaRequests {}
///
/// Application::configure().with_middleware(|middleware, _| {
///     middleware.web(|web| {
///         web.append(laravel::inertia::middleware(HandleInertiaRequests))
///             .append(ShareWithInertia);
///     });
/// });
/// ```
#[cfg(feature = "inertia")]
#[derive(Debug, Clone, Copy, Default)]
pub struct ShareWithInertia;

#[cfg(feature = "inertia")]
impl Middleware for ShareWithInertia {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let fields = serde_json::to_value(crate::fields::fields()?).map_err(laravel::Error::from)?;
        // Fails only on routes without Inertia's middleware, which have no page to share with.
        let _ = laravel::inertia::share("honeypot", fields);
        Ok(next.run(request).await)
    }
}
