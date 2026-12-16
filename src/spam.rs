//! The event and error of a rejected submission.

use laravel::errors::Status;
use laravel::event::Event;

use crate::check::Reason;

/// Dispatched for each submission the middleware rejects. Listen for it to log or count spam.
#[derive(Debug, Clone, Event)]
pub struct SpamDetected {
    /// Why the submission was rejected.
    pub reason: Reason,
    /// The request's method, such as `POST`.
    pub method: String,
    /// The request's path, such as `/contact`.
    pub path: String,
    /// The client's IP address.
    pub ip: String,
    /// The client's `User-Agent` header.
    pub user_agent: Option<String>,
}

/// The error a rejected submission fails with when `HONEYPOT_RESPOND_WITH` is `422`.
#[derive(Debug, Clone, thiserror::Error, Status)]
#[error("The submission looks like spam.")]
#[status(422)]
pub struct SpamError {
    /// Why the submission was rejected.
    pub reason: Reason,
}
