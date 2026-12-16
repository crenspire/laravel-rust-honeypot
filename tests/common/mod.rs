//! The test application: a contact form, and an Inertia page.

#![allow(dead_code, reason = "each test crate uses a part of the helpers")]

use crenspire_honeypot::{HoneypotServiceProvider, ProtectAgainstSpam, ShareWithInertia};
use laravel::foundation::ApplicationBuilder;
use laravel::inertia::{self, RootPage};
use laravel::testing::prelude::*;
use laravel::view::Html;

struct TestInertia;

impl inertia::Middleware for TestInertia {
    fn root_view(&self, page: &RootPage<'_>) -> laravel::Result<Html> {
        Ok(Html::raw(format!(
            "<!DOCTYPE html><html><body>{}</body></html>",
            page.body()
        )))
    }
}

async fn form() -> laravel::view::View {
    view("test::contact", data! {})
}

async fn store() -> &'static str {
    "sent"
}

async fn page() -> inertia::Page {
    inertia::render("Contact", ())
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(HoneypotServiceProvider);
        })
        .with_views(|views, _| {
            views.namespace("test", laravel::embed!("tests/views"));
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(inertia::middleware(TestInertia)).append(ShareWithInertia);
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/contact", form);
                route.post("/contact", store).middleware(ProtectAgainstSpam);
                route.get("/inertia/contact", page);
            });
        })
}

pub fn create() -> Application {
    configure().create()
}

/// Renders the contact form and returns the honeypot field's name and the encrypted timestamp.
pub async fn rendered_fields(app: &Application) -> (String, String) {
    let body = app.get("/contact").await.assert_ok().text().to_owned();
    let after = |marker: &str, from: usize| -> (String, usize) {
        let start = body[from..]
            .find(marker)
            .map(|at| from + at + marker.len())
            .expect("the honeypot fields");
        let end = start + body[start..].find('"').expect("a closing quote");
        (body[start..end].to_owned(), end)
    };
    let (name, at) = after("<input id=\"", 0);
    let (encrypted, _) = after("name=\"valid_from\" type=\"text\" value=\"", at);
    (name, encrypted)
}
