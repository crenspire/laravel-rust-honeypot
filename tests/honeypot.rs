mod common;

use crenspire_honeypot::{HoneypotConfig, Reason, SpamDetected};
use laravel::event;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn the_view_function_renders_hidden_fields(app: Application) {
    let (name, encrypted) = common::rendered_fields(&app).await;

    assert!(name.starts_with("my_name_") && name.len() > "my_name_".len(), "{name}");
    assert!(!encrypted.is_empty());
    app.get("/contact").await.assert_see_html("style=\"display:none\"");
}

#[laravel::test(app = common::create)]
async fn each_render_randomizes_the_name(app: Application) {
    let (first, _) = common::rendered_fields(&app).await;
    let (second, _) = common::rendered_fields(&app).await;

    assert_ne!(first, second);
}

#[laravel::test(app = common::create)]
async fn a_persons_submission_passes(app: Application) {
    let (name, encrypted) = common::rendered_fields(&app).await;
    app.travel(2.seconds());

    app.post("/contact")
        .form([
            ("message", "Hello"),
            (name.as_str(), ""),
            ("valid_from", encrypted.as_str()),
        ])
        .await
        .assert_ok()
        .assert_see("sent");
}

#[laravel::test(app = common::create)]
async fn a_filled_honeypot_is_rejected(app: Application) {
    let events = event::fake();
    let (name, encrypted) = common::rendered_fields(&app).await;
    app.travel(2.seconds());

    app.post("/contact")
        .form([
            ("message", "Hello"),
            (name.as_str(), "Buy now"),
            ("valid_from", encrypted.as_str()),
        ])
        .await
        .assert_unprocessable();

    events.assert_dispatched_where::<SpamDetected>(|event| {
        event.reason == Reason::Filled && event.path == "/contact" && event.method == "POST"
    });
}

fn patient() -> Application {
    common::configure().with_env("HONEYPOT_SECONDS", "5").create()
}

#[laravel::test(app = patient)]
async fn a_submission_faster_than_a_person_is_rejected(app: Application) {
    let events = event::fake();
    let (name, encrypted) = common::rendered_fields(&app).await;
    app.travel(2.seconds());

    app.post("/contact")
        .form([(name.as_str(), ""), ("valid_from", encrypted.as_str())])
        .await
        .assert_unprocessable();

    events.assert_dispatched_where::<SpamDetected>(|event| event.reason == Reason::TooFast);
}

#[laravel::test(app = common::create)]
async fn a_tampered_or_missing_timestamp_is_rejected(app: Application) {
    let events = event::fake();
    let (name, _) = common::rendered_fields(&app).await;

    app.post("/contact")
        .form([(name.as_str(), ""), ("valid_from", "1700000000000")])
        .await
        .assert_unprocessable();
    app.post("/contact")
        .form([(name.as_str(), "")])
        .await
        .assert_unprocessable();

    events.assert_dispatched_times::<SpamDetected>(2);
    events.assert_dispatched_where::<SpamDetected>(|event| event.reason == Reason::InvalidTimestamp);
}

#[laravel::test(app = common::create)]
async fn a_form_without_the_fields_passes(app: Application) {
    app.post("/contact").form([("message", "Hello")]).await.assert_ok();
}

fn strict() -> Application {
    common::configure()
        .with_env("HONEYPOT_REQUIRE_ON_ALL_FORMS", "true")
        .create()
}

#[laravel::test(app = strict)]
async fn a_form_without_the_fields_fails_when_required(app: Application) {
    app.post("/contact")
        .form([("message", "Hello")])
        .await
        .assert_unprocessable();
}

fn blank() -> Application {
    common::configure().with_env("HONEYPOT_RESPOND_WITH", "blank").create()
}

#[laravel::test(app = blank)]
async fn spam_can_get_a_blank_page(app: Application) {
    let (name, encrypted) = common::rendered_fields(&app).await;
    app.travel(2.seconds());

    let response = app
        .post("/contact")
        .form([(name.as_str(), "spam"), ("valid_from", encrypted.as_str())])
        .await;

    response.assert_ok();
    assert_eq!(response.text(), "");
}

fn disabled() -> Application {
    common::configure().with_env("HONEYPOT_ENABLED", "false").create()
}

#[laravel::test(app = disabled)]
async fn turning_it_off_renders_nothing_and_accepts_everything(app: Application) {
    app.get("/contact").await.assert_ok().assert_dont_see("valid_from");
    app.post("/contact").form([("my_name_abc", "spam")]).await.assert_ok();
}

#[laravel::test(app = common::create)]
async fn inertia_pages_share_the_fields(app: Application) {
    app.get("/inertia/contact")
        .header("x-inertia", "true")
        .header("x-requested-with", "XMLHttpRequest")
        .await
        .assert_ok()
        .assert_inertia()
        .equals("honeypot.enabled", true)
        .equals("honeypot.validFromFieldName", "valid_from")
        .has("honeypot.encryptedValidFrom");
}

#[laravel::test(app = common::create)]
async fn an_inertia_json_submission_is_checked(app: Application) -> laravel::Result<()> {
    let fields = crenspire_honeypot::fields()?;
    app.travel(2.seconds());

    app.post("/contact")
        .json(json!({
            "message": "Hello",
            (fields.name_field_name.clone()): "bot",
            (fields.valid_from_field_name.clone()): fields.encrypted_valid_from.clone(),
        }))
        .await
        .assert_unprocessable();
    Ok(())
}

#[laravel::test]
async fn an_invalid_prefix_stops_the_application() {
    let error = common::configure()
        .with_config(|config, _| config.section_mut::<HoneypotConfig>().name_prefix = "my name".to_owned())
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("must start with a letter"), "{error}");
}
