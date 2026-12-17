# Honeypot for Laravel Rust

<!-- crenspire:header -->
![Laravel Rust 0.4](https://img.shields.io/badge/Laravel%20Rust-0.4-ff2d20) ![Rust 1.99+](https://img.shields.io/badge/rust-1.99%2B-dea584) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Go: [crenspire/laravel-go-honeypot](https://github.com/crenspire/laravel-go-honeypot).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-rust-honeypot](https://crenspire.github.io/laravel-rust-honeypot/)

Protect the forms of your [Laravel Rust](https://github.com/laravel/rust-framework) application from spam bots, in the spirit of `spatie/laravel-honeypot`. The Rust counterpart of [`github.com/crenspire/laravel-go-honeypot`](https://github.com/crenspire/laravel-go-honeypot) for Laravel Go, with the same settings and field names.

> [!NOTE]
> Laravel Rust is in beta (0.x). This crate targets `laravel-rust` 0.4 and may need changes when the framework releases breaking changes.

## How it works

Each protected form carries a hidden honeypot field with a randomized name (`my_name_x7Kq2mFa9bQ1`), which only bots fill in, and `valid_from`, the render time encrypted with your `APP_KEY`. `ProtectAgainstSpam` rejects submissions whose honeypot is filled, whose timestamp is missing or tampered with, or that arrive sooner than `HONEYPOT_SECONDS` after rendering.

## Installation

```shell
cargo add crenspire-honeypot
```

Until the crate is published on crates.io, add it from GitHub instead:

```shell
cargo add crenspire-honeypot --git https://github.com/crenspire/laravel-rust-honeypot
```

The default features `minijinja` (view functions) and `inertia` (`ShareWithInertia`) enable the matching `laravel-rust` features; turn them off with `default-features = false`.

```rust
Application::configure().with_providers(|providers| {
    providers.add(crenspire_honeypot::HoneypotServiceProvider);
})
```

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `HONEYPOT_ENABLED` | `true` | Turn the protection on or off. |
| `HONEYPOT_NAME_PREFIX` | `my_name` | The start of the honeypot field's name. |
| `HONEYPOT_RANDOMIZE` | `true` | Add random characters to the name on every render. |
| `HONEYPOT_VALID_FROM_NAME` | `valid_from` | The encrypted timestamp field's name. |
| `HONEYPOT_SECONDS` | `1` | Minimum seconds between render and submit. `0` turns the check off. |
| `HONEYPOT_RESPOND_WITH` | `422` | `422` fails with `SpamError`; `blank` (or `200`) answers with an empty page. |
| `HONEYPOT_REQUIRE_ON_ALL_FORMS` | `false` | Reject submissions without the fields. |

## Protecting forms

```html
<form method="POST" action="/contact">
    {{ csrf_field() }}
    {{ honeypot() }}
</form>
```

```rust
route.post("/contact", contact::store).middleware(ProtectAgainstSpam);
```

`honeypot_fields()` (in views) and `crenspire_honeypot::fields()` (in Rust) return the names and value for markup of your own.

## Inertia

Append `ShareWithInertia` to the `web` group after Inertia's middleware to share a `honeypot` prop (`enabled`, `nameFieldName`, `validFromFieldName`, `encryptedValidFrom`) with every page, then send the two fields with your form:

```tsx
const { honeypot } = usePage().props
const form = useForm({ message: '', [honeypot.nameFieldName]: '', [honeypot.validFromFieldName]: honeypot.encryptedValidFrom })
```

## Responding to spam

Each rejected submission dispatches `SpamDetected` (reason, method, path, IP, user agent). With `422`, the request fails with `SpamError`, which your `with_errors` renderers may answer. `crenspire_honeypot::check(&input)` checks input yourself.

## Testing

Render the form, `app.travel(2.seconds())`, then submit it; or set `HONEYPOT_ENABLED=false`. Run the crate's tests with `cargo test`.

## More packages

This package is one of crenspire's community packages for Laravel Rust. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
