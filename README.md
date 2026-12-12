![Laravel Rust Socialite](banners/laravel-rust-socialite.png)

# Laravel Rust Socialite

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-socialite?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-socialite/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-socialite/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-socialite/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-socialite?style=flat-square)](LICENSE.md)

Account linking and ready-made login routes on top of the social login of [Laravel for Rust](https://laravel.com/rust/docs) (`laravel::auth::social`): a `social_accounts` table that links each provider account to a user (with its encrypted tokens), a resolver that finds or registers the user, and redirect/callback handlers that log them in.

A Rust take on [jeffersongoncalves/laravel-socialite](https://github.com/jeffersongoncalves/laravel-socialite), the base of [filament-socialite](https://github.com/jeffersongoncalves/filament-socialite). The PHP package needed laravel/socialite; here the framework's social login does the OAuth part. Same design as [laravel-go-socialite](https://github.com/jeffersongoncalves/laravel-go-socialite).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
jeffersongoncalves-laravel-rust-socialite = "0.1"
```

```rust
use laravel::auth::social::{self, Provider};
use laravel_rust_socialite::{SocialiteServiceProvider, callback, redirect};

providers.add(
    SocialiteServiceProvider::<User>::new()
        .provider(Provider::GITHUB, ["read:user"])     // offer only these (default: every registered provider)
        .provider(Provider::GOOGLE, Vec::<String>::new())
        .registration(|profile: social::User| async move { /* create the user */ Ok(None) })
        .allow(|user: &User| user.active)                // like Filament's canAccessPanel
        .home("/dashboard")
        .login_url("/login"),
);

// In the `web` group, for guests:
route.get("/auth/{provider}/redirect", redirect::<User>);
route.get("/auth/{provider}/callback", callback::<User>);
```

Set each provider's client ID and secret as the framework's social login describes (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, ...). `User` is your `#[model]` with `#[derive(Authenticatable)]`, an `i64` key and an `email` column. The `social_accounts` migration has no foreign key to `users`, so it runs whatever the order of migrations.

## Usage

The callback finds the user (linked account first, then a user whose email the provider **verified**, then `registration`), checks `allow`, links the account, logs the user in with a remember cookie and redirects to the intended URL or `home`. A refused login goes to `login_url` with the reason flashed under `status` (`MESSAGE_FAILED`, `MESSAGE_NOT_REGISTERED`, `MESSAGE_FORBIDDEN`).

```rust
use laravel_rust_socialite::*;

resolve::<User>(&profile).await?;           // Option<User>
find::<User>(&profile).await?;              // by linked account only
link(user.id, &profile).await?;             // tokens stored encrypted
accounts(user.id).await?;                   // Vec<Account>, account.token derefs to the plain token
unlink(user.id, Provider::GITHUB).await?;
```

## Errors

Cancelled logins, invalid state and provider errors don't fail the request: they redirect to `login_url`. A provider not offered is a `404`; database and session failures come back as `Err`.

## Testing

```bash
cargo test
```

Tests use `laravel::auth::social::fake()`.

## License

MIT. See [LICENSE.md](LICENSE.md).
