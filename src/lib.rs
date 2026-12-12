//! Account linking and ready-made login routes on top of the social login of Laravel for Rust
//! (`laravel::auth::social`): a `social_accounts` table that links each provider account to a
//! user (with its encrypted tokens), a resolver that finds or registers the user, and
//! redirect/callback handlers that log them in.
//!
//! A Rust take on jeffersongoncalves/laravel-socialite (which needed laravel/socialite; here the
//! framework's social login does the OAuth part).

use std::collections::BTreeMap;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::social::{self, Provider};
use laravel::auth::{Auth, Authenticatable};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::crypt::Encrypted;
use laravel::db::col;
use laravel::foundation::ServiceProvider;
use laravel::http::Redirect;
use laravel::model::{Model, create, model};
use laravel::routing::Params;
use laravel::session::Session;
use laravel::time::Timestamp;

/// Links a provider account to a user.
#[model(table = "social_accounts")]
pub struct Account {
    pub id: i64,
    pub user_id: i64,
    pub provider: Provider,
    pub provider_id: String,
    #[serde(skip)]
    pub token: Option<Encrypted<String>>,
    #[serde(skip)]
    pub refresh_token: Option<Encrypted<String>>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

fn account_of(profile: &social::User) -> laravel::db::Condition {
    Account::provider.eq(profile.provider.clone()) & Account::provider_id.eq(profile.id.clone())
}

/// A user model social login can link: its key is an `i64` and it has an `email` column.
pub trait SocialUser: Model + Authenticatable<Id = i64> {}

impl<U: Model + Authenticatable<Id = i64>> SocialUser for U {}

async fn user_by<U: SocialUser>(
    column: &str,
    value: impl Into<laravel::db::Value<'static>>,
) -> laravel::Result<Option<U>> {
    laravel::db::table(U::META.table)
        .filter(col(column).eq(value.into()))
        .first::<U>()
        .await
}

/// The user linked to the profile's provider account, `None` when none is.
///
/// # Errors
///
/// Fails when a query fails.
pub async fn find<U: SocialUser>(profile: &social::User) -> laravel::Result<Option<U>> {
    let Some(account) = Account::query().filter(account_of(profile)).first().await? else {
        return Ok(None);
    };
    user_by::<U>(U::META.key.name(), account.user_id).await
}

/// Links (or re-links) the profile's provider account to `user_id` and stores its tokens.
///
/// # Errors
///
/// Fails when a query fails.
pub async fn link(user_id: i64, profile: &social::User) -> laravel::Result<()> {
    let token = Some(profile.token.access.clone()).filter(|t| !t.is_empty());
    let refresh = profile.token.refresh.clone().filter(|t| !t.is_empty());
    let updated = Account::query()
        .filter(account_of(profile))
        .update()
        .user_id(user_id)
        .token(token.clone())
        .refresh_token(refresh.clone())
        .await?;
    if updated == 0 {
        create!(Account {
            user_id,
            provider: profile.provider.clone(),
            provider_id: profile.id.clone(),
            token,
            refresh_token: refresh,
        })
        .await?;
    }
    Ok(())
}

/// The provider accounts linked to a user.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn accounts(user_id: i64) -> laravel::Result<Vec<Account>> {
    Account::query()
        .filter(Account::user_id.eq(user_id))
        .order_by(Account::provider)
        .get()
        .await
}

/// Removes a user's link to a provider.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn unlink(user_id: i64, provider: impl Into<Provider>) -> laravel::Result<()> {
    Account::query()
        .filter(Account::user_id.eq(user_id) & Account::provider.eq(provider.into()))
        .delete()
        .await?;
    Ok(())
}

type CreateFn<U> = Arc<
    dyn Fn(social::User) -> Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send>>
        + Send
        + Sync,
>;
type AllowFn<U> = Arc<dyn Fn(&U) -> bool + Send + Sync>;

/// The login options for users of type `U`, set on [`SocialiteServiceProvider`].
pub struct SocialiteConfig<U> {
    /// The providers offered and their extra scopes; `None` = any provider the app registered.
    pub providers: Option<BTreeMap<Provider, Vec<String>>>,
    /// Creates a user for an unknown profile; `None` = no registration.
    pub create_user: Option<CreateFn<U>>,
    /// Refuses a resolved user (like Filament's `canAccessPanel`); `None` allows everyone.
    pub allow: Option<AllowFn<U>>,
    /// Where a login lands without an intended URL, default `/dashboard`.
    pub home: String,
    /// Where a refused login goes back, default `/login`, with the reason flashed under `status`.
    pub login_url: String,
}

impl<U> Clone for SocialiteConfig<U> {
    fn clone(&self) -> Self {
        Self {
            providers: self.providers.clone(),
            create_user: self.create_user.clone(),
            allow: self.allow.clone(),
            home: self.home.clone(),
            login_url: self.login_url.clone(),
        }
    }
}

impl<U> Default for SocialiteConfig<U> {
    fn default() -> Self {
        Self {
            providers: None,
            create_user: None,
            allow: None,
            home: "/dashboard".to_owned(),
            login_url: "/login".to_owned(),
        }
    }
}

fn config<U: SocialUser>() -> SocialiteConfig<U> {
    laravel::config::config()
        .get::<SocialiteConfig<U>>()
        .cloned()
        .unwrap_or_default()
}

/// Finds the profile's user: the linked account first, then a user whose email the provider
/// verified, then (with `create_user`) a new one. `None` when none fits.
///
/// # Errors
///
/// Fails when a query or `create_user` fails.
pub async fn resolve<U: SocialUser>(profile: &social::User) -> laravel::Result<Option<U>> {
    if let Some(user) = find::<U>(profile).await? {
        return Ok(Some(user));
    }
    // ponytail: only provider-verified emails link accounts (laravel-socialite trusted any email).
    if let Some(email) = profile.verified_email()
        && let Some(user) = user_by::<U>("email", email.to_owned()).await?
    {
        return Ok(Some(user));
    }
    match config::<U>().create_user {
        Some(create) => create(profile.clone()).await,
        None => Ok(None),
    }
}

/// Flashed under `status` when a login is refused.
pub const MESSAGE_FAILED: &str = "We couldn't sign you in with that provider.";
pub const MESSAGE_NOT_REGISTERED: &str = "No account matches that login.";
pub const MESSAGE_FORBIDDEN: &str = "You can't access this application.";

fn offered<U: SocialUser>(
    config: &SocialiteConfig<U>,
    provider: &Provider,
) -> laravel::Result<Vec<String>> {
    match &config.providers {
        None => Ok(Vec::new()),
        Some(providers) => providers
            .get(provider)
            .cloned()
            .ok_or_else(|| laravel::abort(404)),
    }
}

/// `GET /auth/{provider}/redirect`: sends the user to the provider.
///
/// # Errors
///
/// `404` for a provider not offered or not registered.
pub async fn redirect<U: SocialUser>(
    Params(provider): Params<Provider>,
) -> laravel::Result<Redirect> {
    let scopes = offered(&config::<U>(), &provider)?;
    social::provider(provider).scopes(scopes).redirect()
}

/// `GET /auth/{provider}/callback`: resolves, links and logs the user in, then redirects to the
/// intended URL or `home`. A refused login goes to `login_url` with the reason flashed.
///
/// # Errors
///
/// `404` for a provider not offered, or a database or session failure.
pub async fn callback<U: SocialUser>(
    Params(provider): Params<Provider>,
    auth: Auth<U>,
    session: Session,
) -> laravel::Result<Redirect> {
    let config = config::<U>();
    offered(&config, &provider)?;
    let fail = |message: &str| {
        session.flash("status", message);
        Ok(Redirect::to(config.login_url.clone()))
    };
    let profile = match social::user(provider).await {
        Ok(profile) => profile,
        Err(social::Error::Denied | social::Error::InvalidState | social::Error::Provider(_)) => {
            return fail(MESSAGE_FAILED);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(user) = resolve::<U>(&profile).await? else {
        return fail(MESSAGE_NOT_REGISTERED);
    };
    if config.allow.as_ref().is_some_and(|allow| !allow(&user)) {
        return fail(MESSAGE_FORBIDDEN);
    }
    link(user.auth_id(), &profile).await?;
    auth.login(&user).remember(true).await?;
    let to = session
        .pull::<String>("url.intended")
        .unwrap_or_else(|| config.home.clone());
    Ok(Redirect::to(to))
}

/// Registers the `social_accounts` migration and the login options for users of type `U`. Add
/// the routes to your `web` group:
///
/// ```ignore
/// route.get("/auth/{provider}/redirect", laravel_rust_socialite::redirect::<User>);
/// route.get("/auth/{provider}/callback", laravel_rust_socialite::callback::<User>);
/// ```
pub struct SocialiteServiceProvider<U> {
    config: SocialiteConfig<U>,
    _user: PhantomData<fn() -> U>,
}

impl<U: SocialUser> Default for SocialiteServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: SocialUser> SocialiteServiceProvider<U> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: SocialiteConfig::default(),
            _user: PhantomData,
        }
    }

    /// Offers only the providers added this way, each with extra scopes.
    #[must_use]
    pub fn provider<S: Into<String>>(
        mut self,
        provider: impl Into<Provider>,
        scopes: impl IntoIterator<Item = S>,
    ) -> Self {
        self.config.providers.get_or_insert_default().insert(
            provider.into(),
            scopes.into_iter().map(Into::into).collect(),
        );
        self
    }

    /// Registers unknown profiles with `create`.
    #[must_use]
    pub fn registration<F, Fut>(mut self, create: F) -> Self
    where
        F: Fn(social::User) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<U>>> + Send + 'static,
    {
        self.config.create_user = Some(Arc::new(move |profile| Box::pin(create(profile))));
        self
    }

    /// Refuses resolved users for whom `allow` is false.
    #[must_use]
    pub fn allow(mut self, allow: impl Fn(&U) -> bool + Send + Sync + 'static) -> Self {
        self.config.allow = Some(Arc::new(allow));
        self
    }

    /// Where a login lands without an intended URL.
    #[must_use]
    pub fn home(mut self, home: impl Into<String>) -> Self {
        self.config.home = home.into();
        self
    }

    /// Where a refused login goes back.
    #[must_use]
    pub fn login_url(mut self, url: impl Into<String>) -> Self {
        self.config.login_url = url.into();
        self
    }
}

impl<U: SocialUser> ServiceProvider for SocialiteServiceProvider<U> {
    fn config(&self, config: &mut Config, _env: &Env) {
        config.set(self.config.clone());
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
