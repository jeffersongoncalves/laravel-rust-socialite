use laravel::auth::social::{self, Provider, SocialFake};
use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::config::Env;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_socialite::{
    Account, SocialiteServiceProvider, accounts, callback, find, redirect, resolve, unlink,
};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

async fn dashboard(user: Authenticated<User>) -> String {
    format!("hi {}", user.id)
}

fn new_app(db: &str, provider: SocialiteServiceProvider<User>) -> Application {
    let database = format!("sqlite://target/socialite-{db}.sqlite?mode=rwc");
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", database.as_str()),
        ]))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|route, _| {
            route.web(|route| {
                route.get("/auth/{provider}/redirect", redirect::<User>);
                route.get("/auth/{provider}/callback", callback::<User>);
                route.get("/dashboard", dashboard);
            });
        })
        .refresh_database()
        .create()
}

async fn users_table(app: &Application) -> laravel::Result<()> {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("name");
                table.string("email").unique();
                table.string("password").nullable();
                table.remember_token();
            })
            .await
    })
    .await
}

fn profile(id: &str, email: &str, verified: bool) -> social::FakeUser {
    let user = social::User::fake(id).name("Ana");
    if verified {
        user.verified_email(email)
    } else {
        user.unverified_email(email)
    }
}

async fn fake(app: &Application, provider: Provider, user: social::FakeUser) -> SocialFake {
    app.scope(async || social::fake().with(provider, user))
        .await
}

#[tokio::test]
async fn links_by_verified_email_then_by_account() -> laravel::Result<()> {
    let app = new_app("link", SocialiteServiceProvider::new());
    users_table(&app).await?;
    let ana = app
        .scope(async || {
            create!(User {
                name: "Ana",
                email: "ana@example.com"
            })
            .await
        })
        .await?;

    // An unverified email doesn't link.
    let social = fake(
        &app,
        Provider::GITHUB,
        profile("gh-1", "ana@example.com", false),
    )
    .await;
    app.get("/auth/github/callback")
        .await
        .assert_redirect_to("/login");
    drop(social);

    let _social = fake(
        &app,
        Provider::GITHUB,
        profile("gh-1", "ana@example.com", true),
    )
    .await;
    let login = app.get("/auth/github/callback").await;
    login.assert_redirect_to("/dashboard");
    app.get("/dashboard")
        .with_cookies_from(&login)
        .await
        .assert_see(&format!("hi {}", ana.id));

    app.scope(async || {
        let linked = accounts(ana.id).await?;
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].provider, Provider::GITHUB);
        assert_eq!(
            linked[0].token.as_deref().map(String::as_str),
            Some("fake-token")
        );

        // The linked account wins even when the provider email changed.
        let moved: social::User = profile("gh-1", "new@example.com", true).into();
        let mut moved = moved;
        moved.provider = Provider::GITHUB;
        assert_eq!(resolve::<User>(&moved).await?.map(|u| u.id), Some(ana.id));

        unlink(ana.id, Provider::GITHUB).await?;
        assert!(find::<User>(&moved).await?.is_none(), "still linked");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn registration_allow_and_providers() -> laravel::Result<()> {
    let app = new_app(
        "register",
        SocialiteServiceProvider::new()
            .provider(Provider::GOOGLE, Vec::<String>::new())
            .registration(|profile: social::User| async move {
                let email = profile.verified_email().unwrap_or_default().to_owned();
                Ok(Some(
                    create!(User {
                        name: profile.name.unwrap_or_default(),
                        email: email,
                    })
                    .await?,
                ))
            })
            .allow(|user: &User| !user.email.ends_with("@blocked.com")),
    );
    users_table(&app).await?;

    let social = fake(
        &app,
        Provider::GOOGLE,
        profile("g-1", "new@example.com", true),
    )
    .await;
    app.get("/auth/google/callback")
        .await
        .assert_redirect_to("/dashboard");
    drop(social);
    app.scope(async || {
        assert!(
            User::query()
                .filter(User::email.eq("new@example.com"))
                .exists()
                .await?
        );
        assert!(
            Account::query()
                .filter(Account::provider.eq(Provider::GOOGLE) & Account::provider_id.eq("g-1"))
                .exists()
                .await?
        );
        Ok::<(), laravel::Error>(())
    })
    .await?;

    let social = fake(
        &app,
        Provider::GOOGLE,
        profile("g-2", "x@blocked.com", true),
    )
    .await;
    app.get("/auth/google/callback")
        .await
        .assert_redirect_to("/login");
    drop(social);

    app.get("/auth/github/redirect").await.assert_status(404);
    let _denied = app
        .scope(async || social::fake().denied(Provider::GOOGLE))
        .await;
    app.get("/auth/google/callback")
        .await
        .assert_redirect_to("/login");
    Ok(())
}
