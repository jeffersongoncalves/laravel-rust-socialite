use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("social_accounts", |table| {
            table.id();
            // ponytail: no foreign key to users, the package migration may run before the app's.
            table.big_integer("user_id").index();
            table.string("provider");
            table.string("provider_id");
            table.text("token").nullable();
            table.text("refresh_token").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");
            table.unique(["provider", "provider_id"]);
        })
        .await
}
