use sea_orm::{ConnectionTrait, DatabaseBackend};
use sea_orm_migration::prelude::*;

/// Tables cleaned up with their tenant, and the foreign key that did it.
const TABLES: &[(&str, &str)] = &[
    ("port_reservations", "fk_port_reservations_invite"),
    ("tenant_ownership", "fk_tenant_ownership_invite"),
    ("mesh_devices", "mesh_devices_tenant_id_fkey"),
    ("mesh_auth_keys", "mesh_auth_keys_tenant_id_fkey"),
    ("mesh_policies", "mesh_policies_tenant_id_fkey"),
];

/// The foreign keys to `invites` refuse tenants declared in `TOWONEL_TENANTS`,
/// which have no invite. Postgres gets the delete triggers `SQLite` already has.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DatabaseBackend::Postgres {
            return Ok(());
        }
        let deletes = TABLES
            .iter()
            .map(|(table, _)| format!("DELETE FROM {table} WHERE tenant_id = OLD.tenant_id;"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut statements: Vec<String> = TABLES
            .iter()
            .map(|(table, fk)| format!("ALTER TABLE {table} DROP CONSTRAINT {fk}"))
            .collect();
        statements.push(format!(
            "CREATE FUNCTION delete_tenant_rows() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN {deletes} RETURN NULL; END $$"
        ));
        statements.push(
            "CREATE TRIGGER invites_delete_tenant_rows AFTER DELETE ON invites \
             FOR EACH ROW EXECUTE FUNCTION delete_tenant_rows()"
                .to_string(),
        );
        run(manager, statements).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DatabaseBackend::Postgres {
            return Ok(());
        }
        let mut statements = vec![
            "DROP TRIGGER invites_delete_tenant_rows ON invites".to_string(),
            "DROP FUNCTION delete_tenant_rows()".to_string(),
        ];
        statements.extend(TABLES.iter().map(|(table, fk)| {
            format!(
                "ALTER TABLE {table} ADD CONSTRAINT {fk} FOREIGN KEY (tenant_id) \
                 REFERENCES invites(tenant_id) ON DELETE CASCADE"
            )
        }));
        run(manager, statements).await
    }
}

async fn run(manager: &SchemaManager<'_>, statements: Vec<String>) -> Result<(), DbErr> {
    for sql in statements {
        manager.get_connection().execute_unprepared(&sql).await?;
    }
    Ok(())
}
