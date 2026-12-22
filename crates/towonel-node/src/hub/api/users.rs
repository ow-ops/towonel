use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use tracing::warn;
use utoipa::ToSchema;

use crate::hub::auth::middleware::{OperatorPrincipal, Principal};
use crate::hub::db::admin_actions::NewAdminAction;
use crate::hub::db::users::UserRow;

use super::mesh::notify_mesh_change;
use super::signup_invites::{now_ms_i64, principal_actor, random_code};
use super::{
    AppState, Pagination, internal_error, invalid_request, json_ok, json_ok_paged, not_found,
    paginate, suspend_tenant,
};

#[derive(Debug, Serialize, ToSchema)]
struct UserEntry {
    id: String,
    email: String,
    role: String,
    disabled_at_ms: Option<i64>,
    created_at_ms: i64,
    /// Own port quota; `null` means the hub default applies.
    port_quota: Option<i64>,
}

impl From<UserRow> for UserEntry {
    fn from(u: UserRow) -> Self {
        Self {
            id: u.id,
            email: u.email,
            role: u.role,
            disabled_at_ms: u.disabled_at_ms,
            created_at_ms: u.created_at_ms,
            port_quota: u.port_quota,
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/users",
    tag = "users",
    params(
        ("limit" = Option<usize>, Query, description = "Page size; omit to return all"),
        ("offset" = Option<usize>, Query, description = "Page offset (default 0)"),
    ),
    responses((status = 200, description = "Users; total in X-Total-Count", body = [UserEntry])),
    security(("operator_key" = [])),
)]
pub(super) async fn list_users(
    State(state): State<Arc<AppState>>,
    _operator: OperatorPrincipal,
    Query(page): Query<Pagination>,
) -> Response {
    let rows = match state.db.list_users().await {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "list_users failed");
            return internal_error();
        }
    };
    let entries: Vec<UserEntry> = rows.into_iter().map(UserEntry::from).collect();
    let (entries, total) = paginate(entries, &page);
    json_ok_paged(entries, total)
}

#[utoipa::path(
    get,
    path = "/v1/users/{id}",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "User detail", body = UserEntry),
        (status = 404, description = "User not found"),
    ),
    security(("operator_key" = [])),
)]
pub(super) async fn get_user(
    State(state): State<Arc<AppState>>,
    _operator: OperatorPrincipal,
    Path(id): Path<String>,
) -> Response {
    match state.db.find_user_by_id(&id).await {
        Ok(Some(u)) => json_ok(UserEntry::from(u)),
        Ok(None) => not_found("user not found"),
        Err(e) => {
            warn!(error = %e, "find_user_by_id failed");
            internal_error()
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/users/{id}/disable",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "User disabled, their sessions revoked and their tunnels stopped"),
        (status = 400, description = "Cannot disable yourself"),
        (status = 404, description = "User does not exist"),
    ),
    security(("operator_key" = [])),
)]
pub(super) async fn post_user_disable(
    State(state): State<Arc<AppState>>,
    OperatorPrincipal(actor): OperatorPrincipal,
    Path(id): Path<String>,
) -> Response {
    if let Principal::User(ref u) = actor
        && u.id == id
    {
        return invalid_request("cannot disable yourself");
    }

    let now = now_ms_i64();
    match state.db.disable_user(&id, now).await {
        Ok(true) => {}
        Ok(false) => return not_found("user does not exist"),
        Err(e) => {
            warn!(error = %e, "disable_user failed");
            return internal_error();
        }
    }
    if let Err(e) = state.db.delete_sessions_for_user(&id).await {
        warn!(error = %e, "delete_sessions_for_user failed");
    }
    // Their rows stay, so enabling the user brings the tunnels back.
    let guard = state.invite_lock.lock().await;
    match state.db.list_tenants_for_user(&id).await {
        Ok(tenants) => {
            for tenant in tenants {
                suspend_tenant(&state, tenant);
            }
        }
        Err(e) => {
            warn!(error = %e, "list_tenants_for_user failed");
            return internal_error();
        }
    }
    drop(guard);

    let (actor_kind, actor_user_id) = principal_actor(&actor);
    if let Err(e) = state
        .db
        .insert_admin_action(NewAdminAction {
            id: &random_code(16),
            actor_user_id: actor_user_id.as_deref(),
            actor_kind,
            action: "user.disable",
            target_kind: "user",
            target_id: Some(&id),
            metadata: None,
            now_ms: now,
        })
        .await
    {
        warn!(error = %e, "insert_admin_action failed");
    }

    json_ok(serde_json::json!({"ok": true}))
}

#[utoipa::path(
    post,
    path = "/v1/users/{id}/enable",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "User enabled and their tunnels restored; enabling an active user is a no-op"),
        (status = 404, description = "User not found"),
    ),
    security(("operator_key" = [])),
)]
pub(super) async fn post_user_enable(
    State(state): State<Arc<AppState>>,
    OperatorPrincipal(actor): OperatorPrincipal,
    Path(id): Path<String>,
) -> Response {
    let now = now_ms_i64();
    match state.db.enable_user(&id, now).await {
        Ok(true) => {}
        Ok(false) => return not_found("user not found"),
        Err(e) => {
            warn!(error = %e, "enable_user failed");
            return internal_error();
        }
    }
    if let Err(e) = restore_tenants(&state, &id).await {
        warn!(error = %e, "restoring the user's tenants failed");
        return internal_error();
    }

    let (actor_kind, actor_user_id) = principal_actor(&actor);
    if let Err(e) = state
        .db
        .insert_admin_action(NewAdminAction {
            id: &random_code(16),
            actor_user_id: actor_user_id.as_deref(),
            actor_kind,
            action: "user.enable",
            target_kind: "user",
            target_id: Some(&id),
            metadata: None,
            now_ms: now,
        })
        .await
    {
        warn!(error = %e, "insert_admin_action failed");
    }

    json_ok(serde_json::json!({"ok": true}))
}

async fn restore_tenants(state: &AppState, user_id: &str) -> anyhow::Result<()> {
    crate::hub::reload_tenants(state).await?;
    for tenant in state.db.list_tenants_for_user(user_id).await? {
        notify_mesh_change(state, tenant);
    }
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub(super) struct SetPortQuotaRequest {
    /// Max port reservations across the user's tenants; `null` restores the hub default.
    port_quota: Option<i64>,
}

#[utoipa::path(
    put,
    path = "/v1/users/{id}/port-quota",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    request_body = SetPortQuotaRequest,
    responses(
        (status = 200, description = "Quota updated", body = UserEntry),
        (status = 400, description = "Negative quota"),
        (status = 404, description = "User not found"),
    ),
    security(("operator_key" = [])),
)]
pub(super) async fn put_user_port_quota(
    State(state): State<Arc<AppState>>,
    OperatorPrincipal(actor): OperatorPrincipal,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<SetPortQuotaRequest>,
) -> Response {
    if body.port_quota.is_some_and(|q| q < 0) {
        return invalid_request("port_quota must be 0 or greater");
    }

    let now = now_ms_i64();
    match state
        .db
        .set_user_port_quota(&id, body.port_quota, now)
        .await
    {
        Ok(true) => {}
        Ok(false) => return not_found("user not found"),
        Err(e) => {
            warn!(error = %e, "set_user_port_quota failed");
            return internal_error();
        }
    }

    let (actor_kind, actor_user_id) = principal_actor(&actor);
    if let Err(e) = state
        .db
        .insert_admin_action(NewAdminAction {
            id: &random_code(16),
            actor_user_id: actor_user_id.as_deref(),
            actor_kind,
            action: "user.port_quota.set",
            target_kind: "user",
            target_id: Some(&id),
            metadata: Some(serde_json::json!({"port_quota": body.port_quota})),
            now_ms: now,
        })
        .await
    {
        warn!(error = %e, "insert_admin_action failed");
    }

    match state.db.find_user_by_id(&id).await {
        Ok(Some(u)) => json_ok(UserEntry::from(u)),
        Ok(None) => not_found("user not found"),
        Err(e) => {
            warn!(error = %e, "find_user_by_id failed");
            internal_error()
        }
    }
}
