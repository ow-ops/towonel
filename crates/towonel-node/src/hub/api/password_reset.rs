use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use towonel_common::time::now_ms;
use tracing::warn;
use utoipa::ToSchema;

use crate::config::LDAP_PROVIDER_ID;
use crate::hub::auth::password;
use crate::hub::db::auth_tokens::NewAuthToken;

use super::verify::{form_page, hash_token, html_page, link_expired_page, mint_token};
use super::{
    AppState, error_response, internal_error, invalid_request, json_ok, may_send_account_mail,
};

/// Shorter than verification: a leaked reset link grants full account access.
const RESET_TTL_MS: i64 = 60 * 60 * 1000;

const PASSWORD_MIN_LEN: usize = 8;
const PASSWORD_MAX_LEN: usize = 128;

#[derive(Debug, Deserialize, ToSchema)]
pub(super) struct RequestRequest {
    email: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(super) struct ConfirmRequest {
    token: String,
    new_password: String,
}

#[utoipa::path(
    post,
    path = "/v1/auth/password/reset",
    tag = "auth",
    request_body = RequestRequest,
    responses((status = 200, description = "Always 200 — does not reveal whether the email exists")),
)]
pub(super) async fn post_request(
    State(state): State<Arc<AppState>>,
    axum::Json(body): axum::Json<RequestRequest>,
) -> Response {
    let email = body.email.trim();
    if !may_send_account_mail(&state, "reset", email).await {
        return generic_ok();
    }

    // Spawn the DB+SMTP work so the response time is independent of whether
    // the email exists, closing the user-enumeration timing oracle. OIDC-only
    // users (empty hash) qualify too: this is how they set a first password.
    if let Ok(Some(user)) = state.db.find_user_by_email(email).await
        && user.disabled_at_ms.is_none()
    {
        let state = Arc::clone(&state);
        let user_id = user.id.clone();
        let user_email = user.email;
        let directory_only = user.password_hash.is_empty();
        tokio::spawn(async move {
            // A local password on a directory-provisioned account would
            // outlive its removal from LDAP.
            if directory_only {
                match state.db.list_oauth_identities_for_user(&user_id).await {
                    Ok(ids) if ids.iter().any(|i| i.provider == LDAP_PROVIDER_ID) => return,
                    Ok(_) => {}
                    Err(e) => {
                        warn!(error = %e, "list_oauth_identities_for_user failed (reset)");
                        return;
                    }
                }
            }
            if let Err(e) = issue_and_send_reset(&state, &user_id, &user_email).await {
                warn!(error = %e, "issue_and_send_reset failed");
            }
        });
    }

    generic_ok()
}

async fn issue_and_send_reset(
    state: &Arc<AppState>,
    user_id: &str,
    email: &str,
) -> anyhow::Result<()> {
    let Some(mailer) = state.mailer.as_ref() else {
        return Ok(());
    };
    let now_ms_i = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    if let Err(e) = state
        .db
        .revoke_password_reset_tokens_for_user(user_id, now_ms_i)
        .await
    {
        warn!(error = %e, "revoke_password_reset_tokens_for_user failed");
    }
    let token = mint_token();
    state
        .db
        .insert_password_reset_token(NewAuthToken {
            id: &token.id,
            user_id,
            token_hash: &token.hash,
            expires_at_ms: now_ms_i.saturating_add(RESET_TTL_MS),
            now_ms: now_ms_i,
        })
        .await?;
    if let Err(e) = mailer.send_password_reset(email, &token.value).await {
        warn!(error = %e, "send_password_reset mail failed");
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/v1/auth/password/reset/confirm",
    tag = "auth",
    request_body = ConfirmRequest,
    responses(
        (status = 200, description = "Password updated"),
        (status = 400, description = "Invalid token or password"),
    ),
)]
pub(super) async fn post_confirm(
    State(state): State<Arc<AppState>>,
    axum::Json(body): axum::Json<ConfirmRequest>,
) -> Response {
    match reset_password(&state, &body).await {
        ResetOutcome::Ok => json_ok(serde_json::json!({"ok": true})),
        ResetOutcome::BadPassword(msg) => invalid_request(msg),
        ResetOutcome::InvalidToken => error_response(
            StatusCode::BAD_REQUEST,
            "token_invalid",
            "invalid or expired token",
        ),
        ResetOutcome::Internal => internal_error(),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct ConfirmQuery {
    token: String,
}

/// Where the mailed link leads on a hub without a console.
pub(super) async fn get_confirm(Query(q): Query<ConfirmQuery>) -> Response {
    form_page(
        "Choose a new password",
        "confirm/form",
        &q.token,
        "<input type=\"password\" name=\"new_password\" autocomplete=\"new-password\" \
         minlength=\"8\" maxlength=\"128\" required> ",
        "Set password",
    )
}

/// The browser's side of [`get_confirm`].
pub(super) async fn post_confirm_form(
    State(state): State<Arc<AppState>>,
    axum::Form(body): axum::Form<ConfirmRequest>,
) -> Response {
    match reset_password(&state, &body).await {
        ResetOutcome::Ok => html_page(
            StatusCode::OK,
            "Password updated",
            "You can sign in with your new password now.",
        ),
        ResetOutcome::BadPassword(msg) => {
            html_page(StatusCode::BAD_REQUEST, "Password not updated", msg)
        }
        ResetOutcome::InvalidToken => link_expired_page(),
        ResetOutcome::Internal => html_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "We couldn't update your password. Try again in a minute.",
        ),
    }
}

enum ResetOutcome {
    Ok,
    BadPassword(&'static str),
    InvalidToken,
    Internal,
}

async fn reset_password(state: &AppState, body: &ConfirmRequest) -> ResetOutcome {
    if let Err(msg) = validate_password(&body.new_password) {
        return ResetOutcome::BadPassword(msg);
    }
    let Some(hash) = hash_token(&body.token) else {
        return ResetOutcome::InvalidToken;
    };
    let now_ms_i = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let row = match state
        .db
        .find_active_password_reset_token(&hash, now_ms_i)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return ResetOutcome::InvalidToken,
        Err(e) => {
            warn!(error = %e, "find_active_password_reset_token failed");
            return ResetOutcome::Internal;
        }
    };
    let pw_hash = match password::hash(&body.new_password).await {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "password hash failed");
            return ResetOutcome::Internal;
        }
    };
    match state
        .db
        .consume_password_reset_and_set_password(&row.id, &row.user_id, &pw_hash, now_ms_i)
        .await
    {
        Ok(true) => ResetOutcome::Ok,
        Ok(false) => ResetOutcome::InvalidToken,
        Err(e) => {
            warn!(error = %e, "consume_password_reset_and_set_password failed");
            ResetOutcome::Internal
        }
    }
}

fn generic_ok() -> Response {
    json_ok(serde_json::json!({
        "ok": true,
        "message": "If that address has an account, we've sent a password reset link."
    }))
}

const fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.len() < PASSWORD_MIN_LEN {
        return Err("password too short");
    }
    if password.len() > PASSWORD_MAX_LEN {
        return Err("password too long");
    }
    Ok(())
}
