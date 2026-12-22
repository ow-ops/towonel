//! LDAP username/password sign-in. A first successful bind creates the
//! account; who may sign in is decided by the directory search filter.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::Response;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use serde::Deserialize;
use tracing::warn;
use utoipa::ToSchema;

use crate::config::{LDAP_PROVIDER_ID, LdapConfig};
use crate::hub::db::users::UserRow;

use super::auth::{
    client_ip_key, enrolled_second_factors, forgive_login_failures, issue_login_challenge_response,
    issue_session_response, reauth_rate_limited, record_login_failure, validate_email,
};
use super::oidc::{AutoLink, maybe_auto_link, signup_via_oidc};
use super::signup_invites::now_ms_i64;
use super::{AppState, error_response, internal_error, unauthorized};

const LDAP_TIMEOUT: Duration = Duration::from_secs(10);
const SUCCESS: u32 = 0;
const INVALID_CREDENTIALS: u32 = 49;
const BUSY: u32 = 51;
const UNAVAILABLE: u32 = 52;
const USERNAME_MAX_LEN: usize = 256;
const PASSWORD_MAX_LEN: usize = 1024;

pub struct LdapRuntime {
    cfg: LdapConfig,
    /// Built from `ca_cert_path`; `None` uses the system roots.
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl LdapRuntime {
    pub fn new(cfg: LdapConfig) -> anyhow::Result<Self> {
        let tls = cfg
            .ca_cert_path
            .as_deref()
            .map(load_tls_config)
            .transpose()?;
        Ok(Self { cfg, tls })
    }

    pub fn display_name(&self) -> &str {
        &self.cfg.display_name
    }

    /// `Ok(None)` when the user is unknown, ambiguous, or the password is wrong.
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<DirectoryUser>> {
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(LDAP_TIMEOUT)
            .set_starttls(self.cfg.starttls);
        if let Some(tls) = &self.tls {
            settings = settings.set_config(Arc::clone(tls));
        }
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.cfg.url)
            .await
            .context("connect")?;
        ldap3::drive!(conn);
        let result = self.search_and_bind(&mut ldap, username, password).await;
        _ = ldap.unbind().await;
        result
    }

    async fn search_and_bind(
        &self,
        ldap: &mut Ldap,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<DirectoryUser>> {
        if let (Some(dn), Some(pw)) = (&self.cfg.bind_dn, &self.cfg.bind_password) {
            ldap.with_timeout(LDAP_TIMEOUT)
                .simple_bind(dn, pw)
                .await
                .context("service account bind")?
                .success()
                .context("service account bind")?;
        }

        let filter = user_filter(&self.cfg.user_filter, username);
        let attrs = [self.cfg.mail_attr.as_str(), self.cfg.id_attr.as_str()];
        let (entries, _) = ldap
            .with_timeout(LDAP_TIMEOUT)
            .search(&self.cfg.base_dn, Scope::Subtree, &filter, attrs)
            .await
            .context("user search")?
            .success()
            .context("user search")?;
        let entry = match entries.len() {
            0 => None,
            1 => entries.into_iter().next().map(SearchEntry::construct),
            n => {
                warn!(
                    matches = n,
                    "LDAP user filter matched more than one entry; refusing"
                );
                None
            }
        };

        // The search connection may be bound as the service account; this
        // re-bind is the actual password check. Without a match, bind a DN
        // that doesn't exist so unknown usernames cost the same round-trip.
        let Some(entry) = entry else {
            let decoy = format!("cn=towonel-no-such-user,{}", self.cfg.base_dn);
            _ = ldap
                .with_timeout(LDAP_TIMEOUT)
                .simple_bind(&decoy, password)
                .await;
            return Ok(None);
        };
        let bind = ldap
            .with_timeout(LDAP_TIMEOUT)
            .simple_bind(&entry.dn, password)
            .await
            .context("user bind")?;
        // Locked, expired or restricted accounts are refused with other codes;
        // answering those differently would confirm the username.
        match bind.rc {
            SUCCESS => {}
            BUSY | UNAVAILABLE => anyhow::bail!("user bind: {bind}"),
            INVALID_CREDENTIALS => return Ok(None),
            _ => {
                warn!(result = %bind, "directory refused the user bind");
                return Ok(None);
            }
        }

        let subject = attr_value(&entry, &self.cfg.id_attr).with_context(|| {
            format!(
                "entry has no {} attribute (TOWONEL_HUB_LDAP_ID_ATTR)",
                self.cfg.id_attr
            )
        })?;
        let email = attr_value(&entry, &self.cfg.mail_attr);
        Ok(Some(DirectoryUser { subject, email }))
    }
}

struct DirectoryUser {
    subject: String,
    email: Option<String>,
}

fn load_tls_config(path: &Path) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let what = format!("TOWONEL_HUB_LDAP_CA_CERT_PATH ({})", path.display());
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).with_context(|| what.clone())? {
        roots.add(cert.with_context(|| what.clone())?)?;
    }
    if roots.is_empty() {
        anyhow::bail!("{what} holds no certificates");
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "`{username}` is the filter placeholder, not a format arg"
)]
fn user_filter(template: &str, username: &str) -> String {
    template.replace("{username}", &ldap_escape(username))
}

/// First value of `name`, matched case-insensitively since servers may echo
/// a different case. Binary values (e.g. AD `objectGUID`) are hex-encoded.
fn attr_value(entry: &SearchEntry, name: &str) -> Option<String> {
    let text = entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map(|s| s.trim().to_string());
    let bin = || {
        entry
            .bin_attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.first())
            .map(hex::encode)
    };
    text.or_else(bin).filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize, ToSchema)]
pub(super) struct LdapLoginRequest {
    username: String,
    password: String,
}

#[utoipa::path(
    post,
    path = "/v1/auth/ldap/login",
    tag = "auth",
    request_body = LdapLoginRequest,
    responses(
        (status = 200, description = "Session issued, or `twofa_required` with a challenge token"),
        (status = 401, description = "Invalid credentials"),
        (status = 403, description = "Account disabled or directory entry has no usable email"),
        (status = 404, description = "LDAP sign-in is not enabled"),
        (status = 409, description = "A local account already uses the directory email"),
        (status = 429, description = "Too many failed attempts from this IP"),
        (status = 503, description = "Directory unreachable"),
    ),
)]
pub(super) async fn post_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<LdapLoginRequest>,
) -> Response {
    let Some(ldap) = state.ldap.clone() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "ldap_disabled",
            "LDAP sign-in is not enabled",
        );
    };
    let ip_key = client_ip_key(&state.trusted_proxies, &peer, &headers);
    if let Some(resp) = reauth_rate_limited(&state, &ip_key).await {
        return resp;
    }

    let username = body.username.trim();
    let limiter_key = format!("{LDAP_PROVIDER_ID}:{}", username.to_lowercase());
    // An empty password is an unauthenticated bind, which many servers
    // report as success.
    let malformed = username.is_empty()
        || username.len() > USERNAME_MAX_LEN
        || username.chars().any(char::is_control)
        || body.password.is_empty()
        || body.password.len() > PASSWORD_MAX_LEN;
    if malformed {
        record_login_failure(&state, &limiter_key, &ip_key).await;
        return unauthorized("invalid credentials");
    }

    let dir_user = match ldap.authenticate(username, &body.password).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            record_login_failure(&state, &limiter_key, &ip_key).await;
            return unauthorized("invalid credentials");
        }
        Err(e) => {
            warn!(error = format!("{e:#}"), "LDAP authentication failed");
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "ldap_unavailable",
                "the directory is unavailable; try again later",
            );
        }
    };
    forgive_login_failures(&state, &limiter_key, &ip_key).await;

    let user = match resolve_user(&state, &ldap, dir_user).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };
    let methods = match enrolled_second_factors(&state, &user.id).await {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    if methods.is_empty() {
        issue_session_response(&state, &user.id, &user.email, &user.role).await
    } else {
        issue_login_challenge_response(&state, &user.id, &methods).await
    }
}

/// The account linked to this directory entry, created on first sign-in.
async fn resolve_user(
    state: &Arc<AppState>,
    ldap: &LdapRuntime,
    dir: DirectoryUser,
) -> Result<UserRow, Response> {
    let email = dir
        .email
        .filter(|e| validate_email(e).is_ok())
        .map(|e| crate::hub::db::users::normalize_email(&e));

    let existing = state
        .db
        .find_oauth_identity(LDAP_PROVIDER_ID, &dir.subject)
        .await
        .map_err(|e| {
            warn!(error = %e, "find_oauth_identity failed (ldap)");
            internal_error()
        })?;

    let user_id = if let Some(ident) = existing {
        if email.is_some()
            && let Err(e) = state
                .db
                .touch_oauth_identity_email(
                    LDAP_PROVIDER_ID,
                    &dir.subject,
                    email.as_deref(),
                    now_ms_i64(),
                )
                .await
        {
            warn!(error = %e, "touch_oauth_identity_email failed (ldap)");
        }
        ident.user_id
    } else {
        let Some(email) = email else {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "no_email",
                "the directory entry has no usable email address",
            ));
        };
        // The directory vouches for the address, as an IdP's
        // email_verified would; merging is still opt-in.
        let linked = if ldap.cfg.trust_email {
            maybe_auto_link(
                state,
                LDAP_PROVIDER_ID,
                &dir.subject,
                Some(&email),
                Some(true),
            )
            .await
        } else {
            AutoLink::NoMatch
        };
        match linked {
            AutoLink::Linked(id) => id,
            AutoLink::Failed(why) => return Err(failure_response(why)),
            AutoLink::NoMatch => signup_via_oidc(
                state,
                LDAP_PROVIDER_ID,
                &dir.subject,
                &email,
                Some(true),
                None,
            )
            .await
            .map_err(failure_response)?,
        }
    };

    match state.db.find_user_by_id(&user_id).await {
        Ok(Some(u)) if u.disabled_at_ms.is_none() => Ok(u),
        Ok(Some(_)) => Err(failure_response("account_disabled")),
        Ok(None) => {
            warn!(user_id, "LDAP identity points at a missing user");
            Err(internal_error())
        }
        Err(e) => {
            warn!(error = %e, "find_user_by_id failed (ldap)");
            Err(internal_error())
        }
    }
}

fn failure_response(why: &'static str) -> Response {
    match why {
        "account_disabled" => {
            error_response(StatusCode::FORBIDDEN, why, "this account is disabled")
        }
        "email_taken" | "identity_in_use" | "provider_already_linked" => error_response(
            StatusCode::CONFLICT,
            why,
            "an account with this email already exists; ask an operator to link it",
        ),
        _ => internal_error(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn entry(attrs: &[(&str, &str)], bin: &[(&str, &[u8])]) -> SearchEntry {
        SearchEntry {
            dn: "uid=alice,ou=people,dc=example,dc=org".into(),
            attrs: attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), vec![(*v).to_string()]))
                .collect::<HashMap<_, _>>(),
            bin_attrs: bin
                .iter()
                .map(|(k, v)| ((*k).to_string(), vec![v.to_vec()]))
                .collect::<HashMap<_, _>>(),
        }
    }

    #[test]
    fn filter_escapes_username() {
        let f = user_filter("(&(objectClass=person)(uid={username}))", "a*)(uid=*");
        assert_eq!(f, r"(&(objectClass=person)(uid=a\2a\29\28uid=\2a))");
    }

    #[test]
    fn attr_lookup_ignores_case() {
        let e = entry(&[("entryuuid", "1234-abcd")], &[]);
        assert_eq!(attr_value(&e, "entryUUID").as_deref(), Some("1234-abcd"));
    }

    #[test]
    fn binary_attr_is_hex_encoded() {
        let e = entry(&[], &[("objectGUID", &[0xde, 0xad, 0xbe, 0xef])]);
        assert_eq!(attr_value(&e, "objectGUID").as_deref(), Some("deadbeef"));
    }

    #[test]
    fn missing_or_blank_attr_is_none() {
        let e = entry(&[("mail", "  ")], &[]);
        assert_eq!(attr_value(&e, "mail"), None);
        assert_eq!(attr_value(&e, "entryUUID"), None);
    }
}
