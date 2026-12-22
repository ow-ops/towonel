mod acme_account;
mod agent_refresh;
mod api_keys;
mod auth;
mod bootstrap;
mod entries;
mod invites;
mod ldap;
mod mesh;
mod metrics_handler;
pub(in crate::hub) mod oidc;
mod openapi;
mod passkey;
mod password_reset;
mod ports;
mod signup_invites;
mod twofa;
mod users;
mod verify;

pub use ldap::LdapRuntime;
pub use oidc::{OidcRuntimes, build_runtimes as build_oidc_runtimes};

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast};
use tower_http::ServiceBuilderExt;
use tower_http::classify::ServerErrorsFailureClass;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::MakeRequestUuid;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use towonel_common::config_entry::ConfigPayload;
use towonel_common::identity::TenantId;
use towonel_common::invite::{INVITE_ID_LEN, InviteHashKey};
use towonel_common::kek::HubKek;
use towonel_common::ownership::OwnershipPolicy;
use towonel_common::routing::{ConfigState, RouteTable};
use towonel_common::topology::{Topology, TopologyEdge};

use crate::edge::hub_client::PublishedTopology;
use tracing::Level;

use super::auth::middleware::OperatorPrincipal;
use super::db;
use super::metrics::HubMetrics;
use super::signing::HubSigner;
use db::Db;

pub(super) use towonel_common::CBOR_CONTENT_TYPE;
pub(super) use towonel_common::JSON_CONTENT_TYPE;

/// Protocol version supported by this hub. Single source of truth lives in
/// `towonel-common` next to the decode checks that enforce it.
pub const PROTOCOL_VERSION: u16 = towonel_common::config_entry::CONFIG_PAYLOAD_VERSION;

/// Upper bound on any request body accepted by the hub API.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// Freshness window for signed heartbeat/edge-subscribe requests. A request
/// outside ±`MAX_CLOCK_SKEW_MS` is rejected outright.
const MAX_CLOCK_SKEW_MS: u64 = 60_000;

/// Bound on the replay-nonce cache. Entries are also evicted by TTL; the cap
/// only matters under extreme traffic.
pub const MAX_NONCE_ENTRIES: u64 = 10_000;

/// Replay-protection cache for `(node_id, ts_ms)` pairs. TTL is 2× the
/// freshness window so any in-window retry is caught.
pub type NonceCache = moka::future::Cache<([u8; 32], u64), ()>;

/// Construct an empty nonce cache with the project-wide cap and TTL.
#[must_use]
pub fn new_nonce_cache() -> NonceCache {
    moka::future::Cache::builder()
        .max_capacity(MAX_NONCE_ENTRIES)
        .time_to_live(Duration::from_millis(MAX_CLOCK_SKEW_MS * 2))
        .build()
}

/// Counter per `agent_id`; key auto-expires after 60s. `u32` (not `u8`) so
/// the counter cannot wrap inside the TTL window and let another burst
/// through.
pub type RefreshLimiter = moka::future::Cache<[u8; 32], Arc<std::sync::atomic::AtomicU32>>;

pub const AGENT_REFRESH_MAX_PER_MIN: u32 = 10;

#[must_use]
pub fn new_refresh_limiter() -> RefreshLimiter {
    moka::future::Cache::builder()
        .max_capacity(MAX_NONCE_ENTRIES)
        .time_to_live(Duration::from_mins(1))
        .build()
}

/// Count a request against `key` (a tenant, agent or device id); `false` once
/// it made more than `max` in the last minute.
pub async fn within_rate_limit(state: &AppState, key: [u8; 32], max: u32) -> bool {
    let counter = state
        .refresh_limiter
        .get_with(key, async {
            Arc::new(std::sync::atomic::AtomicU32::new(0))
        })
        .await;
    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < max
}

/// Failure counter; cache TTL is the lockout window.
pub type LoginLimiter = moka::future::Cache<String, Arc<std::sync::atomic::AtomicU32>>;

pub const LOGIN_MAX_FAILURES: u32 = 10;
pub const LOGIN_LOCKOUT_WINDOW_SECS: u64 = 15 * 60;

/// Per-challenge counter. At [`TWOFA_MAX_ATTEMPTS_PER_CHALLENGE`] failures
/// the verify handler consumes the challenge so a stolen password can't
/// brute-force the 6-digit space inside the challenge TTL.
pub type TwoFaAttemptLimiter = moka::future::Cache<String, Arc<std::sync::atomic::AtomicU32>>;

pub const TWOFA_MAX_ATTEMPTS_PER_CHALLENGE: u32 = 5;

/// Attempts per lockout window across all of a user's challenges and IPs.
pub const TWOFA_MAX_ATTEMPTS_PER_USER: u32 = 20;

#[must_use]
pub fn new_twofa_attempt_limiter() -> TwoFaAttemptLimiter {
    moka::future::Cache::builder()
        .max_capacity(10_000)
        .time_to_live(Duration::from_secs(LOGIN_LOCKOUT_WINDOW_SECS))
        .build()
}

pub type PasskeyRegStates = moka::future::Cache<String, webauthn_rs::prelude::PasskeyRegistration>;
pub type PasskeyAuthStates =
    moka::future::Cache<String, (String, webauthn_rs::prelude::PasskeyAuthentication)>;

const PASSKEY_CHALLENGE_TTL_SECS: u64 = 5 * 60;

#[must_use]
pub fn new_passkey_reg_states() -> PasskeyRegStates {
    moka::future::Cache::builder()
        .max_capacity(10_000)
        .time_to_live(Duration::from_secs(PASSKEY_CHALLENGE_TTL_SECS))
        .build()
}

#[must_use]
pub fn new_passkey_auth_states() -> PasskeyAuthStates {
    moka::future::Cache::builder()
        .max_capacity(10_000)
        .time_to_live(Duration::from_secs(PASSKEY_CHALLENGE_TTL_SECS))
        .build()
}

/// Compute the PHC hash that login uses as a fall-back verify target when
/// the supplied email does not exist (or is disabled). Spending the same
/// argon2 CPU on those paths closes the user-enumeration timing oracle.
pub async fn compute_login_sentinel_hash() -> anyhow::Result<String> {
    super::auth::password::hash("\0towonel-login-sentinel\0").await
}

/// Account mails per address and [`LOGIN_LOCKOUT_WINDOW_SECS`].
const ACCOUNT_MAILS_MAX: u32 = 3;

/// Count an account mail requested for `email`, registered or not; `false` once
/// it had enough of them.
pub(super) async fn may_send_account_mail(state: &AppState, kind: &str, email: &str) -> bool {
    let sent = state
        .account_mail_limiter
        .get_with(format!("{kind} {}", email.to_lowercase()), async {
            Arc::default()
        })
        .await;
    sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < ACCOUNT_MAILS_MAX
}

#[must_use]
pub fn new_login_limiter() -> LoginLimiter {
    moka::future::Cache::builder()
        .max_capacity(10_000)
        .time_to_live(Duration::from_secs(LOGIN_LOCKOUT_WINDOW_SECS))
        .build()
}

/// Shared application state for all axum handlers.
#[expect(
    clippy::struct_excessive_bools,
    reason = "operator switches from HubConfig, one per TOWONEL_HUB_* flag"
)]
pub struct AppState {
    pub db: Db,
    pub route_tx: broadcast::Sender<RouteTable>,
    /// Mutable ownership policy. Invite redemption inserts new tenants at
    /// runtime; the route table rebuilds pull from this same policy.
    /// Copy-on-write via `ArcSwap`: readers do a pointer-bump `.load()`;
    /// writers clone, mutate, and `.store()` a new `Arc`. Serialization
    /// across concurrent writers is provided by `invite_lock` — every
    /// `policy_update` call site must hold it, otherwise a concurrent
    /// create + delete will drop the newer tenant from the snapshot.
    pub policy: ArcSwap<OwnershipPolicy>,
    /// The operator-configured part of `policy`, which a reload starts from.
    pub static_policy: OwnershipPolicy,
    /// Identity information (`node_id`, edge info, version).
    pub identity: super::HubIdentity,
    /// Bearer token protecting operator-only endpoints.
    pub operator_api_key: zeroize::Zeroizing<String>,
    /// Public URL of the hub (e.g. "<https://node.towonel.example.eu:8443>").
    pub public_url: String,
    /// `Secure` flag on auth cookies. Computed once from `public_url`
    /// so per-response checks can't drift.
    pub use_secure_cookies: bool,
    /// Serializes every mutator of [`AppState::policy`] (invite create +
    /// invite revoke + tenant delete) so the copy-on-write snapshots can't
    /// race-stomp each other. Despite the historical name this is the
    /// global policy lock — keep adding new callers here, not bypassing it.
    pub invite_lock: Mutex<()>,
    /// Prometheus metrics surface exposed on `/metrics`.
    pub metrics: HubMetrics,
    /// `true` while this hub is the active leader. Standbys report not-ready
    /// on `/v1/readyz` and skip singleton work. Set by the leader-election
    /// task; always `true` for `SQLite` or when election is disabled.
    pub is_leader: Arc<std::sync::atomic::AtomicBool>,
    /// Operator secret used to keyed-hash invite secrets before persistence.
    pub invite_hash_key: Arc<InviteHashKey>,
    /// Replay cache for signed agent → hub requests (`/agent/refresh`),
    /// keyed by `(node_id, ts_ms)`. The auth domain in the signed message
    /// is endpoint-specific so cross-replay across endpoints is impossible;
    /// this cache only catches in-endpoint replays within the ±60s freshness
    /// window.
    pub signed_request_nonces: NonceCache,
    /// Serializes the check+insert window for `UpsertTcpService`.
    pub tcp_port_lock: Mutex<()>,
    /// Same role as `tcp_port_lock` but for `UpsertUdpService`. UDP ports
    /// live in their own namespace at the OS so a separate lock keeps the
    /// fast path independent of TCP claims.
    pub udp_port_lock: Mutex<()>,
    pub signer: Arc<HubSigner>,
    /// At-rest KEK: seals signing keys and TOTP secrets.
    pub kek: Arc<HubKek>,
    pub refresh_limiter: RefreshLimiter,
    /// Failed logins per account and client IP: what a successful login takes
    /// back from `ip_login_limiter`, which is what blocks. A lockout per account
    /// would let any third party pin a known one by sending wrong passwords.
    pub login_limiter: LoginLimiter,
    /// Verification and reset mails requested per address.
    pub account_mail_limiter: LoginLimiter,
    /// Per-client-IP counter for failed logins. Trips lockout when an IP
    /// crosses [`LOGIN_MAX_FAILURES`] in the window; legitimate users from
    /// other IPs are unaffected.
    pub ip_login_limiter: LoginLimiter,
    /// PHC hash of a fixed sentinel, computed once at startup. Used to make
    /// the user-not-found and user-disabled paths spend the same argon2 CPU
    /// as a real verify, closing a user-enumeration timing oracle.
    pub login_sentinel_hash: String,
    pub twofa_attempt_limiter: TwoFaAttemptLimiter,
    pub live_edges: Arc<super::live_edges::LiveEdges>,
    /// The edge set pushed to edges and on to their agents. See
    /// [`publish_topology`].
    pub topology: crate::edge::hub_client::TopologyTx,
    pub live_agents: Arc<super::live_agents::LiveAgents>,
    /// Fed via [`trigger_route_rebuild`]; drained by the coalescer task.
    pub route_rebuild_notify: Arc<tokio::sync::Notify>,
    /// Tenants whose mesh devices changed; drives netmap streams.
    pub mesh_changes: broadcast::Sender<towonel_common::identity::TenantId>,
    pub web_enabled: bool,
    /// Web console base URL for user-facing links; falls back to `public_url`.
    pub console_url: Option<String>,
    pub mesh_dns_domain: String,
    pub mesh_exit_nodes_enabled: bool,
    pub mailer: Option<super::mail::SharedMailer>,
    pub ports_require_reservation: bool,
    /// Per-user port reservation quota. `0` means unlimited.
    pub user_port_quota: i64,
    /// Quota stored on new accounts; `None` leaves them on `user_port_quota`.
    pub new_user_port_quota: Option<i64>,
    pub signup_open: bool,
    /// Largest UDP port range a tenant may claim in one `UpsertUdpServiceRange`.
    pub max_udp_port_range: u16,
    /// Port → (tenant, service) index, computed without the liveness filter
    /// so an offline agent's reservation still blocks another tenant from
    /// claiming the port. Read by `find_port_conflict` under the
    /// per-protocol locks; refreshed by `rebuild_and_broadcast_routes`.
    pub port_index: ArcSwap<PortIndex>,
    /// The entry log, replayed once and then kept current by the write path.
    /// See [`sync_config`].
    pub config: tokio::sync::RwLock<CachedConfig>,
    /// Cached port reservations for per-edge listener filtering. Refreshed on
    /// each route rebuild so the per-edge broadcast fan-out reads this snapshot
    /// instead of querying the DB once per edge per broadcast.
    pub port_reservations: ArcSwap<Vec<super::db::port_reservations::PortReservationRow>>,
    /// Configured OIDC providers (one runtime per provider). Empty means
    /// no OIDC providers are advertised on `/v1/auth/providers`.
    pub oidc: OidcRuntimes,
    pub ldap: Option<Arc<LdapRuntime>>,
    pub webauthn: Arc<webauthn_rs::Webauthn>,
    pub passkey_reg_states: PasskeyRegStates,
    pub passkey_auth_states: PasskeyAuthStates,
    pub tls: Option<crate::config::TlsConfig>,
    /// CIDRs allowed to set `X-Forwarded-For`. Empty = trust the direct peer
    /// IP only (fail-closed default).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Per-IP rate limit applied to the public auth/bootstrap surface.
    pub rate_limit: crate::config::RateLimitConfig,
}

#[derive(Default, Clone)]
pub struct PortIndex {
    pub tcp:
        std::collections::BTreeMap<u16, (towonel_common::identity::TenantId, std::string::String)>,
    pub udp:
        std::collections::BTreeMap<u16, (towonel_common::identity::TenantId, std::string::String)>,
}

/// [`ConfigState`] plus the entry-log version it reflects.
#[derive(Default)]
pub struct CachedConfig {
    pub state: ConfigState,
    pub version: u64,
}

/// Materialize the per-protocol `listen_port → (tenant, service)` map.
/// Independent of agent liveness so a reconnecting agent's port reservation
/// persists across blips.
///
/// `suspended` tenants keep their ports for when their owner is enabled again.
fn build_port_index(
    config: &ConfigState,
    policy: &OwnershipPolicy,
    suspended: &HashSet<TenantId>,
) -> PortIndex {
    let holds = |tenant| policy.is_known_tenant(tenant) || suspended.contains(tenant);
    let mut idx = PortIndex::default();
    for (tenant, service, port) in config.tcp_services() {
        if holds(tenant) {
            idx.tcp
                .entry(port)
                .or_insert_with(|| (*tenant, service.to_string()));
        }
    }
    for (tenant, service, start, end) in config.udp_services() {
        if holds(tenant) {
            for port in start..=end {
                idx.udp
                    .entry(port)
                    .or_insert_with(|| (*tenant, service.to_string()));
            }
        }
    }
    idx
}

impl AppState {
    /// Copy-on-write mutator for the ownership policy. Clones the current
    /// snapshot, applies `mutate`, and stores the new `Arc`. Concurrent
    /// writers race like last-writer-wins; callers that need serialization
    /// (check-then-register) hold `invite_lock` for the whole window.
    pub fn policy_update(&self, mutate: impl FnOnce(&mut OwnershipPolicy)) {
        let current = self.policy.load_full();
        let mut next = (*current).clone();
        mutate(&mut next);
        self.policy.store(Arc::new(next));
    }
}

/// Publish the current edge set if it changed: the colocated edge plus every
/// edge with a live link. Call after any change to `live_edges`.
///
/// `held` is the newest version an edge that just connected reported. The
/// version published is above it, so receivers that compare versions take
/// this hub's set over one from an earlier hub.
pub fn publish_topology(state: &AppState, held: u64) {
    /// Versions track the clock, so one further ahead than this is not real.
    const MAX_HELD_VERSION_LEAD_MS: u64 = 24 * 60 * 60 * 1000;

    state.topology.send_if_modified(|current| {
        // Read inside the closure: two edges connecting at once would
        // otherwise each publish the set as it was before the other.
        let edges = topology_edges(state);
        if current.as_ref().is_some_and(|p| p.topology.edges == edges) {
            return false;
        }
        // An edge reporting a version from the far future must not pin ours.
        let now = towonel_common::time::now_ms();
        let held = held.min(now.saturating_add(MAX_HELD_VERSION_LEAD_MS));
        // The clock is the floor: it is all that orders this hub's sets after
        // an earlier hub's when every edge restarted with it and reported nothing.
        let version = current
            .as_ref()
            .map_or(held, |p| p.topology.version.max(held))
            .saturating_add(1)
            .max(now);
        let topology = Topology { version, edges };
        match state.signer.sign_topology(&topology) {
            Ok(signed) => {
                *current = Some(Arc::new(PublishedTopology { topology, signed }));
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "signing the edge set failed; keeping the previous one");
                false
            }
        }
    });
}

fn topology_edges(state: &AppState) -> Vec<TopologyEdge> {
    let mut edges: Vec<TopologyEdge> = state
        .identity
        .edge_node_id
        .map(|id| TopologyEdge {
            id,
            addresses: state.identity.edge_iroh_addresses.clone(),
            tls_addresses: state.identity.edge_tls_addresses.clone(),
            region: state.identity.edge_region.clone(),
        })
        .into_iter()
        .collect();
    for (edge_id, addresses, _, _, region) in state.live_edges.snapshot() {
        if let Ok(id) = iroh::EndpointId::from_bytes(&edge_id)
            && !edges.iter().any(|e| e.id == id)
        {
            edges.push(TopologyEdge {
                id,
                addresses,
                tls_addresses: state.live_edges.tls_endpoints(&edge_id),
                region,
            });
        }
    }
    edges.sort_by_key(|e| *e.id.as_bytes());
    edges
}

/// Wake the rebuild coalescer. Bursts collapse into a single rebuild.
pub fn trigger_route_rebuild(state: &AppState) {
    state.route_rebuild_notify.notify_one();
}

/// Reload [`AppState::config`] and the port index if the entry log changed
/// underneath them: at startup, or after writes that went through another hub
/// replica.
pub async fn sync_config(state: &AppState) -> anyhow::Result<()> {
    // Shared lock for the common case; callers are on request paths.
    if state.db.entry_log_version().await? == state.config.read().await.version {
        return Ok(());
    }
    let mut cached = state.config.write().await;
    // Read before the rows: an insert landing in between leaves the version
    // behind, and the next sync reloads again.
    let version = state.db.entry_log_version().await?;
    if version == cached.version {
        return Ok(());
    }
    replay_config(state, &mut cached, version).await?;
    drop(cached);
    Ok(())
}

/// [`sync_config`] without the version check, after the policy was reloaded:
/// the port index is built from both.
pub async fn reload_config(state: &AppState) -> anyhow::Result<()> {
    let mut cached = state.config.write().await;
    let version = state.db.entry_log_version().await?;
    replay_config(state, &mut cached, version).await?;
    drop(cached);
    Ok(())
}

async fn replay_config(
    state: &AppState,
    cached: &mut CachedConfig,
    version: u64,
) -> anyhow::Result<()> {
    let rows = state.db.get_all_payloads().await?;
    let mut config = ConfigState::default();
    for (tenant_id, payload_cbor) in &rows {
        match ConfigPayload::decode_trusted(tenant_id, payload_cbor) {
            Ok(payload) => config.apply(&payload),
            Err(e) => tracing::warn!(
                tenant = %tenant_id,
                error = %e,
                "skipping entry that failed to decode"
            ),
        }
    }
    // Under the policy lock, so a tenant deleted meanwhile is not put back.
    let policy_guard = state.invite_lock.lock().await;
    let mut suspended: HashSet<TenantId> = state
        .db
        .list_tenants_of_disabled_users()
        .await?
        .into_iter()
        .collect();
    for removed in state.db.list_tenant_removals().await? {
        suspended.remove(&removed);
    }
    state.port_index.store(Arc::new(build_port_index(
        &config,
        &state.policy.load(),
        &suspended,
    )));
    drop(policy_guard);
    *cached = CachedConfig {
        state: config,
        version,
    };
    Ok(())
}

/// The route table for the current config, policy and live agents.
pub async fn current_route_table(state: &AppState) -> anyhow::Result<RouteTable> {
    sync_config(state).await?;
    let policy = state.policy.load();
    let live = state.live_agents.snapshot();
    let cached = state.config.read().await;
    Ok(RouteTable::from_state(&cached.state, &policy, Some(&live)))
}

/// Refresh the cached port-reservation snapshot read by per-edge listener
/// filtering. One DB query shared across every edge's broadcast.
pub async fn refresh_port_reservations(state: &Arc<AppState>) -> anyhow::Result<()> {
    let reservations = state.db.list_port_reservations(None).await?;
    state.port_reservations.store(Arc::new(reservations));
    Ok(())
}

/// Apply one already-verified service op to the cached port index in place,
/// avoiding a full-table replay on the write path. `rcu` retries on a
/// concurrent store so a racing TCP and UDP claim — separate locks, shared
/// `ArcSwap` — can't clobber each other's map.
pub fn apply_port_index_delta(
    state: &AppState,
    tenant: towonel_common::identity::TenantId,
    op: &towonel_common::config_entry::ConfigOp,
) {
    use towonel_common::config_entry::ConfigOp;
    state.port_index.rcu(|cur| {
        let mut idx = (**cur).clone();
        match op {
            ConfigOp::UpsertTcpService {
                service,
                listen_port,
            } => {
                idx.tcp.retain(|_, (t, s)| !(*t == tenant && s == service));
                idx.tcp.insert(*listen_port, (tenant, service.clone()));
            }
            ConfigOp::DeleteTcpService { service } => {
                idx.tcp.retain(|_, (t, s)| !(*t == tenant && s == service));
            }
            ConfigOp::UpsertUdpService {
                service,
                listen_port,
                ..
            } => {
                idx.udp.retain(|_, (t, s)| !(*t == tenant && s == service));
                idx.udp.insert(*listen_port, (tenant, service.clone()));
            }
            ConfigOp::UpsertUdpServiceRange {
                service,
                port_start,
                port_end,
                ..
            } => {
                idx.udp.retain(|_, (t, s)| !(*t == tenant && s == service));
                for port in *port_start..=*port_end {
                    idx.udp.insert(port, (tenant, service.clone()));
                }
            }
            ConfigOp::DeleteUdpService { service } => {
                idx.udp.retain(|_, (t, s)| !(*t == tenant && s == service));
            }
            _ => {}
        }
        Arc::new(idx)
    });
}

/// Drop every port claim owned by `tenant` from the cached index. Used when an
/// operator removes a tenant, without a full rescan.
pub fn remove_tenant_from_port_index(
    state: &AppState,
    tenant: &towonel_common::identity::TenantId,
) {
    state.port_index.rcu(|cur| {
        let mut idx = (**cur).clone();
        idx.tcp.retain(|_, (t, _)| t != tenant);
        idx.udp.retain(|_, (t, _)| t != tenant);
        Arc::new(idx)
    });
}

/// Stop serving a removed `tenant` and free its ports. The caller holds
/// [`AppState::invite_lock`].
pub fn withdraw_tenant(state: &AppState, tenant: TenantId) {
    remove_tenant_from_port_index(state, &tenant);
    suspend_tenant(state, tenant);
}

/// Stop serving `tenant`, which keeps its ports. The caller holds
/// [`AppState::invite_lock`].
pub fn suspend_tenant(state: &AppState, tenant: TenantId) {
    state.policy_update(|p| p.remove(&tenant));
    mesh::notify_mesh_change(state, tenant);
    trigger_route_rebuild(state);
}

/// Build the route table from policy + entries + live agents and broadcast.
/// Driven by the coalescer in `hub::Hub::run`; everything else funnels through
/// [`trigger_route_rebuild`]. The port index is maintained incrementally on
/// the write path, not here, so it has a single writer.
pub async fn rebuild_and_broadcast_routes(state: &Arc<AppState>) -> anyhow::Result<()> {
    let table = current_route_table(state).await?;

    // Refresh the reservation snapshot before fan-out so every edge's
    // listener filtering reads it instead of querying the DB per broadcast.
    if let Err(e) = refresh_port_reservations(state).await {
        tracing::warn!(error = %e, "failed to refresh port reservations before broadcast");
    }

    if state.route_tx.send(table).is_err() {
        tracing::debug!("route broadcast: no active subscribers");
    }
    Ok(())
}

/// Build the axum router with a per-IP rate limiter on the public surface.
pub fn router(state: Arc<AppState>) -> Router {
    build_router(state, /* rate_limit */ true)
}

/// Router for the private health/metrics listener. Bound to a separate port
/// so `/metrics` isn't exposed on the public API and scrape traffic doesn't
/// show up in `towonel_hub_requests_total`.
pub fn health_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler::metrics))
        .with_state(state)
}

/// Build the router without the rate limiter. Used by integration tests
/// which hammer the same 127.0.0.1 loopback with many requests per second.
#[cfg(test)]
pub fn router_unlimited(state: Arc<AppState>) -> Router {
    build_router(state, false)
}

fn build_router(state: Arc<AppState>, rate_limit: bool) -> Router {
    let operator_routes = operator_routes(&state);
    let invites_routes = invites_routes();
    let rate_limited_public = maybe_rate_limit(
        rate_limited_routes(state.web_enabled),
        rate_limit,
        state.trusted_proxies.clone().into(),
        state.rate_limit,
    );
    let signed_public = signed_public_routes();
    let web_admin = web_admin_routes(state.web_enabled);
    // `/v1/health` is intentionally public — load balancers and uptime
    // monitors probe it without credentials. Everything operator-shaped
    // (including `/v1/edges`, which leaks the iroh endpoint topology of the
    // deployment) lives under the operator-auth router below.
    let unlimited_public = Router::new()
        .route("/v1/health", get(entries::health))
        .route("/v1/readyz", get(entries::readyz))
        .route("/v1/acme/account", get(acme_account::get_acme_account));

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|req: &axum::http::Request<_>| {
            let request_id = req
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .map_or_else(|| "-".to_string(), ToString::to_string);
            let span = tracing::info_span!(
                "http",
                otel.kind = "server",
                method = %req.method(),
                // No query: it carries verification tokens and OIDC codes.
                uri = %req.uri().path(),
                // Filled in by `record_request_metric` once the route is matched
                // — the low-cardinality template, e.g. /v1/tenants/{id}/entries.
                http.route = tracing::field::Empty,
                request_id = %request_id,
            );
            towonel_common::telemetry::set_parent_from_headers(&span, req.headers());
            span
        })
        .on_response(DefaultOnResponse::new().level(Level::DEBUG))
        // A 503 tells the caller to retry; it is not a fault in the hub.
        .on_failure(
            |class: ServerErrorsFailureClass, latency: Duration, span: &tracing::Span| {
                let latency = format_args!("{} ms", latency.as_millis());
                if matches!(
                    class,
                    ServerErrorsFailureClass::StatusCode(StatusCode::SERVICE_UNAVAILABLE)
                ) {
                    tracing::warn!(parent: span, classification = %class, %latency, "response failed");
                } else {
                    tracing::error!(parent: span, classification = %class, %latency, "response failed");
                }
            },
        );
    let correlated = tower::ServiceBuilder::new()
        .set_x_request_id(MakeRequestUuid)
        .layer(trace_layer)
        .propagate_x_request_id()
        .into_inner();

    let tenant_member = tenant_member_routes();
    Router::new()
        .merge(rate_limited_public)
        .merge(signed_public)
        .merge(unlimited_public)
        .merge(operator_routes)
        .merge(invites_routes)
        .merge(web_admin)
        .merge(tenant_member)
        // Schema only, no secrets: mounted unconditionally, outside auth.
        .merge(openapi::swagger_ui())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            record_request_metric,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(correlated)
        .with_state(state)
}

fn operator_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/tenants/{id}", delete(entries::delete_tenant))
        .route("/v1/ports", get(ports::list_all_ports))
        .route("/v1/edges", get(entries::list_edges))
        .layer(middleware::from_extractor_with_state::<
            OperatorPrincipal,
            Arc<AppState>,
        >(state.clone()))
}

fn tenant_member_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/tenants/{id}/ports",
            post(ports::post_port).get(ports::list_ports),
        )
        .route(
            "/v1/tenants/{id}/ports/{proto}/{port}",
            delete(ports::delete_port),
        )
        .route("/v1/ports/available", get(ports::get_available_ports))
        .route(
            "/v1/tenants/{id}/mesh/auth-keys",
            post(mesh::post_auth_key).get(mesh::list_auth_keys),
        )
        .route(
            "/v1/tenants/{id}/mesh/auth-keys/{key_id}",
            delete(mesh::delete_auth_key),
        )
        .route("/v1/tenants/{id}/mesh/devices", get(mesh::list_devices))
        .route(
            "/v1/tenants/{id}/mesh/policy",
            get(mesh::get_policy)
                .put(mesh::put_policy)
                .delete(mesh::delete_policy),
        )
        .route(
            "/v1/tenants/{id}/mesh/devices/{device_id}",
            delete(mesh::delete_device),
        )
        .route(
            "/v1/tenants/{id}/mesh/devices/{device_id}/exit-node",
            put(mesh::put_exit_node),
        )
}

fn invites_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/invites",
            post(invites::post_invite).get(invites::list_invites),
        )
        .route(
            "/v1/invites/{id}",
            get(invites::get_invite).delete(invites::delete_invite),
        )
        .route("/v1/invites/{id}/status", get(invites::get_invite_status))
        .route(
            "/v1/invites/{id}/hostnames",
            post(invites::post_invite_hostnames),
        )
        .route(
            "/v1/invites/{id}/hostnames/{hostname}",
            delete(invites::delete_invite_hostname),
        )
}

fn rate_limited_routes(web_enabled: bool) -> Router<Arc<AppState>> {
    let mut r = Router::new()
        .route("/v1/bootstrap", post(bootstrap::post_bootstrap))
        .route("/v1/mesh/enroll", post(mesh::post_enroll));
    if web_enabled {
        r = r
            .route("/v1/auth/signup", post(auth::post_signup))
            .route("/v1/auth/login", post(auth::post_login))
            .route("/v1/auth/ldap/login", post(ldap::post_login))
            .route("/v1/auth/logout", post(auth::post_logout))
            .route("/v1/auth/me", get(auth::get_me))
            .route(
                "/v1/auth/api-keys",
                post(api_keys::post_api_key).get(api_keys::list_api_keys),
            )
            .route("/v1/auth/api-keys/{id}", delete(api_keys::delete_api_key))
            .route(
                "/v1/auth/verify",
                post(verify::post_verify).get(verify::get_verify),
            )
            .route("/v1/auth/verify/form", post(verify::post_verify_form))
            .route("/v1/auth/verify/resend", post(verify::post_resend))
            .route(
                "/v1/auth/password/reset",
                post(password_reset::post_request),
            )
            .route(
                "/v1/auth/password/reset/confirm",
                post(password_reset::post_confirm).get(password_reset::get_confirm),
            )
            .route(
                "/v1/auth/password/reset/confirm/form",
                post(password_reset::post_confirm_form),
            )
            .route("/v1/auth/2fa/setup", post(twofa::post_setup))
            .route("/v1/auth/2fa/confirm", post(twofa::post_confirm))
            .route("/v1/auth/2fa/disable", post(twofa::post_disable))
            .route(
                "/v1/auth/2fa/backup/regenerate",
                post(twofa::post_regenerate),
            )
            .route("/v1/auth/2fa/verify", post(auth::post_twofa_verify))
            .route("/v1/auth/2fa/status", get(twofa::get_status))
            .route("/v1/auth/passkeys", get(passkey::list_passkeys))
            .route(
                "/v1/auth/passkeys/register/begin",
                post(passkey::post_register_begin),
            )
            .route(
                "/v1/auth/passkeys/register/finish",
                post(passkey::post_register_finish),
            )
            .route(
                "/v1/auth/passkeys/authenticate/begin",
                post(passkey::post_authenticate_begin),
            )
            .route(
                "/v1/auth/passkeys/authenticate/finish",
                post(passkey::post_authenticate_finish),
            )
            .route("/v1/auth/passkeys/{id}", delete(passkey::delete_passkey))
            .route("/v1/auth/providers", get(oidc::list_providers))
            .route("/v1/auth/oidc/{provider}/start", get(oidc::start))
            // POST so SameSite=Lax cookies don't ride cross-site
            // top-level navigation (CSRF). Same for /unlink below.
            .route("/v1/auth/oidc/{provider}/link", post(oidc::link))
            .route("/v1/auth/oidc/{provider}/unlink", post(oidc::unlink))
            .route("/v1/auth/oidc/identities", get(oidc::list_identities))
            .route("/v1/auth/oidc/{provider}/callback", get(oidc::callback))
            .route("/v1/mesh/device-code", post(mesh::post_device_code))
            .route("/v1/mesh/device-code/poll", post(mesh::post_device_poll))
            .route("/v1/mesh/device-code/{code}", get(mesh::get_device_code))
            .route(
                "/v1/mesh/device-code/{code}/approve",
                post(mesh::post_approve_device_code),
            )
            .route(
                "/v1/mesh/device-code/{code}/deny",
                post(mesh::post_deny_device_code),
            );
    }
    r
}

fn web_admin_routes(web_enabled: bool) -> Router<Arc<AppState>> {
    if !web_enabled {
        return Router::new();
    }
    Router::new()
        .route(
            "/v1/signup-invites",
            post(signup_invites::post_signup_invite).get(signup_invites::list_signup_invites),
        )
        .route("/v1/users", get(users::list_users))
        .route("/v1/users/{id}", get(users::get_user))
        .route("/v1/users/{id}/invites", get(invites::list_user_invites))
        .route("/v1/users/{id}/disable", post(users::post_user_disable))
        .route("/v1/users/{id}/enable", post(users::post_user_enable))
        .route("/v1/users/{id}/port-quota", put(users::put_user_port_quota))
}

fn signed_public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/entries", post(entries::post_entry))
        .route("/v1/tenants/{id}/entries", get(entries::get_tenant_entries))
        .route("/v1/agent/refresh", post(agent_refresh::post_refresh))
        .route("/v1/mesh/cred", post(mesh::post_cred))
        .route("/v1/mesh/netmap", get(mesh::get_netmap))
        .route("/v1/mesh/netmap/stream", get(mesh::get_netmap_stream))
        .route("/v1/mesh/endpoint", post(mesh::post_endpoint))
        .route("/v1/mesh/exit-node", post(mesh::post_exit_node))
        .route("/v1/mesh/services", post(mesh::post_services))
}

#[derive(Debug, Clone)]
struct ProxyAwareIpKeyExtractor(Arc<[ipnet::IpNet]>);

impl tower_governor::key_extractor::KeyExtractor for ProxyAwareIpKeyExtractor {
    type Key = String;

    fn extract<T>(
        &self,
        req: &axum::http::Request<T>,
    ) -> Result<Self::Key, tower_governor::GovernorError> {
        let peer = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0)
            .ok_or(tower_governor::GovernorError::UnableToExtractKey)?;
        Ok(auth::client_ip_key(&self.0, &peer, req.headers()))
    }
}

fn maybe_rate_limit(
    router: Router<Arc<AppState>>,
    rate_limit: bool,
    trusted_proxies: Arc<[ipnet::IpNet]>,
    cfg: crate::config::RateLimitConfig,
) -> Router<Arc<AppState>> {
    if !rate_limit {
        return router;
    }
    let governor_conf = std::sync::Arc::new(
        #[expect(
            clippy::expect_used,
            reason = "per_second/burst are validated non-zero at config load; failure is a programmer error"
        )]
        tower_governor::governor::GovernorConfigBuilder::default()
            .key_extractor(ProxyAwareIpKeyExtractor(trusted_proxies))
            .period(Duration::from_secs(1) / cfg.per_second)
            .burst_size(cfg.burst)
            .finish()
            .expect("tower_governor config is valid"),
    );
    let limiter = governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // skip the immediate first tick
        loop {
            interval.tick().await;
            limiter.retain_recent();
        }
    });
    router.layer(tower_governor::GovernorLayer::new(governor_conf))
}

/// Bump `towonel_hub_requests{endpoint,status}` per response. Uses the
/// matched axum route pattern as `endpoint` to keep cardinality bounded —
/// dynamic path segments like `/v1/invites/{id}` collapse to one label.
/// Unmatched requests get `endpoint="unmatched"`.
async fn record_request_metric(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let matched = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    let resp = next.run(req).await;
    let endpoint = matched
        .as_ref()
        .map_or("unmatched", axum::extract::MatchedPath::as_str);
    tracing::Span::current().record("http.route", endpoint);
    state
        .metrics
        .record_request(endpoint, resp.status().as_u16());
    resp
}

pub(super) fn error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    #[derive(Serialize)]
    struct Body {
        error: Err,
    }
    #[derive(Serialize)]
    struct Err {
        code: &'static str,
        message: String,
    }
    json_with_status(
        status,
        Body {
            error: Err {
                code,
                message: message.into(),
            },
        },
    )
}

/// Convenience aliases used throughout the handlers.
pub(super) fn invalid_request(msg: impl Into<String>) -> Response {
    error_response(StatusCode::BAD_REQUEST, "invalid_request", msg)
}
pub(super) fn invalid_signature(msg: impl Into<String>) -> Response {
    error_response(StatusCode::BAD_REQUEST, "invalid_signature", msg)
}
pub(super) fn tenant_not_allowed(msg: impl Into<String>) -> Response {
    error_response(StatusCode::FORBIDDEN, "tenant_not_allowed", msg)
}
pub(super) fn hostname_not_owned(msg: impl Into<String>) -> Response {
    error_response(StatusCode::FORBIDDEN, "hostname_not_owned", msg)
}
pub(super) fn user_required(msg: impl Into<String>) -> Response {
    error_response(StatusCode::FORBIDDEN, "user_required", msg)
}
pub(super) fn sequence_conflict(msg: impl Into<String>) -> Response {
    error_response(StatusCode::CONFLICT, "sequence_conflict", msg)
}
pub(super) fn unsupported_version(msg: impl Into<String>) -> Response {
    error_response(StatusCode::UNPROCESSABLE_ENTITY, "unsupported_version", msg)
}
pub(super) fn unsupported_op(msg: impl Into<String>) -> Response {
    error_response(StatusCode::BAD_REQUEST, "unsupported_op", msg)
}
pub(super) fn unauthorized(msg: impl Into<String>) -> Response {
    error_response(StatusCode::UNAUTHORIZED, "unauthorized", msg)
}
pub(super) fn not_found(msg: impl Into<String>) -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", msg)
}
pub(super) fn conflict(code: &'static str, msg: impl Into<String>) -> Response {
    error_response(StatusCode::CONFLICT, code, msg)
}
pub(super) fn gone(msg: impl Into<String>) -> Response {
    error_response(StatusCode::GONE, "invite_expired", msg)
}
pub(super) fn internal_error() -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "internal error",
    )
}

pub(super) fn json_ok(value: impl Serialize) -> Response {
    json_with_status(StatusCode::OK, value)
}

/// Optional `limit`/`offset` list pagination. Omitting `limit` returns the full
/// set, so callers that need every row (e.g. the admin dashboard aggregates)
/// keep working unchanged.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Pagination {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// Slice `items` to the requested window, returning the page and the full count
/// (before slicing) for the `X-Total-Count` header.
pub(super) fn paginate<T>(items: Vec<T>, page: &Pagination) -> (Vec<T>, usize) {
    let total = items.len();
    let offset = page.offset.unwrap_or(0).min(total);
    let window = match page.limit {
        Some(limit) => items.into_iter().skip(offset).take(limit).collect(),
        None if offset == 0 => items,
        None => items.into_iter().skip(offset).collect(),
    };
    (window, total)
}

/// `json_ok` plus an `X-Total-Count` header carrying the unpaginated total.
pub(super) fn json_ok_paged(value: impl Serialize, total: usize) -> Response {
    let mut resp = json_ok(value);
    if let Ok(v) = axum::http::HeaderValue::from_str(&total.to_string()) {
        resp.headers_mut()
            .insert(axum::http::HeaderName::from_static("x-total-count"), v);
    }
    resp
}

pub(super) fn json_with_status(status: StatusCode, value: impl Serialize) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, JSON_CONTENT_TYPE)],
        axum::Json(value),
    )
        .into_response()
}

/// Serialize a value as CBOR with the correct Content-Type.
pub(super) fn cbor_response<T: Serialize>(value: &T) -> Response {
    let mut buf = Vec::new();
    if let Err(e) = ciborium::into_writer(value, &mut buf) {
        tracing::warn!(error = %e, "failed to encode CBOR response");
        return internal_error();
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, CBOR_CONTENT_TYPE)],
        buf,
    )
        .into_response()
}

pub(super) fn parse_invite_id(s: &str) -> Option<[u8; INVITE_ID_LEN]> {
    let bytes = B64.decode(s).ok()?;
    bytes.as_slice().try_into().ok()
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn the_rate_limit_is_requests_per_second() {
        let hub = crate::hub::test_helpers::TestHub::start().await;
        let cfg = crate::config::RateLimitConfig {
            per_second: 20,
            burst: 1,
        };
        let app = maybe_rate_limit(
            Router::new().route("/", get(|| async { "ok" })),
            true,
            Arc::from([]),
            cfg,
        )
        .with_state(Arc::clone(&hub.state));
        let status =
            async || {
                let mut req = axum::http::Request::new(axum::body::Body::empty());
                req.extensions_mut().insert(axum::extract::ConnectInfo(
                    std::net::SocketAddr::from(([192, 0, 2, 1], 1)),
                ));
                app.clone().oneshot(req).await.unwrap().status()
            };
        assert_eq!(status().await, StatusCode::OK);
        assert_eq!(status().await, StatusCode::TOO_MANY_REQUESTS);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(status().await, StatusCode::OK);
    }
}
