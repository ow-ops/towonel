//! Tenant isolation and account protection, through the HTTP API.

use std::time::Duration;

use reqwest::header::{COOKIE, SET_COOKIE};
use serde_json::{Value, json};
use towonel_common::config_entry::ConfigOp;
use towonel_common::identity::TenantKeypair;
use towonel_common::invite::InviteToken;

use super::api::{LOGIN_MAX_FAILURES, TWOFA_MAX_ATTEMPTS_PER_USER};
use super::api_tests::{
    current_totp, enroll_2fa, signup_and_login_user, submit_entry, user_id_by_email,
};
use super::db::port_reservations::{NewPortReservation, PortProtocol};
use super::test_helpers::{
    OPERATOR_KEY, TestHub, TestMailKind, create_invite, delete_json, post_json, tenant_from_token,
};

const PASSWORD: &str = "hunter22!";

async fn send(req: reqwest::RequestBuilder) -> (u16, Value) {
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

async fn invite_as(
    hub: &TestHub,
    client: &reqwest::Client,
    cookie: &str,
    hostname: &str,
) -> (u16, Value) {
    send(
        client
            .post(hub.url("/v1/invites"))
            .header(COOKIE, cookie)
            .json(&json!({"hostnames": [hostname]})),
    )
    .await
}

fn tcp(service: &str, listen_port: u16) -> ConfigOp {
    ConfigOp::UpsertTcpService {
        service: service.into(),
        listen_port,
    }
}

async fn login(
    hub: &TestHub,
    client: &reqwest::Client,
    email: &str,
    password: &str,
) -> (u16, Value) {
    send(
        client
            .post(hub.url("/v1/auth/login"))
            .json(&json!({"email": email, "password": password})),
    )
    .await
}

async fn rebuild_requested(hub: &TestHub) -> bool {
    tokio::time::timeout(
        Duration::from_millis(200),
        hub.state.route_rebuild_notify.notified(),
    )
    .await
    .is_ok()
}

#[tokio::test]
async fn a_wildcard_and_the_names_it_covers_belong_to_one_owner() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let alice = signup_and_login_user(&hub, &client, "alice@example.test", PASSWORD).await;
    let mallory = signup_and_login_user(&hub, &client, "mallory@example.test", PASSWORD).await;

    for hostname in ["*.alice.test", "app.alice-two.test"] {
        assert_eq!(invite_as(&hub, &client, &alice, hostname).await.0, 200);
    }
    for hostname in ["app.alice.test", "APP.alice.test", "*.alice-two.test"] {
        let (status, body) = invite_as(&hub, &client, &mallory, hostname).await;
        assert_eq!(status, 409, "{hostname}: {body}");
        assert_eq!(body["error"]["code"], "hostname_conflict");
    }
    // One label deep only, as routing resolves it.
    assert_eq!(
        invite_as(&hub, &client, &mallory, "a.b.alice.test").await.0,
        200
    );
    assert_eq!(
        invite_as(&hub, &client, &alice, "app.alice.test").await.0,
        200,
        "an owner may carve a name out of their own wildcard"
    );
}

#[tokio::test]
async fn revoking_an_invite_stops_its_routes_and_frees_its_ports() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let token = create_invite(&hub, &client, "old", &["old.test"]).await;
    let old = tenant_from_token(&token);
    let new = tenant_from_token(&create_invite(&hub, &client, "new", &["new.test"]).await);
    assert_eq!(
        submit_entry(&client, &hub, &old, 1, tcp("ssh", 2222))
            .await
            .0,
        200
    );
    assert_eq!(
        submit_entry(&client, &hub, &new, 1, tcp("ssh", 2222))
            .await
            .0,
        400
    );
    assert!(rebuild_requested(&hub).await);
    let mut mesh = hub.state.mesh_changes.subscribe();

    let (status, _) = delete_json(
        &client,
        &hub.url(&format!("/v1/invites/{}", invite_id(&token))),
        Some(OPERATOR_KEY),
    )
    .await;
    assert_eq!(status, 200);
    assert!(rebuild_requested(&hub).await, "routes must be rebuilt");
    assert_eq!(mesh.try_recv().unwrap(), old.id());
    assert_eq!(
        submit_entry(&client, &hub, &new, 1, tcp("ssh", 2222))
            .await
            .0,
        200
    );
}

fn invite_id(token: &InviteToken) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token.invite_id)
}

#[tokio::test]
async fn removing_a_hostname_rebuilds_routes() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let token = create_invite(&hub, &client, "t", &["a.test", "b.test"]).await;
    _ = rebuild_requested(&hub).await;

    let (status, body) = delete_json(
        &client,
        &hub.url(&format!(
            "/v1/invites/{}/hostnames/a.test",
            invite_id(&token)
        )),
        Some(OPERATOR_KEY),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(rebuild_requested(&hub).await);
}

#[tokio::test]
async fn a_users_tunnels_stop_when_disabled_and_return_when_enabled() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let cookie = signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    let (status, body) = invite_as(&hub, &client, &cookie, "bob.test").await;
    assert_eq!(status, 200);
    let token = InviteToken::decode(body["token"].as_str().unwrap()).unwrap();
    let tenant = tenant_from_token(&token);
    assert_eq!(
        submit_entry(&client, &hub, &tenant, 1, tcp("ssh", 2222))
            .await
            .0,
        200
    );
    let other = tenant_from_token(&create_invite(&hub, &client, "o", &["o.test"]).await);
    let serving = async || {
        let (status, body) = submit_entry(&client, &hub, &other, 1, tcp("ssh", 2222)).await;
        assert_eq!(status, 400, "the port stays theirs");
        assert!(body.to_string().contains("claimed by another tenant"));
        hub.state.policy.load().is_known_tenant(&tenant.id())
    };
    assert!(serving().await);

    let set = async |id: &str, action: &str| {
        post_json(
            &client,
            &hub.url(&format!("/v1/users/{id}/{action}")),
            json!({}),
            Some(OPERATOR_KEY),
        )
        .await
        .0
    };
    let user_id = user_id_by_email(&hub, "bob@example.test").await;
    assert_eq!(set("nobody", "disable").await, 404);
    assert_eq!(set(&user_id, "disable").await, 200);
    assert!(!serving().await);
    // A newly elected or restarted hub must agree.
    super::reload_tenants(&hub.state).await.unwrap();
    assert!(!serving().await);

    assert_eq!(set(&user_id, "enable").await, 200);
    assert!(serving().await);
}

#[tokio::test]
async fn a_promoted_standby_picks_up_tenants_it_never_saw() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let tenant = tenant_from_token(&create_invite(&hub, &client, "t", &["t.test"]).await);
    assert_eq!(
        submit_entry(&client, &hub, &tenant, 1, tcp("ssh", 2222))
            .await
            .0,
        200
    );

    // What a standby holds that booted before any of it.
    hub.state
        .policy
        .store(std::sync::Arc::new(hub.state.static_policy.clone()));
    super::api::reload_config(&hub.state).await.unwrap();
    assert!(hub.state.port_index.load().tcp.is_empty());

    super::reload_tenants(&hub.state).await.unwrap();
    assert!(
        hub.state
            .policy
            .load()
            .is_hostname_allowed(&tenant.id(), "t.test")
    );
    assert!(hub.state.port_index.load().tcp.contains_key(&2222));
}

#[tokio::test]
async fn a_reserved_port_is_refused_to_other_tenants() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let holder = tenant_from_token(&create_invite(&hub, &client, "a", &["a.test"]).await);
    let other = tenant_from_token(&create_invite(&hub, &client, "b", &["b.test"]).await);
    hub.state
        .db
        .insert_port_reservation(&NewPortReservation {
            tenant_id: holder.id(),
            ip_address: Some("203.0.113.1"),
            port: 25565,
            port_end: 25565,
            protocol: PortProtocol::Tcp,
            label: None,
            claimed_at_ms: 1,
        })
        .await
        .unwrap();

    assert_eq!(
        submit_entry(&client, &hub, &other, 1, tcp("mc", 25565))
            .await
            .0,
        400
    );
    assert_eq!(
        submit_entry(&client, &hub, &holder, 1, tcp("mc", 25565))
            .await
            .0,
        200
    );
    let reserve = async |tenant: &TenantKeypair| {
        post_json(
            &client,
            &hub.url(&format!("/v1/tenants/{}/ports", tenant.id())),
            json!({"protocol": "tcp", "preferred": 25565}),
            Some(OPERATOR_KEY),
        )
        .await
        .0
    };
    assert_eq!(reserve(&other).await, 409, "even on another IP");
    assert_eq!(reserve(&holder).await, 201, "its own, on a second IP");
}

#[tokio::test]
async fn services_cannot_take_the_hubs_own_ports() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let tenant = tenant_from_token(&create_invite(&hub, &client, "t", &["t.test"]).await);
    for port in [4443, 8443] {
        let (status, _) = submit_entry(&client, &hub, &tenant, 1, tcp("x", port)).await;
        assert_eq!(status, 400, "{port}");
    }
    // Theirs is the TCP one.
    let udp = ConfigOp::UpsertUdpService {
        service: "x".into(),
        listen_port: 8443,
        idle_timeout_secs: None,
    };
    assert_eq!(submit_entry(&client, &hub, &tenant, 1, udp).await.0, 200);
    let range = ConfigOp::UpsertUdpServiceRange {
        service: "x".into(),
        port_start: 51800,
        port_end: 51830,
        idle_timeout_secs: None,
    };
    assert_eq!(submit_entry(&client, &hub, &tenant, 2, range).await.0, 400);
}

#[tokio::test]
async fn signing_in_does_not_clear_failures_against_other_accounts() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    signup_and_login_user(&hub, &client, "victim@example.test", PASSWORD).await;
    signup_and_login_user(&hub, &client, "mallory@example.test", PASSWORD).await;

    for _ in 1..LOGIN_MAX_FAILURES {
        assert_eq!(
            login(&hub, &client, "victim@example.test", "guess").await.0,
            401
        );
        assert_eq!(
            login(&hub, &client, "mallory@example.test", PASSWORD)
                .await
                .0,
            200
        );
    }
    assert_eq!(
        login(&hub, &client, "victim@example.test", "guess").await.0,
        401
    );
    assert_eq!(
        login(&hub, &client, "mallory@example.test", PASSWORD)
            .await
            .0,
        429
    );
}

#[tokio::test]
async fn a_typo_is_forgiven_once_the_password_is_right() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    for _ in 0..=LOGIN_MAX_FAILURES {
        assert_eq!(
            login(&hub, &client, "bob@example.test", "typo").await.0,
            401
        );
        assert_eq!(
            login(&hub, &client, "bob@example.test", PASSWORD).await.0,
            200
        );
    }
}

#[tokio::test]
async fn second_factor_guesses_are_capped_per_user() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let cookie = signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    enroll_2fa(&hub, &client, &cookie).await;
    let user_id = user_id_by_email(&hub, "bob@example.test").await;
    let verify = async |code: String| {
        // As if each attempt came from a new address, with a new challenge.
        hub.state.ip_login_limiter.invalidate_all();
        let (_, body) = login(&hub, &client, "bob@example.test", PASSWORD).await;
        send(
            client
                .post(hub.url("/v1/auth/2fa/verify"))
                .json(&json!({"challenge_token": body["challenge_token"], "code": code})),
        )
        .await
        .0
    };
    for _ in 0..TWOFA_MAX_ATTEMPTS_PER_USER {
        assert_eq!(verify("not-a-code".into()).await, 401);
    }
    assert_eq!(verify(current_totp(&hub.state, &user_id).await).await, 429);
}

#[tokio::test]
async fn wrong_codes_count_when_managing_two_factor() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let cookie = signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    enroll_2fa(&hub, &client, &cookie).await;
    let regenerate = async || {
        send(
            client
                .post(hub.url("/v1/auth/2fa/backup/regenerate"))
                .header(COOKIE, &cookie)
                .json(&json!({"code": "not-a-code"})),
        )
        .await
        .0
    };
    for _ in 0..LOGIN_MAX_FAILURES {
        assert_eq!(regenerate().await, 401);
    }
    assert_eq!(regenerate().await, 429);
}

#[tokio::test]
async fn accounts_without_a_password_need_a_recent_sign_in_for_security_changes() {
    use super::auth::session;
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let now = i64::try_from(towonel_common::time::now_ms()).unwrap();
    hub.state
        .db
        .insert_user(super::db::users::NewUser {
            id: "sso",
            email: "sso@example.test",
            password_hash: "",
            role: "user",
            email_verified_at_ms: Some(now),
            port_quota: None,
            now_ms: now,
        })
        .await
        .unwrap();
    let mut cookies = Vec::new();
    for age_ms in [0, 60 * 60 * 1000] {
        let s = session::mint();
        hub.state
            .db
            .insert_session(super::db::sessions::NewSession {
                id: &s.id,
                user_id: "sso",
                token_hash: &s.token_hash,
                expires_at_ms: now + 60 * 60 * 1000,
                ip_address: None,
                user_agent: None,
                now_ms: now - age_ms,
            })
            .await
            .unwrap();
        cookies.push(format!(
            "{}={}",
            session::SECURE_COOKIE_NAME,
            s.cookie_value
        ));
    }
    let (fresh, stale) = (&cookies[0], &cookies[1]);
    let backup = enroll_2fa(&hub, &client, fresh).await.remove(0);
    let disable = async |cookie: &str| {
        send(
            client
                .post(hub.url("/v1/auth/2fa/disable"))
                .header(COOKIE, cookie)
                .json(&json!({"code": backup})),
        )
        .await
    };
    let (status, body) = disable(stale).await;
    assert_eq!(status, 403);
    assert_eq!(body["error"]["code"], "recent_sign_in_required");
    assert_eq!(disable(fresh).await.0, 200);
    let (status, _) = send(
        client
            .post(hub.url("/v1/auth/2fa/setup"))
            .header(COOKIE, stale),
    )
    .await;
    assert_eq!(status, 403, "enrolling from an old session");
    for (cookie, expected) in [(fresh, 201), (stale, 403)] {
        let (status, body) = send(
            client
                .post(hub.url("/v1/auth/api-keys"))
                .header(COOKIE, cookie)
                .json(&json!({"name": "ci"})),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
    let (_, me) = send(client.get(hub.url("/v1/auth/me")).header(COOKIE, fresh)).await;
    assert_eq!(me["has_password"], false);

    // A leaked API key of theirs, next to a new session of someone else.
    let victim = signup_and_login_user(&hub, &client, "victim@example.test", PASSWORD).await;
    let (_, key) = send(
        client
            .post(hub.url("/v1/auth/api-keys"))
            .header(COOKIE, &victim)
            .json(&json!({"name": "ci", "password": PASSWORD})),
    )
    .await;
    let (status, body) = send(
        client
            .post(hub.url("/v1/auth/2fa/setup"))
            .bearer_auth(key["token"].as_str().unwrap())
            .header(COOKIE, fresh),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "recent_sign_in_required");
}

#[tokio::test]
async fn cross_origin_posts_cannot_ride_the_session_cookie() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let cookie = signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    let setup = async |header: &str, value: &str| {
        send(
            client
                .post(hub.url("/v1/auth/2fa/setup"))
                .header(COOKIE, &cookie)
                .header(header, value),
        )
        .await
        .0
    };
    for (header, value, status) in [
        ("sec-fetch-site", "same-site", 403),
        ("sec-fetch-site", "cross-site", 403),
        ("sec-fetch-site", "same-origin", 200),
        ("origin", "https://tenant.test.example", 403),
        ("origin", "null", 403),
        ("origin", "https://hub.test.example", 200),
        ("origin", "https://console.test.example", 200),
    ] {
        assert_eq!(setup(header, value).await, status, "{header}: {value}");
    }
}

#[tokio::test]
async fn one_address_gets_a_few_reset_mails() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    let request = async |email: &str| {
        let url = hub.url("/v1/auth/password/reset");
        post_json(&client, &url, json!({"email": email}), None)
            .await
            .0
    };
    for email in ["bob@example.test", "BOB@example.test", "bob@example.test"] {
        assert_eq!(request(email).await, 200);
    }
    let resets = async || {
        let sent = hub.mailer.sent.lock().await;
        sent.iter()
            .filter(|m| m.kind == TestMailKind::PasswordReset)
            .count()
    };
    for _ in 0..100 {
        if resets().await == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(request("bob@example.test").await, 200, "says nothing");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(resets().await, 3);
}

#[tokio::test]
async fn opening_mailed_links_does_not_use_them_up() {
    let hub = TestHub::start_with_open_signup().await;
    let client = reqwest::Client::new();
    let email = "bob@example.test";
    let signup = json!({"email": email, "password": PASSWORD});
    let (status, _) = post_json(&client, &hub.url("/v1/auth/signup"), signup, None).await;
    assert_eq!(status, 200);
    let mailed = async |kind: TestMailKind| {
        for _ in 0..50 {
            if let Some(m) = hub.mailer.sent.lock().await.iter().find(|m| m.kind == kind) {
                return m.token.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no {kind:?} mail");
    };
    let page = async |path: &str, token: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .finish();
        client
            .get(hub.url(&format!("{path}?{query}")))
            .send()
            .await
            .unwrap()
    };
    let submit = async |path: &str, form: &[(&str, &str)]| {
        client
            .post(hub.url(path))
            .form(form)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };

    // Resetting the password proves the address, without the first mail.
    let verify = mailed(TestMailKind::Verification).await;
    let request = json!({"email": email});
    post_json(&client, &hub.url("/v1/auth/password/reset"), request, None).await;
    let reset = mailed(TestMailKind::PasswordReset).await;
    let html = page("/v1/auth/password/reset/confirm", &reset).await;
    assert!(html.text().await.unwrap().contains(&reset));
    let form = [("token", reset.as_str()), ("new_password", "new-pass!")];
    let confirm = "/v1/auth/password/reset/confirm/form";
    assert_eq!(submit(confirm, &form).await, 200);
    assert_eq!(submit(confirm, &form).await, 400, "single use");
    assert_eq!(login(&hub, &client, email, "new-pass!").await.0, 200);

    for _ in 0..2 {
        assert_eq!(page("/v1/auth/verify", &verify).await.status(), 200);
    }
    let form = [("token", verify.as_str())];
    assert_eq!(submit("/v1/auth/verify/form", &form).await, 200);
    assert_eq!(submit("/v1/auth/verify/form", &form).await, 400);
    let injected = page("/v1/auth/verify", "a.\"><script>").await;
    assert_eq!(injected.status(), 400);
    assert!(!injected.text().await.unwrap().contains("script"));
}

#[tokio::test]
async fn sessions_are_only_accepted_under_the_host_prefix() {
    let hub = TestHub::start().await;
    let client = reqwest::Client::new();
    let cookie = signup_and_login_user(&hub, &client, "bob@example.test", PASSWORD).await;
    let planted = cookie.trim_start_matches("__Host-");
    let (status, _) = send(client.get(hub.url("/v1/auth/me")).header(COOKIE, planted)).await;
    assert_eq!(status, 401);

    let resp = client
        .post(hub.url("/v1/auth/logout"))
        .header(COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    let cleared = resp.headers()[SET_COOKIE].to_str().unwrap();
    assert!(cleared.starts_with("__Host-towonel_session=;"), "{cleared}");
}
