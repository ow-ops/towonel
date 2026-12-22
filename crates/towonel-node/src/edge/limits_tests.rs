use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use towonel_common::config_entry::{ConfigOp, ConfigPayload};
use towonel_common::identity::{AgentId, TenantId, TenantKeypair};
use towonel_common::ownership::OwnershipPolicy;
use towonel_common::protocol::ALPN_TUNNEL;
use towonel_common::routing::{ConfigState, RouteTable};
use towonel_common::tunnel::{DatagramFrameReader, read_handshake, write_control_prefix};

use super::admission_tests::{endpoint, register};
use super::tests::{router_knowing, tls_pair, wait_until};
use super::*;

const WAIT: Duration = Duration::from_secs(5);

fn context(proxy_protocol: ProxyProtocolConfig, per_source: usize) -> Arc<ConnCtx> {
    let metrics = EdgeMetrics::new();
    Arc::new(ConnCtx {
        router: Arc::new(Router::load_from_config(&[]).unwrap()),
        sessions: Arc::new(SessionRegistry::new(metrics.clone(), 10)),
        metrics,
        proxy_protocol: Arc::new(proxy_protocol),
        hub_client: None,
        connection_permits: Arc::new(tokio::sync::Semaphore::new(100)),
        connections_by_source: Arc::new(PerSource::new(per_source)),
    })
}

/// A route table for one tenant with `agent` and the given services.
fn table(agent: &iroh::EndpointId, services: Vec<ConfigOp>) -> RouteTable {
    let tenant = TenantKeypair::generate();
    let mut policy = OwnershipPolicy::new();
    policy.register_tenant(&tenant.id(), tenant.public_key().clone(), []);
    let agent_id = AgentId::from_bytes(agent.as_bytes()).unwrap();
    let mut state = ConfigState::default();
    let ops = std::iter::once(ConfigOp::UpsertAgent { agent_id }).chain(services);
    for (sequence, op) in (1..).zip(ops) {
        state.apply(&ConfigPayload {
            version: 1,
            tenant_id: tenant.id(),
            sequence,
            timestamp: 0,
            op,
        });
    }
    RouteTable::from_state(&state, &policy, None)
}

fn tcp_service(listen_port: u16) -> ConfigOp {
    ConfigOp::UpsertTcpService {
        service: "svc".to_string(),
        listen_port,
    }
}

fn udp_service(listen_port: u16, idle_timeout_secs: Option<u32>) -> ConfigOp {
    ConfigOp::UpsertUdpService {
        service: "svc".to_string(),
        listen_port,
        idle_timeout_secs,
    }
}

#[test]
fn per_source_slots_are_counted_per_client_and_given_back() {
    let slots = Arc::new(PerSource::new(1));
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let held = slots.enter(ip("192.0.2.1")).unwrap();
    assert!(slots.enter(ip("::ffff:192.0.2.1")).is_none());
    // Other v4 clients of a dual-stack socket are not in the same /64.
    let _other = slots.enter(ip("::ffff:192.0.2.2")).unwrap();
    let _v6 = slots.enter(ip("2001:db8::1")).unwrap();
    assert!(slots.enter(ip("2001:db8::2")).is_none());
    drop(held);
    assert!(slots.enter(ip("192.0.2.1")).is_some());
}

// ---- QUIC admission ----

fn quic_pool(size: usize) -> QuicHandshakes {
    QuicHandshakes {
        permits: Arc::new(tokio::sync::Semaphore::new(size)),
        by_source: Arc::new(PerSource::new(1)),
    }
}

struct QuicEdge {
    endpoint: Arc<Endpoint>,
    sessions: Arc<SessionRegistry>,
    metrics: EdgeMetrics,
    shutdown: CancellationToken,
}

async fn quic_edge(agent: &Endpoint, handshakes: QuicHandshakes, agent_permits: usize) -> QuicEdge {
    let edge = QuicEdge {
        endpoint: Arc::new(endpoint(100).await),
        sessions: Arc::new(SessionRegistry::new(EdgeMetrics::new(), 10)),
        metrics: EdgeMetrics::new(),
        shutdown: CancellationToken::new(),
    };
    tokio::spawn(iroh_accept_loop(
        Arc::clone(&edge.endpoint),
        Arc::clone(&edge.sessions),
        router_knowing(&agent.id()),
        edge.metrics.clone(),
        None,
        Arc::new(tokio::sync::Semaphore::new(agent_permits)),
        handshakes,
        edge.shutdown.clone(),
    ));
    edge
}

impl QuicEdge {
    fn addr(&self) -> EndpointAddr {
        let socket = self.endpoint.bound_sockets().into_iter().next().unwrap();
        EndpointAddr::new(self.endpoint.id()).with_ip_addr(socket)
    }
}

#[tokio::test]
async fn an_unproven_address_gets_a_retry_and_no_slot() {
    let (agent, edge) = (endpoint(100).await, endpoint(100).await);
    let addr = edge.addr();
    let dial = tokio::spawn(async move { agent.connect(addr, ALPN_TUNNEL).await.map(drop) });
    let handshakes = quic_pool(1);
    let accept = async || {
        tokio::time::timeout(WAIT, edge.accept())
            .await
            .unwrap()
            .unwrap()
    };

    let first = accept().await;
    assert!(!first.remote_addr_validated());
    assert!(handshakes.admit(first, &EdgeMetrics::new()).is_none());
    assert_eq!(handshakes.permits.available_permits(), 1);

    let second = accept().await;
    assert!(second.remote_addr_validated());
    assert!(handshakes.admit(second, &EdgeMetrics::new()).is_some());
    dial.abort();
}

#[tokio::test]
async fn an_agent_connects_through_a_quic_retry() {
    let agent = endpoint(100).await;
    let edge = quic_edge(&agent, quic_pool(1), 1).await;
    let connecting = agent.connect(edge.addr(), ALPN_TUNNEL);
    let _conn = tokio::time::timeout(WAIT, connecting)
        .await
        .unwrap()
        .unwrap();
    wait_until(|| edge.sessions.get(&agent.id()).is_some()).await;
    edge.shutdown.cancel();
}

#[tokio::test]
async fn a_full_quic_handshake_pool_refuses_and_counts() {
    let agent = endpoint(100).await;
    let edge = quic_edge(&agent, quic_pool(0), 1).await;
    let connecting = agent.connect(edge.addr(), ALPN_TUNNEL);
    tokio::time::timeout(WAIT, connecting)
        .await
        .unwrap()
        .unwrap_err();
    let refused = &edge.metrics.connections_rejected_overload.iroh_agent;
    // The post-quantum hello takes two packets, each refused by itself.
    assert!(refused.get() >= 1);
    edge.shutdown.cancel();
}

#[tokio::test]
async fn the_agent_permit_is_taken_after_the_quic_handshake() {
    let agent = endpoint(100).await;
    let edge = quic_edge(&agent, quic_pool(1), 0).await;
    let connecting = agent.connect(edge.addr(), ALPN_TUNNEL);
    let conn = tokio::time::timeout(WAIT, connecting)
        .await
        .unwrap()
        .unwrap();
    let reason = tokio::time::timeout(WAIT, conn.closed()).await.unwrap();
    assert!(reason.to_string().contains("agent connection limit"));
    assert!(edge.sessions.get(&agent.id()).is_none());
    edge.shutdown.cancel();
}

// ---- Public TCP ----

async fn public_listener(ctx: &Arc<ConnCtx>, shutdown: &CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = Arc::clone(ctx);
    tokio::spawn(accept_loop(
        listener,
        ctx,
        ListenerKind::Tls,
        shutdown.clone(),
    ));
    addr
}

async fn is_open(stream: &mut TcpStream) -> bool {
    tokio::time::timeout(Duration::from_millis(300), stream.read_u8())
        .await
        .is_err()
}

fn proxy_header(src: &str) -> Vec<u8> {
    use ppp::v2;
    let src: SocketAddr = src.parse().unwrap();
    let dst: SocketAddr = "192.0.2.1:443".parse().unwrap();
    v2::Builder::with_addresses(
        v2::Version::Two | v2::Command::Proxy,
        v2::Protocol::Stream,
        (src, dst),
    )
    .build()
    .unwrap()
}

#[tokio::test]
async fn one_client_cannot_hold_every_connection() {
    let ctx = context(ProxyProtocolConfig::default(), 1);
    let shutdown = CancellationToken::new();
    let addr = public_listener(&ctx, &shutdown).await;

    let mut first = TcpStream::connect(addr).await.unwrap();
    assert!(is_open(&mut first).await);
    let mut second = TcpStream::connect(addr).await.unwrap();
    assert!(!is_open(&mut second).await);
    assert!(is_open(&mut first).await);
    let rejected = &ctx.metrics.connections_rejected_overload.tcp_source;
    assert_eq!(rejected.get(), 1);

    drop(first);
    wait_until(|| ctx.connection_permits.available_permits() == 100).await;
    let mut third = TcpStream::connect(addr).await.unwrap();
    assert!(is_open(&mut third).await);
    shutdown.cancel();
}

#[tokio::test]
async fn clients_behind_a_trusted_proxy_are_capped_one_by_one() {
    let trusting = ProxyProtocolConfig {
        enabled: true,
        ..Default::default()
    };
    let ctx = context(trusting, 1);
    let shutdown = CancellationToken::new();
    let addr = public_listener(&ctx, &shutdown).await;
    let connect = async |header: Vec<u8>| {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&header).await.unwrap();
        stream
    };

    let mut a = connect(proxy_header("203.0.113.1:1000")).await;
    let mut b = connect(proxy_header("203.0.113.2:1000")).await;
    assert!(is_open(&mut a).await);
    assert!(is_open(&mut b).await);
    let mut a_again = connect(proxy_header("203.0.113.1:1001")).await;
    assert!(!is_open(&mut a_again).await);

    // The proxy's own health checks count against no client.
    let mut local = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    local.extend_from_slice(&[0x20, 0, 0, 0]);
    let mut check = connect(local.clone()).await;
    let mut another = connect(local).await;
    assert!(is_open(&mut check).await);
    assert!(is_open(&mut another).await);
    shutdown.cancel();
}

// ---- Service listeners ----

#[tokio::test]
async fn a_changed_binding_takes_over_its_port_at_once() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let agent = iroh::SecretKey::generate().public();
    let port = free_tcp_port();
    let mut tcp = std::collections::HashMap::new();
    // Each table is another tenant's, so every pass replaces the listener.
    for _ in 0..20 {
        ctx.router.replace(table(
            &agent,
            vec![tcp_service(port), udp_service(port, None)],
        ));
        assert!(reconcile_tcp_listeners(&ctx, &mut tcp).await);
        assert_eq!(
            tcp[&port].binding,
            ctx.router.desired_tcp_listeners()[&port]
        );
    }
}

fn free_tcp_port() -> u16 {
    let probe = std::net::TcpListener::bind("[::]:0").unwrap();
    probe.local_addr().unwrap().port()
}

#[tokio::test]
async fn a_port_that_was_taken_is_bound_once_free() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let agent = iroh::SecretKey::generate().public();
    let taken = std::net::TcpListener::bind("[::]:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    ctx.router.replace(table(&agent, vec![tcp_service(port)]));
    let mut active = std::collections::HashMap::new();
    assert!(!reconcile_tcp_listeners(&ctx, &mut active).await);

    tokio::time::pause();
    let shutdown = CancellationToken::new();
    let reconciler = tokio::spawn(tcp_listener_reconciler(Arc::clone(&ctx), shutdown.clone()));
    tokio::time::sleep(BIND_RETRY_INTERVAL / 2).await;
    drop(taken);
    tokio::time::sleep(BIND_RETRY_INTERVAL).await;
    TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    shutdown.cancel();
    reconciler.await.unwrap();
}

// ---- UDP ----

#[test]
fn origin_traffic_alone_keeps_a_udp_session_for_a_bounded_time() {
    let start = tokio::time::Instant::now();
    let idle = Duration::from_secs(60);
    let at = |secs| start + Duration::from_secs(secs);
    assert_eq!(udp_session_deadline(start, start, idle), at(60));
    assert_eq!(udp_session_deadline(at(100), start, idle), at(160));
    assert_eq!(udp_session_deadline(at(590), start, idle), at(600));
    assert_eq!(udp_session_deadline(at(590), at(590), idle), at(650));
}

#[test]
fn a_small_datagram_does_not_hold_the_receive_chunk() {
    let mut chunk = bytes::BytesMut::zeroed(UDP_RECV_CHUNK);
    assert_eq!(take_datagram(&mut chunk, 1200).len(), 1200);
    assert_eq!(chunk.len(), UDP_RECV_CHUNK);
    let large = take_datagram(&mut chunk, MAX_UDP_DATAGRAM);
    assert_eq!(large.len(), MAX_UDP_DATAGRAM);
    assert_eq!(chunk.len(), UDP_RECV_CHUNK - MAX_UDP_DATAGRAM);
}

#[tokio::test]
async fn unbinding_a_udp_listener_ends_its_sessions() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let edge = endpoint(100).await;
    let agent = endpoint(100).await;
    let (conn, _) = register(&ctx, &agent, &edge, false).await;
    let port = free_tcp_port();
    let routes = table(&agent.id(), vec![udp_service(port, None)]);
    ctx.router.replace(routes);
    let mut active = std::collections::HashMap::new();
    assert!(reconcile_udp_listeners(&ctx, &mut active).await);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"ping", ("127.0.0.1", port)).await.unwrap();
    let (_send, mut recv) = tokio::time::timeout(WAIT, conn.accept_bi())
        .await
        .unwrap()
        .unwrap();
    read_handshake(&mut recv).await.unwrap();
    let mut frames = DatagramFrameReader::new();
    assert_eq!(frames.next(&mut recv).await.unwrap(), b"ping");

    ctx.router.replace(table(&agent.id(), vec![]));
    assert!(reconcile_udp_listeners(&ctx, &mut active).await);
    // The port is free as soon as the reconcile returns.
    drop(std::net::UdpSocket::bind(("::", port)).unwrap());
    let ended = tokio::time::timeout(WAIT, frames.next(&mut recv)).await;
    ended.unwrap().unwrap_err();
}

#[tokio::test]
async fn one_client_cannot_hold_every_udp_session() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let edge = endpoint(2000).await;
    let agent = endpoint(2000).await;
    let (_conn, _) = register(&ctx, &agent, &edge, false).await;
    let port = free_tcp_port();
    ctx.router
        .replace(table(&agent.id(), vec![udp_service(port, None)]));
    let mut active = std::collections::HashMap::new();
    assert!(reconcile_udp_listeners(&ctx, &mut active).await);

    let share = DEFAULT_MAX_UDP_SESSIONS_PER_LISTENER / SOURCE_SHARE;
    let rejected = &ctx.metrics.connections_rejected_overload.udp_source;
    // More sockets than the share: a port can come up twice, a datagram get lost.
    for sent in 0..4 * share {
        if rejected.get() > 0 {
            break;
        }
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"x", ("127.0.0.1", port)).unwrap();
        if sent % 16 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    wait_until(|| rejected.get() > 0).await;
    let sessions = &ctx.metrics.udp_sessions_active;
    let labels = &[
        &active[&port].binding.tenant.to_string(),
        &active[&port].binding.service,
    ];
    let open = sessions.with_label_values(labels).get();
    assert_eq!(usize::try_from(open).unwrap(), share);
}

// ---- Sessions ----

#[tokio::test]
async fn a_route_update_closes_the_sessions_of_revoked_agents() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let edge = endpoint(100).await;
    let (kept, revoked) = (endpoint(100).await, endpoint(100).await);
    let (kept_conn, _) = register(&ctx, &kept, &edge, false).await;
    let (revoked_conn, _) = register(&ctx, &revoked, &edge, false).await;
    let (tx, rx) = mpsc::channel(4);
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    let syncing = tokio::spawn(route_sync_loop(
        Box::pin(stream),
        Arc::clone(&ctx.router),
        Arc::clone(&ctx.sessions),
        CancellationToken::new(),
    ));

    tx.send(table(&kept.id(), vec![])).await.unwrap();
    let reason = tokio::time::timeout(WAIT, revoked_conn.closed())
        .await
        .unwrap();
    assert!(reason.to_string().contains("unknown agent"));
    assert!(kept_conn.close_reason().is_none());

    // Revoking the last agent leaves an empty table.
    tx.send(RouteTable::default()).await.unwrap();
    tokio::time::timeout(WAIT, kept_conn.closed())
        .await
        .unwrap();
    drop(tx);
    syncing.await.unwrap();
}

#[tokio::test]
async fn a_superseded_connection_records_no_tenant() {
    let ctx = context(ProxyProtocolConfig::default(), 10);
    let edge = endpoint(100).await;
    let agent = endpoint(100).await;
    let tenant = TenantId::from_bytes(&[1; 32]);
    let (_old_conn, old) = register(&ctx, &agent, &edge, false).await;
    let (_new_conn, new) = register(&ctx, &agent, &edge, false).await;
    let record = |session: &AgentSession| {
        ctx.sessions
            .record_tenant_if_current(agent.id(), session.conn_stable_id(), tenant)
    };

    assert_eq!(record(&old), None);
    assert_eq!(ctx.sessions.iroh_count(&tenant), 0);
    assert_eq!(record(&new), Some(true));
    ctx.sessions.remove_if_current(&new);
    assert_eq!(record(&new), None);
    assert_eq!(ctx.sessions.iroh_count(&tenant), 0);
}

#[tokio::test]
async fn an_agent_can_only_have_so_many_control_streams_open() {
    let key = iroh::SecretKey::generate();
    let id = key.public();
    let (agent, edge) = tls_pair(&key).await;
    let sessions = Arc::new(SessionRegistry::new(EdgeMetrics::new(), 10));
    let served = tokio::spawn(serve_agent_conn(
        TunnelConn::Tls(edge),
        Arc::clone(&sessions),
        router_knowing(&id),
        EdgeMetrics::new(),
        None,
    ));
    wait_until(|| sessions.get(&id).is_some()).await;

    let mut unfinished = Vec::new();
    for _ in 0..CONTROL_STREAMS_PER_SESSION {
        let (mut send, recv) = agent.open_bi().await.unwrap();
        write_control_prefix(&mut send).await.unwrap();
        unfinished.push((send, recv));
    }
    let (mut send, mut recv) = agent.open_bi().await.unwrap();
    write_control_prefix(&mut send).await.unwrap();
    let mut byte = [0u8; 1];
    let dropped = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut byte)).await;
    assert!(!matches!(dropped.unwrap(), Ok(n) if n > 0));

    let (_, held) = unfinished.first_mut().unwrap();
    tokio::time::timeout(Duration::from_millis(100), held.read(&mut byte))
        .await
        .unwrap_err();
    agent.close(0, b"bye");
    served.await.unwrap().unwrap();
}
