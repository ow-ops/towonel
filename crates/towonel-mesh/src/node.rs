//! A running mesh device: iroh endpoint, peer handshakes, TCP forwarding.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use bytes::Bytes;
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream, presets::Minimal};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, Watcher};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;
use towonel_common::edge_cred::AuthFrame;
use towonel_common::mesh::MeshCred;
use towonel_common::time::now_ms;
use tracing::{debug, info, warn};

use crate::api::{Device, Netmap};
use crate::client::{MeshClient, StreamEvent};
use crate::dns;
use crate::packet::{self, Fragments, PacketInfo};
use crate::peer::{
    ForwardStatus, MAX_HELLO_LEN, MESH_ALPN, RENEW_HEADER, Trust, egress_allowed,
    exit_reply_allowed, flow_allowed, forward_header, hello_frame, inbound_allowed, is_current,
    is_internet, parse_forward_header,
};

const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Most paths carry 1400-byte UDP; PMTU discovery backs off if not.
const INITIAL_MTU: u16 = 1400;
/// Packets held per peer while its connection is being dialed.
const MAX_PENDING: usize = 16;
const PACKET_QUEUE: usize = 1024;
const FLOW_IDLE: Duration = Duration::from_mins(5);
const MAX_FLOWS: usize = 65_536;
const MAX_RECONNECT_DELAY: Duration = Duration::from_mins(1);
/// Coalesces bursts of address changes into one report.
const ADDR_REPORT_SETTLE: Duration = Duration::from_secs(1);
/// Per device when a tag matches several: a down replica shouldn't stall.
const TAG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// A silent peer must not hold a handshake open.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an inbound connection waits for our own dial to the same peer.
/// Shorter than the handshake timeout the peer is counting down.
const CROSSED_DIAL_WAIT: Duration = Duration::from_secs(5);
/// Inbound handshakes at once; more are refused.
const MAX_HANDSHAKES: usize = 256;
/// Between attempts to reach a peer, or to renew our credential.
const REDIAL_DELAY: Duration = Duration::from_secs(1);
const RENEW_DELAY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Default)]
pub struct NodeOptions {
    /// Bind the iroh socket here instead of all interfaces.
    pub bind: Option<SocketAddr>,
    /// Peers' streams go to these `host:port` origins by port, and nowhere
    /// else. `None`: this device's loopback.
    pub services: Option<Arc<HashMap<u16, String>>>,
}

/// Why a node stopped on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped {
    Revoked,
    KeyExpired,
}

#[derive(Debug, Clone)]
pub struct PeerStatus {
    pub device: Device,
    pub connected: bool,
    pub relayed: Option<bool>,
}

#[derive(Clone)]
pub struct MeshNode {
    inner: Arc<Inner>,
}

struct Peer {
    conn: Connection,
    /// Replaced when the peer renews it.
    cred: Arc<RwLock<MeshCred>>,
}

/// Held while connecting to a peer; keeps the last failure for those waiting.
type Dialing = Arc<tokio::sync::Mutex<Option<(Instant, String)>>>;

struct Inner {
    endpoint: Endpoint,
    client: MeshClient,
    lookup: MemoryLookup,
    netmap: watch::Sender<Netmap>,
    trust: RwLock<Trust>,
    hello: RwLock<(AuthFrame, MeshCred)>,
    conns: Mutex<HashMap<EndpointId, Peer>>,
    dialing: Mutex<HashMap<EndpointId, Dialing>>,
    /// Packets waiting for a connection that's being dialed.
    pending: Mutex<HashMap<EndpointId, Vec<Bytes>>>,
    /// Flows this device started, so replies pass the inbound policy.
    flows: Mutex<HashMap<Flow, Instant>>,
    fragments: Mutex<Fragments>,
    to_host: RwLock<Option<mpsc::Sender<Bytes>>>,
    /// Picked exit's device id, kept while unusable so traffic resumes.
    exit_choice: RwLock<Option<String>>,
    /// The picked exit while the netmap lists it as one.
    exit_peer: RwLock<Option<EndpointId>>,
    /// Exit only reachable via the relay; internet traffic is held back.
    exit_relayed: AtomicBool,
    /// Local ports of the iroh socket; its packets must never enter the TUN.
    transport_ports: Vec<u16>,
    services: Option<Arc<HashMap<u16, String>>>,
    stopped: RwLock<Option<Stopped>>,
    cancel: CancellationToken,
}

impl MeshNode {
    pub async fn start(
        client: MeshClient,
        key: iroh::SecretKey,
        opts: NodeOptions,
    ) -> anyhow::Result<Self> {
        let netmap = client.netmap().await?;
        let trust = Trust::from_netmap(&netmap)?;
        let hello = hello_frame(&client.cred().await?)?;

        let lookup = MemoryLookup::new();
        seed_lookup(&lookup, &netmap);
        let relay_mode = netmap
            .relay_url
            .as_deref()
            .map_or(RelayMode::Disabled, |u| {
                towonel_common::relay::relay_mode_from_url(u, "hub netmap")
            });
        let mut builder = Endpoint::builder(Minimal)
            .secret_key(key)
            .alpns(vec![MESH_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .address_lookup(lookup.clone())
            .transport_config(
                QuicTransportConfig::builder()
                    .keep_alive_interval(KEEP_ALIVE)
                    .initial_mtu(INITIAL_MTU)
                    .build(),
            );
        if let Some(bind) = opts.bind {
            builder = builder
                .clear_ip_transports()
                .bind_addr(bind)
                .map_err(|e| anyhow::anyhow!("invalid bind address {bind}: {e}"))?;
        }
        let endpoint = builder
            .bind()
            .await
            .context("failed to bind the mesh endpoint")?;
        debug!(device = %endpoint.id(), "mesh endpoint ready");

        let node = Self::new(
            endpoint,
            client,
            lookup,
            netmap,
            trust,
            hello,
            opts.services,
        );
        tokio::spawn(node.clone().accept_loop());
        tokio::spawn(node.clone().follow_netmap());
        tokio::spawn(node.clone().report_addrs());
        tokio::spawn(node.clone().report_services());
        tokio::spawn(node.clone().refresh_cred());
        Ok(node)
    }

    fn new(
        endpoint: Endpoint,
        client: MeshClient,
        lookup: MemoryLookup,
        netmap: Netmap,
        trust: Trust,
        hello: (AuthFrame, MeshCred),
        services: Option<Arc<HashMap<u16, String>>>,
    ) -> Self {
        let transport_ports = endpoint
            .bound_sockets()
            .iter()
            .map(SocketAddr::port)
            .collect();
        Self {
            inner: Arc::new(Inner {
                endpoint,
                client,
                lookup,
                netmap: watch::Sender::new(netmap),
                trust: RwLock::new(trust),
                hello: RwLock::new(hello),
                conns: Mutex::new(HashMap::new()),
                dialing: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
                flows: Mutex::new(HashMap::new()),
                fragments: Mutex::new(Fragments::default()),
                to_host: RwLock::new(None),
                exit_choice: RwLock::new(None),
                exit_peer: RwLock::new(None),
                exit_relayed: AtomicBool::new(false),
                transport_ports,
                services,
                stopped: RwLock::new(None),
                cancel: CancellationToken::new(),
            }),
        }
    }

    pub async fn shutdown(&self) {
        self.inner.cancel.cancel();
        self.inner.endpoint.close().await;
    }

    /// Resolves once the node stops, with the reason if the hub stopped it.
    pub async fn stopped(&self) -> Option<Stopped> {
        self.inner.cancel.cancelled().await;
        read(&self.inner.stopped).clone()
    }

    #[must_use]
    pub fn netmap(&self) -> watch::Receiver<Netmap> {
        self.inner.netmap.subscribe()
    }

    #[must_use]
    pub fn peers(&self) -> Vec<PeerStatus> {
        let netmap = self.inner.netmap.borrow().clone();
        let conns = lock(&self.inner.conns);
        netmap
            .peers
            .into_iter()
            .map(|device| {
                let conn = crate::peer::device_id_bytes(&device.device_id)
                    .ok()
                    .and_then(|id| EndpointId::from_bytes(&id).ok())
                    .and_then(|id| conns.get(&id))
                    .map(|p| &p.conn)
                    .filter(|c| c.close_reason().is_none());
                PeerStatus {
                    relayed: conn.and_then(relayed),
                    connected: conn.is_some(),
                    device,
                }
            })
            .collect()
    }

    /// `peer` is a device name, overlay IP or id; `None` stops.
    pub fn set_exit_node(&self, peer: Option<&str>) -> anyhow::Result<()> {
        let choice = match peer {
            None => None,
            Some(query) => {
                let device = find_peer(&self.inner.netmap.borrow(), query)
                    .cloned()
                    .with_context(|| format!("no device named {query} in the mesh"))?;
                if !device.is_exit_node() {
                    bail!("{} is not an approved exit node", device.name);
                }
                Some(device.device_id)
            }
        };
        *write(&self.inner.exit_choice) = choice;
        self.resolve_exit(&self.inner.netmap.borrow());
        Ok(())
    }

    /// The picked exit, even while unusable.
    #[must_use]
    pub fn exit_node(&self) -> Option<Device> {
        let choice = read(&self.inner.exit_choice).clone()?;
        let netmap = self.inner.netmap.borrow();
        netmap.peers.iter().find(|d| d.device_id == choice).cloned()
    }

    /// Peers see it only once a tenant member approves this device.
    pub async fn advertise_exit_node(&self, advertise: bool) -> anyhow::Result<()> {
        self.inner.client.advertise_exit_node(advertise).await
    }

    /// Exit routing keeps these on the host's routes.
    #[must_use]
    pub fn transport_ports(&self) -> Vec<u16> {
        self.inner.transport_ports.clone()
    }

    fn resolve_exit(&self, netmap: &Netmap) {
        let choice = read(&self.inner.exit_choice).clone();
        let peer = choice.as_ref().and_then(|choice| {
            netmap
                .peers
                .iter()
                .find(|d| &d.device_id == choice && d.is_exit_node())
                .and_then(|d| crate::peer::device_id_bytes(&d.device_id).ok())
                .and_then(|id| EndpointId::from_bytes(&id).ok())
        });
        let old = std::mem::replace(&mut *write(&self.inner.exit_peer), peer);
        // Dial early so a direct path is ready.
        if let Some(exit) = peer {
            self.dial(exit, None);
        }
        if choice.is_some() && old.is_some() && peer.is_none() {
            warn!("the exit node is gone or no longer approved; internet traffic is dropped");
        }
    }

    fn serving_exit(&self) -> bool {
        self.inner.netmap.borrow().this_device.is_exit_node()
    }

    /// Route IP packets between the host and the mesh: packets sent on the
    /// returned sender go to peers, packets from peers arrive on the
    /// receiver. Attaching again replaces the previous channel.
    #[must_use]
    pub fn packet_channel(&self) -> (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) {
        let (from_host_tx, mut from_host) = mpsc::channel::<Bytes>(PACKET_QUEUE);
        let (to_host, to_host_rx) = mpsc::channel(PACKET_QUEUE);
        *write(&self.inner.to_host) = Some(to_host);
        let node = self.clone();
        tokio::spawn(async move {
            loop {
                let packet = tokio::select! {
                    () = node.inner.cancel.cancelled() => return,
                    packet = from_host.recv() => match packet {
                        Some(p) => p,
                        None => return,
                    },
                };
                node.route_out(packet);
            }
        });
        (from_host_tx, to_host_rx)
    }

    fn route_out(&self, packet: Bytes) {
        let Some(info) = packet::parse(&packet) else {
            return;
        };
        let own = read(&self.inner.hello).1.clone();
        if info.src != IpAddr::V4(own.ipv4) && info.src != IpAddr::V6(own.ipv6) {
            // As an exit: NAT sends replies back to the peer's overlay IP.
            if is_internet(info.src) && self.serving_exit() {
                let peer = read(&self.inner.trust).by_ip.get(&info.dst).copied();
                if let Some(id) = peer.and_then(|id| EndpointId::from_bytes(&id).ok())
                    && let Path::Direct(conn) = self.path(id)
                {
                    self.send_packet(&conn, packet);
                }
            }
            return;
        }
        // Our own QUIC routed into the overlay would tunnel inside itself:
        // iroh probes every local address, including the TUN's.
        if info.proto == packet::PROTO_UDP && self.inner.transport_ports.contains(&info.src_port) {
            return;
        }
        if dns::is_query(&info) {
            if let Some(reply) = self.answer_dns(&packet) {
                self.deliver(Bytes::from(reply));
            }
            return;
        }
        let peer = read(&self.inner.trust).by_ip.get(&info.dst).copied();
        let later_fragment = packet::is_later_fragment(&packet);
        if let Some(id) = peer.and_then(|id| EndpointId::from_bytes(&id).ok()) {
            if !later_fragment {
                self.track(Flow::outbound(&info));
            }
            self.send_to(id, packet);
            return;
        }
        let exit = *read(&self.inner.exit_peer);
        if let Some(exit) = exit.filter(|_| is_internet(info.dst)) {
            match self.path(exit) {
                Path::Direct(conn) => {
                    self.note_exit_relayed(false);
                    if !later_fragment {
                        self.track(Flow::outbound(&info));
                    }
                    self.send_packet(&conn, packet);
                }
                Path::Relayed => self.note_exit_relayed(true),
                Path::Down => self.dial(exit, None),
            }
        }
    }

    /// The open connection to `id`, unless its credential ran out.
    fn live(&self, id: EndpointId) -> Option<Connection> {
        lock(&self.inner.conns)
            .get(&id)
            .filter(|p| p.conn.close_reason().is_none() && !expired(&read(&p.cred)))
            .map(|p| p.conn.clone())
    }

    /// Internet traffic never crosses the relay: its host may forbid VPNs.
    fn path(&self, id: EndpointId) -> Path {
        match self.live(id) {
            Some(conn) if relayed(&conn) == Some(false) => Path::Direct(conn),
            Some(_) => Path::Relayed,
            None => Path::Down,
        }
    }

    fn note_exit_relayed(&self, relayed: bool) {
        if self.inner.exit_relayed.swap(relayed, Ordering::Relaxed) == relayed {
            return;
        }
        if relayed {
            warn!("the exit node is only reachable through the relay; internet traffic is blocked");
        } else {
            info!("direct path to the exit node; internet traffic flows again");
        }
    }

    fn send_to(&self, id: EndpointId, packet: Bytes) {
        if let Some(conn) = self.live(id) {
            self.send_packet(&conn, packet);
            return;
        }
        self.dial(id, Some(packet));
    }

    /// Connect to `id` in the background, then send what queued up.
    fn dial(&self, id: EndpointId, packet: Option<Bytes>) {
        let first = {
            let mut pending = lock(&self.inner.pending);
            let first = !pending.contains_key(&id);
            let queue = pending.entry(id).or_default();
            if let Some(packet) = packet
                && queue.len() < MAX_PENDING
            {
                queue.push(packet);
            }
            drop(pending);
            first
        };
        if first {
            let node = self.clone();
            tokio::spawn(async move {
                let conn = node.connection(id).await;
                if let Err(e) = &conn {
                    debug!(error = %e, peer = %id, "dropping packets for unreachable peer");
                    // Still pending meanwhile, so a busy sender can't redial
                    // in a tight loop.
                    tokio::time::sleep(REDIAL_DELAY).await;
                }
                let queued = lock(&node.inner.pending).remove(&id).unwrap_or_default();
                if let Ok(conn) = conn {
                    for packet in queued {
                        node.send_packet(&conn, packet);
                    }
                }
            });
        }
    }

    fn send_packet(&self, conn: &Connection, packet: Bytes) {
        match conn.max_datagram_size() {
            Some(max) if packet.len() <= max => {
                if let Err(e) = conn.send_datagram(packet) {
                    debug!(error = %e, "datagram send failed");
                }
            }
            Some(max) => {
                // Only IPv4 can shrink: IPv6 hosts ignore MTUs below 1280.
                let mtu = u16::try_from(max).unwrap_or(u16::MAX);
                if let Some(icmp) = packet::icmpv4_frag_needed(&packet, mtu) {
                    self.deliver(Bytes::from(icmp));
                }
            }
            None => debug!("peer does not accept datagrams"),
        }
    }

    fn answer_dns(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let netmap = self.inner.netmap.borrow();
        let addrs = |d: &Device| Some((d.ipv4.parse().ok()?, d.ipv6.parse().ok()?));
        dns::answer(packet, &netmap.dns_domain, |name| {
            std::iter::once(&netmap.this_device)
                .chain(&netmap.peers)
                .find(|d| d.name == name)
                .and_then(addrs)
        })
    }

    fn route_in(&self, packet: Bytes, peer_cred: &MeshCred, conn: &Connection) {
        let Some(info) = packet::parse(&packet) else {
            return;
        };
        let info = lock(&self.inner.fragments).resolve(peer_cred.device_id, &packet, info);
        let own = read(&self.inner.hello).1.clone();
        let from_exit =
            read(&self.inner.exit_peer).is_some_and(|exit| exit.as_bytes() == &peer_cred.device_id);
        let reply = {
            let flows = lock(&self.inner.flows);
            let live = |flow| {
                flows
                    .get(&flow)
                    .is_some_and(|seen| seen.elapsed() < FLOW_IDLE)
            };
            // An ICMP error answers the flow it quotes, but only from that
            // flow's peer or our exit: otherwise any peer could kill our flows.
            live(Flow::reply_to(&info))
                || packet::icmp_error_quote(&packet)
                    .is_some_and(|q| (q.dst == info.src || from_exit) && live(Flow::outbound(&q)))
        };
        let trust = read(&self.inner.trust);
        let policy = trust.policy.as_ref();
        let direct = || relayed(conn) == Some(false);
        let allowed = inbound_allowed(&info, peer_cred, &own, reply, policy)
            || (from_exit && direct() && exit_reply_allowed(&info, &own, reply))
            || (self.serving_exit() && direct() && egress_allowed(&info, peer_cred, &own, policy));
        drop(trust);
        if !allowed {
            return;
        }
        if read(&self.inner.to_host).is_none() {
            // No TUN here (an agent): refuse now rather than let the sender
            // time out.
            if let Some(refusal) = packet::port_unreachable(&packet) {
                self.send_packet(conn, Bytes::from(refusal));
            }
            return;
        }
        self.deliver(packet);
    }

    fn deliver(&self, packet: Bytes) {
        if let Some(tx) = read(&self.inner.to_host).as_ref()
            && tx.try_send(packet).is_err()
        {
            debug!("host packet queue full; dropping");
        }
    }

    fn track(&self, flow: Flow) {
        let mut flows = lock(&self.inner.flows);
        if flows.len() >= MAX_FLOWS {
            flows.retain(|_, seen| seen.elapsed() < FLOW_IDLE);
        }
        if flows.len() < MAX_FLOWS {
            flows.insert(flow, Instant::now());
        }
    }

    /// Open a TCP stream to `port` on `peer`: a device name, overlay IP,
    /// device id, or `tag:<name>` to try that tag's devices in turn, those
    /// serving `port` first.
    pub async fn open_tcp(
        &self,
        peer: &str,
        port: u16,
    ) -> anyhow::Result<(SendStream, RecvStream)> {
        let netmap = self.inner.netmap.borrow().clone();
        let mut candidates: Vec<&Device> = if peer.starts_with("tag:") {
            netmap
                .peers
                .iter()
                .filter(|d| d.tags.iter().any(|t| t == peer))
                .collect()
        } else {
            find_peer(&netmap, peer).into_iter().collect()
        };
        candidates.sort_by_key(|d| {
            (
                !d.services.contains(&port),
                std::cmp::Reverse(d.last_seen_at_ms),
            )
        });
        let Some((last, rest)) = candidates.split_last() else {
            bail!("no device named {peer} in the mesh");
        };
        for device in rest {
            match tokio::time::timeout(TAG_ATTEMPT_TIMEOUT, self.open_tcp_to(device, port)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => {
                    debug!(error = %e, device = %device.name, "trying the next tagged device");
                }
                Err(_) => debug!(device = %device.name, "no answer; trying the next tagged device"),
            }
        }
        self.open_tcp_to(last, port).await
    }

    async fn open_tcp_to(
        &self,
        device: &Device,
        port: u16,
    ) -> anyhow::Result<(SendStream, RecvStream)> {
        let id = EndpointId::from_bytes(&crate::peer::device_id_bytes(&device.device_id)?)?;
        let conn = self.connection(id).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&forward_header(port)).await?;
        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await?;
        match ForwardStatus::from_byte(status[0]) {
            ForwardStatus::Ok => Ok((send, recv)),
            ForwardStatus::Denied => bail!(
                "{} does not accept connections from this device",
                device.name
            ),
            ForwardStatus::Unreachable => bail!("nothing is listening on {}:{port}", device.name),
        }
    }

    /// One dial at a time per peer; everyone waiting shares the outcome.
    async fn connection(&self, id: EndpointId) -> anyhow::Result<Connection> {
        if let Some(conn) = self.live(id) {
            return Ok(conn);
        }
        let asked = Instant::now();
        let dialing = self.dialing(id);
        let mut failed = dialing.lock().await;
        if let Some(conn) = self.live(id) {
            return Ok(conn);
        }
        if let Some((at, error)) = failed.as_ref()
            && *at >= asked
        {
            bail!("{error}");
        }
        let conn = match self.connect(id).await {
            Ok(conn) => Ok(conn),
            // The peer turns ours down when it's connecting to us too.
            Err(e) => self.live(id).ok_or_else(|| {
                *failed = Some((Instant::now(), format!("{e:#}")));
                e
            }),
        };
        drop(failed);
        conn
    }

    fn dialing(&self, id: EndpointId) -> Dialing {
        Arc::clone(lock(&self.inner.dialing).entry(id).or_default())
    }

    async fn connect(&self, id: EndpointId) -> anyhow::Result<Connection> {
        let conn = self
            .inner
            .endpoint
            .connect(EndpointAddr::new(id), MESH_ALPN)
            .await
            .context("could not reach the peer")?;
        let hello = async {
            let (mut send, mut recv) = conn.open_bi().await?;
            self.send_hello(&mut send).await?;
            AuthFrame::decode(&recv.read_to_end(MAX_HELLO_LEN).await?)
        };
        let theirs = tokio::time::timeout(HANDSHAKE_TIMEOUT, hello)
            .await
            .context("the peer did not finish the handshake")??;
        let peer_cred = self.verify(&theirs, id)?;
        self.register(conn.clone(), peer_cred);
        Ok(conn)
    }

    async fn accept_loop(self) {
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        loop {
            let incoming = tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                incoming = self.inner.endpoint.accept() => incoming,
            };
            let Some(incoming) = incoming else { return };
            let Ok(permit) = Arc::clone(&handshakes).try_acquire_owned() else {
                debug!("too many handshakes; refusing a mesh connection");
                incoming.refuse();
                continue;
            };
            let node = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, node.accept(incoming)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => debug!(error = %e, "inbound mesh connection rejected"),
                    Err(_) => debug!("inbound mesh handshake timed out"),
                }
            });
        }
    }

    async fn accept(&self, incoming: iroh::endpoint::Incoming) -> anyhow::Result<()> {
        let conn = incoming.await?;
        let id = conn.remote_id();
        if !read(&self.inner.trust).peers.contains_key(id.as_bytes()) {
            conn.close(1u32.into(), b"unauthorized");
            bail!("peer is not in the netmap");
        }
        // When both sides dial at once, the lower id's connection stays: it
        // waits for its own dial, the other side takes what comes in.
        let dialing = self.dialing(id);
        let mut crossed = false;
        let _turn = match Arc::clone(&dialing).try_lock_owned() {
            Ok(turn) => Some(turn),
            Err(_) if self.inner.endpoint.id().as_bytes() < id.as_bytes() => {
                crossed = true;
                tokio::time::timeout(CROSSED_DIAL_WAIT, dialing.lock_owned())
                    .await
                    .ok()
            }
            Err(_) => None,
        };
        if crossed && self.live(id).is_some_and(|c| c.side().is_client()) {
            conn.close(0u32.into(), b"crossed");
            return Ok(());
        }
        let (mut send, mut recv) = conn.accept_bi().await?;
        let theirs = AuthFrame::decode(&recv.read_to_end(MAX_HELLO_LEN).await?)?;
        let peer_cred = match self.verify(&theirs, id) {
            Ok(c) => c,
            Err(e) => {
                conn.close(1u32.into(), b"unauthorized");
                return Err(e);
            }
        };
        self.send_hello(&mut send).await?;
        self.register(conn, peer_cred);
        Ok(())
    }

    async fn send_hello(&self, send: &mut SendStream) -> anyhow::Result<()> {
        let frame = read(&self.inner.hello).0.encode();
        send.write_all(&frame).await?;
        send.finish()?;
        Ok(())
    }

    fn verify(&self, frame: &AuthFrame, id: EndpointId) -> anyhow::Result<MeshCred> {
        read(&self.inner.trust).verify(frame, id.as_bytes(), now_ms())
    }

    fn register(&self, conn: Connection, peer_cred: MeshCred) {
        let id = conn.remote_id();
        let cred = Arc::new(RwLock::new(peer_cred));
        let peer = Peer {
            conn: conn.clone(),
            cred: Arc::clone(&cred),
        };
        let old = lock(&self.inner.conns).insert(id, peer);
        if let Some(old) = old {
            old.conn.close(0u32.into(), b"replaced");
        }
        // The netmap may have changed since the credential was checked.
        if !self.still_trusted(id, &read(&cred)) {
            conn.close(2u32.into(), b"credential out of date");
        }
        tokio::spawn(self.clone().serve(conn, cred));
    }

    fn still_trusted(&self, id: EndpointId, cred: &MeshCred) -> bool {
        read(&self.inner.trust)
            .peers
            .get(id.as_bytes())
            .is_some_and(|device| is_current(cred, device))
    }

    /// Either side may open streams on a connection, whoever dialed it.
    async fn serve(self, conn: Connection, peer_cred: Arc<RwLock<MeshCred>>) {
        loop {
            let (send, recv) = tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                datagram = conn.read_datagram() => match datagram {
                    Ok(packet) => {
                        let cred = read(&peer_cred).clone();
                        if expired(&cred) {
                            conn.close(3u32.into(), b"credential expired");
                            break;
                        }
                        self.route_in(packet, &cred, &conn);
                        continue;
                    }
                    Err(_) => break,
                },
                stream = conn.accept_bi() => match stream {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };
            let node = self.clone();
            let (conn, peer_cred) = (conn.clone(), Arc::clone(&peer_cred));
            tokio::spawn(async move {
                if let Err(e) = node.serve_stream(send, recv, &conn, &peer_cred).await {
                    debug!(error = %e, "mesh forward ended");
                }
            });
        }
        let mut conns = lock(&self.inner.conns);
        if conns
            .get(&conn.remote_id())
            .is_some_and(|p| p.conn.stable_id() == conn.stable_id())
        {
            conns.remove(&conn.remote_id());
        }
    }

    async fn serve_stream(
        &self,
        send: SendStream,
        mut recv: RecvStream,
        conn: &Connection,
        peer_cred: &RwLock<MeshCred>,
    ) -> anyhow::Result<()> {
        let mut header = [0u8; 4];
        recv.read_exact(&mut header).await?;
        if header == RENEW_HEADER {
            let frame = AuthFrame::decode(&recv.read_to_end(MAX_HELLO_LEN).await?)?;
            let renewed = self.verify(&frame, conn.remote_id())?;
            *write(peer_cred) = renewed;
            return Ok(());
        }
        let port = parse_forward_header(header).context("unknown forward header")?;
        let cred = read(peer_cred).clone();
        if expired(&cred) {
            conn.close(3u32.into(), b"credential expired");
            return Ok(());
        }
        let allowed = {
            let own = read(&self.inner.hello).1.clone();
            let trust = read(&self.inner.trust);
            flow_allowed(trust.policy.as_ref(), &cred, &own, packet::PROTO_TCP, port)
        };
        forward(send, recv, port, allowed, self.inner.services.as_deref()).await
    }

    async fn follow_netmap(self) {
        let mut delay = Duration::from_secs(1);
        while !self.inner.cancel.is_cancelled() {
            match self.inner.client.netmap_stream().await {
                Ok(mut stream) => loop {
                    let event = tokio::select! {
                        () = self.inner.cancel.cancelled() => return,
                        event = stream.next() => event,
                    };
                    match event {
                        Ok(Some(StreamEvent::Netmap(netmap))) => {
                            delay = Duration::from_secs(1);
                            self.apply_netmap(*netmap);
                        }
                        Ok(Some(StreamEvent::Revoked)) => return self.stop(Stopped::Revoked),
                        Ok(Some(StreamEvent::KeyExpired)) => return self.stop(Stopped::KeyExpired),
                        Ok(None) => break,
                        Err(e) => {
                            debug!(error = %e, "netmap stream dropped");
                            break;
                        }
                    }
                },
                Err(e) => warn!(error = %e, "cannot reach the hub; retrying"),
            }
            tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(MAX_RECONNECT_DELAY);
        }
    }

    fn apply_netmap(&self, netmap: Netmap) {
        let trust = match Trust::from_netmap(&netmap) {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, "ignoring malformed netmap");
                return;
            }
        };
        seed_lookup(&self.inner.lookup, &netmap);
        lock(&self.inner.dialing).retain(|id, _| trust.peers.contains_key(id.as_bytes()));
        *write(&self.inner.trust) = trust;
        // Gone, or no longer who its credential says: the peer has to connect
        // again with a new one.
        lock(&self.inner.conns).retain(|id, peer| {
            let keep = self.still_trusted(*id, &read(&peer.cred));
            if !keep {
                peer.conn
                    .close(2u32.into(), b"removed or changed in the mesh");
            }
            keep
        });
        self.resolve_exit(&netmap);
        self.inner.netmap.send_replace(netmap);
    }

    fn stop(&self, reason: Stopped) {
        info!(?reason, "hub stopped this device");
        *write(&self.inner.stopped) = Some(reason);
        self.inner.cancel.cancel();
    }

    async fn report_addrs(self) {
        let mut watcher = self.inner.endpoint.watch_addr();
        let mut reported: Option<EndpointAddr> = None;
        loop {
            let addr = without_overlay(watcher.get(), &self.inner.netmap.borrow().this_device);
            if !addr.addrs.is_empty() && reported.as_ref() != Some(&addr) {
                match self.inner.client.report_endpoint(&addr).await {
                    Ok(()) => reported = Some(addr),
                    Err(e) => debug!(error = %e, "endpoint report failed; will retry"),
                }
            }
            tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                changed = watcher.updated() => if changed.is_err() { return },
                () = tokio::time::sleep(MAX_RECONNECT_DELAY), if reported.is_none() => {}
            }
            tokio::time::sleep(ADDR_REPORT_SETTLE).await;
        }
    }

    /// Tell the hub which ports peers can reach here, retrying until it
    /// hears; also clears ports left from a previous run.
    async fn report_services(self) {
        let mut ports: Vec<u16> = self
            .inner
            .services
            .as_deref()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        ports.sort_unstable();
        if self.inner.netmap.borrow().this_device.services == ports {
            return;
        }
        let mut delay = Duration::from_secs(1);
        loop {
            match self.inner.client.report_services(&ports).await {
                Ok(()) => return,
                Err(e) => debug!(error = %e, "services report failed; will retry"),
            }
            tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
            delay = (delay * 2).min(MAX_RECONNECT_DELAY);
        }
    }

    /// Re-fetch our own credential at half its lifetime, or once the netmap
    /// contradicts it: peers refuse it from then on.
    async fn refresh_cred(self) {
        let mut netmap = self.inner.netmap.subscribe();
        loop {
            let own = read(&self.inner.hello).1.clone();
            let wait = Duration::from_millis(own.not_after_ms.saturating_sub(now_ms()) / 2)
                .max(RENEW_DELAY);
            let outdated = async {
                drop(netmap.wait_for(|m| !is_current(&own, &m.this_device)).await);
            };
            tokio::select! {
                () = self.inner.cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
                () = outdated => {}
            }
            match self.inner.client.cred().await.and_then(|c| hello_frame(&c)) {
                Ok(hello) => self.renew(hello),
                Err(e) => warn!(error = %e, "credential refresh failed; will retry"),
            }
            // The netmap can lag behind a credential, or the hub be down.
            let current = {
                let own = read(&self.inner.hello);
                is_current(&own.1, &self.inner.netmap.borrow().this_device)
            };
            if !current {
                tokio::select! {
                    () = self.inner.cancel.cancelled() => return,
                    () = tokio::time::sleep(RENEW_DELAY) => {}
                }
            }
        }
    }

    /// Hand the new credential to connected peers, so long-lived connections
    /// outlast the old one.
    fn renew(&self, hello: (AuthFrame, MeshCred)) {
        *write(&self.inner.hello) = hello;
        for peer in lock(&self.inner.conns).values() {
            let (node, conn) = (self.clone(), peer.conn.clone());
            tokio::spawn(async move {
                let sent = async {
                    let (mut send, _recv) = conn.open_bi().await?;
                    send.write_all(&RENEW_HEADER).await?;
                    node.send_hello(&mut send).await
                };
                if let Err(e) = sent.await {
                    debug!(error = %e, "could not renew the credential with a peer");
                }
            });
        }
    }
}

/// Splice an accepted stream to `127.0.0.1:port`, or to the origin `services`
/// maps the port to. Nothing else: a peer can't wander into the LAN.
async fn forward(
    mut send: SendStream,
    mut recv: RecvStream,
    port: u16,
    allowed: bool,
    services: Option<&HashMap<u16, String>>,
) -> anyhow::Result<()> {
    if !allowed {
        send.write_all(&[ForwardStatus::Denied as u8]).await?;
        return Ok(());
    }
    let tcp = match services {
        None => tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await,
        Some(map) => match map.get(&port) {
            Some(origin) => tokio::net::TcpStream::connect(origin.as_str()).await,
            None => Err(std::io::ErrorKind::NotFound.into()),
        },
    };
    let Ok(tcp) = tcp else {
        send.write_all(&[ForwardStatus::Unreachable as u8]).await?;
        return Ok(());
    };
    send.write_all(&[ForwardStatus::Ok as u8]).await?;
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upstream = async {
        let res = tokio::io::copy(&mut recv, &mut tcp_write).await;
        drop(tcp_write.shutdown().await);
        res
    };
    let downstream = async {
        let res = tokio::io::copy(&mut tcp_read, &mut send).await;
        drop(send.finish());
        res
    };
    let (up, down) = tokio::join!(upstream, downstream);
    up?;
    down?;
    Ok(())
}

enum Path {
    Direct(Connection),
    Relayed,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    proto: u8,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
}

impl Flow {
    const fn outbound(p: &PacketInfo) -> Self {
        Self {
            proto: p.proto,
            local_port: p.src_port,
            remote: p.dst,
            remote_port: p.dst_port,
        }
    }

    const fn reply_to(p: &PacketInfo) -> Self {
        Self {
            proto: p.proto,
            local_port: p.dst_port,
            remote: p.src,
            remote_port: p.src_port,
        }
    }
}

fn expired(cred: &MeshCred) -> bool {
    cred.not_after_ms <= now_ms()
}

fn seed_lookup(lookup: &MemoryLookup, netmap: &Netmap) {
    for peer in &netmap.peers {
        if let Some(addr) = peer.endpoint.clone() {
            lookup.set_endpoint_info(without_overlay(addr, peer));
        }
    }
}

/// Drop a device's own overlay addresses from its endpoint: reaching it
/// through the mesh to build the mesh would loop.
fn without_overlay(mut addr: EndpointAddr, device: &Device) -> EndpointAddr {
    let overlay: Vec<IpAddr> = [&device.ipv4, &device.ipv6]
        .iter()
        .filter_map(|ip| ip.parse().ok())
        .collect();
    addr.addrs.retain(|a| match a {
        iroh::TransportAddr::Ip(sock) => !overlay.contains(&sock.ip()),
        _ => true,
    });
    addr
}

fn find_peer<'a>(netmap: &'a Netmap, query: &str) -> Option<&'a Device> {
    netmap
        .peers
        .iter()
        .find(|d| d.name == query || d.ipv4 == query || d.ipv6 == query || d.device_id == query)
}

fn relayed(conn: &Connection) -> Option<bool> {
    conn.paths()
        .iter()
        .find(iroh::endpoint::Path::is_selected)
        .map(|p| p.remote_addr().is_relay())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer};
    use serde_json::json;
    use towonel_common::identity::{TenantId, TenantKeypair};
    use towonel_common::mesh::{MESH_CRED_SIGN_CONTEXT, MESH_CRED_VERSION};

    use super::*;

    const HOUR_MS: u64 = 3_600_000;

    /// Signs credentials and builds netmaps like the hub, without the HTTP.
    struct Hub {
        key: ml_dsa_65::PrivateKey,
        public_key_b64: String,
        tenant: TenantId,
        devices: Vec<Device>,
    }

    impl Hub {
        fn new() -> Self {
            let (public, key) = ml_dsa_65::KG::try_keygen().unwrap();
            Self {
                key,
                public_key_b64: B64.encode(public.into_bytes()),
                tenant: TenantKeypair::generate().id(),
                devices: Vec::new(),
            }
        }

        fn hello(&self, device: usize, not_after_ms: u64) -> (AuthFrame, MeshCred) {
            let device = &self.devices[device];
            let cred = MeshCred {
                version: MESH_CRED_VERSION,
                kid: 1,
                device_id: crate::peer::device_id_bytes(&device.device_id).unwrap(),
                tenant_id: self.tenant,
                ipv4: device.ipv4.parse().unwrap(),
                ipv6: device.ipv6.parse().unwrap(),
                tags: device.tags.clone(),
                owner: device.owner.clone(),
                not_after_ms,
            };
            let cred_cbor = cred.to_cbor().unwrap();
            let sig = self
                .key
                .try_sign(&cred_cbor, MESH_CRED_SIGN_CONTEXT)
                .unwrap();
            let frame = AuthFrame {
                kid: 1,
                cred_cbor,
                sig,
            };
            (frame, cred)
        }

        fn netmap(&self, device: usize) -> Netmap {
            let mut peers = self.devices.clone();
            let this_device = peers.remove(device);
            serde_json::from_value(json!({
                "tenant_id": self.tenant.to_string(),
                "self": this_device,
                "peers": peers,
                "hub_keys": [{"kid": 1, "public_key_b64": self.public_key_b64}],
                "relay_url": null,
            }))
            .unwrap()
        }

        /// Two connected-to-nothing nodes, the lower device id first.
        async fn pair(&mut self) -> [MeshNode; 2] {
            let mut keys = [1, 2].map(|seed| iroh::SecretKey::from([seed; 32]));
            keys.sort_by_key(|k| *k.public().as_bytes());
            let mut endpoints = Vec::new();
            for (i, key) in keys.iter().enumerate() {
                let lookup = MemoryLookup::new();
                let endpoint = Endpoint::builder(Minimal)
                    .secret_key(key.clone())
                    .alpns(vec![MESH_ALPN.to_vec()])
                    .relay_mode(RelayMode::Disabled)
                    .address_lookup(lookup.clone())
                    .clear_ip_transports()
                    .bind_addr("127.0.0.1:0")
                    .unwrap()
                    .bind()
                    .await
                    .unwrap();
                let addr = EndpointAddr::new(endpoint.id())
                    .with_ip_addr(endpoint.bound_sockets().into_iter().next().unwrap());
                self.devices.push(
                    serde_json::from_value(json!({
                        "device_id": hex::encode(key.public().as_bytes()),
                        "name": format!("node{i}"), "os": null,
                        "ipv4": format!("100.64.0.{}", i + 1), "ipv6": format!("fd00::{}", i + 1),
                        "tags": [], "owner": "alice", "key_expires_at_ms": null,
                        "created_at_ms": 0, "last_seen_at_ms": null, "endpoint": addr,
                    }))
                    .unwrap(),
                );
                endpoints.push((endpoint, lookup));
            }
            let mut endpoints = endpoints.into_iter();
            [0, 1].map(|i| {
                let (endpoint, lookup) = endpoints.next().unwrap();
                let netmap = self.netmap(i);
                seed_lookup(&lookup, &netmap);
                let node = MeshNode::new(
                    endpoint,
                    MeshClient::new("http://127.0.0.1:1", keys[i].clone()).unwrap(),
                    lookup,
                    netmap.clone(),
                    Trust::from_netmap(&netmap).unwrap(),
                    self.hello(i, now_ms() + HOUR_MS),
                    None,
                );
                tokio::spawn(node.clone().accept_loop());
                node
            })
        }
    }

    fn id(node: &MeshNode) -> EndpointId {
        node.inner.endpoint.id()
    }

    async fn eventually(what: &str, check: impl Fn() -> bool + Send + Sync) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    fn udp(src: &str, dst: &str, dst_port: u16) -> Vec<u8> {
        let (src, dst): (Ipv4Addr, Ipv4Addr) = (src.parse().unwrap(), dst.parse().unwrap());
        let mut p = vec![0x45, 0, 0, 44, 0, 7, 0, 0, 64, packet::PROTO_UDP, 0, 0];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&5000u16.to_be_bytes());
        p.extend_from_slice(&dst_port.to_be_bytes());
        p.resize(44, 0);
        p
    }

    #[tokio::test]
    async fn concurrent_dials_share_one_connection() {
        let [a, b] = Hub::new().pair().await;
        let (one, two, three) = tokio::join!(
            a.connection(id(&b)),
            a.connection(id(&b)),
            a.connection(id(&b))
        );
        let one = one.unwrap();
        assert_eq!(one.stable_id(), two.unwrap().stable_id());
        assert_eq!(one.stable_id(), three.unwrap().stable_id());
        assert!(one.close_reason().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn crossed_dials_settle_on_one_connection() {
        for _ in 0..10 {
            let [low, high] = Hub::new().pair().await;
            let (from_low, from_high) =
                tokio::join!(low.connection(id(&high)), high.connection(id(&low)));
            let (from_low, from_high) = (from_low.unwrap(), from_high.unwrap());
            // Whatever a caller got must keep working.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(from_low.close_reason().is_none());
            assert!(from_high.close_reason().is_none());
            assert_ne!(from_low.side(), from_high.side(), "two connections");
        }
    }

    #[tokio::test]
    async fn a_restarted_peer_replaces_its_old_connection() {
        let [low, high] = Hub::new().pair().await;
        let old = low.connection(id(&high)).await.unwrap();
        eventually("not registered", || high.live(id(&low)).is_some()).await;
        // The higher id forgot everything, as after a crash.
        lock(&high.inner.conns).clear();
        let new = high.connection(id(&low)).await.unwrap();
        eventually("old connection kept", || old.close_reason().is_some()).await;
        assert!(new.close_reason().is_none());
        assert!(low.live(id(&high)).is_some());
    }

    #[tokio::test]
    async fn a_changed_peer_has_to_present_a_new_credential() {
        let mut hub = Hub::new();
        let [a, b] = hub.pair().await;
        let conn = a.connection(id(&b)).await.unwrap();
        a.apply_netmap(hub.netmap(0));
        assert!(conn.close_reason().is_none(), "nothing changed");

        hub.devices[1].tags = vec!["tag:server".into()];
        a.apply_netmap(hub.netmap(0));
        assert!(conn.close_reason().is_some());
        let err = a.connection(id(&b)).await.unwrap_err();
        assert!(err.to_string().contains("out of date"), "{err}");

        b.renew(hub.hello(1, now_ms() + HOUR_MS));
        a.connection(id(&b)).await.unwrap();

        hub.devices[1].key_expires_at_ms = Some(0);
        a.apply_netmap(hub.netmap(0));
        assert!(a.live(id(&b)).is_none(), "expired key kept its connection");
    }

    #[tokio::test]
    async fn an_expired_credential_ends_the_connection() {
        let mut hub = Hub::new();
        let [a, b] = hub.pair().await;
        *write(&b.inner.hello) = hub.hello(1, now_ms() + 1_000);
        let conn = b.connection(id(&a)).await.unwrap();
        eventually("not registered", || a.live(id(&b)).is_some()).await;
        let (_to_mesh, mut inbox) = a.packet_channel();
        let packet = Bytes::from(udp("100.64.0.2", "100.64.0.1", 53));
        conn.send_datagram(packet.clone()).unwrap();
        assert_eq!(inbox.recv().await.unwrap(), packet);

        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert!(a.live(id(&b)).is_none());
        conn.send_datagram(packet).unwrap();
        eventually("still connected", || conn.close_reason().is_some()).await;
        assert!(inbox.try_recv().is_err(), "delivered after expiry");
    }

    #[tokio::test]
    async fn a_renewed_credential_keeps_the_connection() {
        let mut hub = Hub::new();
        let [a, b] = hub.pair().await;
        *write(&b.inner.hello) = hub.hello(1, now_ms() + 1_500);
        let conn = b.connection(id(&a)).await.unwrap();
        eventually("not registered", || a.live(id(&b)).is_some()).await;
        b.renew(hub.hello(1, now_ms() + HOUR_MS));
        tokio::time::sleep(Duration::from_millis(1_600)).await;
        assert!(a.live(id(&b)).is_some(), "the old expiry still applies");
        assert!(conn.close_reason().is_none());
    }

    #[tokio::test]
    async fn a_silent_handshake_times_out() {
        let [a, b] = Hub::new().pair().await;
        let conn = b
            .inner
            .endpoint
            .connect(EndpointAddr::new(id(&a)), MESH_ALPN)
            .await
            .unwrap();
        tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(3), conn.closed())
            .await
            .expect("the handshake was left open");
    }

    #[tokio::test]
    async fn fragments_follow_the_first_ones_verdict() {
        let mut hub = Hub::new();
        let [a, b] = hub.pair().await;
        let mut netmap = hub.netmap(0);
        netmap.policy = Some(
            serde_json::from_value(json!({
                "rules": [{"from": ["*"], "to": ["*"], "proto": "udp", "ports": ["53"]}]
            }))
            .unwrap(),
        );
        a.apply_netmap(netmap);
        let conn = b.connection(id(&a)).await.unwrap();
        let (_to_mesh, mut inbox) = a.packet_channel();
        let halves = |port, packet_id| {
            let whole = udp("100.64.0.2", "100.64.0.1", port);
            [(0x2000u16, 20..36), (2, 36..44)].map(|(flags, body)| {
                let mut p = whole[..20].to_vec();
                p[3] = u8::try_from(20 + body.len()).unwrap();
                p[5] = packet_id;
                p[6..8].copy_from_slice(&flags.to_be_bytes());
                p.extend_from_slice(&whole[body]);
                Bytes::from(p)
            })
        };
        let allowed = halves(53, 1);
        for packet in halves(22, 2).into_iter().chain(allowed.clone()) {
            conn.send_datagram(packet).unwrap();
        }
        for want in allowed {
            let got = tokio::time::timeout(Duration::from_secs(3), inbox.recv()).await;
            assert_eq!(got.expect("a fragment was dropped").unwrap(), want);
        }
        inbox.try_recv().unwrap_err();
    }

    #[test]
    fn overlay_addresses_are_stripped_from_endpoints() {
        let device: Device = serde_json::from_value(serde_json::json!({
            "device_id": "00", "name": "nas", "os": null, "ipv4": "100.64.0.1",
            "ipv6": "fd12:3456:7800::1", "tags": [], "owner": null,
            "key_expires_at_ms": null, "created_at_ms": 0, "last_seen_at_ms": null
        }))
        .unwrap();
        let real: SocketAddr = "192.168.1.10:4000".parse().unwrap();
        // Same /10 as the overlay but not this device's address: a real CGNAT address.
        let cgnat: SocketAddr = "100.72.1.1:4000".parse().unwrap();
        let addr = EndpointAddr::from_parts(
            iroh::SecretKey::from([1; 32]).public(),
            [
                iroh::TransportAddr::Ip("100.64.0.1:4000".parse().unwrap()),
                iroh::TransportAddr::Ip("[fd12:3456:7800::1]:4000".parse().unwrap()),
                iroh::TransportAddr::Ip(real),
                iroh::TransportAddr::Ip(cgnat),
            ],
        );
        assert_eq!(
            without_overlay(addr, &device).addrs,
            [
                iroh::TransportAddr::Ip(real),
                iroh::TransportAddr::Ip(cgnat)
            ]
            .into()
        );
    }
}
