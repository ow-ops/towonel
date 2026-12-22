//! UniFFI bindings over `towonel-mesh` for the Android, iOS and desktop apps.
//!
//! The app owns the OS VPN interface: it feeds packets in with
//! [`Mesh::send_packet`] and receives packets for the OS on
//! [`MeshListener::on_packet`].

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use towonel_common::hub_error::HubApiError;
use towonel_mesh::api::{Device as ApiDevice, Enrolled};
use towonel_mesh::client::is_transient;
use towonel_mesh::{Enrollment, MeshClient, MeshNode, NodeOptions, Poll, StateDir, Stopped};

uniffi::setup_scaffolding!();

const OS: &str = std::env::consts::OS;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MeshError {
    #[error("this device is not in a mesh yet")]
    NotEnrolled,
    #[error("this device's key expired; sign in again")]
    KeyExpired,
    #[error("this device was removed from the mesh")]
    Removed,
    #[error("the mesh is not running")]
    NotRunning,
    #[error("the sign-in code expired before it was approved")]
    CodeExpired,
    #[error("{message}")]
    Other { message: String },
}

impl From<anyhow::Error> for MeshError {
    fn from(e: anyhow::Error) -> Self {
        match e.downcast_ref::<HubApiError>().map(|h| h.code.as_str()) {
            Some("key_expired") => Self::KeyExpired,
            Some("gone") => Self::CodeExpired,
            _ => Self::Other {
                message: format!("{e:#}"),
            },
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EnrollmentInfo {
    pub hub_url: String,
    pub tenant_id: String,
    pub device_id: String,
    pub name: String,
    pub ipv4: String,
    pub ipv6: String,
}

impl From<Enrollment> for EnrollmentInfo {
    fn from(e: Enrollment) -> Self {
        Self {
            hub_url: e.hub_url,
            tenant_id: e.tenant_id,
            device_id: e.device_id,
            name: e.name,
            ipv4: e.ipv4,
            ipv6: e.ipv6,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Device {
    pub device_id: String,
    pub name: String,
    pub ipv4: String,
    pub ipv6: String,
    pub os: Option<String>,
    pub tags: Vec<String>,
    pub last_seen_at_ms: Option<i64>,
    pub connected: bool,
    /// `None` until a connection has picked a path.
    pub relayed: Option<bool>,
    /// Usable with [`Mesh::set_exit_node`].
    pub exit_node: bool,
    /// Ports it forwards for peers.
    pub services: Vec<u16>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SignInCode {
    pub user_code: String,
    pub verification_url: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum StopReason {
    Removed,
    KeyExpired,
}

/// Implemented by the app. Called from background threads.
#[uniffi::export(with_foreign)]
pub trait MeshListener: Send + Sync {
    /// An IP packet to write to the OS VPN interface.
    fn on_packet(&self, packet: Vec<u8>);
    fn on_peers_changed(&self, peers: Vec<Device>);
    /// The hub stopped this device; `start` again only after signing in.
    fn on_stopped(&self, reason: StopReason);
}

struct Running {
    node: MeshNode,
    to_mesh: mpsc::Sender<Bytes>,
}

#[derive(uniffi::Object)]
pub struct Mesh {
    rt: Option<Runtime>,
    state_dir: PathBuf,
    running: Arc<Mutex<Option<Running>>>,
    /// Bumped by `start` and `stop`, so a `start` still under way gives up.
    turn: watch::Sender<u64>,
    /// Hub and code expiry of the pending sign-in.
    sign_in: Arc<Mutex<Option<(String, tokio::time::Instant)>>>,
}

#[uniffi::export]
impl Mesh {
    /// `state_dir` holds the device key and enrollment; use app-private storage.
    #[uniffi::constructor]
    pub fn new(state_dir: String) -> Result<Arc<Self>, MeshError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| MeshError::Other {
                message: format!("tokio runtime: {e}"),
            })?;
        let state_dir = PathBuf::from(state_dir);
        StateDir::open(state_dir.clone())?;
        Ok(Arc::new(Self {
            rt: Some(rt),
            state_dir,
            running: Arc::new(Mutex::new(None)),
            turn: watch::Sender::new(0),
            sign_in: Arc::new(Mutex::new(None)),
        }))
    }

    /// The saved enrollment, without contacting the hub.
    pub fn enrollment(&self) -> Result<Option<EnrollmentInfo>, MeshError> {
        let state = StateDir::open(self.state_dir.clone())?;
        Ok(state.load_enrollment()?.map(EnrollmentInfo::from))
    }

    pub async fn enroll_with_auth_key(
        &self,
        hub_url: String,
        auth_key: String,
        name: String,
    ) -> Result<EnrollmentInfo, MeshError> {
        let state_dir = self.state_dir.clone();
        self.on_rt(async move {
            let state = StateDir::open(state_dir)?;
            let client = MeshClient::new(&hub_url, state.device_key()?)?;
            let enrolled = client.enroll(&auth_key, &name, OS).await?;
            save(&state, &hub_url, &enrolled)
        })
        .await
    }

    /// Start browser sign-in. Show the URL (or a QR code) and the code, then
    /// call [`Mesh::wait_for_sign_in`]. Also renews an expired key.
    pub async fn request_sign_in(
        &self,
        hub_url: String,
        name: String,
    ) -> Result<SignInCode, MeshError> {
        let state_dir = self.state_dir.clone();
        let pending = Arc::clone(&self.sign_in);
        self.on_rt(async move {
            let state = StateDir::open(state_dir)?;
            let client = MeshClient::new(&hub_url, state.device_key()?)?;
            let code = client.request_device_code(&name, OS).await?;
            let expires = tokio::time::Instant::now() + Duration::from_secs(code.expires_in_secs);
            *lock(&pending) = Some((hub_url, expires));
            Ok(SignInCode {
                user_code: code.user_code,
                verification_url: code.verification_url,
                expires_in_secs: code.expires_in_secs,
                interval_secs: code.interval_secs,
            })
        })
        .await
    }

    /// Resolves once the code is approved in the browser.
    pub async fn wait_for_sign_in(&self) -> Result<EnrollmentInfo, MeshError> {
        let state_dir = self.state_dir.clone();
        let (hub_url, expires) = lock(&self.sign_in).clone().ok_or(MeshError::Other {
            message: "call request_sign_in first".to_string(),
        })?;
        self.on_rt(async move {
            let state = StateDir::open(state_dir)?;
            let client = MeshClient::new(&hub_url, state.device_key()?)?;
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                match client.poll_device_code().await {
                    Ok(Poll::Enrolled(enrolled)) => return save(&state, &hub_url, &enrolled),
                    Ok(Poll::Pending) => {}
                    // Phones drop connectivity; keep waiting until the code expires.
                    Err(e) if is_transient(&e) && tokio::time::Instant::now() < expires => {}
                    Err(e) => return Err(e.into()),
                }
            }
        })
        .await
    }

    /// Connect to the mesh. Packets for the OS go to `listener.on_packet`.
    /// Fails with [`MeshError::NotRunning`] if [`Mesh::stop`] is called
    /// meanwhile.
    pub async fn start(&self, listener: Arc<dyn MeshListener>) -> Result<(), MeshError> {
        let state_dir = self.state_dir.clone();
        let running = Arc::clone(&self.running);
        let mut turn = self.turn.subscribe();
        let mut ours = 0;
        self.turn.send_modify(|n| {
            *n += 1;
            ours = *n;
        });
        self.on_rt(async move {
            let state = StateDir::open(state_dir)?;
            let enrollment = state.load_enrollment()?.ok_or(MeshError::NotEnrolled)?;
            let key = state.device_key()?;
            let client = MeshClient::new(&enrollment.hub_url, key.clone())?;
            let superseded = async { drop(turn.wait_for(|n| *n != ours).await) };
            let node = tokio::select! {
                node = MeshNode::start(client, key, NodeOptions::default()) => node?,
                () = superseded => return Err(MeshError::NotRunning),
            };
            let (to_mesh, mut from_mesh) = node.packet_channel();

            let started = {
                let mut running = lock(&running);
                // Checked under the lock `stop` takes after its bump.
                let node = node.clone();
                (*turn.borrow() == ours).then(|| running.replace(Running { node, to_mesh }))
            };
            let Some(old) = started else {
                node.shutdown().await;
                return Err(MeshError::NotRunning);
            };

            let packets = Arc::clone(&listener);
            tokio::spawn(async move {
                while let Some(packet) = from_mesh.recv().await {
                    packets.on_packet(packet.to_vec());
                }
            });
            let (peers_node, peers) = (node.clone(), Arc::clone(&listener));
            tokio::spawn(async move {
                let mut netmap = peers_node.netmap();
                loop {
                    peers.on_peers_changed(devices(&peers_node));
                    // The node owns the netmap, so it never closes under us.
                    tokio::select! {
                        _ = peers_node.stopped() => return,
                        changed = netmap.changed() => if changed.is_err() { return },
                    }
                }
            });
            tokio::spawn(async move {
                match node.stopped().await {
                    Some(Stopped::Revoked) => listener.on_stopped(StopReason::Removed),
                    Some(Stopped::KeyExpired) => listener.on_stopped(StopReason::KeyExpired),
                    None => {}
                }
            });

            if let Some(old) = old {
                old.node.shutdown().await;
            }
            Ok(())
        })
        .await
    }

    /// An IP packet read from the OS VPN interface. Dropped when not running
    /// or when the queue is full, like any congested link.
    pub fn send_packet(&self, packet: Vec<u8>) {
        if let Some(running) = lock(&self.running).as_ref() {
            drop(running.to_mesh.try_send(Bytes::from(packet)));
        }
    }

    /// Configure the VPN interface's DNS with [`resolver`] for this domain
    /// only, e.g. `nas.<domain>`. `None` until started.
    pub fn dns_domain(&self) -> Option<String> {
        lock(&self.running)
            .as_ref()
            .map(|r| r.node.netmap().borrow().dns_domain.clone())
    }

    /// `peer` is a device name, overlay IP or id; `None` stops. The app must
    /// route `0.0.0.0/0` and `::/0` into the VPN and exclude itself
    /// (Android: `addDisallowedApplication`).
    pub fn set_exit_node(&self, peer: Option<String>) -> Result<(), MeshError> {
        let running = lock(&self.running);
        let running = running.as_ref().ok_or(MeshError::NotRunning)?;
        // It dials in the background, and the app calls from its own threads.
        let _rt = self.rt.as_ref().map(Runtime::enter);
        Ok(running.node.set_exit_node(peer.as_deref())?)
    }

    /// Name of the exit node set with [`Mesh::set_exit_node`].
    pub fn exit_node(&self) -> Option<String> {
        lock(&self.running)
            .as_ref()
            .and_then(|r| r.node.exit_node())
            .map(|d| d.name)
    }

    pub fn peers(&self) -> Vec<Device> {
        lock(&self.running)
            .as_ref()
            .map(|r| devices(&r.node))
            .unwrap_or_default()
    }

    pub async fn stop(&self) {
        self.turn.send_modify(|n| *n += 1);
        let running = lock(&self.running).take();
        if let Some(running) = running {
            drop(
                self.on_rt(async move {
                    running.node.shutdown().await;
                    Ok(())
                })
                .await,
            );
        }
    }
}

impl Mesh {
    /// Run on our own runtime: the foreign side's executor isn't tokio.
    async fn on_rt<T: Send + 'static>(
        &self,
        fut: impl Future<Output = Result<T, MeshError>> + Send + 'static,
    ) -> Result<T, MeshError> {
        let rt = self.rt.as_ref().ok_or(MeshError::Other {
            message: "runtime is shut down".to_string(),
        })?;
        rt.spawn(fut).await.map_err(|e| MeshError::Other {
            message: format!("task failed: {e}"),
        })?
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        // Dropping a runtime blocks, which panics if the last reference goes
        // away on an async thread.
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

fn save(state: &StateDir, hub_url: &str, enrolled: &Enrolled) -> Result<EnrollmentInfo, MeshError> {
    let enrollment = Enrollment {
        hub_url: hub_url.to_string(),
        tenant_id: enrolled.tenant_id.clone(),
        device_id: enrolled.device.device_id.clone(),
        name: enrolled.device.name.clone(),
        ipv4: enrolled.device.ipv4.clone(),
        ipv6: enrolled.device.ipv6.clone(),
    };
    state.save_enrollment(&enrollment)?;
    Ok(enrollment.into())
}

fn devices(node: &MeshNode) -> Vec<Device> {
    node.peers()
        .into_iter()
        .map(|p| device(p.device, p.connected, p.relayed))
        .collect()
}

fn device(d: ApiDevice, connected: bool, relayed: Option<bool>) -> Device {
    Device {
        exit_node: d.is_exit_node(),
        services: d.services.clone(),
        device_id: d.device_id,
        name: d.name,
        ipv4: d.ipv4,
        ipv6: d.ipv6,
        os: d.os,
        tags: d.tags,
        last_seen_at_ms: d.last_seen_at_ms,
        connected,
        relayed,
    }
}

/// Mesh DNS server address, inside the routed overlay.
#[uniffi::export]
#[must_use]
pub fn resolver() -> String {
    towonel_mesh::dns::RESOLVER.to_string()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc as std_mpsc;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use towonel_common::mesh::{MESH_CRED_VERSION, MeshCred};

    use super::*;

    const EXIT_ID: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const TENANT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    struct Ignore;

    impl MeshListener for Ignore {
        fn on_packet(&self, _packet: Vec<u8>) {}
        fn on_peers_changed(&self, _peers: Vec<Device>) {}
        fn on_stopped(&self, _reason: StopReason) {}
    }

    fn netmap() -> String {
        let device = |id: &str, name: &str, host: u8, exit: bool| {
            format!(
                r#"{{"device_id":"{id}","name":"{name}","os":null,"ipv4":"100.64.0.{host}",
                "ipv6":"fd00::{host}","tags":[],"owner":null,"key_expires_at_ms":null,
                "created_at_ms":0,"last_seen_at_ms":null,"exit_node_advertised":{exit},
                "exit_node_approved":{exit}}}"#
            )
        };
        format!(
            r#"{{"tenant_id":"{TENANT}","self":{},"peers":[{}],"hub_keys":[],"relay_url":null}}"#,
            device(TENANT, "phone", 1, false),
            device(EXIT_ID, "exit", 2, true)
        )
    }

    fn cred() -> String {
        let cred = MeshCred {
            version: MESH_CRED_VERSION,
            kid: 1,
            device_id: [0; 32],
            tenant_id: TENANT.parse().unwrap(),
            ipv4: "100.64.0.1".parse().unwrap(),
            ipv6: "fd00::1".parse().unwrap(),
            tags: vec![],
            owner: None,
            not_after_ms: u64::MAX,
        };
        let sig = [0; towonel_common::identity::PQ_SIGNATURE_LEN];
        format!(
            r#"{{"cred":{{"kid":1,"cred_b64":"{}","sig_b64":"{}","not_after_ms":1}}}}"#,
            B64.encode(cred.to_cbor().unwrap()),
            B64.encode(sig)
        )
    }

    fn answer(stream: TcpStream, on_netmap: &impl Fn()) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        reader.read_line(&mut request)?;
        let mut length = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header)?;
            if header.trim().is_empty() {
                break;
            }
            if let Some(v) = header.to_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length])?;
        let (status, body) = match request.split(' ').nth(1) {
            Some("/v1/mesh/netmap") => {
                on_netmap();
                ("200 OK", netmap())
            }
            Some("/v1/mesh/cred") => ("200 OK", cred()),
            _ => ("503 Service Unavailable", String::new()),
        };
        write!(
            reader.get_mut(),
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// Just enough hub to start against.
    fn enrolled_mesh(name: &str, on_netmap: impl Fn() + Send + 'static) -> (Arc<Mesh>, PathBuf) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let hub_url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                drop(answer(stream, &on_netmap));
            }
        });
        let dir = std::env::temp_dir().join(format!("towonel-ffi-{name}-{}", std::process::id()));
        let mesh = Mesh::new(dir.display().to_string()).unwrap();
        StateDir::open(dir.clone())
            .unwrap()
            .save_enrollment(&Enrollment {
                hub_url,
                tenant_id: TENANT.into(),
                device_id: TENANT.into(),
                name: "phone".into(),
                ipv4: "100.64.0.1".into(),
                ipv6: "fd00::1".into(),
            })
            .unwrap();
        (mesh, dir)
    }

    #[tokio::test]
    async fn set_exit_node_works_outside_the_runtime() {
        let (mesh, dir) = enrolled_mesh("exit", || {});
        mesh.start(Arc::new(Ignore)).await.unwrap();
        let app = Arc::clone(&mesh);
        std::thread::spawn(move || app.set_exit_node(Some("exit".into())))
            .join()
            .expect("panicked, which aborts the app in release builds")
            .unwrap();
        assert_eq!(mesh.exit_node().as_deref(), Some("exit"));
        mesh.stop().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stop_releases_everything_start_spawned() {
        let (mesh, dir) = enrolled_mesh("stop", || {});
        let listener = Arc::new(Ignore);
        mesh.start(Arc::clone(&listener) as _).await.unwrap();
        assert!(Arc::strong_count(&listener) > 1);
        mesh.stop().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&listener) > 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a task still holds the listener");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stop_cancels_a_start_under_way() {
        let (asked_tx, asked) = std_mpsc::channel();
        let (resume, resumed) = std_mpsc::channel::<()>();
        let (mesh, dir) = enrolled_mesh("cancel", move || {
            asked_tx.send(()).unwrap();
            resumed.recv().unwrap_err();
        });
        let starting = Arc::clone(&mesh);
        let start = tokio::spawn(async move { starting.start(Arc::new(Ignore)).await });
        tokio::task::spawn_blocking(move || asked.recv().unwrap())
            .await
            .unwrap();
        mesh.stop().await;
        drop(resume);
        let result = tokio::time::timeout(Duration::from_secs(5), start).await;
        assert!(matches!(
            result.unwrap().unwrap(),
            Err(MeshError::NotRunning)
        ));
        assert!(mesh.dns_domain().is_none(), "the VPN came up after stop");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
