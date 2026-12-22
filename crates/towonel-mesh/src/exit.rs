//! Exit-node host setup on Linux; undone on drop.

use std::io::Read;
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, bail};
use tracing::{debug, warn};

use crate::tun::DEVICE_NAME;

const FORWARDING: [&str; 2] = [
    "/proc/sys/net/ipv4/ip_forward",
    "/proc/sys/net/ipv6/conf/all/forwarding",
];
const NFT_TABLE: &str = "towonel";
/// Catches changed LAN prefixes that `ip monitor` missed.
const PREFIX_POLL: Duration = Duration::from_secs(15);
const ROUTE_TABLE: &str = "5270";
/// Rule priorities: bypasses, then the main table minus its default route,
/// then the default route into the TUN.
const PRIO_BYPASS: &str = "5270";
const PRIO_MAIN: &str = "5271";
const PRIO_EXIT: &str = "5272";

/// Forwarding and masquerade on the exit.
pub struct ExitNat {
    /// `ip monitor`, reporting route changes.
    monitor: Child,
    /// Wakes `prefixes`, which stops once this and the monitor are gone.
    wake: Option<SyncSender<()>>,
    prefixes: Option<JoinHandle<()>>,
}

impl ExitNat {
    /// Needs root or `CAP_NET_ADMIN` and the `nft` and `ip` tools. Forwarding
    /// stays on after drop: other services on the host may rely on it.
    pub fn install() -> anyhow::Result<Self> {
        for path in FORWARDING {
            let on = std::fs::read_to_string(path).is_ok_and(|v| v.trim() == "1");
            if !on {
                if path.contains("ipv6") {
                    keep_router_advertisements()?;
                }
                std::fs::write(path, "1").with_context(|| format!("failed to enable {path}"))?;
            }
        }
        let mut monitor = Command::new("ip")
            .args(["monitor", "route"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to run ip")?;
        let events = monitor.stdout.take();
        let (wake, woken) = mpsc::sync_channel(1);
        // From here on, dropping `nat` undoes everything.
        let mut nat = Self {
            monitor,
            wake: Some(wake.clone()),
            prefixes: None,
        };
        let current = connected_prefixes()?;
        run_stdin("nft", &["-f", "-"], &rules(&current))
            .context("failed to install the NAT rules")?;
        if let Some(events) = events {
            spawn("exit-routes", move || forward_events(events, &wake))?;
        }
        nat.prefixes = Some(spawn("exit-prefixes", move || {
            follow_prefixes(&woken, current);
        })?);
        Ok(nat)
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> anyhow::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .context("failed to watch the connected networks")
}

/// Wake the other end after each burst of output, until the output ends.
fn forward_events(mut events: impl Read, wake: &SyncSender<()>) {
    let mut buf = [0; 4096];
    while events.read(&mut buf).is_ok_and(|n| n > 0) {
        // Full: a wake-up is already due.
        drop(wake.try_send(()));
    }
}

fn follow_prefixes(woken: &Receiver<()>, mut current: Vec<String>) {
    while woken.recv_timeout(PREFIX_POLL) != Err(RecvTimeoutError::Disconnected) {
        let updated = connected_prefixes().and_then(|now| {
            if now != current {
                run_stdin("nft", &["-f", "-"], &set_prefixes(&now))?;
                current = now;
            }
            Ok(())
        });
        if let Err(e) = updated {
            warn!(error = %e, "could not update the networks closed to exit traffic");
        }
    }
}

impl Drop for ExitNat {
    fn drop(&mut self) {
        drop(self.wake.take());
        drop(self.monitor.kill());
        drop(self.monitor.wait());
        if let Some(prefixes) = self.prefixes.take() {
            drop(prefixes.join());
        }
        if let Err(e) = run("nft", &["delete", "table", "inet", NFT_TABLE]) {
            debug!(error = %e, "could not remove the NAT rules");
        }
    }
}

/// Peers may use the internet through this host, not the host itself or its
/// neighbours, which can have public addresses too. Checked before any DNAT
/// (published container ports) rewrites the destination.
fn rules(connected: &[String]) -> String {
    // Declaring the table first makes the delete succeed on a clean host.
    format!(
        "table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
    set connected4 {{
        type ipv4_addr; flags interval; auto-merge;
    }}
    set connected6 {{
        type ipv6_addr; flags interval; auto-merge;
    }}
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        iifname != \"{DEVICE_NAME}\" accept
        ip daddr 100.64.0.0/10 accept
        ip6 daddr fc00::/7 accept
        fib daddr type != unicast drop
        ip daddr @connected4 drop
        ip6 daddr @connected6 drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        oifname \"{DEVICE_NAME}\" ct state established,related accept
        oifname \"{DEVICE_NAME}\" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname \"{DEVICE_NAME}\" oifname != \"{DEVICE_NAME}\" masquerade
    }}
}}
{}",
        set_prefixes(connected)
    )
}

fn set_prefixes(connected: &[String]) -> String {
    let (v6, v4): (Vec<&str>, Vec<&str>) = connected
        .iter()
        .map(String::as_str)
        .partition(|p| p.contains(':'));
    let mut script = Vec::new();
    for (set, prefixes) in [("connected4", v4), ("connected6", v6)] {
        script.push(format!("flush set inet {NFT_TABLE} {set}\n"));
        if !prefixes.is_empty() {
            let prefixes = prefixes.join(", ");
            script.push(format!(
                "add element inet {NFT_TABLE} {set} {{ {prefixes} }}\n"
            ));
        }
    }
    script.concat()
}

fn connected_prefixes() -> anyhow::Result<Vec<String>> {
    let mut prefixes = parse_connected(&run("ip", &["-4", "route", "show"])?);
    prefixes.extend(parse_connected(&run("ip", &["-6", "route", "show"])?));
    prefixes.sort_unstable();
    prefixes.dedup();
    Ok(prefixes)
}

/// Prefixes reached without a gateway because an interface has an address in
/// them. Not other gateway-less routes: a VPN uplink covers the whole
/// internet with those.
fn parse_connected(routes: &str) -> Vec<String> {
    routes
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let prefix = words.next()?;
            let words: Vec<&str> = words.collect();
            let value = |key| {
                let at = words.iter().position(|w| *w == key)?;
                words.get(at + 1).copied()
            };
            // Also skips `default`, `unreachable` and the like.
            let is_prefix = prefix
                .split('/')
                .next()
                .is_some_and(|ip| ip.parse::<IpAddr>().is_ok());
            let connected = is_prefix
                && value("via").is_none()
                && value("dev").is_some_and(|dev| dev != DEVICE_NAME)
                && matches!(value("proto"), Some("kernel" | "ra" | "dhcp"));
            connected.then(|| prefix.to_string())
        })
        .collect()
}

/// A forwarding host ignores router advertisements, and with them its IPv6
/// default route, unless `accept_ra` is 2.
fn keep_router_advertisements() -> anyhow::Result<()> {
    for dev in default_route_devices(&run("ip", &["-6", "route", "show", "default"])?) {
        let path = format!("/proc/sys/net/ipv6/conf/{dev}/accept_ra");
        if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() == "1") {
            std::fs::write(&path, "2").with_context(|| format!("failed to set {path}"))?;
        }
    }
    Ok(())
}

fn default_route_devices(routes: &str) -> Vec<&str> {
    let mut words = routes.split_whitespace();
    let mut devices = Vec::new();
    while let Some(word) = words.next() {
        if word == "dev"
            && let Some(dev) = words.next()
        {
            devices.push(dev);
        }
    }
    devices
}

/// Default route into the TUN. The mesh's own traffic keeps the main
/// table: iroh by source port, hub and relay by address.
pub struct ExitRoutes(());

impl ExitRoutes {
    pub fn install(ports: &[u16], bypass: &[IpAddr]) -> anyhow::Result<Self> {
        // Dropped on error, which clears the rules added so far.
        let routes = Self(());
        for family in ["-4", "-6"] {
            clear(family);
            run(
                "ip",
                &[
                    family,
                    "route",
                    "replace",
                    "default",
                    "dev",
                    DEVICE_NAME,
                    "table",
                    ROUTE_TABLE,
                ],
            )?;
            for port in ports {
                let port = port.to_string();
                rule(
                    family,
                    &[
                        PRIO_BYPASS,
                        "ipproto",
                        // UDP, whose name needs an /etc/protocols to resolve.
                        "17",
                        "sport",
                        &port,
                        "lookup",
                        "main",
                    ],
                )?;
            }
            for ip in bypass {
                if (family == "-4") == ip.is_ipv4() {
                    let ip = ip.to_string();
                    rule(family, &[PRIO_BYPASS, "to", &ip, "lookup", "main"])?;
                }
            }
            rule(
                family,
                &[PRIO_MAIN, "lookup", "main", "suppress_prefixlength", "0"],
            )?;
            rule(family, &[PRIO_EXIT, "lookup", ROUTE_TABLE])?;
        }
        Ok(routes)
    }
}

impl Drop for ExitRoutes {
    fn drop(&mut self) {
        for family in ["-4", "-6"] {
            clear(family);
        }
    }
}

fn rule(family: &str, spec: &[&str]) -> anyhow::Result<()> {
    let mut args = vec![family, "rule", "add", "priority"];
    args.extend_from_slice(spec);
    run("ip", &args).map(drop)
}

/// Also removes what a crashed run left behind.
fn clear(family: &str) {
    for prio in [PRIO_BYPASS, PRIO_MAIN, PRIO_EXIT] {
        // One rule per call; bounded in case `ip` misbehaves.
        for _ in 0..256 {
            if run("ip", &[family, "rule", "del", "priority", prio]).is_err() {
                break;
            }
        }
    }
    drop(run("ip", &[family, "route", "flush", "table", ROUTE_TABLE]));
}

fn run(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    if !out.status.success() {
        bail!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_stdin(program: &str, args: &[&str], input: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run {program}"))?;
    child
        .stdin
        .take()
        .context("no stdin")?
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_prefixes_are_the_ones_without_a_gateway() {
        let v4 = "\
default via 203.0.113.1 dev eth0 proto dhcp src 203.0.113.9 metric 100
0.0.0.0/1 dev wg0 scope link
100.64.0.0/10 dev towonel0 proto kernel scope link src 100.64.0.1
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
198.51.100.0/24 via 203.0.113.2 dev eth0 proto static
203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.9 metric 100
203.0.113.1 dev eth0 proto dhcp scope link src 203.0.113.9 metric 100
";
        assert_eq!(
            parse_connected(v4),
            ["172.17.0.0/16", "203.0.113.0/24", "203.0.113.1"]
        );
        let v6 = "\
2001:db8:1::/64 dev eth0 proto ra metric 100 pref medium
2001:db8:2::/64 dev eth1 proto kernel metric 256 expires 86390sec pref medium
unreachable 2001:db8:3::/48 dev lo proto static metric 1024 pref medium
fd12:3456:7800::/48 dev towonel0 proto kernel metric 256 pref medium
default via fe80::1 dev eth0 proto ra metric 100 expires 1790sec pref medium
";
        assert_eq!(parse_connected(v6), ["2001:db8:1::/64", "2001:db8:2::/64"]);
        assert_eq!(default_route_devices(v6.lines().last().unwrap()), ["eth0"]);
    }

    #[test]
    fn empty_prefix_sets_are_only_flushed() {
        assert_eq!(
            set_prefixes(&["203.0.113.0/24".into(), "10.0.0.0/8".into()]),
            "flush set inet towonel connected4\n\
             add element inet towonel connected4 { 203.0.113.0/24, 10.0.0.0/8 }\n\
             flush set inet towonel connected6\n"
        );
    }
}
