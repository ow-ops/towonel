use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::Context;

use crate::config::NodeConfig;

/// Fails unless every role this configuration enables answers its probe.
pub async fn run(config: &NodeConfig) -> anyhow::Result<()> {
    if config.hub.enabled {
        let scheme = if config.hub.tls.is_some() {
            "https"
        } else {
            "http"
        };
        probe(scheme, &config.hub.listen_addr, "/v1/health")
            .await
            .context("hub")?;
    }
    if config.edge.enabled {
        probe("http", &config.edge.health_listen_addr, "/health")
            .await
            .context("edge")?;
    }
    Ok(())
}

async fn probe(scheme: &str, listen_addr: &str, path: &str) -> anyhow::Result<()> {
    let url = format!("{scheme}://{}{path}", local_addr(listen_addr)?);
    reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        // Dialed by IP, which the certificate for the public name can't match.
        .tls_danger_accept_invalid_certs(true)
        .no_proxy()
        .build()?
        .get(&url)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Where to reach a listener from its own host.
fn local_addr(listen_addr: &str) -> anyhow::Result<SocketAddr> {
    let mut addr: SocketAddr = listen_addr
        .trim()
        .parse()
        .context(listen_addr.to_string())?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_listeners_are_probed_on_loopback() {
        for (listen, dial) in [
            ("0.0.0.0:8443", "127.0.0.1:8443"),
            ("[::]:9090", "[::1]:9090"),
            ("10.0.0.5:8443", "10.0.0.5:8443"),
        ] {
            assert_eq!(local_addr(listen).unwrap().to_string(), dial);
        }
    }

    #[tokio::test]
    async fn probe_follows_the_status() {
        let app = axum::Router::new()
            .route("/up", axum::routing::get(|| async { "ok" }))
            .route(
                "/down",
                axum::routing::get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await });
        probe("http", &addr, "/up").await.unwrap();
        probe("http", &addr, "/down").await.unwrap_err();
    }
}
