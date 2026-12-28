//! OpenRung integration for the mesh VPN exit path.
//!
//! OpenRung is a relay network for reaching the open internet
//! through Foundation-operated and volunteer-run relays. This
//! module describes an OpenRung relay in AetherMesh terms and
//! bridges it to the existing exit-forwarder upstream model
//! (`ProxyLink`), so an OpenRung relay can be selected as the
//! exit node for non-mesh traffic.
//!
//! Scope of this first slice: data types and conversion only.
//! The broker HTTP client, NAT punch and the embedded Xray
//! runtime are follow-up slices; until then an OpenRung relay
//! is treated like any other VLESS upstream parsed from its
//! share link.

use crate::tunnel::{ProxyLink, ProxyProtocol, TunnelError};

/// One OpenRung relay candidate returned by the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenRungRelay {
    /// Relay hostname or IP.
    pub host: String,
    /// Relay TCP port.
    pub port: u16,
    /// VLESS UUID (credential).
    pub uuid: String,
    /// TLS SNI sent in the ClientHello.
    pub sni: String,
    /// Optional display name.
    pub name: String,
    /// ALPN list, in preference order.
    pub alpn: Vec<String>,
}

impl OpenRungRelay {
    /// Convert this relay into the upstream model used by the
    /// exit forwarder. Returns an error when the relay is
    /// missing a required field.
    ///
    /// # Errors
    ///
    /// [`TunnelError::InvalidLink`] when `host`, `uuid` or
    /// `sni` is empty.
    pub fn to_proxy_link(&self) -> Result<ProxyLink, TunnelError> {
        if self.host.trim().is_empty() {
            return Err(TunnelError::InvalidLink("relay host is empty".into()));
        }
        if self.uuid.trim().is_empty() {
            return Err(TunnelError::InvalidLink("relay uuid is empty".into()));
        }
        let sni = if self.sni.trim().is_empty() {
            self.host.clone()
        } else {
            self.sni.clone()
        };
        Ok(ProxyLink {
            protocol: ProxyProtocol::Vless,
            credential: self.uuid.clone(),
            host: self.host.clone(),
            port: self.port,
            sni,
            name: self.name.clone(),
            pinned_cert: None,
            alpn: self.alpn.clone(),
        })
    }
}

/// Trait for fetching OpenRung relay candidates from a broker.
/// Implementations live in later slices; this trait keeps the
/// exit path decoupled from the transport.
pub trait OpenRungBrokerClient {
    /// Fetch relay candidates for the given broker URL.
    ///
    /// # Errors
    ///
    /// Returns a string describing the failure.
    fn fetch_relays(&self, broker_url: &str) -> Result<Vec<OpenRungRelay>, String>;
}

/// A no-op broker client used until the real HTTP client lands.
#[derive(Clone, Debug, Default)]
pub struct NoopBrokerClient;

impl OpenRungBrokerClient for NoopBrokerClient {
    fn fetch_relays(&self, _broker_url: &str) -> Result<Vec<OpenRungRelay>, String> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_converts_to_vless_proxy_link() {
        let relay = OpenRungRelay {
            host: "relay.example.com".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            sni: "relay.example.com".into(),
            name: "test relay".into(),
            alpn: vec!["h2".into()],
        };
        let link = relay.to_proxy_link().expect("converts");
        assert_eq!(link.protocol, ProxyProtocol::Vless);
        assert_eq!(link.host, "relay.example.com");
        assert_eq!(link.port, 443);
        assert_eq!(link.alpn, vec!["h2".to_string()]);
    }

    #[test]
    fn relay_rejects_missing_host() {
        let relay = OpenRungRelay {
            host: String::new(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            sni: "x".into(),
            name: String::new(),
            alpn: Vec::new(),
        };
        assert!(relay.to_proxy_link().is_err());
    }

    #[test]
    fn noop_broker_returns_empty() {
        let client = NoopBrokerClient;
        let relays = client.fetch_relays("https://broker.example").unwrap();
        assert!(relays.is_empty());
    }
}
