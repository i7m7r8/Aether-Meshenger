//! Pure-Rust Xray (xray-rs) transport for OpenRung relays.
//!
//! Wraps the published `xray-rs` crate so an [`OpenRungRelay`] can
//! actually carry traffic: it builds an Xray JSON config with a single
//! VLESS outbound over REALITY + `xtls-rprx-vision`, starts an
//! in-process [`xray_core::Instance`], and dials destinations through it.
//!
//! The returned stream is async (`BoxStream`). A blocking helper is
//! provided for callers that are not in an async context.

use crate::openrung::OpenRungRelay;
use xray_core::common::net::destination::Destination;
use xray_core::core::functions::{dial, start_instance};
use xray_core::core::xray::Instance;

/// An in-process Xray engine bound to one OpenRung relay.
pub struct OpenRungTransport {
    instance: Instance,
}

impl OpenRungTransport {
    /// Build an Xray instance for the given relay.
    ///
    /// # Errors
    ///
    /// Returns a string describing the failure (config build or
    /// instance start).
    pub fn from_relay(relay: &OpenRungRelay) -> Result<Self, String> {
        let config = build_config(relay)?;
        let instance = start_instance("json", config.as_bytes())
            .map_err(|e| format!("start xray instance: {e}"))?;
        Ok(Self { instance })
    }

    /// Dial a TCP destination through the relay.
    pub async fn dial_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> Result<xray_core::common::net::BoxStream, String> {
        let dest = Destination::from_domain_port(host.to_string(), port);
        dial(std::slice::from_ref(&self.instance), &dest)
            .await
            .map_err(|e| format!("xray dial: {e}"))
    }

    /// Blocking dial helper for sync callers.
    pub fn dial_tcp_blocking(
        &self,
        host: &str,
        port: u16,
    ) -> Result<xray_core::common::net::BoxStream, String> {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "no tokio runtime available".to_string())?;
        handle.block_on(self.dial_tcp(host, port))
    }

    /// Access the underlying instance.
    pub fn instance(&self) -> &Instance {
        &self.instance
    }
}

/// Build the Xray JSON config for a VLESS+REALITY+Vision outbound.
fn build_config(relay: &OpenRungRelay) -> Result<String, String> {
    if relay.host.trim().is_empty() {
        return Err("relay host is empty".into());
    }
    if relay.uuid.trim().is_empty() {
        return Err("relay uuid is empty".into());
    }
    let sni = if relay.sni.trim().is_empty() {
        if relay.host.trim().is_empty()
            || relay.host.contains(':')
            || relay.host.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            crate::openrung::DEFAULT_OPENRUNG_SNI.to_string()
        } else {
            relay.host.clone()
        }
    } else {
        relay.sni.clone()
    };
    let flow = if relay.flow.trim().is_empty() {
        "xtls-rprx-vision".to_string()
    } else {
        relay.flow.clone()
    };
    let port = if relay.port == 0 { 443 } else { relay.port };

    let config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": relay.host,
                    "port": port,
                    "users": [{
                        "id": relay.uuid,
                        "encryption": "none",
                        "flow": flow
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": sni,
                    "fingerprint": "chrome",
                    "publicKey": relay.reality_public_key,
                    "shortId": relay.short_id,
                    "spiderX": ""
                }
            }
        }],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "proxy"
            }]
        }
    });
    serde_json::to_string(&config).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_relay() -> OpenRungRelay {
        OpenRungRelay {
            host: "relay.example.com".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            sni: "relay.example.com".into(),
            name: "test".into(),
            alpn: vec![],
            reality_public_key: "pk".into(),
            short_id: "sid".into(),
            flow: "xtls-rprx-vision".into(),
        }
    }

    #[test]
    fn config_is_valid_json_with_reality() {
        let cfg = build_config(&sample_relay()).expect("config");
        let v: serde_json::Value = serde_json::from_str(&cfg).expect("json");
        assert_eq!(v["outbounds"][0]["protocol"], "vless");
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "reality");
        assert_eq!(
            v["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
    }

    #[test]
    fn config_rejects_empty_host() {
        let mut r = sample_relay();
        r.host = String::new();
        assert!(build_config(&r).is_err());
    }
}
