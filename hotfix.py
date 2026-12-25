from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:70]!r}")
    p.write_text(s.replace(old, new))


# 1. node.rs: bootstrap_nodes() returns pre-resolved IPv4 router
#    literals (how many depends on DNS), not router hostnames; assert
#    the honest bounds instead of a fixed window size.
sub(
    "crates/aether-p2p/src/node.rs",
    """            // A rotating health-ordered window of the nine public
            // routers: exactly window-sized, unique, and every
            // entry a named default router (never a surprise host).
            let window = dht.bootstrap_nodes();
            assert_eq!(window.len(), crate::dht::DHT_BOOTSTRAP_WINDOW);
            let unique: std::collections::HashSet<&String> = window.iter().collect();
            assert_eq!(unique.len(), window.len(), "window {window:?}");
            for node in window {
                assert!(
                    crate::dht::DHT_BOOTSTRAP_NODES.contains(&node.as_str()),
                    "bootstrap node {node} is not a default router"
                );
            }
""",
    """            // A rotating health-ordered window of the nine public
            // routers, pre-resolved to literal IPv4 addresses when
            // the client was built: unique, non-empty, at most the
            // whole default list, and every entry a literal
            // address (never a surprise hostname). The count
            // depends on how many router names resolve in this
            // environment, so it is bounded rather than fixed.
            let window = dht.bootstrap_nodes();
            assert!(
                !window.is_empty() && window.len() <= crate::dht::DHT_BOOTSTRAP_NODES.len(),
                "window {window:?}"
            );
            let unique: std::collections::HashSet<&String> = window.iter().collect();
            assert_eq!(unique.len(), window.len(), "window {window:?}");
            for node in window {
                assert!(
                    node.parse::<std::net::SocketAddrV4>().is_ok(),
                    "bootstrap node {node} is not a resolved IPv4 router address"
                );
            }
""",
)

# 2. node.rs dial-plan test: mapped counts include demoted mapped
#    candidates, so the remote private address adds one to mapped.
sub(
    "crates/aether-p2p/src/node.rs",
    """        let counts = plan.session.session().remote_counts();
        assert_eq!(counts.mapped, 1);
        assert_eq!(counts.relay, 1);
        assert_eq!(counts.host, 0);
""",
    """        let counts = plan.session.session().remote_counts();
        // Two mapped entries: the healthy mapped address and the
        // private remote demoted inside the mapped count.
        assert_eq!(counts.mapped, 2);
        assert_eq!(counts.mapped_demoted, 1);
        assert_eq!(counts.relay, 1);
        assert_eq!(counts.host, 0);
""",
)

# 3. relay.rs test: the largest valid control frame is a call-media
#    bind (trailing feature byte); a messaging-only bind is one byte
#    shorter and cannot equal the cap.
sub(
    "crates/aether-p2p/src/relay.rs",
    """        // Control frames over the largest valid body are
        // malformed by length alone.
        let mut wire = RelayFrame::Control(RelayControl::Bind {
            session_id: RelaySessionId([4; 16]),
            target: relay,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: false,
            },
        })
        .to_bytes();
""",
    """        // Control frames over the largest valid body are
        // malformed by length alone. The largest is a call-media
        // bind, which carries the trailing feature byte.
        let mut wire = RelayFrame::Control(RelayControl::Bind {
            session_id: RelaySessionId([4; 16]),
            target: relay,
            requested_bytes_per_sec: 0,
            requested_session_bytes: 0,
            features: RelayFeatures {
                messaging: true,
                calls: true,
            },
        })
        .to_bytes();
""",
)
