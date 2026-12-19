# CI #176 raw-log errors (head 01682d3)
Guard PASS, Format PASS. Clippy/Test/Android FAIL.
- app.slint Syntax error expected '}' (build.rs:21)
- aether-media sframe.rs:442 E0308 Zeroizing<[u8;32]> vs &[u8]
- aether-p2p clippy 41: rendezvous:401 unnested or; dht:184,189 Duration,468 collapsible; discovery:557,587 collapsible; fragment:41 doc backticks,131 minmax; node:808 redundant closure,838 collapsible,962/970/988/1005 large future; protocol:248 complex type,281 map unwrap_or_default,307 collapsible,398/454 large future,482 large array; relay:156,628 Duration,399 doc,457/2277/2421/2428 collapsible,759 derivable impl,802 map_or,2177 by value,2250 unfulfilled expect; relay_router:112 let-else; strict_verify:4 doc; stun:82,199,200 collapsible; transport:31 cast truncate,48 doc quote,100 panics doc.
Full per-job raw logs being re-read via browser; update this file.
