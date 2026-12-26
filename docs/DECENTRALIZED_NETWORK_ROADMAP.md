# Roadmap: resilient private communication and volunteer mesh

Status: planning, not a claim that the features below work or are safe to use. Baseline audited: `5b2266673038c3737bdf5e125b835e23f4196bfb` on `main`, 2026-12-22. **Transport update 2026-12-26 (owner directive): the public BitTorrent Mainline DHT is fully replaced by public Nostr WSS relays** (eight defaults, custom list replaces defaults; sealed NIP-01 kinds 1078–1081; see `docs/audit/nostr-relay-replacement-2026-12-26.md`). DHT mentions below are updated to that design; the 2026-12-22 baseline facts remain history. Re-check the current commit and tests before each change. This document covers the owner's pure-Rust requirement for the Android app and reusable cross-platform core; it does not replace security or legal review.

## Purpose and non-negotiable constraints

Build free, open-source, decentralized communication for people facing connectivity barriers: secure messages, contact requests, calls, optional social publishing and, later, a volunteer-operated mesh and internet exit. No Aether-operated central server, domain, or hosted infrastructure should be required for the core network. Public Nostr relays (independent operators; they store sealed events and see IP/timing/kind/hashed-topic/size, with retention set by operator policy), third-party STUN services where configured, and volunteer devices are external dependencies, not infrastructure controlled by Aether; document availability and privacy trade-offs. Never describe this as "no server / nothing stored": there is no Aether server, but relay storage is real. The network must degrade honestly when these dependencies or peers are unavailable.

Pure Rust is a hard project goal, not merely a Rust-first core: app UI, networking, VPN integration and feature code should be Rust, with no project-written Kotlin or Java runtime code or non-Rust runtime libraries. Android OS APIs, manifests, signing and build tools are platform dependencies, not Rust app code. Audit all existing and transitive native/JVM dependencies, including media, Android lifecycle and `VpnService`, and do not call the app pure Rust until verified. If an essential Android capability cannot meet that requirement, document the limitation and ask the owner before accepting any exception; never silently substitute non-Rust glue. Reuse the core across platforms when supported.

Use established, independently reviewed security protocols and libraries compatible with the pure-Rust requirement. End-to-end encryption, relay use, IP privacy and censorship resistance are different properties: never describe ordinary relaying as Tor-equivalent anonymity or promise zero legal risk. No fake buttons, simulated delivery presented as network delivery, or successful build claims without the corresponding checks. Keep existing work and uncommitted local changes intact; ship small commits directly to the existing `main`, per project owner's preference.

## Honest baseline

- Rust P2P transport, contact-request and messaging paths, and best-effort first-contact/mailbox code exist; since 2026-12-26 discovery/mailbox run over public Nostr WSS relays instead of the public Mainline DHT (transport core replaced; caller/UI slices follow). Successful real-world contact requests and message delivery have **not** been established by this plan. Relay mailboxes have size (8192-byte record cap), availability and operator-retention limits and are not a guaranteed queue; NIP-40 expiry is advisory.
- The latest baseline Rust CI run [50946010512](https://github.com/i7m7r8/Aether-Meshenger/actions/runs/50946010512) failed. The workflow and its `docs/rust-ci-workflow.yml` mirror differ at the APK packaging lint flags. Resolve that mismatch and diagnose the exact APK job independently; a guard passing is not proof of an APK.
- Relay, peer-help, discovery and forwarding code exists for app traffic, but do not assume it works on every NAT. Resolve documented README/default-setting differences and the relay control-frame validation finding in `docs/audit/p2p-relay-node-deep.md` before expanding trust. Nostr-relay discovery/mailbox storage is not itself a peer relay: Nostr relays store sealed events and see IP, timing, kind, hashed topic and size; peer-relay volunteers may learn endpoint identifiers, IPs where directly connected, timing and traffic volume.
- Android VPN integration still contains `crates/aether-app/android/java/org/aether/MeshVpnService.java`, a minimal Java `VpnService` platform glue file that obtains the TUN fd and installs routes/DNS; it is a documented exception to the pure-Rust goal, not pure Rust. All packet routing, AEAD sealing, exit authorization, UDP NAT, userspace TCP relay and `VLESS`/`Trojan` TLS (with SNI and certificate validation) run in pure Rust (`aether-media::{vpn,exit_forwarder,tunnel}`, `aether-app::mesh_vpn_app`). Exit use and exit volunteering are on by default and full-tunnel IPv4 + DNS routing is installed when exit use is enabled. Honest limits: IPv4 only (IPv6 is captured and dropped), session-static VPN keys, no bandwidth/data quotas yet, fixed Android DNS `1.1.1.1`, `VLESS`/`Trojan` raw TCP/UDP only (no WS/gRPC/Reality, `allowInsecure` refused), and the exit sees destination IPs and DNS. The implementation is **not** independently security-reviewed or real-device tested, and no anonymity, leak-proof or legal guarantee is claimed.
- Calling/signaling code exists, but successful real-device calling and hard-NAT traversal remain release gates. Public channel descriptors exist; there is no proven global public content search (and no torrent DHT anymore). Android device and network tests are still required.

## Product choices requested by the owner

1. Devices can use and volunteer as peers/relays; public Nostr relays help discover peers and hold sealed offline deposits. Later, users may also offer their own connection as an internet exit.
2. **Exit volunteering:** the initial setup screen should visibly show the exit option enabled by default, explain its consequences, and let the user turn it off before confirming. Users can turn it off later. A preselected switch is not proof of informed consent: require an affirmative setup completion and obtain platform/policy/legal review before shipping. Never activate an exit silently for existing installations, before the user finishes setup, or merely because Android VPN permission was granted.
3. Distinguish offering an exit from choosing another peer as your own exit. The former exposes the volunteer's public IP to destinations and consumes their data, battery and capacity; destination addresses and traffic metadata may be visible to the exit. HTTPS usually protects content, not all metadata. State legal and provider-account risks without promising a risk-free design.
4. Default-on in the UI is a product request, not permission to deploy an unreviewed or unrestricted public proxy. First implementations must be gated, authorize specific trusted peers, and remain unavailable until the safety and device-test gates below pass. Users need an obvious stop control, quotas and a way to revoke existing sessions.

## Ordered milestones

### 0. Recover a trustworthy baseline

- [ ] Reconcile the exact current `main` with any uncommitted changes without overwriting either; do not accidentally restore the removed Kotlin APK workflow.
- [ ] Fix the workflow/mirror mismatch and diagnose the actual latest APK failure. If a lint policy is changed, explicitly document any warning left visible and why; do not call it a zero-warning build.
- [ ] Obtain an exact-commit successful hosted Rust APK build, capture its run and artifact, and record any other failed or skipped checks. Test the installable APK on Android separately.
- [ ] Establish repeatable CI for focused Rust tests, relevant Android builds and security checks. List test-only simulations separately from real network/device tests.
- [ ] Inventory project-written Java/Kotlin, bundled native libraries and transitive runtime dependencies; plan Rust replacements and establish an automated purity gate. Research Android VPN service and media feasibility before promising complete pure-Rust implementation. Keep the existing functional code until a replacement is actually tested.

**Exit criterion:** linked successful exact-head build, test results and known limitations. No assumption that compilation proves message delivery.

### 1. Contacts and reliable encrypted messaging

- [ ] Trace the real user path from invite/identity to contact request, pending storage, discovery, send, receive, acceptance and message delivery. Diagnose reported failure before changing behavior; show queued, sent, delivered and failed states only when evidenced.
- [ ] Repair reproducible defects in discovery, user-initiated dialing, queue/persistence and retries without weakening identity checks or cryptographic protections. Bound retry, payload and storage use. Clearly explain that offline delivery is best-effort and that both availability and relay-operator retention can limit it (publish healthy only at ≥5 relay OKs; absence only after EOSE quorum).
- [ ] Add focused automated regression tests and production-path integration tests, including failure/restart and duplicate handling. Verify two separate Android devices on distinct networks, cold starts and at least one restricted NAT; record software, network and results without collecting message contents.

**Exit criterion:** reproducible contact request, acceptance and end-to-end message exchange on two real devices, with failures clearly surfaced and exact build/run recorded.

### 2. Voluntary peer relay and censorship resilience

- [ ] Audit existing peer-relay defaults, onboarding, documentation and migration; make status explicit and user-controllable. Resolve identity/direction validation and other documented security findings before adding broader forwarding.
- [ ] Test discovery, signed capability advertisements, session authorization, relay revocation, replay handling, quotas, churn and offline peers. Prevent loops and uncontrolled use; minimize metadata and disclose what peer-relay volunteers and Nostr relay operators can see (IP, timing, kind, hashed topic, size — never plaintext).
- [ ] Verify a three-device scenario: two communicating devices plus an independently reachable consenting relay, including hard-NAT cases. Provide a clear direct/relay/unavailable state. Do not guarantee that public Nostr relays or peer-relay discovery bypass every censor; relay domains can be blocked and operators can drop or retain events.
- [ ] Explore more resilient bootstrapping and pluggable transports using established audited components. Do not invent or claim a new Tor-like anonymity protocol; require an independent threat-model and security review before any anonymity claim.

**Exit criterion:** measured three-device real-network success and security findings addressed, with honest privacy and connectivity limitations.

### 3. Calls

- [ ] Reuse authenticated signaling and established media libraries. Clarify the privacy effects and availability of configured STUN/TURN or volunteer relays; allow user control and disclose external dependencies.
- [ ] Test audio and video, network changes, background restrictions, NAT traversal, relay failure, permission denial and battery use on real devices. Document attainable quality rather than promise 4K under every network condition.

**Exit criterion:** reproducible real-device call tests on direct and supported relay paths; failure and permission states are accurate.

### 4. Internet exit over the mesh

- [ ] Write a threat model and obtain independent security, abuse, legal and Android distribution-policy review before enabling internet exits. Do not equate use of `VpnService` permission with consent to volunteer a public exit. (Partial: code-level threat notes exist in module docs; independent review is still pending.)
- [x] Implement pure-Rust packet forwarding and return routing: UDP NAT and userspace TCP relay in `crates/aether-media/src/exit_forwarder.rs`, `VLESS`/`Trojan` TLS upstream with SNI in `tunnel.rs`, per-peer AEAD sealing and fail-closed exit selection in `vpn.rs` / `mesh_vpn_app.rs`. The remaining Java `MeshVpnService.java` is minimal TUN/route platform glue, documented as an exception, not silently added; full-tunnel route lifecycle, DNS, IPv6 capture/drop and unsupported-traffic behavior are explicit in code comments.
- [x] Trusted accepted-contact-only authorization, default-deny per peer, bounded concurrent TCP/UDP flows (256 each), idle timeouts and fail-closed selection when no exit peer is routable; global-IPv4-only destination filtering blocks loopback, private/LAN, link-local and metadata addresses and prevents source spoofing.
- [ ] Add bandwidth/data/rate quotas, battery/metered-network controls, an initial setup confirmation that satisfies informed-consent policy, and explicit review of the existing-user migration that currently flips default-on exit settings. Keep the stop/off switches and clear active status in the UI.
- [ ] Handle Android VPN permission refusal/revocation, backgrounding, network switching, transport socket protection, DNS and IPv6 leaks, disconnect/fail-closed behavior, routing loops, resource caps and abuse cases across multiple networks. Distinguish tests of using an exit from tests of providing one.
- [ ] Test Android VPN permission refusal/revocation, backgrounding, network switching, DNS and IPv6 leaks, disconnect/fail-closed behavior, routing loops, resource caps and abuse cases across multiple networks. Distinguish tests of using an exit from tests of providing one.

**Exit criterion:** reviewed and documented threat model; passing independent security and abuse review; reproducible real-device tests for both exit roles, routing and leaks; explicit rollout and legal/policy approval. Otherwise keep it unavailable and describe the limitation.

### 5. Social and public/peer content

- [ ] Define private sharing versus public publishing, user-controlled visibility, block/report controls, anti-spam and limited moderation scope without claiming the network can erase copies held by independent peers.
- [ ] Investigate a decentralized, abuse-resistant content-discovery/index design separately: Nostr-relay topic lookup does not automatically provide a global searchable catalog. Specify metadata exposure, ranking, availability and storage limits before building.
- [ ] Any optional peer content distribution must obtain the device owner's clear permission and provide data, storage and battery controls. A public file is not automatically licensed for redistribution; do not claim that encryption, P2P or lack of company hosting removes legal liability. Assess relevant regions and applicable licenses with qualified counsel.

**Exit criterion:** documented design and review, plus real-peer tests; no claim of universal search or legal immunity.

## Evidence for every milestone

Record exact commit, hosted run and artifact links; list passed, failed and skipped tests; describe device/network setup and real results; track known limitations and security review findings. Avoid secrets, message contents and unnecessary IP addresses in logs. Tests using fake/local Nostr relays, local mocks or simulated peer relays are useful regression tests but cannot establish real-world connectivity or anonymity. Each milestone can be committed in small coherent changes directly to `main`; no deployment or feature claim before its gate passes.
