# aether-plugin (slice14)

Sandboxed WASM plugins for Aether. Clean-room design; no
native in-process plugins, no network/filesystem/key/account
capability exists to declare or grant.

## Model

- **Package**: one signed container — manifest, per-file
  BLAKE3 hashes, author public key, host-API range and
  declared capabilities under one hybrid Ed25519 + ML-DSA-65
  signature. Author fingerprint = `BLAKE3(author_public_key)`,
  shown at install and pinned for upgrades. Author change =
  new plugin (uninstall first), never an upgrade.
- **Install**: verify → preview (fingerprint, capability
  diff, observe+send exfiltration warning) → install
  **disabled, no grants** → user enables → user grants per
  conversation. Upgrades re-disable, prune dropped-capability
  grants and never auto-grant added capabilities.
- **Runtime**: wasmi 2.0.6 (pure-Rust interpreter, validation
  on, no `wat`, no memory64/SIMD, portable dispatch,
  deterministic profile). Fresh instance per run; fuel
  2,000,000, memory 8 MiB, 1 instance/memory/table, 256 host
  calls (bad-input calls count too), 4 sends, 64 KiB output per run. A trap (including
  out of fuel) disables the plugin and is audit-logged.
- **Gate**: host functions are defined only for granted
  capabilities; every call re-checks plugin id + author
  fingerprint identity, `PluginGrantBook::allows`, grant
  expiry and the live revocation epoch. Send, edit and
  observe share the same gate.
- **Storage**: per-plugin prefs/storage are AEAD-encrypted
  (key derived from host master key + plugin id + author
  fingerprint), quota-bounded, never logged. Uninstall
  deletes package, grants, storage and prefs.
- **Audit**: install/upgrade/uninstall/enable/disable/grant/
  revoke/send/edit/observe/denial/trap with plugin id +
  author fingerprint — never content. Plugin-sent content is
  returned with attribution the UI must display.

## Guest SDK

Export `memory` and `on_event(ptr, len) -> i32`. The host
writes a JSON envelope `{"kind":n,"conversation":..,
"payload":..}` at offset 4096 (kinds: 1 observe, 2 compose,
3 display, 4 ui-panel, 5 media-audio, 6 media-video,
7 invoke; media payloads hex, text payloads UTF-8). Import
only the `aether` host functions for declared capabilities
(see `src/sdk.rs` for the table, an example manifest and a
minimal Rust guest). Host functions return 0 or a negative
status (`-1` denied, `-2` limit, `-3` bad input, `-4` not
found; KV get returns the value length).

Build the guest for `wasm32-unknown-unknown`, name it
`plugin.wasm`, and sign with `aether_plugin::sign_package`.

## Honest limits

- Wired in the app: user-invoked compose transform from the
  composer, ChatObserve delivery on message arrival
  (deduped, worker thread), DisplayTransform rendering
  (cached, stored text untouched), and plugin sends/edits
  through normal messaging with bubble attribution. The
  registry is persisted after every run. Media-frame
  processing in calls and declarative panel rendering have
  bounded, grant-gated runtime host functions (tested in
  this crate) but no call/panel app surface yet, so the
  app refuses media/panel grants with an EN/BN note rather
  than offering a grant that does nothing.
- Grant expiry is evaluated at load and runs are
  fuel-bounded, so a grant cannot be ridden far past expiry
  inside one run; there is no wall-clock check mid-run.
- The audit log keeps one content-free uninstall entry after
  uninstall; all plugin data is deleted.
