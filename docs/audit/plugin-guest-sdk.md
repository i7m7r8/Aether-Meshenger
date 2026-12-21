# Plugin guest SDK (slice14 + extra sub-slice G)

Guest-author contract for `crates/aether-plugin`: how to write, package and
sign a plugin, what the host guarantees, and what it will never grant.
Source of truth in code: `crates/aether-plugin/src/sdk.rs` (host-function
table, example manifest/guest), `package.rs` (container + strict
extraction), `registry.rs` (install/grant policy), `runtime.rs` (wasmi
sandbox). Adversarial package behaviour is pinned by
`crates/aether-plugin/tests/package_security.rs`; runtime behaviour by
`crates/aether-plugin/tests/plugin.rs`. If this doc and the code disagree,
the code wins and the doc is a bug — the exact limit values below are
asserted by `published_limits_match_the_guest_sdk_doc`.

## Security model in one paragraph

A plugin is **only** a WebAssembly module running in wasmi (pure-Rust
interpreter, no JIT, no native code, no in-process native plugins — ever).
There is no network, filesystem, clock, randomness, key or account
capability to declare, so none can be granted, and the runtime exposes no
such host function. A package is signed as one unit (manifest + per-file
BLAKE3 hashes + author public key + host-API range under one hybrid
Ed25519 + ML-DSA-65 signature). Install is verify → preview → install
**disabled with zero grants**; the user then enables and grants per
capability (per conversation where scoped). Nothing runs on install.

## Guest ABI

The module must export exactly the entry points the host looks up:

| Export | Type | Notes |
|---|---|---|
| `memory` | linear memory | 1 memory only; host reads/writes it. Must be large enough for the event envelope at offset 4096, or the run traps and the plugin is disabled. |
| `on_event` | `(ptr: i32, len: i32) -> i32` | Called once per event in a **fresh instance**; no guest state survives between runs except encrypted prefs/storage. Return 0 by convention; the value is reported to the caller as `guest_status`. |

Imports: only module `aether`, only the host functions below, and only for
capabilities that are **declared in the signed manifest and currently
granted**. Host functions for ungranted capabilities are not defined in the
linker at all: importing one is a denial (grant and retry), while importing
anything unknown (any other module/name, e.g. `env.open_socket`) traps,
disables the plugin and is audit-logged. Every host call additionally
re-checks plugin id + author fingerprint identity, enablement, revocation
epoch, grant expiry and `PluginGrantBook::allows` — load-time checks are
never trusted for the whole run.

Module restrictions enforced by the host config: no start function, no
memory64, no multi-memory, no tail calls, max recursion depth 64,
validation on, deterministic float profile, portable dispatch (identical
execution on host and aarch64 Android). A trap of any kind — `unreachable`,
out of fuel, memory-growth refusal, bad module — disables the plugin,
discards staged sends/KV writes from that run, audit-logs `Trap`, and never
crashes or wedges the app.

### Event envelope

Before calling `on_event`, the host writes a JSON envelope at guest offset
**4096** (`EVENT_PAYLOAD_OFFSET`; the first page is reserved so a null-ish
guest pointer can never alias host-written input) and passes
`(4096, envelope_len)`:

```json
{"kind":2,"conversation":"chat-1","payload":"draft text"}
```

| `kind` | Event | Capability gate (before load) | `payload` encoding |
|---:|---|---|---|
| 1 | observe | `chat_observe`, that conversation | UTF-8 (lossy) message copy |
| 2 | compose | `compose_transform` | UTF-8 draft text |
| 3 | display | `display_transform`, that conversation | UTF-8 display text |
| 4 | ui-panel | `ui_panel` | UTF-8 |
| 5 | media-audio | `media_audio` | **hex** frame bytes |
| 6 | media-video | `media_video` | **hex** frame bytes |
| 7 | invoke | none (enabled only; host calls still gated) | UTF-8 |

`conversation` is a string or `null`. Event payloads are capped at
64 KiB before enveloping. Observe/send/edit share the same `allows()` gate;
there is no weaker path for reading than for writing.

### Host functions

All pointers/lengths are `i32` offsets into guest memory; all strings are
UTF-8. Bad pointers, negative/overflowing lengths and non-UTF-8 where text
is required return `BAD_INPUT` — they never panic the host.

| Import (`aether.*`) | Signature | Capability | Notes |
|---|---|---|---|
| `log` | `(ptr,len) -> i32` | — (any enabled plugin) | Bounded log sink, ≤4 KiB/call; content kept only in the run outcome, never persisted or audit-logged. |
| `send_message` | `(conv_ptr,conv_len,text_ptr,text_len) -> i32` | `chat_send` (per conversation) | Queued with attribution for the caller to deliver; this crate sends nothing itself. |
| `edit_message` | `(conv_ptr,conv_len,id_ptr,id_len,text_ptr,text_len) -> i32` | `chat_send` (per conversation) | Same gate as send. |
| `compose_result` | `(ptr,len) -> i32` | `compose_transform` | Replaces the compose result for this run. |
| `display_result` | `(ptr,len) -> i32` | `display_transform` (event conversation) | Gated against the exact conversation the event was delivered for. |
| `ui_panel_result` | `(ptr,len) -> i32` | `ui_panel` | Declarative panel document. |
| `submit_audio_frame` | `(ptr,len) -> i32` | `media_audio` | Copied frame bytes. |
| `submit_video_frame` | `(ptr,len) -> i32` | `media_video` | Copied frame bytes. |
| `prefs_get` | `(key_ptr,key_len,out_ptr,out_cap) -> i32` | `prefs` | Returns value length written, `NOT_FOUND`, or `LIMIT` if `out_cap` is too small. |
| `prefs_set` | `(key_ptr,key_len,value_ptr,value_len) -> i32` | `prefs` | Staged; committed only if the run does not trap. |
| `prefs_delete` | `(key_ptr,key_len) -> i32` | `prefs` | Staged like set. |
| `storage_get` / `storage_set` / `storage_delete` | same shapes | `storage` | Separate namespace and quota from prefs. |

`chat_observe` deliberately has **no** host function: observed content
arrives only as the kind-1 event envelope, in granted conversations only.

Status codes returned to the guest: `0` OK, `-1` DENIED (undeclared /
ungranted / expired / revoked / disabled mid-run), `-2` LIMIT (a hard cap
below would be exceeded), `-3` BAD_INPUT, `-4` NOT_FOUND (KV get only).
KV `get` returns the non-negative value length on success instead of 0.

### Hard caps per run / per plugin

| Limit | Value |
|---|---:|
| Fuel per run | 2,000,000 |
| Linear memory | 8 MiB (growth past it traps) |
| Table elements | 4,096; 1 instance, 1 memory, 1 table |
| Event payload | 64 KiB |
| Total host-visible output per run (results + frames + logs + send text) | 64 KiB |
| Host calls per run | 256 |
| Sends + edits per run | 4, each ≤8 KiB text, conversation/id ≤256 B |
| Prefs quota (plaintext) | 64 KiB |
| Storage quota (plaintext) | 1 MiB |
| KV key / value | ≤128 B / ≤64 KiB; empty or control-char keys refused |

Prefs/storage are AEAD-encrypted at rest under a key derived from the host
master key + plugin id + author fingerprint + namespace, with the key name
bound as AAD. Values are never logged or audit-logged. Uninstall deletes
package, grants, storage and preferences; one content-free audit entry
remains. The audit log (512 entries retained) records install/upgrade,
enable/disable, grant/revoke, send/edit, observe-delivered, denials and
traps with plugin id + author fingerprint — never message or preference
content. Plugin-sent/edited content is returned to the caller with
attribution (plugin id, name, author fingerprint) the UI must display.

## Capabilities

Declared in the manifest, granted by the user; undeclared use is refused
even if a grant somehow exists, and a grant can never exceed the manifest.

| Manifest name | Scope | What it allows |
|---|---|---|
| `compose_transform` | global | Transform draft text the user invokes it on. |
| `chat_observe` | per conversation | Receive copies of messages in granted chats. |
| `chat_send` | per conversation | Send/edit messages in granted chats (attributed). |
| `display_transform` | per conversation | Transform display rendering; never stored messages. |
| `media_audio` | global | Process call audio frames (copied, bounded). |
| `media_video` | global | Process call video frames (copied, bounded). |
| `prefs` | global | Own encrypted preferences (64 KiB). |
| `storage` | global | Own encrypted storage (1 MiB). |
| `ui_panel` | global | Declarative UI panel document. |

Declaring both `chat_observe` and `chat_send` sets the preview's
**exfiltration warning** (observed content could be copied into a granted
chat); the UI must warn before grant, not just at install. Grants may carry
an expiry; revoking, disabling or upgrading bumps a revocation epoch so
in-flight runs fail their next host call and stale-epoch grants restored
from old snapshots are denied.

## Manifest and example

```json
{
  "id": "org.example.shout",
  "name": "Shout",
  "version": "1.0.0",
  "host_api_min": 1,
  "host_api_max": 1,
  "capabilities": ["compose_transform", "prefs"],
  "author_fingerprint_hex": "0000000000000000000000000000000000000000000000000000000000000000"
}
```

(This is `sdk::EXAMPLE_MANIFEST_JSON`, kept valid by test.) Rules:
`id` ≤128 chars of `[a-z0-9._-]`; `name`/`version` non-empty (version is
compared numerically component-wise for downgrade refusal only);
`host_api_min ≤ host_api_max` and the range must contain the host's
`HOST_API_VERSION` (**1**) or the package is refused at verify time, before
any preview. `author_fingerprint_hex` is 64 hex chars =
`BLAKE3(author_public_key)`; `sign_package` fills it from the signing key,
so authors never set it by hand. It is shown in the preview and **pinned**
at install: same id under a different author is a different plugin, never
an upgrade (uninstall first).

Minimal guest (Rust, `wasm32-unknown-unknown`, cdylib — full source is
`sdk::EXAMPLE_GUEST_RUST`): import from `aether`, export `on_event`,
transform the envelope bytes, return them via `compose_result`. Build with
`cargo build --target wasm32-unknown-unknown --release`, rename the output
to `plugin.wasm`, then sign (below). The example is SDK documentation; it
is not compiled into the app, and no native plugin path exists.

## Package format and signing

Container: magic `AETHER-PLUGIN-PACKAGE-V1\n` ‖ header length (u32 LE) ‖
header JSON ‖ file bytes concatenated in header order. The header carries
the manifest, author public key, per-file `{path, len, blake3_hex}` and one
hybrid signature over the canonical JSON of
`{manifest, author_public_key_hex, files}` with domain tag
`aether plugin package v1\0`. Manifest, capabilities, host-API range,
fingerprint and file hashes are therefore signed together — the tamper
tests flip each field in turn and every flip fails verification, as do
truncations, trailing bytes, header-length lies, body swaps and
cross-author splices.

Author side, the only supported constructor is the public API:

```rust
let package_bytes = aether_plugin::sign_package(manifest, files, &keypair)?;
```

`files` must contain `plugin.wasm` (a WASM binary; full module validation
happens in wasmi at first run, and a bad module traps + disables rather
than running). Extra asset files are allowed within the quotas below and
are delivered in memory only — nothing is extracted to disk by this crate.

### Strict extraction quotas (sign and verify share them)

| Limit | Value |
|---|---:|
| Whole package | ≤8 MiB |
| Files | ≤64 |
| Per file | ≤4 MiB |
| Total unpacked | ≤8 MiB |
| Path length / depth | ≤256 B / ≤8 components |
| Header JSON | ≤256 KiB |

Refused before any byte reaches the runtime: absolute paths, `..` or `.`
components anywhere, empty components (`a//b`, trailing `/`), backslashes,
NUL/control characters, duplicate paths, and **any non-file entry**
(symlink, directory, device/fifo/hardlink — a symlink named `plugin.wasm`
is refused, never followed). Extraction is atomic: one bad entry fails the
whole batch, no partial map is returned. Names that merely resemble
traversal (`.hidden`, `...`, `..foo`) are ordinary relative files.

## Install / upgrade policy (what authors must expect)

1. `preview(bytes)` verifies and returns fingerprint, capability diff vs
   the installed plugin, `is_upgrade`, `author_changed` and the
   exfiltration warning. It changes no state.
2. `install(bytes, confirm_capability_diff, now)` installs **disabled,
   zero grants**. Failed installs (tamper, author change, unconfirmed
   capability additions, downgrade) leave the registry untouched — an
   enabled, granted original stays exactly as it was.
3. Upgrades: same author only; downgrades refused; **added** capabilities
   require explicit user confirmation and are never auto-granted;
   **removed** capabilities need no confirmation and their grants are
   pruned; surviving grants are kept; the plugin is re-disabled and the
   revocation epoch bumps. Reinstalling the identical package also
   re-disables.
4. The stored package is re-verified (signature, hashes, fingerprint and
   package-BLAKE3 pin, manifest equality) before every run.

## Honest limits

- Verification checks the entry module is a WASM binary (magic + length);
  structural validity is wasmi's call at run time. A signed-but-invalid
  module installs disabled and disables itself on first run — it cannot
  execute, but authors should validate before signing.
- Hex-case flips inside the signature *encoding* denote the same signature
  bytes and verify; every other single-field tamper fails. This is
  semantically neutral (same signer, same signed content).
- Fuel is an instruction budget, not a wall-clock guarantee; host calls,
  output and memory caps bound the rest of a run's cost.
- Observe+send exfiltration is warned about, not prevented: if the user
  grants both for a conversation, the plugin can copy content between
  granted conversations. That is a user-consent decision by design.
- No plugin can reach the network, files, keys, account or other plugins'
  storage; there is no capability or import for any of them, and adding
  one would fail `sdk_table_covers_every_capability_except_observe`.
