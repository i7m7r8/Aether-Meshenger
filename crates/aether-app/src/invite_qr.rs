//! QR code for the invite link, as a grayscale PNG, plus the
//! text-invite `;pk1=` signed-prekey segment (contact round 2,
//! slice 2).
//!
//! The UI renders the PNG bytes as the `invite-qr-image` property
//! (see `lib.rs`); this module only produces the bytes.
//! Pure Rust: `qrcode` for the matrix (default features off, so
//! the `image` crate is not pulled in) + `png` for encoding.
//!
//! # The `;pk1=` segment (text/copy invites only, never QR)
//!
//! A v2 text invite may carry the inviter's signed-only
//! [`PrekeyBundle`] as a trailing `;pk1=<base64url>` segment
//! after the `?fp=` fingerprint section (same segment grammar
//! as the existing `;push=` segment):
//! `aether2:<id>[@addrs]?fp=<hex>[;push=<...>];pk1=<...>`.
//! The bundle is 7,836 raw bytes / 10,448 base64url chars, so
//! it cannot fit a QR code (2,953-byte maximum) — QR invites
//! are unchanged and must be rendered from
//! [`strip_invite_prekey_bundle`] output. Signed-only (zero
//! one-time prekeys) is mandatory: a text invite is copied to
//! many people, and one-time prekeys are per-requester
//! allocations that must never be shared or burned by a
//! public copy. This is the same bundle shape the DHT
//! identity record publishes, so a verified `pk1` bundle lets
//! first contact seal its deposit without fetching the
//! identity record first (the fetch stays as fallback).
//!
//! Compatibility, both directions:
//! - Old invites without `pk1` parse exactly as before
//!   ([`InvitePrekeyOutcome::Absent`]).
//! - Old parsers ignore unknown `;key=value` segments after
//!   the fingerprint (see `KnownPeerCache::parse_invite_full`),
//!   so a `pk1` invite still adds the contact on an old build;
//!   [`append_invite_prekey_bundle`] refuses to produce an
//!   invite over the old parser's 16 KiB length cap, which
//!   would otherwise make the whole invite unparseable there.
//! - A malformed, tampered, expired, or fingerprint-mismatched
//!   `pk1` segment is [`InvitePrekeyOutcome::Rejected`] and
//!   never breaks the invite itself: callers parse the
//!   stripped invite and fall back to the identity-record
//!   fetch. The first `pk1` segment is authoritative (the
//!   `push=` precedent): an appended second segment cannot
//!   replace the inviter's bundle.

use aether_messaging::prekeys::{PrekeyBundle, PrekeyError};
use aether_p2p::KnownPeerCache;
use base64::Engine as _;
use png::{BitDepth, ColorType, Encoder};
use qrcode::{Color, QrCode};
use tracing::warn;

use crate::AppState;

/// Modules of white quiet zone around the code, on each side.
const QUIET_ZONE_MODULES: usize = 4;
/// Pixels per module: the PNG is big enough to scan from a phone
/// screen at arm's length without being a large asset.
const MODULE_PIXELS: usize = 8;

/// Render `invite_text` as a QR code PNG (grayscale, black modules
/// on white). Returns `None` when the text is empty, the data does
/// not fit in a QR code, or PNG encoding fails.
#[must_use]
pub fn invite_qr_png(invite_text: &str) -> Option<Vec<u8>> {
    if invite_text.is_empty() {
        return None;
    }
    let code = QrCode::new(invite_text.as_bytes()).ok()?;
    let modules = code.width();
    let side_modules = modules + 2 * QUIET_ZONE_MODULES;
    let side_px = side_modules.checked_mul(MODULE_PIXELS)?;
    let mut gray = vec![255u8; side_px.checked_mul(side_px)?];
    for (index, color) in code.to_colors().iter().enumerate() {
        if *color != Color::Dark {
            continue;
        }
        let x = index % modules;
        let y = index / modules;
        for dy in 0..MODULE_PIXELS {
            for dx in 0..MODULE_PIXELS {
                let px = (x + QUIET_ZONE_MODULES) * MODULE_PIXELS + dx;
                let py = (y + QUIET_ZONE_MODULES) * MODULE_PIXELS + dy;
                gray[py * side_px + px] = 0;
            }
        }
    }
    let mut out = Vec::new();
    let mut encoder = Encoder::new(
        &mut out,
        u32::try_from(side_px).ok()?,
        u32::try_from(side_px).ok()?,
    );
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&gray).ok()?;
    writer.finish().ok()?;
    Some(out)
}

/// Segment prefix carrying the signed-only prekey bundle.
const PK1_SEGMENT_PREFIX: &str = ";pk1=";
/// Serialised signed-only [`PrekeyBundle`] length: magic +
/// version + length-prefixed identity signing/KEM keys +
/// signed prekey + zero one-time prekeys + signature. Fixed
/// by the hybrid key/signature sizes in
/// `aether_messaging::prekeys`; a `pk1` segment decoding to
/// any other length is malformed (or carries one-time
/// prekeys, which a copyable invite must never do).
const SIGNED_ONLY_BUNDLE_BYTES: usize = 7_836;
/// Base64url (no padding) length of
/// [`SIGNED_ONLY_BUNDLE_BYTES`]: 7,836 is a multiple of 3, so
/// the encoding is exactly 10,448 chars with no padding.
const PK1_SEGMENT_VALUE_LEN: usize = 10_448;
/// Whole-invite length cap of the existing invite parser
/// (`KnownPeerCache::parse_invite_full`). Appending `pk1`
/// must never push an invite past it, or old builds would
/// reject the entire invite instead of ignoring the segment.
const MAX_INVITE_LEN_WITH_PK1: usize = 16 * 1024;
/// Encrypted `app_state` key for cached invite bundles.
const INVITE_BUNDLE_CACHE_KEY: &str = "invite_prekey_bundles_v1";
/// Most cached invite bundles kept. Each entry is ~10.5 KiB
/// of base64 in the encrypted store; 64 is far beyond a
/// phone's pending first contacts, and the oldest entry is
/// evicted first so pasted-invite spam cannot grow the store
/// without bound.
const MAX_CACHED_INVITE_BUNDLES: usize = 64;

/// A `pk1` bundle that passed signature, fingerprint-binding,
/// and freshness verification against the invite that carried
/// it. `endpoint_id` is the invite's endpoint id: the bundle
/// itself binds identity keys to `fingerprint` (signature),
/// and the invite asserts that fingerprint belongs to that
/// endpoint — the same trust the `?fp=` pin already carries.
#[derive(Clone, Debug)]
pub struct InvitePrekeyBundle {
    /// Endpoint id from the invite that carried the bundle.
    pub endpoint_id: String,
    /// Identity fingerprint from the invite's `?fp=` section,
    /// verified equal to the bundle identity's fingerprint.
    pub fingerprint: String,
    /// The verified signed-only bundle, ready to seal a
    /// first-contact deposit to (skip the identity-record
    /// fetch) via the same calls that consume a fetched
    /// record's bundle.
    pub bundle: PrekeyBundle,
}

/// Outcome of looking for a `pk1` segment in an invite.
#[derive(Debug)]
pub enum InvitePrekeyOutcome {
    /// No `pk1` segment (old invite, QR invite): use the
    /// identity-record fetch exactly as before.
    Absent,
    /// Segment present and fully verified; safe to cache and
    /// to seal to without fetching.
    Verified(Box<InvitePrekeyBundle>),
    /// Segment present but malformed, tampered, expired, or
    /// bound to a different fingerprint. The invite itself
    /// is still usable (parse the stripped form); only the
    /// seal-skip-fetch shortcut is refused. The reason is a
    /// static log string, never peer-controlled text.
    Rejected(&'static str),
}

/// The invite with every `;pk1=` segment removed. This is
/// the form QR codes render (a `pk1` bundle cannot fit a QR
/// code), the form persisted in known-peers, and the form to
/// parse when a `pk1` segment is rejected. Invites without
/// `pk1` are returned unchanged (modulo surrounding
/// whitespace, which the invite parser trims anyway).
#[must_use]
pub fn strip_invite_prekey_bundle(invite: &str) -> String {
    let mut stripped = invite.trim().to_string();
    while let Some(start) = stripped.find(PK1_SEGMENT_PREFIX) {
        let value_start = start + PK1_SEGMENT_PREFIX.len();
        let end = stripped[value_start..]
            .find(';')
            .map_or(stripped.len(), |offset| value_start + offset);
        stripped.replace_range(start..end, "");
    }
    stripped
}

/// Append `bundle` to a v2 text invite as `;pk1=<base64url>`,
/// for the copy/share invite only — never feed the result to
/// [`invite_qr_png`]; render the QR from
/// [`strip_invite_prekey_bundle`] instead.
///
/// Returns `None` (caller shares the plain invite) when the
/// invite is not a parseable v2 invite, its fingerprint does
/// not match the bundle identity, the bundle carries one-time
/// prekeys, the bundle fails verification at `now_millis`
/// (expired/tampered), or the result would exceed the old
/// parser's length cap. An existing `pk1` segment is replaced,
/// so regenerating an invite never stacks stale bundles.
#[must_use]
pub fn append_invite_prekey_bundle(
    invite: &str,
    bundle: &PrekeyBundle,
    now_millis: u64,
) -> Option<String> {
    if !bundle.one_time_prekeys.is_empty() {
        warn!("invite pk1 append refused: bundle carries one-time prekeys");
        return None;
    }
    let stripped = strip_invite_prekey_bundle(invite);
    let parsed = KnownPeerCache::parse_invite_full(&stripped).ok()?;
    let fingerprint = parsed.identity_fingerprint.as_deref()?;
    if bundle.verify(now_millis, Some(fingerprint)).is_err() {
        warn!("invite pk1 append refused: bundle does not verify for the invite fingerprint");
        return None;
    }
    let raw = bundle.to_bytes();
    if raw.len() != SIGNED_ONLY_BUNDLE_BYTES {
        warn!(
            "invite pk1 append refused: signed-only bundle is {} bytes, expected {SIGNED_ONLY_BUNDLE_BYTES}",
            raw.len()
        );
        return None;
    }
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
    debug_assert_eq!(encoded.len(), PK1_SEGMENT_VALUE_LEN);
    let with_pk1 = format!("{stripped}{PK1_SEGMENT_PREFIX}{encoded}");
    if with_pk1.len() > MAX_INVITE_LEN_WITH_PK1 {
        warn!("invite pk1 append refused: invite would exceed the old parser length cap");
        return None;
    }
    Some(with_pk1)
}

/// Extract and verify the `pk1` bundle from an invite, if
/// any. Verification is the full [`PrekeyBundle::verify`]
/// (signature, key shapes, signed-prekey freshness) bound to
/// the invite's own `?fp=` fingerprint, plus the signed-only
/// shape check. The invite is parsed in stripped form, so a
/// hostile oversized or malformed segment cannot break the
/// invite parse; length is checked before any decoding, so
/// the segment is never an unbounded allocation.
#[must_use]
pub fn extract_invite_prekey_bundle(invite: &str, now_millis: u64) -> InvitePrekeyOutcome {
    let invite = invite.trim();
    let Some(start) = invite.find(PK1_SEGMENT_PREFIX) else {
        return InvitePrekeyOutcome::Absent;
    };
    // The segment hangs off the fingerprint section; a `pk1`
    // before `?fp=`/`#` is not in segment position (the old
    // parser would read it as part of the address) and must
    // not be honoured even though stripping rescues the
    // invite itself.
    let fingerprint_section = invite.find("?fp=").or_else(|| invite.find('#'));
    if fingerprint_section.is_none_or(|section| start < section) {
        return InvitePrekeyOutcome::Rejected("pk1 segment outside the fingerprint section");
    }
    let value_start = start + PK1_SEGMENT_PREFIX.len();
    let value_end = invite[value_start..]
        .find(';')
        .map_or(invite.len(), |offset| value_start + offset);
    let value = &invite[value_start..value_end];
    if value.len() != PK1_SEGMENT_VALUE_LEN {
        return InvitePrekeyOutcome::Rejected("pk1 segment has the wrong length");
    }
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value) else {
        return InvitePrekeyOutcome::Rejected("pk1 segment is not base64url");
    };
    if raw.len() != SIGNED_ONLY_BUNDLE_BYTES {
        return InvitePrekeyOutcome::Rejected("pk1 bundle has the wrong length");
    }
    let Ok(bundle) = PrekeyBundle::from_bytes(&raw) else {
        return InvitePrekeyOutcome::Rejected("pk1 bundle is malformed");
    };
    if !bundle.one_time_prekeys.is_empty() {
        return InvitePrekeyOutcome::Rejected("pk1 bundle carries one-time prekeys");
    }
    let stripped = strip_invite_prekey_bundle(invite);
    let Ok(parsed) = KnownPeerCache::parse_invite_full(&stripped) else {
        return InvitePrekeyOutcome::Rejected("invite carrying pk1 does not parse");
    };
    let Some(fingerprint) = parsed.identity_fingerprint else {
        return InvitePrekeyOutcome::Rejected("pk1 invite has no fingerprint to bind to");
    };
    match bundle.verify(now_millis, Some(&fingerprint)) {
        Ok(()) => InvitePrekeyOutcome::Verified(Box::new(InvitePrekeyBundle {
            endpoint_id: parsed.addr.id.to_string(),
            fingerprint,
            bundle,
        })),
        Err(PrekeyError::ExpiredBundle) => {
            InvitePrekeyOutcome::Rejected("pk1 bundle signed prekey expired or not yet valid")
        }
        Err(_) => InvitePrekeyOutcome::Rejected(
            "pk1 bundle signature or fingerprint binding failed verification",
        ),
    }
}

/// One persisted cache entry: a verified-at-import bundle,
/// re-verified on every read (persisted bytes are never
/// trusted blindly).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct CachedInviteBundle {
    endpoint_id: String,
    fingerprint: String,
    bundle_b64: String,
    cached_at_millis: u64,
}

fn load_invite_bundle_cache(state: &AppState) -> Vec<CachedInviteBundle> {
    state
        .store
        .get_app_state::<Vec<CachedInviteBundle>>(INVITE_BUNDLE_CACHE_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn save_invite_bundle_cache(state: &AppState, entries: &[CachedInviteBundle]) {
    if let Err(e) = state.store.put_app_state(INVITE_BUNDLE_CACHE_KEY, &entries) {
        warn!("could not persist invite prekey bundle cache: {e}");
    }
}

/// Insert/replace one entry (keyed by fingerprint), evicting
/// oldest-first past [`MAX_CACHED_INVITE_BUNDLES`]. Pure so
/// the bound is unit-testable without an `AppState`.
fn cached_bundle_generation(entry: &CachedInviteBundle) -> Option<(u64, u64)> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&entry.bundle_b64)
        .ok()?;
    if raw.len() != SIGNED_ONLY_BUNDLE_BYTES {
        return None;
    }
    let bundle = PrekeyBundle::from_bytes(&raw).ok()?;
    if !bundle
        .fingerprint()
        .eq_ignore_ascii_case(&entry.fingerprint)
    {
        return None;
    }
    Some((
        bundle.signed_prekey.created_at_millis,
        bundle.signed_prekey.expires_at_millis,
    ))
}

fn upsert_cached_invite_bundle(
    entries: &mut Vec<CachedInviteBundle>,
    entry: CachedInviteBundle,
) -> bool {
    // Monotonic: a stale fetched/imported bundle must never
    // downgrade the freshest cached generation.
    let freshest = entries
        .iter()
        .filter(|e| e.fingerprint.eq_ignore_ascii_case(&entry.fingerprint))
        .filter_map(cached_bundle_generation)
        .max();
    if let Some(old) = freshest
        && cached_bundle_generation(&entry).is_none_or(|new| new < old)
    {
        return false;
    }
    entries.retain(|existing| {
        !existing
            .fingerprint
            .eq_ignore_ascii_case(&entry.fingerprint)
    });
    entries.push(entry);
    while entries.len() > MAX_CACHED_INVITE_BUNDLES {
        let Some(oldest) = entries
            .iter()
            .enumerate()
            .min_by_key(|(_, cached)| cached.cached_at_millis)
            .map(|(index, _)| index)
        else {
            break;
        };
        entries.remove(oldest);
    }
    true
}

/// Re-verify a cached entry for exactly this fingerprint +
/// endpoint at `now_millis`. Pure core of
/// [`cached_invite_prekey_bundle`].
fn verified_cached_invite_bundle(
    entry: &CachedInviteBundle,
    fingerprint: &str,
    endpoint_id: &str,
    now_millis: u64,
) -> Option<PrekeyBundle> {
    if !entry.fingerprint.eq_ignore_ascii_case(fingerprint) || entry.endpoint_id != endpoint_id {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&entry.bundle_b64)
        .ok()?;
    if raw.len() != SIGNED_ONLY_BUNDLE_BYTES {
        return None;
    }
    let bundle = PrekeyBundle::from_bytes(&raw).ok()?;
    if !bundle.one_time_prekeys.is_empty() {
        return None;
    }
    bundle.verify(now_millis, Some(fingerprint)).ok()?;
    Some(bundle)
}

/// Persist a verified invite bundle so first contact can
/// seal without fetching the identity record, across
/// restarts. Replaces any older bundle for the fingerprint
/// (signed-prekey rotation rides in on a fresh invite).
pub fn cache_invite_prekey_bundle(
    state: &AppState,
    verified: &InvitePrekeyBundle,
    now_millis: u64,
) {
    let mut entries = load_invite_bundle_cache(state);
    upsert_cached_invite_bundle(
        &mut entries,
        CachedInviteBundle {
            endpoint_id: verified.endpoint_id.clone(),
            fingerprint: verified.fingerprint.clone(),
            bundle_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(verified.bundle.to_bytes()),
            cached_at_millis: now_millis,
        },
    );
    save_invite_bundle_cache(state, &entries);
}

/// The cached verified bundle for this fingerprint +
/// endpoint, re-verified (signature, binding, freshness) at
/// `now_millis` — the seal-skip-fetch input for first
/// contact, interchangeable with a fetched identity record's
/// bundle. `None` means fetch as before; an expired or
/// corrupt entry is evicted so it cannot shadow a fresh
/// invite bundle later.
#[must_use]
pub fn cached_invite_prekey_bundle(
    state: &AppState,
    fingerprint: &str,
    endpoint_id: &str,
    now_millis: u64,
) -> Option<PrekeyBundle> {
    let mut entries = load_invite_bundle_cache(state);
    let index = entries.iter().position(|entry| {
        entry.fingerprint.eq_ignore_ascii_case(fingerprint) && entry.endpoint_id == endpoint_id
    })?;
    if let Some(bundle) =
        verified_cached_invite_bundle(&entries[index], fingerprint, endpoint_id, now_millis)
    {
        return Some(bundle);
    }
    entries.remove(index);
    save_invite_bundle_cache(state, &entries);
    None
}

/// Forget the cached bundle for exactly this fingerprint +
/// endpoint (deposit recreation after an unacked deposit:
/// the cached signed prekey may have rotated out, and
/// re-sealing to it repeats undecryptable forever; the
/// fresh identity-record fetch re-caches the current one).
pub fn forget_cached_invite_prekey_bundle(state: &AppState, fingerprint: &str, endpoint_id: &str) {
    let mut entries = load_invite_bundle_cache(state);
    let before = entries.len();
    entries.retain(|entry| {
        !(entry.fingerprint.eq_ignore_ascii_case(fingerprint) && entry.endpoint_id == endpoint_id)
    });
    if entries.len() != before {
        save_invite_bundle_cache(state, &entries);
    }
}

/// Forget every cached bundle for `endpoint_id`, whatever
/// fingerprint it was cached under (deposit retirement:
/// the retiring path may not know the fingerprint, and a
/// restart before recreation must not lazy-seed a
/// possibly rotated-out signed prekey back in).
pub fn forget_cached_invite_prekey_bundles_for_endpoint(state: &AppState, endpoint_id: &str) {
    let mut entries = load_invite_bundle_cache(state);
    let before = entries.len();
    entries.retain(|entry| entry.endpoint_id != endpoint_id);
    if entries.len() != before {
        save_invite_bundle_cache(state, &entries);
    }
}

/// Import path for `add_contact`: extract the `pk1` bundle
/// from a pasted/scanned invite and cache it when verified.
/// `Absent`/`Rejected` change nothing — the caller proceeds
/// with the stripped invite and the identity-record fetch
/// fallback exactly as before.
pub fn import_invite_prekey_bundle(
    state: &AppState,
    invite: &str,
    now_millis: u64,
) -> InvitePrekeyOutcome {
    let outcome = extract_invite_prekey_bundle(invite, now_millis);
    if let InvitePrekeyOutcome::Verified(verified) = &outcome {
        cache_invite_prekey_bundle(state, verified, now_millis);
    } else if let InvitePrekeyOutcome::Rejected(reason) = outcome {
        warn!("invite pk1 bundle rejected ({reason}); falling back to identity-record fetch");
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_gray(png_bytes: &[u8]) -> (u32, u32, Vec<u8>) {
        let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        let (width, height) = (info.width, info.height);
        (width, height, buf[..info.buffer_size()].to_vec())
    }

    #[test]
    fn qr_png_is_a_valid_grayscale_png_with_quiet_zone() {
        let png_bytes = invite_qr_png("aether://invite/test").unwrap();
        // PNG signature + IHDR: bit depth 8, color type 0 (grayscale).
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(png_bytes[24], 8);
        assert_eq!(png_bytes[25], 0);
        let (width, height, gray) = decode_gray(&png_bytes);
        assert_eq!(width, height);
        assert!(width >= 100, "QR PNG must be big enough to scan: {width}px");
        // Quiet zone: the top-left corner is white.
        assert_eq!(gray[0], 255);
        // And the code itself contains black modules.
        assert!(gray.contains(&0));
        assert!(gray.contains(&255));
    }

    #[test]
    fn qr_png_rejects_empty_and_oversize_text() {
        assert!(invite_qr_png("").is_none());
        // Far more than a version-40 QR code can hold.
        assert!(invite_qr_png(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn qr_png_is_deterministic() {
        assert_eq!(
            invite_qr_png("aether://invite/abc"),
            invite_qr_png("aether://invite/abc")
        );
        assert_ne!(
            invite_qr_png("aether://invite/abc"),
            invite_qr_png("aether://invite/def")
        );
    }

    // --- `;pk1=` signed-prekey segment (contact round 2) ---

    const PK1_NOW: u64 = 1_800_000_000_000;

    fn pk1_fixture() -> (String, PrekeyBundle) {
        use aether_crypto::Identity;
        use aether_messaging::prekeys::PrekeyStore;
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, PK1_NOW);
        let bundle = store.bundle(&owner, PK1_NOW, 0).unwrap();
        let addr = iroh::EndpointAddr::new("00".repeat(32).parse().unwrap())
            .with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let invite = KnownPeerCache::format_invite(&addr, Some(&owner.fingerprint()));
        (invite, bundle)
    }

    #[test]
    fn pk1_append_extract_round_trip_and_old_parser_ignores_segment() {
        let (invite, bundle) = pk1_fixture();
        assert_eq!(bundle.to_bytes().len(), SIGNED_ONLY_BUNDLE_BYTES);
        let with_pk1 = append_invite_prekey_bundle(&invite, &bundle, PK1_NOW).unwrap();
        assert!(with_pk1.len() <= MAX_INVITE_LEN_WITH_PK1);
        // Old parser (this build's `parse_invite_full`, which
        // knows nothing of `pk1`): unknown segment ignored,
        // address + fingerprint intact.
        let parsed_old = KnownPeerCache::parse_invite_full(&with_pk1).unwrap();
        assert_eq!(
            parsed_old.identity_fingerprint.as_deref(),
            Some(bundle.fingerprint().as_str())
        );
        assert_eq!(parsed_old.addr.id.to_string(), "00".repeat(32));
        // New extraction verifies signature + fingerprint binding.
        match extract_invite_prekey_bundle(&with_pk1, PK1_NOW) {
            InvitePrekeyOutcome::Verified(verified) => {
                assert_eq!(verified.bundle, bundle);
                assert_eq!(verified.fingerprint, bundle.fingerprint());
                assert_eq!(verified.endpoint_id, "00".repeat(32));
            }
            other => panic!("expected Verified, got {other:?}"),
        }
        // QR form is the stripped invite, byte-identical to
        // the pre-pk1 invite; the pk1 form cannot be a QR.
        assert_eq!(strip_invite_prekey_bundle(&with_pk1), invite);
        assert!(invite_qr_png(&strip_invite_prekey_bundle(&with_pk1)).is_some());
        assert!(invite_qr_png(&with_pk1).is_none());
        // Re-appending replaces, never stacks.
        let reappended = append_invite_prekey_bundle(&with_pk1, &bundle, PK1_NOW).unwrap();
        assert_eq!(reappended, with_pk1);
    }

    #[test]
    fn pk1_absent_on_old_invites() {
        let (invite, _) = pk1_fixture();
        assert!(matches!(
            extract_invite_prekey_bundle(&invite, PK1_NOW),
            InvitePrekeyOutcome::Absent
        ));
        assert_eq!(strip_invite_prekey_bundle(&invite), invite);
    }

    #[test]
    fn pk1_tampered_or_mismatched_is_rejected_invite_still_parses() {
        let (invite, bundle) = pk1_fixture();
        let with_pk1 = append_invite_prekey_bundle(&invite, &bundle, PK1_NOW).unwrap();
        // Flip one base64url char inside the segment: the
        // bundle bytes change, signature verification fails,
        // but the stripped invite still parses (fallback).
        let mut tampered = with_pk1.clone();
        let pos = tampered.find(PK1_SEGMENT_PREFIX).unwrap() + PK1_SEGMENT_PREFIX.len() + 100;
        let original = tampered.as_bytes()[pos];
        tampered.replace_range(pos..=pos, if original == b'A' { "B" } else { "A" });
        assert!(matches!(
            extract_invite_prekey_bundle(&tampered, PK1_NOW),
            InvitePrekeyOutcome::Rejected(_)
        ));
        assert!(KnownPeerCache::parse_invite_full(&strip_invite_prekey_bundle(&tampered)).is_ok());
        // A valid bundle bound to a different fingerprint
        // than the invite's `?fp=` is rejected, and append
        // refuses to mint such an invite in the first place.
        let (_, other_bundle) = pk1_fixture();
        assert!(append_invite_prekey_bundle(&invite, &other_bundle, PK1_NOW).is_none());
        let foreign = format!(
            "{invite}{PK1_SEGMENT_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(other_bundle.to_bytes())
        );
        assert!(matches!(
            extract_invite_prekey_bundle(&foreign, PK1_NOW),
            InvitePrekeyOutcome::Rejected(_)
        ));
        // Malformed segments: wrong length, non-base64url,
        // and oversized values are rejected without decoding
        // unbounded input; the invite fallback still parses.
        for bad in [
            format!("{invite};pk1=short"),
            format!("{invite};pk1={}", "!".repeat(PK1_SEGMENT_VALUE_LEN)),
            format!("{invite};pk1={}", "A".repeat(PK1_SEGMENT_VALUE_LEN + 1)),
        ] {
            assert!(matches!(
                extract_invite_prekey_bundle(&bad, PK1_NOW),
                InvitePrekeyOutcome::Rejected(_)
            ));
            assert!(KnownPeerCache::parse_invite_full(&strip_invite_prekey_bundle(&bad)).is_ok());
        }
        // Expired signed prekey: rejected at extract time so
        // first contact falls back to a fresh identity record.
        let expired_at = bundle.signed_prekey.expires_at_millis;
        assert!(matches!(
            extract_invite_prekey_bundle(&with_pk1, expired_at),
            InvitePrekeyOutcome::Rejected(_)
        ));
    }

    #[test]
    fn pk1_cache_upsert_bound_and_reverification() {
        let (invite, bundle) = pk1_fixture();
        let with_pk1 = append_invite_prekey_bundle(&invite, &bundle, PK1_NOW).unwrap();
        let InvitePrekeyOutcome::Verified(verified) =
            extract_invite_prekey_bundle(&with_pk1, PK1_NOW)
        else {
            panic!("fixture bundle must verify");
        };
        let entry = CachedInviteBundle {
            endpoint_id: verified.endpoint_id.clone(),
            fingerprint: verified.fingerprint.clone(),
            bundle_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(verified.bundle.to_bytes()),
            cached_at_millis: PK1_NOW,
        };
        // Re-verification binds fingerprint + endpoint and
        // honours signed-prekey expiry.
        assert_eq!(
            verified_cached_invite_bundle(
                &entry,
                &verified.fingerprint,
                &verified.endpoint_id,
                PK1_NOW
            ),
            Some(bundle.clone())
        );
        assert!(
            verified_cached_invite_bundle(&entry, &verified.fingerprint, &"11".repeat(32), PK1_NOW)
                .is_none()
        );
        assert!(
            verified_cached_invite_bundle(
                &entry,
                &verified.fingerprint,
                &verified.endpoint_id,
                bundle.signed_prekey.expires_at_millis
            )
            .is_none()
        );
        // Upsert replaces per fingerprint and stays bounded.
        let mut entries = Vec::new();
        for index in 0..(MAX_CACHED_INVITE_BUNDLES + 5) {
            upsert_cached_invite_bundle(
                &mut entries,
                CachedInviteBundle {
                    endpoint_id: format!("endpoint-{index}"),
                    fingerprint: format!("{index:064x}"),
                    bundle_b64: entry.bundle_b64.clone(),
                    cached_at_millis: PK1_NOW + u64::try_from(index).unwrap_or(u64::MAX),
                },
            );
        }
        assert_eq!(entries.len(), MAX_CACHED_INVITE_BUNDLES);
        assert!(
            entries
                .iter()
                .all(|cached| cached.endpoint_id != "endpoint-0")
        );
        let before = entries.len();
        let duplicate = entries[0].clone();
        upsert_cached_invite_bundle(&mut entries, duplicate);
        assert_eq!(entries.len(), before);
    }
}
