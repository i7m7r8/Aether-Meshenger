//! Ratchet-encrypted media frames.
//!
//! Live media (audio / video / screen share) travels over the same
//! QUIC transport as messages, which is TLS-encrypted in transit —
//! but that is transport security only: a relay, a compromised
//! endpoint log, or a recorded stream would still see raw media.
//! Every media frame is therefore end-to-end encrypted here, under
//! a media sub-key derived from the conversation's ratchet root (or
//! the group key for group calls), before it is handed to the
//! transport.
//!
//! # Key derivation
//!
//! ```text
//! media_key = HKDF-SHA256(
//!     ikm  = ratchet root key (1:1) or group key (group call),
//!     salt = conversation_id bytes,
//!     info = b"aether media subkey v1" || conversation_id bytes)
//! ```
//!
//! The salt and the info both bind the sub-key to one conversation,
//! so two conversations sharing a root (they do not, but even if
//! they did) derive different media keys, and a media key reveals
//! nothing about the root. Rotating the group key (member add /
//! remove) rekeys media as well: derive again from the new key.
//!
//! # Frame authentication and replay protection
//!
//! Each frame is AEAD-encrypted (ChaCha20-Poly1305) with
//!
//! ```text
//! AAD = b"aether media frame v1" || conversation_id
//!       || kind byte || seq (u64 BE) || timestamp_millis (u64 BE)
//! ```
//!
//! so a frame cannot be moved to another conversation, another
//! kind, or another position in the stream without failing
//! authentication. `MediaReceiver` additionally enforces sequence
//! discipline on the receiving side: a frame whose `seq` was
//! already seen is a replay and is rejected, and a frame more than
//! `REPLAY_WINDOW` (128) sequence numbers behind the highest seen
//! is too old to be a legitimate out-of-order arrival and is
//! rejected. Out-of-order frames inside the window (jitter /
//! retransmission) are accepted. A frame that fails AEAD
//! authentication is never marked as seen, so a tampered copy does
//! not burn the sequence number of the genuine frame.
//!
//! # Wire form
//!
//! A `MediaFrame` serialises to JSON (`MediaFrame::to_bytes` /
//! `from_bytes`); the `payload` field is the AEAD output
//! (`nonce || ciphertext || tag`). `transfer.rs` wraps one frame
//! per 64 KiB chunk for media transfers.

use std::collections::HashSet;

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{MessagingError, Result};

/// AAD prefix for media frames.
const MEDIA_AAD_PREFIX: &[u8] = b"aether media frame v1";

/// Info prefix for the media sub-key derivation.
const MEDIA_KEY_INFO_PREFIX: &[u8] = b"aether media subkey v1";

/// How far behind the highest seen sequence number a frame may
/// arrive late and still be accepted. Frames older than this are
/// rejected as too old; frames already seen are rejected as replays.
pub const REPLAY_WINDOW: u64 = 128;

/// Kind of media carried by a frame.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// Opus audio.
    Audio,
    /// Video (VP8).
    Video,
    /// Screen share.
    Screen,
}

impl MediaKind {
    /// One byte identifying the kind, bound into the frame AAD.
    #[must_use]
    pub fn aad_byte(self) -> u8 {
        match self {
            MediaKind::Audio => 1,
            MediaKind::Video => 2,
            MediaKind::Screen => 3,
        }
    }
}

/// One encrypted media frame.
///
/// `payload` is the AEAD ciphertext of the raw frame bytes
/// (Opus audio, VP8 video, or screen-share data); it is never
/// plaintext media. The remaining fields travel in the clear as
/// the frame header and are authenticated via the AAD.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaFrame {
    /// Kind of media.
    pub kind: MediaKind,
    /// Monotonic per-conversation frame sequence number.
    pub seq: u64,
    /// Unix millis the frame was captured.
    pub timestamp_millis: u64,
    /// Conversation (or group call) this frame belongs to.
    pub conversation_id: Uuid,
    /// AEAD ciphertext (`nonce || ciphertext || tag`).
    pub payload: Vec<u8>,
}

impl MediaFrame {
    /// Serialise the frame for the wire / a transfer chunk.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Parse a frame produced by [`MediaFrame::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes are not a valid frame.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Build the AAD for a media frame: the fixed prefix, then the
/// conversation id, the kind byte, the sequence number and the
/// timestamp, all big-endian.
#[must_use]
pub fn media_frame_aad(
    conversation_id: Uuid,
    kind: MediaKind,
    seq: u64,
    timestamp_millis: u64,
) -> Vec<u8> {
    let mut aad = MEDIA_AAD_PREFIX.to_vec();
    aad.extend_from_slice(conversation_id.as_bytes());
    aad.push(kind.aad_byte());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(&timestamp_millis.to_be_bytes());
    aad
}

/// Derive the media sub-key for a conversation from a ratchet
/// root key (1:1) — HKDF-SHA-256, salted and labelled with the
/// conversation id (see the module docs). Different conversations
/// derive different media keys from the same root.
#[must_use]
pub fn derive_media_key(root_key: &[u8; 32], conversation_id: Uuid) -> Zeroizing<[u8; 32]> {
    let mut info = MEDIA_KEY_INFO_PREFIX.to_vec();
    info.extend_from_slice(conversation_id.as_bytes());
    derive_key(root_key, conversation_id.as_bytes(), &info)
}

/// Derive the media sub-key for a group call from the group's
/// shared key. This is the same derivation as
/// [`derive_media_key`] with the group key as the root, so a
/// group-key rotation rekeys media as well.
#[must_use]
pub fn derive_group_media_key(group_key: &[u8; 32], conversation_id: Uuid) -> Zeroizing<[u8; 32]> {
    derive_media_key(group_key, conversation_id)
}

/// Encrypt one raw media frame under `media_key`.
///
/// # Errors
///
/// Returns an error if encryption fails.
pub fn encrypt_media_frame(
    media_key: &[u8; 32],
    conversation_id: Uuid,
    kind: MediaKind,
    seq: u64,
    timestamp_millis: u64,
    plaintext: &[u8],
) -> Result<MediaFrame> {
    let aad = media_frame_aad(conversation_id, kind, seq, timestamp_millis);
    let padded = aether_crypto::padding::pad(plaintext).map_err(MessagingError::Crypto)?;
    let payload = encrypt(media_key, &padded, &aad).map_err(MessagingError::Crypto)?;
    Ok(MediaFrame {
        kind,
        seq,
        timestamp_millis,
        conversation_id,
        payload,
    })
}

/// Receiving-side sequence state for one media stream.
///
/// Tracks the highest sequence number seen and every sequence
/// number seen within the replay window behind it, so replays
/// and frames that arrive far too late are rejected while
/// in-window out-of-order arrivals are accepted.
#[derive(Clone, Debug, Default)]
pub struct MediaReceiver {
    highest_seq: Option<u64>,
    seen: HashSet<u64>,
}

impl MediaReceiver {
    /// A fresh receiver: no frames seen yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Highest sequence number accepted so far, if any.
    #[must_use]
    pub fn highest_seq(&self) -> Option<u64> {
        self.highest_seq
    }

    /// Check `seq` against the replay window and, if it is
    /// acceptable, record it. Returns an error for a replay or a
    /// frame more than `REPLAY_WINDOW` behind the highest seen.
    ///
    /// # Errors
    ///
    /// Returns an error when the sequence number is a replay or
    /// too old.
    pub fn accept_seq(&mut self, seq: u64) -> Result<()> {
        let Some(highest) = self.highest_seq else {
            self.highest_seq = Some(seq);
            self.seen.insert(seq);
            return Ok(());
        };
        if seq > highest {
            // A forward jump: accept, advance the window, and drop
            // sequence numbers that have fallen out of it.
            self.highest_seq = Some(seq);
            self.seen
                .retain(|seen| highest.saturating_sub(*seen) < REPLAY_WINDOW);
            self.seen.insert(seq);
            return Ok(());
        }
        if self.seen.contains(&seq) {
            return Err(MessagingError::Invalid(format!(
                "replayed media frame seq {seq}"
            )));
        }
        if highest.saturating_sub(seq) >= REPLAY_WINDOW {
            return Err(MessagingError::Invalid(format!(
                "media frame seq {seq} is more than {REPLAY_WINDOW} behind highest {highest}"
            )));
        }
        self.seen.insert(seq);
        Ok(())
    }
}

/// Decrypt a media frame under `media_key`, enforcing replay
/// protection through `receiver`.
///
/// The sequence number is checked first, but it is only marked
/// as seen once AEAD authentication succeeds, so a tampered
/// frame does not burn the genuine frame's sequence number.
///
/// # Errors
///
/// Returns an error if the frame is a replay or too old, or if
/// AEAD authentication fails (wrong key, wrong conversation,
/// tampered header or payload).
pub fn decrypt_media_frame(
    media_key: &[u8; 32],
    frame: &MediaFrame,
    receiver: &mut MediaReceiver,
) -> Result<Vec<u8>> {
    // Cheap replay check before the AEAD work, but do not mark
    // the sequence as seen until authentication succeeds: do the
    // check on a clone, then commit it after decryption.
    let mut probe = receiver.clone();
    probe.accept_seq(frame.seq)?;
    let aad = media_frame_aad(
        frame.conversation_id,
        frame.kind,
        frame.seq,
        frame.timestamp_millis,
    );
    let padded = decrypt(media_key, &frame.payload, &aad).map_err(MessagingError::Crypto)?;
    let plaintext = aether_crypto::padding::unpad(&padded).map_err(MessagingError::Crypto)?;
    receiver.accept_seq(frame.seq)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::GroupSession;

    fn root_key() -> [u8; 32] {
        [11u8; 32]
    }

    #[test]
    fn media_round_trip() {
        let conv = Uuid::now_v7();
        let key = derive_media_key(&root_key(), conv);
        let frame =
            encrypt_media_frame(&key, conv, MediaKind::Video, 7, 1_700_000_000, b"vp8 bytes")
                .unwrap();
        // The payload on the wire is ciphertext, never the plaintext.
        assert_ne!(frame.payload, b"vp8 bytes".to_vec());
        assert!(!frame.payload.windows(9).any(|w| w == b"vp8 bytes"));
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            decrypt_media_frame(&key, &frame, &mut receiver).unwrap(),
            b"vp8 bytes"
        );
        assert_eq!(receiver.highest_seq(), Some(7));
    }

    #[test]
    fn media_frame_serialisation_round_trip() {
        let conv = Uuid::now_v7();
        let key = derive_media_key(&root_key(), conv);
        let frame = encrypt_media_frame(&key, conv, MediaKind::Audio, 0, 100, b"opus").unwrap();
        let back = MediaFrame::from_bytes(&frame.to_bytes().unwrap()).unwrap();
        assert_eq!(back, frame);
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            decrypt_media_frame(&key, &back, &mut receiver).unwrap(),
            b"opus"
        );
    }

    #[test]
    fn tampered_frame_fails_and_does_not_burn_seq() {
        let conv = Uuid::now_v7();
        let key = derive_media_key(&root_key(), conv);
        let mut frame =
            encrypt_media_frame(&key, conv, MediaKind::Video, 3, 100, b"frame data").unwrap();
        // Tamper with the payload.
        let last = frame.payload.len() - 1;
        frame.payload[last] ^= 1;
        let mut receiver = MediaReceiver::new();
        assert!(decrypt_media_frame(&key, &frame, &mut receiver).is_err());
        // The genuine frame still decrypts: the tampered copy did
        // not consume seq 3.
        let genuine =
            encrypt_media_frame(&key, conv, MediaKind::Video, 3, 100, b"frame data").unwrap();
        assert_eq!(
            decrypt_media_frame(&key, &genuine, &mut receiver).unwrap(),
            b"frame data"
        );
        // Tampering with the header (kind) also fails: AAD binds it.
        let mut frame = encrypt_media_frame(&key, conv, MediaKind::Video, 4, 100, b"more").unwrap();
        frame.kind = MediaKind::Audio;
        assert!(decrypt_media_frame(&key, &frame, &mut receiver).is_err());
        // A wrong key fails as well.
        let other_key = derive_media_key(&[12u8; 32], conv);
        let frame = encrypt_media_frame(&key, conv, MediaKind::Video, 5, 100, b"more").unwrap();
        assert!(decrypt_media_frame(&other_key, &frame, &mut receiver).is_err());
    }

    #[test]
    fn replayed_seq_rejected_and_out_of_order_within_window_accepted() {
        let conv = Uuid::now_v7();
        let key = derive_media_key(&root_key(), conv);
        let mut receiver = MediaReceiver::new();
        let decrypt = |seq: u64, receiver: &mut MediaReceiver| {
            let frame = encrypt_media_frame(&key, conv, MediaKind::Audio, seq, 100, b"x").unwrap();
            decrypt_media_frame(&key, &frame, receiver)
        };
        assert!(decrypt(10, &mut receiver).is_ok());
        assert!(decrypt(12, &mut receiver).is_ok());
        // Seq 11 arrives late but inside the window: accepted.
        assert!(decrypt(11, &mut receiver).is_ok());
        // Replays are rejected.
        assert!(decrypt(10, &mut receiver).is_err());
        assert!(decrypt(11, &mut receiver).is_err());
        assert!(decrypt(12, &mut receiver).is_err());
        // A frame more than the window behind the highest is too old.
        let mut receiver = MediaReceiver::new();
        assert!(decrypt(200, &mut receiver).is_ok());
        assert!(decrypt(200 - REPLAY_WINDOW, &mut receiver).is_err());
        assert!(decrypt(200 - REPLAY_WINDOW + 1, &mut receiver).is_ok());
    }

    #[test]
    fn different_conversations_have_different_media_keys() {
        let root = root_key();
        let conv_a = Uuid::now_v7();
        let conv_b = Uuid::now_v7();
        let key_a = derive_media_key(&root, conv_a);
        let key_b = derive_media_key(&root, conv_b);
        assert_ne!(key_a, key_b);
        // A frame encrypted for A does not decrypt under B's key,
        // even with the same root.
        let frame =
            encrypt_media_frame(&key_a, conv_a, MediaKind::Video, 1, 100, b"secret").unwrap();
        let mut receiver = MediaReceiver::new();
        assert!(decrypt_media_frame(&key_b, &frame, &mut receiver).is_err());
        // Same conversation, different root: also a different key.
        assert_ne!(derive_media_key(&[99u8; 32], conv_a), key_a);
    }

    #[test]
    fn group_media_key_works_and_rekey_changes_it() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let conv = group.group_id;
        let key = derive_group_media_key(&group.group_key, conv);
        let frame = encrypt_media_frame(&key, conv, MediaKind::Screen, 1, 100, b"screen").unwrap();
        let mut receiver = MediaReceiver::new();
        assert_eq!(
            decrypt_media_frame(&key, &frame, &mut receiver).unwrap(),
            b"screen"
        );
        // Rotating the group key rekeys media: the old media key
        // cannot decrypt frames encrypted under the new one.
        group.rotate_key();
        let new_key = derive_group_media_key(&group.group_key, conv);
        assert_ne!(new_key, key);
        let frame =
            encrypt_media_frame(&new_key, conv, MediaKind::Screen, 2, 100, b"after").unwrap();
        let mut receiver = MediaReceiver::new();
        assert!(decrypt_media_frame(&key, &frame, &mut receiver).is_err());
        assert_eq!(
            decrypt_media_frame(&new_key, &frame, &mut receiver).unwrap(),
            b"after"
        );
    }
}
