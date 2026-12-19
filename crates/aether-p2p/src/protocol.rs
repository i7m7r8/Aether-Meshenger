//! The aether wire protocol over iroh.
//!
//! One ALPN, one frame format:
//! ```text
//! frame = length_u32_be (payload length, max 16 MiB) || payload
//! payload = JSON envelope (see aether-messaging) or raw media bytes,
//!           already end-to-end encrypted by the crypto layer
//! ```
//! The transport itself is also QUIC/TLS encrypted (iroh), so payloads
//! are encrypted twice in v1 — transport encryption plus the
//! application-level Double Ratchet. That is intentional: a relay that
//! forwards QUIC packets cannot read application payloads even if the
//! transport layer were compromised.
//!
//! Handshake frames (see [`HandshakeFrame`]) carry the hybrid KEM +
//! Noise IK session handshake (`aether-crypto` `noise.rs`) over the
//! same transport. They are distinguished from ratchet-encrypted
//! message frames by a magic prefix, so the messaging layer can route
//! them to the handshake state machine instead of the ratchet.

use iroh::{
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::mpsc;

use crate::{P2pError, Result, MAX_FRAME_BYTES};

/// ALPN identifying the aether protocol.
pub const ALPN: &[u8] = b"aether/1";

/// Magic prefix of every handshake frame payload (see
/// [`HandshakeFrame`]). A ratchet-encrypted message frame starts with
/// a random AEAD nonce, so it does not carry this prefix.
pub const HANDSHAKE_FRAME_MAGIC: &[u8; 6] = b"YZHSv1";

/// A session-handshake frame: one Noise/KEM handshake message carried
/// over iroh, instead of a ratchet-encrypted application message.
///
/// Wire layout: `HANDSHAKE_FRAME_MAGIC (6 bytes) || kind (1 byte:
/// 1 = initiate, 2 = respond) || handshake message bytes` (see
/// `aether-crypto` `noise::SessionHandshakeMessage1` /
/// `SessionHandshakeMessage2`). The handshake bytes themselves are
/// authenticated (Noise AEAD plus hybrid signatures); this frame only
/// routes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeFrame {
    /// First handshake message, sent by the initiator.
    Initiate(Vec<u8>),
    /// Second handshake message, sent by the responder.
    Respond(Vec<u8>),
}

impl HandshakeFrame {
    /// Whether `bytes` look like a handshake frame (magic prefix).
    /// Used by the messaging layer to route a frame to the handshake
    /// state machine instead of the ratchet.
    #[must_use]
    pub fn is_handshake_frame(bytes: &[u8]) -> bool {
        bytes.len() >= HANDSHAKE_FRAME_MAGIC.len()
            && &bytes[..HANDSHAKE_FRAME_MAGIC.len()] == HANDSHAKE_FRAME_MAGIC
    }

    /// The handshake message bytes carried by this frame.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        match self {
            Self::Initiate(payload) | Self::Respond(payload) => payload,
        }
    }

    /// Serialise as `magic || kind || payload`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = HANDSHAKE_FRAME_MAGIC.to_vec();
        match self {
            Self::Initiate(payload) => {
                out.push(1);
                out.extend_from_slice(payload);
            }
            Self::Respond(payload) => {
                out.push(2);
                out.extend_from_slice(payload);
            }
        }
        out
    }

    /// Parse from [`HandshakeFrame::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes lack the magic prefix, have an
    /// unknown kind, or carry no payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if !Self::is_handshake_frame(bytes) {
            return Err(P2pError::Frame(
                "not a handshake frame: missing YZHSv1 magic".into(),
            ));
        }
        if bytes.len() < HANDSHAKE_FRAME_MAGIC.len() + 2 {
            return Err(P2pError::Frame(
                "handshake frame too short for kind + payload".into(),
            ));
        }
        let kind = bytes[HANDSHAKE_FRAME_MAGIC.len()];
        let payload = bytes[HANDSHAKE_FRAME_MAGIC.len() + 1..].to_vec();
        match kind {
            1 => Ok(Self::Initiate(payload)),
            2 => Ok(Self::Respond(payload)),
            other => Err(P2pError::Frame(format!(
                "unknown handshake frame kind {other}"
            ))),
        }
    }
}

/// An incoming frame received from a peer.
#[derive(Clone, Debug)]
pub struct IncomingFrame {
    /// The peer that sent the frame.
    pub peer: iroh::EndpointId,
    /// Raw frame payload.
    pub payload: Vec<u8>,
}

/// Protocol handler installed in the iroh `Router`. It accepts
/// bidirectional streams, reads length-prefixed frames and forwards
/// them to the application over an mpsc channel.
#[derive(Debug, Clone)]
pub struct AetherProtocol {
    sender: mpsc::Sender<IncomingFrame>,
}

impl AetherProtocol {
    /// Create a handler and the receiving end of its frame channel.
    #[must_use]
    pub fn new(buffer: usize) -> (Self, mpsc::Receiver<IncomingFrame>) {
        let (sender, receiver) = mpsc::channel(buffer);
        (Self { sender }, receiver)
    }

    /// Deliver a frame into the same channel the transport uses, as
    /// if it had arrived over iroh. This is the in-memory delivery
    /// path for environments where UDP is blocked (the handshake
    /// bytes themselves are still the real Noise/KEM handshake; only
    /// the transport hop is local). Returns `false` when the
    /// application has dropped the receiver.
    pub async fn inject_frame(&self, frame: IncomingFrame) -> bool {
        self.sender.send(frame).await.is_ok()
    }
}

impl ProtocolHandler for AetherProtocol {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let peer = connection.remote_id();
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(|e| AcceptError::from_err(e))?;
        loop {
            let Ok(Some(frame)) = read_frame(&mut recv).await else {
                break; // peer closed the stream or errored
            };
            if self
                .sender
                .send(IncomingFrame {
                    peer,
                    payload: frame,
                })
                .await
                .is_err()
            {
                break; // application dropped the receiver
            }
        }
        let _ = send.finish();
        let _ = connection.closed().await;
        Ok(())
    }
}

/// Read one length-prefixed frame from a stream.
/// Returns `Ok(None)` on clean EOF before any frame bytes.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(P2pError::Frame(e.to_string())),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {len} bytes (max {MAX_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0u8; len];
    tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut payload)
        .await
        .map_err(|e| P2pError::Frame(e.to_string()))?;
    Ok(Some(payload))
}

/// Write one length-prefixed frame to a stream.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn write_frame(send: &mut iroh::endpoint::SendStream, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {} bytes (max {MAX_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| P2pError::Frame("frame too large".into()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| P2pError::Transport(e.to_string()))?;
    send.write_all(payload)
        .await
        .map_err(|e| P2pError::Transport(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_frame_round_trips_both_kinds() {
        let initiate = HandshakeFrame::Initiate(vec![1, 2, 3]);
        let respond = HandshakeFrame::Respond(vec![9, 8, 7, 6]);
        assert_eq!(
            HandshakeFrame::from_bytes(&initiate.to_bytes()).unwrap(),
            initiate
        );
        assert_eq!(
            HandshakeFrame::from_bytes(&respond.to_bytes()).unwrap(),
            respond
        );
        assert_eq!(initiate.payload(), &[1, 2, 3]);
        assert_eq!(respond.payload(), &[9, 8, 7, 6]);
        assert!(HandshakeFrame::is_handshake_frame(&initiate.to_bytes()));
        assert!(HandshakeFrame::is_handshake_frame(&respond.to_bytes()));
        // Ordinary payloads are not handshake frames.
        assert!(!HandshakeFrame::is_handshake_frame(b"hello frame"));
        assert!(!HandshakeFrame::is_handshake_frame(&[]));
        assert!(!HandshakeFrame::is_handshake_frame(b"YZHSv"));
    }

    #[test]
    fn handshake_frame_rejects_bad_bytes() {
        assert!(HandshakeFrame::from_bytes(b"hello frame").is_err());
        assert!(HandshakeFrame::from_bytes(&[]).is_err());
        // Magic only, no kind or payload.
        assert!(HandshakeFrame::from_bytes(HANDSHAKE_FRAME_MAGIC).is_err());
        let mut bad_kind = HANDSHAKE_FRAME_MAGIC.to_vec();
        bad_kind.push(7);
        bad_kind.push(0);
        assert!(HandshakeFrame::from_bytes(&bad_kind).is_err());
        // Magic + kind, but no payload.
        let mut no_payload = HANDSHAKE_FRAME_MAGIC.to_vec();
        no_payload.push(1);
        assert!(HandshakeFrame::from_bytes(&no_payload).is_err());
    }

    #[tokio::test]
    async fn protocol_inject_frame_delivers_to_receiver() {
        let (handler, mut receiver) = AetherProtocol::new(8);
        let peer = iroh::EndpointId::from_bytes(&[3u8; 32]).unwrap();
        assert!(
            handler
                .inject_frame(IncomingFrame {
                    peer,
                    payload: HandshakeFrame::Initiate(vec![1, 2, 3]).to_bytes(),
                })
                .await
        );
        let frame = receiver.recv().await.expect("injected frame arrives");
        assert_eq!(frame.peer, peer);
        assert_eq!(
            HandshakeFrame::from_bytes(&frame.payload).unwrap(),
            HandshakeFrame::Initiate(vec![1, 2, 3])
        );
    }
}
