//! GMS-based push: `WebPush` over Google Play services, with no
//! Firebase project, no Firebase SDK, and no manual setup.
//!
//! # How it works
//!
//! This is the mechanism the official Mastodon Android app uses
//! for push without shipping the Firebase SDK:
//!
//! 1. The device generates a VAPID (RFC 8292) P-256 keypair and a
//!    `WebPush` subscription keypair + auth secret (RFC 8291),
//!    entirely on-device. Nothing is configured by the user and
//!    no Google account / Firebase project exists.
//! 2. The Java glue (`GmsPushConnector`) sends the raw
//!    `com.google.android.c2dm.intent.REGISTER` intent to
//!    `com.google.android.gms` with `sender` = the VAPID public
//!    key (base64url) and `subtype` = `wp:<uuid>`. Play services
//!    answers with a `REGISTRATION` broadcast carrying a
//!    registration token. The `WebPush` endpoint is then
//!    `https://fcm.googleapis.com/fcm/send/<token>`.
//! 3. A peer wakes this device with a regular RFC 8030 `WebPush`
//!    POST to that endpoint: VAPID `Authorization` header signed
//!    with the VAPID private key, payload encrypted with
//!    RFC 8291 `aes128gcm` to the subscription keys. The payload
//!    is the same opaque [`WakePing`](crate::WakePing) as every
//!    other push path — sender endpoint id only, never content.
//! 4. Play services delivers to the manifest
//!    `GmsPushReceiver` (`c2dm.intent.RECEIVE`, `rawData` extra =
//!    the encrypted body) even when the app process is dead —
//!    that is the whole point: unlike an in-app subscription, a
//!    GMS push wakes a killed app, exactly like FCM.
//!
//! # The credential story, honestly
//!
//! The VAPID private key + subscription keys are what authorise
//! a wake POST to this device. They are therefore **never**
//! published in the DHT record or an invite (anyone could then
//! wake/spam this device and burn its GMS quota): the GMS
//! endpoint encoding ([`PushEndpoint::Gms`](crate::PushEndpoint::Gms))
//! refuses the public carriers and only travels inside the
//! encrypted P2P session to accepted contacts, and into the
//! local encrypted contact record. Blast radius of a leaked key
//! is wake-spam to this one device; rotating is one
//! re-registration with fresh keys. A not-yet-accepted contact
//! requester cannot GMS-wake this device (they do not hold the
//! keys yet) — that bootstrap still rides the DHT mailbox poll
//! and, when present, a `UnifiedPush` / embedded endpoint.
//!
//! Google learns that this app instance received a push and
//! when (the same metadata FCM always sees); the payload is
//! encrypted to keys Google does not hold, and the wake ping
//! inside carries only a public endpoint id.

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::{PublicKey, SecretKey};
use rand::{TryRng, rngs::SysRng};
use sha2::Sha256;

use crate::{PushError, WAKE_PING_TTL_SECS, WAKE_PING_URGENCY};

/// Origin of the FCM `WebPush` endpoint; also the VAPID `aud`.
pub const GMS_PUSH_ORIGIN: &str = "https://fcm.googleapis.com";
/// Endpoint prefix: the full endpoint is this plus the GMS
/// registration token.
pub const GMS_ENDPOINT_PREFIX: &str = "https://fcm.googleapis.com/fcm/send/";
/// `sub` claim for the VAPID JWT. RFC 8292 wants a contact URI;
/// aether has no push operator mailbox, so a stable placeholder
/// is used (FCM validates the shape, not deliverability).
pub const GMS_VAPID_SUBJECT: &str = "mailto:aether-push@localhost";
/// VAPID JWT lifetime: 12 h (RFC 8292 caps `exp` at 24 h).
pub const GMS_VAPID_EXP_SECS: u64 = 12 * 60 * 60;
/// RFC 8291 record size sent in the `aes128gcm` header. One
/// record always: a wake ping is < 100 bytes.
const RECORD_SIZE: u32 = 4096;

fn random_bytes<const N: usize>() -> Result<[u8; N], PushError> {
    let mut bytes = [0u8; N];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| PushError::InvalidCredential(format!("system RNG failed: {e}")))?;
    Ok(bytes)
}

fn random_secret_key() -> Result<SecretKey, PushError> {
    // Rejection-sample a valid P-256 scalar (invalid with
    // probability ~2^-32, so this loop effectively never repeats).
    loop {
        let bytes = random_bytes::<32>()?;
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
}

fn secret_from_b64url(value: &str, what: &str) -> Result<SecretKey, PushError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|e| PushError::InvalidCredential(format!("{what} is not base64url: {e}")))?;
    SecretKey::from_slice(&bytes)
        .map_err(|e| PushError::InvalidCredential(format!("{what} is not a P-256 scalar: {e}")))
}

fn public_b64url(key: &SecretKey) -> String {
    URL_SAFE_NO_PAD.encode(key.public_key().to_sec1_bytes())
}

/// This device's GMS `WebPush` keys, generated on first use and
/// persisted in the encrypted push state. The VAPID public key
/// is what the Java glue hands to Play services as the
/// registration `sender`; everything else stays secret except
/// the copy shared with accepted contacts over the encrypted
/// session (see module docs).
#[derive(Clone)]
pub struct GmsKeys {
    /// VAPID private key (base64url scalar).
    pub vapid_private: aether_crypto::SecretString,
    /// Subscription (user-agent) private key (base64url scalar).
    pub subscription_private: aether_crypto::SecretString,
    /// Subscription auth secret, 16 bytes base64url.
    pub auth_secret: aether_crypto::SecretString,
}

impl std::fmt::Debug for GmsKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmsKeys").finish_non_exhaustive()
    }
}

impl GmsKeys {
    /// Generate fresh keys. Called once, automatically — there
    /// is no user step and nothing to configure.
    ///
    /// # Errors
    ///
    /// Returns an error only if the system RNG fails.
    pub fn generate() -> Result<Self, PushError> {
        let vapid = random_secret_key()?;
        let subscription = random_secret_key()?;
        let auth = random_bytes::<16>()?;
        Ok(Self {
            vapid_private: URL_SAFE_NO_PAD.encode(vapid.to_bytes()).into(),
            subscription_private: URL_SAFE_NO_PAD.encode(subscription.to_bytes()).into(),
            auth_secret: URL_SAFE_NO_PAD.encode(auth).into(),
        })
    }

    /// VAPID public key (base64url, 65-byte uncompressed point):
    /// the `sender` extra of the GMS REGISTER intent.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored private key is corrupt.
    pub fn vapid_public_b64url(&self) -> Result<String, PushError> {
        Ok(public_b64url(&secret_from_b64url(
            &self.vapid_private,
            "VAPID private key",
        )?))
    }

    /// Subscription public key (`p256dh`, base64url).
    ///
    /// # Errors
    ///
    /// Returns an error when the stored private key is corrupt.
    pub fn subscription_public_b64url(&self) -> Result<String, PushError> {
        Ok(public_b64url(&secret_from_b64url(
            &self.subscription_private,
            "subscription private key",
        )?))
    }

    /// Decrypt an RFC 8291 `aes128gcm` body delivered by Play
    /// services in the `rawData` extra. Returns the plaintext
    /// (a wake ping), or `None` for anything that does not
    /// decrypt under our subscription keys — spam, a stale
    /// subscription, or garbage is ignored, never acted on.
    #[must_use]
    pub fn decrypt(&self, body: &[u8]) -> Option<Vec<u8>> {
        decrypt_webpush(
            &secret_from_b64url(&self.subscription_private, "subscription private key").ok()?,
            &URL_SAFE_NO_PAD.decode(&*self.auth_secret).ok()?,
            body,
        )
    }
}

/// Everything a peer needs to GMS-wake this device. Shared only
/// over the encrypted session with accepted contacts; see the
/// module docs for why it must never be published publicly.
#[derive(Clone)]
pub struct GmsWakeKeys {
    /// GMS registration token (endpoint suffix).
    pub token: aether_crypto::SecretString,
    /// VAPID private key (base64url scalar).
    pub vapid_private: aether_crypto::SecretString,
    /// Subscription public key `p256dh` (base64url point).
    pub subscription_public: String,
    /// Subscription auth secret (base64url, 16 bytes).
    pub auth_secret: aether_crypto::SecretString,
}

impl std::fmt::Debug for GmsWakeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmsWakeKeys").finish_non_exhaustive()
    }
}

/// Build the VAPID `Authorization` header value
/// (`vapid t=<jwt>, k=<public key>`) for a POST to
/// [`GMS_PUSH_ORIGIN`], signed ES256 with `vapid_private_b64url`.
/// Pure given `now_unix`, so it is unit-tested (including
/// signature verification).
///
/// # Errors
///
/// Returns an error when the private key does not parse.
pub fn vapid_authorization(vapid_private_b64url: &str, now_unix: u64) -> Result<String, PushError> {
    let secret = secret_from_b64url(vapid_private_b64url, "VAPID private key")?;
    let signing = SigningKey::from(&secret);
    let header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = serde_json::json!({
        "aud": GMS_PUSH_ORIGIN,
        "exp": now_unix.saturating_add(GMS_VAPID_EXP_SECS),
        "sub": GMS_VAPID_SUBJECT,
    });
    let claims =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|e| {
            PushError::InvalidCredential(format!("cannot encode VAPID claims: {e}"))
        })?);
    let signing_input = format!("{header}.{claims}");
    let signature: Signature = signing.sign(signing_input.as_bytes());
    let jwt = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );
    Ok(format!("vapid t={jwt}, k={}", public_b64url(&secret)))
}

/// Encrypt `plaintext` for a subscription (RFC 8291
/// `aes128gcm`): ephemeral ECDH + HKDF + AES-128-GCM, with the
/// salt / record-size / ephemeral-public-key header prepended.
/// This is exactly the body a `WebPush` application server POSTs.
///
/// # Errors
///
/// Returns an error when the subscription public key or auth
/// secret is malformed, or the system RNG fails.
pub fn encrypt_webpush(
    subscription_public_b64url: &str,
    auth_secret_b64url: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, PushError> {
    let ua_public_bytes = URL_SAFE_NO_PAD
        .decode(subscription_public_b64url)
        .map_err(|e| PushError::InvalidCredential(format!("p256dh is not base64url: {e}")))?;
    let ua_public = PublicKey::from_sec1_bytes(&ua_public_bytes)
        .map_err(|e| PushError::InvalidCredential(format!("p256dh is not a P-256 point: {e}")))?;
    let auth = URL_SAFE_NO_PAD
        .decode(auth_secret_b64url)
        .map_err(|e| PushError::InvalidCredential(format!("auth secret is not base64url: {e}")))?;
    if auth.len() != 16 {
        return Err(PushError::InvalidCredential(format!(
            "auth secret must be 16 bytes, got {}",
            auth.len()
        )));
    }
    let ephemeral = random_secret_key()?;
    let salt = random_bytes::<16>()?;
    let (cek, nonce) = derive_content_keys(&ephemeral, &ua_public, &ua_public_bytes, &auth, &salt)?;
    let mut padded = plaintext.to_vec();
    padded.push(0x02); // final-record padding delimiter
    let cipher = Aes128Gcm::new(&cek.into());
    let ciphertext = cipher
        .encrypt(&nonce.into(), padded.as_ref())
        .map_err(|e| PushError::InvalidCredential(format!("aes128gcm encrypt failed: {e}")))?;
    let ephemeral_public = ephemeral.public_key().to_sec1_bytes();
    let mut body = Vec::with_capacity(16 + 4 + 1 + ephemeral_public.len() + ciphertext.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(ephemeral_public.len()).unwrap_or(65));
    body.extend_from_slice(&ephemeral_public);
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

fn derive_content_keys(
    own_secret: &SecretKey,
    peer_public: &PublicKey,
    ua_public_bytes: &[u8],
    auth: &[u8],
    salt: &[u8],
) -> Result<([u8; 16], [u8; 12]), PushError> {
    let shared =
        p256::ecdh::diffie_hellman(own_secret.to_nonzero_scalar(), peer_public.as_affine());
    // PRK_key = HKDF-Extract(auth_secret, ecdh_secret);
    // IKM = HKDF-Expand(PRK_key, "WebPush: info\0" || ua_pub || as_pub, 32)
    let hk = Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes());
    let mut key_info = Vec::with_capacity(14 + 65 + 65);
    key_info.extend_from_slice(b"WebPush: info\0");
    // ua_pub first, then as_pub — order depends on which side we
    // are, so the caller passes ua bytes and we append the other
    // party's public key via the shared-secret peer/own pair.
    key_info.extend_from_slice(ua_public_bytes);
    let as_public = if ua_public_bytes == own_secret.public_key().to_sec1_bytes().as_ref() {
        peer_public.to_sec1_bytes()
    } else {
        own_secret.public_key().to_sec1_bytes()
    };
    key_info.extend_from_slice(&as_public);
    let mut ikm = [0u8; 32];
    hk.expand(&key_info, &mut ikm)
        .map_err(|e| PushError::InvalidCredential(format!("HKDF expand failed: {e}")))?;
    // PRK = HKDF-Extract(salt, IKM); CEK / NONCE per RFC 8291 §3.3.
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    hk.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|e| PushError::InvalidCredential(format!("HKDF expand failed: {e}")))?;
    let mut nonce = [0u8; 12];
    hk.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|e| PushError::InvalidCredential(format!("HKDF expand failed: {e}")))?;
    Ok((cek, nonce))
}

/// Decrypt an RFC 8291 `aes128gcm` body with the subscription
/// private key + auth secret. `None` on any malformation.
fn decrypt_webpush(ua_secret: &SecretKey, auth: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 16 + 4 + 1 {
        return None;
    }
    let salt = &body[..16];
    let id_len = usize::from(body[20]);
    if body.len() < 21 + id_len {
        return None;
    }
    let as_public_bytes = &body[21..21 + id_len];
    let as_public = PublicKey::from_sec1_bytes(as_public_bytes).ok()?;
    let ua_public_bytes = ua_secret.public_key().to_sec1_bytes();
    let (cek, nonce) =
        derive_content_keys(ua_secret, &as_public, &ua_public_bytes, auth, salt).ok()?;
    let cipher = Aes128Gcm::new(&cek.into());
    let mut plaintext = cipher.decrypt(&nonce.into(), &body[21 + id_len..]).ok()?;
    // Strip padding: trailing zeros, then the 0x02 delimiter.
    while plaintext.last() == Some(&0) {
        plaintext.pop();
    }
    if plaintext.pop() != Some(0x02) {
        return None;
    }
    Some(plaintext)
}

/// Sender side: POST one wake ping to a peer's GMS endpoint.
/// Data-only and content-free exactly like the `UnifiedPush`
/// POST; Play services delivers the encrypted body to the
/// peer's `GmsPushReceiver`, waking a dead process.
#[derive(Clone, Debug)]
pub struct GmsSender {
    client: reqwest::Client,
}

impl GmsSender {
    /// Build a sender over the given HTTP client.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    /// POST `ping` to the peer described by `keys`.
    ///
    /// # Errors
    ///
    /// Returns an error when the keys are malformed, the request
    /// fails, or FCM rejects it (404/410 = token dead: the peer
    /// re-registers and re-shares on next contact).
    pub async fn send_wake_ping(
        &self,
        keys: &GmsWakeKeys,
        ping: &[u8],
        kind: crate::WakeKind,
    ) -> Result<(), PushError> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| PushError::InvalidCredential(format!("system clock is broken: {e}")))?
            .as_secs();
        let authorization = vapid_authorization(&keys.vapid_private, now_unix)?;
        let body = encrypt_webpush(&keys.subscription_public, &keys.auth_secret, ping)?;
        let response = self
            .client
            .post(format!(
                "{GMS_ENDPOINT_PREFIX}{}",
                encode_token_path_segment(keys.token.expose_secret())
            ))
            .header("Authorization", authorization)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("TTL", WAKE_PING_TTL_SECS.to_string())
            .header("Urgency", WAKE_PING_URGENCY)
            // RFC 8030 Topic: GMS surfaces it to the receiver as
            // collapse_key, which is how the Java layer knows a
            // cold-process push's kind (payload is encrypted)
            // and must raise the app: call to ring, and
            // first-contact / transfer to fetch (slice10
            // completion — previously both degraded to the
            // message topic and a killed app never fetched).
            // Opaque mode arrives here already collapsed to
            // Message, so it leaks no kind.
            .header("Topic", gms_topic(kind))
            .body(body)
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body_text: String = response
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        Err(PushError::Rejected {
            status: status.as_u16(),
            body: body_text,
        })
    }
}

/// Percent-encode a registration token as one URL path
/// segment. Unreserved characters and `:` (present in real
/// Play-services tokens, and expected literally by the FCM
/// send endpoint) pass through; everything else — `/`, `?`,
/// `#`, `;`, `%`, whitespace — is encoded, so a token can
/// never break out of its path segment or smuggle a query.
/// `GmsWakeKeys` can be constructed directly, bypassing
/// `PushEndpoint::validate_gms`, so the sender does not rely
/// on the caller having validated.
#[must_use]
pub(crate) fn encode_token_path_segment(token: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(token.len());
    for byte in token.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(char::from(byte));
        } else {
            // No `write!(...).expect(...)`: keep this panic-free
            // (pedantic `missing_panics_doc` territory).
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// RFC 8030 `Topic` for a wake kind, surfaced to
/// `GmsPushReceiver.java` as `collapse_key` — keep the two
/// in sync. Distinct topics are the metadata cost of the
/// Distinct wake-kind mode; Opaque never reaches here with
/// a non-message kind (the sender collapses it first).
#[must_use]
pub const fn gms_topic(kind: crate::WakeKind) -> &'static str {
    match kind {
        crate::WakeKind::Message => "aether-msg",
        crate::WakeKind::Call => "aether-call",
        crate::WakeKind::FirstContact => "aether-fc",
        crate::WakeKind::Transfer => "aether-transfer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_have_the_right_shapes() {
        let keys = GmsKeys::generate().unwrap();
        // 65-byte uncompressed point -> 87 base64url chars.
        assert_eq!(keys.vapid_public_b64url().unwrap().len(), 87);
        assert_eq!(keys.subscription_public_b64url().unwrap().len(), 87);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&*keys.auth_secret).unwrap().len(),
            16
        );
    }

    #[test]
    fn webpush_encrypt_decrypt_round_trip() {
        let keys = GmsKeys::generate().unwrap();
        let ping = crate::WakePing::encode(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let body = encrypt_webpush(
            &keys.subscription_public_b64url().unwrap(),
            &keys.auth_secret,
            &ping,
        )
        .unwrap();
        // Header: salt 16 + rs 4 + idlen 1 + ephemeral point 65.
        assert_eq!(body[20], 65);
        assert_eq!(keys.decrypt(&body).unwrap(), ping);
        // Garbage and tampered bodies never decrypt.
        assert_eq!(keys.decrypt(b"not a webpush body"), None);
        let mut tampered = body.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(keys.decrypt(&tampered), None);
        // A different subscription cannot read it either.
        let other = GmsKeys::generate().unwrap();
        assert_eq!(other.decrypt(&body), None);
    }

    #[test]
    fn gms_topic_per_wake_kind() {
        // slice10 completion: FC/transfer get their own
        // topics so Java can raise a killed app for them;
        // message/call values are unchanged for old builds.
        assert_eq!(gms_topic(crate::WakeKind::Message), "aether-msg");
        assert_eq!(gms_topic(crate::WakeKind::Call), "aether-call");
        assert_eq!(gms_topic(crate::WakeKind::FirstContact), "aether-fc");
        assert_eq!(gms_topic(crate::WakeKind::Transfer), "aether-transfer");
    }

    #[test]
    fn token_path_segment_keeps_colon_and_encodes_breakers() {
        // Real tokens: colon and base64url chars pass through.
        assert_eq!(
            encode_token_path_segment("bk3RNwTe3H0:APA91b-Token_123"),
            "bk3RNwTe3H0:APA91b-Token_123"
        );
        // Anything that could escape the path segment is encoded.
        assert_eq!(
            encode_token_path_segment("a/b?c#d;e%f g"),
            "a%2Fb%3Fc%23d%3Be%25f%20g"
        );
    }

    #[test]
    fn vapid_authorization_verifies() {
        use p256::ecdsa::{VerifyingKey, signature::Verifier};
        let keys = GmsKeys::generate().unwrap();
        let header = vapid_authorization(&keys.vapid_private, 1_800_000_000).unwrap();
        let jwt = header
            .strip_prefix("vapid t=")
            .and_then(|rest| rest.split(", k=").next())
            .unwrap();
        let public = header.split(", k=").nth(1).unwrap();
        assert_eq!(public, keys.vapid_public_b64url().unwrap());
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["aud"], GMS_PUSH_ORIGIN);
        assert_eq!(claims["exp"], 1_800_000_000 + GMS_VAPID_EXP_SECS);
        let verifying =
            VerifyingKey::from_sec1_bytes(&URL_SAFE_NO_PAD.decode(public).unwrap()).unwrap();
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        verifying
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .unwrap();
    }
}
