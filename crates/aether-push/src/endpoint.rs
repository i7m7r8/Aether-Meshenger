//! A peer's push endpoint: where a wake-up ping goes.
//!
//! Three kinds, with one compact text encoding shared by the DHT
//! record user data, the invite push segment, and the contact
//! record (the GMS kind is contact-record / encrypted-session
//! only; see [`PushEndpoint::Gms`]). The public inner form is:
//!
//! ```text
//! yzpush1;up=<unifiedpush-endpoint-url>
//! yzpush1;fcm=<firebase-project-id>:<fcm-registration-token>
//! ```
//!
//! The `yzpush1` prefix versions the encoding. The wire form is
//! base64url (no padding) of that inner string — NOT the raw
//! string. The raw string contains `=` (after `up` / `fcm`),
//! and iroh-dns 1.5's TXT parsing (`TxtAttrs::from_strings`)
//! splits each `key=value` record on `=` and keeps only the first
//! two segments, silently dropping everything after a second `=`:
//! a raw `yzpush1;up=<url>` round-trips through a signed pkarr
//! packet as `yzpush1;up`, which no peer could use. Base64url has
//! no `=` (unpadded), no `;`, no `:` and no `/`, so it survives
//! the DHT record, the invite text, and the contact record
//! unchanged, and one wire form serves all three carriers.
//!
//! The whole wire form must fit in [`MAX_PUSH_USER_DATA_BYTES`]
//! (245) bytes, the iroh-dns `UserData` limit for the signed DHT
//! record — base64url costs 4/3, so the inner string is limited
//! to ~183 bytes: a `UnifiedPush` URL fits comfortably (a
//! distributor capability URL is usually < 100 bytes); an FCM
//! token fits on its own (a project id plus a ~150-char token is
//! ~180 bytes inner, ~240 wire); both together do not, so a
//! record carries the best available one (`UnifiedPush` first: it
//! needs no credential on the sender side).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use aether_crypto::SecretString;

use crate::PushError;

/// Version prefix for the compact push-endpoint encoding.
pub const PUSH_USER_DATA_PREFIX: &str = "yzpush1";

/// Maximum bytes of the compact encoding. This is the iroh-dns
/// `UserData::MAX_LENGTH` (a DNS TXT character string is 255 bytes
/// minus the `user-data=` prefix); the DHT record cannot carry more
/// than this, so the encoding is rejected above it rather than
/// silently truncated.
pub const MAX_PUSH_USER_DATA_BYTES: usize = 245;

/// Maximum bytes of a `UnifiedPush` endpoint URL, from the
/// `UnifiedPush` spec (`AND_3.1.0`, Resources: "This MUST be at most
/// 1000 bytes").
pub const UP_ENDPOINT_MAX_BYTES: usize = 1000;

/// Where a wake-up ping for a peer goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushEndpoint {
    /// `UnifiedPush` distributor endpoint (RFC 8030 capability URL).
    /// The sender POSTs the opaque wake ping to this URL; the
    /// distributor delivers the bytes to the app. No credential is
    /// needed on the sender side: possession of the URL *is* the
    /// authorisation, and the URL only ever triggers a wake, never
    /// a message read.
    UnifiedPush {
        /// Endpoint URL, `https://…` (plain `http://…` only for a
        /// loopback distributor).
        url: SecretString,
    },
    /// Firebase Cloud Messaging registration token. The sender
    /// needs an `OAuth2` access token for the recipient's Firebase
    /// project to use it (see `fcm::FCM_GAP`); without one the
    /// endpoint is stored but never woken.
    Fcm {
        /// Firebase project id the token belongs to.
        project_id: String,
        /// FCM registration token for the peer's device.
        token: SecretString,
    },
    /// GMS `WebPush` subscription (see `gms`): Play services
    /// registration token plus the keys that authorise a wake
    /// POST to it. This carries wake keys, so it is **never**
    /// published in the public DHT record
    /// ([`Self::to_user_data_string`] returns `None`). Route A
    /// (owner-approved 2026-12-24): it MAY ride the owner's
    /// own invite segment ([`Self::to_invite_segment`]) so a
    /// first-contact sender can wake a killed phone before
    /// acceptance — the invite holder gains a wake capability
    /// (forge/spam wake pings naming any sender), which is
    /// why the username link strips the push segment and a
    /// cold username add stays honestly unwakeable. It also
    /// travels inside the encrypted P2P session to accepted
    /// contacts and into the local encrypted contact record
    /// ([`Self::to_contact_string`]).
    Gms {
        /// GMS registration token (endpoint suffix).
        token: SecretString,
        /// VAPID private key, base64url scalar.
        vapid_private: SecretString,
        /// Subscription public key `p256dh`, base64url point.
        subscription_public: String,
        /// Subscription auth secret, base64url 16 bytes.
        auth_secret: SecretString,
    },
}

impl PushEndpoint {
    /// Which kind this is, for status text (`"UnifiedPush"` /
    /// `"FCM"`).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::UnifiedPush { .. } => "UnifiedPush",
            Self::Fcm { .. } => "FCM",
            Self::Gms { .. } => "GMS",
        }
    }

    /// Short, safe description for logs and status text. Never
    /// contains a full token or a full capability URL: the UP URL
    /// is shown as its host only, the FCM token as its first 8
    /// characters.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::UnifiedPush { url } => {
                let host = url::Url::parse(url)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(str::to_string))
                    .unwrap_or_else(|| "?".to_string());
                format!("UnifiedPush via {host}")
            }
            Self::Fcm { project_id, token } => {
                let prefix: String = token.chars().take(8).collect();
                format!("FCM project {project_id} token {prefix}…")
            }
            Self::Gms { token, .. } => {
                let prefix: String = token.chars().take(8).collect();
                format!("GMS (Play services) token {prefix}…")
            }
        }
    }

    /// Validate a `UnifiedPush` endpoint URL: https (plain http
    /// only for a loopback distributor, e.g. development), at
    /// most [`UP_ENDPOINT_MAX_BYTES`] bytes, with a host, and no
    /// userinfo or fragment. The endpoint is peer-supplied (DHT
    /// record / invite) and the sender POSTs to it, so cleartext
    /// non-loopback URLs are refused: they would leak the wake
    /// ping on the wire and let a hostile endpoint aim the POST
    /// at a LAN service. A self-hosted distributor must therefore
    /// be reached over https (or run on the same device).
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidEndpoint`] when the URL is not
    /// an https (or loopback http) URL with a host, carries
    /// userinfo/fragment, or is over the spec limit.
    pub fn validate_unifiedpush_url(url: &str) -> Result<(), PushError> {
        if url.len() > UP_ENDPOINT_MAX_BYTES {
            return Err(PushError::InvalidEndpoint(format!(
                "UnifiedPush endpoint is {} bytes, over the {UP_ENDPOINT_MAX_BYTES}-byte spec limit",
                url.len()
            )));
        }
        let parsed = url::Url::parse(url)
            .map_err(|e| PushError::InvalidEndpoint(format!("not a URL: {e}")))?;
        let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
            return Err(PushError::InvalidEndpoint(format!(
                "UnifiedPush endpoint must be https (http only for loopback), got scheme {}",
                parsed.scheme()
            )));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(PushError::InvalidEndpoint(
                "UnifiedPush endpoint must not contain userinfo or a fragment".to_string(),
            ));
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(PushError::InvalidEndpoint(
                "UnifiedPush endpoint has no host".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate an FCM registration token + project id: both
    /// non-empty, no whitespace/control or URL-path breakers
    /// (`;`, `/`, `?`, `#`), token at most 4096 chars (FCM
    /// tokens are ~150 chars; the bound only rejects garbage).
    /// The token becomes the last path segment of the FCM v1
    /// send URL, so it must refuse the same separators as a
    /// GMS token; accepting one let a malformed registration
    /// overwrite a valid endpoint. The project id additionally refuses
    /// URL-path breakers (`/`, `?`, `#`, `%`): it is
    /// interpolated into the FCM v1 send URL path, so a
    /// peer-supplied id must not redirect the credentialed
    /// POST. A `:` is refused in the project id (it is the
    /// encoding separator) but **allowed in the token**: real
    /// FCM/GMS registration tokens routinely contain one
    /// (`<instance>:APA91b…`), and rejecting it made every such
    /// token unstorable — auto-registration could never
    /// complete. The compact encoding splits on the *first*
    /// `:`, so a colon-bearing token round-trips exactly.
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidEndpoint`] when either value is
    /// empty or contains a separator / whitespace.
    pub fn validate_fcm(project_id: &str, token: &str) -> Result<(), PushError> {
        if project_id.is_empty() || project_id.len() > 128 {
            return Err(PushError::InvalidEndpoint(
                "FCM project id must be 1–128 characters".to_string(),
            ));
        }
        if token.is_empty() || token.len() > 4096 {
            return Err(PushError::InvalidEndpoint(
                "FCM token must be 1–4096 characters".to_string(),
            ));
        }
        if project_id.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, ';' | ':' | '/' | '?' | '#' | '%')
        }) {
            return Err(PushError::InvalidEndpoint(
                "FCM project id must not contain whitespace/control or ';', ':', '/', '?', '#' or '%'"
                    .to_string(),
            ));
        }
        if token
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '/' | '?' | '#'))
        {
            return Err(PushError::InvalidEndpoint(
                "FCM token must not contain whitespace/control or ';', '/', '?' or '#'"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Validate GMS `WebPush` parts: token non-empty, at most
    /// 4096 chars, no whitespace/control or URL-path breakers
    /// (`;`, `/`, `?`, `#` — the token becomes the last path
    /// segment of the FCM send endpoint); a `:` is allowed
    /// because real Play-services registration tokens contain
    /// one (`<instance>:APA91b…`) and rejecting it silently
    /// killed auto-registration. Keys base64url of the exact
    /// lengths (32-byte scalar, 65-byte point, 16-byte auth).
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidEndpoint`] on any malformation.
    pub fn validate_gms(
        token: &str,
        vapid_private: &str,
        subscription_public: &str,
        auth_secret: &str,
    ) -> Result<(), PushError> {
        if token.is_empty()
            || token.len() > 4096
            || token
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '/' | '?' | '#'))
        {
            return Err(PushError::InvalidEndpoint(
                "GMS token is empty, over-long, or contains a separator".to_string(),
            ));
        }
        for (value, len, what) in [
            (vapid_private, 32, "VAPID private key"),
            (subscription_public, 65, "subscription public key"),
            (auth_secret, 16, "auth secret"),
        ] {
            let decoded = URL_SAFE_NO_PAD.decode(value).map_err(|e| {
                PushError::InvalidEndpoint(format!("GMS {what} is not base64url: {e}"))
            })?;
            if decoded.len() != len {
                return Err(PushError::InvalidEndpoint(format!(
                    "GMS {what} must decode to {len} bytes, got {}",
                    decoded.len()
                )));
            }
        }
        Ok(())
    }

    /// The inner compact string (`yzpush1;up=…` /
    /// `yzpush1;fcm=…`), validated. Returns `None` when the
    /// endpoint is invalid. This is NOT the wire form: the wire
    /// form is base64url of this string (see the module docs —
    /// a raw `=` in the value would not survive the DHT record).
    fn compact_string(&self) -> Option<String> {
        match self {
            Self::UnifiedPush { url } => {
                Self::validate_unifiedpush_url(url).ok()?;
                Some(format!(
                    "{PUSH_USER_DATA_PREFIX};up={}",
                    url.expose_secret()
                ))
            }
            Self::Fcm { project_id, token } => {
                Self::validate_fcm(project_id, token).ok()?;
                Some(format!(
                    "{PUSH_USER_DATA_PREFIX};fcm={project_id}:{}",
                    token.expose_secret()
                ))
            }
            // Secrets: never a public carrier (DHT / invite).
            Self::Gms { .. } => None,
        }
    }

    /// Contact-record / encrypted-session encoding. Same wire
    /// form as [`Self::to_user_data_string`] but without the
    /// 245-byte DHT cap, and the only encoding a
    /// [`Self::Gms`] endpoint (which carries wake keys) may use.
    /// Callers must only put this in the encrypted contact
    /// record or an encrypted session frame — never in the DHT
    /// record or an invite.
    #[must_use]
    pub fn to_contact_string(&self) -> Option<String> {
        let compact = match self {
            Self::Gms {
                token,
                vapid_private,
                subscription_public,
                auth_secret,
            } => {
                Self::validate_gms(token, vapid_private, subscription_public, auth_secret).ok()?;
                if token.expose_secret().contains(':') {
                    // Colon-bearing Play-services token: the
                    // legacy `gms=` form is colon-separated, so
                    // carry the token base64url under `gms2=`.
                    // Older builds reject `gms2=` whole — no
                    // regression, they rejected colon tokens
                    // outright — and colon-free tokens keep the
                    // legacy form every build already parses.
                    format!(
                        "{PUSH_USER_DATA_PREFIX};gms2={}:{}:{subscription_public}:{}",
                        URL_SAFE_NO_PAD.encode(token.expose_secret().as_bytes()),
                        vapid_private.expose_secret(),
                        auth_secret.expose_secret()
                    )
                } else {
                    format!(
                        "{PUSH_USER_DATA_PREFIX};gms={}:{}:{subscription_public}:{}",
                        token.expose_secret(),
                        vapid_private.expose_secret(),
                        auth_secret.expose_secret()
                    )
                }
            }
            _ => self.compact_string()?,
        };
        let encoded = URL_SAFE_NO_PAD.encode(compact.as_bytes());
        if encoded.len() > 2048 {
            return None;
        }
        Some(encoded)
    }

    /// Parse a contact-record / session encoding written by
    /// [`Self::to_contact_string`]. Also accepts the public
    /// carriers' wire form (a contact learned from the DHT
    /// record is stored the same way).
    #[must_use]
    pub fn from_contact_str(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > 2048 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        Self::from_compact_str(text)
    }

    /// The wire form (base64url, no padding, of
    /// `Self::compact_string`), for the DHT record user data,
    /// the invite push segment (see [`Self::to_invite_segment`]),
    /// and the contact record. Returns `None` when the endpoint
    /// is invalid or the wire form would exceed
    /// [`MAX_PUSH_USER_DATA_BYTES`] — the caller must then not
    /// publish it, rather than publish a truncated value no peer
    /// could use.
    #[must_use]
    pub fn to_user_data_string(&self) -> Option<String> {
        if matches!(self, Self::Fcm { .. }) {
            return None; // peer cannot wake FCM; never publish
        }
        let compact = self.compact_string()?;
        let encoded = URL_SAFE_NO_PAD.encode(compact.as_bytes());
        if encoded.len() > MAX_PUSH_USER_DATA_BYTES {
            return None;
        }
        Some(encoded)
    }

    /// Parse the wire form: base64url-decode, then parse the
    /// inner compact string. Returns `None` for anything that is
    /// not a well-formed encoding (bad base64, unknown version,
    /// unknown kind, bad URL / token) — never a half-parsed
    /// endpoint. A raw (unencoded) `yzpush1;…` string is also
    /// `None`: it is not a wire form and would not have survived
    /// the DHT record anyway.
    #[must_use]
    pub fn from_user_data_str(value: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        Self::from_compact_str(text)
    }

    /// Parse the inner compact string (`yzpush1;up=…` /
    /// `yzpush1;fcm=…`). Shared by [`Self::from_user_data_str`]
    /// and [`Self::from_invite_segment`], which differ only in
    /// where the base64url decoding happens.
    fn from_compact_str(value: &str) -> Option<Self> {
        let rest = value.strip_prefix(PUSH_USER_DATA_PREFIX)?;
        let rest = rest.strip_prefix(';')?;
        if let Some(url) = rest.strip_prefix("up=") {
            Self::validate_unifiedpush_url(url).ok()?;
            return Some(Self::UnifiedPush { url: url.into() });
        }
        if let Some(fcm) = rest.strip_prefix("fcm=") {
            let (project_id, token) = fcm.split_once(':')?;
            Self::validate_fcm(project_id, token).ok()?;
            return Some(Self::Fcm {
                project_id: project_id.to_string(),
                token: token.into(),
            });
        }
        // `gms2=` carries the token base64url (colon-bearing
        // Play-services tokens); `gms=` is the legacy raw form.
        // Check `gms2=` first: it also starts with `gms`.
        for (prefix, token_is_b64) in [("gms2=", true), ("gms=", false)] {
            if let Some(gms) = rest.strip_prefix(prefix) {
                let mut parts = gms.split(':');
                let (raw_token, vapid_private, subscription_public, auth_secret) =
                    (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
                if parts.next().is_some() {
                    return None;
                }
                let token = if token_is_b64 {
                    String::from_utf8(URL_SAFE_NO_PAD.decode(raw_token).ok()?).ok()?
                } else {
                    raw_token.to_string()
                };
                Self::validate_gms(&token, vapid_private, subscription_public, auth_secret).ok()?;
                return Some(Self::Gms {
                    token: token.into(),
                    vapid_private: vapid_private.into(),
                    subscription_public: subscription_public.to_string(),
                    auth_secret: auth_secret.into(),
                });
            }
        }
        None
    }

    /// The invite push segment: the same wire form as
    /// [`Self::to_user_data_string`] (base64url of the compact
    /// encoding). The raw encoding contains `;`, `:` and `/`
    /// characters that would collide with the invite's own
    /// separators, so the segment is opaque in the invite text.
    /// Returns `None` when the endpoint cannot be encoded (see
    /// `to_user_data_string`).
    #[must_use]
    pub fn to_invite_segment(&self) -> Option<String> {
        match self {
            // Route A invite-only GMS wake segment: no
            // 245-byte DHT cap (an invite is not a TXT
            // record), same encoding as the contact record.
            Self::Gms { .. } => self.to_contact_string(),
            Self::UnifiedPush { .. } => self.to_user_data_string(),
            Self::Fcm { .. } => None,
        }
    }

    /// Route A first-contact gate: may this endpoint be
    /// shared with someone who has not accepted us yet?
    /// UnifiedPush/FCM: yes, any carrier. GMS: **invite
    /// only** (owner-approved 2026-12-24) — the invite holder
    /// gains a wake capability for a killed phone, which is
    /// the point, and can also forge/spam wake pings, which
    /// is the accepted cost. GMS must still never enter the
    /// public DHT record or the identity record
    /// ([`Self::to_user_data_string`] stays `None`), and the
    /// username link strips the push segment, so a cold
    /// username add remains honestly unwakeable until the
    /// peer comes online / shares an invite. This predicate
    /// answers "invite-shareable"; DHT publication has its
    /// own stricter encoding gate.
    #[must_use]
    pub fn is_first_contact_shareable(&self) -> bool {
        !matches!(self, Self::Fcm { .. })
    }

    /// Parse an invite push segment (base64url of the compact
    /// encoding). Returns `None` for undecodable or malformed
    /// segments.
    #[must_use]
    pub fn from_invite_segment(segment: &str) -> Option<Self> {
        // GMS invite segments run ~430 chars (token + keys);
        // the old 400 cap would reject every real one.
        if segment.is_empty() || segment.len() > 1024 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(segment).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        Self::from_compact_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP_URL: &str =
        "https://ntfy.example.com/aether-9f2c1a7b4e5d6f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2";
    const FCM_PROJECT: &str = "aether-demo";
    const FCM_TOKEN: &str = "dGhpcyBpcyBhIGZha2UgZmNtIHRva2VuLXN0cmluZzEyMzQ1Njc4OTA";

    #[test]
    fn unifiedpush_user_data_round_trip() {
        let endpoint = PushEndpoint::UnifiedPush { url: UP_URL.into() };
        let encoded = endpoint.to_user_data_string().unwrap();
        // The wire form is base64url: it must contain no `=`
        // (iroh-dns TXT parsing drops everything after a second
        // `=` in a `key=value` record — see the module docs).
        assert!(!encoded.contains('='));
        assert!(encoded.len() <= MAX_PUSH_USER_DATA_BYTES);
        assert_eq!(
            PushEndpoint::from_user_data_str(&encoded).unwrap(),
            endpoint
        );
    }

    #[test]
    fn user_data_survives_a_url_with_equals_and_query() {
        // A distributor capability URL with a query string
        // contains `=` in the inner encoding; the wire form
        // must still round-trip exactly — this is the regression
        // test for the iroh-dns `=` truncation (see module docs).
        let endpoint = PushEndpoint::UnifiedPush {
            url: "https://example.com/hook?token=abc123&x=1".into(),
        };
        let encoded = endpoint.to_user_data_string().unwrap();
        assert!(!encoded.contains('='));
        assert_eq!(
            PushEndpoint::from_user_data_str(&encoded).unwrap(),
            endpoint
        );
    }

    #[test]
    fn fcm_is_never_a_public_carrier() {
        let endpoint = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: FCM_TOKEN.into(),
        };
        assert_eq!(endpoint.to_user_data_string(), None);
        assert_eq!(endpoint.to_invite_segment(), None);
        assert!(!endpoint.is_first_contact_shareable());
        assert_eq!(
            PushEndpoint::from_contact_str(&endpoint.to_contact_string().unwrap()).unwrap(),
            endpoint
        );
    }

    #[test]
    fn invite_segment_round_trip() {
        let endpoint = PushEndpoint::UnifiedPush { url: UP_URL.into() };
        let segment = endpoint.to_invite_segment().unwrap();
        assert!(!segment.contains(';') && !segment.contains(':') && !segment.contains('/'));
        assert_eq!(
            PushEndpoint::from_invite_segment(&segment).unwrap(),
            endpoint
        );
    }

    #[test]
    fn malformed_user_data_is_rejected() {
        for bad in [
            "",
            "yzpush0;up=https://example.com/x",
            "yzpush1",
            "yzpush1;",
            "yzpush1;up=",
            "yzpush1;up=ftp://example.com/x",
            "yzpush1;up=https://",
            "yzpush1;up=not a url",
            "yzpush1;fcm=",
            "yzpush1;fcm=only-project",
            "yzpush1;fcm=:token",
            "yzpush1;fcm=project:token with space",
            "yzpush1;xmpp=user@example.com",
        ] {
            assert_eq!(PushEndpoint::from_user_data_str(bad), None, "{bad}");
        }
    }

    #[test]
    fn cleartext_and_credentialed_endpoints_are_rejected() {
        // Peer-supplied endpoints are POSTed to: cleartext
        // non-loopback, userinfo, and fragments never validate.
        for bad in [
            "http://ntfy.example.com/topic",
            "http://192.168.1.10:8080/topic",
            "https://user:pass@ntfy.example.com/topic",
            "https://ntfy.example.com/topic#frag",
        ] {
            assert!(
                PushEndpoint::validate_unifiedpush_url(bad).is_err(),
                "{bad}"
            );
            let endpoint = PushEndpoint::UnifiedPush { url: bad.into() };
            assert_eq!(endpoint.to_user_data_string(), None, "{bad}");
        }
        // Loopback http stays valid for a same-device distributor.
        assert!(PushEndpoint::validate_unifiedpush_url("http://127.0.0.1:8080/topic").is_ok());
        assert!(PushEndpoint::validate_unifiedpush_url(UP_URL).is_ok());
    }

    #[test]
    fn oversized_unifiedpush_url_is_not_published() {
        let long_url = format!("https://example.com/{}", "a".repeat(2000));
        let endpoint = PushEndpoint::UnifiedPush {
            url: long_url.into(),
        };
        assert_eq!(endpoint.to_user_data_string(), None);
        assert_eq!(endpoint.to_invite_segment(), None);
    }

    #[test]
    fn overlong_fcm_token_is_not_published() {
        let endpoint = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: "x".repeat(300).into(),
        };
        assert_eq!(endpoint.to_user_data_string(), None);
    }

    #[test]
    fn malformed_invite_segments_are_rejected() {
        for bad in [
            "",
            "!!!not-base64!!!",
            "aGVsbG8",
            "eXpwdXNoMTt1cD1odHRwOi8v",
        ] {
            assert_eq!(PushEndpoint::from_invite_segment(bad), None, "{bad}");
        }
    }

    #[test]
    fn gms_endpoint_is_contact_only_never_public() {
        let keys = crate::GmsKeys::generate().unwrap();
        let endpoint = PushEndpoint::Gms {
            token: "gms-token-abc123".into(),
            vapid_private: keys.vapid_private.clone(),
            subscription_public: keys.subscription_public_b64url().unwrap(),
            auth_secret: keys.auth_secret.clone(),
        };
        // Wake keys must never reach the public DHT record.
        assert_eq!(endpoint.to_user_data_string(), None);
        // Route A: the owner's invite MAY carry the GMS wake
        // segment (approved), and it round-trips.
        let segment = endpoint.to_invite_segment().unwrap();
        assert_eq!(
            PushEndpoint::from_invite_segment(&segment).unwrap(),
            endpoint
        );
        assert!(endpoint.is_first_contact_shareable());
        assert!(PushEndpoint::UnifiedPush { url: UP_URL.into() }.is_first_contact_shareable());
        assert!(
            !PushEndpoint::Fcm {
                project_id: FCM_PROJECT.to_string(),
                token: FCM_TOKEN.into(),
            }
            .is_first_contact_shareable()
        );
        // Contact/session encoding round-trips.
        let encoded = endpoint.to_contact_string().unwrap();
        assert_eq!(PushEndpoint::from_contact_str(&encoded).unwrap(), endpoint);
        assert_eq!(endpoint.kind(), "GMS");
        assert!(!endpoint.describe().contains("abc123"));
    }

    #[test]
    fn colon_bearing_fcm_and_gms_tokens_round_trip() {
        // Real FCM/GMS registration tokens look like
        // `<instance>:APA91b…`. Rejecting the colon (the old
        // validation) made auto-registration unstorable.
        let colon_token = "bk3RNwTe3H0:APA91bFakeToken_123-abcXYZ";
        let fcm = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: colon_token.into(),
        };
        assert_eq!(fcm.to_user_data_string(), None);
        assert_eq!(
            PushEndpoint::from_contact_str(&fcm.to_contact_string().unwrap()).unwrap(),
            fcm
        );
        // Project id still may not carry the separator.
        assert!(PushEndpoint::validate_fcm("bad:project", colon_token).is_err());
        assert!(PushEndpoint::validate_fcm(FCM_PROJECT, "bad token").is_err());
        // URL-path breakers in an FCM token stay refused, like GMS.
        for bad in ["a/b", "a?b", "a#b", "a;b", "a b", ""] {
            assert!(
                PushEndpoint::validate_fcm(FCM_PROJECT, bad).is_err(),
                "{bad}"
            );
        }

        let keys = crate::GmsKeys::generate().unwrap();
        let gms = PushEndpoint::Gms {
            token: colon_token.into(),
            vapid_private: keys.vapid_private.clone(),
            subscription_public: keys.subscription_public_b64url().unwrap(),
            auth_secret: keys.auth_secret.clone(),
        };
        // Never a public DHT carrier; invite segment is the
        // owner-approved first-contact wake path.
        assert_eq!(gms.to_user_data_string(), None);
        assert_eq!(
            PushEndpoint::from_invite_segment(&gms.to_invite_segment().unwrap()).unwrap(),
            gms
        );
        let encoded = gms.to_contact_string().unwrap();
        assert_eq!(PushEndpoint::from_contact_str(&encoded).unwrap(), gms);
        // Path breakers in a GMS token stay refused.
        for bad in ["a/b", "a?b", "a#b", "a;b", "a b", ""] {
            assert!(
                PushEndpoint::validate_gms(
                    bad,
                    &keys.vapid_private,
                    &keys.subscription_public_b64url().unwrap(),
                    &keys.auth_secret,
                )
                .is_err(),
                "{bad}"
            );
        }
        // A malformed gms2 payload refuses whole.
        let bad = URL_SAFE_NO_PAD.encode(format!(
            "{PUSH_USER_DATA_PREFIX};gms2=!!!:{}:{}:{}",
            keys.vapid_private.expose_secret(),
            keys.subscription_public_b64url().unwrap(),
            keys.auth_secret.expose_secret()
        ));
        assert_eq!(PushEndpoint::from_contact_str(&bad), None);
    }

    #[test]
    fn describe_never_leaks_the_full_token_or_url() {
        let up = PushEndpoint::UnifiedPush { url: UP_URL.into() };
        assert!(!up.describe().contains("9f2c1a7b"));
        assert!(up.describe().contains("ntfy.example.com"));
        let fcm = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: FCM_TOKEN.into(),
        };
        let description = fcm.describe();
        assert!(description.contains(FCM_PROJECT));
        assert!(!description.contains(&FCM_TOKEN[8..]));
    }
}
