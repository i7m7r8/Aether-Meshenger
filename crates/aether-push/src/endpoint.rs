//! A peer's push endpoint: where a wake-up ping goes.
//!
//! Two kinds, with one compact text encoding shared by the DHT
//! record user data, the invite push segment, and the contact
//! record. The inner form is:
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
        url: String,
    },
    /// Firebase Cloud Messaging registration token. The sender
    /// needs an `OAuth2` access token for the recipient's Firebase
    /// project to use it (see `fcm::FCM_GAP`); without one the
    /// endpoint is stored but never woken.
    Fcm {
        /// Firebase project id the token belongs to.
        project_id: String,
        /// FCM registration token for the peer's device.
        token: String,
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
        // `Option::is_none_or` is 1.82; the workspace MSRV is
        // 1.80, so the equivalent `map_or` form is used instead.
        if parsed.host_str().map_or(true, str::is_empty) {
            return Err(PushError::InvalidEndpoint(
                "UnifiedPush endpoint has no host".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate an FCM registration token + project id: both
    /// non-empty, no whitespace, no `;` or `:` (those are the
    /// encoding separators), token at most 4096 chars (FCM tokens
    /// are ~150 chars; the bound only rejects garbage).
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
        for value in [project_id, token] {
            if value
                .chars()
                .any(|c| c.is_whitespace() || c == ';' || c == ':')
            {
                return Err(PushError::InvalidEndpoint(
                    "FCM project id / token must not contain whitespace, ';' or ':'".to_string(),
                ));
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
                Some(format!("{PUSH_USER_DATA_PREFIX};up={url}"))
            }
            Self::Fcm { project_id, token } => {
                Self::validate_fcm(project_id, token).ok()?;
                Some(format!("{PUSH_USER_DATA_PREFIX};fcm={project_id}:{token}"))
            }
        }
    }

    /// The wire form (base64url, no padding, of
    /// [`Self::compact_string`]), for the DHT record user data,
    /// the invite push segment (see [`Self::to_invite_segment`]),
    /// and the contact record. Returns `None` when the endpoint
    /// is invalid or the wire form would exceed
    /// [`MAX_PUSH_USER_DATA_BYTES`] — the caller must then not
    /// publish it, rather than publish a truncated value no peer
    /// could use.
    #[must_use]
    pub fn to_user_data_string(&self) -> Option<String> {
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
            return Some(Self::UnifiedPush {
                url: url.to_string(),
            });
        }
        if let Some(fcm) = rest.strip_prefix("fcm=") {
            let (project_id, token) = fcm.split_once(':')?;
            Self::validate_fcm(project_id, token).ok()?;
            return Some(Self::Fcm {
                project_id: project_id.to_string(),
                token: token.to_string(),
            });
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
        self.to_user_data_string()
    }

    /// Parse an invite push segment (base64url of the compact
    /// encoding). Returns `None` for undecodable or malformed
    /// segments.
    #[must_use]
    pub fn from_invite_segment(segment: &str) -> Option<Self> {
        if segment.is_empty() || segment.len() > 400 {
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
        let endpoint = PushEndpoint::UnifiedPush {
            url: UP_URL.to_string(),
        };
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
            url: "https://example.com/hook?token=abc123&x=1".to_string(),
        };
        let encoded = endpoint.to_user_data_string().unwrap();
        assert!(!encoded.contains('='));
        assert_eq!(
            PushEndpoint::from_user_data_str(&encoded).unwrap(),
            endpoint
        );
    }

    #[test]
    fn fcm_user_data_round_trip() {
        let endpoint = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: FCM_TOKEN.to_string(),
        };
        let encoded = endpoint.to_user_data_string().unwrap();
        assert!(!encoded.contains('='));
        assert_eq!(
            PushEndpoint::from_user_data_str(&encoded).unwrap(),
            endpoint
        );
    }

    #[test]
    fn invite_segment_round_trip() {
        for endpoint in [
            PushEndpoint::UnifiedPush {
                url: UP_URL.to_string(),
            },
            PushEndpoint::Fcm {
                project_id: FCM_PROJECT.to_string(),
                token: FCM_TOKEN.to_string(),
            },
        ] {
            let segment = endpoint.to_invite_segment().unwrap();
            assert!(!segment.contains(';') && !segment.contains(':') && !segment.contains('/'));
            assert_eq!(
                PushEndpoint::from_invite_segment(&segment).unwrap(),
                endpoint
            );
        }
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
            let endpoint = PushEndpoint::UnifiedPush {
                url: bad.to_string(),
            };
            assert_eq!(endpoint.to_user_data_string(), None, "{bad}");
        }
        // Loopback http stays valid for a same-device distributor.
        assert!(PushEndpoint::validate_unifiedpush_url("http://127.0.0.1:8080/topic").is_ok());
        assert!(PushEndpoint::validate_unifiedpush_url(UP_URL).is_ok());
    }

    #[test]
    fn oversized_unifiedpush_url_is_not_published() {
        let long_url = format!("https://example.com/{}", "a".repeat(2000));
        let endpoint = PushEndpoint::UnifiedPush { url: long_url };
        assert_eq!(endpoint.to_user_data_string(), None);
        assert_eq!(endpoint.to_invite_segment(), None);
    }

    #[test]
    fn overlong_fcm_token_is_not_published() {
        let endpoint = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: "x".repeat(300),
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
    fn describe_never_leaks_the_full_token_or_url() {
        let up = PushEndpoint::UnifiedPush {
            url: UP_URL.to_string(),
        };
        assert!(!up.describe().contains("9f2c1a7b"));
        assert!(up.describe().contains("ntfy.example.com"));
        let fcm = PushEndpoint::Fcm {
            project_id: FCM_PROJECT.to_string(),
            token: FCM_TOKEN.to_string(),
        };
        let description = fcm.describe();
        assert!(description.contains(FCM_PROJECT));
        assert!(!description.contains(&FCM_TOKEN[8..]));
    }
}
