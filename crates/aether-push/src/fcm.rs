//! Google push (FCM): implemented as far as pure Rust allows.
//!
//! # The gap, stated first
//!
//! [`FCM_GAP`] is the full account. In short:
//!
//! 1. **Token acquisition needs the Firebase Messaging SDK.**
//!    An FCM registration token is minted by
//!    `FirebaseMessaging.getInstance().getToken()` in the
//!    `com.google.firebase:firebase-messaging` Java AAR. There is
//!    no public, stable HTTP API for it: the SDK registers the app
//!    instance with Firebase Installations and then calls Google's
//!    internal FCM registration endpoint
//!    (`fcmregistrations.googleapis.com`) with installation auth.
//!    Reimplementing that flow would mean speaking undocumented
//!    Google endpoints with no stability promise. And the AAR
//!    itself cannot be packaged by the cargo-apk2 build (no
//!    Gradle, no AAR support) — adding it would break the
//!    pure-Rust constraint. So: **no FCM token can ever be
//!    acquired by this build.** [`FcmToken`] exists so the day the
//!    constraint changes, only the acquisition needs adding.
//! 2. **The sender side needs the recipient's project
//!    credential.** FCM v1 sends are authorised by an `OAuth2`
//!    access token minted from a *service account* of the
//!    recipient's Firebase project. In a serverless app there is
//!    no trusted server to hold that key: it would have to be
//!    shared with every contact, any of whom could then send
//!    arbitrary pushes to every device on that project, and a key
//!    rotation would break all contacts at once. Per-user projects
//!    bound the blast radius to the owner's own devices, but the
//!    distribution story is still fragile. That is why `UnifiedPush`
//!    is the supported path: its capability URL needs no sender
//!    credential at all.
//! 3. **No Firebase project exists for aether at all** — no
//!    `google-services.json`, no project id, no sender id.
//!    Creating one is a product decision, not a code change.
//!
//! # What *is* implemented here
//!
//! - [`FcmToken`] / [`PushEndpoint::Fcm`](crate::PushEndpoint::Fcm):
//!   token storage and exchange (invite / DHT user data / contact
//!   record), exactly like `UnifiedPush` endpoints.
//! - [`FcmSender::send_wake_v1`]: the FCM v1 send over HTTPS,
//!   data-only (no `notification` field, so FCM never renders
//!   anything and never sees message content) with the opaque
//!   wake ping in `data.aether_wake`. Testable against a local
//!   HTTP server; needs a real project id + token + access token
//!   on a real device to deliver anything.
//! - [`FcmServiceAccount::mint_access_token`]: the `OAuth2` minting
//!   from a service-account JSON key (RS256 JWT, RFC 7519 +
//!   RFC 7518) and the token exchange. This is the sender-side
//!   credential step, implemented so the send path is complete
//!   once a credential exists.
//!
//! None of this is wired to auto-wake a peer: the push manager
//! only auto-wakes over `UnifiedPush`. An FCM wake needs a
//! credential the app does not have, so it is an explicit API,
//! not a silent background behaviour.

use aether_crypto::SecretString;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

use crate::PushError;

/// FCM v1 API base URL. The send endpoint is
/// `{FCM_V1_BASE_URL}/projects/{project_id}/messages:send`.
pub const FCM_V1_BASE_URL: &str = "https://fcm.googleapis.com/v1";
/// Google `OAuth2` token endpoint (default `token_uri` in a
/// service-account JSON key).
pub const GOOGLE_OAUTH2_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// `OAuth2` scope for FCM v1 sends.
pub const FCM_OAUTH2_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// The FCM gap, in full, for the report and for the Settings
/// status text. Deliberately a constant, not a log line: the
/// user must be able to read exactly what is missing and what
/// it would take.
pub const FCM_GAP: &str = "Firebase FCM config is packaged \
(project aethermesh-938a2, assets/google-services.json + \
assets/firebase.properties) but the Firebase Messaging SDK AAR \
cannot be packaged by cargo-apk2 (no classpath), so \
org.aether.FirebasePushService stays inert (configured-no-sdk) \
and never fabricates a token. A CI dex-injected SDK would let it \
manual-init Firebase via reflection and store the real token \
through set_fcm_token. That does not block Google push: GMS \
WebPush (see gms) registers automatically with Play services \
using an on-device VAPID key — no project, no SDK, no user \
setup — and peers wake this device with an RFC 8030 POST. The \
FCM v1 sender below remains for project-token endpoints only. \
See docs/push-route-a.md.";

fn fcm_v1_send_url(base_url: &str, project_id: &str) -> String {
    format!("{base_url}/projects/{project_id}/messages:send")
}

/// An FCM registration token for one device, bound to one Firebase
/// project. Opaque to aether: it is minted by the Firebase SDK
/// (see the module docs) and published by the device owner like
/// any other push endpoint. Validation is the same shape check as
/// [`crate::PushEndpoint::validate_fcm`].
/// `Debug` is redacted and the token is zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct FcmToken {
    /// Firebase project id the token belongs to.
    pub project_id: String,
    /// Registration token for the device.
    pub token: SecretString,
}

impl std::fmt::Debug for FcmToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcmToken")
            .field("project_id", &self.project_id)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl FcmToken {
    /// Build a token, validating both parts.
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidEndpoint`] when the project id
    /// or token is empty, over-long, or contains a separator /
    /// whitespace.
    pub fn new(project_id: &str, token: &str) -> Result<Self, PushError> {
        crate::PushEndpoint::validate_fcm(project_id, token)?;
        Ok(Self {
            project_id: project_id.to_string(),
            token: SecretString::from(token),
        })
    }

    /// Short, safe description for logs: project id plus the first
    /// 8 token characters. Never the full token.
    #[must_use]
    pub fn describe(&self) -> String {
        let prefix: String = self.token.chars().take(8).collect();
        format!("FCM project {} token {prefix}…", self.project_id)
    }
}

/// Sender side of FCM v1: POST a data-only wake message to one
/// registration token.
///
/// The message is data-only — there is deliberately no
/// `notification` field: FCM must never render anything and must
/// never see message content. The only payload is
/// `data.aether_wake`, the hex of the opaque wake ping (the
/// sender's endpoint id). `android.priority` is `high` so the
/// message wakes a dozing device. Delivery on the recipient still
/// needs the Firebase SDK installed there (its
/// `FirebaseMessagingService` receives data messages); without
/// it the message has nowhere to go.
#[derive(Clone, Debug)]
pub struct FcmSender {
    client: reqwest::Client,
    /// FCM v1 base URL. Production: [`FCM_V1_BASE_URL`]. Tests
    /// point it at a local stand-in server.
    base_url: String,
}

impl FcmSender {
    /// Build a sender over the given HTTP client, talking to
    /// Google's FCM v1 API.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            base_url: FCM_V1_BASE_URL.to_string(),
        }
    }

    /// Build a sender over the given HTTP client and base URL.
    /// Production code must not use this (the base is always
    /// Google's); tests use it to point the sender at a local
    /// stand-in for the FCM API.
    #[must_use]
    pub fn with_base_url(client: reqwest::Client, base_url: &str) -> Self {
        Self {
            client,
            base_url: base_url.to_string(),
        }
    }

    /// Build the FCM v1 request body for a wake ping. Pure, so it
    /// is unit-testable without a network: the body is exactly
    /// what [`Self::send_wake_v1`] POSTs.
    #[must_use]
    pub fn wake_message_body(token: &str, ping: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "message": {
                "token": token,
                "data": {
                    "aether_wake": hex_encode(ping),
                },
                "android": {
                    "priority": "high",
                },
            },
        })
    }

    /// Send a wake ping to `token` in `project_id`, authorised by
    /// `access_token` (an `OAuth2` token minted from the project's
    /// service account, see [`FcmServiceAccount`]). Returns the
    /// FCM message name (`projects/…/messages/…`) on success.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or FCM rejects it
    /// (for example an expired access token, an unknown token, or
    /// a project that does not exist).
    pub async fn send_wake_v1(
        &self,
        project_id: &str,
        access_token: &str,
        token: &str,
        ping: &[u8],
    ) -> Result<String, PushError> {
        if access_token.is_empty() {
            return Err(PushError::FcmCredentialsMissing(
                "no OAuth2 access token supplied for the FCM v1 send".to_string(),
            ));
        }
        crate::PushEndpoint::validate_fcm(project_id, token)?;
        let body = Self::wake_message_body(token, ping);
        let response = self
            .client
            .post(fcm_v1_send_url(&self.base_url, project_id))
            .bearer_auth(access_token)
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            let value: serde_json::Value = response.json().await.unwrap_or_default();
            return Ok(value
                .get("name")
                .and_then(|name| name.as_str())
                .unwrap_or_default()
                .to_string());
        }
        let body_text = response.text().await.unwrap_or_default();
        let body_text: String = body_text.chars().take(500).collect();
        Err(PushError::Rejected {
            status: status.as_u16(),
            body: body_text,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("formatting into a String is infallible");
    }
    out
}

/// A Google service-account JSON key (the file downloaded from
/// Google Cloud Console → IAM → Service Accounts → Keys). This is
/// the *sender-side* credential for FCM v1: whoever holds it can
/// mint `OAuth2` tokens for the project and send pushes to every
/// device registered to that project. It must never be published
/// in an invite or a DHT record — only ever handed to a contact
/// directly, over the encrypted P2P session, if the owner chooses
/// to — and it must never be logged (the private key is redacted
/// from `Debug`).
#[derive(Clone, Deserialize)]
pub struct FcmServiceAccount {
    /// Firebase / GCP project id.
    pub project_id: String,
    /// Service-account email (`…@….iam.gserviceaccount.com`).
    pub client_email: String,
    /// PEM-encoded RSA private key (`-----BEGIN PRIVATE KEY-----`).
    pub private_key: SecretString,
    /// `OAuth2` token endpoint; defaults to Google's when absent.
    #[serde(default)]
    pub token_uri: Option<String>,
}

impl std::fmt::Debug for FcmServiceAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcmServiceAccount")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("private_key", &"<redacted>")
            .field("token_uri", &self.token_uri)
            .finish()
    }
}

/// A minted `OAuth2` access token: short-lived (Google issues 1 h),
/// bearer for one FCM v1 send.
/// `Debug` is redacted and the bearer token is zeroized on drop.
#[derive(Clone)]
pub struct AccessToken {
    /// The bearer token value.
    pub token: SecretString,
    /// When it stops being valid (local estimate).
    pub expires_at: std::time::Instant,
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessToken")
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl AccessToken {
    /// Whether the token is still usable, with a 60 s safety
    /// margin so a token that expires mid-send is not used.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        std::time::Instant::now() + std::time::Duration::from_secs(60) < self.expires_at
    }
}

impl FcmServiceAccount {
    /// Parse a service-account JSON key file.
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidCredential`] when the JSON is
    /// not a service-account key (missing project id, email, or
    /// private key).
    pub fn from_json(json: &str) -> Result<Self, PushError> {
        let account: Self = serde_json::from_str(json).map_err(|e| {
            PushError::InvalidCredential(format!("service-account JSON does not parse: {e}"))
        })?;
        if account.project_id.is_empty()
            || account.client_email.is_empty()
            || account.private_key.is_empty()
        {
            return Err(PushError::InvalidCredential(
                "service-account JSON is missing project_id, client_email or private_key"
                    .to_string(),
            ));
        }
        Ok(account)
    }

    /// Build the signed JWT (`assertion`) for the `OAuth2` token
    /// exchange: header `{"alg":"RS256","typ":"JWT"}`, claims
    /// `iss` = client email, `scope` = FCM, `aud` = token URI,
    /// `iat` / `exp` = now / now+3600. RS256 is PKCS#1 v1.5 with
    /// SHA-256 (RFC 7518 §3.3). Pure and deterministic given the
    /// time, so it is unit-tested (including signature
    /// verification against the public key).
    ///
    /// # Errors
    ///
    /// Returns [`PushError::InvalidCredential`] when the private
    /// key is not a parseable PKCS#8 RSA key.
    pub fn build_assertion_jwt(&self, now_unix: u64) -> Result<String, PushError> {
        use rsa::pkcs1v15::SigningKey;
        use rsa::sha2::Sha256;
        use rsa::signature::SignatureEncoding as _;
        use rsa::signature::Signer as _;
        use rsa::{PrivateKey, pkcs8::DecodePrivateKey};

        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": FCM_OAUTH2_SCOPE,
            "aud": self.token_uri.as_deref().unwrap_or(GOOGLE_OAUTH2_TOKEN_URL),
            "exp": now_unix + 3600,
            "iat": now_unix,
        });
        let claims =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|e| {
                PushError::InvalidCredential(format!("cannot encode JWT claims: {e}"))
            })?);
        let signing_input = format!("{header}.{claims}");
        let key = PrivateKey::from_pkcs8_pem(&self.private_key).map_err(|e| {
            PushError::InvalidCredential(format!("service-account private key does not parse: {e}"))
        })?;
        let signing_key = SigningKey::<Sha256>::new(key);
        let signature = signing_key.sign(signing_input.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signing_input}.{signature}"))
    }

    /// Mint an `OAuth2` access token: build the assertion JWT and
    /// exchange it at the token endpoint
    /// (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
    /// The token is good for 1 h; the caller should cache it
    /// until [`AccessToken::is_valid`] fails.
    ///
    /// # Errors
    ///
    /// Returns an error when the key does not parse, the exchange
    /// fails, or Google rejects the assertion.
    pub async fn mint_access_token(
        &self,
        client: &reqwest::Client,
    ) -> Result<AccessToken, PushError> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| PushError::InvalidCredential(format!("system clock is broken: {e}")))?
            .as_secs();
        let assertion = self.build_assertion_jwt(now_unix)?;
        let token_uri = self
            .token_uri
            .clone()
            .unwrap_or_else(|| GOOGLE_OAUTH2_TOKEN_URL.to_string());
        let response = client
            .post(token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body: String = response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect();
            return Err(PushError::Rejected {
                status: status.as_u16(),
                body,
            });
        }
        let value: serde_json::Value = response.json().await?;
        let token = value
            .get("access_token")
            .and_then(|token| token.as_str())
            .ok_or_else(|| {
                PushError::InvalidCredential(
                    "OAuth2 token endpoint returned no access_token".to_string(),
                )
            })?
            .to_string();
        let expires_in = value
            .get("expires_in")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(3600);
        Ok(AccessToken {
            token: token.into(),
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(expires_in),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER_ID_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Throwaway 2048-bit RSA key, generated for these tests
    /// only — never a real service-account key. This crate has
    /// no `rand` dependency (workspace `rand` 0.10 `SysRng` is
    /// not wired here), and rsa 0.10 key generation wants a
    /// `rand_core` `TryCryptoRng`, so the key is embedded and
    /// parsed instead of generated at runtime.
    const TEST_RSA_PRIVATE_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDQNY5tk4zQA2UQ
0IC3Tt7sUWPYN63SNIHSvbaKu92d5iFZWAx3iI/iuENzA2gsjiaozRHmD5Ns1/9a
UUalQH/nBOTTQN07SVBiIpf0TFKQpUF2bc7qTbTOKPyTuz10P9uuV8nOm9bKzfZk
2TOVGR9c/8fZt23WBg7mBV3czp8RfVS6rvqsCNzrBgc78Uo+X/vlZFKCWCif8zBv
qngSpmIVtbVZuNVlpsGvczqAzIwyjC9jP5ksaJOtKu3CD76PzPdMaSh0iyhVu8uT
HTPCQd07JV/iEOnjqd/FZRv/U1DN3lLAKaxtL9lvw9LzSKDQIvGyhP9CbjHY+gB1
ZyTdFH4lAgMBAAECgf9alhPviAg48tHcLj8gHaKia8bVp2PlZxnR4b4BgmeTG/ls
BFqJnATnw2qJ+4T2CiWVqiitUP20rg2PbVhBRTs/NEjUzS7uHzIOzjBUHHyM2971
pOyshCgB2Bucu3jBUAc7ys8muTHTf4BYIvtWo0bSrK3wfYIXNQBtW8Fsx9HXA84K
i23dVM0d79kHteF7Zqh39sc4HwSEVMciRR/5UHIreARg+uhGcwW63/phc4sI0voC
Pn2UNWm9qgK8tXhdlyzdCpx20WJ11M4CRthrPsETPdLhSBm34imw1QDaep+pxkvg
+EwVX01LpIMLxoiRJLKLlVBb2B1fSoP0AcB6t7kCgYEA9l1PQV9Nm0zpQVSCKnrH
am8bhEvl4GsuhZvLqY7RxvQaNglu9PNWoCfUWa6WpiLDBwVRLmqLCgi9kXpfI6zn
6BUFvhuhyNqNrQpkrbVN3FS47vopl0vE+lB9yhJdyEwG7uMlGzH6Osj313w/5Loi
tguDVj+lZpNkWYpqtQc0sMkCgYEA2Fo45MD6Yb1krhid0nL6WqY+8dElqiWGwbFC
RL+Hl8uWUit+wee8zBnOkTAPDPFWQsIa8CxPOnZn/Ew7VVZtGPcvDz8q03yuvzEe
SgqlgkzJ3BQBjLQpbD5tdPmduIweSNqhx7I9ANLYHfUjCLIjM3L/Ff6mB1ui2fJB
PkaqzH0CgYEA3NrTVPhZuxIcvQtEUU6V/I00LspXfnK3VuFOl2dIGcH0yWJ1jLOk
gZiTHf6MYM0i5uVWXHT4xfsF7ie0qGe10fEen8lnpIaAoZKCpNK2xQFSdDHhHRe4
sul7iq4iUpANWxRXzGRmPVKyFAP3x1UyDt6NU8Fkxmr1d+vFMxoNmzkCgYA5ILGv
LYmvr0vbcKKTxEp5DzbFsX0pjVkk4gJmltBd86MQtW12FBPVLOdPjQocV8l4PTrR
ulF9VXClvRdZtEWAdxyVAQ/04hJeZ8Dguijz3ATdOOcj2Rqq+1z5q0PLTCxe/mQD
j/vtsL7iQi1rCWakGjRjAWejv72joQU7RXuqHQKBgQDpz8U6dLlKIAdnBsCVUa9Z
VKwi/gD40BGYRq9XkcYOuAnpnPosLmReDeTyEAWR3hUt+urZ3iuITE6P5mqrgPUK
Ju2uuhDqy8jt9dlyOdR5vr/NxHpIC2+Jbf67lePf+dWdN9tiowXSkrfqv4fBr90d
ckfDrS5ydmccK35nHTT69g==
-----END PRIVATE KEY-----";

    #[test]
    fn wake_message_body_is_data_only() {
        let ping = crate::WakePing::encode(SENDER_ID_HEX).unwrap();
        let body = FcmSender::wake_message_body("some-token", &ping);
        // No `notification` field anywhere: FCM must never render
        // anything and must never see message content.
        assert!(body.get("message").unwrap().get("notification").is_none());
        let data = body.get("message").unwrap().get("data").unwrap();
        assert_eq!(
            data.get("aether_wake").unwrap().as_str().unwrap(),
            hex_encode(&ping)
        );
        assert_eq!(
            body.get("message")
                .unwrap()
                .get("android")
                .unwrap()
                .get("priority")
                .unwrap(),
            "high"
        );
        // And the ping itself carries only the sender id.
        assert_eq!(crate::WakePing::decode(&ping).unwrap(), SENDER_ID_HEX);
    }

    #[test]
    fn fcm_token_validation() {
        assert!(FcmToken::new("proj", "token123").is_ok());
        assert!(FcmToken::new("", "token123").is_err());
        assert!(FcmToken::new("proj", "").is_err());
        assert!(FcmToken::new("proj", "bad token").is_err());
        assert!(FcmToken::new("proj:ect", "token").is_err());
        // Real registration tokens contain a colon.
        assert!(FcmToken::new("proj", "instance:APA91bToken").is_ok());
        // The project id lands in the send URL path: no breakers.
        for bad in ["a/b", "a?b", "a#b", "a%b", "../x"] {
            assert!(FcmToken::new(bad, "token").is_err(), "{bad}");
        }
    }

    /// The FCM v1 send POSTs exactly the data-only body with a
    /// Bearer token, against a local stand-in for Google. The
    /// stand-in also proves the URL shape
    /// `{base}/projects/{project}/messages:send`.
    #[tokio::test]
    async fn send_wake_v1_posts_data_only_with_bearer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = b"{\"name\":\"projects/p/messages/m123\"}";
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        String::from_utf8_lossy(body)
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            request
        });
        let ping = crate::WakePing::encode(SENDER_ID_HEX).unwrap();
        let sender = FcmSender::with_base_url(reqwest::Client::new(), &format!("http://{addr}/v1"));
        let name = sender
            .send_wake_v1("my-project", "access-token-123", "device-token-abc", &ping)
            .await
            .unwrap();
        assert_eq!(name, "projects/p/messages/m123");
        let request = server.await.unwrap();
        assert!(
            request.starts_with("POST /v1/projects/my-project/messages:send HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("authorization: Bearer access-token-123\r\n"),
            "{request}"
        );
        // The JSON body is data-only: no `notification` key, the
        // wake ping as hex in `data.aether_wake`, high priority.
        let body_start = request.find("\r\n\r\n").unwrap() + 4;
        let body: serde_json::Value = serde_json::from_str(&request[body_start..]).unwrap();
        assert_eq!(body["message"]["token"], "device-token-abc", "{request}");
        assert!(body["message"].get("notification").is_none(), "{request}");
        assert_eq!(
            body["message"]["data"]["aether_wake"],
            hex_encode(&ping),
            "{request}"
        );
        assert_eq!(body["message"]["android"]["priority"], "high", "{request}");
    }

    /// The `OAuth2` mint exchanges the assertion JWT at the token
    /// endpoint and returns the access token, against a local
    /// stand-in. The stand-in checks the request is the
    /// jwt-bearer grant with a three-part JWT assertion.
    #[tokio::test]
    async fn mint_access_token_exchanges_the_jwt() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body =
                b"{\"access_token\":\"ya29.test\",\"expires_in\":3600,\"token_type\":\"Bearer\"}";
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        String::from_utf8_lossy(body)
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            request
        });
        let pem = TEST_RSA_PRIVATE_KEY_PEM.to_string();
        let account = FcmServiceAccount {
            project_id: "test-project".to_string(),
            client_email: "test@test-project.iam.gserviceaccount.com".to_string(),
            private_key: pem.into(),
            token_uri: Some(format!("http://{addr}/token")),
        };
        let token = account
            .mint_access_token(&reqwest::Client::new())
            .await
            .unwrap();
        assert_eq!(token.token, "ya29.test");
        assert!(token.is_valid());
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /token HTTP/1.1\r\n"), "{request}");
        assert!(
            request.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"),
            "{request}"
        );
        let body_start = request.find("\r\n\r\n").unwrap() + 4;
        let body = &request[body_start..];
        // The assertion is base64url + dots, all unreserved in
        // form encoding, so it appears verbatim after `assertion=`.
        let assertion = body
            .split("assertion=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        assert_eq!(assertion.split('.').count(), 3, "{assertion}");
    }

    /// Generate a fresh RSA key, mint a JWT, and verify the
    /// signature against the public key — the RS256 construction
    /// is correct, not just well-formed.
    #[test]
    fn assertion_jwt_verifies_against_the_public_key() {
        use base64::Engine as _;
        use rsa::pkcs1v15::VerifyingKey;

        use rsa::sha2::Sha256;

        use rsa::signature::Verifier as _;
        use rsa::{PrivateKey, pkcs8::DecodePrivateKey};

        let private = PrivateKey::from_pkcs8_pem(TEST_RSA_PRIVATE_KEY_PEM).unwrap();
        let pem = TEST_RSA_PRIVATE_KEY_PEM.to_string();
        let account = FcmServiceAccount {
            project_id: "test-project".to_string(),
            client_email: "test@test-project.iam.gserviceaccount.com".to_string(),
            private_key: pem.into(),
            token_uri: Some(GOOGLE_OAUTH2_TOKEN_URL.to_string()),
        };
        let now = 1_800_000_000u64;
        let jwt = account.build_assertion_jwt(now).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "RS256");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], account.client_email);
        assert_eq!(claims["scope"], FCM_OAUTH2_SCOPE);
        assert_eq!(claims["exp"], now + 3600);
        assert_eq!(claims["iat"], now);
        // Verify the signature with the public key.
        let verifying = VerifyingKey::<Sha256>::new(private.to_public_key());
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let signature =
            rsa::pkcs1v15::Signature::from_bytes_with_max_len(&sig_bytes, sig_bytes.len()).unwrap();
        verifying
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .unwrap();
        // And the parse path rejects a bad key file.
        assert!(FcmServiceAccount::from_json("{}").is_err());
        assert!(
            FcmServiceAccount::from_json(
                r#"{"project_id":"p","client_email":"e","private_key":"not a key"}"#
            )
            .is_ok()
        );
        let bad_key = FcmServiceAccount {
            project_id: "p".to_string(),
            client_email: "e".to_string(),
            private_key: "not a key".into(),
            token_uri: None,
        };
        assert!(bad_key.build_assertion_jwt(now).is_err());
    }
}
