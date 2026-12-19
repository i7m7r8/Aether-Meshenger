//! A secret held as text: wiped on drop, redacted in `Debug`,
//! and transparent in serde so wire / store formats do not
//! change when a plain `String` field becomes a
//! [`SecretString`].
//!
//! Use this for every serde-carried secret string (call
//! secrets, join secrets, one-time tokens, TURN credentials,
//! push tokens, service-account private keys). A plain
//! `String` field in a `#[derive(Serialize, Deserialize)]`
//! struct has three failure modes this type closes:
//!
//! - derived `Debug` on the containing struct prints the
//!   secret (this type's `Debug` never does);
//! - drop frees the buffer without wiping it, so the secret
//!   lingers in freed heap (this type zeroizes on drop via
//!   [`Zeroizing`]);
//! - nothing in the type system marks the field as secret,
//!   so the next audit has to rediscover it by name.
//!
//! Honest limits: serialising necessarily copies the secret
//! into the output buffer (the caller's buffer to wipe), and
//! deserialisers may copy internally before handing us the
//! `String` we wrap. Equality is constant-time over the
//! bytes for equal-length inputs; length itself is not
//! hidden. There is deliberately no `Display` impl, so a
//! secret cannot reach a log line through `{}` formatting.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

/// A secret string, wiped on drop and redacted in `Debug`.
/// Serialises and deserialises exactly like the inner
/// `String`, so existing wire and store payloads parse
/// unchanged.
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wrap an owned secret string. The allocation is moved,
    /// not copied.
    #[must_use]
    pub fn new(secret: String) -> Self {
        Self(Zeroizing::new(secret))
    }

    /// Borrow the secret text. Named explicitly so every
    /// exposure site is greppable.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Whether the secret is empty (unset credential).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([redacted])")
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(secret: String) -> Self {
        Self::new(secret)
    }
}

impl From<&str> for SecretString {
    fn from(secret: &str) -> Self {
        Self::new(secret.to_string())
    }
}

impl From<Zeroizing<String>> for SecretString {
    fn from(secret: Zeroizing<String>) -> Self {
        Self(secret)
    }
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Constant-time byte equality (length difference folded in;
/// the loop always runs over the longer input).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        ct_eq(self.0.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        ct_eq(self.0.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<String> for SecretString {
    fn eq(&self, other: &String) -> bool {
        ct_eq(self.0.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<SecretString> for str {
    fn eq(&self, other: &SecretString) -> bool {
        ct_eq(self.as_bytes(), other.0.as_bytes())
    }
}

impl PartialEq<SecretString> for &str {
    fn eq(&self, other: &SecretString) -> bool {
        ct_eq(self.as_bytes(), other.0.as_bytes())
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::SecretString;

    #[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    struct Frame {
        kind: String,
        secret: SecretString,
        #[serde(default)]
        maybe: Option<SecretString>,
    }

    #[test]
    fn serde_wire_format_is_plain_string() {
        // Payload written by a build with a plain `String`
        // field must parse, and ours must serialise to the
        // identical bytes.
        let legacy = r#"{"kind":"k","secret":"hunter2","maybe":"tok"}"#;
        let frame: Frame = serde_json::from_str(legacy).expect("legacy payload parses");
        assert_eq!(frame.secret.expose_secret(), "hunter2");
        assert_eq!(
            frame.maybe.as_ref().map(SecretString::expose_secret),
            Some("tok")
        );
        assert_eq!(serde_json::to_string(&frame).expect("serialises"), legacy);
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let frame = Frame {
            kind: "k".to_string(),
            secret: SecretString::new("hunter2".to_string()),
            maybe: None,
        };
        let printed = format!("{frame:?}");
        assert!(!printed.contains("hunter2"), "leaked: {printed}");
        assert!(printed.contains("[redacted]"));
    }

    #[test]
    fn equality_and_default() {
        assert_eq!(SecretString::default().expose_secret(), "");
        assert!(SecretString::default().is_empty());
        assert_eq!(SecretString::from("abc"), SecretString::from("abc"));
        assert_ne!(SecretString::from("abc"), SecretString::from("abd"));
        assert_ne!(SecretString::from("abc"), SecretString::from("abcd"));
        assert_eq!(SecretString::from("abc"), "abc");
    }
}
