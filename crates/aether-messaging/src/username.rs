//! Signal-style usernames, serverless edition.
//!
//! Signal usernames (`name.42`) are registered on Signal's
//! server, which enforces global uniqueness and resolves a
//! username to an account. Aether has no server, so the honest
//! equivalent is:
//!
//! - A username is a *local claim*: `name.discriminator`,
//!   validated with Signal's rules. Nobody can stop two people
//!   choosing `imran.42`; the discriminator plus the identity
//!   fingerprint in the link/QR is what disambiguates, exactly
//!   like a safety number does.
//! - Discovery privacy ([`UsernamePrivacy`]) decides how the
//!   claim is published:
//!   - `Everyone`: published to the public DHT under a salt
//!     derived from the username, so anyone who knows the exact
//!     `name.42` can resolve it to the invite/fingerprint.
//!     This is the only mode where a bare username finds you.
//!   - `ContactsOnly`: never published. The username travels
//!     only inside the QR/link you hand out and to accepted
//!     contacts; a stranger typing your username finds nothing.
//!   - `Nobody`: not published and not shown; the QR/link
//!     carries the plain invite with no username.
//! - The share link (`aether://u/name.42?invite=...`) and its
//!   QR code carry the username *and* the full invite
//!   (endpoint id + identity fingerprint), so scanning/adding
//!   from a link is verified the same way the existing invite
//!   QR is — the username is a human label, never the trust
//!   anchor. A bare username with no invite can only be
//!   resolved through the DHT in `Everyone` mode, and the
//!   resolved fingerprint must still be safety-number checked
//!   before trusting it (a squatter can publish the same name).
//!
//! Changing or deleting the username is always allowed
//! (Signal-style); old links keep working as plain invites
//! because the invite inside them is unchanged, they just stop
//! matching the current username.

use serde::{Deserialize, Serialize};

/// Minimum username name length (Signal rule).
pub const USERNAME_MIN_LEN: usize = 3;
/// Maximum username name length: the DHT claim carries the
/// full `name.discriminator` in a `u8` length field, so
/// 245 + '.' + a 9-digit discriminator = 255 is the wire max.
pub const USERNAME_MAX_LEN: usize = 245;
/// Link prefix; the link string is what QR codes encode.
pub const USERNAME_LINK_PREFIX: &str = "aether://u/";

/// Why a username was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsernameError {
    /// Name shorter than [`USERNAME_MIN_LEN`].
    TooShort,
    /// Name longer than [`USERNAME_MAX_LEN`].
    TooLong,
    /// Characters other than lowercase letters, digits, `_`.
    BadCharacters,
    /// Name must start with a letter or underscore.
    BadStart,
    /// Discriminator missing or not 2+ digits.
    BadDiscriminator,
    /// Not a username or username link at all.
    Malformed,
}

impl UsernameError {
    /// Human message (English; the app localises status lines).
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooShort => "Username must be at least 3 characters.",
            Self::TooLong => "Username must be at most 245 characters.",
            Self::BadCharacters => {
                "Username can only use lowercase letters, numbers and underscores."
            }
            Self::BadStart => "Username must start with a letter or underscore.",
            Self::BadDiscriminator => {
                "Username needs a discriminator like .42 (at least two digits)."
            }
            Self::Malformed => "That is not a valid username or username link.",
        }
    }
}

/// A validated Signal-style username: `name.discriminator`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Username {
    /// Lowercase name part, 3–245 chars of `[a-z0-9_]`.
    pub name: String,
    /// Numeric discriminator, at least two digits (`42`, `07`).
    pub discriminator: String,
}

impl Username {
    /// Validate a name + discriminator pair. The name is
    /// lowercased first (Signal usernames are case-insensitive;
    /// storing one canonical form keeps DHT salts stable).
    ///
    /// # Errors
    /// Returns the specific [`UsernameError`] rule violated.
    pub fn new(name: &str, discriminator: &str) -> Result<Self, UsernameError> {
        let name = name.trim().to_ascii_lowercase();
        if name.chars().count() < USERNAME_MIN_LEN {
            return Err(UsernameError::TooShort);
        }
        if name.chars().count() > USERNAME_MAX_LEN {
            return Err(UsernameError::TooLong);
        }
        let mut chars = name.chars();
        let first = chars.next().unwrap_or_default();
        if !(first.is_ascii_lowercase() || first == '_') {
            return Err(UsernameError::BadStart);
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(UsernameError::BadCharacters);
        }
        if discriminator.len() < 2
            || discriminator.len() > 9
            || !discriminator.chars().all(|c| c.is_ascii_digit())
        {
            return Err(UsernameError::BadDiscriminator);
        }
        Ok(Self {
            name,
            discriminator: discriminator.to_string(),
        })
    }

    /// Parse `name.42` (a leading `@` is accepted and dropped,
    /// as people copy usernames that way).
    ///
    /// # Errors
    /// Returns the specific [`UsernameError`] rule violated.
    pub fn parse(text: &str) -> Result<Self, UsernameError> {
        let text = text.trim().trim_start_matches('@');
        let (name, discriminator) = text.rsplit_once('.').ok_or(UsernameError::Malformed)?;
        Self::new(name, discriminator)
    }

    /// Pick a discriminator from caller entropy (Signal assigns
    /// one at random; here the app feeds CSPRNG bytes). Always
    /// two digits, `01`–`99`, never `00`.
    #[must_use]
    pub fn discriminator_from_entropy(entropy: &[u8]) -> String {
        let mut acc: u32 = 0;
        for byte in entropy {
            acc = acc.wrapping_mul(31).wrapping_add(u32::from(*byte));
        }
        format!("{:02}", acc % 99 + 1)
    }

    /// DHT record salt for `Everyone`-mode publication: anyone
    /// who knows the exact username derives the same salt and
    /// can look the claim up; the salt alone reveals nothing
    /// about the identity behind it.
    #[must_use]
    pub fn dht_salt(&self) -> Vec<u8> {
        aether_crypto::hash::blake3_hex(format!("aether username v1\0{self}").as_bytes())
            .into_bytes()
    }
}

impl std::fmt::Display for Username {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.name, self.discriminator)
    }
}

/// Who can find/see the username (Signal privacy picker).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsernamePrivacy {
    /// Published to the DHT; a bare username resolves to us.
    Everyone,
    /// Only in the QR/link we hand out and to contacts.
    #[default]
    ContactsOnly,
    /// Never published, never shown.
    Nobody,
}

impl UsernamePrivacy {
    /// Stored settings string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::ContactsOnly => "contacts_only",
            Self::Nobody => "nobody",
        }
    }

    /// Parse the stored settings string (unknown = contacts,
    /// the safe default — never silently public).
    #[must_use]
    pub fn from_stored(text: &str) -> Self {
        match text {
            "everyone" => Self::Everyone,
            "nobody" => Self::Nobody,
            _ => Self::ContactsOnly,
        }
    }

    /// Whether the claim may be published to the public DHT.
    #[must_use]
    pub const fn may_publish_dht(self) -> bool {
        matches!(self, Self::Everyone)
    }

    /// Whether the username may be shown to this peer / in a
    /// link handed to them.
    #[must_use]
    pub const fn may_show(self, is_contact: bool) -> bool {
        match self {
            Self::Everyone => true,
            Self::ContactsOnly => is_contact,
            Self::Nobody => false,
        }
    }
}

/// Percent-encode the invite for the link query (invite text
/// contains `@`, `#`, `:` which must not break parsing).
fn encode_query(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn decode_query(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Build the shareable username link (QR-encode this exact
/// string). Carries the full invite so adding from the link is
/// fingerprint-verified, not username-trusted.
#[must_use]
pub fn username_link(username: &Username, invite_text: &str) -> String {
    format!(
        "{USERNAME_LINK_PREFIX}{username}?invite={}",
        encode_query(invite_text)
    )
}

/// A parsed username link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameLink {
    /// The username the link claims.
    pub username: Username,
    /// The full invite inside the link (the trust anchor).
    pub invite_text: String,
}

/// Parse a username link. Returns `None` for anything that is
/// not a well-formed link with a valid username and a
/// non-empty invite.
///
/// # Errors
/// Returns [`UsernameError::Malformed`] for non-links, or the
/// specific rule a link's username violates.
pub fn parse_username_link(text: &str) -> Result<UsernameLink, UsernameError> {
    let rest = text
        .trim()
        .strip_prefix(USERNAME_LINK_PREFIX)
        .ok_or(UsernameError::Malformed)?;
    let (username_text, query) = rest.split_once('?').ok_or(UsernameError::Malformed)?;
    let username = Username::parse(username_text)?;
    let invite = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("invite="))
        .and_then(decode_query)
        .filter(|invite| !invite.trim().is_empty())
        .ok_or(UsernameError::Malformed)?;
    Ok(UsernameLink {
        username,
        invite_text: invite,
    })
}

/// True when `text` is a username link (vs a bare username or
/// a plain invite) — the add-contact path tries link first,
/// then bare username, then plain invite.
#[must_use]
pub fn is_username_link(text: &str) -> bool {
    text.trim().starts_with(USERNAME_LINK_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_rules_enforced() {
        assert!(Username::new("imran", "42").is_ok());
        assert!(Username::new("_imran_7", "07").is_ok());
        assert_eq!(Username::new("im", "42"), Err(UsernameError::TooShort));
        assert_eq!(
            Username::new(&"a".repeat(246), "42"),
            Err(UsernameError::TooLong)
        );
        assert_eq!(
            Username::new("imran!", "42"),
            Err(UsernameError::BadCharacters)
        );
        assert_eq!(Username::new("7imran", "42"), Err(UsernameError::BadStart));
        assert_eq!(
            Username::new("imran", "4"),
            Err(UsernameError::BadDiscriminator)
        );
        assert_eq!(
            Username::new("imran", "4a"),
            Err(UsernameError::BadDiscriminator)
        );
        // Case-insensitive canonical form.
        assert_eq!(
            Username::parse("@Imran.42").unwrap().to_string(),
            "imran.42"
        );
        assert_eq!(Username::parse("imran"), Err(UsernameError::Malformed));
    }

    #[test]
    fn discriminator_always_two_digits_never_zero() {
        for seed in 0u8..=255 {
            let d = Username::discriminator_from_entropy(&[seed, seed.wrapping_mul(7)]);
            assert_eq!(d.len(), 2);
            assert_ne!(d, "00");
        }
    }

    #[test]
    fn link_round_trips_invite_with_special_chars() {
        let username = Username::parse("imran.42").unwrap();
        let invite = "aether2:abcd@192.168.0.5:42420,10.0.0.2:42420#ff00aa";
        let link = username_link(&username, invite);
        assert!(is_username_link(&link));
        let parsed = parse_username_link(&link).unwrap();
        assert_eq!(parsed.username, username);
        assert_eq!(parsed.invite_text, invite);
        assert!(parse_username_link("imran.42").is_err());
        assert!(parse_username_link("aether://u/imran.42").is_err());
        assert!(parse_username_link("aether://u/im.42?invite=x").is_err());
    }

    #[test]
    fn privacy_semantics() {
        assert!(UsernamePrivacy::Everyone.may_publish_dht());
        assert!(!UsernamePrivacy::ContactsOnly.may_publish_dht());
        assert!(!UsernamePrivacy::Nobody.may_publish_dht());
        assert!(UsernamePrivacy::Everyone.may_show(false));
        assert!(UsernamePrivacy::ContactsOnly.may_show(true));
        assert!(!UsernamePrivacy::ContactsOnly.may_show(false));
        assert!(!UsernamePrivacy::Nobody.may_show(true));
        // Unknown stored value never becomes public.
        assert_eq!(
            UsernamePrivacy::from_stored("garbage"),
            UsernamePrivacy::ContactsOnly
        );
    }

    #[test]
    fn dht_salt_stable_and_username_bound() {
        let a = Username::parse("imran.42").unwrap();
        let b = Username::parse("imran.43").unwrap();
        assert_eq!(a.dht_salt(), a.dht_salt());
        assert_ne!(a.dht_salt(), b.dht_salt());
        assert!(a.dht_salt().len() <= 64, "BEP44 salt cap");
    }
}
