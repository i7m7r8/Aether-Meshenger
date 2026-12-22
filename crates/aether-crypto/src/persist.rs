//! Encrypted at-rest storage for an [`Identity`].
//!
//! [`IdentityStore::load_or_create`] returns the identity stored in a
//! directory, creating and storing a fresh one when there is none yet,
//! so a second open of the same directory returns the same identity.
//!
//! The identity bytes ([`Identity::to_bytes`]) are encrypted with
//! ChaCha20-Poly1305 under a 32-byte file key with AAD
//! `b"aether identity v1"`. That file key comes from the OS keychain
//! (service `"aether"`, account `"identity-key"`) when one is available,
//! and otherwise is derived from the passphrase with Argon2id. The
//! encrypted file is `<dir>/identity.enc`, laid out as:
//! ```text
//! magic "YZENC1" (6 bytes) || salt (16 bytes) || AEAD output
//! (nonce 12 bytes || ciphertext || tag 16 bytes)
//! ```
//! The salt is only used for the passphrase-derived key; files created
//! with a keychain key carry a random salt that is ignored on load.
//!
//! When the keychain holds a key but the file was created with a
//! passphrase (for example a keychain became available after the
//! identity was created), loading falls back to the passphrase, so an
//! identity created either way stays openable.
//!
//! The converse does not hold: a file created with a keychain key
//! cannot be opened with a passphrase, because the passphrase-derived
//! key is unrelated to the random key stored in the keychain. Deleting
//! the keychain entry therefore orphans a keychain-created file. That
//! is exactly what happened to the passphrase round-trip test on
//! macOS (CI run #100): on macOS a keychain is available, so the file
//! was created under a random keychain key, and the test's
//! `delete_keychain_entry()` then removed the only key that could open
//! it. On Linux there is no keychain, so the file was created with the
//! passphrase-derived key all along and the test passed. Tests must
//! therefore never mix the two key sources in one store: the
//! passphrase test runs with the keychain disabled outright (see the
//! test-only `load_or_create_passphrase_only` helper), and
//! the keychain test uses a unique service name per run so no stale
//! entry from an earlier run can leak in.

use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::aead::{decrypt, encrypt};
use crate::{CryptoError, Identity, Result};

/// Keychain service name for the identity file key.
const SERVICE: &str = "aether";
/// Keychain account name for the identity file key.
const ACCOUNT: &str = "identity-key";
/// File name of the encrypted identity inside the store directory.
const FILE_NAME: &str = "identity.enc";
/// Magic bytes at the start of an encrypted identity file.
const FILE_MAGIC: &[u8; 6] = b"YZENC1";
/// Length of the Argon2id salt stored in the identity file.
const SALT_LEN: usize = 16;
/// AAD bound to the encrypted identity bytes.
const FILE_KEY_AAD: &[u8] = b"aether identity v1";

/// Which OS keychain entry, if any, may supply the identity file key.
///
/// Production always uses [`KeychainScope::DEFAULT`]. The other
/// constructors exist so tests can isolate one key source from the
/// other: a passphrase test must never see a keychain key (on a
/// machine with a keychain, a file created under a keychain key
/// cannot be opened with a passphrase), and a keychain test must
/// never see another run's entry. They are `#[cfg(test)]`-only —
/// compiled out of production builds entirely, not merely unused
/// there — and the field is private, so no production caller can
/// bypass the keychain or point the identity key at an arbitrary
/// keychain entry.
struct KeychainScope {
    /// The service/account pair to consult, or `None` when the
    /// keychain is disabled for this operation.
    entry: Option<(Cow<'static, str>, Cow<'static, str>)>,
}

impl KeychainScope {
    /// The production entry: service `"aether"`, account
    /// `"identity-key"`.
    const DEFAULT: Self = Self {
        entry: Some((Cow::Borrowed(SERVICE), Cow::Borrowed(ACCOUNT))),
    };

    /// Do not consult the OS keychain at all; the passphrase is the
    /// only key source.
    #[cfg(test)]
    const fn disabled() -> Self {
        Self { entry: None }
    }

    /// A caller-supplied service/account pair.
    #[cfg(test)]
    fn scoped(service: &str, account: &str) -> Self {
        Self {
            entry: Some((
                Cow::Owned(service.to_string()),
                Cow::Owned(account.to_string()),
            )),
        }
    }

    /// The service/account pair to consult, or `None` when the
    /// keychain is disabled for this operation.
    fn entry(&self) -> Option<(&str, &str)> {
        self.entry
            .as_ref()
            .map(|(service, account)| (&**service, &**account))
    }
}

/// What the OS keychain reported about the identity file key.
enum Keychain {
    /// A 32-byte file key was read from the OS keychain.
    Key(Zeroizing<[u8; 32]>),
    /// The keychain works but holds no entry yet.
    Empty,
    /// No usable keychain (no store, locked, or any other failure).
    Unavailable,
}

/// Read the identity file key from the OS keychain, without creating
/// an entry. Any failure is reported as [`Keychain::Unavailable`],
/// except a working-but-empty keychain, which is [`Keychain::Empty`].
fn keychain_status(scope: &KeychainScope) -> Keychain {
    let Some((service, account)) = scope.entry() else {
        return Keychain::Unavailable;
    };
    let Ok(entry) = keyring::Entry::new(service, account) else {
        return Keychain::Unavailable;
    };
    match entry.get_password() {
        Ok(hex) => match hex_decode(&Zeroizing::new(hex)) {
            Some(key) if key.len() == 32 => {
                let key = Zeroizing::new(key);
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&key);
                Keychain::Key(out)
            }
            _ => Keychain::Unavailable,
        },
        Err(keyring::Error::NoEntry) => Keychain::Empty,
        Err(_) => Keychain::Unavailable,
    }
}

/// Store a fresh file key in the OS keychain. Returns whether the
/// store succeeded. With a disabled scope there is nowhere to store
/// the key, so this returns `false` and the caller falls back to the
/// passphrase-derived key.
fn keychain_store_key(key: &[u8; 32], scope: &KeychainScope) -> bool {
    let Some((service, account)) = scope.entry() else {
        return false;
    };
    match keyring::Entry::new(service, account) {
        Ok(entry) => entry.set_password(&Zeroizing::new(hex_encode(key))).is_ok(),
        Err(_) => false,
    }
}

/// Derive a 32-byte file key from a passphrase with Argon2id
/// (19 MiB memory, 2 iterations, 1 lane).
///
/// # Errors
///
/// Returns an error if the Argon2 parameters or derivation fail.
fn derive_file_key(passphrase: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| CryptoError::Other(format!("argon2 parameters rejected: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| CryptoError::Other(format!("argon2 key derivation failed: {e}")))?;
    Ok(key)
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        out.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(out)
}

/// Split an encrypted identity file into its salt and AEAD output.
///
/// # Errors
///
/// Returns an error if the file is too short or has the wrong magic.
fn parse_file(bytes: &[u8]) -> Result<([u8; SALT_LEN], Vec<u8>)> {
    if bytes.len() < FILE_MAGIC.len() + SALT_LEN || &bytes[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err(CryptoError::InvalidInput(
            "bad identity file magic (expected YZENC1)".to_string(),
        ));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[FILE_MAGIC.len()..FILE_MAGIC.len() + SALT_LEN]);
    Ok((salt, bytes[FILE_MAGIC.len() + SALT_LEN..].to_vec()))
}

/// Write an encrypted identity file atomically and without
/// clobbering an existing one.
///
/// The contents go to a fresh temporary file in the same
/// directory, created owner-only (`0600` on Unix) *before* any
/// bytes are written, fsynced, then hard-linked into place:
/// `link` fails if the destination already exists, so two
/// processes racing to create the first identity cannot
/// overwrite each other's file — the loser gets
/// `AlreadyExists` and must load the winner's identity instead
/// of returning a different one that was never stored. A crash
/// mid-write leaves only the temporary file, never a truncated
/// `identity.enc`.
///
/// # Errors
///
/// Returns an error if the temporary file cannot be written or
/// linked into place for a reason other than the destination
/// already existing (reported as [`WriteOutcome::AlreadyExists`]).
enum WriteOutcome {
    /// The file is in place.
    Written,
    /// Another process created the file first; load that one.
    AlreadyExists,
}

fn write_file(path: &Path, salt: &[u8; SALT_LEN], ciphertext: &[u8]) -> Result<WriteOutcome> {
    let mut contents = FILE_MAGIC.to_vec();
    contents.extend_from_slice(salt);
    contents.extend_from_slice(ciphertext);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 8];
    SysRng
        .try_fill_bytes(&mut suffix)
        .map_err(|e| CryptoError::Other(format!("OS random source unavailable: {e}")))?;
    let tmp = dir.join(format!(".identity.enc.tmp-{}", hex_encode(&suffix)));
    let write_tmp = || -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&contents)?;
        file.sync_all()
    };
    if let Err(e) = write_tmp() {
        let _ = fs::remove_file(&tmp);
        return Err(CryptoError::Other(format!(
            "could not write identity file: {e}"
        )));
    }
    let outcome = match fs::hard_link(&tmp, path) {
        Ok(()) => WriteOutcome::Written,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => WriteOutcome::AlreadyExists,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(CryptoError::Other(format!(
                "could not write identity file: {e}"
            )));
        }
    };
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    if matches!(outcome, WriteOutcome::Written) {
        // Persist the directory entry itself, not just the file.
        if let Ok(dir_file) = fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(outcome)
}

/// Encrypted at-rest storage for an [`Identity`] in one directory.
pub struct IdentityStore;

impl IdentityStore {
    /// Load the identity stored in `dir`, or create, store and return
    /// a fresh one when the directory holds no identity yet.
    ///
    /// The file key comes from the OS keychain (service `"aether"`,
    /// account `"identity-key"`) when one is available. Otherwise it
    /// is derived from `passphrase` with Argon2id. When neither the
    /// keychain nor a passphrase is available, this returns an error
    /// telling the caller to supply a passphrase.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created, the stored
    /// identity cannot be decrypted (wrong passphrase or keychain key,
    /// or a corrupt file), or no key source is available.
    pub fn load_or_create(dir: &Path, passphrase: Option<&str>) -> Result<Identity> {
        Self::load_or_create_with_scope(dir, passphrase, &KeychainScope::DEFAULT)
    }

    /// Test-only passphrase path: load or create an identity using
    /// only the passphrase-derived key, never consulting the OS
    /// keychain. This is what makes the passphrase round-trip test
    /// platform-independent: on a machine with a keychain the
    /// production path would create the file under a random keychain
    /// key, which no passphrase can open, so the passphrase path
    /// cannot be exercised through the production entry point there.
    /// Production behaviour is unchanged; this helper only exists in
    /// test builds.
    #[cfg(test)]
    fn load_or_create_passphrase_only(dir: &Path, passphrase: Option<&str>) -> Result<Identity> {
        Self::load_or_create_with_scope(dir, passphrase, &KeychainScope::disabled())
    }

    /// Test-only keychain path under a caller-supplied service and
    /// account, so a test can use a unique entry per run and no stale
    /// entry from an earlier run can leak in.
    #[cfg(test)]
    fn load_or_create_scoped(
        dir: &Path,
        passphrase: Option<&str>,
        service: &str,
        account: &str,
    ) -> Result<Identity> {
        Self::load_or_create_with_scope(dir, passphrase, &KeychainScope::scoped(service, account))
    }

    fn load_or_create_with_scope(
        dir: &Path,
        passphrase: Option<&str>,
        scope: &KeychainScope,
    ) -> Result<Identity> {
        fs::create_dir_all(dir)
            .map_err(|e| CryptoError::Other(format!("could not create identity directory: {e}")))?;
        let path = dir.join(FILE_NAME);
        match fs::read(&path) {
            Ok(bytes) => Self::load_existing(&bytes, passphrase, scope),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::create_new(&path, passphrase, scope)
            }
            Err(e) => Err(CryptoError::Other(format!(
                "could not read identity file: {e}"
            ))),
        }
    }

    fn load_existing(
        bytes: &[u8],
        passphrase: Option<&str>,
        scope: &KeychainScope,
    ) -> Result<Identity> {
        let (salt, ciphertext) = parse_file(bytes)?;
        // The keychain key wins when it decrypts the file. When it does
        // not (for example the file was created with a passphrase before
        // a keychain became available), fall back to the passphrase.
        if let Keychain::Key(key) = keychain_status(scope)
            && let Ok(plain) = decrypt(&key, &ciphertext, FILE_KEY_AAD).map(Zeroizing::new)
            && let Ok(identity) = Identity::from_bytes(&plain)
        {
            return Ok(identity);
        }
        // Keychain decrypt/parse failure falls through to the
        // passphrase: a stale keychain key that happens to
        // decrypt (or a corrupt parse) must not brick an identity
        // the passphrase can still open.
        let passphrase = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            CryptoError::Other(
                "cannot open the stored identity with the OS keychain key, and no passphrase was given; pass a passphrase"
                    .to_string(),
            )
        })?;
        let key = derive_file_key(passphrase, &salt)?;
        let plain = decrypt(&key, &ciphertext, FILE_KEY_AAD)
            .map(Zeroizing::new)
            .map_err(|_| {
                CryptoError::VerificationFailed(
                    "cannot decrypt the stored identity: wrong passphrase or wrong keychain key"
                        .to_string(),
                )
            })?;
        Identity::from_bytes(&plain)
    }

    fn create_new(
        path: &Path,
        passphrase: Option<&str>,
        scope: &KeychainScope,
    ) -> Result<Identity> {
        let mut salt = [0u8; SALT_LEN];
        SysRng
            .try_fill_bytes(&mut salt)
            .map_err(|e| CryptoError::Other(format!("OS random source unavailable: {e}")))?;
        let key = match keychain_status(scope) {
            Keychain::Key(key) => key,
            Keychain::Empty => {
                let mut key = Zeroizing::new([0u8; 32]);
                SysRng.try_fill_bytes(&mut *key).map_err(|e| {
                    CryptoError::Other(format!("OS random source unavailable: {e}"))
                })?;
                if keychain_store_key(&key, scope) {
                    key
                } else {
                    Self::passphrase_key(passphrase, &salt)?
                }
            }
            Keychain::Unavailable => Self::passphrase_key(passphrase, &salt)?,
        };
        let identity = Identity::generate();
        let ciphertext = encrypt(&key, &identity.to_bytes(), FILE_KEY_AAD)?;
        match write_file(path, &salt, &ciphertext)? {
            WriteOutcome::Written => Ok(identity),
            // Lost a create race: another process stored its
            // identity first. Load and return that one, so every
            // opener of this directory agrees on the identity.
            WriteOutcome::AlreadyExists => {
                let bytes = fs::read(path).map_err(|e| {
                    CryptoError::Other(format!("could not read identity file: {e}"))
                })?;
                Self::load_existing(&bytes, passphrase, scope)
            }
        }
    }

    fn passphrase_key(
        passphrase: Option<&str>,
        salt: &[u8; SALT_LEN],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let passphrase = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            CryptoError::Other(
                "cannot create an identity: no OS keychain is available and no passphrase was given; pass a passphrase"
                    .to_string(),
            )
        })?;
        derive_file_key(passphrase, salt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// The keychain entry is process-global, so the store tests that
    /// touch it serialise on this lock.
    static KEYCHAIN_GUARD: Mutex<()> = Mutex::new(());

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-crypto-persist-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// Delete one keychain entry, reporting the outcome instead of
    /// silently ignoring it. A missing entry already counts as
    /// deleted: the goal is that no entry remains, and `NoEntry`
    /// already establishes that. Any other failure is returned so a
    /// test that depends on the entry being gone fails loudly
    /// instead of passing on Linux and mysteriously failing on macOS
    /// (or vice versa) when a stale entry leaks into a later run.
    fn delete_keychain_entry(
        service: &str,
        account: &str,
    ) -> std::result::Result<(), keyring::Error> {
        let entry = keyring::Entry::new(service, account)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// A suffix unique to this test run (process id plus 64 random
    /// bits), used to build a keychain service name no earlier run
    /// could have used.
    fn unique_suffix() -> String {
        let mut bytes = [0u8; 8];
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("OS random source unavailable");
        format!("{}-{}", std::process::id(), hex_encode(&bytes))
    }

    fn lock_keychain() -> std::sync::MutexGuard<'static, ()> {
        KEYCHAIN_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn identity_store_passphrase_round_trip() {
        // The passphrase path is exercised with the keychain disabled
        // outright, so this test is identical on Linux and macOS: the
        // file is created with the passphrase-derived key, and every
        // reload decrypts with that same key. The old version ran
        // through the production entry point and deleted the shared
        // keychain entry midway; on macOS the file had been created
        // under a random keychain key, so deleting the entry orphaned
        // it and the next load failed with VerificationFailed.
        let dir = test_dir("round-trip");
        let passphrase = Some("correct horse battery staple");
        let first = IdentityStore::load_or_create_passphrase_only(&dir, passphrase).unwrap();
        let second = IdentityStore::load_or_create_passphrase_only(&dir, passphrase).unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(*first.to_bytes(), *second.to_bytes());

        // Reloading again still opens with the same passphrase: no
        // keychain entry is involved at any point, so there is
        // nothing whose deletion could orphan the file.
        let third = IdentityStore::load_or_create_passphrase_only(&dir, passphrase).unwrap();
        assert_eq!(third.fingerprint(), first.fingerprint());
        assert!(
            IdentityStore::load_or_create_passphrase_only(&dir, Some("wrong passphrase")).is_err()
        );
        assert!(IdentityStore::load_or_create_passphrase_only(&dir, None).is_err());

        // A tampered file must not open.
        let path = dir.join(FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(IdentityStore::load_or_create_passphrase_only(&dir, passphrase).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_store_without_key_source_reports_clearly() {
        // With the keychain disabled there is no key source at all
        // when no passphrase is given, on every platform, so this
        // must report the missing passphrase rather than depending
        // on whether the host happens to provide a keychain.
        let dir = test_dir("no-key-source");
        match IdentityStore::load_or_create_passphrase_only(&dir, None) {
            Err(e) => {
                assert!(
                    e.to_string().contains("passphrase"),
                    "error should tell the caller a passphrase is needed: {e}"
                );
            }
            Ok(_) => panic!("without a keychain and without a passphrase, creation must fail"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_store_keychain_round_trip_uses_unique_entry() {
        // The keychain path still works, but under a service name
        // unique to this run, so a stale entry left behind by an
        // earlier run (or a failed delete) can never leak into this
        // test, and this test can never leak into another run.
        let _guard = lock_keychain();
        let suffix = unique_suffix();
        let service = format!("aether-test-{suffix}");
        let account = "identity-key";
        let dir = test_dir(&format!("keychain-{suffix}"));
        match IdentityStore::load_or_create_scoped(&dir, None, &service, account) {
            Ok(first) => {
                let second =
                    IdentityStore::load_or_create_scoped(&dir, None, &service, account).unwrap();
                assert_eq!(first.fingerprint(), second.fingerprint());
                assert_eq!(*first.to_bytes(), *second.to_bytes());
                // Deleting the entry must really remove it: a silent
                // failure here used to leave a stale key behind for
                // the next run to pick up.
                delete_keychain_entry(&service, account)
                    .expect("the test keychain entry must be deletable");
                // With the key gone the keychain-created file is
                // orphaned by design: it was encrypted with the
                // random keychain key, never with a passphrase, so
                // it must not open without a keychain key.
                assert!(
                    IdentityStore::load_or_create_scoped(&dir, None, &service, account).is_err()
                );
            }
            Err(e) => {
                // No usable keychain on this machine (for example
                // Linux CI): creating without a passphrase must say
                // so instead of silently falling back to anything.
                assert!(
                    e.to_string().contains("passphrase"),
                    "without a usable keychain, creating without a passphrase must say so: {e}"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
