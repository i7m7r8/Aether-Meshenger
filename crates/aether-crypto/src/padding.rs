//! Frame padding: hide exact plaintext size from network observers.
//!
//! Wire format inside the AEAD plaintext:
//! `u32 BE real_len || payload || zero padding` padded up to a
//! bucket size. Buckets: minimum 256 bytes (a short text, typing
//! frame or receipt is indistinguishable from any other small
//! frame), then rounded up to a multiple of 256 B up to 4 KiB,
//! 1 KiB up to 16 KiB, 4 KiB up to 64 KiB, and 16 KiB above
//! that. An observer learns only the bucket, never the exact
//! length; overhead is bounded by the granularity.

use crate::aead::AeadError;

/// Smallest padded frame plaintext.
pub const MIN_PADDED_LEN: usize = 256;
const LEN_PREFIX: usize = 4;

/// Bucket size for a payload of `payload_len` bytes.
#[must_use]
pub fn padded_len(payload_len: usize) -> usize {
    let total = payload_len.saturating_add(LEN_PREFIX);
    if total <= MIN_PADDED_LEN {
        return MIN_PADDED_LEN;
    }
    let granularity = if total <= 4 * 1024 {
        256
    } else if total <= 16 * 1024 {
        1024
    } else if total <= 64 * 1024 {
        4 * 1024
    } else {
        16 * 1024
    };
    total.div_ceil(granularity) * granularity
}

/// Pad `payload` to its bucket size.
#[must_use]
pub fn pad(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(padded_len(payload.len()));
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    out.resize(padded_len(payload.len()), 0);
    out
}

/// Strip padding, validating length prefix and zero tail.
///
/// # Errors
///
/// Returns an error on truncated, oversized or non-zero padding.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, AeadError> {
    if padded.len() < MIN_PADDED_LEN {
        return Err(AeadError::VerificationFailed(
            "invalid frame padding".into(),
        ));
    }
    let real_len = u32::from_be_bytes(
        padded[..LEN_PREFIX]
            .try_into()
            .map_err(|_| AeadError::VerificationFailed("invalid frame padding".into()))?,
    ) as usize;
    if LEN_PREFIX
        .checked_add(real_len)
        .is_none_or(|end| end > padded.len())
        || padded.len() != padded_len(real_len)
        || padded[LEN_PREFIX + real_len..].iter().any(|&b| b != 0)
    {
        return Err(AeadError::VerificationFailed(
            "invalid frame padding".into(),
        ));
    }
    Ok(padded[LEN_PREFIX..LEN_PREFIX + real_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_frames_all_same_size() {
        for len in [0usize, 1, 10, 100, 252] {
            assert_eq!(pad(&vec![7u8; len]).len(), MIN_PADDED_LEN);
        }
    }

    #[test]
    fn round_trip_and_buckets() {
        for len in [0usize, 253, 1000, 4096, 20_000, 65_536, 100_000] {
            let data = vec![9u8; len];
            let padded = pad(&data);
            assert_eq!(padded.len(), padded_len(len));
            assert_eq!(unpad(&padded).unwrap(), data);
        }
        // Neighbouring sizes share a bucket.
        assert_eq!(padded_len(1000), padded_len(1100));
        assert_eq!(padded_len(60_000), padded_len(61_000));
    }

    #[test]
    fn tampered_padding_rejected() {
        let mut padded = pad(b"hello");
        *padded.last_mut().unwrap() = 1;
        assert!(unpad(&padded).is_err());
        assert!(unpad(b"short").is_err());
        let mut bad_len = pad(b"hello");
        bad_len[3] = 250;
        assert!(unpad(&bad_len).is_err());
    }
}
