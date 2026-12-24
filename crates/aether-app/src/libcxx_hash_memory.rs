//! Compatibility shim: define libc++'s `std::__ndk1::__hash_memory` in
//! `libaether.so` itself, so the Android app loads.
//!
//! ## Why this exists
//!
//! The Slint Android renderer is Skia (C++), and `skia-bindings`
//! 0.157.0 defaults to a **prebuilt** Skia binary (the `binary-cache`
//! feature downloads `libskia.a` from rust-skia releases). That binary
//! was compiled with AOSP clang 21.0.0 against 2026-era libc++ headers,
//! in which `std::hash` for strings calls the external function
//! `std::__ndk1::__hash_memory(const void*, size_t)` — LLVM reintroduced
//! it as an availability-gated dylib function in LLVM 21/main (see
//! `libcxx/include/__functional/hash.h` on main: `#if
//! _LIBCPP_AVAILABILITY_HAS_HASH_MEMORY` declares it external, otherwise
//! it is an inline wrapper around `__murmur2_or_cityhash`). The
//! prebuilt `libskia.a` therefore carries undefined references to
//! `_ZNSt6__ndk113__hash_memoryEPKvm` (three objects: `GrAATriangulator`,
//! `GrGLSLProgramBuilder`, `GrGeometryProcessor`; verified with `nm` on
//! the exact tarball CI downloads), and defines it nowhere.
//!
//! The NDK the APK is built with is 27.2, whose libc++ is LLVM 18.
//! LLVM 17 and 18 have **no** `__hash_memory` at all — `hash<string>`
//! is header-inline CityHash there (`__do_string_hash` ->
//! `__murmur2_or_cityhash`) — and NDK 27.2's `libc++_shared.so` does
//! not export the symbol. Run #136 proved this in CI: the staged NDK
//! copy failed the readelf check for the symbol. There is also no
//! *older* NDK whose libc++ exports it (the symbol left libc++ years
//! before LLVM 17 and only came back in LLVM 21/AOSP, which no released
//! NDK ships), and the platform's `libc++.so` cannot satisfy it either
//! because it mangles the symbol under `std::__1`, not `std::__ndk1`.
//! Bundling a libc++ cannot fix this crash; only the symbol itself
//! can. Run #132's crash log shows it is the only symbol the loader
//! reports missing (`UnsatisfiedLinkError: dlopen failed: cannot locate
//! symbol "_ZNSt6__ndk113__hash_memoryEPKvm"` at `NativeActivity.onCreate`).
//!
//! ## What the shim does
//!
//! On Android only, this module exports the exact missing symbol from
//! the app's own library via `#[export_name]`, implemented as
//! CityHash64 — the same algorithm libc++'s `__hash_memory` computes:
//! LLVM main's `__functional/hash.h` defines the external function as
//! `__murmur2_or_cityhash<size_t>()`, and NDK 27.2's headers use that
//! same function header-inline for `std::hash<string>`. The
//! implementation below is a direct port of libc++'s
//! `__murmur2_or_cityhash<size_t, 64>` (LLVM 18.x
//! `libcxx/include/__functional/hash.h`, Apache License v2.0 with LLVM
//! Exceptions), using the `_LIBCPP_ABI_FIX_CITYHASH_IMPLEMENTATION`
//! branch for 4..8-byte inputs. Hash values only need to be consistent
//! within one process (they place buckets in Skia's `unordered_map`s),
//! and every caller in the process resolves to this one definition, so
//! a faithful CityHash64 is exactly right.
//!
//! ## Why not the alternatives
//!
//! * Building Skia from source (`FORCE_SKIA_BUILD=1`) would also work —
//!   NDK 27.2's LLVM 18 headers cannot emit the reference — but it
//!   needs the multi-hundred-MB Skia source + third-party deps, ninja,
//!   python3 and `ANDROID_NDK` in CI, a 30–60+ minute build on every
//!   cache miss, and Skia m157's clang requirement against NDK 27.2's
//!   clang 18 is unproven. Disproportionate for one missing hash
//!   function.
//! * An older NDK is impossible: no released NDK's libc++ exports the
//!   symbol (see above).
//! * Dropping Skia is impossible: `i-slint-backend-android-activity`
//!   1.19.1 depends on `i-slint-renderer-skia` unconditionally on
//!   Android, with no feature flag for another renderer.
//!
//! ## Removal condition
//!
//! Delete this module when the Skia binary is built against a libc++
//! that exports the symbol (for example a future NDK shipping LLVM
//! 21+ libc++, or a from-source Skia build). If that day comes and this
//! module is still here, the link fails loudly with a duplicate-symbol
//! error — that is the signal, not a silent runtime bug.
//!
//! ## Verification
//!
//! `cityhash64` is platform-independent and unit-tested on host
//! against vectors computed from an independent Python transcription
//! of the same libc++ header (see `/tmp/cityhash_ref.py`, kept out of
//! the repo). The exported symbol itself can only be proven in CI: the
//! `android-apk` job checks with `llvm-nm -D` that the built
//! `libaether.so` defines `_ZNSt6__ndk113__hash_memoryEPKvm` and has
//! no undefined reference to it.

// Single-letter bindings (`a`/`b`/`c`/`v`/`w`/`x`/`y`/`z`) mirror
// libc++'s `__murmur2_or_cityhash` exactly, so the port stays
// comparable line-for-line with the reference header.
#![expect(clippy::many_single_char_names)]

/// The four `CityHash64` primes (`__k0`..`__k3` in libc++).
const K0: u64 = 0xc3a5_c85c_97cb_3127;
const K1: u64 = 0xb492_b66f_be98_f273;
const K2: u64 = 0x9ae1_6a3b_2f90_404f;
const K3: u64 = 0xc949_d7c7_509e_6557;
/// Multiplier in `__hash_len_16`.
const MUL: u64 = 0x9ddf_ea08_eb38_2d69;

/// `__rotate` (and `__rotate_by_at_least_1`, which is the same
/// operation): rotate right by `shift`. `rotate_right(0)` is the
/// identity, so no special case is needed.
fn rotate(value: u64, shift: u32) -> u64 {
    value.rotate_right(shift)
}

/// `__shift_mix`.
fn shift_mix(value: u64) -> u64 {
    value ^ (value >> 47)
}

/// `__hash_len_16`: mix two words into one hash.
fn hash_len_16(u: u64, v: u64) -> u64 {
    let mut a = (u ^ v).wrapping_mul(MUL);
    a ^= a >> 47;
    let mut b = (v ^ a).wrapping_mul(MUL);
    b ^= b >> 47;
    b.wrapping_mul(MUL)
}

/// `std::__loadword<uint64_t>`: unaligned little-endian load.
fn load64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        data[offset..offset + 8]
            .try_into()
            .expect("cityhash64 load64 out of bounds"),
    )
}

/// `std::__loadword<uint32_t>`: unaligned little-endian load.
fn load32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        data[offset..offset + 4]
            .try_into()
            .expect("cityhash64 load32 out of bounds"),
    )
}

/// `__hash_len_0_to_16`.
#[expect(clippy::cast_possible_truncation)]
// The `len as u32` shift below is safe: this branch only runs for
// 9..=16-byte inputs, so the value always fits in a `u32`.
fn hash_len_0_to_16(data: &[u8], len: usize) -> u64 {
    if len > 8 {
        let a = load64(data, 0);
        let b = load64(data, len - 8);
        return hash_len_16(a, rotate(b.wrapping_add(len as u64), len as u32)) ^ b;
    }
    if len >= 4 {
        let a = load32(data, 0);
        let b = load32(data, len - 4);
        // `_LIBCPP_ABI_FIX_CITYHASH_IMPLEMENTATION`: the shift is done
        // in 64-bit, not truncated to 32-bit first.
        return hash_len_16((len as u64).wrapping_add(u64::from(a) << 3), u64::from(b));
    }
    if len > 0 {
        let a = u64::from(data[0]);
        let b = u64::from(data[len >> 1]);
        let c = u64::from(data[len - 1]);
        let y = a.wrapping_add(b << 8);
        let z = (len as u64).wrapping_add(c << 2);
        return shift_mix(y.wrapping_mul(K2) ^ z.wrapping_mul(K3)).wrapping_mul(K2);
    }
    K2
}

/// `__hash_len_17_to_32`.
fn hash_len_17_to_32(data: &[u8], len: usize) -> u64 {
    let a = load64(data, 0).wrapping_mul(K1);
    let b = load64(data, 8);
    let c = load64(data, len - 8).wrapping_mul(K2);
    let d = load64(data, len - 16).wrapping_mul(K0);
    hash_len_16(
        rotate(a.wrapping_sub(b), 43)
            .wrapping_add(rotate(c, 30))
            .wrapping_add(d),
        a.wrapping_add(rotate(b ^ K3, 20))
            .wrapping_sub(c)
            .wrapping_add(len as u64),
    )
}

/// `__weak_hash_len_32_with_seeds` (six-word form): a 16-byte hash
/// for 32 bytes plus two seed words.
fn weak_hash_len_32_with_seeds(w: u64, x: u64, y: u64, z: u64, a: u64, b: u64) -> (u64, u64) {
    let a = a.wrapping_add(w);
    let mut b = rotate(b.wrapping_add(a).wrapping_add(z), 21);
    let c = a;
    let a = a.wrapping_add(x).wrapping_add(y);
    b = b.wrapping_add(rotate(a, 44));
    (a.wrapping_add(z), b.wrapping_add(c))
}

/// `__weak_hash_len_32_with_seeds` (three-word form): hash the 32
/// bytes at `data[base..base + 32]` with two seed words.
fn weak_hash_len_32_with_seeds_str(data: &[u8], base: usize, a: u64, b: u64) -> (u64, u64) {
    weak_hash_len_32_with_seeds(
        load64(data, base),
        load64(data, base + 8),
        load64(data, base + 16),
        load64(data, base + 24),
        a,
        b,
    )
}

/// `__hash_len_33_to_64`.
fn hash_len_33_to_64(data: &[u8], len: usize) -> u64 {
    let mut z = load64(data, 24);
    let mut a = load64(data, 0).wrapping_add(
        (len as u64)
            .wrapping_add(load64(data, len - 16))
            .wrapping_mul(K0),
    );
    let mut b = rotate(a.wrapping_add(z), 52);
    let mut c = rotate(a, 37);
    a = a.wrapping_add(load64(data, 8));
    c = c.wrapping_add(rotate(a, 7));
    a = a.wrapping_add(load64(data, 16));
    let vf = a.wrapping_add(z);
    let vs = b.wrapping_add(rotate(a, 31)).wrapping_add(c);
    a = load64(data, 16).wrapping_add(load64(data, len - 32));
    z = z.wrapping_add(load64(data, len - 8));
    b = rotate(a.wrapping_add(z), 52);
    c = rotate(a, 37);
    a = a.wrapping_add(load64(data, len - 24));
    c = c.wrapping_add(rotate(a, 7));
    a = a.wrapping_add(load64(data, len - 16));
    let wf = a.wrapping_add(z);
    let ws = b.wrapping_add(rotate(a, 31)).wrapping_add(c);
    let r = shift_mix(
        vf.wrapping_add(ws)
            .wrapping_mul(K2)
            .wrapping_add(wf.wrapping_add(vs).wrapping_mul(K0)),
    );
    shift_mix(r.wrapping_mul(K0).wrapping_add(vs)).wrapping_mul(K2)
}

/// `CityHash64`, exactly as libc++'s `__murmur2_or_cityhash<size_t, 64>`
/// computes it: the same function NDK 27.2's headers use header-inline
/// for `std::hash<string>`, and the same function LLVM main's libc++
/// provides as the external `__hash_memory`.
fn cityhash64(data: &[u8]) -> u64 {
    let len = data.len();
    if len <= 32 {
        if len <= 16 {
            return hash_len_0_to_16(data, len);
        }
        return hash_len_17_to_32(data, len);
    }
    if len <= 64 {
        return hash_len_33_to_64(data, len);
    }
    // For strings over 64 bytes we hash the end first, and then as we
    // loop we keep 56 bytes of state: v, w, x, y, and z.
    let mut x = load64(data, len - 40);
    let mut y = load64(data, len - 16).wrapping_add(load64(data, len - 56));
    let mut z = hash_len_16(
        load64(data, len - 48).wrapping_add(len as u64),
        load64(data, len - 24),
    );
    let mut v = weak_hash_len_32_with_seeds_str(data, len - 64, len as u64, z);
    let mut w = weak_hash_len_32_with_seeds_str(data, len - 32, y.wrapping_add(K1), x);
    x = x.wrapping_mul(K1).wrapping_add(load64(data, 0));

    // Decrease len to the nearest multiple of 64, and operate on
    // 64-byte chunks.
    let mut remaining = (len - 1) & !63usize;
    let mut offset = 0usize;
    loop {
        x = rotate(
            x.wrapping_add(y)
                .wrapping_add(v.0)
                .wrapping_add(load64(data, offset + 8)),
            37,
        )
        .wrapping_mul(K1);
        y = rotate(
            y.wrapping_add(v.1).wrapping_add(load64(data, offset + 48)),
            42,
        )
        .wrapping_mul(K1);
        x ^= w.1;
        y = y.wrapping_add(v.0).wrapping_add(load64(data, offset + 40));
        z = rotate(z.wrapping_add(w.0), 33).wrapping_mul(K1);
        v = weak_hash_len_32_with_seeds_str(
            data,
            offset,
            v.1.wrapping_mul(K1),
            x.wrapping_add(w.0),
        );
        w = weak_hash_len_32_with_seeds_str(
            data,
            offset + 32,
            z.wrapping_add(w.1),
            y.wrapping_add(load64(data, offset + 16)),
        );
        core::mem::swap(&mut z, &mut x);
        offset += 64;
        remaining -= 64;
        if remaining == 0 {
            break;
        }
    }
    hash_len_16(
        hash_len_16(v.0, w.0)
            .wrapping_add(shift_mix(y).wrapping_mul(K1))
            .wrapping_add(z),
        hash_len_16(v.1, w.1).wrapping_add(x),
    )
}

/// The missing libc++ symbol, defined by the app itself on Android.
///
/// This is `std::__ndk1::__hash_memory(const void*, size_t)` — the
/// mangled name is `_ZNSt6__ndk113__hash_memoryEPKvm`. The prebuilt
/// Skia binary references it as undefined; NDK 27.2's libc++ neither
/// declares nor defines it, so the app's own library must. On
/// `AArch64` Android `size_t` is `unsigned long` (64-bit) and the C++
/// calling convention for `(const void*, size_t) -> size_t` is the
/// same as C, so an `extern "C"` function with this signature binds
/// exactly.
///
/// # Safety
///
/// `ptr` must point to `len` readable bytes. A null pointer with
/// `len == 0` is safe (it hashes as the empty string, matching
/// libc++). The function is only ever called by the linked Skia
/// objects, never from Rust.
#[cfg(target_os = "android")]
#[unsafe(export_name = "_ZNSt6__ndk113__hash_memoryEPKvm")]
pub unsafe extern "C" fn libcxx_hash_memory(ptr: *const core::ffi::c_void, len: usize) -> usize {
    // Called from Skia's C++: a panic must never unwind
    // across that boundary (abort). `cityhash64` is pure
    // arithmetic over the caller's slice and should not
    // panic; if it ever does, hash 0 (a valid, if unlucky,
    // bucket) instead of taking the process down.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if len == 0 {
            return cityhash64(&[]) as usize;
        }
        // Safety: the caller contract above (`ptr` readable
        // for `len` bytes).
        let bytes = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
        cityhash64(bytes) as usize
    }))
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::cityhash64;

    /// Vectors from an independent Python transcription of the same
    /// libc++ header (`/tmp/cityhash_ref.py`, not in the repo).
    /// Every length branch is covered: 0–16, 17–32, 33–64, and >64
    /// with one, two and three 64-byte loop iterations.
    #[test]
    fn cityhash64_matches_libcxx_vectors() {
        let cases: &[(&[u8], u64)] = &[
            (b"", 0x9ae1_6a3b_2f90_404f),
            (b"a", 0x2420_662c_d003_acfa),
            (b"ab", 0x17f0_a30f_f3cc_3f3e),
            (b"abc", 0x3a91_2f48_3a4e_ce31),
            (b"abcd", 0xf75a_3b8a_1499_428d),
            (b"abcde", 0x93ca_4c47_9232_a788),
            (b"abcdefgh", 0x4382_a8d0_fe8e_db17),
            (b"abcdefghi", 0x66c7_fa4e_b3fa_b8d1),
            (b"0123456789abcdef", 0x099d_21e9_9dac_3317),
            (b"0123456789abcdefg", 0x0aff_c467_e579_303a),
            (b"0123456789abcdef0123456789abcdef", 0x186c_0e3f_fd94_76f6),
            (b"0123456789abcdef0123456789abcdef0", 0x3ac3_47b3_55bc_3c0c),
            (
                b"The quick brown fox jumps over the lazy dog",
                0x26b3_3ea8_1c59_9455,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(
                cityhash64(input),
                *expected,
                "cityhash64 mismatch for input of length {}",
                input.len()
            );
        }
        // Long inputs are built programmatically so their lengths
        // cannot drift by a typo in a literal.
        let chunk = b"0123456789abcdef";
        let mut input64 = Vec::new();
        for _ in 0..4 {
            input64.extend_from_slice(chunk);
        }
        assert_eq!(cityhash64(&input64), 0x46a5_e385_b634_344c);
        let mut input65 = input64.clone();
        input65.push(b'X');
        assert_eq!(cityhash64(&input65), 0x796c_b1fb_3525_e612);
        let mut input128 = Vec::new();
        for _ in 0..8 {
            input128.extend_from_slice(chunk);
        }
        assert_eq!(cityhash64(&input128), 0x4589_2aed_593d_d691);
        let mut input129 = input128.clone();
        input129.push(b'Y');
        assert_eq!(cityhash64(&input129), 0xe815_97b5_3859_e339);
        let bytes0_255: Vec<u8> = (0..=255u8).collect();
        assert_eq!(cityhash64(&bytes0_255), 0x0c69_3049_d8c2_c68d);
    }

    /// Same input, same output; different inputs, (almost certainly)
    /// different outputs; unaligned slices hash without panicking.
    #[test]
    fn cityhash64_is_deterministic_and_unaligned_safe() {
        let mut data = Vec::with_capacity(1000);
        let mut byte = 7u8;
        for _ in 0..1000 {
            data.push(byte);
            byte = byte.wrapping_add(31);
        }
        assert_eq!(cityhash64(&data), cityhash64(&data));
        assert_ne!(cityhash64(&data[..500]), cityhash64(&data[1..501]));
        // Unaligned sub-slices (odd offsets) exercise the
        // unaligned loads in every branch.
        for offset in [1usize, 3, 7, 13] {
            let slice = &data[offset..offset + 200];
            assert_eq!(cityhash64(slice), cityhash64(slice));
        }
        assert_ne!(cityhash64(b"hello"), cityhash64(b"hellp"));
    }
}
