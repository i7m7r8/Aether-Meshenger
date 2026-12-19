//! Stale-file overwrite (CI #11): this package is library-only.
//! The desktop binary lives in `crates/aether-desktop`; Android uses
//! `android_main` in `src/android.rs`. `autobins = false` in
//! Cargo.toml keeps this file from becoming a bin artifact (which
//! breaks `cargo apk2 build`). Do not add entry-point code here.

fn main() {}
