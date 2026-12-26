# Vendored Android verifier bridge

`../kotlin/org/rustls/platformverifier/CertificateVerifier.kt` is copied unchanged from `rustls/rustls-platform-verifier` commit `252e25161a91af476cbea620e29d277592d27ec7`, path `android/rustls-platform-verifier/src/main/java/org/rustls/platformverifier/CertificateVerifier.kt`. The commit is the VCS revision recorded by both the `rustls-platform-verifier` 0.7.1 and `rustls-platform-verifier-android` 0.2.0 crates on crates.io. Its license is `MIT OR Apache-2.0`; the upstream license texts are included here. The class uses Android framework APIs only.

The upstream Gradle build generates `org.rustls.platformverifier.BuildConfig.TEST` from its test task state. This APK supplies the equivalent release constant in `android/java/org/rustls/platformverifier/BuildConfig.java`, fixed to `false`; test roots and test-only verification paths therefore remain disabled.

The adjacent `android/res/xml/network_security_config.xml` is also copied unchanged from that same commit. It denies cleartext by default and grants it only to the upstream CCADB-derived certificate-revocation-list host allowlist. It is registered by the authoritative Android manifest; do not replace it with a broad cleartext exception.

CI pins standalone Kotlin compiler 2.2.10 and `cargo-apk2` 1.6.0. `cargo-apk2` compiles the Kotlin bridge and adds `kotlin-stdlib.jar` classes to the APK DEX.
