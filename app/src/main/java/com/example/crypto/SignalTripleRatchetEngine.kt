package com.example.crypto

/**
 * Removed. The former SignalTripleRatchetEngine derived its root key from
 * public inputs (anyone could decrypt) and simulated ML-KEM with a homemade
 * lattice hash; it had no callers.
 *
 * Real session cryptography now lives in:
 *  - [IdentityCrypto] — Ed25519 + X25519 + ML-KEM-768 identity keys
 *  - [SecureSessionManager] — PQXDH-lite establishment + Double Ratchet
 *
 * This file intentionally declares no API. It is kept only because the
 * snapshot-based push path cannot delete files remotely; delete it when
 * convenient.
 */
