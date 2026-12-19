// Mesh VPN lives in `aether_media::vpn` (AEAD-sealed core,
// wired by `aether-app`'s `mesh_vpn_app`); the
// unauthenticated encapsulation duplicate that used to be
// here was deleted — do not re-add a second core. This
// tombstone overwrites legacy copies on snapshot push,
// which cannot delete files. The `mesh_vpn` capability
// stays advertised by the real core.
