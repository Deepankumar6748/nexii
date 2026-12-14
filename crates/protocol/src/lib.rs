pub mod pairing;
pub mod tls;
pub mod wire;

pub use pairing::{
    DeviceCredentials, PairingManager, compute_hmac_hex, compute_pairing_proof, random_nonce_hex,
    verify_hmac_hex,
};
pub use tls::{
    BrainTlsIdentity, cert_sha256_hex, client_tls_config_for_pairing, client_tls_config_pinned,
    load_or_create_brain_tls, server_tls_config,
};
pub use wire::{PROTO_VERSION, SeqTracker, WireEnvelope, WireKind};
