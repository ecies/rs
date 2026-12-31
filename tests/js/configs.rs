//! The payloads that `payloads.mjs` makes and checks, with their names in a payload line: the curve, the two
//! compression flags, the cipher and the nonce length, as eciesjs spells them, then the AAD if any. Shared by
//! `tests/js_payloads.rs` and `examples/rust_payloads.rs`

use ecies::{Config, EllipticCurve, NonceLength, SymmetricAlgorithm};

type Curve = (EllipticCurve, &'static str, &'static [(bool, bool)]);

/// The compression flags apply to secp256k1 only
const CURVES: &[Curve] = &[
    #[cfg(feature = "secp256k1")]
    (
        EllipticCurve::Secp256k1,
        "secp256k1",
        &[(false, false), (true, false), (false, true), (true, true)],
    ),
    #[cfg(feature = "curve25519")]
    (EllipticCurve::X25519, "x25519", &[(false, false)]),
    #[cfg(feature = "curve25519")]
    (EllipticCurve::Ed25519, "ed25519", &[(false, false)]),
];

const SYMMETRIC: [(SymmetricAlgorithm, NonceLength, &str); 3] = [
    (SymmetricAlgorithm::Aes256Gcm, NonceLength::Sixteen, "aes-256-gcm 16"),
    (SymmetricAlgorithm::Aes256Gcm, NonceLength::Twelve, "aes-256-gcm 12"),
    (SymmetricAlgorithm::XChaCha20, NonceLength::Sixteen, "xchacha20 16"),
];

/// The AAD of each config's second payload
const AAD: &str = "entry-name";

/// Two payloads for each config of the enabled curves, the first without AAD and the second with [`AAD`]: the config,
/// the names that begin the payload's line, and the AAD
pub fn payloads() -> Vec<(Config, String, &'static [u8])> {
    let mut payloads: Vec<(Config, String, &[u8])> = Vec::new();
    for &(elliptic_curve, curve_name, flags) in CURVES {
        for &(is_ephemeral_key_compressed, is_hkdf_key_compressed) in flags {
            for (symmetric_algorithm, symmetric_nonce_length, symmetric_names) in SYMMETRIC {
                let config = Config {
                    elliptic_curve,
                    is_ephemeral_key_compressed,
                    is_hkdf_key_compressed,
                    symmetric_algorithm,
                    symmetric_nonce_length,
                };
                let names =
                    format!("{curve_name} {is_ephemeral_key_compressed} {is_hkdf_key_compressed} {symmetric_names}");
                let names_with_aad = format!("{names} {AAD}");
                payloads.push((config, names, b""));
                payloads.push((config, names_with_aad, AAD.as_bytes()));
            }
        }
    }
    payloads
}
