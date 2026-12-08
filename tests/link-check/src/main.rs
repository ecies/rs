//! Links ecies the way a user's binary does, and encrypts and decrypts on each enabled curve. The crate's own tests
//! can't show a link failure: their dev-dependencies turn on `std` features, which hid one from at least 0.2.9 to
//! 0.2.16. `scripts/check-link.sh` runs it with and without ecies's `std` feature.

use ecies::{Config, EllipticCurve, NonceLength, SymmetricAlgorithm, decrypt_with_config, encrypt_with_config};

/// Every field, since `Config::DEFAULT` needs the `secp256k1` feature
fn round_trip(elliptic_curve: EllipticCurve, sk: &[u8], pk: &[u8]) {
    let config = Config {
        elliptic_curve,
        is_ephemeral_key_compressed: false,
        is_hkdf_key_compressed: false,
        symmetric_algorithm: SymmetricAlgorithm::Aes256Gcm,
        symmetric_nonce_length: NonceLength::Sixteen,
    };
    let encrypted = encrypt_with_config(pk, b"hello world", &[], &config).unwrap();
    assert_eq!(
        decrypt_with_config(sk, &encrypted, &[], &config).unwrap(),
        b"hello world"
    );
    println!("{elliptic_curve:?} ok");
}

fn main() {
    #[cfg(feature = "secp256k1")]
    {
        let (sk, pk) = ecies::secp256k1::generate_keypair();
        round_trip(EllipticCurve::Secp256k1, &sk.serialize(), &pk.serialize());
    }
    #[cfg(feature = "curve25519")]
    {
        let (sk, pk) = ecies::x25519::generate_keypair();
        round_trip(EllipticCurve::X25519, &sk.to_bytes(), pk.as_bytes());
        let (sk, pk) = ecies::ed25519::generate_keypair();
        round_trip(EllipticCurve::Ed25519, &sk.to_bytes(), pk.as_bytes());
    }
}
