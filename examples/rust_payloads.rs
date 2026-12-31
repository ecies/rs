//! Prints two payloads per config for `node tests/js/payloads.mjs decrypt`, in the format of `tests/js_payloads.txt`:
//! "hello world" encrypted to a fresh key without AAD and with the AAD "entry-name", after the config's names, the AAD
//! if any, and the key's secret.

use ecies::{EllipticCurve, encrypt_with_config};

#[path = "../tests/js/configs.rs"]
mod configs;

/// A fresh secret key and its public key, as bytes
fn keypair(curve: EllipticCurve) -> (Vec<u8>, Vec<u8>) {
    match curve {
        EllipticCurve::Secp256k1 => {
            let (sk, pk) = ecies::secp256k1::generate_keypair();
            (sk.serialize().to_vec(), pk.serialize().to_vec())
        }
        EllipticCurve::X25519 => {
            let (sk, pk) = ecies::x25519::generate_keypair();
            (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
        }
        EllipticCurve::Ed25519 => {
            let (sk, pk) = ecies::ed25519::generate_keypair();
            (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
        }
        curve => unimplemented!("{curve:?}"),
    }
}

fn main() {
    for (config, names, aad) in configs::payloads() {
        let (sk, pk) = keypair(config.elliptic_curve);
        let payload = encrypt_with_config(&pk, b"hello world", aad, &config).unwrap();
        println!("{names} {} {}", hex::encode(sk), hex::encode(payload));
    }
}
