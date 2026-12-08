//! Payloads between ecies 0.3 and ecies 0.2.16 (`ecies02`), in both directions, for the 0.2 setup this crate is built
//! with. #178's rule is that each 0.2 setup either produces the same bytes on 0.3 or fails to build there, so 0.3 with
//! the `Config` that replaces the setup's features must read and write 0.2.16's payloads.
//!
//! Run one setup with its 0.2 features, such as `cargo test --features x25519`. `scripts/test-cross-version.sh` runs
//! every setup CI does.
#![cfg(test)]

use ecies::{Config, EllipticCurve, NonceLength, SymmetricAlgorithm};

/// The curve and cipher that this build's 0.2 features pick, as 0.3 fields
const FORMAT: Config = Config {
    elliptic_curve: if cfg!(feature = "x25519") {
        EllipticCurve::X25519
    } else if cfg!(feature = "ed25519") {
        EllipticCurve::Ed25519
    } else {
        EllipticCurve::Secp256k1
    },
    symmetric_algorithm: if cfg!(feature = "xchacha20") {
        SymmetricAlgorithm::XChaCha20
    } else {
        SymmetricAlgorithm::Aes256Gcm
    },
    // in 0.2, `aes-12bytes-nonce` turns on `aes-short-nonce`
    symmetric_nonce_length: if cfg!(any(feature = "aes-short-nonce", feature = "aes-12bytes-nonce")) {
        NonceLength::Twelve
    } else {
        NonceLength::Sixteen
    },
    ..Config::DEFAULT
};

const AADS: [&[u8]; 2] = [b"", b"aad"];
const MESSAGES: [&[u8]; 3] = [b"", b"hello world", &[0x42; 1000]];

/// Each pair of compression flags, as 0.2's `Config` and as 0.3's. The curve25519 curves ignore them in both versions
fn configs() -> impl Iterator<Item = (ecies02::config::Config, Config)> {
    [(false, false), (true, false), (false, true), (true, true)]
        .into_iter()
        .map(|(is_ephemeral_key_compressed, is_hkdf_key_compressed)| {
            let v02 = ecies02::config::Config {
                is_ephemeral_key_compressed,
                is_hkdf_key_compressed,
            };
            let v03 = Config {
                is_ephemeral_key_compressed,
                is_hkdf_key_compressed,
                ..FORMAT
            };
            (v02, v03)
        })
}

/// A receiver's secret key, and its public key in each format both versions take
fn receiver() -> (Vec<u8>, Vec<Vec<u8>>) {
    match FORMAT.elliptic_curve {
        EllipticCurve::Secp256k1 => {
            let (sk, pk) = ecies::secp256k1::generate_keypair();
            let pks = vec![pk.serialize().to_vec(), pk.serialize_compressed().to_vec()];
            (sk.serialize().to_vec(), pks)
        }
        EllipticCurve::X25519 => {
            let (sk, pk) = ecies::x25519::generate_keypair();
            (sk.to_bytes().to_vec(), vec![pk.to_bytes().to_vec()])
        }
        EllipticCurve::Ed25519 => {
            let (sk, pk) = ecies::ed25519::generate_keypair();
            (sk.to_bytes().to_vec(), vec![pk.to_bytes().to_vec()])
        }
        curve => unreachable!("{curve:?} has no 0.2 feature"),
    }
}

#[test]
fn v02_decrypts_v03_payloads() {
    let (sk, pks) = receiver();
    for (v02, v03) in configs() {
        for pk in &pks {
            for aad in AADS {
                for msg in MESSAGES {
                    let payload = ecies::encrypt_with_config(pk, msg, aad, &v03).unwrap();
                    assert_eq!(
                        ecies02::decrypt_with_config(&sk, &payload, aad, &v02).as_deref(),
                        Ok(msg),
                        "{v03:?}, {}-byte key, AAD {aad:?}, {}-byte message",
                        pk.len(),
                        msg.len()
                    );
                }
            }
        }
    }
}

#[test]
fn v03_decrypts_v02_payloads() {
    let (sk, pks) = receiver();
    for (v02, v03) in configs() {
        for pk in &pks {
            for aad in AADS {
                for msg in MESSAGES {
                    let payload = ecies02::encrypt_with_config(pk, msg, aad, &v02).unwrap();
                    assert_eq!(
                        ecies::decrypt_with_config(&sk, &payload, aad, &v03).as_deref(),
                        Ok(msg),
                        "{v03:?}, {}-byte key, AAD {aad:?}, {}-byte message",
                        pk.len(),
                        msg.len()
                    );
                }
            }
        }
    }
}

/// 0.2 users set the compression flags with `update_config`, which 0.2's `encrypt` and `decrypt` read. This is the only
/// test that touches that global, since tests may run in parallel
#[test]
#[allow(deprecated)]
fn reads_and_writes_payloads_of_v02_global_config() {
    let (sk, pks) = receiver();
    for (v02, v03) in configs() {
        ecies02::config::update_config(v02);
        for pk in &pks {
            for msg in MESSAGES {
                let context = format!("{v03:?}, {}-byte key, {}-byte message", pk.len(), msg.len());
                let from_v02 = ecies02::encrypt(pk, msg).unwrap();
                assert_eq!(
                    ecies::decrypt_with_config(&sk, &from_v02, &[], &v03).as_deref(),
                    Ok(msg),
                    "{context}"
                );
                let from_v03 = ecies::encrypt_with_config(pk, msg, &[], &v03).unwrap();
                assert_eq!(ecies02::decrypt(&sk, &from_v03).as_deref(), Ok(msg), "{context}");
            }
        }
    }
    ecies02::config::reset_config();

    // 0.3's `encrypt` and `decrypt` take `Config::DEFAULT`, which is the format of 0.2's default features
    if FORMAT == Config::DEFAULT {
        for pk in &pks {
            for msg in MESSAGES {
                let context = format!("{}-byte key, {}-byte message", pk.len(), msg.len());
                let from_v02 = ecies02::encrypt(pk, msg).unwrap();
                assert_eq!(ecies::decrypt(&sk, &from_v02).as_deref(), Ok(msg), "{context}");
                let from_v03 = ecies::encrypt(pk, msg).unwrap();
                assert_eq!(ecies02::decrypt(&sk, &from_v03).as_deref(), Ok(msg), "{context}");
            }
        }
    }
}
