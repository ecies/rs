use alloc::vec::Vec;

use getrandom::SysRng;
use rand_core::UnwrapErr;
use subtle::ConstantTimeEq;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::consts::{CURVE25519_PUBLIC_KEY_SIZE as PUBLIC_KEY_SIZE, SharedSecret};
use crate::symmetric::hkdf_derive;

/// An X25519 secret key: 32 bytes, which X25519 clamps when it uses them (RFC 7748, section 5)
#[derive(Clone)]
pub struct SecretKey(StaticSecret);

impl SecretKey {
    /// The 32 bytes as given, before X25519 clamps them
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// A copy of the 32 bytes as given. The copy isn't cleared on drop: wrap it in [`Zeroizing`] for that
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

impl From<[u8; 32]> for SecretKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }
}

impl AsRef<[u8]> for SecretKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SecretKey").finish_non_exhaustive()
    }
}

// in constant time, so the time taken doesn't reveal how many leading bytes match
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().as_slice().ct_eq(other.as_bytes().as_slice()).into()
    }
}

impl Eq for SecretKey {}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        // `StaticSecret` has no `Zeroize`, but its `Drop` clears its bytes, which the assignment runs in place before
        // writing the all-zero key there
        self.0 = StaticSecret::from([0; 32]);
    }
}

// x25519-dalek's `StaticSecret` clears its bytes when dropped
impl ZeroizeOnDrop for SecretKey {}

/// An X25519 public key: the 32-byte u-coordinate (RFC 7748, section 5)
///
/// `From<[u8; 32]>` takes any 32 bytes, as X25519 does. [`encapsulate`] and [`decapsulate`] refuse a low-order key,
/// which makes the shared point all zeros
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_SIZE]);

impl PublicKey {
    /// The 32 bytes of the u-coordinate
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// A copy of the 32 bytes of the u-coordinate
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }
}

impl From<[u8; PUBLIC_KEY_SIZE]> for PublicKey {
    fn from(bytes: [u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(bytes)
    }
}

impl From<&SecretKey> for PublicKey {
    fn from(sk: &SecretKey) -> Self {
        Self(x25519_dalek::PublicKey::from(&sk.0).to_bytes())
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Generate a `(SecretKey, PublicKey)` pair
///
/// # Panics
///
/// If getrandom 0.4 fails to supply randomness
pub fn generate_keypair() -> (SecretKey, PublicKey) {
    let sk = SecretKey(StaticSecret::random_from_rng(&mut UnwrapErr(SysRng)));
    let pk = PublicKey::from(&sk);
    (sk, pk)
}

/// The symmetric key a sender derives from its secret key and the receiver's public key, by HKDF over the sender's
/// public key and the shared point. The key clears its bytes on drop
///
/// `compressed` is ignored, since X25519 keys have one encoding. It keeps the signature the same in each curve
/// module. [`decapsulate`] derives the same key on the receiver's side
///
/// # Errors
///
/// [`Error::InvalidPublicKey`] if `peer_pk` is a low-order key, which makes the shared point all zeros
pub fn encapsulate(sk: &SecretKey, peer_pk: &PublicKey, compressed: bool) -> Result<Zeroizing<SharedSecret>, Error> {
    encapsulate_with_sender(sk, &PublicKey::from(sk), peer_pk, compressed)
}

/// Same as [`encapsulate`], but with the sender's public key provided to skip its derivation
pub(crate) fn encapsulate_with_sender(
    sk: &SecretKey,
    sender_pk: &PublicKey,
    peer_pk: &PublicKey,
    _compressed: bool,
) -> Result<Zeroizing<SharedSecret>, Error> {
    let shared_point = diffie_hellman(sk, peer_pk)?;
    Ok(hkdf_derive(sender_pk.as_bytes(), shared_point.as_bytes()))
}

/// The symmetric key a receiver derives from the sender's public key and its own secret key: the one [`encapsulate`]
/// gives the sender. The key clears its bytes on drop
///
/// `compressed` is ignored, since X25519 keys have one encoding. It keeps the signature the same in each curve module
///
/// # Errors
///
/// [`Error::InvalidPublicKey`] if `sender_pk` is a low-order key, which makes the shared point all zeros
pub fn decapsulate(sender_pk: &PublicKey, sk: &SecretKey, compressed: bool) -> Result<Zeroizing<SharedSecret>, Error> {
    let _ = compressed;
    let shared_point = diffie_hellman(sk, sender_pk)?;
    Ok(hkdf_derive(sender_pk.as_bytes(), shared_point.as_bytes()))
}

/// A low-order public key makes the shared point all zeros, so anyone could decrypt (#180, RFC 7748 section 6.1)
fn diffie_hellman(sk: &SecretKey, pk: &PublicKey) -> Result<x25519_dalek::SharedSecret, Error> {
    let shared_point = sk.0.diffie_hellman(&x25519_dalek::PublicKey::from(pk.0));
    if shared_point.was_contributory() {
        Ok(shared_point)
    } else {
        Err(Error::InvalidPublicKey)
    }
}

/// Parse secret key bytes
pub(crate) fn parse_sk(sk: &[u8]) -> Result<SecretKey, Error> {
    let data: [u8; 32] = sk.try_into().map_err(|_| Error::InvalidSecretKey)?;
    Ok(SecretKey::from(data))
}

/// Parse public key bytes
pub(crate) fn parse_pk(pk: &[u8]) -> Result<PublicKey, Error> {
    let data: [u8; PUBLIC_KEY_SIZE] = pk.try_into().map_err(|_| Error::InvalidPublicKey)?;
    Ok(PublicKey::from(data))
}

/// Public key to bytes
pub(crate) fn pk_to_vec(pk: &PublicKey, _compressed: bool) -> Vec<u8> {
    pk.as_bytes().to_vec()
}

/// `encrypt` and `decrypt` on X25519, with the other settings at their defaults
#[cfg(test)]
mod on_curve {
    use alloc::vec::Vec;

    use crate::{Config, EllipticCurve, Error, NonceLength, SymmetricAlgorithm};

    // every field, so the known answers don't depend on `Config::new`
    pub(super) const CONFIG: Config = Config {
        elliptic_curve: EllipticCurve::X25519,
        is_ephemeral_key_compressed: false,
        is_hkdf_key_compressed: false,
        symmetric_algorithm: SymmetricAlgorithm::Aes256Gcm,
        symmetric_nonce_length: NonceLength::Sixteen,
    };

    pub(super) fn encrypt(pk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        crate::encrypt_with_config(pk, msg, &[], &CONFIG)
    }

    pub(super) fn decrypt(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        crate::decrypt_with_config(sk, msg, &[], &CONFIG)
    }
}

#[cfg(test)]
mod random_tests {
    use super::generate_keypair;
    use super::on_curve::{decrypt, encrypt};

    const MSG: &str = "hello world🌍";
    const BIG_MSG_SIZE: usize = 2 * 1024 * 1024; // 2 MB
    const BIG_MSG: [u8; BIG_MSG_SIZE] = [1u8; BIG_MSG_SIZE];

    fn test_enc_dec(sk: &[u8], pk: &[u8]) {
        let msg = MSG.as_bytes();
        assert_eq!(msg.to_vec(), decrypt(sk, &encrypt(pk, msg).unwrap()).unwrap());
        let msg = &BIG_MSG;
        assert_eq!(msg.to_vec(), decrypt(sk, &encrypt(pk, msg).unwrap()).unwrap());
    }

    #[test]
    pub fn test_keypair() {
        let (sk1, pk1) = generate_keypair();
        let (sk2, pk2) = generate_keypair();

        assert_ne!(sk1.to_bytes(), sk2.to_bytes());
        assert_ne!(pk1.to_bytes(), pk2.to_bytes());
    }

    #[test]
    pub fn test_random() {
        let (sk, pk) = generate_keypair();
        let (sk, pk) = (sk.as_bytes(), pk.as_bytes());
        test_enc_dec(sk, pk);
    }
}

#[cfg(test)]
mod known_tests {
    use super::on_curve::CONFIG;
    use super::{diffie_hellman, parse_pk, parse_sk};

    use crate::utils::tests::decode_hex;
    use crate::{Config, NonceLength, SymmetricAlgorithm, decrypt_with_config};

    fn test_known(sk: &str, pk: &str, shared: &str) {
        let sk = parse_sk(&decode_hex(sk)).unwrap();
        let pk = parse_pk(&decode_hex(pk)).unwrap();
        let shared = decode_hex(shared);
        assert_eq!(diffie_hellman(&sk, &pk).unwrap().as_bytes(), shared.as_slice());
    }

    #[test]
    pub fn test_known_shared_point() {
        // https://datatracker.ietf.org/doc/html/rfc7748.html#section-6.1
        test_known(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        )
    }

    /// One payload per cipher, made by the 0.2 builds with each feature
    #[test]
    pub fn test_known_encrypted() {
        let payloads = [
            (
                CONFIG,
                "9434b8fc5036bf967b8483a1bf7378f094d90e01393e4e880db0080022ce6330",
                "02c351532928d20b9be0c354e029fd387e032d5318d71ca0ea361b8c62bae86794f6208f17b01affe66ab9edc728a25fac317b41dee123c3aee8684e9c771cfbc2c94c0fe0945ea7cad55b3eb11712",
            ),
            (
                Config {
                    symmetric_nonce_length: NonceLength::Twelve,
                    ..CONFIG
                },
                "abba7856619f7923038f03e7365bb166334075cc6b2d57a5c801776a8b506a52",
                "0a16e5b8df916e845aca761353a4776f61785601768e21ca2b359c893d8a304b3cda271597715650d17f43b37379cd587d5466579e3a59da051b5ed49739a91c996cb34c65c8b7ae68fdf3",
            ),
            (
                Config {
                    symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
                    ..CONFIG
                },
                "6e180c5ae2528fd4799111629b397b2faa48d8074f37cc686aa4139c74103049",
                "6093c37db0385e92860f1213a6e3c75f82b529fad9ddcfdfbcf997dcdf5d8166e275a5ff509362bb50fbbe4f9ef1617ae10c6a7e93f1ef7e5bed7da681278126cd8114f41843d7797007509565b4aca0a3dd473f48265b",
            ),
        ];

        for (config, sk, encrypted) in payloads {
            let decrypted = decrypt_with_config(&decode_hex(sk), &decode_hex(encrypted), &[], &config);
            assert_eq!(decrypted.as_deref(), Ok("hello world🌍".as_bytes()), "{config:?}");
        }
    }
}

#[cfg(test)]
mod error_tests {
    use super::generate_keypair;
    use super::on_curve::{decrypt, encrypt};
    use crate::{Error, consts::ZERO_SECRET};

    const MSG: &str = "hello world🌍";

    #[test]
    pub fn rejects_invalid_key_lengths() {
        let invalid_keys: [&[u8]; 3] = [&[], &[0u8; 31], &[0u8; 33]];

        for key in invalid_keys {
            assert_eq!(encrypt(key, MSG.as_bytes()), Err(Error::InvalidPublicKey));
            assert_eq!(decrypt(key, &[]), Err(Error::InvalidSecretKey));
        }
    }

    #[test]
    pub fn attempts_to_decrypt_with_invalid_key() {
        assert_eq!(decrypt(&ZERO_SECRET, &[]), Err(Error::InvalidMessage));
    }

    #[test]
    pub fn attempts_to_decrypt_incorrect_message() {
        let (sk, pk) = generate_keypair();

        assert_eq!(decrypt(sk.as_bytes(), &[]), Err(Error::InvalidMessage));
        // a valid ephemeral key with nothing after it
        assert_eq!(decrypt(sk.as_bytes(), pk.as_bytes()), Err(Error::InvalidMessage));
    }

    #[test]
    pub fn attempts_to_decrypt_with_another_key() {
        let (_, pk1) = generate_keypair();
        let (sk2, _) = generate_keypair();

        let encrypted = encrypt(pk1.as_bytes(), MSG.as_bytes()).unwrap();
        assert_eq!(decrypt(sk2.as_bytes(), &encrypted), Err(Error::InvalidMessage));
    }
}

/// #180: a low-order public key makes the shared point all zeros, so anyone can decrypt
#[cfg(test)]
mod small_order_tests {
    use alloc::vec::Vec;

    use super::on_curve::{CONFIG, decrypt, encrypt};
    use super::{PUBLIC_KEY_SIZE, PublicKey, decapsulate, diffie_hellman, encapsulate, generate_keypair, parse_pk};
    use crate::Error;
    use crate::consts::ZERO_SECRET;
    use crate::symmetric::{hkdf_derive, sym_encrypt_into};
    use crate::utils::tests::decode_hex;

    const MSG: &[u8] = b"hello world";

    /// The low-order encodings libsodium rejects: five u-coordinates, with 0 and 1 also written as p and p + 1
    const LOW_ORDER: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    /// Each libsodium encoding, then the same with the top bit set, which X25519 ignores
    fn low_order_encodings() -> Vec<[u8; PUBLIC_KEY_SIZE]> {
        let encodings: Vec<[u8; PUBLIC_KEY_SIZE]> = LOW_ORDER
            .iter()
            .flat_map(|hex| {
                let bytes: [u8; PUBLIC_KEY_SIZE] = decode_hex(hex).try_into().unwrap();
                assert_eq!(bytes[PUBLIC_KEY_SIZE - 1] & 0x80, 0, "{hex} has the top bit set");
                let mut top_bit = bytes;
                top_bit[PUBLIC_KEY_SIZE - 1] |= 0x80;
                [bytes, top_bit]
            })
            .collect();
        for (i, encoding) in encodings.iter().enumerate() {
            assert!(!encodings[..i].contains(encoding), "{encoding:02x?} is listed twice");
        }
        encodings
    }

    /// A payload as its author makes it: the ephemeral key, then the message encrypted with the key both sides derive
    fn forge(ephemeral: &PublicKey, shared_point: &[u8; PUBLIC_KEY_SIZE]) -> Vec<u8> {
        let mut payload = ephemeral.as_bytes().to_vec();
        let key = hkdf_derive(ephemeral.as_bytes(), shared_point);
        sym_encrypt_into(
            &mut payload,
            key.as_slice(),
            MSG,
            &[],
            CONFIG.symmetric_algorithm,
            CONFIG.symmetric_nonce_length,
        )
        .unwrap();
        payload
    }

    #[test]
    pub fn rejects_low_order_public_keys() {
        let (sk, _) = generate_keypair();
        for pk in low_order_encodings() {
            assert_eq!(encrypt(&pk, MSG), Err(Error::InvalidPublicKey));
            assert_eq!(
                encapsulate(&sk, &parse_pk(&pk).unwrap(), false),
                Err(Error::InvalidPublicKey)
            );
        }
    }

    #[test]
    pub fn rejects_low_order_ephemeral_keys() {
        let (sk, pk) = generate_keypair();

        let (honest_sk, honest) = generate_keypair();
        let shared_point = diffie_hellman(&honest_sk, &pk).unwrap().to_bytes();
        assert_eq!(decrypt(sk.as_bytes(), &forge(&honest, &shared_point)).unwrap(), MSG);

        // the shared point is all zeros whatever the secret key, so these payloads used to decrypt under any key
        for bytes in low_order_encodings() {
            let ephemeral = parse_pk(&bytes).unwrap();
            assert_eq!(
                decrypt(sk.as_bytes(), &forge(&ephemeral, &ZERO_SECRET)),
                Err(Error::InvalidPublicKey)
            );
            assert_eq!(decapsulate(&ephemeral, &sk, false), Err(Error::InvalidPublicKey));
        }
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    fn test_small_order() {
        super::small_order_tests::rejects_low_order_public_keys();
        super::small_order_tests::rejects_low_order_ephemeral_keys();
    }

    #[wasm_bindgen_test]
    fn test_random() {
        super::random_tests::test_keypair();
        super::random_tests::test_random();
    }

    #[wasm_bindgen_test]
    fn test_known() {
        super::known_tests::test_known_shared_point();
        super::known_tests::test_known_encrypted();
    }

    #[wasm_bindgen_test]
    fn test_error() {
        super::error_tests::rejects_invalid_key_lengths();
        super::error_tests::attempts_to_decrypt_with_invalid_key();
        super::error_tests::attempts_to_decrypt_incorrect_message();
        super::error_tests::attempts_to_decrypt_with_another_key();
    }
}
