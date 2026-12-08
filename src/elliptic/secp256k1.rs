use alloc::vec::Vec;

use getrandom::SysRng;
use rand_core::{CryptoRng, UnwrapErr};

use k256::elliptic_curve::Generate;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{NonZeroScalar, PublicKey as K256PublicKey, SecretKey as K256SecretKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::consts::SharedSecret;
use crate::symmetric::hkdf_derive;

/// A secp256k1 secret key: a nonzero scalar below the curve order, encoded as 32 big-endian bytes
// k256 compares secret keys in constant time
#[derive(Clone, Eq, PartialEq)]
pub struct SecretKey(K256SecretKey);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SecretKey").finish_non_exhaustive()
    }
}

// k256's `SecretKey` clears its scalar when dropped
impl ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    /// Generate a random `SecretKey` from the OS's cryptographically secure random number generator
    ///
    /// # Panics
    ///
    /// If getrandom 0.4 fails to supply randomness. [`generate_from_rng`](Self::generate_from_rng) takes your own RNG
    pub fn generate() -> Self {
        Self::generate_from_rng(&mut UnwrapErr(SysRng))
    }

    /// Generate a random `SecretKey` from the given cryptographically secure random number generator
    pub fn generate_from_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        // `K256SecretKey::generate_from_rng` reads the bytes little-endian and accepts zero. This draws 32 bytes
        // as a big-endian scalar and retries on zero or on the curve order or above, as 0.2 did
        Self(K256SecretKey::from(NonZeroScalar::generate_from_rng(rng)))
    }

    /// Read a secret key from its 32 big-endian bytes
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSecretKey`] if `sk` isn't 32 bytes, or is zero or at least the curve order
    pub fn parse_slice(sk: &[u8]) -> Result<Self, Error> {
        if sk.len() != 32 {
            return Err(Error::InvalidSecretKey);
        }
        K256SecretKey::from_slice(sk)
            .map(Self)
            .map_err(|_| Error::InvalidSecretKey)
    }

    /// The 32 big-endian bytes [`parse_slice`](Self::parse_slice) reads. The copy isn't cleared on drop: wrap it in
    /// [`Zeroizing`] for that
    pub fn serialize(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
}

/// A secp256k1 public key: a point on the curve other than the point at infinity. [`PublicKey::parse_slice`] reads it
/// in each encoding [`PublicKeyFormat`] lists
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey(K256PublicKey);

/// The encoding [`PublicKey::parse_slice`] expects. Passing `None` there picks it from the length
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicKeyFormat {
    /// 33 bytes: `0x02` or `0x03`, then the x coordinate
    Compressed,
    /// 65 bytes: `0x04`, then the x and y coordinates
    Full,
    /// 64 bytes: the x and y coordinates, with no prefix
    Raw,
}

impl PublicKey {
    /// The public key of `sk`: the generator times its scalar
    pub fn from_secret_key(sk: &SecretKey) -> Self {
        Self(sk.0.public_key())
    }

    /// Read a public key in `format`, or, with `None`, in the format its length gives
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] if the length or first byte doesn't match the format, or the bytes aren't a point
    /// of the curve
    pub fn parse_slice(pk: &[u8], format: Option<PublicKeyFormat>) -> Result<Self, Error> {
        let bytes = match (pk.len(), format) {
            (65, None) | (65, Some(PublicKeyFormat::Full)) => pk,
            // k256 also reads `0x05`, the sec1 crate's compact form, which isn't SEC1 and names a point by x alone
            (33, None) | (33, Some(PublicKeyFormat::Compressed)) if matches!(pk[0], 0x02 | 0x03) => pk,
            (64, None) | (64, Some(PublicKeyFormat::Raw)) => {
                let mut full = [0u8; 65];
                full[0] = 0x04;
                full[1..].copy_from_slice(pk);
                return K256PublicKey::from_sec1_bytes(&full)
                    .map(Self)
                    .map_err(|_| Error::InvalidPublicKey);
            }
            _ => return Err(Error::InvalidPublicKey),
        };

        K256PublicKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidPublicKey)
    }

    /// The 65-byte uncompressed encoding (SEC1): `0x04`, then x and y
    pub fn serialize(&self) -> [u8; 65] {
        let encoded = self.0.to_sec1_point(false);
        let mut bytes = [0u8; 65];
        bytes.copy_from_slice(encoded.as_bytes());
        bytes
    }

    /// The 33-byte compressed encoding (SEC1): `0x02` for an even y or `0x03` for an odd one, then x
    pub fn serialize_compressed(&self) -> [u8; 33] {
        let encoded = self.0.to_sec1_point(true);
        let mut bytes = [0u8; 33];
        bytes.copy_from_slice(encoded.as_bytes());
        bytes
    }

    /// Multiply the point by `tweak`'s scalar
    ///
    /// # Errors
    ///
    /// None: secp256k1's order is prime, so a point other than the point at infinity, times a nonzero scalar, is never
    /// the point at infinity. The `Result` is the one 0.2 returned
    pub fn tweak_mul_assign(&mut self, tweak: &SecretKey) -> Result<(), Error> {
        let point = self.0.to_projective() * tweak.0.to_nonzero_scalar().as_ref();
        // only the identity fails, which a valid key and a nonzero scalar can't reach on a prime-order curve
        self.0 = K256PublicKey::from_affine(point.to_affine()).map_err(|_| Error::InvalidPublicKey)?;
        Ok(())
    }
}

/// Generate a `(SecretKey, PublicKey)` pair
///
/// # Panics
///
/// If getrandom 0.4 fails to supply randomness
pub fn generate_keypair() -> (SecretKey, PublicKey) {
    let sk = SecretKey::generate();
    let pk = PublicKey::from_secret_key(&sk);
    (sk, pk)
}

/// The symmetric key a sender derives from its secret key and the receiver's public key, by HKDF over the sender's
/// public key and the shared point. The key clears its bytes on drop
///
/// `compressed` picks the encoding of both points: pass
/// [`Config::is_hkdf_key_compressed`](crate::Config::is_hkdf_key_compressed) to derive the key of a payload made with
/// that config. [`decapsulate`] derives the same key on the receiver's side
///
/// # Errors
///
/// None: the key types hold only a point other than the point at infinity and a nonzero scalar. The `Result` keeps
/// the signature the same in each curve module
pub fn encapsulate(sk: &SecretKey, peer_pk: &PublicKey, compressed: bool) -> Result<Zeroizing<SharedSecret>, Error> {
    encapsulate_with_sender(sk, &PublicKey::from_secret_key(sk), peer_pk, compressed)
}

/// Same as [`encapsulate`], but with the sender's public key provided to skip its derivation
pub(crate) fn encapsulate_with_sender(
    sk: &SecretKey,
    sender_pk: &PublicKey,
    peer_pk: &PublicKey,
    compressed: bool,
) -> Result<Zeroizing<SharedSecret>, Error> {
    let mut shared_point = *peer_pk;
    shared_point.tweak_mul_assign(sk)?;
    Ok(get_shared_secret(sender_pk, &shared_point, compressed))
}

/// The symmetric key a receiver derives from the sender's public key and its own secret key: the one [`encapsulate`]
/// gives the sender, when both pass the same `compressed`. The key clears its bytes on drop
///
/// `compressed` picks the encoding of both points: pass
/// [`Config::is_hkdf_key_compressed`](crate::Config::is_hkdf_key_compressed) to derive the key of a payload made with
/// that config
///
/// # Errors
///
/// None: the key types hold only a point other than the point at infinity and a nonzero scalar. The `Result` keeps
/// the signature the same in each curve module
pub fn decapsulate(sender_pk: &PublicKey, sk: &SecretKey, compressed: bool) -> Result<Zeroizing<SharedSecret>, Error> {
    let mut shared_point = *sender_pk;
    shared_point.tweak_mul_assign(sk)?;
    Ok(get_shared_secret(sender_pk, &shared_point, compressed))
}

/// Parse secret key bytes
pub(crate) fn parse_sk(sk: &[u8]) -> Result<SecretKey, Error> {
    SecretKey::parse_slice(sk)
}

/// Parse public key bytes
pub(crate) fn parse_pk(pk: &[u8]) -> Result<PublicKey, Error> {
    PublicKey::parse_slice(pk, None)
}

/// Public key to bytes
pub(crate) fn pk_to_vec(pk: &PublicKey, compressed: bool) -> Vec<u8> {
    if compressed {
        pk.serialize_compressed().to_vec()
    } else {
        pk.serialize().to_vec()
    }
}

fn get_shared_secret(sender_point: &PublicKey, shared_point: &PublicKey, compressed: bool) -> Zeroizing<SharedSecret> {
    if compressed {
        hkdf_derive(
            &sender_point.serialize_compressed(),
            &shared_point.serialize_compressed(),
        )
    } else {
        hkdf_derive(&sender_point.serialize(), &shared_point.serialize())
    }
}

#[cfg(test)]
mod known_tests {
    use super::{PublicKey, SecretKey, encapsulate, parse_sk};

    use crate::Error;
    use crate::consts::ZERO_SECRET;
    use crate::utils::tests::decode_hex;
    pub fn get_sk(i: u8) -> SecretKey {
        let mut sk = ZERO_SECRET;
        sk[31] = i;
        SecretKey::parse_slice(&sk).unwrap()
    }

    #[test]
    fn test_invalid_secret() {
        // 0 < private key < group order is valid
        let zero = ZERO_SECRET;
        let group_order = decode_hex("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let invalid_sks = [zero.to_vec(), group_order];

        for sk in invalid_sks.iter() {
            assert_eq!(parse_sk(sk).err().unwrap(), Error::InvalidSecretKey);
        }
    }

    #[test]
    fn test_valid_secret() {
        let one = get_sk(1);
        assert!(parse_sk(&one.serialize()).is_ok());

        let group_order_minus_1 = decode_hex("0Xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
        let valid_sks = [group_order_minus_1];
        for sk in valid_sks.iter() {
            parse_sk(sk).unwrap();
        }
    }

    #[test]
    fn test_invalid_secret_length() {
        assert_eq!(parse_sk(&[1u8; 31]), Err(Error::InvalidSecretKey));
        assert_eq!(parse_sk(&[1u8; 33]), Err(Error::InvalidSecretKey));
    }

    #[test]
    pub fn test_known_shared_secret() {
        let sk2 = get_sk(2);
        let sk3 = get_sk(3);
        let pk3 = PublicKey::from_secret_key(&sk3);

        assert_eq!(
            encapsulate(&sk2, &pk3, false).unwrap().to_vec(),
            decode_hex("6f982d63e8590c9d9b5b4c1959ff80315d772edd8f60287c9361d548d5200f82")
        );

        assert_eq!(
            encapsulate(&sk2, &pk3, true).unwrap().to_vec(),
            decode_hex("b192b226edb3f02da11ef9c6ce4afe1c7e40be304e05ae3b988f4834b1cb6c69")
        );
    }

    /// One payload per config: the 0.2 builds for each cipher made the first and the last two, and eciesjs 0.5.0 the
    /// three with compression flags
    #[test]
    pub fn test_known_encrypted() {
        use crate::config::{Config, NonceLength, SymmetricAlgorithm};
        use crate::decrypt_with_config;

        const SK: &str = "e520872701d9ec44dbac2eab85512ad14ad0c42e01de56d7b528abd8524fcb47";
        let payloads = [
            (
                Config::DEFAULT,
                SK,
                "047be1885aeb48d4d4db0c992996725d3264784fef88c5b60782f8d0f940c213227fc3f904f846d5ec3d0fba6653754501e8ebadc421aa3892a20fef33cff0206047058a4cfb4efbeae96b2d019b4ab2edce33328748a0d008a69c8f5816b72d45bd9b5a41bb6ea0127ab23057ec6fcd",
            ),
            (
                Config {
                    is_ephemeral_key_compressed: true,
                    ..Config::DEFAULT
                },
                SK,
                "033d8169d62165331372322220d5694d4c8724cb77ccdfe0015eff7cf2200e5da0a202dced4f1be2cc2347d389c7102f3b51d6aac132f00b3bd172446143b1eae4db1e37a44eadbffb79fe54a39d00e3",
            ),
            (
                Config {
                    is_hkdf_key_compressed: true,
                    ..Config::DEFAULT
                },
                SK,
                "042f32d10c2a39650fc60581baa1eb8b1c60aac137c4a2885a3d4fe79849097538e658c804fda8597c7bb34ebdaba286989dd82b2be532cd0eb3ec2d8315d0f5b7409466dc590c15957ccee05521ada78ea3f8160cb431cd1bdae0c6348877a33744e876b2b93ac12189b0b45966da26",
            ),
            (
                Config {
                    is_ephemeral_key_compressed: true,
                    is_hkdf_key_compressed: true,
                    ..Config::DEFAULT
                },
                SK,
                "02cf035041ce8c45ca75dceef196ac9cbaae38311a6344d3fec64d84a7e92ce7a68903437a621dda249a854c8e19dd1bbf7f888c77db80f2ff9cdf18f0e40b1721aace6e299ca8b54062e56c0b02504d",
            ),
            (
                Config {
                    symmetric_nonce_length: NonceLength::Twelve,
                    ..Config::DEFAULT
                },
                "562b6cd3611d463f2c59218f1be2816472ad4a489450873dd585de7df662bb68",
                "04e1b4678e49066bb9e12cc39aa303bf46b1bf4f565ffa56b9e5ebfa05b756612a548b06dfdd1d06afb64ab7a7e52e26e3a1c69da8fe0c3ea125848d44066f90c826f9a8b0c8951a06d9b20b3d434dc650862d85fcd4fb4b3f30e0658661d24cb9c31bcae0bf56564495c64b",
            ),
            (
                Config {
                    symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
                    ..Config::DEFAULT
                },
                "9445d8b9911622546a266b2e663bf2b498073a64279409afb9ef20f8259c651f",
                "04eaf35ad4dde0ace3f673fec6be164dc68e11aa9c1988d4c1b91f0ccdef94cf591aae4e9daf5f8a87837136fc70811df852015a8b4e2cb374c27db16933536085f34470ffef72667bbe984c145302fc8d37f66563339c47f41ef871ee0ebda8c1bad133c3b203c769cb694e5adbd6c9f02b2eedd939875a",
            ),
        ];

        for (config, sk, encrypted) in payloads {
            let decrypted = decrypt_with_config(&decode_hex(sk), &decode_hex(encrypted), &[], &config);
            assert_eq!(decrypted.as_deref(), Ok("hello world🌍".as_bytes()), "{config:?}");
        }
    }
}

#[cfg(test)]
mod random_tests {
    use rand_core::utils::{fill_bytes_via_next_word, next_u64_via_u32};
    use rand_core::{Infallible, TryCryptoRng, TryRng};

    use super::{SecretKey, generate_keypair};
    use crate::{decrypt, encrypt};

    const MSG: &str = "hello world🌍";
    const BIG_MSG_SIZE: usize = 2 * 1024 * 1024; // 2 MB
    static BIG_MSG: [u8; BIG_MSG_SIZE] = [1u8; BIG_MSG_SIZE];

    fn test_enc_dec(sk: &[u8], pk: &[u8]) {
        let msg = MSG.as_bytes();
        assert_eq!(msg.to_vec(), decrypt(sk, &encrypt(pk, msg).unwrap()).unwrap());
        let msg = &BIG_MSG;
        assert_eq!(msg.to_vec(), decrypt(sk, &encrypt(pk, msg).unwrap()).unwrap());
    }

    #[test]
    fn test_keypair() {
        let (sk1, pk1) = generate_keypair();
        let (sk2, pk2) = generate_keypair();

        assert_eq!(sk1, sk1.clone());
        assert_ne!(sk1, sk2);
        assert_ne!(pk1, pk2);
    }

    /// Hands out a fixed byte stream, so a test can pin which key an RNG's output makes. Fills go through the word
    /// methods, little-endian, so the bytes come out in stream order and every method runs
    struct FixedRng<'a>(&'a [u8]);

    impl TryRng for FixedRng<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let (word, rest) = self.0.split_first_chunk().expect("the stream ran out");
            self.0 = rest;
            Ok(u32::from_le_bytes(*word))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            next_u64_via_u32(self)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            fill_bytes_via_next_word(dst, || self.try_next_u64())
        }
    }

    impl TryCryptoRng for FixedRng<'_> {}

    #[test]
    pub fn test_generate_from_rng_rejects_invalid_scalars() {
        // zero, then a value above the curve order, then all ones: only the last is a valid key
        let mut stream = [0u8; 96];
        stream[32..64].fill(0xff);
        stream[64..].fill(1);
        let sk = SecretKey::generate_from_rng(&mut FixedRng(&stream));
        assert_eq!(sk.serialize(), [1u8; 32]);
    }

    #[test]
    pub fn test_generate_from_rng_reads_big_endian() {
        // 0.2.16 read the RNG's bytes as a big-endian scalar, so a seeded RNG must keep making the same key
        let stream: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let sk = SecretKey::generate_from_rng(&mut FixedRng(&stream));
        assert_eq!(sk.serialize(), stream);
    }

    #[test]
    pub fn test_compressed_public() {
        let (sk, pk) = generate_keypair();
        let (sk, pk) = (&sk.serialize(), &pk.serialize_compressed());
        test_enc_dec(sk, pk);
    }

    #[test]
    pub fn test_uncompressed_public() {
        let (sk, pk) = generate_keypair();
        let (sk, pk) = (&sk.serialize(), &pk.serialize());
        test_enc_dec(sk, pk);
    }

    #[test]
    pub fn test_raw_public_key_encryption() {
        let (sk, pk) = generate_keypair();
        let raw_pk = pk.serialize();
        test_enc_dec(&sk.serialize(), &raw_pk[1..]);
    }
}

#[cfg(test)]
mod error_tests {
    use alloc::format;

    use super::{PublicKey, generate_keypair, parse_pk};
    use crate::{Error, decrypt, encrypt};

    const MSG: &str = "hello world🌍";

    #[test]
    pub fn attempts_to_encrypt_with_invalid_key() {
        assert_eq!(encrypt(&[0u8; 33], MSG.as_bytes()), Err(Error::InvalidPublicKey));
    }

    #[test]
    pub fn attempts_to_decrypt_with_invalid_key() {
        assert_eq!(decrypt(&[0u8; 32], &[]), Err(Error::InvalidSecretKey));
    }

    #[test]
    pub fn attempts_to_decrypt_incorrect_message() {
        let (sk, _) = generate_keypair();

        assert_eq!(decrypt(&sk.serialize(), &[]), Err(Error::InvalidMessage));
        assert_eq!(decrypt(&sk.serialize(), &[0u8; 65]), Err(Error::InvalidPublicKey));
    }

    #[test]
    pub fn attempts_to_decrypt_with_another_key() {
        let (_, pk1) = generate_keypair();
        let (sk2, _) = generate_keypair();

        let encrypted = encrypt(&pk1.serialize_compressed(), MSG.as_bytes()).unwrap();
        assert_eq!(decrypt(&sk2.serialize(), &encrypted), Err(Error::InvalidMessage));
    }

    #[test]
    pub fn attempts_to_parse_invalid_public_key_length() {
        assert_eq!(parse_pk(&[0u8; 32]), Err(Error::InvalidPublicKey));
        assert_eq!(parse_pk(&[0u8; 34]), Err(Error::InvalidPublicKey));
    }

    #[test]
    fn test_secret_key_debug() {
        let (sk, _) = generate_keypair();
        assert_eq!(format!("{:?}", sk), "SecretKey(..)");
    }

    #[test]
    pub fn attempts_to_parse_invalid_public_key_bytes() {
        let mut raw = [0u8; 65];
        raw[0] = 0x04;
        assert_eq!(PublicKey::parse_slice(&raw, None), Err(Error::InvalidPublicKey));
    }

    #[test]
    fn rejects_invalid_curve_points_before_ecdh() {
        let mut invalid_full = [0u8; 65];
        invalid_full[0] = 0x04;
        let invalid_raw = [0u8; 64];

        assert_eq!(encrypt(&invalid_full, MSG.as_bytes()), Err(Error::InvalidPublicKey));
        assert_eq!(encrypt(&invalid_raw, MSG.as_bytes()), Err(Error::InvalidPublicKey));

        let (sk, _) = generate_keypair();
        let mut ciphertext = invalid_full.to_vec();
        ciphertext.extend_from_slice(b"ciphertext");
        assert_eq!(decrypt(&sk.serialize(), &ciphertext), Err(Error::InvalidPublicKey));
    }
}

#[cfg(test)]
mod config_tests {
    use super::generate_keypair;

    use crate::config::{Config, NonceLength, SymmetricAlgorithm};
    use crate::consts::{AEAD_TAG_LENGTH, COMPRESSED_PUBLIC_KEY_SIZE, UNCOMPRESSED_PUBLIC_KEY_SIZE};
    use crate::{Error, decrypt, decrypt_with_config, encrypt, encrypt_with_config};

    const MSG: &str = "helloworld🌍";
    const COMPRESSED: Config = Config {
        is_ephemeral_key_compressed: true,
        is_hkdf_key_compressed: true,
        ..Config::DEFAULT
    };

    #[test]
    pub fn test_ephemeral_key_size() {
        assert_eq!(Config::DEFAULT, Config::default());
        assert_eq!(Config::DEFAULT.ephemeral_key_size(), UNCOMPRESSED_PUBLIC_KEY_SIZE);
        assert_eq!(COMPRESSED.ephemeral_key_size(), COMPRESSED_PUBLIC_KEY_SIZE);
    }

    #[test]
    pub fn test_config_flags() {
        let (sk, pk) = generate_keypair();
        let (sk, pk) = (&sk.serialize(), &pk.serialize());

        for config in [
            Config::DEFAULT,
            Config {
                is_ephemeral_key_compressed: true,
                ..Config::DEFAULT
            },
            Config {
                is_hkdf_key_compressed: true,
                ..Config::DEFAULT
            },
            COMPRESSED,
        ] {
            let encrypted = encrypt_with_config(pk, MSG.as_bytes(), &[], &config).unwrap();
            assert_eq!(
                encrypted.len(),
                config.ephemeral_key_size() + config.nonce_length() + AEAD_TAG_LENGTH + MSG.len()
            );
            assert_eq!(
                decrypt_with_config(sk, &encrypted, &[], &config).unwrap(),
                MSG.as_bytes()
            );
        }

        // a different hkdf flag derives a different key
        let encrypted = encrypt_with_config(pk, MSG.as_bytes(), &[], &COMPRESSED).unwrap();
        let ephemeral_only = Config {
            is_ephemeral_key_compressed: true,
            ..Config::DEFAULT
        };
        assert_eq!(
            decrypt_with_config(sk, &encrypted, &[], &ephemeral_only),
            Err(Error::InvalidMessage)
        );
    }

    /// `encrypt` and `decrypt` are the `_with_config` functions with `Config::DEFAULT` and no AAD
    #[test]
    pub fn test_default_config() {
        let (sk, pk) = generate_keypair();
        let (sk, pk) = (&sk.serialize(), &pk.serialize());

        let encrypted = encrypt(pk, MSG.as_bytes()).unwrap();
        assert_eq!(
            encrypted.len(),
            UNCOMPRESSED_PUBLIC_KEY_SIZE + 16 + AEAD_TAG_LENGTH + MSG.len()
        );
        assert_eq!(
            decrypt_with_config(sk, &encrypted, &[], &Config::DEFAULT).as_deref(),
            Ok(MSG.as_bytes())
        );

        let encrypted = encrypt_with_config(pk, MSG.as_bytes(), &[], &Config::DEFAULT).unwrap();
        assert_eq!(decrypt(sk, &encrypted).as_deref(), Ok(MSG.as_bytes()));

        // `decrypt` refuses payloads made with any other setting
        let others = [
            (
                Config {
                    is_ephemeral_key_compressed: true,
                    ..Config::DEFAULT
                },
                b"".as_slice(),
                Error::InvalidPublicKey,
            ),
            (
                Config {
                    is_hkdf_key_compressed: true,
                    ..Config::DEFAULT
                },
                b"",
                Error::InvalidMessage,
            ),
            (
                Config {
                    symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
                    ..Config::DEFAULT
                },
                b"",
                Error::InvalidMessage,
            ),
            (
                Config {
                    symmetric_nonce_length: NonceLength::Twelve,
                    ..Config::DEFAULT
                },
                b"",
                Error::InvalidMessage,
            ),
            (Config::DEFAULT, b"aad", Error::InvalidMessage),
        ];
        for (config, aad, error) in others {
            let encrypted = encrypt_with_config(pk, MSG.as_bytes(), aad, &config).unwrap();
            assert_eq!(decrypt(sk, &encrypted), Err(error), "{config:?} {aad:?}");
        }
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    fn test_known() {
        super::known_tests::test_known_shared_secret();
        super::known_tests::test_known_encrypted();
    }

    #[wasm_bindgen_test]
    fn test_config() {
        super::config_tests::test_ephemeral_key_size();
        super::config_tests::test_config_flags();
        super::config_tests::test_default_config();
    }

    #[wasm_bindgen_test]
    fn test_random() {
        super::random_tests::test_generate_from_rng_rejects_invalid_scalars();
        super::random_tests::test_generate_from_rng_reads_big_endian();
        super::random_tests::test_compressed_public();
        super::random_tests::test_uncompressed_public();
    }

    #[wasm_bindgen_test]
    fn test_error() {
        super::error_tests::attempts_to_encrypt_with_invalid_key();
        super::error_tests::attempts_to_decrypt_with_invalid_key();
        super::error_tests::attempts_to_decrypt_incorrect_message();
        super::error_tests::attempts_to_decrypt_with_another_key();
    }
}
