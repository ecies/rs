# Changelog

## 0.3.0

Every choice that changes the payload is a `Config` field, passed on each call, and features only compile code in ([#178](https://github.com/ecies/rs/issues/178)). The 0.2 features that chose the format fail the build with a message naming their replacement, and the other 0.2 setups make the same payloads on 0.3 once every call uses the replacement, unless another crate in the build chose their format. The README's [Upgrading from 0.2](https://github.com/ecies/rs#upgrading-from-02) maps each setup.

Breaking changes:

- `Config` gains `elliptic_curve`, `symmetric_algorithm` and `symmetric_nonce_length`, and derives `Copy`. Add the enums `EllipticCurve` and `SymmetricAlgorithm`, both `#[non_exhaustive]`, and `NonceLength`, in `config` and at the root, where `Config` is now exported too, and `Config::nonce_length()`. `EllipticCurve`'s values are fixed: `Secp256k1 = 0`, `X25519 = 1` and `Ed25519 = 2`
- Add `Config::new(elliptic_curve)`, a `const fn` in every build that leaves the other fields at their defaults. `Config::DEFAULT` is `Config::new(EllipticCurve::Secp256k1)`
- Remove the global config: `ECIES_CONFIG`, `update_config`, `reset_config`, `is_ephemeral_key_compressed`, `is_hkdf_key_compressed` and `get_ephemeral_key_size`. `encrypt` and `decrypt` use `Config::DEFAULT` and no AAD
- `encrypt` and `decrypt`, and the `_with_config` pair with `Config::DEFAULT`, always mean secp256k1 with AES-256-GCM and a 16-byte nonce. In 0.2 the `x25519`, `ed25519`, `xchacha20` and `aes-short-nonce` (or `aes-12bytes-nonce`) features chose these, and `update_config` too for `encrypt` and `decrypt`. Code that used them compiles once that feature or call is gone, so pass its `Config` on every call it reached, not only on the lines the compiler flags: `encrypt` and `decrypt` for `update_config`, which 0.2.16's `encrypt_with_config` and `decrypt_with_config` ignored, and every call for a feature. The `x25519` and `ed25519` build errors say to build without `secp256k1`, so that the compiler flags each of these calls, and the cipher ones say every call needs the `_with_config` pair, with the field set, also in a `Config` built from `Config::DEFAULT` or `Config::default()`. `Config::DEFAULT.ephemeral_key_size()` is 65, where 0.2 with `x25519` or `ed25519` gave 32
- Features:
  - The default features are `secp256k1` only, so AES-256-GCM runs on pure Rust by default. Enable `aes-openssl` to keep OpenSSL. Both make the same payloads
  - `secp256k1` compiles secp256k1 (k256). `Config::DEFAULT`, `Default for Config`, `encrypt`, `decrypt` and the `utils` functions exist only with it. A build with neither `secp256k1` nor `curve25519` fails with a message naming both, where 0.2 built secp256k1 anyway
  - Add `curve25519`, which compiles X25519 and Ed25519
  - `std` enables k256's `std` and its precomputed tables, instead of `once_cell/std` and `parking_lot`. 0.2 always built the tables, through k256's `critical-section` feature, so without `std` secp256k1 encryption is slower: 44.6 µs instead of 34.9 µs for 32 bytes on an M5 Pro. Decryption doesn't use the tables
  - `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce` and `aes-12bytes-nonce` fail the build with a message naming the `Config` that replaced them. They are removed in 0.4
  - `aes-rust` and `zeroize` do nothing, since pure Rust AES is always compiled and the curve25519 secret keys always clear their bytes on drop. They are removed in 0.4
  - Remove `openssl` and `pure`, deprecated since 0.2.9
- Each curve has a public module: `ecies::secp256k1`, and `ecies::x25519` and `ecies::ed25519` with `curve25519`. `ecies::{PublicKey, SecretKey}` and `ecies::utils::{generate_keypair, encapsulate, decapsulate}` are always secp256k1's. `ecies::secp256k1::PublicKeyFormat` can now be named
- One `ecies::Error`, `#[non_exhaustive]`, with `InvalidPublicKey`, `InvalidSecretKey` and `InvalidMessage`, replaces each curve's error enum. It implements `core::error::Error` with or without `std`. Some results change:
  - On secp256k1, `InvalidInputLength` becomes `InvalidSecretKey` or `InvalidPublicKey`, for whichever key has the wrong length, and `InvalidAffine` becomes `InvalidPublicKey`
  - On X25519 and Ed25519, a secret key of the wrong length gives `InvalidSecretKey` instead of `InvalidMessage`
  - On X25519, a public key of the wrong length or of small order gives `InvalidPublicKey` instead of `InvalidMessage`
- Reject a 33-byte secp256k1 public key that starts with `0x05`, the sec1 crate's compact form, which isn't SEC1, with `InvalidPublicKey`: in `secp256k1::PublicKey::parse_slice`, and so in `encrypt`, `decrypt` and the `_with_config` pair, for the receiver's key and the ephemeral key. ecies 0.2.11 to 0.2.16 passed such a key to k256, which reads it as the point with even y, so a payload encrypted to the `0x05` form of a key with odd y didn't decrypt with that key's secret key, and a compressed payload whose ephemeral key started with `0x02` also decrypted with that byte rewritten to `0x05` ([#185](https://github.com/ecies/rs/issues/185))
- Ed25519 keys, which 0.2 exported as `ecies::{SecretKey, PublicKey}` with the `ed25519` feature, were both `[u8; 32]`. 0.3's `ecies::ed25519::{SecretKey, PublicKey}` wrap the 32 bytes: the seed and the encoded point. Both convert with `From<[u8; 32]>`, `as_bytes()`, `to_bytes()` and `AsRef<[u8]>`, and `SecretKey::public_key()` gives the public key. The secret key's `Debug` prints `SecretKey(..)`, `==` compares in constant time, and it is `Clone` but not `Copy`. It clears its bytes on drop (`Zeroize` and `ZeroizeOnDrop`). The public key is `Copy`, `Eq`, `Hash` and `Debug`, and has none of the array's other impls, such as `Default`, `Ord` and indexing
- X25519 keys, which 0.2 exported as `ecies::{SecretKey, PublicKey}` with the `x25519` feature, were x25519-dalek's `StaticSecret` and `PublicKey`. 0.3's `ecies::x25519::{SecretKey, PublicKey}` are ecies's own types, so x25519-dalek is no longer part of ecies's interface. They keep `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, `AsRef<[u8]>` and `PublicKey::from(&SecretKey)`. The secret key's `Debug` prints `SecretKey(..)`, `==` compares in constant time, and it clears its bytes on drop and on `zeroize()` (`ZeroizeOnDrop` and `Zeroize`). Gone: `diffie_hellman`, since `x25519::encapsulate` derives the key ECIES uses; `new` and `random_from_rng`, for which use `x25519::generate_keypair()` or `From<[u8; 32]>`; and the public key's `Zeroize`, which 0.2's `zeroize` feature derived
- `encapsulate` and `decapsulate`, in each curve module and in `utils`, return the symmetric key as `zeroize::Zeroizing<[u8; 32]>`, which clears it on drop. Write `*key` for the array, or `key.as_slice()` for `&[u8]`. zeroize 1 is now a public dependency
- `ecies::symmetric` is private, so `sym_encrypt` and `sym_decrypt` are gone
- `consts` keeps fixed sizes only. Remove `NONCE_LENGTH`, `NONCE_TAG_LENGTH`, `EMPTY_BYTES` and the curve25519 `PUBLIC_KEY_SIZE`, and add `CURVE25519_PUBLIC_KEY_SIZE` and `XCHACHA20_NONCE_LENGTH`
- Bump curve25519-dalek to 5, x25519-dalek to 3 and ed25519-dalek to 3, with rand_core 0.10 and getrandom 0.4.4 or later, which are public dependencies:
  - `secp256k1::SecretKey::generate_from_rng` takes a rand_core 0.10 `CryptoRng`, and makes the same key from the same RNG bytes as 0.2
  - Remove the deprecated `secp256k1::SecretKey::random`, which took rand_core 0.6's `OsRng`
  - On a target getrandom doesn't support, provide randomness through getrandom 0.4's custom backend (`--cfg getrandom_backend="custom"`) instead of getrandom 0.2's `register_custom_getrandom!`
  - On `wasm32-unknown-unknown`, randomness still comes from JavaScript: ecies turns on getrandom 0.4's `wasm_js` feature, as it turned on getrandom 0.2's `js` feature. A build there without JavaScript can now use the custom backend, which getrandom 0.2's `js` feature took precedence over. getrandom 0.4.3 fails to compile with `wasm_js` on and the custom backend chosen, hence 0.4.4

Other changes:

- Binaries without `std` no longer need a `critical-section` implementation to link. ecies no longer depends on `once_cell`, `lock_api` or `parking_lot`, or directly on `typenum`, and no longer turns on k256's `critical-section` feature. On `wasm32-unknown-unknown`, `once_cell` stays in the graph through wasm-bindgen
- `#![forbid(unsafe_code)]`: the global config's lock, the crate's only `unsafe`, is gone
- `secp256k1::SecretKey` is `ZeroizeOnDrop`, as the curve25519 secret keys are. k256 already cleared it on drop
- AES-256-GCM on pure Rust and XChaCha20-Poly1305 are always compiled, which is what lets `Config` choose the cipher, and clear their copies of the key on drop (aes-gcm's and chacha20poly1305's `zeroize` features)
- Key derivation feeds HKDF the sender's public key and then the shared point, instead of joining them in a buffer that was freed without being wiped, which left the shared point in freed memory. The key is the same ([#189](https://github.com/ecies/rs/issues/189))
- CI checks payloads in both directions against ecies 0.2.16, on ten of its feature setups, which cover each curve, cipher and nonce length, and against eciesjs 0.5, on every curve and cipher. It also builds for `thumbv7em-none-eabihf`, and links and runs a binary with and without `std`. The test against the demo.ecies.org server is removed, with its reqwest, tokio and futures-util dev-dependencies
- docs.rs builds with `curve25519` and `aes-openssl`, and marks each item with the features it needs. The `EllipticCurve` docs list each curve's key encodings, the `encapsulate` and `decapsulate` docs say what `compressed` does on each curve, and the docs of `encrypt`, `encrypt_with_config` and key generation say they panic if getrandom fails. 0.2's did too, without saying so. `ecies::{PublicKey, SecretKey}` and the `utils` functions are listed as re-exports of the `secp256k1` items, which have the only pages, so their 0.2 pages are gone

## 0.2.16

- Reject small-order x25519 and ed25519 public keys, and mixed-order ed25519 keys, in `encrypt`, `decrypt`, their `_with_config` versions, `encapsulate` and `decapsulate`: ed25519 returns `Error::InvalidPublicKey`, and x25519 returns `Error::InvalidMessage`. With a small-order key the shared point is predictable, so anyone could decrypt a message sent to such a key, and a forged message carrying one as its ephemeral key decrypted under every secret key ([#180](https://github.com/ecies/rs/issues/180))
- Add `encrypt_with_config` and `decrypt_with_config`, which take additional authenticated data (AAD) and a `Config` instead of reading the global config. The AAD support comes from [#159](https://github.com/ecies/rs/pull/159) by beardedeagle
- Add `Config::DEFAULT` and `Config::ephemeral_key_size()`, and derive `Clone`, `Debug`, `PartialEq`, `Eq` and `Hash` for `Config`
- Deprecate the global config: `ECIES_CONFIG`, `update_config`, `reset_config`, `is_ephemeral_key_compressed`, `is_hkdf_key_compressed` and `get_ephemeral_key_size`. 0.3 removes them ([#178](https://github.com/ecies/rs/issues/178))
- Announce 0.3's feature changes: the `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce` and `aes-12bytes-nonce` features will fail the build with a message naming the replacement `Config` field, and X25519 and Ed25519 move behind one `curve25519` feature. The backend aliases `openssl` and `pure` are removed. `secp256k1` will control whether secp256k1 is built, and a build with no curve feature will fail. Pure Rust becomes the default AES backend; enable `aes-openssl` to keep OpenSSL ([#178](https://github.com/ecies/rs/issues/178))
- `encrypt` and `decrypt` read the global config once per call, so a concurrent `update_config` can no longer mix the two flags
- Document enabling `std` on targets with the standard library: outside wasm32, binaries fail to link without it unless another dependency enables `once_cell/std` or provides a `critical-section` implementation

## 0.2.15

- Fix the OpenSSL AES backend (`aes-openssl`, the default) panicking on messages over 2 GiB, in both `encrypt` and `decrypt` ([#174](https://github.com/ecies/rs/issues/174))

## 0.2.14

- Stop printing secp256k1 `SecretKey` bytes in `Debug`, and compare secret keys in constant time

## 0.2.13

- Bump k256 to 0.14 to fix [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) from crypto-bigint, without changing the public interface
- Bump MSRV to 1.87 per crypto-bigint (1.87) and elliptic-curve (1.87)

## 0.2.12

- Bump MSRV to 1.85 and edition to 2024
- Bump dev dependencies
- Bump hkdf, sha2, aes-gcm and chacha20poly1305
- Revamp encapsulate and encrypt performance
- Reject malformed x25519/ed25519 key lengths instead of panicking
- Prepare for the upcoming curve libraries bump (k256, curve25519-dalek, x25519-dalek, ed25519-dalek). Those versions move to rand_core 0.10, where `OsRng` no longer exists (replaced by `getrandom::SysRng`)
  - Note: to make your code forward-compatible, prefer `utils::generate_keypair()`, or `SecretKey::generate()` added in this release. `SecretKey::generate_from_rng(rng)` is also added, but its `rng` parameter will change to a rand_core 0.10 type

## 0.2.11

- Migrate to k256 from libsecp256k1
- Bump MSRV to 1.81 per openssl (1.80) and ed25519-dalek (1.81)

## 0.2.10

- Add homemade rwlock for `no_std`
- Add `zeroize` feature for x25519/ed25519
- Add `compressed` argument to encapsulate/decapsulate functions
  - Note: this might break a little of client code but can be easily fixed

## 0.2.9

- Add ed25519 support
- Add renamed features: `aes-openssl`, `aes-rust`, `aes-short-nonce`. The old features (`openssl`, `pure`, `aes-12bytes-nonce`) are still supported, but will be removed in the future

## 0.2.8

- Bump dependencies
- Add x25519 support

## 0.2.1 ~ 0.2.7

- Support `no_std`
- Revamp documentation
- Revamp configuration and add XChaCha20-Poly1305 backend
- Add configuration for more compatibility
- Revamp error handling
- Migrate to edition 2021
- Bump dependencies

## 0.2.0

- Revamp documentation
- Optional pure Rust AES backend
- WASM compatibility

## 0.1.1 ~ 0.1.5

- Bump dependencies
- Update documentation
- Fix error handling

## 0.1.0

- First beta version release
