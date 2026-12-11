# Changelog

## 0.3.0

Wire-format choices are now fields of `Config` (passed per call), and Cargo features only compile code in ([#178](https://github.com/ecies/rs/issues/178)). The 0.2 format-selecting features fail to compile with a message naming their replacement. Payloads stay compatible with 0.2 once every call passes the matching `Config`, unless another crate in your 0.2 build selected the format for you. See [Upgrading from 0.2](https://github.com/ecies/rs#upgrading-from-02) for a setup-by-setup mapping.

### Breaking changes

#### Configuration and call sites

- Extend `Config` with `elliptic_curve`, `symmetric_algorithm`, and `symmetric_nonce_length`, derive `Copy`, re-export `Config` at the crate root, and add `Config::nonce_length()`.
- Add `EllipticCurve` (`#[non_exhaustive]`, fixed values `Secp256k1 = 0`, `X25519 = 1`, `Ed25519 = 2`), `SymmetricAlgorithm` (`#[non_exhaustive]`), and `NonceLength`, exported in `config` and at the crate root.
- Add `Config::new(elliptic_curve)`, a `const fn` available in every build that sets the other fields to their defaults. `Config::DEFAULT` equals `Config::new(EllipticCurve::Secp256k1)`.
- Remove the global config: `ECIES_CONFIG`, `update_config`, `reset_config`, `is_ephemeral_key_compressed`, `is_hkdf_key_compressed`, and `get_ephemeral_key_size`. `encrypt` and `decrypt` always use `Config::DEFAULT` and no AAD.
- **Calls that still compile with a different meaning:** `encrypt`, `decrypt`, and `_with_config` calls using `Config::DEFAULT` or `Config::default()` always mean secp256k1, AES-256-GCM, and a 16-byte nonce. Once you remove the old 0.2 feature or `update_config` call, those calls still compile. Update every call site they reached, not only the lines flagged by the compiler:
  - After `update_config`: replace every `encrypt` and `decrypt` call with `encrypt_with_config` and `decrypt_with_config`, passing a `Config` that holds your `update_config` values. Existing 0.2.16 `_with_config` calls ignored `update_config` and need no change.
  - After `x25519` or `ed25519`: build without `secp256k1` (as the compile error advises) so the compiler flags every `encrypt`, `decrypt`, `Config::DEFAULT`, `Config::default()`, top-level key, and `utils` call. `Config::DEFAULT.ephemeral_key_size()` now returns `65` (it returned `32` under `x25519` or `ed25519` in 0.2).
  - After `xchacha20`, `aes-short-nonce`, or `aes-12bytes-nonce`: update every call to `_with_config` with the cipher or nonce field set, including configs built from `Config::DEFAULT` or `Config::default()`.

#### Cargo features

- Change default features to `secp256k1` only. AES-256-GCM runs on pure Rust by default; enable `aes-openssl` to keep OpenSSL (identical payloads).
- Gate secp256k1 (`k256`), `Config::DEFAULT`, `Default for Config`, `encrypt`, `decrypt`, and the `ecies::utils` functions behind `secp256k1`. Building with neither `secp256k1` nor `curve25519` now fails with an error naming both (0.2 built secp256k1 anyway).
- Add `curve25519` to compile both X25519 and Ed25519.
- Change `std` to enable k256's `std` and precomputed tables (replacing `once_cell/std` and `parking_lot`). Because 0.2 always built the tables via k256's `critical-section` feature, secp256k1 encryption without `std` is slower (44.6 µs instead of 34.9 µs for 32 bytes on an M5 Pro). Decryption does not use the tables.
- Turn `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce`, and `aes-12bytes-nonce` into compile errors naming the replacement `Config` (removed in 0.4).
- Make `aes-rust` and `zeroize` no-ops, since pure-Rust AES is always compiled and curve25519 secret keys always clear their bytes on drop (removed in 0.4).
- Remove `openssl` and `pure`, deprecated since 0.2.9.

#### Modules, keys, and errors

- Organize each curve in a public module: `ecies::secp256k1`, and (with `curve25519`) `ecies::x25519` and `ecies::ed25519`. Top-level `ecies::{PublicKey, SecretKey}` and `ecies::utils::{generate_keypair, encapsulate, decapsulate}` are always secp256k1 items. Make `ecies::secp256k1::PublicKeyFormat` public.
- Replace per-curve error enums with a single `#[non_exhaustive]` `ecies::Error` (`InvalidPublicKey`, `InvalidSecretKey`, `InvalidMessage`) that implements `core::error::Error` with or without `std`. Some error results change:
  - secp256k1: `InvalidInputLength` becomes `InvalidSecretKey` or `InvalidPublicKey` (for whichever key has the wrong length), and `InvalidAffine` becomes `InvalidPublicKey`.
  - X25519 and Ed25519: wrong-length secret keys return `InvalidSecretKey` instead of `InvalidMessage`.
  - X25519: wrong-length or small-order public keys return `InvalidPublicKey` instead of `InvalidMessage`.
- Reject 33-byte secp256k1 public keys starting with `0x05` (the `sec1` crate's non-SEC1 compact form) with `Error::InvalidPublicKey` in `secp256k1::PublicKey::parse_slice`, `encrypt`, `decrypt`, and `_with_config` for both receiver and ephemeral keys ([#185](https://github.com/ecies/rs/issues/185)). In 0.2.11 to 0.2.16, k256 parsed `0x05` as an even-y point. Encrypting to an odd-y key's `0x05` form produced undecryptable payloads, and rewriting a compressed ephemeral key's `0x02` prefix to `0x05` still decrypted.
- Wrap Ed25519 keys in `ecies::ed25519::{SecretKey, PublicKey}` (0.2 exported them as `[u8; 32]` under the `ed25519` feature):
  - Both support `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, and `AsRef<[u8]>`; `SecretKey::public_key()` derives the public key.
  - `SecretKey` holds the 32-byte seed, prints `SecretKey(..)` in `Debug`, compares in constant time (`==`), implements `Clone` (not `Copy`), and clears its bytes on drop (`Zeroize`, `ZeroizeOnDrop`).
  - `PublicKey` holds the 32-byte encoded point and implements `Copy`, `Eq`, `Hash`, and `Debug`; it drops `[u8; 32]` implementations such as `Default`, `Ord`, and indexing.
- Replace the re-exported `x25519-dalek` `StaticSecret` and `PublicKey` with `ecies::x25519::{SecretKey, PublicKey}` so `x25519-dalek` is no longer part of the public API:
  - Both keep `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, `AsRef<[u8]>`, and `PublicKey::from(&SecretKey)`.
  - `SecretKey` prints `SecretKey(..)` in `Debug`, compares in constant time (`==`), and clears its bytes on drop and on `zeroize()` (`ZeroizeOnDrop`, `Zeroize`).
  - Removed: `diffie_hellman` (`x25519::encapsulate` derives the ECIES symmetric key, not the raw shared secret), `new` and `random_from_rng` (use `x25519::generate_keypair()` or `From<[u8; 32]>`), and `PublicKey`'s `Zeroize` implementation (formerly behind the `zeroize` feature).
- Return `zeroize::Zeroizing<[u8; 32]>` from `encapsulate` and `decapsulate` in every curve module and `ecies::utils`, so the symmetric key clears on drop. Use `*key` for `[u8; 32]` or `key.as_slice()` for `&[u8]`. `zeroize` 1 is now a public dependency.
- Make `ecies::symmetric` private; `sym_encrypt` and `sym_decrypt` are no longer public.
- Limit `consts` to fixed sizes: remove `NONCE_LENGTH`, `NONCE_TAG_LENGTH`, `EMPTY_BYTES`, and curve25519's `PUBLIC_KEY_SIZE`; add `CURVE25519_PUBLIC_KEY_SIZE` and `XCHACHA20_NONCE_LENGTH`.

#### Dependencies and randomness

- Bump `curve25519-dalek` to 5, `x25519-dalek` to 3, and `ed25519-dalek` to 3, with `rand_core` 0.10 and `getrandom` 0.4.4 or later as public dependencies:
  - `secp256k1::SecretKey::generate_from_rng` now takes a `rand_core` 0.10 `CryptoRng` and generates the same key from the same RNG bytes as in 0.2.
  - Remove the deprecated `secp256k1::SecretKey::random` (which took `rand_core` 0.6's `OsRng`).
  - On unsupported targets, supply randomness via getrandom 0.4's custom backend (`--cfg getrandom_backend="custom"`) instead of getrandom 0.2's `register_custom_getrandom!`.
  - On `wasm32-unknown-unknown`, randomness still comes from JavaScript via getrandom 0.4's `wasm_js` feature (replacing 0.2's `js`). Builds without JavaScript can now override it with the custom backend (0.2's `js` feature took precedence). The minimum `getrandom` version is 0.4.4 because 0.4.3 fails to compile with `wasm_js` and a custom backend.

### Other changes

- Remove the `critical-section` requirement for `no_std` binaries. Drop `once_cell`, `lock_api`, `parking_lot`, direct `typenum`, and `k256/critical-section` (on `wasm32-unknown-unknown`, `once_cell` remains transitively via `wasm-bindgen`).
- Add `#![forbid(unsafe_code)]` after removing the global config's lock, which was the crate's only `unsafe` block.
- Implement `ZeroizeOnDrop` on `secp256k1::SecretKey` to match the curve25519 secret keys (k256 already cleared it on drop).
- Always compile pure-Rust AES-256-GCM and XChaCha20-Poly1305 so `Config` can choose the cipher at runtime, and enable their `zeroize` features to wipe key copies on drop.
- Feed the sender's public key and shared point sequentially into HKDF instead of joining them in a heap buffer that was freed without wiping ([#189](https://github.com/ecies/rs/issues/189)). Derived keys are unchanged.
- CI checks payloads in both directions against ecies 0.2.16 (ten feature setups covering every curve, cipher, and nonce length) and eciesjs 0.5 (every curve and cipher). It also builds for `thumbv7em-none-eabihf` and links and runs host binaries with and without `std`. Remove the `demo.ecies.org` test along with the `reqwest`, `tokio`, and `futures-util` dev-dependencies.
- Documentation and docs.rs:
  - Build docs.rs with `curve25519` and `aes-openssl` and mark each item with the features it requires.
  - Document per-curve key encodings on `EllipticCurve`, `compressed` behavior on `encapsulate` and `decapsulate`, and `getrandom` failure panics on `encrypt`, `encrypt_with_config`, and key generation (same behavior as 0.2, now documented).
  - Show top-level `ecies::{PublicKey, SecretKey}` and `ecies::utils` functions as re-exports of `ecies::secp256k1` items instead of separate pages, so their 0.2 doc pages are gone.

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
