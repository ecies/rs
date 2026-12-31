# eciesrs

[![Codacy Badge](https://api.codacy.com/project/badge/Grade/1c6d6ed949dd4836ab97421039e8be75)](https://app.codacy.com/gh/ecies/rs/dashboard)
[![License](https://img.shields.io/github/license/ecies/rs.svg)](https://github.com/ecies/rs/blob/master/LICENSE)
[![Crates](https://img.shields.io/crates/v/ecies)](https://crates.io/crates/ecies)
[![Recent Downloads](https://img.shields.io/crates/dr/ecies)](https://lib.rs/crates/ecies)
[![Doc](https://docs.rs/ecies/badge.svg)](https://docs.rs/ecies/latest/ecies/)
[![CI](https://img.shields.io/github/actions/workflow/status/ecies/rs/ci.yml)](https://github.com/ecies/rs/actions)
[![Codecov](https://img.shields.io/codecov/c/github/ecies/rs.svg)](https://codecov.io/gh/ecies/rs)

Elliptic Curve Integrated Encryption Scheme (ECIES) for secp256k1 and curve25519 (X25519 and Ed25519) in Rust, on pure-Rust curve implementations.

It uses HKDF-SHA256 for key derivation with AES-256-GCM or XChaCha20-Poly1305.

This is the Rust version of [eciesjs](https://github.com/ecies/js). It supports `no_std` (see [no_std and embedded targets](#no_std-and-embedded-targets)) and WebAssembly (see [WASM compatibility](#wasm-compatibility)).

Upgrading from 0.2? See [Upgrading from 0.2](#upgrading-from-02).

## Quick start

```toml
ecies = {version = "0.3", features = ["std"]} # MSRV is 1.87
```

`no_std` is the default. On targets with the standard library, enable `std` to turn on k256's precomputed tables for faster secp256k1 encryption. Without `std`, binaries no longer need the `critical-section` implementation that 0.2 required (see [no_std and embedded targets](#no_std-and-embedded-targets)).

```rust
use ecies::secp256k1::generate_keypair;
use ecies::{decrypt, encrypt};

const MSG: &str = "hello world🌍";
let (sk, pk) = generate_keypair();
let (sk, pk) = (&sk.serialize(), &pk.serialize());

let msg = MSG.as_bytes();
assert_eq!(
    msg,
    decrypt(sk, &encrypt(pk, msg).unwrap()).unwrap().as_slice()
);
```

`encrypt` and `decrypt` use [`Config::DEFAULT`](#config) (secp256k1 and AES-256-GCM with a 16-byte nonce) and no AAD. For any other settings or AAD, use `encrypt_with_config` and `decrypt_with_config`.

## Config

Every setting that changes the wire format is a field of `Config`, passed on each call. The payload does not store the config, so both sides must use the same `Config`.

| Field | Choices | Default |
| --- | --- | --- |
| `elliptic_curve` | `EllipticCurve::Secp256k1`, `X25519`, or `Ed25519` (enabled by [Cargo features](#cargo-features)) | `Secp256k1` |
| `is_ephemeral_key_compressed` | secp256k1 only: send the ephemeral public key as 33 bytes instead of 65 | `false` |
| `is_hkdf_key_compressed` | secp256k1 only: derive the symmetric key from compressed points instead of uncompressed ones | `false` |
| `symmetric_algorithm` | `SymmetricAlgorithm::Aes256Gcm` or `XChaCha20` (XChaCha20-Poly1305) | `Aes256Gcm` |
| `symmetric_nonce_length` | AES-256-GCM only: `NonceLength::Sixteen` or `Twelve` bytes (XChaCha20 always uses 24) | `Sixteen` |

```rust
use ecies::{Config, EllipticCurve, SymmetricAlgorithm, decrypt_with_config, encrypt_with_config};

const CONFIG: Config = Config {
    symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
    ..Config::new(EllipticCurve::X25519)
};

let (sk, pk) = ecies::x25519::generate_keypair();
let encrypted = encrypt_with_config(pk.as_bytes(), b"msg", b"", &CONFIG).unwrap();
assert_eq!(b"msg", decrypt_with_config(sk.as_bytes(), &encrypted, b"", &CONFIG).unwrap().as_slice());
```

- `Config::new(curve)` works in any feature setup and sets all other fields to their defaults.
- `Config::DEFAULT` and `Config::default()` equal `Config::new(EllipticCurve::Secp256k1)` and exist only with the `secp256k1` feature.
- `==` compares every field, including fields ignored by the selected curve or cipher. Two configs that produce compatible payloads can still compare unequal.

### Additional authenticated data (AAD)

If you store encrypted values by name, pass the entry name as AAD. The payload does not contain the AAD, so pass the same bytes when decrypting. If someone swaps two entries, neither value decrypts under the other entry's name.

```rust
use ecies::secp256k1::generate_keypair;
use ecies::{Config, decrypt_with_config, encrypt_with_config};

let (sk, pk) = generate_keypair();
let (sk, pk) = (&sk.serialize(), &pk.serialize());

let encrypted = encrypt_with_config(pk, b"msg", b"DATABASE_PASSWORD", &Config::DEFAULT).unwrap();
assert_eq!(
    b"msg",
    decrypt_with_config(sk, &encrypted, b"DATABASE_PASSWORD", &Config::DEFAULT).unwrap().as_slice()
);
assert!(decrypt_with_config(sk, &encrypted, b"API_TOKEN", &Config::DEFAULT).is_err());
```

With empty AAD (`b""`) and `Config::DEFAULT`, `encrypt_with_config` and `decrypt_with_config` behave the same as `encrypt` and `decrypt`.

### Elliptic curves

- **secp256k1** (default): Keys and functions are in `ecies::secp256k1`. Top-level `ecies::{PublicKey, SecretKey}` and the `ecies::utils` functions re-export those same items.
- **X25519** (`curve25519` feature): Keys and functions are in `ecies::x25519`. This is the recommended curve25519 option.
- **Ed25519** (`curve25519` feature): Keys and functions are in `ecies::ed25519`. This encrypts to Ed25519 signature keys; use it only if you know what you are doing.

Key handling details:

- **Zeroizing:** Every curve's secret key clears its bytes on drop. `encapsulate` and `decapsulate` return `Zeroizing<[u8; 32]>`, which also clears its bytes on drop.
- **Key encodings:** Each curve reads keys in its own format (see the `EllipticCurve` docs). X25519 accepts any 32 bytes as a public key except low-order points, so passing an Ed25519 key or a secret key by mistake produces a payload that nobody can decrypt.
- **secp256k1 compression:** Setting `is_ephemeral_key_compressed: true` writes a 33-byte ephemeral public key prefix instead of 65 bytes. Setting `is_hkdf_key_compressed: true` derives the symmetric key from compressed points (`ephemeral public key` and `shared public key`) instead of uncompressed ones. `encapsulate` and `decapsulate` take this flag as their `compressed` argument. X25519 and Ed25519 ignore both flags and that argument.

### Symmetric ciphers

- **AES-256-GCM** (default): The default nonce is 16 bytes, or 12 bytes with `NonceLength::Twelve`. It runs on the [pure-Rust implementation](https://github.com/RustCrypto/AEADs); enable `aes-openssl` to run it on OpenSSL, which makes the same payloads and is faster on large messages (see [Benchmark](#benchmark)).
- **XChaCha20-Poly1305**: It always uses a 24-byte nonce. See [Why XChaCha20-Poly1305 instead of AES-256-GCM](#why-xchacha20-poly1305-instead-of-aes-256-gcm).

## Cargo features

Features only compile code in. They never change defaults or wire formats, so features enabled by another crate in your dependency graph cannot alter your payloads.

| Feature | What it enables | Default |
| --- | --- | --- |
| `secp256k1` | `ecies::secp256k1`, `EllipticCurve::Secp256k1`, top-level `PublicKey` and `SecretKey`, the `ecies::utils` functions, `Config::DEFAULT`, `Default` for `Config` and `EllipticCurve`, `encrypt`, and `decrypt` | Yes |
| `curve25519` | `ecies::x25519`, `ecies::ed25519`, `EllipticCurve::X25519`, and `EllipticCurve::Ed25519` | No |
| `aes-openssl` | OpenSSL backend for AES-256-GCM (replaces pure Rust) | No |
| `std` | k256's `std` feature and precomputed basepoint tables | No |
| `aes-rust`, `zeroize` | No-op (removed in 0.4) | No |
| `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce`, `aes-12bytes-nonce` | Compile error naming the `Config` replacement (removed in 0.4) | No |

With `default-features = false`, enable at least one of `secp256k1` or `curve25519`; enabling neither fails the build. Use explicit feature lists instead of `--all-features`, because `--all-features` turns on the 0.2 format-selecting features that fail the build.

## Upgrading from 0.2

In 0.3, wire-format choices move from Cargo features and global state into `Config`, passed on each call. The old format-selecting features fail to compile with a message naming their replacement. Payloads stay wire-compatible with 0.2 once every call passes the matching `Config`, unless another crate in your 0.2 build selected the format for you.

### Setup migration

| 0.2 setup | 0.3 replacement | Payloads |
| --- | --- | --- |
| Default features, no `update_config` | No change. Add `features = ["aes-openssl"]` to keep OpenSSL speed | Same |
| `update_config(Config { ... })` | `const CONFIG: Config = Config { ..., ..Config::DEFAULT };` with `encrypt_with_config(pk, msg, b"", &CONFIG)` and `decrypt_with_config` | Same |
| Another crate calls `update_config`, or enables `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce`, or `aes-12bytes-nonce` | Set those fields in your own `Config` (see [Calls that still compile](#calls-that-still-compile)) | Change unless updated |
| `features = ["x25519"]` | `default-features = false, features = ["curve25519"]`, `Config::new(EllipticCurve::X25519)`, keys from `ecies::x25519` | Same |
| `features = ["ed25519"]` | `default-features = false, features = ["curve25519"]`, `Config::new(EllipticCurve::Ed25519)`, keys from `ecies::ed25519` | Same |
| `default-features = false, features = ["secp256k1", "xchacha20"]` | Default features, `symmetric_algorithm: SymmetricAlgorithm::XChaCha20` | Same |
| `features = ["aes-short-nonce"]` or `["aes-12bytes-nonce"]` | `symmetric_nonce_length: NonceLength::Twelve` | Same |
| `default-features = false, features = ["secp256k1", "aes-rust"]` | Default features | Same |
| `features = ["openssl"]`, or `default-features = false, features = ["pure"]` | `aes-openssl`, or default features for pure Rust (Cargo reports unknown features) | Same |
| `default-features = false` (no curve feature) | Add `features = ["secp256k1"]` (fails to build otherwise) | Same |
| Target with the standard library, without `std` | Add `features = ["std"]` to keep k256's precomputed tables (always enabled in 0.2) | Same |
| `no_std` with a `critical-section` implementation | No change. `critical-section` is no longer needed, but secp256k1 encryption is slower without `std` (see [Benchmark](#benchmark)) | Same |
| `no_std` with getrandom 0.2's `custom` feature | Use getrandom 0.4's custom backend (see [no_std and embedded targets](#no_std-and-embedded-targets)) | Same |

### Calls that still compile

With the `secp256k1` feature enabled, `encrypt`, `decrypt`, and `Config::DEFAULT` still compile, and they always mean secp256k1, AES-256-GCM, and a 16-byte nonce. If a 0.2 feature or `update_config` chose another format, a call it reached that you leave unchanged fails at runtime on your 0.2 payloads with `Error::InvalidPublicKey` or `Error::InvalidMessage`, and 0.2 cannot decrypt what it produces.

Audit call sites according to what you used in 0.2:

- **Migrating from `x25519` or `ed25519`:** Build with `default-features = false, features = ["curve25519"]` first. The compiler then flags every `encrypt`, `decrypt`, `Config::DEFAULT`, `Config::default()`, top-level key, and `ecies::utils` call. If you also need secp256k1, re-enable `secp256k1` after fixing those errors. If another crate keeps `secp256k1` enabled, run `cargo tree -e features -i ecies` to find it. Also check `Config::DEFAULT.ephemeral_key_size()`, which now returns `65` (it returned `32` under `x25519` or `ed25519` in 0.2).
- **Migrating from `xchacha20`, `aes-short-nonce`, or `aes-12bytes-nonce`:** The compiler flags only the Cargo feature. Replace every `encrypt` and `decrypt` call with `encrypt_with_config` and `decrypt_with_config` using your `Config`. Update any 0.2.16 `encrypt_with_config` and `decrypt_with_config` calls too, including configs built from `Config::DEFAULT` or `Config::default()`, because the 0.2 feature affected those calls as well.
- **Migrating from `update_config`:** The compiler flags only `update_config`. Replace every `encrypt` and `decrypt` call with `encrypt_with_config` and `decrypt_with_config` using your `Config`. Leave existing 0.2.16 `encrypt_with_config` and `decrypt_with_config` calls as they are, because `update_config` did not affect them.
- **Another crate chose the format in 0.2:** If another crate in your dependency graph called `update_config` or enabled a 0.2 format feature, its settings no longer affect your 0.3 calls. Set those same fields in your own `Config` (on `encrypt` and `decrypt` for `update_config`, or on every call for a feature).

### API changes

The compiler reports all remaining API changes:

| 0.2 | 0.3 |
| --- | --- |
| `ecies::{PublicKey, SecretKey}` and the `ecies::utils` functions with `x25519` or `ed25519` | `ecies::x25519` or `ecies::ed25519` (those re-exports are always secp256k1's) |
| Ed25519 keys as `[u8; 32]` | `ecies::ed25519::{SecretKey, PublicKey}`: `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, `AsRef<[u8]>`, `sk.public_key()`. `SecretKey`'s `Debug` hides bytes |
| X25519 keys as x25519-dalek's `StaticSecret` and `PublicKey` | `ecies::x25519::{SecretKey, PublicKey}`: `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, `AsRef<[u8]>`, `PublicKey::from(&sk)` (see note below) |
| `encapsulate` and `decapsulate` returning `[u8; 32]` | `Zeroizing<[u8; 32]>` (clears on drop): use `*key` for `[u8; 32]` or `key.as_slice()` for `&[u8]` |
| `SecretKey::random()` | `SecretKey::generate()`. `generate_from_rng` now takes a `rand_core` 0.10 RNG |
| `ecies::symmetric::{sym_encrypt, sym_decrypt}` | Removed: use `encrypt_with_config` and `decrypt_with_config` for ECIES, or `aes-gcm` or `chacha20poly1305` directly |
| `consts::NONCE_LENGTH`, `NONCE_TAG_LENGTH`, `config::get_ephemeral_key_size()` | `config.nonce_length()`, `config.nonce_length() + consts::AEAD_TAG_LENGTH`, `config.ephemeral_key_size()` |
| `consts::PUBLIC_KEY_SIZE` with `x25519` or `ed25519` | `consts::CURVE25519_PUBLIC_KEY_SIZE` |
| `consts::EMPTY_BYTES` | `&[]` |
| Global config (`ECIES_CONFIG`, `update_config`, `reset_config`, getters) | Pass a `Config` on each call |
| Per-curve error enums | Unified `ecies::Error` (`#[non_exhaustive]`) |

**X25519 wrapper differences:** `ecies::x25519` removes `x25519-dalek`'s `diffie_hellman`, `new`, `random_from_rng`, and `PublicKey`'s `Zeroize` implementation. `x25519::encapsulate` derives the ECIES symmetric key, not the raw shared secret. Use `x25519::generate_keypair()` or `From<[u8; 32]>` to create keys. `x25519::SecretKey` keeps `Zeroize` and clears its bytes on drop.

**Avoid `use ecies::*`:** Wildcard imports bring in the `secp256k1` module (and `x25519` and `ed25519` with `curve25519`). If your crate also depends on an external crate with one of those names, `use secp256k1::...` fails as ambiguous (`E0659`), and paths like `secp256k1::PublicKey` silently resolve to ecies's module. Import ecies items by name instead.

## no_std and embedded targets

ecies requires only `alloc`. CI checks builds for `thumbv7em-none-eabihf` (no `std`, no OpenSSL).

Without `std`, k256 skips its precomputed basepoint tables (which 0.2 always built via k256's `critical-section` feature). Binaries link without a `critical-section` implementation, but secp256k1 encryption is slower than in 0.2 (see [Benchmark](#benchmark)). Decryption does not use the tables.

On targets that `getrandom` does not support (such as bare metal), build with `RUSTFLAGS='--cfg getrandom_backend="custom"'` (or set it in `.cargo/config.toml`) and define the function documented in getrandom's [custom backend](https://docs.rs/getrandom/0.4/#custom-backend). Encryption and key generation panic if `getrandom` fails, as in 0.2. Decryption uses no randomness.

## WASM compatibility

ecies builds for `wasm32-unknown-unknown` and `wasm32-wasip2`:

- `wasm32-unknown-unknown` takes randomness from JavaScript by default. For builds without JavaScript, provide randomness through getrandom's custom backend (see [no_std and embedded targets](#no_std-and-embedded-targets)).
- Enable `std` on WASM targets to keep k256's precomputed tables, which 0.2 always built.

See [ecies/rs-wasm](https://github.com/ecies/rs-wasm) for more details.

## Security

### Why AES-256-GCM and HKDF-SHA256

An AEAD cipher like AES-256-GCM should be your first choice for symmetric encryption, with a unique nonce for every encryption.

For deriving symmetric keys from shared points between two asymmetric keys, HKDF is [proven](https://github.com/ecies/py/issues/82) to be more secure than plain hash functions like SHA-256.

### Why XChaCha20-Poly1305 instead of AES-256-GCM

XChaCha20-Poly1305 is fast and constant-time without dedicated hardware acceleration, which protects against cache-timing attacks. Its 24-byte nonce also reduces the risk of birthday collisions when nonces are generated randomly.

### Cross-language compatibility

CI checks payloads in both directions against [eciesjs](https://github.com/ecies/js) 0.5.2 on every curve and cipher, with and without AAD, and against ecies 0.2.16 on ten feature setups that cover every curve, cipher, and nonce length.

### Security audit

Audited dependencies:

- [k256](https://github.com/RustCrypto/elliptic-curves/tree/master/k256#security-notes)
- [aes-gcm](https://github.com/RustCrypto/AEADs/tree/master/aes-gcm#security-notes)
- [chacha20poly1305](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305#security-notes)
- [OpenSSL](https://ostif.org/the-ostif-and-quarkslab-audit-of-openssl-is-complete/)

## Benchmark

Measured on a Mac mini M5 Pro (64 GB) on Dec 10, 2026, with Rust 1.100.1, secp256k1, and `std`. Each figure is Criterion's point estimate from 10 samples.

| Operation | AES-256-GCM, pure Rust (default) | AES-256-GCM, OpenSSL (`aes-openssl`) | XChaCha20-Poly1305 |
| --- | --- | --- | --- |
| encrypt 32 B | 34.9 µs | 34.6 µs | 34.6 µs |
| decrypt 32 B | 23.1 µs | 22.7 µs | 23.2 µs |
| encrypt 100 MiB | 17.5 ms | 10.7 ms | 102.9 ms |
| decrypt 100 MiB | 17.4 ms | 10.5 ms | 95.2 ms |
| encrypt 200 MiB | 35.0 ms | 21.4 ms | 197.4 ms |
| decrypt 200 MiB | 34.8 ms | 21.0 ms | 192.6 ms |

```bash
cargo bench --features std                            # pure Rust AES-256-GCM and XChaCha20-Poly1305
cargo bench --features std,aes-openssl -- aes-256-gcm # OpenSSL AES-256-GCM
```

On short messages, elliptic curve operations take most of the time, so all three cipher configurations perform within 1 µs of each other. Without `std`, k256 skips its precomputed tables and encrypting 32 bytes takes 44.6 µs instead of 34.9 µs (`cargo bench -- 32B`). Decryption does not use the tables.

## Changelog

See [CHANGELOG.md](https://github.com/ecies/rs/blob/master/CHANGELOG.md).
