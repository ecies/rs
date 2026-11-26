# eciesrs

[![Codacy Badge](https://api.codacy.com/project/badge/Grade/1c6d6ed949dd4836ab97421039e8be75)](https://app.codacy.com/gh/ecies/rs/dashboard)
[![License](https://img.shields.io/github/license/ecies/rs.svg)](https://github.com/ecies/rs/blob/master/LICENSE)
[![Crates](https://img.shields.io/crates/v/ecies)](https://crates.io/crates/ecies)
[![Recent Downloads](https://img.shields.io/crates/dr/ecies)](https://lib.rs/crates/ecies)
[![Doc](https://docs.rs/ecies/badge.svg)](https://docs.rs/ecies/latest/ecies/)
[![CI](https://img.shields.io/github/actions/workflow/status/ecies/rs/ci.yml)](https://github.com/ecies/rs/actions)
[![Codecov](https://img.shields.io/codecov/c/github/ecies/rs.svg)](https://codecov.io/gh/ecies/rs)

Elliptic Curve Integrated Encryption Scheme for secp256k1 and curve25519 (X25519 and Ed25519) in Rust, on pure-Rust curve implementations.

ECIES functionalities are built upon AES-256-GCM or XChaCha20-Poly1305, and HKDF-SHA256.

This is the Rust version of [eciesjs](https://github.com/ecies/js). It is `no_std` and builds for WASM, see [WASM compatibility](#wasm-compatibility).

Upgrading from 0.2? See [Upgrading from 0.2](#upgrading-from-02).

## Quick start

```toml
ecies = {version = "0.3", features = ["std"]} # MSRV is 1.87
```

`no_std` is the default. On targets with the standard library, enable `std` for k256's precomputed tables, which speed up secp256k1. Without `std`, binaries link without the `critical-section` implementation that 0.2 needed, see [no_std and embedded targets](#no_std-and-embedded-targets).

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

`encrypt` and `decrypt` use secp256k1, AES-256-GCM and no AAD: [`Config::DEFAULT`](#config). Other choices go through `encrypt_with_config` and `decrypt_with_config`.

## Config

Every choice that changes the payload is a field of `Config`, which you pass on each call. The payload doesn't record it, so both sides need the same `Config`.

| Field | Choices | Default |
| --- | --- | --- |
| `elliptic_curve` | `EllipticCurve::Secp256k1`, `X25519` or `Ed25519`, as the [features](#cargo-features) compile them | `Secp256k1` |
| `is_ephemeral_key_compressed` | secp256k1 only: send the ephemeral key as 33 bytes instead of 65 | `false` |
| `is_hkdf_key_compressed` | secp256k1 only: derive the key from compressed points instead of uncompressed ones | `false` |
| `symmetric_algorithm` | `SymmetricAlgorithm::Aes256Gcm` or `XChaCha20` (XChaCha20-Poly1305) | `Aes256Gcm` |
| `symmetric_nonce_length` | AES-256-GCM only: `NonceLength::Sixteen` or `Twelve` bytes. XChaCha20 always uses 24 | `Sixteen` |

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

`Config::new` sets the curve and leaves the other fields at their defaults, in any build. `Config::DEFAULT` and `Default` are `Config::new(EllipticCurve::Secp256k1)`, so they exist only with the `secp256k1` feature.

`==` compares every field, including the ones a curve or cipher ignores, so two configs that read each other's payloads can still compare unequal.

### Additional authenticated data (AAD)

If you're storing encrypted values by name, you can use the entry name as AAD.
The ciphertext doesn't include the name, so pass it again when you decrypt the value.
If someone swaps two entries, neither value will decrypt under the other entry's name.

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

With empty AAD and `Config::DEFAULT`, `encrypt_with_config` and `decrypt_with_config` work the same as `encrypt` and `decrypt`.

### Elliptic curves

secp256k1 is the default. Its keys and functions are in `ecies::secp256k1`. `ecies::{PublicKey, SecretKey}` and the `ecies::utils` functions are the same items.

With the `curve25519` feature, `ecies::x25519` and `ecies::ed25519` hold the keys and functions for X25519 and Ed25519. Of the two, X25519 is the recommended choice. Ed25519 encrypts to Ed25519 public keys, which are usually made for signatures, so choose it only if you know what you are doing.

On every curve the secret key clears its bytes when dropped, and so does the symmetric key that `encapsulate` and `decapsulate` return, as `Zeroizing<[u8; 32]>`.

Each curve reads keys in its own encoding, which the `EllipticCurve` docs list. X25519 takes any 32 bytes as a public key, except the low-order ones, so an Ed25519 key, or a secret key passed by mistake, makes a payload that nobody can decrypt.

On secp256k1, `is_ephemeral_key_compressed: true` makes the payload `33 Bytes + AES` instead of `65 Bytes + AES`, and `is_hkdf_key_compressed: true` derives the key from `ephemeral public key (compressed) + shared public key (compressed)` instead of the uncompressed points. `encapsulate` and `decapsulate` take that flag as their `compressed` argument. X25519 and Ed25519 ignore both flags and that argument.

### Symmetric ciphers

AES-256-GCM is the default, with a 16-byte nonce, or a 12-byte one with `NonceLength::Twelve`. XChaCha20-Poly1305 uses a 24-byte nonce, see [why](#why-xchacha20-poly1305-instead-of-aes-256-gcm).

AES-256-GCM runs on the [pure Rust implementation](https://github.com/RustCrypto/AEADs) by default. The `aes-openssl` feature runs it on OpenSSL instead, which is faster on large messages (see [Benchmark](#benchmark)) and makes the same payloads.

## Cargo features

A feature only compiles code in. It never changes a default or the bytes on the wire, so features that another crate in your build enables can't change your payloads.

| Feature | What it compiles | Default |
| --- | --- | --- |
| `secp256k1` | secp256k1: `EllipticCurve::Secp256k1`, the `secp256k1` module, the top-level `PublicKey` and `SecretKey`, the `utils` functions, `Config::DEFAULT`, `Default`, `encrypt` and `decrypt` | Yes |
| `curve25519` | X25519 and Ed25519: their `EllipticCurve` variants and the `x25519` and `ed25519` modules | No |
| `aes-openssl` | AES-256-GCM on OpenSSL instead of pure Rust | No |
| `std` | k256's `std` and its precomputed tables | No |
| `aes-rust`, `zeroize` | Nothing. Removed in 0.4 | No |
| `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce`, `aes-12bytes-nonce` | Fail the build with a message naming the `Config` that replaced them. Removed in 0.4 | No |

With `default-features = false`, enable `secp256k1` or `curve25519`: a build with neither fails with a message. Use explicit feature lists rather than `--all-features`, which turns on the features that fail the build.

## Upgrading from 0.2

The 0.2 features that chose the format fail the build with a message naming their replacement, and the other 0.2 setups make the same bytes on 0.3, once every call uses the replacement (see below the table). The exception is a setup whose format another crate in the build chose: see the third row.

| 0.2 | 0.3 | Payloads |
| --- | --- | --- |
| Default features, no `update_config` | Nothing to change. Add `features = ["aes-openssl"]` to keep OpenSSL's speed | Same |
| `update_config(Config { … })` | `const CONFIG: Config = Config { …, ..Config::DEFAULT }` and `encrypt_with_config(pk, msg, b"", &CONFIG)` | Same |
| Another crate in the build calls `update_config`, or enables `x25519`, `ed25519`, `xchacha20`, `aes-short-nonce` or `aes-12bytes-nonce` | Set the same values in your own `Config`, on the calls they reached: `encrypt` and `decrypt` for `update_config`, every call for a feature. That crate's 0.2 settings don't reach your 0.3 calls | Change unless you do |
| `features = ["x25519"]` | `default-features = false, features = ["curve25519"]`, `Config::new(EllipticCurve::X25519)`, and keys from `ecies::x25519` | Same |
| `features = ["ed25519"]` | `default-features = false, features = ["curve25519"]`, `Config::new(EllipticCurve::Ed25519)`, and keys from `ecies::ed25519` | Same |
| `default-features = false, features = ["secp256k1", "xchacha20"]` | Default features, and `symmetric_algorithm: SymmetricAlgorithm::XChaCha20` | Same |
| `features = ["aes-short-nonce"]` or `["aes-12bytes-nonce"]` | `symmetric_nonce_length: NonceLength::Twelve` | Same |
| `default-features = false, features = ["secp256k1", "aes-rust"]` | Default features | Same |
| `features = ["openssl"]`, or `default-features = false, features = ["pure"]` | `aes-openssl`, or default features for pure Rust. Cargo only says the old names don't exist | Same |
| `default-features = false` with no curve feature | Add `features = ["secp256k1"]`. Until then the build fails with a message | Same |
| A target with the standard library, without `std` | Add `features = ["std"]` to keep k256's precomputed tables, which 0.2 built in every setup | Same |
| no_std with a `critical-section` implementation | Nothing to change. ecies no longer needs one, but without `std` it skips k256's precomputed tables, so secp256k1 encryption is slower (see [Benchmark](#benchmark)) | Same |
| no_std on a target getrandom doesn't support, with getrandom 0.2's `custom` feature | getrandom 0.4's custom backend, see [no_std and embedded targets](#no_std-and-embedded-targets) | Same |

`encrypt`, `decrypt` and `Config::DEFAULT` still compile on 0.3 with the `secp256k1` feature, and always mean secp256k1 with AES-256-GCM and a 16-byte nonce. For `x25519` or `ed25519`, build without `secp256k1`, as the rows above say: the compiler then flags each of them, and each top-level key and `utils` function. If you use secp256k1 too, enable it again once none is left. If another crate keeps it on, `cargo tree -e features -i ecies` shows which. For `update_config`, `xchacha20`, `aes-short-nonce` or `aes-12bytes-nonce`, the compiler flags only that call or feature. Either way, replace every `encrypt` and `decrypt` call with `encrypt_with_config` and `decrypt_with_config` and your `Config`: one left as it was fails at run time on your 0.2 payloads, with `InvalidPublicKey` or `InvalidMessage`, and 0.2 can't decrypt what it makes. A 0.2 feature also chose the format of the `encrypt_with_config` and `decrypt_with_config` calls you made on 0.2.16, so for a feature, set its field in each `Config` those calls pass, `Config::DEFAULT` and `Config::default()` included. `update_config` didn't reach those calls, so after `update_config`, leave the `Config` they pass as it is. `Config::DEFAULT.ephemeral_key_size()` is 65, where 0.2 with `x25519` or `ed25519` gave 32.

The rest are API changes that the compiler points out:

| 0.2 | 0.3 |
| --- | --- |
| `ecies::{PublicKey, SecretKey}` and `ecies::utils` with `x25519` or `ed25519` | `ecies::x25519` or `ecies::ed25519`. The top-level ones are secp256k1's |
| Ed25519 keys as `[u8; 32]` | ecies's own `ed25519::SecretKey` and `PublicKey`: `From<[u8; 32]>`, `as_bytes()`, `to_bytes()` and `AsRef<[u8]>`, and `sk.public_key()` for the public key. The secret key's `Debug` hides the bytes |
| X25519 keys as x25519-dalek's `StaticSecret` and `PublicKey` | ecies's own `x25519::SecretKey` and `PublicKey`: `From<[u8; 32]>`, `as_bytes()`, `to_bytes()`, `AsRef<[u8]>` and `PublicKey::from(&sk)`. `diffie_hellman`, `new`, `random_from_rng` and the public key's `Zeroize` are gone: `x25519::encapsulate` derives the key ECIES uses, `x25519::generate_keypair()` makes keys, and the secret key keeps `Zeroize` and clears its bytes on drop |
| `encapsulate` and `decapsulate` returning `[u8; 32]` | `Zeroizing<[u8; 32]>`, which clears its bytes on drop: `*key` for the array, `key.as_slice()` for `&[u8]` |
| `SecretKey::random()` | `SecretKey::generate()`. `generate_from_rng` takes a rand_core 0.10 RNG |
| `ecies::symmetric::{sym_encrypt, sym_decrypt}` | No replacement: `encrypt_with_config` and `decrypt_with_config` for ECIES, or the `aes-gcm` or `chacha20poly1305` crate for a key of your own |
| `consts::NONCE_LENGTH`, `NONCE_TAG_LENGTH` and `config::get_ephemeral_key_size()` | `config.nonce_length()`, `config.nonce_length() + consts::AEAD_TAG_LENGTH` and `config.ephemeral_key_size()` |
| `consts::PUBLIC_KEY_SIZE` with `x25519` or `ed25519` | `consts::CURVE25519_PUBLIC_KEY_SIZE` |
| `consts::EMPTY_BYTES` | `&[]` |
| The global config: `ECIES_CONFIG`, `update_config`, `reset_config` and the getters | A `Config` on each call |
| Each curve's error enum | `ecies::Error`, which is `#[non_exhaustive]` |

`use ecies::*` brings in the curve modules: `secp256k1`, and `x25519` and `ed25519` with `curve25519`. If your crate also depends on a crate with one of those names, such as `secp256k1` or `ed25519`, a `use` of that crate, such as `use secp256k1::…`, then fails as ambiguous (E0659), and a path such as `secp256k1::PublicKey` in your code means ecies's module. Import the ecies items you need by name instead.

## no_std and embedded targets

ecies needs only `alloc`. CI builds it for `thumbv7em-none-eabihf`, which has no OpenSSL and no `std`.

Without `std`, k256 skips its precomputed tables, which 0.2 built through k256's `critical-section` feature, so secp256k1 encryption is slower than on 0.2 (see [Benchmark](#benchmark)). Decryption doesn't use the tables.

On a target that getrandom doesn't know, such as bare metal, your firmware provides the randomness: build with `RUSTFLAGS='--cfg getrandom_backend="custom"'`, or set it in `.cargo/config.toml`, and define the function that getrandom's [custom backend](https://docs.rs/getrandom/0.4/#custom-backend) documents. Encryption and key generation panic if getrandom fails, as on 0.2. Decryption uses no randomness.

## WASM compatibility

ecies builds for `wasm32-unknown-unknown`, where it takes randomness from JavaScript, and for `wasm32-wasip2`. Enable `std` there too, to keep k256's precomputed tables, which 0.2 always built. A `wasm32-unknown-unknown` build without JavaScript provides the randomness through getrandom's custom backend, as [on bare metal](#no_std-and-embedded-targets). Check out [this repo](https://github.com/ecies/rs-wasm) for more details.

## Security

### Why AES-256-GCM and HKDF-SHA256

AEAD scheme like AES-256-GCM should be your first option for symmetric ciphers, with unique IVs in each encryption.

For key derivation functions on shared points between two asymmetric keys, HKDFs are [proven](https://github.com/ecies/py/issues/82) to be more secure than simple hash functions like SHA256.

### Why XChaCha20-Poly1305 instead of AES-256-GCM

XChaCha20-Poly1305 is a competitive alternative to AES-256-GCM because it's fast and constant-time without dedicated hardware acceleration (resistant to cache-timing attacks). It also has longer nonce length to alleviate the risk of birthday attacks when nonces are generated randomly.

### Cross-language compatibility

CI checks payloads in both directions against [eciesjs](https://github.com/ecies/js) 0.5, on every curve and cipher, and against ecies 0.2.16, on ten of its feature setups, which cover each curve, cipher and nonce length.

### Security audit

Following dependencies are audited:

- [k256](https://github.com/RustCrypto/elliptic-curves/tree/master/k256#security-notes)
- [aes-gcm](https://github.com/RustCrypto/AEADs/tree/master/aes-gcm#security-notes)
- [chacha20poly1305](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305#security-notes)
- [OpenSSL](https://ostif.org/the-ostif-and-quarkslab-audit-of-openssl-is-complete/)

## Benchmark

On a Mac mini M5 Pro (64 GB) on Dec 10, 2026, with Rust 1.100.1, secp256k1 and `std`. Each figure is the estimate criterion prints between its confidence bounds, from 10 samples.

| | AES-256-GCM, pure Rust (default) | AES-256-GCM, OpenSSL (`aes-openssl`) | XChaCha20-Poly1305 |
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

On short messages the elliptic curve takes most of the time, so the ciphers are about equal. Without `std`, k256 skips its precomputed tables, and encrypting 32 bytes takes 44.6 µs instead of 34.9 µs (`cargo bench -- 32B`). Decrypting doesn't use them.

## Changelog

See [CHANGELOG.md](https://github.com/ecies/rs/blob/master/CHANGELOG.md).
