//! Payloads from eciesjs 0.5, which this crate must decrypt. `examples/rust_payloads.rs` makes the other direction
use ecies::decrypt_with_config;
// wasm-bindgen-test runs only its own test attribute
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

#[path = "js/configs.rs"]
mod configs;

/// `encrypt(publicKey, "hello world", config)` of eciesjs 0.5.0, each to a fresh key. One per line: the config in
/// eciesjs's names, the secret key in hex, then the payload in hex.
///
/// Made by `node tests/js/payloads.mjs encrypt`, after `pnpm install` in `tests/js`. CI also runs this test on fresh
/// ones.
const JS_PAYLOADS: &str = include_str!("js_payloads.txt");

const MSG: &[u8] = b"hello world";

#[test]
fn decrypts_payloads_from_js() {
    for (config, names) in configs::configs() {
        let prefix = format!("{names} ");
        let line = JS_PAYLOADS
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("no payload for {names}"));
        let (sk, payload) = line[prefix.len()..].split_once(' ').unwrap();

        let decrypted = decrypt_with_config(&hex::decode(sk).unwrap(), &hex::decode(payload).unwrap(), &[], &config);
        assert_eq!(decrypted.as_deref(), Ok(MSG), "{names}");
    }
}
