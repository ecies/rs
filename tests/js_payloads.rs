//! Payloads from eciesjs 0.5, which this crate must decrypt. `examples/rust_payloads.rs` makes the other direction
use ecies::decrypt_with_config;
// wasm-bindgen-test runs only its own test attribute
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

#[path = "js/configs.rs"]
mod configs;

/// `encrypt(publicKey, "hello world", config, aad)` of eciesjs 0.5.2, without AAD and with the AAD "entry-name", each
/// to a fresh key. One per line: the config in eciesjs's names, the AAD if any, the secret key in hex, then the payload
/// in hex.
///
/// Made by `node tests/js/payloads.mjs encrypt`, after `pnpm install` in `tests/js`. CI also runs this test on fresh
/// ones.
const JS_PAYLOADS: &str = include_str!("js_payloads.txt");

const MSG: &[u8] = b"hello world";

/// The secret key and the payload on the line of `names`
fn js_payload(names: &str) -> (Vec<u8>, Vec<u8>) {
    // match everything but the last two words: the names without AAD also begin the line with AAD
    JS_PAYLOADS
        .lines()
        .find_map(|line| {
            let (rest, payload) = line.rsplit_once(' ')?;
            let (line_names, sk) = rest.rsplit_once(' ')?;
            (line_names == names).then(|| (hex::decode(sk).unwrap(), hex::decode(payload).unwrap()))
        })
        .unwrap_or_else(|| panic!("no payload for {names}"))
}

#[test]
fn decrypts_payloads_from_js() {
    for (config, names, aad) in configs::payloads() {
        let (sk, payload) = js_payload(&names);
        let decrypted = decrypt_with_config(&sk, &payload, aad, &config);
        assert_eq!(decrypted.as_deref(), Ok(MSG), "{names}");
    }
}
