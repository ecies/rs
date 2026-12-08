//! Key derivation frees no heap block that holds the shared point: the HKDF input once did, unwiped (#189).
//! The allocator here reads each block it frees, so this file is a test binary of its own.
//! wasm-bindgen-test-runner skips plain `#[test]` functions, so these run natively only
#![cfg(not(target_arch = "wasm32"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering::SeqCst};
use std::sync::{Mutex, PoisonError};

/// `System`, but each block it frees while `SOUGHT` is set is first searched for those bytes
struct Inspecting;

#[global_allocator]
static ALLOCATOR: Inspecting = Inspecting;

/// Points to a leaked slice reference, so that one load gives the bytes' address and length together
static SOUGHT: AtomicPtr<&'static [u8]> = AtomicPtr::new(std::ptr::null_mut());
static FOUND: AtomicBool = AtomicBool::new(false);
/// Tests may run in parallel, and `SOUGHT` holds one search at a time
static SEARCH: Mutex<()> = Mutex::new(());

// SAFETY: every block comes from `System` and goes back to it with the same layout
unsafe impl GlobalAlloc for Inspecting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // zeroed, so that bytes the block's owner never wrote have a value when `dealloc` reads them. Bytes it wrote
        // as uninitialised, such as a struct's padding, are still read as `u8`, which Miri would reject
        // SAFETY: the caller's guarantees for `layout` are the ones `System` needs
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let sought = SOUGHT.load(SeqCst);
        if !sought.is_null() {
            // SAFETY: `SOUGHT` points to a leaked `&'static [u8]`, which is never freed. `ptr` points to the
            // `layout.size()` bytes of a block from `alloc`, which is still allocated
            let (sought, block) = unsafe { (*sought, std::slice::from_raw_parts(ptr, layout.size())) };
            if block.windows(sought.len()).any(|window| window == sought) {
                FOUND.store(true, SeqCst);
            }
        }
        // SAFETY: `ptr` came from `System` with `layout`
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Runs `f`, and tells whether a heap block freed meanwhile held `bytes`
fn frees_a_copy_of(bytes: &'static [u8], f: impl FnOnce()) -> bool {
    // `windows(0)` would panic inside the allocator, and a global allocator must not unwind
    assert!(!bytes.is_empty(), "an empty search would match every block");
    let sought: &'static mut &'static [u8] = Box::leak(Box::new(bytes));
    let _search = SEARCH.lock().unwrap_or_else(PoisonError::into_inner);
    FOUND.store(false, SeqCst);
    SOUGHT.store(sought, SeqCst);
    f();
    SOUGHT.store(std::ptr::null_mut(), SeqCst);
    FOUND.load(SeqCst)
}

/// The labels of the calls that freed a heap block holding `bytes`
fn calls_that_free_a_copy_of(bytes: &'static [u8], calls: &[(&'static str, &dyn Fn())]) -> Vec<&'static str> {
    calls
        .iter()
        .filter(|(_, call)| frees_a_copy_of(bytes, call))
        .map(|(label, _)| *label)
        .collect()
}

/// Decoded onto the heap and never freed, so the search never finds this copy
fn leak_hex(hex: &str) -> &'static [u8] {
    hex::decode(hex).unwrap().leak()
}

#[cfg(feature = "curve25519")]
fn bytes32(hex: &str) -> [u8; 32] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

/// The search finds a freed copy and nothing else, so the tests below can't pass by missing one
#[test]
fn the_search_finds_freed_copies() {
    let bytes = leak_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert!(frees_a_copy_of(bytes, || drop(black_box(bytes.to_vec()))));
    // and after other bytes in a larger block, as the HKDF input held it
    let padded = [&[0; 33][..], bytes].concat();
    assert!(frees_a_copy_of(bytes, || drop(black_box(padded))));
    assert!(!frees_a_copy_of(bytes, || drop(black_box(vec![0x4a_u8; 64]))));
}

#[test]
#[cfg(feature = "secp256k1")]
fn secp256k1_frees_no_copy_of_the_shared_point() {
    use ecies::secp256k1::{PublicKey, SecretKey, decapsulate, encapsulate};

    let secret_key = |n: u8| {
        let mut bytes = [0; 32];
        bytes[31] = n;
        SecretKey::parse_slice(&bytes).unwrap()
    };
    let (sk2, sk3) = (secret_key(2), secret_key(3));
    let (pk2, pk3) = (PublicKey::from_secret_key(&sk2), PublicKey::from_secret_key(&sk3));
    // the x coordinate of 6G, worked out apart from k256. Both encodings of a point hold it, so the search finds a
    // freed copy in either encoding, whichever one `compressed` picks
    let x = leak_hex("fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556");

    let leaks = calls_that_free_a_copy_of(
        x,
        &[
            ("encapsulate", &|| drop(encapsulate(&sk2, &pk3, false).unwrap())),
            ("decapsulate", &|| drop(decapsulate(&pk2, &sk3, false).unwrap())),
            ("encapsulate, compressed", &|| {
                drop(encapsulate(&sk2, &pk3, true).unwrap())
            }),
            ("decapsulate, compressed", &|| {
                drop(decapsulate(&pk2, &sk3, true).unwrap())
            }),
        ],
    );
    assert!(leaks.is_empty(), "freed a copy of the shared point: {leaks:?}");
}

#[test]
#[cfg(feature = "curve25519")]
fn x25519_frees_no_copy_of_the_shared_point() {
    use ecies::x25519::{PublicKey, SecretKey, decapsulate, encapsulate};

    // Alice, Bob and their shared secret in RFC 7748, section 6.1
    let alice_sk: SecretKey = bytes32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").into();
    let alice_pk: PublicKey = bytes32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").into();
    let bob_sk: SecretKey = bytes32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").into();
    let bob_pk: PublicKey = bytes32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").into();
    let shared_point = leak_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let leaks = calls_that_free_a_copy_of(
        shared_point,
        &[
            ("encapsulate", &|| drop(encapsulate(&alice_sk, &bob_pk, false).unwrap())),
            ("decapsulate", &|| drop(decapsulate(&alice_pk, &bob_sk, false).unwrap())),
        ],
    );
    assert!(leaks.is_empty(), "freed a copy of the shared point: {leaks:?}");
}

#[test]
#[cfg(feature = "curve25519")]
fn ed25519_frees_no_copy_of_the_shared_point() {
    use ecies::ed25519::{PublicKey, SecretKey, decapsulate, encapsulate};

    // the keys of tests 1 and 2 in RFC 8032, section 7.1, and their shared point, worked out apart from
    // curve25519-dalek
    let sk1: SecretKey = bytes32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").into();
    let pk1: PublicKey = bytes32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").into();
    let sk2: SecretKey = bytes32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb").into();
    let pk2: PublicKey = bytes32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").into();
    let shared_point = leak_hex("d27ac4ead7e840291e69e65c71e9e488f86fff5467dfbc19a8c2d4c3215f0532");

    let leaks = calls_that_free_a_copy_of(
        shared_point,
        &[
            ("encapsulate", &|| drop(encapsulate(&sk1, &pk2, false).unwrap())),
            ("decapsulate", &|| drop(decapsulate(&pk1, &sk2, false).unwrap())),
        ],
    );
    assert!(leaks.is_empty(), "freed a copy of the shared point: {leaks:?}");
}
