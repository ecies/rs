use hkdf::HkdfExtract;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::consts::{SharedSecret, ZERO_SECRET};

pub fn hkdf_derive(part1: &[u8], part2: &[u8]) -> Zeroizing<SharedSecret> {
    hkdf_sha256(&[part1, part2])
}

// HKDF reads the parts as one input, their concatenation, so no buffer of ours joins the public key and the shared
// point, which would need wiping (#189)
fn hkdf_sha256(input: &[&[u8]]) -> Zeroizing<SharedSecret> {
    let mut extract = HkdfExtract::<Sha256>::new(None);
    for part in input {
        extract.input_ikm(part);
    }
    let (_, h) = extract.finalize();
    // expanded into `Zeroizing` directly, though hkdf leaves its own copy of the key, and its HMAC state, unwiped
    let mut out = Zeroizing::new(ZERO_SECRET);
    // never fails because 32 < 255 * chunk_len, which is 32 on SHA256
    h.expand(&[], out.as_mut_slice()).unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::hkdf_sha256;

    use crate::utils::tests::decode_hex;

    #[test]
    fn test_known_vector() {
        let expected = decode_hex("2f34e5ff91ec85d53ca9b543683174d0cf550b60d5f52b24c97b386cfcf6cbbf");
        assert_eq!(hkdf_sha256(&[b"secret".as_slice()]).to_vec(), expected);
        // the parts read as their concatenation
        assert_eq!(hkdf_sha256(&[b"sec".as_slice(), b"ret"]).to_vec(), expected);
    }
}
