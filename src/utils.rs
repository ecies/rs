pub use crate::consts::SharedSecret;
// The default curve's functions. Listed as re-exports, not inlined, through the public path the docs show: an inlined
// copy gets a page of its own, which rustdoc then links to in place of the `secp256k1` one, even from inside
// `secp256k1`. The doc lines appear only as the search results' descriptions, path first, since the results row cuts
// off their end
/// `secp256k1::decapsulate`, on the default curve
#[cfg(feature = "secp256k1")]
#[doc(no_inline)]
pub use crate::secp256k1::decapsulate;
/// `secp256k1::encapsulate`, on the default curve
#[cfg(feature = "secp256k1")]
#[doc(no_inline)]
pub use crate::secp256k1::encapsulate;
/// `secp256k1::generate_keypair`, on the default curve
#[cfg(feature = "secp256k1")]
#[doc(no_inline)]
pub use crate::secp256k1::generate_keypair;

#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec::Vec;

    use hex::decode;

    /// Convert hex string to u8 vector
    pub fn decode_hex(hex: &str) -> Vec<u8> {
        let hex = if hex.starts_with("0x") || hex.starts_with("0X") {
            &hex[2..]
        } else {
            hex
        };
        decode(hex).unwrap()
    }

    #[test]
    fn test_decode_hex() {
        assert_eq!(decode_hex("0x1234").as_slice(), &[0x12, 0x34]);
        assert_eq!(decode_hex("0X1234").as_slice(), &[0x12, 0x34]);
        assert_eq!(decode_hex("1234").as_slice(), &[0x12, 0x34]);
    }
}
