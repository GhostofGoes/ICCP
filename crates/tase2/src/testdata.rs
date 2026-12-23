// SPDX-License-Identifier: GPL-3.0-or-later

//! The handshake of the reference capture, for the tests of each layer, and an information report.
//!
//! `docs/research/02-osi-mms-stack-and-security.md`, section 1.6, describes the PDUs of the
//! handshake. They are in frames 5, 8, 11, 14, and 17 of
//! `testdata/captures/wireshark-wiki/mms.pcap.gz`.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "test data, evaluated at compile time"
)]

/// Turns a hex string into a byte array at compile time.
macro_rules! hex {
    ($digits:literal) => {{
        const BYTES: [u8; $digits.len() / 2] = $crate::testdata::decode_hex($digits);
        BYTES
    }};
}
pub(crate) use hex;

pub(crate) const fn decode_hex<const N: usize>(digits: &str) -> [u8; N] {
    let digits = digits.as_bytes();
    assert!(digits.len() == N * 2, "the number of hex digits is odd");
    let mut bytes = [0; N];
    let mut i = 0;
    while i < N {
        bytes[i] = nibble(digits[i * 2]) << 4 | nibble(digits[i * 2 + 1]);
        i += 1;
    }
    bytes
}

const fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("not a lowercase hex digit"),
    }
}

/// COTP CR, without the TPKT header.
pub(crate) const CR: &[u8] = &hex!("11e00000b00100c0010ac1020001c2020002");
/// COTP CC.
pub(crate) const CC: &[u8] = &hex!("09d0b001180200c0010a");
/// Session CONNECT with CP, AARQ, and the MMS initiate request.
pub(crate) const CONNECT: &[u8] = &hex!(
    "\
    0dbc0506130100160102140200023302000134020002c1a63181a3a003800101a2819b8002078081\
    0400000001820400000002a423300f0201010604520100013004060251013010020103060528ca22\
    0201300406025101880206006160305e020101a059605780020780a107060528ca220101a2040602\
    2902a303020102a60406022901a703020101be32283006025101020103a027a82580027d00810114\
    820114830104a416800101810305fb00820c036e1d000000000064000198"
);
/// Session ACCEPT with CPA, AARE, and the MMS initiate response.
pub(crate) const ACCEPT: &[u8] = &hex!(
    "\
    0e95050613010016010214020002c187318184a003800101a27d80020780830400000002a5123007\
    80010081025101300780010081025101615d305b020101a056615480020780a107060528ca220101\
    a203020100a305a103020100a40406022902a503020102be2e282c020103a027a92580027d008101\
    14820114830104a416800101810305fb00820c036e1d000000000064000198"
);
/// The MMS initiate request at the end of `CONNECT`.
pub(crate) const INITIATE_REQUEST: &[u8] =
    &hex!("a82580027d00810114820114830104a416800101810305fb00820c036e1d000000000064000198");
/// The MMS initiate response at the end of `ACCEPT`.
pub(crate) const INITIATE_RESPONSE: &[u8] =
    &hex!("a92580027d00810114820114830104a416800101810305fb00820c036e1d000000000064000198");
/// Session data with one presentation PDV that holds an MMS confirmed request.
pub(crate) const DATA: &[u8] = &hex!("01000100610f300d020103a008a0060202114f8200");
/// The MMS PDU inside `DATA`.
pub(crate) const DATA_MMS: &[u8] = &hex!("a0060202114f8200");
/// An MMS PDU that acknowledges a report. It has the values of two variables.
///
/// The source is `docs/research/16-blog-posts.md`. The four octets of the time value are zero here.
pub(crate) const REPORT_ACK: &[u8] = &hex!(
    "\
    a35ba059a046301fa01da11b1a04544553541a135472616e736665725f5265706f72745f41434b30\
    23a021a11f1a04544553541a175472616e736665725f5365745f54696d655f5374616d70a00fa207\
    8601008a008a00850400000000"
);

#[test]
fn the_length_octets_agree_with_the_vectors() {
    for tpdu in [CR, CC] {
        assert_eq!(usize::from(tpdu[0]), tpdu.len() - 1);
    }
    for pdu in [CONNECT, ACCEPT, REPORT_ACK] {
        assert_eq!(usize::from(pdu[1]), pdu.len() - 2);
    }
    assert_eq!(usize::from(DATA[5]), DATA.len() - 6);
    assert!(DATA.ends_with(DATA_MMS));
}

#[test]
fn the_initiate_vectors_are_the_ends_of_the_handshake_vectors() {
    for (spdu, pdu) in [(CONNECT, INITIATE_REQUEST), (ACCEPT, INITIATE_RESPONSE)] {
        assert!(spdu.ends_with(pdu));
        // The length octet shows that the vector is the whole PDU.
        assert_eq!((pdu.len(), usize::from(pdu[1])), (39, 37));
    }
}
