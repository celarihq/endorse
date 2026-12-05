//! Minimal DER writing for the Authenticode structures. Building the bytes
//! directly keeps Microsoft's quirks visible in one place: which digest
//! covers which bytes, and where a SET becomes a context tag.

use der::Encode;
use der::asn1::ObjectIdentifier;

use crate::Error;

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const OCTET_STRING: u8 = 0x04;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const NULL: [u8; 2] = [0x05, 0x00];

/// Context-specific tags, constructed (`[n]` holding other values).
pub const fn context(n: u8) -> u8 {
    0xa0 | n
}

/// Context-specific tags, primitive (`[n] IMPLICIT` on a string).
pub const fn context_primitive(n: u8) -> u8 {
    0x80 | n
}

/// Appends a DER length.
fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// One tag-length-value.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// A constructed value from already-encoded parts.
pub fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    push_len(&mut out, len);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    constructed(SEQUENCE, parts)
}

/// A DER SET OF: the elements sorted by their encodings, as DER requires.
pub fn set_of(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    constructed(SET, &refs)
}

pub fn oid(oid: ObjectIdentifier) -> Result<Vec<u8>, Error> {
    Ok(oid.to_der()?)
}

/// AlgorithmIdentifier with NULL parameters, as Windows writes them for
/// SHA-2 and rsaEncryption.
pub fn algorithm(id: ObjectIdentifier) -> Result<Vec<u8>, Error> {
    Ok(sequence(&[&oid(id)?, &NULL]))
}

pub fn small_integer(n: u8) -> Vec<u8> {
    debug_assert!(n < 0x80);
    tlv(INTEGER, &[n])
}

/// The content of a TLV, without its tag and length. Panics on input that
/// isn't a single well-formed TLV; only used on bytes built here.
pub fn content_of(encoded: &[u8]) -> &[u8] {
    let first = encoded[1];
    let header = if first < 0x80 {
        2
    } else {
        2 + usize::from(first & 0x7f)
    };
    &encoded[header..]
}

/// UTF-16BE, for BMPString values.
pub fn utf16_be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(tlv(OCTET_STRING, &[1, 2]), [0x04, 2, 1, 2]);
        let long = tlv(OCTET_STRING, &[0; 200]);
        assert_eq!(&long[..3], &[0x04, 0x81, 200]);
        assert_eq!(content_of(&long).len(), 200);
        let longer = tlv(OCTET_STRING, &[0; 300]);
        assert_eq!(&longer[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(content_of(&longer).len(), 300);
    }

    #[test]
    fn set_is_sorted() {
        let s = set_of(vec![vec![0x30, 0x01, 0x02], vec![0x30, 0x01, 0x01]]);
        assert_eq!(s, [0x31, 6, 0x30, 1, 1, 0x30, 1, 2]);
    }
}
