//! Minimal DER writing and reading.
//!
//! Writing builds the Authenticode and timestamp structures byte by byte,
//! which keeps Microsoft's quirks visible in one place: which digest covers
//! which bytes, and where a SET becomes a context tag. Reading is for
//! structures from outside (timestamp replies): every length is checked
//! against the input, and anything malformed is an error, never a panic.

use der::Encode;
use der::asn1::ObjectIdentifier;

use crate::Error;

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const OCTET_STRING: u8 = 0x04;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const BOOLEAN: u8 = 0x01;
pub const OID: u8 = 0x06;
pub const GENERALIZED_TIME: u8 = 0x18;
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

/// A non-negative INTEGER in its shortest DER form: no leading zero bytes,
/// except one where the top bit would otherwise make it negative.
pub fn unsigned_integer(n: u32) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = Vec::with_capacity(5);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    tlv(INTEGER, &content)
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

/// One tag-length-value read from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// The value, without tag and length.
    pub content: &'a [u8],
    /// The whole encoding, tag and length included.
    pub encoded: &'a [u8],
}

fn malformed(what: &str) -> Error {
    Error::Malformed(what.to_string())
}

/// Reads one TLV from the start of `input`, returning it and the rest.
/// Only single-byte tags and definite lengths, as DER requires.
pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let [tag, first, rest @ ..] = input else {
        return Err(malformed("truncated value"));
    };
    if tag & 0x1f == 0x1f {
        return Err(malformed("multi-byte tags aren't supported"));
    }
    let (len, rest) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return Err(malformed("bad length"));
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(malformed("value runs past the end of the input"));
    }
    let header = input.len() - rest.len();
    let tlv = Tlv {
        tag: *tag,
        content: &rest[..len],
        encoded: &input[..header + len],
    };
    Ok((tlv, &rest[len..]))
}

/// Reads exactly one TLV, with nothing after it.
pub fn read_single(input: &[u8]) -> Result<Tlv<'_>, Error> {
    let (tlv, rest) = read_tlv(input)?;
    if !rest.is_empty() {
        return Err(malformed("trailing bytes"));
    }
    Ok(tlv)
}

/// Steps through the elements inside a constructed value.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Self { rest: content }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next element, whatever its tag.
    pub fn any(&mut self) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = read_tlv(self.rest)?;
        self.rest = rest;
        Ok(tlv)
    }

    /// The next element, which must have tag `tag`.
    pub fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, Error> {
        match self.peek_tag() {
            Some(t) if t == tag => self.any(),
            _ => Err(Error::Malformed(format!("expected {what}"))),
        }
    }

    /// The next element if it has tag `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek_tag() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Decodes an OBJECT IDENTIFIER's content.
pub fn parse_oid(content: &[u8]) -> Result<ObjectIdentifier, Error> {
    ObjectIdentifier::from_bytes(content).map_err(|_| malformed("bad object identifier"))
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
    fn reader_round_trip() {
        let inner = sequence(&[&small_integer(5), &tlv(OCTET_STRING, b"hi")]);
        let outer = read_single(&inner).unwrap();
        assert_eq!(outer.tag, SEQUENCE);
        let mut r = Reader::new(outer.content);
        assert_eq!(r.expect(INTEGER, "int").unwrap().content, [5]);
        assert!(r.optional(BOOLEAN).unwrap().is_none());
        assert_eq!(r.expect(OCTET_STRING, "octets").unwrap().content, b"hi");
        assert!(r.is_empty());
    }

    #[test]
    fn reader_rejects_bad_input() {
        for bad in [
            &[][..],
            &[0x30],
            &[0x30, 0x05, 0x01],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x80],
            &[0x1f, 0x01, 0x00],
        ] {
            assert!(read_tlv(bad).is_err(), "{bad:?}");
        }
        assert!(read_single(&[0x05, 0x00, 0x00]).is_err());
    }

    #[test]
    fn unsigned_integers_are_minimal() {
        assert_eq!(unsigned_integer(0), [0x02, 1, 0x00]);
        assert_eq!(unsigned_integer(1), [0x02, 1, 0x01]);
        assert_eq!(unsigned_integer(1), small_integer(1));
        assert_eq!(unsigned_integer(127), [0x02, 1, 0x7f]);
        assert_eq!(unsigned_integer(128), [0x02, 2, 0x00, 0x80]);
        assert_eq!(unsigned_integer(255), [0x02, 2, 0x00, 0xff]);
        assert_eq!(unsigned_integer(256), [0x02, 2, 0x01, 0x00]);
        assert_eq!(
            unsigned_integer(u32::MAX),
            [0x02, 5, 0x00, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn set_is_sorted() {
        let s = set_of(vec![vec![0x30, 0x01, 0x02], vec![0x30, 0x01, 0x01]]);
        assert_eq!(s, [0x31, 6, 0x30, 1, 1, 0x30, 1, 2]);
    }
}
