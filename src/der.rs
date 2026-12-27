//! A deliberately small DER reader for the public-key structures that show
//! up in DKIM records.
//!
//! Only what DKIM needs is supported: `SubjectPublicKeyInfo` holding an RSA
//! or Ed25519 key, and the bare PKCS#1 `RSAPublicKey` that some tools
//! publish by mistake. Parsing is strict: trailing bytes, negative integers
//! and indefinite lengths are rejected, because a verifier that is stricter
//! than this tool would otherwise reject a record we called valid.

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// DER body of the rsaEncryption OID, 1.2.840.113549.1.1.1.
pub const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// DER body of the id-Ed25519 OID, 1.3.101.112.
pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// How an RSA public key was encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaEncoding {
    /// `SubjectPublicKeyInfo`, the form produced by `openssl rsa -pubout`.
    Spki,
    /// A bare PKCS#1 `RSAPublicKey` without the algorithm wrapper.
    Pkcs1,
}

/// A decoded public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An RSA key.
    Rsa {
        /// Outer encoding.
        encoding: RsaEncoding,
        /// Size of the modulus in bits.
        modulus_bits: u32,
        /// Public exponent, or `None` when it does not fit in 64 bits.
        exponent: Option<u64>,
    },
    /// An Ed25519 key wrapped in `SubjectPublicKeyInfo`.
    Ed25519Spki {
        /// The raw 32-byte key inside the wrapper.
        raw: [u8; 32],
    },
    /// A `SubjectPublicKeyInfo` for an algorithm DKIM does not use.
    Unsupported {
        /// Dotted OID of the algorithm.
        oid: String,
    },
}

/// Parses a DER-encoded public key.
///
/// The error string explains what was wrong and is meant for humans.
pub fn parse_public_key(der: &[u8]) -> Result<PublicKey, String> {
    let (outer, rest) = expect(der, TAG_SEQUENCE, "outer SEQUENCE")?;
    if !rest.is_empty() {
        return Err(format!("{} trailing bytes after the key", rest.len()));
    }
    match outer.first() {
        Some(&TAG_INTEGER) => {
            let (modulus_bits, exponent) = parse_rsa_public_key(outer)?;
            Ok(PublicKey::Rsa {
                encoding: RsaEncoding::Pkcs1,
                modulus_bits,
                exponent,
            })
        }
        Some(&TAG_SEQUENCE) => parse_spki(outer),
        Some(tag) => Err(format!("unexpected ASN.1 tag 0x{tag:02x} inside the key")),
        None => Err("the key SEQUENCE is empty".to_string()),
    }
}

fn parse_spki(body: &[u8]) -> Result<PublicKey, String> {
    let (algorithm, rest) = expect(body, TAG_SEQUENCE, "AlgorithmIdentifier")?;
    let (oid, params) = expect(algorithm, TAG_OID, "algorithm OID")?;
    let (bits, rest) = expect(rest, TAG_BIT_STRING, "subjectPublicKey BIT STRING")?;
    if !rest.is_empty() {
        return Err(format!(
            "{} unexpected bytes after the subjectPublicKey",
            rest.len()
        ));
    }
    let Some((&unused_bits, key)) = bits.split_first() else {
        return Err("the subjectPublicKey BIT STRING is empty".to_string());
    };
    if unused_bits != 0 {
        return Err(format!(
            "the subjectPublicKey BIT STRING declares {unused_bits} unused bits"
        ));
    }

    if oid == OID_RSA_ENCRYPTION {
        if !params.is_empty() && params != [0x05, 0x00] {
            return Err("unexpected parameters for rsaEncryption (expected NULL)".to_string());
        }
        let (inner, trailing) = expect(key, TAG_SEQUENCE, "RSAPublicKey")?;
        if !trailing.is_empty() {
            return Err(format!(
                "{} trailing bytes after the RSAPublicKey",
                trailing.len()
            ));
        }
        let (modulus_bits, exponent) = parse_rsa_public_key(inner)?;
        Ok(PublicKey::Rsa {
            encoding: RsaEncoding::Spki,
            modulus_bits,
            exponent,
        })
    } else if oid == OID_ED25519 {
        if !params.is_empty() {
            return Err("id-Ed25519 must not carry algorithm parameters".to_string());
        }
        let raw: [u8; 32] = key.try_into().map_err(|_| {
            format!(
                "an Ed25519 key must be 32 bytes inside the wrapper, got {}",
                key.len()
            )
        })?;
        Ok(PublicKey::Ed25519Spki { raw })
    } else {
        Ok(PublicKey::Unsupported {
            oid: format_oid(oid),
        })
    }
}

/// Parses the body of an `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`.
fn parse_rsa_public_key(body: &[u8]) -> Result<(u32, Option<u64>), String> {
    let (modulus, rest) = expect(body, TAG_INTEGER, "RSA modulus")?;
    let (exponent, rest) = expect(rest, TAG_INTEGER, "RSA public exponent")?;
    if !rest.is_empty() {
        return Err(format!(
            "{} unexpected bytes after the RSA exponent",
            rest.len()
        ));
    }
    let modulus = positive_integer(modulus, "RSA modulus")?;
    let exponent = positive_integer(exponent, "RSA public exponent")?;
    let value = if exponent.len() <= 8 {
        Some(
            exponent
                .iter()
                .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
        )
    } else {
        None
    };
    Ok((bit_length(modulus), value))
}

/// Validates a DER INTEGER as positive and returns its magnitude without
/// leading zero bytes.
fn positive_integer<'a>(bytes: &'a [u8], what: &str) -> Result<&'a [u8], String> {
    match bytes.first() {
        None => Err(format!("the {what} is an empty INTEGER")),
        Some(b) if b & 0x80 != 0 => Err(format!("the {what} is negative")),
        Some(_) => {
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
            if start == bytes.len() {
                Err(format!("the {what} is zero"))
            } else {
                Ok(&bytes[start..])
            }
        }
    }
}

/// Number of significant bits in a big-endian magnitude without leading zeros.
fn bit_length(magnitude: &[u8]) -> u32 {
    let Some(&first) = magnitude.first() else {
        return 0;
    };
    let len = u32::try_from(magnitude.len()).unwrap_or(u32::MAX / 8);
    (len - 1) * 8 + (8 - first.leading_zeros())
}

/// Reads one TLV and checks its tag; returns (content, rest).
fn expect<'a>(input: &'a [u8], tag: u8, what: &str) -> Result<(&'a [u8], &'a [u8]), String> {
    let (found, content, rest) = read_tlv(input).map_err(|e| format!("{what}: {e}"))?;
    if found != tag {
        return Err(format!(
            "expected {what} (tag 0x{tag:02x}), found tag 0x{found:02x}"
        ));
    }
    Ok((content, rest))
}

/// Reads a single tag-length-value element.
fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let [tag, first, ..] = input else {
        return Err("truncated (missing tag or length)".to_string());
    };
    let (len, header) = if *first < 0x80 {
        (usize::from(*first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 {
            return Err("indefinite lengths are not allowed in DER".to_string());
        }
        if count > 4 {
            return Err(format!("length field of {count} bytes is too large"));
        }
        let Some(bytes) = input.get(2..2 + count) else {
            return Err("truncated length field".to_string());
        };
        let len = bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, 2 + count)
    };
    let available = input.len() - header;
    if len > available {
        return Err(format!(
            "truncated: element needs {len} bytes but only {available} remain"
        ));
    }
    Ok((*tag, &input[header..header + len], &input[header + len..]))
}

/// Formats an OID body in dotted notation, e.g. `1.2.840.10045.2.1`.
fn format_oid(body: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for &b in body {
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (value / 40).min(2);
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Builders for synthetic DER structures; they let tests exercise exact
    //! modulus sizes without generating real (slow) RSA keys.

    use super::{OID_ED25519, OID_RSA_ENCRYPTION};

    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = content.len();
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.extend([0x81, len as u8]);
        } else {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    /// An RSA modulus of exactly `bits` bits (top bit set), DER INTEGER body.
    pub fn modulus(bits: usize) -> Vec<u8> {
        let bytes = bits.div_ceil(8);
        let mut n = vec![0xa5u8; bytes];
        let top_bits = bits - (bytes - 1) * 8;
        n[0] = (1u8 << (top_bits - 1)) | 0x01;
        if n[0] & 0x80 != 0 {
            n.insert(0, 0);
        }
        n
    }

    pub fn rsa_public_key(bits: usize) -> Vec<u8> {
        let body = [tlv(0x02, &modulus(bits)), tlv(0x02, &[0x01, 0x00, 0x01])].concat();
        tlv(0x30, &body)
    }

    pub fn rsa_spki(bits: usize) -> Vec<u8> {
        let algorithm = tlv(
            0x30,
            &[tlv(0x06, OID_RSA_ENCRYPTION), vec![0x05, 0x00]].concat(),
        );
        let mut bit_string = vec![0u8];
        bit_string.extend(rsa_public_key(bits));
        tlv(0x30, &[algorithm, tlv(0x03, &bit_string)].concat())
    }

    pub fn ed25519_spki(raw: &[u8; 32]) -> Vec<u8> {
        let algorithm = tlv(0x30, &tlv(0x06, OID_ED25519));
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(raw);
        tlv(0x30, &[algorithm, tlv(0x03, &bit_string)].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn detects_spki_modulus_sizes() {
        for bits in [512usize, 1023, 1024, 2047, 2048, 3072, 4096, 8192] {
            let parsed = parse_public_key(&rsa_spki(bits)).unwrap();
            assert_eq!(
                parsed,
                PublicKey::Rsa {
                    encoding: RsaEncoding::Spki,
                    modulus_bits: bits as u32,
                    exponent: Some(65537),
                },
                "bits = {bits}"
            );
        }
    }

    #[test]
    fn detects_pkcs1_rsa_public_key() {
        let parsed = parse_public_key(&rsa_public_key(2048)).unwrap();
        assert!(matches!(
            parsed,
            PublicKey::Rsa {
                encoding: RsaEncoding::Pkcs1,
                modulus_bits: 2048,
                ..
            }
        ));
    }

    #[test]
    fn unwraps_ed25519_spki() {
        let raw = [9u8; 32];
        let der = ed25519_spki(&raw);
        assert_eq!(der.len(), 44);
        assert_eq!(
            parse_public_key(&der).unwrap(),
            PublicKey::Ed25519Spki { raw }
        );
    }

    #[test]
    fn reports_unsupported_algorithms_by_oid() {
        // id-ecPublicKey 1.2.840.10045.2.1
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let algorithm = tlv(0x30, &tlv(0x06, &oid));
        let der = tlv(0x30, &[algorithm, tlv(0x03, &[0, 4, 1, 2])].concat());
        assert_eq!(
            parse_public_key(&der).unwrap(),
            PublicKey::Unsupported {
                oid: "1.2.840.10045.2.1".to_string()
            }
        );
    }

    #[test]
    fn rejects_truncated_keys() {
        let der = rsa_spki(2048);
        for cut in [1usize, 10, 100, der.len() - 1] {
            let err = parse_public_key(&der[..cut]).unwrap_err();
            assert!(err.contains("truncated"), "cut {cut}: {err}");
        }
    }

    #[test]
    fn rejects_trailing_garbage() {
        let mut der = rsa_spki(1024);
        der.push(0);
        assert!(parse_public_key(&der).unwrap_err().contains("trailing"));
    }

    #[test]
    fn rejects_negative_modulus() {
        let body = [tlv(0x02, &[0x80, 0x01]), tlv(0x02, &[0x03])].concat();
        let err = parse_public_key(&tlv(0x30, &body)).unwrap_err();
        assert!(err.contains("negative"), "{err}");
    }

    #[test]
    fn rejects_indefinite_length() {
        let err = parse_public_key(&[0x30, 0x80, 0x00, 0x00]).unwrap_err();
        assert!(err.contains("indefinite"), "{err}");
    }

    #[test]
    fn huge_exponent_is_reported_as_none() {
        let body = [tlv(0x02, &modulus(1024)), tlv(0x02, &[0x01; 9])].concat();
        let parsed = parse_public_key(&tlv(0x30, &body)).unwrap();
        assert!(matches!(parsed, PublicKey::Rsa { exponent: None, .. }));
    }

    #[test]
    fn bit_length_counts_significant_bits() {
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0x80]), 8);
        assert_eq!(bit_length(&[0x01, 0x00]), 9);
        assert_eq!(bit_length(&[]), 0);
    }
}
