//! Strict parser and auditor for DKIM key records (RFC 6376 section 3.6.1,
//! with the RFC 8301 key-size rules and RFC 8463 Ed25519 keys).

use crate::der::{self, PublicKey, RsaEncoding};
use crate::finding::{self, Finding, Severity};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use serde::Serialize;

/// Tags defined for key records by RFC 6376.
const KNOWN_TAGS: &[&str] = &["v", "h", "k", "n", "p", "s", "t"];
/// Tags that belong to the DKIM-Signature header, not to a key record.
const SIGNATURE_TAGS: &[&str] = &["a", "b", "bh", "c", "d", "i", "l", "q", "x", "z"];

/// The audited contents of one DKIM key record.
#[derive(Debug, Clone, Serialize)]
pub struct KeyRecord {
    /// Value of `v=`, if present.
    pub version: Option<String>,
    /// Key type from `k=` (defaults to `rsa`).
    pub key_type: String,
    /// Hash algorithms from `h=`; empty means "any".
    pub hash_algorithms: Vec<String>,
    /// Service types from `s=` (defaults to `*`).
    pub service_types: Vec<String>,
    /// Flags from `t=`.
    pub flags: Vec<String>,
    /// `t=y`: the domain is testing DKIM.
    pub testing: bool,
    /// `t=s`: the `i=` domain must equal `d=` exactly.
    pub strict_identity: bool,
    /// Notes from `n=`.
    pub notes: Option<String>,
    /// `p=` is empty: the key has been revoked.
    pub revoked: bool,
    /// Key size in bits (RSA modulus size, or 256 for Ed25519).
    pub key_bits: Option<u32>,
    /// How the key in `p=` is encoded: `spki`, `pkcs1` or `raw`.
    pub key_encoding: Option<&'static str>,
    /// RSA public exponent, when it fits in 64 bits.
    pub rsa_exponent: Option<u64>,
    /// Problems found while auditing.
    pub findings: Vec<Finding>,
}

impl KeyRecord {
    /// Highest severity among the findings, `Info` if there are none.
    pub fn worst(&self) -> Severity {
        finding::worst(&self.findings).unwrap_or(Severity::Info)
    }

    fn empty() -> Self {
        KeyRecord {
            version: None,
            key_type: "rsa".to_string(),
            hash_algorithms: Vec::new(),
            service_types: vec!["*".to_string()],
            flags: Vec::new(),
            testing: false,
            strict_identity: false,
            notes: None,
            revoked: false,
            key_bits: None,
            key_encoding: None,
            rsa_exponent: None,
            findings: Vec::new(),
        }
    }
}

fn is_fws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(':')
        .map(|s| s.trim_matches(is_fws).to_string())
        .collect()
}

/// A parsed `tag=value` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Tag name (case-sensitive).
    pub name: String,
    /// Value with surrounding whitespace removed.
    pub value: String,
}

/// Splits a tag-list (RFC 6376 section 3.2) into tags, reporting syntax
/// problems into `findings`. Returns `None` when the list is unusable.
pub fn parse_tag_list(input: &str, findings: &mut Vec<Finding>) -> Option<Vec<Tag>> {
    let segments: Vec<&str> = input.split(';').collect();
    let last = segments.len() - 1;
    let mut tags: Vec<Tag> = Vec::new();
    let mut usable = true;

    for (index, segment) in segments.iter().enumerate() {
        let spec = segment.trim_matches(is_fws);
        if spec.is_empty() {
            if index != last {
                findings.push(Finding::warning(
                    "empty-tag",
                    "empty tag between two semicolons; strict parsers reject the record",
                ));
            }
            continue;
        }
        let Some((name, value)) = spec.split_once('=') else {
            findings.push(Finding::error(
                "tag-syntax",
                format!("\"{}\" is not a tag=value pair", shorten(spec)),
            ));
            usable = false;
            continue;
        };
        let name = name.trim_matches(is_fws);
        let value = value.trim_matches(is_fws);

        let mut chars = name.chars();
        let valid_name = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_name {
            findings.push(Finding::error(
                "tag-syntax",
                format!("\"{}\" is not a valid tag name", shorten(name)),
            ));
            usable = false;
            continue;
        }
        if let Some(bad) = value
            .chars()
            .find(|&c| !(is_fws(c) || ('\x21'..='\x7e').contains(&c)))
        {
            findings.push(Finding::error(
                "invalid-character",
                format!(
                    "tag {name}= contains the character {:?} (U+{:04X}); only printable ASCII is allowed",
                    bad, bad as u32
                ),
            ));
        }
        if tags.iter().any(|t| t.name == name) {
            findings.push(Finding::error(
                "duplicate-tag",
                format!(
                    "tag {name}= appears more than once; RFC 6376 makes the whole record invalid"
                ),
            ));
            continue;
        }
        tags.push(Tag {
            name: name.to_string(),
            value: value.to_string(),
        });
    }
    usable.then_some(tags)
}

fn shorten(s: &str) -> String {
    if s.chars().count() > 40 {
        let head: String = s.chars().take(37).collect();
        format!("{head}...")
    } else {
        s.to_string()
    }
}

/// Audits the text of a DKIM key record (the concatenated TXT strings).
pub fn analyze(record: &str) -> KeyRecord {
    let mut out = KeyRecord::empty();
    let findings = &mut out.findings;

    if record.trim_matches(is_fws).is_empty() {
        findings.push(Finding::error("empty-record", "the record is empty"));
        return out;
    }
    if record.contains('"') {
        findings.push(Finding::error(
            "literal-quotes",
            "the record contains double-quote characters; zone-file quoting was probably \
             pasted into a web DNS form, which stores the quotes as part of the value",
        ));
    }
    if record.contains('\\') {
        findings.push(Finding::error(
            "literal-backslash",
            "the record contains a backslash; an escape such as \\; was stored literally",
        ));
    }

    let Some(tags) = parse_tag_list(record, findings) else {
        return out;
    };
    let get = |name: &str| {
        tags.iter()
            .find(|t| t.name == name)
            .map(|t| t.value.as_str())
    };

    // v=
    if let Some(version) = get("v") {
        out.version = Some(version.to_string());
        if tags[0].name != "v" {
            findings.push(Finding::error(
                "version-not-first",
                "v= must be the first tag of the record",
            ));
        }
        if version != "DKIM1" {
            findings.push(Finding::error(
                "bad-version",
                format!("v={version} is not a DKIM key record (expected v=DKIM1)"),
            ));
        }
    } else {
        findings.push(Finding::info(
            "no-version",
            "no v=DKIM1 tag; it is optional but makes the record self-describing",
        ));
    }

    // Unknown, misplaced and mis-cased tags.
    for tag in &tags {
        let name = tag.name.as_str();
        if KNOWN_TAGS.contains(&name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if name == "g" {
            findings.push(Finding::warning(
                "obsolete-granularity",
                "g= (key granularity) was removed by RFC 6376; old verifiers may still apply it",
            ));
        } else if KNOWN_TAGS.contains(&lower.as_str()) {
            findings.push(Finding::warning(
                "tag-case",
                format!("tag names are case-sensitive: {name}= is not {lower}= and is ignored"),
            ));
        } else if SIGNATURE_TAGS.contains(&name) {
            findings.push(Finding::warning(
                "signature-tag",
                format!("{name}= belongs in the DKIM-Signature header, not in the key record"),
            ));
        } else {
            findings.push(Finding::info(
                "unknown-tag",
                format!("unknown tag {name}= is ignored by verifiers"),
            ));
        }
    }

    // k=
    if let Some(k) = get("k") {
        out.key_type = k.to_string();
        if k != "rsa" && k != "ed25519" {
            findings.push(Finding::error(
                "unknown-key-type",
                format!("k={k} is not a registered key type (rsa or ed25519)"),
            ));
        }
    }

    // h=
    if let Some(h) = get("h") {
        out.hash_algorithms = split_list(h);
        let algs = &out.hash_algorithms;
        if algs.iter().all(String::is_empty) {
            findings.push(Finding::error("empty-hash-list", "h= is present but empty"));
        } else {
            if algs.iter().any(|a| a == "sha1") {
                findings.push(Finding::warning(
                    "sha1-allowed",
                    "h= lists sha1; RFC 8301 forbids rsa-sha1 and verifiers reject it",
                ));
            }
            if !algs.iter().any(|a| a == "sha256") {
                findings.push(Finding::error(
                    "no-sha256",
                    "h= does not allow sha256, so modern verifiers will reject every signature",
                ));
            }
            for alg in algs.iter().filter(|a| *a != "sha1" && *a != "sha256") {
                findings.push(Finding::info(
                    "unknown-hash",
                    format!("unknown hash algorithm \"{alg}\" in h= is ignored"),
                ));
            }
        }
    }

    // s=
    if let Some(s) = get("s") {
        out.service_types = split_list(s);
        if !out.service_types.iter().any(|t| t == "*" || t == "email") {
            findings.push(Finding::error(
                "service-excludes-email",
                format!("s={s} does not include email or *, so the key cannot verify mail"),
            ));
        }
    }

    // t=
    if let Some(t) = get("t") {
        out.flags = split_list(t);
        for flag in &out.flags {
            match flag.as_str() {
                "y" => {
                    out.testing = true;
                    findings.push(Finding::warning(
                        "testing",
                        "t=y: the domain is testing DKIM; verifiers may ignore failures \
                         and some treat the mail as unsigned",
                    ));
                }
                "s" => {
                    out.strict_identity = true;
                    findings.push(Finding::info(
                        "strict-identity",
                        "t=s: the i= domain must equal d= exactly (no subdomains)",
                    ));
                }
                "" => {}
                other => findings.push(Finding::info(
                    "unknown-flag",
                    format!("unknown flag \"{other}\" in t= is ignored"),
                )),
            }
        }
    }

    // n=
    out.notes = get("n").map(str::to_string);

    // p=
    let Some(p) = get("p") else {
        findings.push(Finding::error(
            "missing-key",
            "the required p= tag is missing",
        ));
        return out;
    };
    let compact: String = p.chars().filter(|&c| !is_fws(c)).collect();
    if compact.is_empty() {
        out.revoked = true;
        findings.push(Finding::warning(
            "revoked",
            "p= is empty: the key has been revoked and signatures with it fail",
        ));
        return out;
    }
    if compact.len() != p.len() {
        findings.push(Finding::info(
            "key-whitespace",
            "p= contains whitespace; RFC 6376 allows it, but it usually means the value \
             was split by hand and some DNS panels mangle it",
        ));
    }
    let Some(bytes) = decode_base64(&compact, findings) else {
        return out;
    };
    let key_type = out.key_type.clone();
    match key_type.as_str() {
        "rsa" => audit_rsa(&bytes, &mut out),
        "ed25519" => audit_ed25519(&bytes, &mut out),
        _ => {}
    }
    out
}

/// Strict base64 decoding with diagnostics aimed at common copy-paste damage.
fn decode_base64(value: &str, findings: &mut Vec<Finding>) -> Option<Vec<u8>> {
    if let Some((pos, bad)) = value
        .char_indices()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
    {
        let message = if bad == '-' || bad == '_' {
            "p= uses the URL-safe base64 alphabet (- or _); DKIM requires standard base64 (+ and /)"
                .to_string()
        } else {
            format!("p= contains {bad:?} at offset {pos}, which is not a base64 character")
        };
        findings.push(Finding::error("bad-base64", message));
        return None;
    }
    let body = value.trim_end_matches('=');
    let padding = value.len() - body.len();
    if body.contains('=') {
        findings.push(Finding::error(
            "bad-base64",
            "p= has '=' padding in the middle; two values were probably concatenated",
        ));
        return None;
    }
    if padding > 2 {
        findings.push(Finding::error(
            "bad-base64",
            format!("p= ends with {padding} '=' characters; at most two are allowed"),
        ));
        return None;
    }
    match STANDARD.decode(value) {
        Ok(bytes) => Some(bytes),
        Err(err) => {
            if padding == 0 {
                if let Ok(bytes) = STANDARD_NO_PAD.decode(body) {
                    findings.push(Finding::warning(
                        "missing-padding",
                        "p= is missing its trailing '=' padding; lenient verifiers accept it, strict ones do not",
                    ));
                    return Some(bytes);
                }
            }
            findings.push(Finding::error(
                "bad-base64",
                format!("p= is not valid base64 ({err}); the value is probably truncated"),
            ));
            None
        }
    }
}

fn audit_rsa(bytes: &[u8], out: &mut KeyRecord) {
    let findings = &mut out.findings;
    if bytes.len() == 32 {
        findings.push(Finding::error(
            "key-type-mismatch",
            "p= is 32 bytes, which is a raw Ed25519 key; add k=ed25519",
        ));
        return;
    }
    let parsed = match der::parse_public_key(bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(Finding::error(
                "bad-key",
                format!("p= does not hold a valid DER public key: {err}"),
            ));
            return;
        }
    };
    match parsed {
        PublicKey::Rsa {
            encoding,
            modulus_bits,
            exponent,
        } => {
            out.key_bits = Some(modulus_bits);
            out.rsa_exponent = exponent;
            out.key_encoding = Some(match encoding {
                RsaEncoding::Spki => "spki",
                RsaEncoding::Pkcs1 => "pkcs1",
            });
            if encoding == RsaEncoding::Pkcs1 {
                findings.push(Finding::warning(
                    "pkcs1-key",
                    "p= is a bare PKCS#1 RSAPublicKey; widely used verifiers only accept \
                     SubjectPublicKeyInfo (the output of openssl rsa -pubout)",
                ));
            }
            audit_rsa_size(modulus_bits, findings);
            match exponent {
                None => findings.push(Finding::warning(
                    "rsa-exponent",
                    "the RSA public exponent is larger than 64 bits; many libraries refuse such keys",
                )),
                Some(e) if e < 3 || e & 1 == 0 => findings.push(Finding::error(
                    "rsa-exponent",
                    format!("the RSA public exponent {e} is invalid"),
                )),
                Some(65537) => {}
                Some(e) => findings.push(Finding::info(
                    "rsa-exponent",
                    format!("unusual RSA public exponent {e} (65537 is standard)"),
                )),
            }
        }
        PublicKey::Ed25519Spki { .. } => findings.push(Finding::error(
            "key-type-mismatch",
            "p= holds an Ed25519 key but k= is rsa",
        )),
        PublicKey::Unsupported { oid } => findings.push(Finding::error(
            "unsupported-key",
            format!("p= holds a key for algorithm {oid}, which DKIM does not use"),
        )),
    }
}

/// RFC 8301 section 3.2: signers must use at least 1024 bits and should use
/// at least 2048; verifiers must accept 1024 to 4096 bits.
fn audit_rsa_size(bits: u32, findings: &mut Vec<Finding>) {
    if bits < 1024 {
        findings.push(Finding::error(
            "rsa-too-small",
            format!("{bits}-bit RSA key; RFC 8301 verifiers must reject keys under 1024 bits"),
        ));
    } else if bits < 2048 {
        findings.push(Finding::warning(
            "rsa-weak",
            format!("{bits}-bit RSA key; RFC 8301 recommends at least 2048 bits"),
        ));
    } else if bits > 4096 {
        findings.push(Finding::warning(
            "rsa-oversized",
            format!("{bits}-bit RSA key; verifiers are only required to support up to 4096 bits"),
        ));
    }
    if bits > 2048 {
        findings.push(Finding::info(
            "large-record",
            "keys over 2048 bits need TXT records longer than 512 bytes; check that your \
             DNS host stores them intact and answers over EDNS0 or TCP",
        ));
    }
}

fn audit_ed25519(bytes: &[u8], out: &mut KeyRecord) {
    let findings = &mut out.findings;
    let raw: [u8; 32] = match bytes.try_into() {
        Ok(raw) => raw,
        Err(_) => {
            let message = match der::parse_public_key(bytes) {
                Ok(PublicKey::Ed25519Spki { raw }) => format!(
                    "p= is an Ed25519 key wrapped in SubjectPublicKeyInfo; RFC 8463 requires \
                     the raw 32-byte key: p={}",
                    STANDARD.encode(raw)
                ),
                Ok(PublicKey::Rsa { .. }) => "p= holds an RSA key but k= is ed25519".to_string(),
                _ => format!(
                    "an Ed25519 public key is 32 bytes, but p= decodes to {} bytes",
                    bytes.len()
                ),
            };
            findings.push(Finding::error("bad-key", message));
            return;
        }
    };
    if ed25519_dalek::VerifyingKey::from_bytes(&raw).is_err() {
        findings.push(Finding::error(
            "bad-key",
            "p= is 32 bytes but not a valid Ed25519 public key",
        ));
        return;
    }
    out.key_bits = Some(256);
    out.key_encoding = Some("raw");
    findings.push(Finding::info(
        "ed25519-support",
        "many receivers still ignore Ed25519 signatures; sign with an RSA key as well (RFC 8463)",
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::testutil;

    fn codes(record: &KeyRecord) -> Vec<&'static str> {
        record.findings.iter().map(|f| f.code).collect()
    }

    fn rsa_record(bits: usize) -> String {
        format!(
            "v=DKIM1; k=rsa; p={}",
            STANDARD.encode(testutil::rsa_spki(bits))
        )
    }

    #[test]
    fn accepts_a_clean_2048_bit_record() {
        let r = analyze(&rsa_record(2048));
        assert_eq!(r.key_bits, Some(2048));
        assert_eq!(r.key_encoding, Some("spki"));
        assert_eq!(r.rsa_exponent, Some(65537));
        assert_eq!(r.version.as_deref(), Some("DKIM1"));
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(r.worst(), Severity::Info);
    }

    #[test]
    fn grades_rsa_sizes_per_rfc8301() {
        let cases = [
            (512, Some("rsa-too-small"), Severity::Error),
            (1023, Some("rsa-too-small"), Severity::Error),
            (1024, Some("rsa-weak"), Severity::Warning),
            (2047, Some("rsa-weak"), Severity::Warning),
            (2048, None, Severity::Info),
            (4096, None, Severity::Info),
            (8192, Some("rsa-oversized"), Severity::Warning),
        ];
        for (bits, code, worst) in cases {
            let r = analyze(&rsa_record(bits));
            assert_eq!(r.key_bits, Some(bits as u32));
            if let Some(code) = code {
                assert!(codes(&r).contains(&code), "{bits}: {:?}", codes(&r));
            }
            assert_eq!(r.worst(), worst, "{bits}: {:?}", r.findings);
        }
    }

    #[test]
    fn k_defaults_to_rsa_and_v_is_optional() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("p={p}"));
        assert_eq!(r.key_type, "rsa");
        assert_eq!(r.key_bits, Some(2048));
        assert_eq!(codes(&r), vec!["no-version"]);
    }

    #[test]
    fn empty_p_means_revoked() {
        for record in [
            "v=DKIM1; k=rsa; p=",
            "v=DKIM1; p= ;",
            "v=DKIM1; k=ed25519; p=  ",
        ] {
            let r = analyze(record);
            assert!(r.revoked, "{record}");
            assert_eq!(codes(&r), vec!["revoked"], "{record}");
        }
    }

    #[test]
    fn missing_p_is_an_error() {
        let r = analyze("v=DKIM1; k=rsa");
        assert!(codes(&r).contains(&"missing-key"));
        assert_eq!(r.worst(), Severity::Error);
    }

    #[test]
    fn version_must_be_first_and_dkim1() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("k=rsa; v=DKIM1; p={p}"));
        assert!(codes(&r).contains(&"version-not-first"));
        let r = analyze("v=spf1 include:example.com -all");
        assert!(codes(&r).contains(&"bad-version"));
        assert!(codes(&r).contains(&"missing-key"));
    }

    #[test]
    fn duplicate_tags_invalidate_the_record() {
        let r = analyze("v=DKIM1; p=; p=");
        assert!(codes(&r).contains(&"duplicate-tag"));
        assert_eq!(r.worst(), Severity::Error);
    }

    #[test]
    fn tolerates_whitespace_and_trailing_semicolon() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let (a, b) = p.split_at(100);
        let record = format!(" v = DKIM1 ;\tk=rsa;\r\n p={a} \t{b} ; ");
        let r = analyze(&record);
        assert_eq!(r.key_bits, Some(2048));
        assert_eq!(codes(&r), vec!["key-whitespace"]);
    }

    #[test]
    fn flags_syntax_errors() {
        assert!(codes(&analyze("v=DKIM1; k=rsa; garbage")).contains(&"tag-syntax"));
        assert!(codes(&analyze("v=DKIM1; 1x=2; p=")).contains(&"tag-syntax"));
        assert!(codes(&analyze("v=DKIM1;; p=")).contains(&"empty-tag"));
        assert!(codes(&analyze("v=DKIM1; n=caf\u{e9}; p=")).contains(&"invalid-character"));
        assert_eq!(codes(&analyze("   ")), vec!["empty-record"]);
    }

    #[test]
    fn detects_copy_paste_damage() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let quoted = format!("\"v=DKIM1; k=rsa; p={p}\"");
        assert!(codes(&analyze(&quoted)).contains(&"literal-quotes"));
        let escaped = format!("v=DKIM1\\; k=rsa\\; p={p}");
        assert!(codes(&analyze(&escaped)).contains(&"literal-backslash"));
        let urlsafe = format!("v=DKIM1; p={}", p.replace('+', "-").replace('/', "_"));
        let r = analyze(&urlsafe);
        if p.contains('+') || p.contains('/') {
            assert!(codes(&r).contains(&"bad-base64"));
        }
    }

    #[test]
    fn detects_truncated_keys() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        // Cut on a 4-character boundary so the base64 itself stays valid.
        let r = analyze(&format!("v=DKIM1; p={}", &p[..200]));
        assert!(codes(&r).contains(&"bad-key"), "{:?}", r.findings);
        // Cut mid-quantum.
        let r = analyze(&format!("v=DKIM1; p={}", &p[..201]));
        assert!(codes(&r).contains(&"bad-base64"), "{:?}", r.findings);
    }

    #[test]
    fn padding_problems() {
        let p = STANDARD.encode([1u8, 2, 3, 4]); // "AQIDBA=="
        assert!(p.ends_with("=="));
        let r = analyze(&format!("p={}", p.trim_end_matches('=')));
        assert!(codes(&r).contains(&"missing-padding"));
        let r = analyze(&format!("p={p}{p}"));
        assert!(codes(&r).contains(&"bad-base64"));
        let r = analyze("p=AQIDBA===");
        assert!(codes(&r).contains(&"bad-base64"));
    }

    #[test]
    fn pkcs1_keys_are_warned_about() {
        let p = STANDARD.encode(testutil::rsa_public_key(2048));
        let r = analyze(&format!("v=DKIM1; k=rsa; p={p}"));
        assert_eq!(r.key_encoding, Some("pkcs1"));
        assert_eq!(r.key_bits, Some(2048));
        assert_eq!(codes(&r), vec!["pkcs1-key"]);
    }

    #[test]
    fn hash_list_rules() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("v=DKIM1; h=sha256; p={p}"));
        assert!(r.findings.is_empty());
        assert_eq!(r.hash_algorithms, vec!["sha256"]);
        let r = analyze(&format!("v=DKIM1; h=sha1; p={p}"));
        assert!(codes(&r).contains(&"sha1-allowed"));
        assert!(codes(&r).contains(&"no-sha256"));
        let r = analyze(&format!("v=DKIM1; h=sha1:sha256; p={p}"));
        assert_eq!(r.worst(), Severity::Warning);
        let r = analyze(&format!("v=DKIM1; h=; p={p}"));
        assert!(codes(&r).contains(&"empty-hash-list"));
    }

    #[test]
    fn service_and_flags() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("v=DKIM1; s=email; t=y:s:x; n=rotated 2026; p={p}"));
        assert!(r.testing);
        assert!(r.strict_identity);
        assert_eq!(r.flags, vec!["y", "s", "x"]);
        assert_eq!(r.notes.as_deref(), Some("rotated 2026"));
        assert!(codes(&r).contains(&"testing"));
        assert!(codes(&r).contains(&"unknown-flag"));
        let r = analyze(&format!("v=DKIM1; s=other; p={p}"));
        assert!(codes(&r).contains(&"service-excludes-email"));
        let r = analyze(&format!("v=DKIM1; s=*; p={p}"));
        assert!(r.findings.is_empty());
    }

    #[test]
    fn unknown_and_misplaced_tags() {
        let p = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("v=DKIM1; g=*; d=example.com; foo=bar; P=x; p={p}"));
        let c = codes(&r);
        assert!(c.contains(&"obsolete-granularity"));
        assert!(c.contains(&"signature-tag"));
        assert!(c.contains(&"unknown-tag"));
        assert!(c.contains(&"tag-case"));
        assert_eq!(r.key_bits, Some(2048));
    }

    #[test]
    fn unknown_key_type() {
        let r = analyze("v=DKIM1; k=dsa; p=AAAA");
        assert!(codes(&r).contains(&"unknown-key-type"));
    }

    #[test]
    fn rfc8463_example_record() {
        // Public key from RFC 8463 appendix A (brisbane._domainkey.football.example.com).
        let r = analyze("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
        assert_eq!(r.key_type, "ed25519");
        assert_eq!(r.key_bits, Some(256));
        assert_eq!(r.key_encoding, Some("raw"));
        assert_eq!(r.worst(), Severity::Info, "{:?}", r.findings);
    }

    #[test]
    fn ed25519_wrapped_in_spki_gets_a_corrected_value() {
        let raw = *ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
            .verifying_key()
            .as_bytes();
        let wrapped = STANDARD.encode(testutil::ed25519_spki(&raw));
        let r = analyze(&format!("v=DKIM1; k=ed25519; p={wrapped}"));
        assert_eq!(codes(&r), vec!["bad-key"]);
        assert!(r.findings[0].message.contains(&STANDARD.encode(raw)));
    }

    #[test]
    fn key_type_mismatches() {
        let raw = *ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
            .verifying_key()
            .as_bytes();
        let r = analyze(&format!("v=DKIM1; p={}", STANDARD.encode(raw)));
        assert!(codes(&r).contains(&"key-type-mismatch"));
        let rsa = STANDARD.encode(testutil::rsa_spki(2048));
        let r = analyze(&format!("v=DKIM1; k=ed25519; p={rsa}"));
        assert!(r.findings[0].message.contains("RSA key"));
        let r = analyze(&format!(
            "v=DKIM1; k=ed25519; p={}",
            STANDARD.encode([1u8; 16])
        ));
        assert!(codes(&r).contains(&"bad-key"));
    }

    #[test]
    fn rejects_invalid_ed25519_points() {
        // Find a 32-byte string that does not decompress to a curve point.
        let bad = (0u8..=255)
            .map(|b| [b; 32])
            .find(|raw| ed25519_dalek::VerifyingKey::from_bytes(raw).is_err())
            .expect("some constant byte string is not a valid point");
        let r = analyze(&format!("v=DKIM1; k=ed25519; p={}", STANDARD.encode(bad)));
        assert!(codes(&r).contains(&"bad-key"));
    }
}
