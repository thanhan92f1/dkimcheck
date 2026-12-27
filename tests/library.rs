//! Library-level tests with real keys generated at test time and DNS
//! answers served by the fake resolver. No private keys are stored in the
//! repository.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dkimcheck::check::{check_selector, discover, Status};
use dkimcheck::dns::FakeResolver;
use dkimcheck::txt::{split_strings, MAX_STRING_LEN};
use dkimcheck::{record, Severity};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::EncodePublicKey;

fn spki_b64(bits: usize) -> (rsa::RsaPublicKey, String) {
    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).unwrap();
    let public = key.to_public_key();
    let der = public.to_public_key_der().unwrap();
    (public, STANDARD.encode(der.as_bytes()))
}

#[test]
fn real_rsa_keys_are_sized_correctly() {
    for (bits, worst) in [(1024usize, Severity::Warning), (2048, Severity::Info)] {
        let (_, p) = spki_b64(bits);
        let audit = record::analyze(&format!("v=DKIM1; k=rsa; p={p}"));
        assert_eq!(audit.key_bits, Some(bits as u32));
        assert_eq!(audit.rsa_exponent, Some(65537));
        assert_eq!(audit.worst(), worst, "{bits}: {:?}", audit.findings);
    }
}

#[test]
fn real_pkcs1_key_is_recognised() {
    let (public, _) = spki_b64(2048);
    let der = public.to_pkcs1_der().unwrap();
    let audit = record::analyze(&format!("v=DKIM1; p={}", STANDARD.encode(der.as_bytes())));
    assert_eq!(audit.key_encoding, Some("pkcs1"));
    assert_eq!(audit.key_bits, Some(2048));
}

#[test]
fn split_record_round_trips_through_dns() {
    let (_, p) = spki_b64(2048);
    let value = format!("v=DKIM1; k=rsa; h=sha256; p={p}");
    let strings = split_strings(&value, MAX_STRING_LEN);
    assert!(strings.len() > 1);
    let parts: Vec<&str> = strings.iter().map(String::as_str).collect();
    let dns = FakeResolver::new().with_txt("mail._domainkey.example.net", &parts);
    let report = check_selector(&dns, "example.net", "mail");
    assert_eq!(report.status, Status::Ok, "{report:?}");
    assert_eq!(report.records[0].value, value);
}

#[test]
fn discover_finds_delegated_selectors() {
    let (_, p) = spki_b64(2048);
    let record = format!("v=DKIM1; k=rsa; p={p}");
    let dns = FakeResolver::new()
        .with_cname(
            "selector1._domainkey.example.com",
            "selector1-example-com._domainkey.tenant.example.net",
        )
        .with_txt(
            "selector1-example-com._domainkey.tenant.example.net",
            &[&record],
        )
        .with_txt("s2._domainkey.example.com", &["v=DKIM1; k=rsa; p="]);
    let selectors: Vec<String> = ["selector1", "selector2", "s2"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let report = discover(&dns, "example.com", &selectors);
    assert_eq!(report.tried, 3);
    assert_eq!(report.found.len(), 2);
    assert_eq!(report.found[0].status, Status::Ok);
    assert_eq!(report.found[0].cname_chain.len(), 1);
    assert_eq!(report.found[1].status, Status::Revoked);
}
