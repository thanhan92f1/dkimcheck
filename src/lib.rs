//! Audit DKIM public-key records and generate DKIM key pairs.
//!
//! This crate checks the *key records* that domains publish at
//! `<selector>._domainkey.<domain>` (RFC 6376 section 3.6.1). It does not
//! verify signatures on messages.
//!
//! ```
//! use dkimcheck::record;
//!
//! let audit = record::analyze("v=DKIM1; k=rsa; p=");
//! assert!(audit.revoked);
//! ```
//!
//! DNS access goes through the [`dns::TxtResolver`] trait; use
//! [`dns::SystemResolver`] for real lookups or [`dns::FakeResolver`] in
//! tests.
//!
//! ```
//! use dkimcheck::check::{check_selector, Status};
//! use dkimcheck::dns::FakeResolver;
//!
//! let dns = FakeResolver::new().with_txt("old._domainkey.example.com", &["v=DKIM1; p="]);
//! let report = check_selector(&dns, "example.com", "old");
//! assert_eq!(report.status, Status::Revoked);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod check;
pub mod der;
pub mod dns;
pub mod finding;
pub mod keygen;
pub mod record;
pub mod txt;

pub use finding::{Finding, Severity};

use serde::Serialize;

/// The result of auditing a record supplied as text (no DNS involved).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// The concatenated record value.
    pub value: String,
    /// Length in bytes of each string in the input.
    pub string_lengths: Vec<usize>,
    /// Length problems in the strings as written.
    pub findings: Vec<Finding>,
    /// The audited key.
    pub key: record::KeyRecord,
}

impl VerifyReport {
    /// Highest severity across all findings.
    pub fn worst(&self) -> Severity {
        finding::worst(&self.findings)
            .unwrap_or(Severity::Info)
            .max(self.key.worst())
    }
}

/// Audits a record pasted by a user: a bare value, quoted strings or a
/// zone-file line (see [`txt::parse_input`]).
pub fn verify_record_text(input: &str) -> Result<VerifyReport, String> {
    let parsed = txt::parse_input(input)?;
    if parsed.strings.is_empty() {
        return Err("no quoted strings found in the input".to_string());
    }
    let value = parsed.value();
    Ok(VerifyReport {
        string_lengths: parsed.strings.iter().map(String::len).collect(),
        findings: parsed.length_findings(),
        key: record::analyze(&value),
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_reports_long_unsplit_strings() {
        let p = "A".repeat(400);
        let report = verify_record_text(&format!("\"v=DKIM1; k=rsa; p={p}\"")).unwrap();
        assert!(report.findings.iter().any(|f| f.code == "string-too-long"));
        assert_eq!(report.worst(), Severity::Error);
    }

    #[test]
    fn verify_rejects_input_without_strings() {
        assert!(verify_record_text("x IN TXT \"unterminated").is_err());
    }

    #[test]
    fn verify_accepts_revoked_zone_line() {
        let report =
            verify_record_text("old._domainkey.example.com. IN TXT \"v=DKIM1; p=\"").unwrap();
        assert!(report.key.revoked);
        assert_eq!(report.string_lengths, vec![11]);
    }
}
