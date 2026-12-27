//! Checking DKIM selectors published in DNS.

use crate::dns::{LookupError, TxtResolver};
use crate::finding::{self, Finding, Severity};
use crate::record::{self, KeyRecord};
use serde::Serialize;

/// Selectors tried by `discover` when no list is supplied. They cover
/// generic names and fixed selectors used by common mail providers.
pub const DEFAULT_SELECTORS: &[&str] = &[
    "default",
    "dkim",
    "dkim1",
    "dkim2",
    "mail",
    "email",
    "smtp",
    "mx",
    "key1",
    "key2",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "s1024",
    "s2048",
    "selector",
    "selector1",
    "selector2",
    "google",
    "mxvault",
    "zoho",
    "zmail",
    "fm1",
    "fm2",
    "fm3",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "sig1",
    "mandrill",
    "mailjet",
    "everlytickey1",
    "everlytickey2",
    "cm",
    "dk",
];

/// Overall verdict for one selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// A usable key with no warnings.
    Ok,
    /// A usable key with warnings.
    Warning,
    /// The key was revoked (empty `p=`).
    Revoked,
    /// The record is broken or verifiers will reject the key.
    Error,
    /// No TXT record exists at the selector name.
    Missing,
    /// The DNS lookup failed, so nothing could be checked.
    DnsError,
}

impl Status {
    /// Lower-case label used in text output.
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warning => "warning",
            Status::Revoked => "revoked",
            Status::Error => "error",
            Status::Missing => "missing",
            Status::DnsError => "dns-error",
        }
    }
}

/// One TXT record found at a selector.
#[derive(Debug, Clone, Serialize)]
pub struct RecordReport {
    /// The concatenated record text.
    pub value: String,
    /// Length in bytes of each character-string in the TXT record.
    pub string_lengths: Vec<usize>,
    /// The audited key.
    pub key: KeyRecord,
}

/// The result of checking one selector.
#[derive(Debug, Clone, Serialize)]
pub struct SelectorReport {
    /// The selector.
    pub selector: String,
    /// The DNS name that was queried.
    pub name: String,
    /// Overall verdict.
    pub status: Status,
    /// CNAME hops followed, if the selector is delegated.
    pub cname_chain: Vec<String>,
    /// TXT records found.
    pub records: Vec<RecordReport>,
    /// Problems with the DNS answer itself (as opposed to a record).
    pub findings: Vec<Finding>,
}

impl SelectorReport {
    /// Highest severity across selector-level and record-level findings.
    pub fn worst(&self) -> Severity {
        let own = finding::worst(&self.findings).unwrap_or(Severity::Info);
        self.records
            .iter()
            .map(|r| r.key.worst())
            .fold(own, Severity::max)
    }
}

/// Builds `<selector>._domainkey.<domain>` after validating both parts.
pub fn selector_name(selector: &str, domain: &str) -> Result<String, String> {
    let domain = domain.trim().trim_end_matches('.');
    let selector = selector.trim();
    validate_labels(selector, "selector")?;
    validate_labels(domain, "domain")?;
    Ok(format!("{selector}._domainkey.{domain}"))
}

fn validate_labels(name: &str, what: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("the {what} is empty"));
    }
    if name.len() > 253 {
        return Err(format!("the {what} is longer than 253 characters"));
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(format!("the {what} \"{name}\" contains an empty label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "the {what} \"{name}\" has a label over 63 characters"
            ));
        }
        if let Some(c) = label
            .chars()
            .find(|&c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        {
            return Err(format!(
                "the {what} \"{name}\" contains {c:?}; use letters, digits, '-' and '_' (punycode for IDNs)"
            ));
        }
    }
    Ok(())
}

/// Looks up and audits one selector of `domain`.
pub fn check_selector(resolver: &dyn TxtResolver, domain: &str, selector: &str) -> SelectorReport {
    let name = match selector_name(selector, domain) {
        Ok(name) => name,
        Err(err) => {
            return SelectorReport {
                selector: selector.to_string(),
                name: String::new(),
                status: Status::Error,
                cname_chain: Vec::new(),
                records: Vec::new(),
                findings: vec![Finding::error("bad-name", err)],
            }
        }
    };
    let mut report = SelectorReport {
        selector: selector.trim().to_string(),
        name,
        status: Status::Ok,
        cname_chain: Vec::new(),
        records: Vec::new(),
        findings: Vec::new(),
    };

    let answer = match resolver.lookup_txt(&report.name) {
        Ok(answer) => answer,
        Err(err @ (LookupError::NxDomain | LookupError::NoData)) => {
            report.status = Status::Missing;
            report
                .findings
                .push(Finding::error("missing", format!("no DKIM record: {err}")));
            return report;
        }
        Err(err) => {
            report.status = Status::DnsError;
            report
                .findings
                .push(Finding::error("dns-error", err.to_string()));
            return report;
        }
    };

    if !answer.cname_chain.is_empty() {
        report.findings.push(Finding::info(
            "cname",
            format!("delegated via CNAME: {}", answer.cname_chain.join(", ")),
        ));
    }
    report.cname_chain = answer.cname_chain;

    if answer.records.len() > 1 {
        report.findings.push(Finding::error(
            "multiple-records",
            format!(
                "{} TXT records at this name; DKIM needs exactly one and verifiers pick unpredictably",
                answer.records.len()
            ),
        ));
    }
    for strings in &answer.records {
        let value: String = strings.iter().map(|s| String::from_utf8_lossy(s)).collect();
        report.records.push(RecordReport {
            key: record::analyze(&value),
            string_lengths: strings.iter().map(Vec::len).collect(),
            value,
        });
    }

    let worst = report.worst();
    let revoked = report.records.iter().any(|r| r.key.revoked);
    report.status = if worst == Severity::Error {
        Status::Error
    } else if revoked {
        Status::Revoked
    } else if worst == Severity::Warning {
        Status::Warning
    } else {
        Status::Ok
    };
    report
}

/// The result of probing many selectors.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoverReport {
    /// The domain probed.
    pub domain: String,
    /// How many selectors were tried.
    pub tried: usize,
    /// Selectors with a TXT record, fully audited.
    pub found: Vec<SelectorReport>,
    /// Selectors whose lookup failed (timeouts and similar).
    pub failed: Vec<SelectorReport>,
}

/// Tries each selector in turn and keeps those that exist.
pub fn discover(resolver: &dyn TxtResolver, domain: &str, selectors: &[String]) -> DiscoverReport {
    let mut report = DiscoverReport {
        domain: domain.trim().trim_end_matches('.').to_string(),
        tried: 0,
        found: Vec::new(),
        failed: Vec::new(),
    };
    let mut seen: Vec<String> = Vec::new();
    for selector in selectors {
        let selector = selector.trim();
        if selector.is_empty() || seen.iter().any(|s| s.eq_ignore_ascii_case(selector)) {
            continue;
        }
        seen.push(selector.to_string());
        report.tried += 1;
        let result = check_selector(resolver, domain, selector);
        match result.status {
            Status::Missing => {}
            Status::DnsError => report.failed.push(result),
            Status::Error if result.records.is_empty() => report.failed.push(result),
            _ => report.found.push(result),
        }
    }
    report
}

/// Parses a selector list file: one selector per line, `#` starts a comment.
pub fn parse_selector_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::testutil;
    use crate::dns::FakeResolver;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    fn good_record() -> String {
        format!(
            "v=DKIM1; k=rsa; p={}",
            STANDARD.encode(testutil::rsa_spki(2048))
        )
    }

    #[test]
    fn builds_and_validates_names() {
        assert_eq!(
            selector_name("s1", "example.com.").unwrap(),
            "s1._domainkey.example.com"
        );
        assert_eq!(
            selector_name("2026.eu", "mail.example.com").unwrap(),
            "2026.eu._domainkey.mail.example.com"
        );
        assert!(selector_name("", "example.com").is_err());
        assert!(selector_name("s 1", "example.com").is_err());
        assert!(selector_name("s1", "example..com").is_err());
        assert!(selector_name(&"a".repeat(64), "example.com").is_err());
    }

    #[test]
    fn multi_string_records_are_concatenated() {
        let record = good_record();
        let (a, b) = record.split_at(255);
        let resolver = FakeResolver::new().with_txt("s1._domainkey.example.com", &[a, b]);
        let report = check_selector(&resolver, "example.com", "s1");
        assert_eq!(report.status, Status::Ok, "{report:?}");
        assert_eq!(
            report.records[0].string_lengths,
            vec![255, record.len() - 255]
        );
        assert_eq!(report.records[0].key.key_bits, Some(2048));
    }

    #[test]
    fn missing_selectors() {
        let resolver = FakeResolver::new();
        let report = check_selector(&resolver, "example.com", "nope");
        assert_eq!(report.status, Status::Missing);
        assert_eq!(report.worst(), Severity::Error);
    }

    #[test]
    fn dns_failures_are_distinguished() {
        let resolver = FakeResolver::new().with_error(
            "s1._domainkey.example.com",
            LookupError::Failed("SERVFAIL".into()),
        );
        let report = check_selector(&resolver, "example.com", "s1");
        assert_eq!(report.status, Status::DnsError);
    }

    #[test]
    fn cname_delegation_is_reported() {
        let resolver = FakeResolver::new()
            .with_cname("s1._domainkey.example.com", "s1.domainkey.esp.example.net")
            .with_txt("s1.domainkey.esp.example.net", &[&good_record()]);
        let report = check_selector(&resolver, "example.com", "s1");
        assert_eq!(report.status, Status::Ok);
        assert_eq!(report.cname_chain.len(), 1);
        assert_eq!(report.findings[0].code, "cname");
    }

    #[test]
    fn multiple_records_are_an_error() {
        let resolver = FakeResolver::new()
            .with_txt("s1._domainkey.example.com", &[&good_record()])
            .with_txt("s1._domainkey.example.com", &["v=DKIM1; p="]);
        let report = check_selector(&resolver, "example.com", "s1");
        assert_eq!(report.status, Status::Error);
        assert_eq!(report.records.len(), 2);
    }

    #[test]
    fn statuses_follow_findings() {
        let weak = format!("v=DKIM1; p={}", STANDARD.encode(testutil::rsa_spki(1024)));
        let resolver = FakeResolver::new()
            .with_txt("weak._domainkey.example.com", &[&weak])
            .with_txt("gone._domainkey.example.com", &["v=DKIM1; k=rsa; p="])
            .with_txt("bad._domainkey.example.com", &["v=DKIM1; k=rsa; p=@@@"]);
        assert_eq!(
            check_selector(&resolver, "example.com", "weak").status,
            Status::Warning
        );
        assert_eq!(
            check_selector(&resolver, "example.com", "gone").status,
            Status::Revoked
        );
        assert_eq!(
            check_selector(&resolver, "example.com", "bad").status,
            Status::Error
        );
    }

    #[test]
    fn discover_reports_existing_selectors() {
        let resolver = FakeResolver::new()
            .with_txt("google._domainkey.example.com", &[&good_record()])
            .with_txt("k1._domainkey.example.com", &["v=DKIM1; p="])
            .with_error(
                "s1._domainkey.example.com",
                LookupError::Failed("timeout".into()),
            );
        let selectors: Vec<String> = ["google", "GOOGLE", "k1", "s1", "selector1", " "]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let report = discover(&resolver, "example.com", &selectors);
        assert_eq!(report.tried, 4);
        let found: Vec<&str> = report.found.iter().map(|r| r.selector.as_str()).collect();
        assert_eq!(found, vec!["google", "k1"]);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].selector, "s1");
    }

    #[test]
    fn default_selectors_are_valid_and_unique() {
        for (i, s) in DEFAULT_SELECTORS.iter().enumerate() {
            assert!(selector_name(s, "example.com").is_ok(), "{s}");
            assert!(!DEFAULT_SELECTORS[..i].contains(s), "duplicate {s}");
        }
    }

    #[test]
    fn parses_selector_files() {
        let text = "# common\ngoogle\n  s1  # sendgrid\n\nselector1\n";
        assert_eq!(parse_selector_list(text), vec!["google", "s1", "selector1"]);
    }
}
