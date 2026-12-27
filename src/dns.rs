//! DNS access behind a small trait, so checks can run against a fake
//! resolver in tests and against hickory-resolver in the CLI.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

/// The TXT records found at a name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxtAnswer {
    /// CNAME hops followed to reach the records, as `"from -> to"`.
    pub cname_chain: Vec<String>,
    /// Each TXT record as its list of raw character-strings.
    pub records: Vec<Vec<Vec<u8>>>,
}

/// Why a lookup produced no records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist (NXDOMAIN).
    NxDomain,
    /// The name exists but has no TXT records (NODATA).
    NoData,
    /// The lookup itself failed (timeout, SERVFAIL, refused...).
    Failed(String),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LookupError::NxDomain => f.write_str("the name does not exist (NXDOMAIN)"),
            LookupError::NoData => f.write_str("the name has no TXT records"),
            LookupError::Failed(msg) => write!(f, "DNS lookup failed: {msg}"),
        }
    }
}

impl std::error::Error for LookupError {}

/// Something that can look up TXT records.
pub trait TxtResolver {
    /// Looks up the TXT records at the fully qualified `name`, following
    /// CNAMEs.
    fn lookup_txt(&self, name: &str) -> Result<TxtAnswer, LookupError>;
}

/// An in-memory resolver for tests and offline use.
///
/// Names are matched case-insensitively and with or without a trailing dot;
/// unknown names return NXDOMAIN.
#[derive(Debug, Clone, Default)]
pub struct FakeResolver {
    entries: HashMap<String, Result<TxtAnswer, LookupError>>,
}

fn normalise(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl FakeResolver {
    /// Creates an empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a single-record answer made of the given strings.
    pub fn with_txt(mut self, name: &str, strings: &[&str]) -> Self {
        let answer = self
            .entries
            .entry(normalise(name))
            .or_insert_with(|| Ok(TxtAnswer::default()));
        if let Ok(answer) = answer {
            answer
                .records
                .push(strings.iter().map(|s| s.as_bytes().to_vec()).collect());
        }
        self
    }

    /// Records that `name` is a CNAME to `target` and answers with whatever
    /// `target` holds at lookup time.
    pub fn with_cname(mut self, name: &str, target: &str) -> Self {
        self.entries.insert(
            normalise(name),
            Ok(TxtAnswer {
                cname_chain: vec![format!("{} -> {}", normalise(name), normalise(target))],
                records: Vec::new(),
            }),
        );
        self
    }

    /// Makes lookups of `name` fail with `error`.
    pub fn with_error(mut self, name: &str, error: LookupError) -> Self {
        self.entries.insert(normalise(name), Err(error));
        self
    }
}

impl TxtResolver for FakeResolver {
    fn lookup_txt(&self, name: &str) -> Result<TxtAnswer, LookupError> {
        let mut chain = Vec::new();
        let mut current = normalise(name);
        for _ in 0..8 {
            let answer = self
                .entries
                .get(&current)
                .cloned()
                .unwrap_or(Err(LookupError::NxDomain))?;
            if answer.records.is_empty() {
                if let Some(hop) = answer.cname_chain.first() {
                    chain.push(hop.clone());
                    current = hop.rsplit(" -> ").next().unwrap_or_default().to_string();
                    continue;
                }
                return Err(LookupError::NoData);
            }
            chain.extend(answer.cname_chain);
            return Ok(TxtAnswer {
                cname_chain: chain,
                records: answer.records,
            });
        }
        Err(LookupError::Failed("CNAME chain too long".to_string()))
    }
}

/// A resolver backed by hickory-resolver.
pub struct SystemResolver {
    inner: hickory_resolver::Resolver,
}

impl SystemResolver {
    /// Builds a resolver from the system configuration, or one that only
    /// queries `nameservers` (port 53, UDP with TCP fallback) when given.
    pub fn new(nameservers: &[IpAddr], timeout: Duration) -> Result<Self, String> {
        use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};

        let (config, mut opts) = if nameservers.is_empty() {
            hickory_resolver::system_conf::read_system_conf()
                .map_err(|e| format!("cannot read the system DNS configuration: {e}"))?
        } else {
            let group = NameServerConfigGroup::from_ips_clear(nameservers, 53, true);
            (
                ResolverConfig::from_parts(None, Vec::new(), group),
                ResolverOpts::default(),
            )
        };
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.edns0 = true;
        // Keep CNAME records in answers so delegations can be reported.
        opts.preserve_intermediates = true;
        let inner = hickory_resolver::Resolver::new(config, opts)
            .map_err(|e| format!("cannot create the DNS resolver: {e}"))?;
        Ok(SystemResolver { inner })
    }
}

impl TxtResolver for SystemResolver {
    fn lookup_txt(&self, name: &str) -> Result<TxtAnswer, LookupError> {
        use hickory_resolver::error::ResolveErrorKind;
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::RData;

        let fqdn = if name.ends_with('.') {
            name.to_string()
        } else {
            format!("{name}.")
        };
        let lookup = match self.inner.txt_lookup(fqdn.as_str()) {
            Ok(lookup) => lookup,
            Err(err) => {
                return Err(match err.kind() {
                    ResolveErrorKind::NoRecordsFound { response_code, .. } => {
                        if *response_code == ResponseCode::NXDomain {
                            LookupError::NxDomain
                        } else {
                            LookupError::NoData
                        }
                    }
                    _ => LookupError::Failed(err.to_string()),
                })
            }
        };
        let mut answer = TxtAnswer::default();
        for record in lookup.as_lookup().records() {
            match record.data() {
                Some(RData::CNAME(target)) => {
                    let from = record.name().to_string();
                    answer.cname_chain.push(format!(
                        "{} -> {}",
                        from.trim_end_matches('.'),
                        target.to_string().trim_end_matches('.')
                    ));
                }
                Some(RData::TXT(txt)) => answer
                    .records
                    .push(txt.txt_data().iter().map(|s| s.to_vec()).collect()),
                _ => {}
            }
        }
        if answer.records.is_empty() {
            return Err(LookupError::NoData);
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_resolver_answers_and_normalises_names() {
        let r = FakeResolver::new().with_txt("S1._domainkey.Example.COM.", &["v=DKIM1; ", "p="]);
        let answer = r.lookup_txt("s1._domainkey.example.com").unwrap();
        assert_eq!(
            answer.records,
            vec![vec![b"v=DKIM1; ".to_vec(), b"p=".to_vec()]]
        );
        assert!(answer.cname_chain.is_empty());
    }

    #[test]
    fn fake_resolver_follows_cnames() {
        let r = FakeResolver::new()
            .with_cname("s1._domainkey.example.com", "s1.dkim.example.net")
            .with_txt("s1.dkim.example.net", &["v=DKIM1; p="]);
        let answer = r.lookup_txt("s1._domainkey.example.com.").unwrap();
        assert_eq!(
            answer.cname_chain,
            vec!["s1._domainkey.example.com -> s1.dkim.example.net"]
        );
        assert_eq!(answer.records.len(), 1);
    }

    #[test]
    fn fake_resolver_errors() {
        let r = FakeResolver::new()
            .with_cname("a.example.com", "b.example.com")
            .with_cname("b.example.com", "a.example.com")
            .with_error("c.example.com", LookupError::Failed("timeout".into()));
        assert_eq!(
            r.lookup_txt("missing.example.com"),
            Err(LookupError::NxDomain)
        );
        assert!(matches!(
            r.lookup_txt("a.example.com"),
            Err(LookupError::Failed(_))
        ));
        assert_eq!(
            r.lookup_txt("c.example.com").unwrap_err().to_string(),
            "DNS lookup failed: timeout"
        );
        let dangling = FakeResolver::new().with_cname("x.example.com", "y.example.com");
        assert_eq!(
            dangling.lookup_txt("x.example.com"),
            Err(LookupError::NxDomain)
        );
    }

    #[test]
    fn multiple_records_accumulate() {
        let r = FakeResolver::new()
            .with_txt("s.example.com", &["one"])
            .with_txt("s.example.com", &["two"]);
        assert_eq!(r.lookup_txt("s.example.com").unwrap().records.len(), 2);
    }
}
