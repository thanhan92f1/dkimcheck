//! Diagnostic messages produced by the record checks.

use serde::Serialize;
use std::fmt;

/// How serious a [`Finding`] is.
///
/// The ordering is meaningful: `Info < Warning < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Purely informational; nothing to fix.
    Info,
    /// The record works but is weak, deprecated or likely to cause trouble.
    Warning,
    /// Verifiers will reject the key or the record cannot be parsed.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `pad` honours width and alignment such as `{:<7}`.
        f.pad(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// A single diagnostic with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Severity of the problem.
    pub severity: Severity,
    /// Stable identifier such as `rsa-too-small`, suitable for filtering.
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl Finding {
    /// Creates an informational finding.
    pub fn info(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Info, code, message)
    }

    /// Creates a warning.
    pub fn warning(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, code, message)
    }

    /// Creates an error.
    pub fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }

    fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Self {
        Finding {
            severity,
            code,
            message: message.into(),
        }
    }
}

/// Returns the highest severity in `findings`, or `None` when it is empty.
pub fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_from_info_to_error() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::Error);
    }

    #[test]
    fn worst_picks_the_highest_severity() {
        let findings = vec![
            Finding::info("a", "x"),
            Finding::error("b", "y"),
            Finding::warning("c", "z"),
        ];
        assert_eq!(worst(&findings), Some(Severity::Error));
        assert_eq!(worst(&[]), None);
    }

    #[test]
    fn severity_serialises_in_lowercase() {
        let json = serde_json::to_string(&Finding::warning("rsa-weak", "m")).unwrap();
        assert_eq!(
            json,
            r#"{"severity":"warning","code":"rsa-weak","message":"m"}"#
        );
    }
}
