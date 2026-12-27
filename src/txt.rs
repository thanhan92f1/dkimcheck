//! TXT record helpers: splitting long values into DNS character-strings,
//! rendering zone-file lines and reading records pasted by users.

use crate::finding::Finding;

/// Maximum length of one DNS character-string (RFC 1035 section 3.3).
pub const MAX_STRING_LEN: usize = 255;

/// Splits `value` into chunks of at most `max` bytes, never inside a UTF-8
/// character. DKIM records are ASCII, so in practice every chunk except the
/// last is exactly `max` bytes long.
///
/// # Panics
///
/// Panics if `max` is zero.
pub fn split_strings(value: &str, max: usize) -> Vec<String> {
    assert!(max > 0, "max must be positive");
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let mut end = rest.len().min(max);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        if end == 0 {
            // A single character wider than `max`; emit it whole.
            end = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        out.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Quotes a character-string for a zone file, escaping `"` and `\`.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Renders a TXT record in zone-file syntax. Multi-string records use
/// parentheses so each string sits on its own line.
pub fn zone_line(name: &str, ttl: u32, strings: &[String]) -> String {
    let owner = if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    };
    match strings {
        [single] => format!("{owner} {ttl} IN TXT {}", quote(single)),
        _ => {
            let indent = " ".repeat(8);
            let body: Vec<String> = strings.iter().map(|s| quote(s)).collect();
            format!(
                "{owner} {ttl} IN TXT (\n{indent}{}\n{indent})",
                body.join(&format!("\n{indent}"))
            )
        }
    }
}

/// A record read from user input by [`parse_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInput {
    /// The individual character-strings (one element for unquoted input).
    pub strings: Vec<String>,
    /// Whether the input used zone-file quoting.
    pub quoted: bool,
}

impl RecordInput {
    /// The record value: all strings concatenated without separators, as
    /// RFC 6376 section 3.6.2.2 requires.
    pub fn value(&self) -> String {
        self.strings.concat()
    }

    /// Length checks on the strings as they would be published.
    pub fn length_findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();
        if self.quoted {
            for (i, s) in self.strings.iter().enumerate() {
                if s.len() > MAX_STRING_LEN {
                    findings.push(Finding::error(
                        "string-too-long",
                        format!(
                            "string {} is {} bytes; a DNS character-string holds at most {MAX_STRING_LEN}, \
                             so split it into several quoted strings",
                            i + 1,
                            s.len()
                        ),
                    ));
                }
            }
        } else {
            let len = self.value().len();
            if len > MAX_STRING_LEN {
                findings.push(Finding::info(
                    "needs-splitting",
                    format!(
                        "the value is {len} bytes; zone files need it split into strings of at most \
                         {MAX_STRING_LEN} bytes (most web DNS panels do this for you)"
                    ),
                ));
            }
        }
        findings
    }
}

/// Reads a record pasted by a user.
///
/// Accepted forms:
///
/// * a bare value: `v=DKIM1; k=rsa; p=MIIB...` (line breaks are removed);
/// * one or more quoted strings: `"v=DKIM1; k=rsa; " "p=MIIB..."`;
/// * a whole zone-file line, with owner, TTL, class, type, parentheses and
///   `;` comments: only the quoted strings are kept.
pub fn parse_input(input: &str) -> Result<RecordInput, String> {
    if !input.contains('"') {
        let value: String = input.lines().map(str::trim).collect();
        return Ok(RecordInput {
            strings: vec![value],
            quoted: false,
        });
    }

    let bytes = input.as_bytes();
    let mut strings = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let (s, next) = read_quoted(bytes, i + 1)?;
                strings.push(s);
                i = next;
            }
            b';' => {
                // Zone-file comment: skip to end of line.
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    Ok(RecordInput {
        strings,
        quoted: true,
    })
}

/// Reads a quoted string starting just after the opening quote; returns the
/// unescaped content and the index after the closing quote.
fn read_quoted(bytes: &[u8], mut i: usize) -> Result<(String, usize), String> {
    let mut out: Vec<u8> = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((String::from_utf8_lossy(&out).into_owned(), i + 1)),
            b'\\' => {
                let digits = bytes
                    .get(i + 1..i + 4)
                    .filter(|d| d.iter().all(u8::is_ascii_digit));
                if let Some(d) = digits {
                    let value = d
                        .iter()
                        .fold(0u32, |acc, &b| acc * 10 + u32::from(b - b'0'));
                    let byte = u8::try_from(value)
                        .map_err(|_| format!("escape \\{value} is out of range"))?;
                    out.push(byte);
                    i += 4;
                } else if let Some(&next) = bytes.get(i + 1) {
                    out.push(next);
                    i += 2;
                } else {
                    break;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Err("unterminated quoted string".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_into_255_byte_chunks() {
        let value = "a".repeat(600);
        let parts = split_strings(&value, MAX_STRING_LEN);
        assert_eq!(
            parts.iter().map(String::len).collect::<Vec<_>>(),
            vec![255, 255, 90]
        );
        assert_eq!(parts.concat(), value);
    }

    #[test]
    fn exact_multiple_has_no_empty_tail() {
        let value = "b".repeat(510);
        let parts = split_strings(&value, 255);
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|p| p.len() == 255));
    }

    #[test]
    fn short_and_empty_values() {
        assert_eq!(split_strings("v=DKIM1; p=", 255), vec!["v=DKIM1; p="]);
        assert_eq!(split_strings("", 255), vec![""]);
    }

    #[test]
    fn never_splits_inside_a_character() {
        let value = "\u{e9}".repeat(10); // 2 bytes each
        let parts = split_strings(&value, 5);
        assert!(parts.iter().all(|p| p.len() <= 5));
        assert_eq!(parts.concat(), value);
    }

    #[test]
    fn quote_escapes() {
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn zone_line_formats() {
        let one = zone_line(
            "s1._domainkey.example.com",
            3600,
            &["v=DKIM1; p=".to_string()],
        );
        assert_eq!(
            one,
            "s1._domainkey.example.com. 3600 IN TXT \"v=DKIM1; p=\""
        );
        let two = zone_line(
            "s1._domainkey.example.com.",
            300,
            &["abc".to_string(), "def".to_string()],
        );
        assert_eq!(
            two,
            "s1._domainkey.example.com. 300 IN TXT (\n        \"abc\"\n        \"def\"\n        )"
        );
    }

    #[test]
    fn parses_bare_values_across_lines() {
        let input = "v=DKIM1; k=rsa;\n  p=MIIB\n  IjAN\n";
        let parsed = parse_input(input).unwrap();
        assert!(!parsed.quoted);
        assert_eq!(parsed.value(), "v=DKIM1; k=rsa;p=MIIBIjAN");
    }

    #[test]
    fn parses_zone_file_lines() {
        let input = "s1._domainkey.example.com. 3600 IN TXT ( \"v=DKIM1; k=rsa; \" ; first part\n  \"p=AB\\\"C\\059D\" )\n";
        let parsed = parse_input(input).unwrap();
        assert!(parsed.quoted);
        assert_eq!(parsed.strings, vec!["v=DKIM1; k=rsa; ", "p=AB\"C;D"]);
        assert_eq!(parsed.value(), "v=DKIM1; k=rsa; p=AB\"C;D");
    }

    #[test]
    fn rejects_unterminated_strings() {
        assert!(parse_input("\"v=DKIM1; p=").is_err());
        assert!(parse_input("\"abc\\").is_err());
        assert!(parse_input("\"\\300\"").is_err());
    }

    #[test]
    fn length_findings_for_quoted_and_bare_input() {
        let long = "a".repeat(300);
        let quoted = parse_input(&format!("\"{long}\" \"x\"")).unwrap();
        let f = quoted.length_findings();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].code, "string-too-long");
        assert!(f[0].message.starts_with("string 1 is 300 bytes"));

        let bare = parse_input(&long).unwrap();
        assert_eq!(bare.length_findings()[0].code, "needs-splitting");

        let ok = parse_input("\"short\"").unwrap();
        assert!(ok.length_findings().is_empty());
    }
}
