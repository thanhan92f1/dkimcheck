//! DKIM key pair generation.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::str::FromStr;
use zeroize::Zeroizing;

/// Supported key types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// RSA with a 2048-bit modulus (the usual choice).
    Rsa2048,
    /// RSA with a 3072-bit modulus.
    Rsa3072,
    /// Ed25519 (RFC 8463).
    Ed25519,
}

impl KeyAlgorithm {
    /// Value of the `k=` tag for this algorithm.
    pub fn key_type(self) -> &'static str {
        match self {
            KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 => "rsa",
            KeyAlgorithm::Ed25519 => "ed25519",
        }
    }
}

impl FromStr for KeyAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "rsa2048" | "rsa" => Ok(KeyAlgorithm::Rsa2048),
            "rsa3072" => Ok(KeyAlgorithm::Rsa3072),
            "ed25519" => Ok(KeyAlgorithm::Ed25519),
            other => Err(format!(
                "unknown key type \"{other}\" (use rsa2048, rsa3072 or ed25519)"
            )),
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyAlgorithm::Rsa2048 => "rsa2048",
            KeyAlgorithm::Rsa3072 => "rsa3072",
            KeyAlgorithm::Ed25519 => "ed25519",
        })
    }
}

/// A freshly generated key pair.
pub struct GeneratedKey {
    /// Algorithm used.
    pub algorithm: KeyAlgorithm,
    /// PKCS#8 PEM private key; wiped from memory on drop.
    pub private_key_pem: Zeroizing<String>,
    /// Public key bytes as published in `p=` (SPKI DER for RSA, raw 32
    /// bytes for Ed25519).
    pub public_key: Vec<u8>,
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("algorithm", &self.algorithm)
            .field("private_key_pem", &"<redacted>")
            .field("public_key", &STANDARD.encode(&self.public_key))
            .finish()
    }
}

impl GeneratedKey {
    /// The DKIM TXT record for this key, e.g. `v=DKIM1; k=rsa; p=MIIB...`.
    pub fn record(&self, testing: bool) -> String {
        dkim_record(self.algorithm.key_type(), &self.public_key, testing)
    }
}

/// Formats a key record from a key type and public key bytes.
pub fn dkim_record(key_type: &str, public_key: &[u8], testing: bool) -> String {
    let flags = if testing { "t=y; " } else { "" };
    format!(
        "v=DKIM1; k={key_type}; {flags}p={}",
        STANDARD.encode(public_key)
    )
}

/// Generates a new key pair using the operating system's random source.
pub fn generate(algorithm: KeyAlgorithm) -> Result<GeneratedKey, String> {
    let mut rng = rand::rngs::OsRng;
    match algorithm {
        KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 => {
            let bits = if algorithm == KeyAlgorithm::Rsa2048 {
                2048
            } else {
                3072
            };
            let key = rsa::RsaPrivateKey::new(&mut rng, bits)
                .map_err(|e| format!("RSA key generation failed: {e}"))?;
            let pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| format!("cannot encode the private key: {e}"))?;
            let public = key
                .to_public_key()
                .to_public_key_der()
                .map_err(|e| format!("cannot encode the public key: {e}"))?;
            Ok(GeneratedKey {
                algorithm,
                private_key_pem: Zeroizing::new(pem.as_str().to_owned()),
                public_key: public.as_bytes().to_vec(),
            })
        }
        KeyAlgorithm::Ed25519 => {
            let key = ed25519_dalek::SigningKey::generate(&mut rng);
            let pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| format!("cannot encode the private key: {e}"))?;
            Ok(GeneratedKey {
                algorithm,
                private_key_pem: Zeroizing::new(pem.as_str().to_owned()),
                public_key: key.verifying_key().to_bytes().to_vec(),
            })
        }
    }
}

/// Writes a private key so that only the owner can read it (mode 0600 on
/// Unix). Refuses to replace an existing file unless `overwrite` is set.
pub fn write_private_key(path: &Path, pem: &str, overwrite: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        // `mode` only applies to newly created files; tighten existing ones.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(pem.as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!(
            "dkimcheck-test-{tag}-{}-{nanos}.pem",
            std::process::id()
        ))
    }

    #[test]
    fn parses_algorithm_names() {
        assert_eq!("RSA2048".parse::<KeyAlgorithm>(), Ok(KeyAlgorithm::Rsa2048));
        assert_eq!("rsa3072".parse::<KeyAlgorithm>(), Ok(KeyAlgorithm::Rsa3072));
        assert_eq!("ed25519".parse::<KeyAlgorithm>(), Ok(KeyAlgorithm::Ed25519));
        assert!("dsa".parse::<KeyAlgorithm>().is_err());
        assert_eq!(KeyAlgorithm::Rsa3072.to_string(), "rsa3072");
    }

    #[test]
    fn rsa2048_key_produces_a_clean_record() {
        let key = generate(KeyAlgorithm::Rsa2048).unwrap();
        assert!(key
            .private_key_pem
            .starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let audited = record::analyze(&key.record(false));
        assert_eq!(audited.key_bits, Some(2048));
        assert_eq!(audited.key_encoding, Some("spki"));
        assert!(audited.findings.is_empty(), "{:?}", audited.findings);
    }

    #[test]
    fn ed25519_key_produces_a_valid_record() {
        let key = generate(KeyAlgorithm::Ed25519).unwrap();
        assert_eq!(key.public_key.len(), 32);
        let text = key.record(true);
        assert!(text.starts_with("v=DKIM1; k=ed25519; t=y; p="));
        let audited = record::analyze(&text);
        assert_eq!(audited.key_bits, Some(256));
        assert!(audited.testing);
        assert_ne!(audited.worst(), crate::finding::Severity::Error);
        assert!(!format!("{key:?}").contains("PRIVATE"));
    }

    #[test]
    fn writes_private_keys_without_clobbering() {
        let path = temp_path("write");
        write_private_key(&path, "first", false).unwrap();
        let err = write_private_key(&path, "second", false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        write_private_key(&path, "third", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "third");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_file(&path).unwrap();
    }
}
