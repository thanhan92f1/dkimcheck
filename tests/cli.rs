//! End-to-end tests of the command-line interface. None of them touch the
//! network: DNS-backed commands are covered through the library with a
//! fake resolver in `tests/library.rs`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rsa::pkcs8::EncodePublicKey;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_dkimcheck"))
}

fn run_with_stdin(args: &[&str], stdin: &str) -> Output {
    let mut child = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dkimcheck");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn rsa_record(bits: usize) -> String {
    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).unwrap();
    let der = key.to_public_key().to_public_key_der().unwrap();
    format!("v=DKIM1; k=rsa; p={}", STANDARD.encode(der.as_bytes()))
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "dkimcheck-cli-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn verify_record_accepts_a_generated_2048_bit_key() {
    let out = run_with_stdin(&["verify-record"], &rsa_record(2048));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("rsa, 2048 bits, spki, e=65537"), "{stdout}");
    assert!(stdout.contains("result  PASS"), "{stdout}");
}

#[test]
fn verify_record_flags_1024_bit_keys_only_in_strict_mode() {
    let record = rsa_record(1024);
    let out = run_with_stdin(&["verify-record", "-"], &record);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("rsa-weak"));
    let out = run_with_stdin(&["verify-record", "--strict"], &record);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn verify_record_json_output() {
    let out = run_with_stdin(&["verify-record", "--format", "json"], "v=DKIM1; k=rsa; p=");
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["key"]["revoked"], true);
    assert_eq!(json["key"]["findings"][0]["code"], "revoked");
}

#[test]
fn verify_record_reads_zone_files_and_fails_on_errors() {
    let dir = temp_dir("verify");
    let path = dir.join("record.zone");
    let p = "A".repeat(300);
    std::fs::write(
        &path,
        format!("s1._domainkey.example.com. IN TXT ( \"v=DKIM1; k=rsa; \"\n \"p={p}\" )\n"),
    )
    .unwrap();
    let out = bin()
        .args(["verify-record", path.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("string-too-long"), "{stdout}");
    assert!(stdout.contains("result  FAIL"), "{stdout}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_record_missing_file_is_a_usage_failure() {
    let out = bin()
        .args(["verify-record", "does-not-exist.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read"));
}

#[test]
fn keygen_writes_a_key_and_a_publishable_record() {
    let dir = temp_dir("keygen");
    let key_path = dir.join("s1.pem");
    let out = bin()
        .args([
            "keygen",
            "--type",
            "rsa2048",
            "--selector",
            "s1",
            "--domain",
            "example.com",
            "--format",
            "json",
            "--out",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["name"], "s1._domainkey.example.com");
    let strings: Vec<String> = json["strings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert!(strings.len() >= 2);
    assert!(strings.iter().all(|s| s.len() <= 255));
    assert_eq!(strings.concat(), json["record"].as_str().unwrap());
    assert!(json["zone"]
        .as_str()
        .unwrap()
        .starts_with("s1._domainkey.example.com. 3600 IN TXT ("));

    let pem = std::fs::read_to_string(&key_path).unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // The printed record must pass our own audit.
    let out = run_with_stdin(
        &["verify-record", "--strict"],
        json["zone"].as_str().unwrap(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // A second run must not overwrite the key without --force.
    let again = bin()
        .args([
            "keygen",
            "--type",
            "ed25519",
            "-s",
            "s1",
            "-d",
            "example.com",
            "-o",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), pem);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keygen_ed25519_text_output() {
    let dir = temp_dir("ed25519");
    let key_path = dir.join("ed.pem");
    let out = bin()
        .args([
            "keygen",
            "--type",
            "ed25519",
            "-s",
            "ed1",
            "-d",
            "example.org",
            "--testing",
            "-o",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("DNS name:  ed1._domainkey.example.org"));
    assert!(stdout.contains("v=DKIM1; k=ed25519; t=y; p="));
    assert!(stdout.contains("ed1._domainkey.example.org. 3600 IN TXT \"v=DKIM1;"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keygen_rejects_bad_names() {
    let out = bin()
        .args(["keygen", "-s", "bad selector", "-d", "example.com"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn discover_list_prints_builtin_and_extra_selectors() {
    let out = bin()
        .args(["discover", "example.com", "--list", "-a", "custom1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    for expected in [
        "google",
        "selector1",
        "selector2",
        "k1",
        "s1",
        "mxvault",
        "custom1",
    ] {
        assert!(lines.contains(&expected), "{expected} missing");
    }
}

#[test]
fn discover_list_from_file() {
    let dir = temp_dir("selectors");
    let path = dir.join("selectors.txt");
    std::fs::write(&path, "# mine\nalpha\nbeta # second\n").unwrap();
    let out = bin()
        .args([
            "discover",
            "example.com",
            "--list",
            "--selectors-file",
            path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "alpha\nbeta\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn check_requires_a_selector() {
    let out = bin().args(["check", "example.com"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
