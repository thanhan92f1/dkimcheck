use clap::{Args, Parser, Subcommand, ValueEnum};
use dkimcheck::check::{self, DiscoverReport, SelectorReport, Status};
use dkimcheck::dns::SystemResolver;
use dkimcheck::keygen::{self, KeyAlgorithm};
use dkimcheck::record::KeyRecord;
use dkimcheck::{txt, Finding, Severity, VerifyReport};
use serde::Serialize;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Exit status when every check passed.
const EXIT_OK: u8 = 0;
/// Exit status when a check found problems.
const EXIT_PROBLEMS: u8 = 1;
/// Exit status for usage, I/O and DNS failures.
const EXIT_FAILURE: u8 = 2;

#[derive(Parser)]
#[command(
    name = "dkimcheck",
    version,
    about = "Audit DKIM key records in DNS, discover selectors and generate DKIM keys",
    after_help = "Exit status: 0 = no problems, 1 = problems found (warnings too with --strict), \
                  2 = usage, I/O or DNS failure."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Look up and audit the key record of one or more selectors.
    Check(CheckArgs),
    /// Probe a list of common selectors and report which exist.
    Discover(DiscoverArgs),
    /// Generate a DKIM key pair and print the DNS record to publish.
    Keygen(KeygenArgs),
    /// Audit a record read from a file or stdin, without DNS.
    VerifyRecord(VerifyArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Args)]
struct OutputArgs {
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Treat warnings as failures for the exit status.
    #[arg(long)]
    strict: bool,
}

#[derive(Args)]
struct DnsArgs {
    /// Query this nameserver instead of the system resolver (repeatable).
    #[arg(long = "nameserver", value_name = "IP")]
    nameservers: Vec<IpAddr>,
    /// Per-query timeout in seconds.
    #[arg(long, default_value_t = 5, value_name = "SECONDS")]
    timeout: u64,
}

#[derive(Args)]
struct CheckArgs {
    /// Domain that signs mail (the d= value).
    domain: String,
    /// Selector to check (repeatable).
    #[arg(short, long = "selector", required = true, value_name = "SELECTOR")]
    selectors: Vec<String>,
    #[command(flatten)]
    output: OutputArgs,
    #[command(flatten)]
    dns: DnsArgs,
}

#[derive(Args)]
struct DiscoverArgs {
    /// Domain to probe.
    domain: String,
    /// Read selectors from this file (one per line, # comments) instead of
    /// the built-in list.
    #[arg(long, value_name = "FILE")]
    selectors_file: Option<PathBuf>,
    /// Extra selector to try in addition to the list (repeatable).
    #[arg(short = 'a', long = "add-selector", value_name = "SELECTOR")]
    extra: Vec<String>,
    /// Print the built-in selector list and exit.
    #[arg(long)]
    list: bool,
    #[command(flatten)]
    output: OutputArgs,
    #[command(flatten)]
    dns: DnsArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyType {
    #[value(name = "rsa2048")]
    Rsa2048,
    #[value(name = "rsa3072")]
    Rsa3072,
    #[value(name = "ed25519")]
    Ed25519,
}

#[derive(Args)]
struct KeygenArgs {
    /// Key type.
    #[arg(long = "type", value_enum, default_value = "rsa2048")]
    key_type: KeyType,
    /// Selector the key will be published under.
    #[arg(short, long)]
    selector: String,
    /// Signing domain.
    #[arg(short, long)]
    domain: String,
    /// Where to write the private key [default: <selector>.<domain>.private.pem].
    #[arg(short, long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Replace the private key file if it exists.
    #[arg(long)]
    force: bool,
    /// Add t=y (testing mode) to the record.
    #[arg(long)]
    testing: bool,
    /// TTL used in the zone-file line.
    #[arg(long, default_value_t = 3600)]
    ttl: u32,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
}

#[derive(Args)]
struct VerifyArgs {
    /// File holding the record; "-" or nothing reads stdin. Accepts a bare
    /// value, quoted strings or a zone-file line.
    file: Option<PathBuf>,
    #[command(flatten)]
    output: OutputArgs,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Check(args) => run_check(args),
        Command::Discover(args) => run_discover(args),
        Command::Keygen(args) => run_keygen(args),
        Command::VerifyRecord(args) => run_verify(args),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("dkimcheck: {err}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn resolver(args: &DnsArgs) -> Result<SystemResolver, String> {
    SystemResolver::new(&args.nameservers, Duration::from_secs(args.timeout.max(1)))
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn exit_for(worst: Severity, strict: bool) -> u8 {
    match worst {
        Severity::Error => EXIT_PROBLEMS,
        Severity::Warning if strict => EXIT_PROBLEMS,
        _ => EXIT_OK,
    }
}

fn run_check(args: CheckArgs) -> Result<u8, String> {
    let resolver = resolver(&args.dns)?;
    let reports: Vec<SelectorReport> = args
        .selectors
        .iter()
        .map(|s| check::check_selector(&resolver, &args.domain, s))
        .collect();

    match args.output.format {
        Format::Json => {
            #[derive(Serialize)]
            struct Out<'a> {
                domain: &'a str,
                selectors: &'a [SelectorReport],
            }
            print_json(&Out {
                domain: &args.domain,
                selectors: &reports,
            })?;
        }
        Format::Text => {
            for (i, report) in reports.iter().enumerate() {
                if i > 0 {
                    println!();
                }
                print_selector(report);
            }
        }
    }

    if reports.iter().any(|r| r.status == Status::DnsError) {
        return Ok(EXIT_FAILURE);
    }
    let worst = reports
        .iter()
        .map(SelectorReport::worst)
        .max()
        .unwrap_or(Severity::Info);
    Ok(exit_for(worst, args.output.strict))
}

fn run_discover(args: DiscoverArgs) -> Result<u8, String> {
    let mut selectors: Vec<String> = match &args.selectors_file {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            check::parse_selector_list(&text)
        }
        None => check::DEFAULT_SELECTORS
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    selectors.extend(args.extra.iter().cloned());

    if args.list {
        for s in &selectors {
            println!("{s}");
        }
        return Ok(EXIT_OK);
    }
    if selectors.is_empty() {
        return Err("the selector list is empty".to_string());
    }

    let resolver = resolver(&args.dns)?;
    let report = check::discover(&resolver, &args.domain, &selectors);
    match args.output.format {
        Format::Json => print_json(&report)?,
        Format::Text => print_discover(&report),
    }
    if report.found.is_empty() {
        return Ok(if report.failed.is_empty() {
            EXIT_PROBLEMS
        } else {
            EXIT_FAILURE
        });
    }
    Ok(EXIT_OK)
}

fn run_keygen(args: KeygenArgs) -> Result<u8, String> {
    let name = check::selector_name(&args.selector, &args.domain)?;
    let algorithm = match args.key_type {
        KeyType::Rsa2048 => KeyAlgorithm::Rsa2048,
        KeyType::Rsa3072 => KeyAlgorithm::Rsa3072,
        KeyType::Ed25519 => KeyAlgorithm::Ed25519,
    };
    let path = args.out.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}.{}.private.pem",
            args.selector.trim(),
            args.domain.trim().trim_end_matches('.')
        ))
    });
    if path.exists() && !args.force {
        return Err(format!(
            "{} already exists; use --force to replace it or --out to pick another file",
            path.display()
        ));
    }

    let key = keygen::generate(algorithm)?;
    keygen::write_private_key(&path, &key.private_key_pem, args.force)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;

    let record = key.record(args.testing);
    let strings = txt::split_strings(&record, txt::MAX_STRING_LEN);
    let zone = txt::zone_line(&name, args.ttl, &strings);

    match args.format {
        Format::Json => {
            #[derive(Serialize)]
            struct Out<'a> {
                name: &'a str,
                key_type: String,
                private_key_file: String,
                record: &'a str,
                strings: &'a [String],
                zone: &'a str,
            }
            print_json(&Out {
                name: &name,
                key_type: algorithm.to_string(),
                private_key_file: path.display().to_string(),
                record: &record,
                strings: &strings,
                zone: &zone,
            })?;
        }
        Format::Text => {
            let mode = if cfg!(unix) { " (mode 0600)" } else { "" };
            println!(
                "Private key ({algorithm}) written to {}{mode}",
                path.display()
            );
            println!("Keep it secret and configure it in your signer (OpenDKIM, Rspamd, ...).");
            println!();
            println!("DNS name:  {name}");
            println!("Type:      TXT");
            println!();
            println!("Value for web DNS panels (one string):");
            println!("{record}");
            println!();
            let lengths: Vec<String> = strings.iter().map(|s| s.len().to_string()).collect();
            println!(
                "Zone file ({} string(s) of {} bytes):",
                strings.len(),
                lengths.join(" + ")
            );
            println!("{zone}");
        }
    }
    Ok(EXIT_OK)
}

fn run_verify(args: VerifyArgs) -> Result<u8, String> {
    let input = match &args.file {
        Some(path) if path.as_os_str() != "-" => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        _ => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read stdin: {e}"))?;
            text
        }
    };
    let report = dkimcheck::verify_record_text(&input)?;
    match args.output.format {
        Format::Json => print_json(&report)?,
        Format::Text => print_verify(&report),
    }
    Ok(exit_for(report.worst(), args.output.strict))
}

fn describe_key(key: &KeyRecord) -> String {
    if key.revoked {
        return "revoked (empty p=)".to_string();
    }
    let mut parts = vec![key.key_type.clone()];
    if let Some(bits) = key.key_bits {
        parts.push(format!("{bits} bits"));
    }
    if let Some(encoding) = key.key_encoding {
        parts.push(encoding.to_string());
    }
    if let Some(e) = key.rsa_exponent {
        parts.push(format!("e={e}"));
    }
    if !key.hash_algorithms.is_empty() {
        parts.push(format!("h={}", key.hash_algorithms.join(":")));
    }
    if !key.flags.is_empty() {
        parts.push(format!("t={}", key.flags.join(":")));
    }
    parts.join(", ")
}

fn print_findings(findings: &[Finding], indent: &str) {
    for f in findings {
        println!("{indent}{:<7} [{}] {}", f.severity, f.code, f.message);
    }
}

fn print_selector(report: &SelectorReport) {
    let name = if report.name.is_empty() {
        &report.selector
    } else {
        &report.name
    };
    println!("{name}: {}", report.status.label().to_uppercase());
    print_findings(&report.findings, "  ");
    for (i, record) in report.records.iter().enumerate() {
        if report.records.len() > 1 {
            println!("  record {}:", i + 1);
        }
        let lengths: Vec<String> = record.string_lengths.iter().map(usize::to_string).collect();
        println!("  key     {}", describe_key(&record.key));
        println!(
            "  strings {} ({} bytes)",
            lengths.len(),
            lengths.join(" + ")
        );
        print_findings(&record.key.findings, "  ");
    }
}

fn print_discover(report: &DiscoverReport) {
    println!(
        "{}: tried {} selector(s), found {}",
        report.domain,
        report.tried,
        report.found.len()
    );
    for found in &report.found {
        let summary = found
            .records
            .first()
            .map(|r| describe_key(&r.key))
            .unwrap_or_default();
        println!(
            "  {:<16} {:<8} {summary}",
            found.selector,
            found.status.label()
        );
    }
    for failed in &report.failed {
        let reason = failed
            .findings
            .first()
            .map(|f| f.message.as_str())
            .unwrap_or("lookup failed");
        println!("  {:<16} {:<8} {reason}", failed.selector, "failed");
    }
    if !report.found.is_empty() {
        println!();
        println!(
            "Run `dkimcheck check {} -s <selector>` for details.",
            report.domain
        );
    }
}

fn print_verify(report: &VerifyReport) {
    let lengths: Vec<String> = report.string_lengths.iter().map(usize::to_string).collect();
    println!("key     {}", describe_key(&report.key));
    println!("strings {} ({} bytes)", lengths.len(), lengths.join(" + "));
    print_findings(&report.findings, "");
    print_findings(&report.key.findings, "");
    let verdict = match report.worst() {
        Severity::Error => "FAIL",
        Severity::Warning => "PASS with warnings",
        Severity::Info => "PASS",
    };
    println!("result  {verdict}");
}
