//! `mockview verify LEDGER_DIR PUBLIC_KEY_HEX` (the reader's check: needs no key file) and `mockview LEDGER_DIR PUBKEY_HEX OUT_DIR [PAGE_SIZE] [--with-ledger]`: verify a mock evidence ledger and write the static bundle (and `ledger.tar` with the flag). `mockview verify-bundle FILE [--log-key FINGERPRINT] [--witness-pins FILE]` checks an
//! exported bundle offline (0 verified, 1 refused, 2 usage).
use entropa_ledger::{
    verify_bundle, verify_bundle_pinned, verify_bundle_with_witnesses, LedgerError, WitnessPins,
};
use entropa_mockview::{generate, Config};
use std::io::Read;
use std::path::Path;

fn verify(args: &[String]) -> i32 {
    if args.len() != 4 {
        eprintln!("usage: mockview verify LEDGER_DIR PUBLIC_KEY_HEX");
        return 2;
    }
    if !Path::new(&args[2]).join("evidence-ledger").is_dir() {
        eprintln!(
            "refused: no ledger found in that directory (expected evidence-ledger/ inside it)"
        );
        return 1;
    }
    match entropa_nodecore::verify_ledger(
        Path::new(&args[2]),
        "evidence-ledger",
        entropa_ledger::Kind::is_evidence,
        &args[3],
    ) {
        Ok(t) => {
            // the key was given, so the verdict is pinned to it: name it by its fingerprint (the first 16 hex digits of
            // BLAKE3 over the key bytes, as every other verify command names a log key)
            let fp = hex::decode(&args[3])
                .map(|b| hex::encode(&blake3::hash(&b).as_bytes()[..8]))
                .unwrap_or_default();
            println!("{t}\nVerified against log key {fp}");
            0
        }
        Err(e) => {
            eprintln!("refused: {e}");
            1
        }
    }
}

const BUNDLE_USAGE: &str =
    "usage: mockview verify-bundle FILE [--log-key FINGERPRINT] [--witness-pins FILE]\n(--witness-pins needs --log-key)";
const MAX_PIN_FILE_BYTES: usize = 256 * 1024;

/// The text of a file of at most `max` bytes. Refusals are fixed sentences: nothing from the file or its name is echoed.
fn bounded_text(
    path: &str,
    max: usize,
    unreadable: &str,
    too_large: &str,
) -> Result<String, String> {
    let mut bytes = Vec::new();
    entropa_core::key_read::open_regular(std::path::Path::new(path))
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| unreadable.to_string())?;
    if bytes.len() > max {
        return Err(too_large.to_string());
    }
    String::from_utf8(bytes).map_err(|_| unreadable.to_string())
}

fn check_bundle(file: &str, log_key: Option<&str>, pins: Option<&str>) -> Result<String, String> {
    let fingerprint = |p: &str| {
        p.len() == 16
            && p.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if log_key.is_some_and(|p| !fingerprint(p)) {
        return Err("the log key is not a 16-character fingerprint".into());
    }
    let bundle = bounded_text(
        file,
        entropa_ledger::MAX_BUNDLE_BYTES,
        "the bundle file cannot be read",
        "the bundle is larger than 5 MiB",
    )?;
    let pins = pins
        .map(|p| {
            let text = bounded_text(
                p,
                MAX_PIN_FILE_BYTES,
                "the pin file cannot be read",
                "the pin file is larger than 256 KiB",
            )?;
            WitnessPins::from_json(&text).map_err(|_| "not a valid witness pin file".to_string())
        })
        .transpose()?;
    let refused = |e: LedgerError| match e {
        LedgerError::Invalid(_) => "not a valid bundle".to_string(),
        LedgerError::Verify(_) => "the bundle does not verify".to_string(),
        _ => "the bundle could not be checked".to_string(),
    };
    let (report, witnessed) = match (log_key, &pins) {
        (Some(key), Some(w)) => {
            let p = verify_bundle_with_witnesses(&bundle, key, w).map_err(refused)?;
            let mut lines = format!(
                "Statements from your pinned witnesses: {}, others listed: {}",
                p.witnesses_pinned, p.witnesses_unknown
            );
            for silent in &p.pinned_without_statement {
                lines.push_str(&format!("\nPinned witness without a statement: {silent}"));
            }
            (p.report, Some(lines))
        }
        (Some(key), None) => (verify_bundle_pinned(&bundle, key).map_err(refused)?, None),
        (None, _) => (verify_bundle(&bundle).map_err(refused)?, None),
    };
    let witnessed = witnessed.unwrap_or_else(|| {
        format!(
            "Witness statements claimed by the bundle (not checked against your keys): {}",
            report.witnesses
        )
    });
    let pinned = if log_key.is_some() {
        "pinned"
    } else {
        "not pinned: compare it with the key you expect"
    };
    Ok(format!(
        "OK records={} checkpoints={} receipts={} consistency={} signatures={}\nLog key {} ({pinned})\n{witnessed}",
        report.records,
        report.checkpoints,
        report.receipts,
        report.consistency,
        report.signatures,
        report.log_fingerprint
    ))
}

fn verify_bundle_cmd(args: &[String]) -> i32 {
    let (mut log_key, mut pins) = (None, None);
    let mut rest = args.iter().skip(3);
    let mut usage = args.len() < 3;
    while let Some(flag) = rest.next() {
        let slot = match flag.as_str() {
            "--log-key" => &mut log_key,
            "--witness-pins" => &mut pins,
            _ => {
                usage = true;
                break;
            }
        };
        match rest.next() {
            Some(v) if slot.is_none() => *slot = Some(v.as_str()),
            _ => {
                usage = true;
                break;
            }
        }
    }
    if usage || (pins.is_some() && log_key.is_none()) {
        eprintln!("{BUNDLE_USAGE}");
        return 2;
    }
    match check_bundle(&args[2], log_key, pins) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(why) => {
            eprintln!("refused: {why}");
            1
        }
    }
}

fn main() {
    let mut a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("verify-bundle") {
        std::process::exit(verify_bundle_cmd(&a));
    }
    if a.get(1).map(String::as_str) == Some("verify") {
        std::process::exit(verify(&a));
    }
    let with_ledger = a.iter().skip(1).any(|x| x == "--with-ledger");
    a.retain(|x| x != "--with-ledger");
    if a.len() < 4 || a.len() > 5 {
        eprintln!("usage: mockview LEDGER_DIR PUBKEY_HEX OUT_DIR [PAGE_SIZE] [--with-ledger]");
        std::process::exit(2);
    }
    let mut cfg = Config {
        include_ledger: with_ledger,
        ..Config::default()
    };
    if let Some(n) = a.get(4) {
        match n.parse::<usize>() {
            Ok(n) if n > 0 => cfg.page_size = n,
            _ => {
                eprintln!("refused: PAGE_SIZE must be a whole number from 1 up");
                std::process::exit(2);
            }
        }
    }
    match generate(Path::new(&a[1]), &a[2], Path::new(&a[3]), &cfg) {
        Ok(r) => println!(
            "OK records={} pages={} bytes={} key_id={}",
            r.records, r.pages, r.bytes, r.key_id
        ),
        Err(e) => {
            eprintln!("refused: {e}");
            std::process::exit(1);
        }
    }
}
