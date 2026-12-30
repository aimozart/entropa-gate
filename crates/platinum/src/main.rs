//! `entropa-platinum` command line (see the library docs).
use entropa_platinum::{
    export_council, export_decisions, export_evidence, init, keys_add, keys_add_note, keys_check,
    log, log_council, log_evidence, no_lease, node_signer_for, owner_command, sweep_key_copies,
    verify_council_with, verify_evidence_with, verify_with_names, witness_urls_from_env, Ledger,
    Res,
};

/// The key-writing commands first sweep the node directory for leftover temporary key copies and print one line per name.
fn sweep(dir: &str) {
    for l in sweep_key_copies(Path::new(dir)) {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), format!("{l}\n").as_bytes());
    }
}

/// An export keeps what the witnesses say in the ledger's folder: with witnesses named it is a command that writes.
fn reads_only() -> Res<()> {
    if witness_urls_from_env()?.is_empty() {
        return Ok(());
    }
    no_lease()
}
use std::io::Read;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("names" | "word")) {
        let code = owner_command(&args, &mut std::io::stdout(), &mut std::io::stderr());
        std::process::exit(code);
    }
    let out: Res<String> = match (args.first().map(String::as_str), args.get(1)) {
        (Some("init"), Some(d)) => {
            sweep(d);
            init(Path::new(d)).map(|()| "initialised".to_string())
        }
        (Some("log"), Some(d)) => {
            let mut s = String::new();
            let _ = std::io::stdin()
                .take(2 * 1024 * 1024 + 4096)
                .read_to_string(&mut s);
            no_lease().and_then(|()| log(Path::new(d), &s)).map(|v| v.to_string())
        }
        (Some("log-evidence"), Some(d)) => {
            let mut s = String::new();
            let _ = std::io::stdin()
                .take(2 * 1024 * 1024 + 4096)
                .read_to_string(&mut s);
            no_lease().and_then(|()| log_evidence(Path::new(d), &s)).map(|v| v.to_string())
        }
        (Some("log-council"), Some(d)) => {
            let mut s = String::new();
            let _ = std::io::stdin()
                .take(2 * 1024 * 1024 + 4096)
                .read_to_string(&mut s);
            no_lease().and_then(|()| log_council(Path::new(d), &s)).map(|v| v.to_string())
        }
        (Some(c @ ("verify" | "verify-evidence" | "verify-council")), Some(d)) => {
            verify_cmd(c, Path::new(d), &args[2..])
        }
        (Some("export-council"), Some(d)) => reads_only().and_then(|()| export_council(Path::new(d))).map(|v| v.to_string()),
        (Some("export-evidence"), Some(d)) => reads_only().and_then(|()| export_evidence(Path::new(d))).map(|v| v.to_string()),
        (Some("export-decisions"), Some(d)) => reads_only().and_then(|()| export_decisions(Path::new(d))).map(|v| v.to_string()),
        (Some("pubkey"), Some(d)) => {
            let ledger = match args.get(2) {
                None => Some(Ledger::Decisions),
                Some(l) => Ledger::parse(l),
            };
            match ledger {
                Some(l) => node_signer_for(Path::new(d), l).map(|s| s.pubkey_hex()),
                None => Err("the ledger must be decisions, evidence or council".to_string()),
            }
        }
        (Some("keys-add"), Some(d)) => match args.get(2).and_then(|l| Ledger::parse(l)) {
            Some(l) => {
                sweep(d);
                keys_add(Path::new(d), l).map(|()| {
                    if let Some(note) = keys_add_note(Path::new(d), l) {
                        let _ = std::io::Write::write_all(
                            &mut std::io::stderr(),
                            format!("{note}\n").as_bytes(),
                        );
                    }
                    format!("created {}.key", l.name())
                })
            }
            None => Err("usage: keys-add DIR decisions|evidence|council".to_string()),
        },
        (Some("keys-check"), Some(d)) => keys_check(Path::new(d), args.iter().any(|a| a == "--allow-legacy")),
        (Some("serve"), Some(d)) => {
            entropa_platinum::serve::run(Path::new(d).to_path_buf()).map(|()| String::new())
        }
        _ => Err(
            "usage: entropa-platinum init|log|log-evidence|log-council|verify|verify-evidence|verify-council [--log-key FINGERPRINT]|export-evidence|export-council|export-decisions|pubkey [LEDGER]|keys-add DIR LEDGER|keys-check DIR [--allow-legacy]|serve DIR|names DIR ...|word DIR ..."
                .to_string(),
        ),
    };
    match out {
        Ok(s) => {
            // a closed pipe (for example `| head`) is not an error worth a panic
            let _ = std::io::Write::write_all(&mut std::io::stdout(), format!("{s}\n").as_bytes());
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

/// `verify`, `verify-evidence` or `verify-council DIR [--log-key FINGERPRINT]`: the OK line of the ledger, then the verdict line
/// on its log key: `Verified against log key FINGERPRINT` when the key is the pinned one, `Unpinned (no key given)` without a
/// pin. Another key, a malformed fingerprint or a stray word is refused before anything is verified.
fn verify_cmd(cmd: &str, dir: &Path, rest: &[String]) -> Res<String> {
    let pin = match rest {
        [] => None,
        [k, p] if k == "--log-key" => {
            if p.len() != 16 || !p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err("the pinned log key must be 16 lower-case hex digits".to_string());
            }
            Some(p.as_str())
        }
        _ => {
            return Err(format!(
                "usage: entropa-platinum {cmd} DIR [--log-key FINGERPRINT]"
            ))
        }
    };
    let ledger = match cmd {
        "verify" => Ledger::Decisions,
        "verify-evidence" => Ledger::Evidence,
        _ => Ledger::Council,
    };
    let pubkey = node_signer_for(dir, ledger)?.pubkey_hex();
    let fp = entropa_approvals::key_id(&pubkey);
    let verdict = match pin {
        None => "Unpinned (no key given)".to_string(),
        Some(p) if p == fp => format!("Verified against log key {fp}"),
        Some(_) => {
            return Err(format!(
                "refused: the ledger's log key {fp} is not the pinned key"
            ))
        }
    };
    let (ok, names) = match ledger {
        Ledger::Decisions => verify_with_names(dir, &pubkey)?,
        Ledger::Evidence => (verify_evidence_with(dir, &pubkey)?, None),
        Ledger::Council => (verify_council_with(dir, &pubkey)?, None),
    };
    let names = names.map_or(String::new(), |n| format!("\n{n}"));
    Ok(format!("{ok}\n{verdict}{names}"))
}
