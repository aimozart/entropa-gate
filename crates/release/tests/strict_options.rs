//! An option the program does not know, one given twice, one without its value and a word that is no option are usage errors (exit 2),
//! for every command; nothing is written or checked. The program runs as a real process.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Unix only: makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn every_command_refuses_an_option_it_does_not_know_a_repeated_one_and_a_stray_word() {
    use std::process::Command;
    let top = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&top);
    std::fs::create_dir_all(top.join("rel")).unwrap();
    std::fs::write(top.join("rel/tool"), "synthetic").unwrap();
    std::fs::write(
        top.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(top.join("sbom.json"), r#"{"bomFormat":"CycloneDX"}"#).unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_entropa-release"))
            .args(args)
            .current_dir(&top)
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (o.status.code(), text(o.stdout), text(o.stderr))
    };
    let (code, out, _) = run(&["keygen", "--out", "first.key"]);
    assert_eq!(code, Some(0));
    let pubkey = out
        .lines()
        .find_map(|l| l.strip_prefix("public key: "))
        .unwrap()
        .to_string();
    let good: [&[&str]; 4] = [
        &["keygen", "--out", "OUT"],
        &[
            "sbom",
            "--lock",
            "Cargo.lock",
            "--product",
            "p",
            "--version",
            "1",
            "--out",
            "OUT",
        ],
        &[
            "sign",
            "--dir",
            "rel",
            "--product",
            "p",
            "--version",
            "1",
            "--sbom",
            "sbom.json",
            "--key",
            "first.key",
            "--out",
            "OUT",
        ],
        &[
            "verify",
            "--dir",
            "rel",
            "--manifest",
            "signed.json",
            "--pubkey",
            &pubkey,
        ],
    ];
    let mut wrong = Vec::new();
    let mut n = 0;
    let mut with_out = |args: &[&str]| {
        n += 1;
        let out = format!("out-{n}");
        let args: Vec<&str> = args
            .iter()
            .map(|a| if *a == "OUT" { out.as_str() } else { a })
            .collect();
        let (code, said, err) = run(&args);
        (code, said, err, top.join(&out).exists())
    };
    for command in good {
        let (code, _, err, _) = with_out(
            &command
                .iter()
                .map(|a| {
                    if *a == "OUT" && command[0] == "sign" {
                        "signed.json"
                    } else {
                        a
                    }
                })
                .collect::<Vec<_>>(),
        );
        assert_eq!(code, Some(0), "control {}: {err}", command[0]);
        let mut cases = vec![
            ("an unknown option", [command, &["--strict"]].concat()),
            (
                "an unknown option with a value",
                [command, &["--log-key", "aa"]].concat(),
            ),
            ("a stray word", [command, &["extra"]].concat()),
            (
                "a stray word first",
                [&command[..1], &["extra"], &command[1..]].concat(),
            ),
            (
                "the last option without its value",
                command[..command.len() - 1].to_vec(),
            ),
        ];
        for pair in command[1..].chunks(2) {
            cases.push(("an option twice, the same value", [command, pair].concat()));
            cases.push((
                "an option twice, another value",
                [command, &[pair[0], "other"]].concat(),
            ));
        }
        for (what, args) in cases {
            let (code, said, err, written) = with_out(&args);
            if code != Some(2) || !said.is_empty() || !err.contains("usage") || written {
                wrong.push(format!(
                    "{}, {what}: exit {code:?}, written: {written}",
                    command[0]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}
