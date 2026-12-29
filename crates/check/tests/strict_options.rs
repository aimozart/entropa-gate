//! An option the program does not know, one given twice (unless it may repeat), one without its value and a word that is no option are
//! usage errors (exit 2) for every command, and nothing is written. Synthetic files only.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Unix only: makes a key file, and key files are refused off Unix
#[cfg(unix)]
#[test]
fn every_command_refuses_an_option_it_does_not_know_a_repeated_one_and_a_stray_word() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let top = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&top);
    std::fs::create_dir_all(&top).unwrap();
    let sample = concat!(env!("CARGO_MANIFEST_DIR"), "/sample/");
    let (set, forecast, target) = (
        format!("{sample}sample-set.json"),
        format!("{sample}sample-forecast.json"),
        format!("{sample}guard-fixed.sh"),
    );
    let sha = entropa_check::sha256_hex(&std::fs::read(&set).unwrap());
    let key = top.join("seed");
    std::fs::write(&key, "07".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pubkey = entropa_core::Probe::from_signing_key_hex(&"07".repeat(32))
        .unwrap()
        .pubkey_hex();
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_entropa-check"))
            .args(args)
            .current_dir(&top)
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (o.status.code(), text(o.stdout), text(o.stderr))
    };
    let made = [
        "prereg",
        "make",
        "--stage",
        "T1",
        "--file",
        &set,
        "--forecast",
        &forecast,
        "--target",
        &target,
        "--key",
        "seed",
    ];
    let (code, _, err) = run(&[&made[..], &["--out", "first.json"]].concat());
    assert_eq!(code, Some(0), "{err}");
    // each command, and how many of its words are the command itself
    let good: [(usize, Vec<&str>); 4] = [
        (
            1,
            vec![
                "sealed",
                "--file",
                &set,
                "--sha",
                &sha,
                "--target",
                &target,
                "--forecast",
                &forecast,
                "--no-prereg",
                "--out",
                "OUT",
            ],
        ),
        (2, [&made[..], &["--out", "OUT"]].concat()),
        (
            2,
            vec![
                "prereg",
                "verify",
                "--prereg",
                "first.json",
                "--pubkey",
                &pubkey,
            ],
        ),
        (1, vec!["bounds", "--n", "10", "--k", "1"]),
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
    for (words, command) in &good {
        let name = command[..*words].join(" ");
        let (code, _, err, _) = with_out(command);
        assert_eq!(code, Some(0), "control {name}: {err}");
        let mut cases = vec![
            (
                "an unknown option".to_string(),
                [&command[..], &["--strict"]].concat(),
            ),
            (
                "an unknown option with a value".into(),
                [&command[..], &["--log-key", "aa"]].concat(),
            ),
            ("a stray word".into(), [&command[..], &["extra"]].concat()),
            (
                "a stray word first".into(),
                [&command[..*words], &["extra"], &command[*words..]].concat(),
            ),
            (
                "the last option without its value".into(),
                command[..command.len() - 1].to_vec(),
            ),
        ];
        for (i, a) in command.iter().enumerate().skip(*words) {
            if *a == "--no-prereg" {
                cases.push((format!("{a} twice"), [&command[..], &[a]].concat()));
            } else if a.starts_with("--") {
                cases.push((
                    format!("{a} twice, the same value"),
                    [&command[..], &command[i..=i + 1]].concat(),
                ));
                cases.push((
                    format!("{a} twice, another value"),
                    [&command[..], &[a, "other"]].concat(),
                ));
            }
        }
        for (what, args) in cases {
            let (code, said, err, written) = with_out(&args);
            if code != Some(2) || !said.is_empty() || !err.contains("usage") || written {
                wrong.push(format!("{name}, {what}: exit {code:?}, written: {written}"));
            }
        }
    }
    // what may repeat still may, and a value may look like an option
    let (code, _, err, _) = with_out(
        &[
            &good[1].1[..],
            &["--not-key-id", "aa", "--not-key-id", "bb"],
        ]
        .concat(),
    );
    assert_eq!(code, Some(0), "--not-key-id twice: {err}");
    let (code, _, err, _) = with_out(
        &[
            &good[0].1[..],
            &["--arg", "--sha", "--arg", "--strict", "--arg", "x"],
        ]
        .concat(),
    );
    assert_eq!(
        code,
        Some(0),
        "--arg with values that look like options: {err}"
    );
    // the same before the real options: the value of --arg is never read as an option of its own
    let (code, _, err, _) = with_out(&[&["sealed", "--arg", "--sha"], &good[0].1[1..]].concat());
    if code != Some(0) {
        wrong.push(format!(
            "--arg --sha before the real --sha: exit {code:?}, {err}"
        ));
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}
