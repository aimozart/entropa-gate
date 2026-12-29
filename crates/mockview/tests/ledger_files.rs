//! What stands where a file of the ledger goes: a named pipe is never waited for, and a link that leads nowhere is never read as an
//! empty file. The program runs as a real process. Synthetic data only.
#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

// Unix only: makes links and a named pipe
#[cfg(unix)]
#[test]
fn a_pipe_a_folder_or_a_broken_link_in_place_of_a_ledger_file_is_refused_and_not_waited_on() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let key = entropa_core::Probe::from_signing_key_hex(&"05".repeat(32)).unwrap();
    let pk = key.pubkey_hex();
    let top = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ledger-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&top);
    let request = format!(
        r#"{{"kind":"evidence.policy","label":"policy_verdict","decision":"allow","reason":"within_limits","control":"hitrust_01_access_control","total":1,"passed":1,"flagged":0,"detail":"synthetic","run_id":"{:064x}","ts":1800000000}}"#,
        1
    );
    let mut wrong = Vec::new();
    let files = [
        "MOCK-DATA.txt",
        "evidence-ledger/records.log",
        "evidence-ledger/checkpoints.log",
        "evidence-ledger/witnesses.log",
    ];
    for file in files {
        for what in ["nothing changed", "a pipe", "a folder", "a link to nothing"] {
            let dir = top.join(format!("{file}-{what}").replace(['/', ' '], "-"));
            std::fs::create_dir_all(&dir).unwrap();
            let event = entropa_nodecore::evidence_event(&request, &pk).unwrap();
            entropa_nodecore::append(&dir, "evidence-ledger", &key, &event).unwrap();
            std::fs::write(
                dir.join("MOCK-DATA.txt"),
                format!("{}\nsynthetic\n", entropa_mockview::LABEL),
            )
            .unwrap();
            let at = dir.join(file);
            if what != "nothing changed" && at.exists() {
                std::fs::remove_file(&at).unwrap();
            }
            match what {
                "a pipe" => {
                    let made = Command::new("mkfifo").arg(&at).status();
                    assert!(made.unwrap().success());
                }
                "a folder" => std::fs::create_dir(&at).unwrap(),
                "a link to nothing" => std::os::unix::fs::symlink("nowhere", &at).unwrap(),
                _ => {}
            }
            let mut child = Command::new(env!("CARGO_BIN_EXE_entropa-mockview"))
                .args([dir.as_os_str(), pk.as_ref(), dir.join("out").as_os_str()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            let code = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status.code();
                }
                if Instant::now() > end {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let want = Some(i32::from(what != "nothing changed"));
            if code != want {
                wrong.push(format!(
                    "{file}, {what}: {}",
                    code.map_or("still waiting after 5 s".into(), |c| format!("exit {c}"))
                ));
            }
            if code != Some(0) && dir.join("out").exists() {
                wrong.push(format!("{file}, {what}: something was written"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}
