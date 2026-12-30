// F2: the oracles over one event payload, shared by the fuzz target (fuzz_targets/event_decode.rs) and the replay test
// (tests/fuzz_replay_event.rs), so every seed and every crash found later is also a normal test.
//
// Any text may be refused, never panic. A payload the strict reader accepts must be the writer's own bytes for that
// event (so one event has one payload), must read back unchanged after writing, and must never verify under an
// unrelated key.

/// Check one payload against the F2 oracles (panics on a broken oracle).
pub fn check_event(text: &str) {
    let any = entropa_ledger::decode_any(text);
    let Ok(ev) = entropa_ledger::decode_event(text) else {
        // what version 1 refuses is version 2 or nothing
        if let Ok(any) = any {
            let entropa_ledger::AnyEvent::V2(ev) = any else {
                panic!("read as version 1, which refuses it");
            };
            assert_eq!(ev.text(), text, "an accepted payload is not the one text of its event");
            assert!(entropa_ledger::verify_any(text, &"ab".repeat(1952)).is_err(), "verified under an unrelated key");
        }
        return;
    };
    assert!(any.is_ok_and(|a| a == entropa_ledger::AnyEvent::V1(Box::new(ev.clone()))), "not read as version 1");
    let enc = entropa_ledger::encode_event(&ev).expect("an accepted event encodes");
    assert_eq!(enc, text, "an accepted payload is not the writer's bytes for its event");
    assert_eq!(entropa_ledger::decode_event(&enc).expect("the writer's bytes read back"), ev);
    assert!(entropa_ledger::verify_event(text, &"ab".repeat(1952)).is_err(), "verified under an unrelated key");
}
