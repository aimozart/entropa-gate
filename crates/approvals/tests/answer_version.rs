//! An event answers a request of its own version only: an approval, a denial or a use of another version is rejected, whichever is the older one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use common::*;
use entropa_approvals::*;

fn ask(f: &Fx, version: u8) -> Event {
    let (class, s, node) = (ActionClass::Merge, subject("s"), "ab".repeat(32));
    match version {
        1 => Event::request(&f.requester_id, NOW - 100, class, &s, "a", 3_600),
        2 => Event::request_for_node(&node, &f.requester_id, NOW - 100, class, &s, "a", 3_600),
        _ => Event::request_v3(&node, &f.requester_id, NOW - 100, class, &s, "a", 3_600),
    }
}

#[test]
fn av1_an_answer_of_another_version_than_its_request_is_rejected() {
    let f = fx();
    for of in [1, 2, 3] {
        for by in [1, 2, 3] {
            let ask = ask(&f, of);
            let id = &ask.request_id;
            let mut yes = Event::approve(&f.owner_id, NOW - 90, id, None, None);
            let mut no = Event::deny(&f.owner_id, NOW - 90, id, ReasonCode::Other, None, None);
            let mut used = Event::consume(&f.requester_id, NOW - 80, id);
            for (e, key) in [
                (&mut yes, &f.owner),
                (&mut no, &f.owner),
                (&mut used, &f.requester),
            ] {
                e.version = by;
                let own_yes = must(Event::approve_request(
                    &ask,
                    &f.owner_id,
                    NOW - 95,
                    None,
                    None,
                ));
                let mut log = vec![must(sign(&f.requester, &ask))];
                // a use needs an approval before it
                if matches!(e.body, Body::Consume) {
                    log.push(must(sign(&f.owner, &own_yes)));
                }
                log.push(must(sign(key, e)));
                let state = replay(&log_with(&log), &f.dir, NOW);
                let got: Vec<_> = state.rejected.iter().map(|r| (r.index, r.reason)).collect();
                let want = match (of, by) {
                    _ if of == by => vec![],
                    // the request itself has begun version 3
                    (3, _) => vec![(log.len() - 1, RejectReason::OlderVersion)],
                    _ => vec![(log.len() - 1, RejectReason::Malformed)],
                };
                assert_eq!(got, want, "a request of version {of}, answered by {e:?}");
            }
        }
    }
}
