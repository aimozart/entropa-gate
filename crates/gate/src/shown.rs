//! What a node's approvals ledger holds for a request, for whoever is asked to approve it. It reads and writes nothing, and shows nothing of a
//! ledger that does not verify.
use crate::explorer::utc;
use crate::work::{approvals_seen, reject_code, role_str, Seen};
use crate::{GateError, Res};
use entropa_approvals::{
    check_request, ActionClass, AttestationPolicy, BlockReason, Body, Directory, Event,
    GateDecision, State,
};
use std::path::Path;

const NO_NODE: &str = "none named";
const NOT_SIGNED: &str = "note: label and lifetime are not covered by the approver's signature";

/// The last second of the year 9999.
const LAST_DATE: u64 = 253_402_300_799;
/// `ts` as date and time, when it is one.
pub fn date(ts: u64) -> String {
    if ts > LAST_DATE {
        "no date, the number is too large".into()
    } else {
        utc(ts)
    }
}

/// `secs` in words, to the second: `7 days`, `1 hour 1 minute 1 second`.
fn in_words(secs: u64) -> String {
    if secs == 0 {
        return "0 seconds".into();
    }
    let parts: Vec<String> = [
        (secs / 86_400, "day"),
        (secs % 86_400 / 3600, "hour"),
        (secs % 3600 / 60, "minute"),
        (secs % 60, "second"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, unit)| format!("{n} {unit}{}", if n == 1 { "" } else { "s" }))
    .collect();
    parts.join(" ")
}

fn role_of(d: &Directory, e: &Event) -> &'static str {
    d.actors
        .get(&e.actor)
        .map_or("role unknown", |a| role_str(a.role))
}

/// Where the request `e` stands at `now`, and whether anything can still come of it.
fn standing(state: &State, e: &Event, end: u64, now: u64) -> (String, bool) {
    let any = AttestationPolicy {
        accepted_for: ActionClass::ALL.to_vec(),
    };
    let answer = check_request(state, &e.request_id, now, &any);
    let reason = match answer {
        GateDecision::Allowed {
            approver, attested, ..
        } => {
            let how = if attested {
                ", for a person without a key"
            } else {
                ""
            };
            return (format!("approved by {approver}{how}, not used yet"), true);
        }
        GateDecision::Blocked(b) => b,
    };
    let (text, open) = match reason {
        BlockReason::Pending if now > end => ("over: nobody answered in time", false),
        BlockReason::Pending => ("waits for an answer", true),
        BlockReason::Denied => ("denied", false),
        BlockReason::Expired => ("over: approved, and not used in time", false),
        BlockReason::AlreadyUsed => ("used", false),
        BlockReason::OlderVersion => (
            "shut: events of version 3 have begun here, ask again as version 3",
            false,
        ),
        BlockReason::AttestationNotAccepted => (
            "approved for a person without a key, which does not open this class",
            false,
        ),
        BlockReason::ApproverRevoked => (
            "shut: approved, and a key the approval rests on is revoked, ask again",
            false,
        ),
        BlockReason::Unsettled => {
            let why = state
                .unsettled_by(&e.request_id)
                .map_or_else(String::new, |r| {
                    format!(
                        ": record {} does not count ({})",
                        r.index,
                        reject_code(r.reason)
                    )
                });
            return (format!("unsettled{why}"), false);
        }
        BlockReason::NoRequest | BlockReason::SubjectMismatch => {
            ("the request does not count", false)
        }
    };
    (text.into(), open)
}

/// The request `id`, every term of it on a line of its own.
pub fn request(dir: &Path, id: &str, now: u64) -> Res<String> {
    let Seen {
        events,
        directory,
        state,
        now,
    } = approvals_seen(dir, now)?;
    // an older program took an answer that came before its request, so the first event of an id need not be the request
    let asked = events
        .iter()
        .map(|s| &s.event)
        .find(|e| e.request_id == id && matches!(e.body, Body::Request { .. }));
    let Some((
        e,
        Body::Request {
            action_class,
            subject_hash,
            subject_ref,
            valid_for_secs,
            node,
        },
    )) = asked.map(|e| (e, &e.body))
    else {
        return Err(GateError::Invalid("no such request".into()));
    };
    // what the replay says of its record is said of the request
    let at = events.iter().position(|s| std::ptr::eq(&s.event, e));
    if let Some(r) = state.rejected.iter().find(|r| Some(r.index) == at) {
        return Err(GateError::Invalid(format!(
            "the request in record {} does not count ({}), so there are no terms to show",
            r.index,
            reject_code(r.reason)
        )));
    }
    let end = e.ts.saturating_add(*valid_for_secs);
    let role = role_of(&directory, e);
    let mut lines = vec![
        format!("request: {id}"),
        format!("version: {}", e.version),
        format!("asked by: {} ({role})", e.actor),
        format!("asked at: {} ({})", date(e.ts), e.ts),
        format!("node: {}", node.as_deref().unwrap_or(NO_NODE)),
        format!("class: {}", action_class.as_str()),
        format!("subject: {subject_hash}"),
        // validated when it was decoded: letters, digits and ._:/- only
        format!("label (the requester's own word): {subject_ref}"),
        format!(
            "usable for: {} ({valid_for_secs} seconds)",
            in_words(*valid_for_secs)
        ),
        format!("usable until: {} ({end})", date(end)),
        format!("state: {}", standing(&state, e, end, now).0),
    ];
    if e.version < 3 {
        lines.push(NOT_SIGNED.into());
    }
    Ok(lines.join("\n"))
}

/// Who asked, for which node and until when, of the request `e`: what the first line of [`crate::work::approval_terms`] gives as numbers, or not at
/// all. The label is not repeated here: it is the requester's own word.
pub fn in_plain_words(directory: &Directory, e: &Event, secs: u64, node: Option<&str>) -> String {
    let mut text = format!(
        "asked by {} ({}) for node {}, usable for {}, until {}",
        e.actor,
        role_of(directory, e),
        node.unwrap_or(NO_NODE),
        in_words(secs),
        date(e.ts.saturating_add(secs))
    );
    if e.version < 3 {
        text.push('\n');
        text.push_str(NOT_SIGNED);
    }
    text
}

/// The requests something can still come of, one line each.
pub fn open_requests(dir: &Path, now: u64) -> Res<String> {
    let Seen {
        events, state, now, ..
    } = approvals_seen(dir, now)?;
    let lines: Vec<String> = events
        .iter()
        .map(|s| &s.event)
        .filter_map(|e| {
            let Body::Request {
                action_class,
                valid_for_secs,
                ..
            } = &e.body
            else {
                return None;
            };
            let end = e.ts.saturating_add(*valid_for_secs);
            let (text, open) = standing(&state, e, end, now);
            open.then(|| {
                format!(
                    "{} class={} until={end} {text}",
                    e.request_id,
                    action_class.as_str()
                )
            })
        })
        .collect();
    Ok(if lines.is_empty() {
        "no open request".into()
    } else {
        lines.join("\n")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifetime_is_said_to_the_second_and_a_number_too_large_is_no_date() {
        for (secs, want) in [
            (0, "0 seconds"),
            (1, "1 second"),
            (60, "1 minute"),
            (3_661, "1 hour 1 minute 1 second"),
            (86_401, "1 day 1 second"),
            (604_800, "7 days"),
        ] {
            assert_eq!(in_words(secs), want);
        }
        assert_eq!(date(LAST_DATE), "9999-12-31 23:59:59 UTC");
        for ts in [LAST_DATE + 1, (1 << 53) - 1, u64::MAX] {
            assert_eq!(date(ts), "no date, the number is too large");
        }
    }
}
