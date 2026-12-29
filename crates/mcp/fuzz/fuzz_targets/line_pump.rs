#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const MAX: usize = 64;

/// The lines of `b`: what stands before each line feed, and a last line that has none unless it is empty.
fn lines(b: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = b.split(|c| *c == b'\n').collect();
    if v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}
/// The id of a stand-in for `method`, when `line` is exactly one: nothing before, between or after its three members. The id is taken
/// as it is written, never printed again: a decimal number read and printed a second time can come out as another one.
fn stand_in(line: &[u8], method: &str) -> Option<Value> {
    let id = line
        .strip_prefix(b"{\"jsonrpc\":\"2.0\",\"id\":")?
        .strip_suffix(format!(",\"method\":\"{method}\"}}").as_bytes())?;
    let bare = |b: Option<&u8>| b.is_some_and(|b| !b.is_ascii_whitespace());
    (bare(id.first()) && bare(id.last())).then_some(())?;
    serde_json::from_slice(id).ok()
}
/// An id the pump makes itself: `entropa-<process>-<digits>-<number>`.
fn own(id: &Value) -> bool {
    let Some(rest) = id.as_str().and_then(|s| s.strip_prefix("entropa-")) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 3
        && parts[0] == std::process::id().to_string()
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
}

// The bounded line pump writes one line for each line it reads, blank ones too, in order. A line over the limit becomes exactly the
// stand-in for a line that is too large, under an id of the pump's own. A line within it goes on byte for byte, or, when it sets out
// to be an object and is not JSON, becomes exactly the stand-in for an unreadable request, under the line's own id if that can be
// read. The pump never uses an id of its own twice.
fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut out = Vec::new();
    rt.block_on(entropa_mcp::pump_bounded(data, &mut out, MAX))
        .unwrap();
    assert!(
        out.is_empty() || out.ends_with(b"\n"),
        "a line without its end"
    );
    let (read, written) = (lines(data), lines(&out));
    assert_eq!(read.len(), written.len(), "a line was lost or added");
    let mut used = std::collections::HashSet::new();
    for (from, to) in read.into_iter().zip(written) {
        let id = if from.len() > MAX {
            let id = stand_in(to, "entropa/request_too_large")
                .expect("a long line has another stand-in");
            assert!(own(&id), "a long line's stand-in has the id {id}");
            id
        } else if from == to {
            continue;
        } else {
            let object = from.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{');
            assert!(
                object && serde_json::from_slice::<Value>(from).is_err(),
                "a readable line was changed"
            );
            let id = stand_in(to, "entropa/unreadable_request")
                .expect("a line was changed to something else");
            if !own(&id) {
                assert!(
                    id.is_string() || id.is_number(),
                    "a stand-in has the id {id}"
                );
                continue;
            }
            id
        };
        assert!(used.insert(id.clone()), "the id {id} was used twice");
    }
});
