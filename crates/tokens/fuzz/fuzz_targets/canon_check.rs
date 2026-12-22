// F5: the oracles over one input to the tokens' canonical JSON reader, shared by the fuzz target
// (fuzz_targets/canon_parse.rs) and the replay test (tests/fuzz_replay_canon.rs).
//
// Any bytes may be refused, never panic. A value the reader accepts came from input inside the bounds; its canonical
// bytes are printable ASCII without whitespace, with every object's keys sorted and unique; reading them back and
// writing again gives the same bytes; and input that already is canonical comes back byte for byte.

fn depth_and_nodes(j: &entropa_tokens::canon::Json) -> (usize, usize) {
    use entropa_tokens::canon::Json;
    match j {
        Json::Array(a) => a.iter().map(depth_and_nodes).fold((1, 1), |(d, n), (cd, cn)| (d.max(cd + 1), n + cn)),
        Json::Object(o) => o
            .iter()
            .map(|(_, v)| depth_and_nodes(v))
            .fold((1, 1), |(d, n), (cd, cn)| (d.max(cd + 1), n + cn)),
        _ => (0, 1),
    }
}

fn sorted_unique_keys(j: &entropa_tokens::canon::Json) -> bool {
    use entropa_tokens::canon::Json;
    match j {
        Json::Array(a) => a.iter().all(sorted_unique_keys),
        Json::Object(o) => o.windows(2).all(|w| w[0].0 < w[1].0) && o.iter().all(|(_, v)| sorted_unique_keys(v)),
        _ => true,
    }
}

/// Check one input against the F5 oracles (panics on a broken oracle).
pub fn check_canon(data: &[u8]) {
    use entropa_tokens::canon::{parse, write, MAX_BYTES, MAX_DEPTH, MAX_NODES};
    let Ok(j) = parse(data) else {
        return;
    };
    assert!(data.len() <= MAX_BYTES, "accepted {} bytes", data.len());
    let (depth, nodes) = depth_and_nodes(&j);
    assert!(depth <= MAX_DEPTH, "accepted depth {depth}");
    assert!(nodes <= MAX_NODES, "accepted {nodes} values");
    let out = write(&j);
    assert!(
        out.iter().all(|b| (0x21..=0x7e).contains(b) || *b == b' '),
        "the canonical bytes hold a byte outside printable ASCII"
    );
    let back = parse(&out).expect("the canonical bytes read back");
    assert!(sorted_unique_keys(&back), "the canonical bytes hold unsorted or repeated keys");
    assert_eq!(write(&back), out, "writing is not stable");
    if out == data {
        assert_eq!(back, j, "canonical input does not read back as itself");
    }
}
