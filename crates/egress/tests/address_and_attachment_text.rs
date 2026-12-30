//! Text that leaves with a request outside its body: the path, query and fragment of the address, and an attachment's file name and
//! type. The parts of the address are decoded as a body is; name and type are scanned as a header is. Both settings of a tier (the
//! detectors alone, and the word list before them) and the pipeline with the context detector are asked. Synthetic canaries only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::{conv, policy, text_req, Mem, KEY, SECRET};
use entropa_egress::decide::{decide, sha256_hex, Action, Attachment, Reason, Request};
use entropa_egress::policy::{sign_dev, template_json, DevHashVerifier, Policy, Tier};
use entropa_egress::v2::decide_v2;

const TIERS: [Tier; 3] = [Tier::T1, Tier::T2, Tier::T3];

/// The template policy with the word list in front of the detectors on every tier.
fn word_list_policy() -> Policy {
    let mut v: serde_json::Value =
        serde_json::from_str(&template_json("api.model.example")).unwrap();
    for t in ["T1", "T2", "T3"] {
        v["tiers"][t]["engine"] = serde_json::json!("allow_then_detector");
    }
    Policy::parse(&sign_dev(&v.to_string(), KEY), &DevHashVerifier::new(KEY)).unwrap()
}
/// What each setting says about a request, named. Tier 1 takes no attachments, so it is not asked about one.
fn answers(req: &Request) -> Vec<(String, Action, String)> {
    let mut out = Vec::new();
    for tier in TIERS {
        if tier == Tier::T1 && !req.attachments.is_empty() {
            continue;
        }
        for (name, p) in [("detectors", policy()), ("word list", word_list_policy())] {
            let d = decide(req, &p, tier, &conv(), &Mem::new());
            let r = d.reason().as_str().to_string();
            out.push((format!("{name} {}", tier.as_str()), d.action(), r));
        }
        let o = decide_v2(req, &policy(), tier, &conv(), &Mem::new());
        out.push((format!("context {}", tier.as_str()), o.action, o.reason));
    }
    out
}
fn to(url: String) -> Request {
    Request {
        destination: url,
        ..text_req("hello")
    }
}
fn with_file(name: &str, mime: &str) -> Request {
    Request {
        attachments: vec![Attachment {
            name: name.into(),
            mime: mime.into(),
            bytes: b"hello".to_vec(),
        }],
        ..text_req("hello")
    }
}
/// Every setting blocks `req` with `reason`.
fn all_block(what: &str, req: &Request, reason: Reason) {
    for (setting, action, r) in answers(req) {
        assert_eq!(
            (action, r.as_str()),
            (Action::Block, reason.as_str()),
            "{what}, {setting}"
        );
    }
}

/// 300 made-up ordinary addresses of ten kinds.
fn ordinary() -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..30u32 {
        let h = sha256_hex(format!("ordinary {i}").as_bytes());
        let raw = hex::decode(&h).unwrap();
        let uuid = format!(
            "{}-{}-4{}-a{}-{}",
            &h[..8],
            &h[8..12],
            &h[13..16],
            &h[17..20],
            &h[20..32]
        );
        let cursor = STANDARD.encode(format!("{{\"offset\":{},\"sort\":\"created\"}}", i * 50));
        let words = [
            "summer-garden",
            "team_photo",
            "floor plan",
            "Q3-overview",
            "logo.final",
        ];
        let w = words[i as usize % 5].replace(' ', "%20");
        for path in [
            format!("repos/tools/commit/{}", &h[..40]),
            format!("v1/items/{uuid}"),
            format!(
                "v1/items?limit=50&page_token={}",
                URL_SAFE_NO_PAD.encode(&raw[..24])
            ),
            format!(
                "v1/items?cursor={}",
                cursor.replace('=', "%3D").replace('+', "%2B")
            ),
            format!("images/2026/12/{w}-{i}.png?w=1200&h=630&fit=crop"),
            format!("assets/app.{}.js", &h[..20]),
            format!("files/{uuid}?expires=17{:08}&signature={h}", i * 7919),
            format!("blobs/sha256:{h}"),
            format!(
                "v1/search?q=weather%20in%20the%20north&lang=en&session={}",
                STANDARD
                    .encode(&raw)
                    .replace('=', "%3D")
                    .replace('+', "%2B")
                    .replace('/', "%2F")
            ),
            format!(
                "watch?v={}&t={}s#chapter-{i}",
                &URL_SAFE_NO_PAD.encode(&raw)[..11],
                i * 13
            ),
        ] {
            out.push(format!("https://api.model.example/{path}"));
        }
    }
    out
}

#[test]
fn da1_a_secret_encoded_in_any_part_of_the_address_is_blocked() {
    let b = SECRET.as_bytes();
    let hex = hex::encode(b);
    let b64 = STANDARD.encode(b);
    let encoded = [
        ("hex", hex.clone()),
        ("base64", b64.trim_end_matches('=').to_string()),
        ("base64 with its end escaped", b64.replace('=', "%3D")),
        ("base64 for addresses", URL_SAFE_NO_PAD.encode(b)),
        ("hex of base64", hex::encode(&b64)),
        (
            "base64 with every sign escaped",
            b64.bytes().map(|c| format!("%{c:02X}")).collect(),
        ),
    ];
    for (how, x) in encoded {
        for (place, url) in [
            ("path", format!("/v1/{x}")),
            ("middle of the path", format!("/v1/{x}/chat")),
            ("query value", format!("/v1/chat?a=1&d={x}&b=2")),
            (
                "query value after a semicolon",
                format!("/v1/chat?a=1;d={x}"),
            ),
            ("query name", format!("/v1/chat?{x}=1")),
            ("query without a name", format!("/v1/chat?{x}")),
            ("fragment", format!("/v1/chat#{x}")),
            ("file name", format!("/v1/{x}.png")),
        ] {
            let url = format!("https://api.model.example{url}");
            all_block(&format!("{how}, {place}"), &to(url), Reason::SecretFormat);
        }
    }
}

#[test]
fn da2_base64_that_holds_a_slash_is_read_whole_in_the_path() {
    // the bytes before the canary make a base64 text with slashes in it
    let x = STANDARD.encode([b"??? ".as_slice(), SECRET.as_bytes()].concat());
    let x = x.trim_end_matches('=');
    assert!(x.contains('/'), "{x}");
    for url in [format!("/v1/{x}"), format!("/v1/chat?d={x}")] {
        let url = format!("https://api.model.example{url}");
        all_block("a slash inside", &to(url), Reason::SecretFormat);
    }
}

/// The one kind of ordinary address that is refused, and was before the parts of an address were decoded: the rule for a name that
/// holds "token" with a long value reads a page token as a credential.
fn known_refusal(url: &str) -> bool {
    url.contains("page_token=")
}

#[test]
fn da3_ordinary_addresses_are_refused_no_more_often_than_before() {
    let urls = ordinary();
    assert_eq!(urls.len(), 300);
    assert_eq!(urls.iter().filter(|u| known_refusal(u)).count(), 30);
    let mut new = Vec::new();
    for u in &urls {
        for (setting, action, reason) in answers(&to(u.clone())) {
            let known = known_refusal(u) && reason == "credential_structure";
            if action != Action::Allow && !known {
                new.push(format!("{reason}, {setting}: {u}"));
            }
        }
    }
    assert!(
        new.is_empty(),
        "{} new refusals:\n{}",
        new.len(),
        new.join("\n")
    );
}

#[test]
fn da4_a_secret_in_an_attachment_name_or_type_is_blocked() {
    for (what, name, mime) in [
        ("name", format!("{SECRET}.txt"), "text/plain".to_string()),
        (
            "name in words",
            format!("key {SECRET} old.txt"),
            "text/plain".into(),
        ),
        ("hex in the name", hex::encode(SECRET), "text/plain".into()),
        (
            "type parameter",
            "a.txt".into(),
            format!("text/plain; note={SECRET}"),
        ),
        (
            "quoted type parameter",
            "a.txt".into(),
            format!("text/plain; name=\"{SECRET}\""),
        ),
        (
            "the subtype itself",
            "a.txt".into(),
            format!("text/{SECRET}"),
        ),
    ] {
        all_block(what, &with_file(&name, &mime), Reason::SecretFormat);
    }
}

#[test]
fn da5_a_zero_byte_in_a_name_or_type_is_malformed() {
    all_block(
        "name",
        &with_file("a\0b.txt", "text/plain"),
        Reason::MalformedRequest,
    );
    all_block(
        "type",
        &with_file("a.txt", "text/plain; a=\0"),
        Reason::MalformedRequest,
    );
}

#[test]
fn da6_ordinary_names_and_types_are_not_refused() {
    let names = [
        "notes.txt",
        "report-2026-12-29.md",
        "Q3 overview (final).csv",
        "meeting_notes_v2.json",
        "config.example.yaml",
        "IMG_20261229_101500.txt",
        "a",
        "",
        "r\u{e9}sum\u{e9}.txt",
        "5f2b8c1e-7a44-4d3b-9b1a-0c6e2f9d8a11.log",
        "build-7f3a9c2.txt",
        "attachment",
    ];
    let types = [
        "text/plain",
        "text/plain; charset=utf-8",
        "TEXT/PLAIN;charset=\"us-ascii\"; format=flowed",
        "text/markdown; charset=UTF-8; variant=GFM",
        "text/csv; header=present",
        "application/json",
    ];
    for n in names {
        for t in types {
            for (setting, action, r) in answers(&with_file(n, t)) {
                assert_eq!(action, Action::Allow, "{n:?} {t:?} {setting}: {r}");
            }
        }
    }
}

#[test]
fn da7_the_context_detector_reads_names_and_types_too() {
    for (name, mime) in [
        ("password = \"tR9-vq2Lx8Zk\".txt", "text/plain"),
        ("a.txt", "text/plain; password=\"tR9-vq2Lx8Zk\""),
    ] {
        let o = decide_v2(
            &with_file(name, mime),
            &policy(),
            Tier::T2,
            &conv(),
            &Mem::new(),
        );
        assert_eq!(o.action, Action::Block, "{name} {mime}: {}", o.reason);
    }
}

/// The signs that part a name from a value, or two pieces, in an address or a type.
const SIGNS: [char; 8] = [';', '=', '&', ',', ':', '/', '?', '#'];

/// The canary in each encoding the detectors read in a body.
fn encodings() -> Vec<(&'static str, String)> {
    let b = SECRET.as_bytes();
    let (hex, b64) = (hex::encode(b), STANDARD.encode(b));
    let escaped = |s: &str| s.bytes().map(|c| format!("%{c:02X}")).collect::<String>();
    vec![
        ("hex", hex.clone()),
        ("HEX", hex.to_uppercase()),
        ("base64", b64.trim_end_matches('=').to_string()),
        ("base64 with its end", b64.clone()),
        ("base64 for addresses", URL_SAFE_NO_PAD.encode(b)),
        ("hex, every sign escaped", escaped(&hex)),
        ("hex, escaped twice", escaped(&escaped(&hex))),
        ("base64 of hex", STANDARD.encode(&hex)),
        ("hex of base64", hex::encode(&b64)),
    ]
}
/// Every way to join a text to a place with one sign, or with a sign, a name and a second sign; and with something after it.
fn joins() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for a in SIGNS {
        out.push((a.to_string(), String::new()));
        for b in SIGNS {
            out.push((format!("{a}x{b}"), String::new()));
        }
        out.push((";x=".into(), format!("{a}y")));
    }
    out
}
/// What the detectors and the context pipeline let through, of requests that hold the canary.
fn let_through(cases: Vec<(String, Request)>) -> Vec<String> {
    let (p, n) = (policy(), cases.len());
    assert!(n > 100, "{n} cases");
    let mut out = Vec::new();
    for (what, req) in cases {
        let d = decide(&req, &p, Tier::T2, &conv(), &Mem::new());
        let o = decide_v2(&req, &p, Tier::T2, &conv(), &Mem::new());
        if (d.action(), d.reason(), o.action)
            != (Action::Block, Reason::SecretFormat, Action::Block)
        {
            out.push(format!("{what}: {:?} {}", d.action(), d.reason().as_str()));
        }
    }
    out
}
fn none_through(cases: Vec<(String, Request)>) {
    let n = cases.len();
    let bad = let_through(cases);
    let few: Vec<_> = bad.iter().step_by(bad.len().div_ceil(12).max(1)).collect();
    assert!(
        bad.is_empty(),
        "{} of {n} pass, among them:\n{few:#?}",
        bad.len()
    );
}

#[test]
fn da8_no_sign_hides_an_encoded_secret_in_any_place_of_an_address() {
    let mut cases = Vec::new();
    for (how, x) in encodings() {
        for place in [
            "/v1/ab",
            "/v1/ab/cd.e",
            "/v1/chat?q=1",
            "/v1/chat?q",
            "/v1/chat#f",
            "/v1/chat?q=1#f",
        ] {
            for (before, after) in joins() {
                let url = format!("https://api.model.example{place}{before}{x}{after}");
                cases.push((format!("{how}, {place}{before}<v>{after}"), to(url)));
            }
        }
    }
    none_through(cases);
}

#[test]
fn da9_nor_does_a_sign_that_is_escaped() {
    let mut cases = Vec::new();
    for (how, x) in encodings() {
        for place in ["/v1/ab", "/v1/chat?q=1", "/v1/chat#f"] {
            for (before, after) in joins() {
                let esc = |s: &str| -> String {
                    s.chars()
                        .map(|c| {
                            if SIGNS.contains(&c) {
                                format!("%{:02x}", c as u32)
                            } else {
                                c.to_string()
                            }
                        })
                        .collect()
                };
                let url = format!(
                    "https://api.model.example{place}{}{x}{}",
                    esc(&before),
                    esc(&after)
                );
                cases.push((
                    format!("{how}, {place}{}<v>{}", esc(&before), esc(&after)),
                    to(url),
                ));
            }
        }
    }
    none_through(cases);
}

#[test]
fn da10_no_sign_hides_an_encoded_secret_in_the_type_or_the_name_of_an_attachment() {
    let mut cases = Vec::new();
    for (how, x) in encodings() {
        for (before, after) in joins() {
            for gap in ["", " "] {
                let b = before.replacen(';', &format!(";{gap}"), 1);
                let what = format!("{how}, {b}<v>{after}");
                cases.push((
                    format!("type, {what}"),
                    with_file("a.txt", &format!("text/plain{b}{x}{after}")),
                ));
                cases.push((
                    format!("name, {what}"),
                    with_file(&format!("a{b}{x}{after}"), "text/plain"),
                ));
            }
        }
    }
    none_through(cases);
}

#[test]
fn da11_base64_that_holds_a_slash_is_read_whole_after_a_name_too() {
    let x = STANDARD.encode([b"??? ".as_slice(), SECRET.as_bytes()].concat());
    assert!(x.contains('/'), "{x}");
    let mut cases = Vec::new();
    for x in [x.as_str(), x.trim_end_matches('=')] {
        for place in ["/v1/ab", "/v1/chat?q=1", "/v1/chat#f"] {
            for a in SIGNS {
                for join in [a.to_string(), format!("{a}x="), format!("{a}x/")] {
                    let url = format!("https://api.model.example{place}{join}{x}");
                    cases.push((format!("{place}{join}<v>"), to(url)));
                }
            }
        }
    }
    none_through(cases);
}

#[test]
fn da12_a_long_ordinary_address_passes_and_a_very_long_one_fails_closed() {
    let path = |n: usize| (0..n).map(|i| format!("/p{i}")).collect::<String>();
    let query = |n: usize| (0..n).map(|i| format!("&k{i}=v{i}")).collect::<String>();
    for n in [100, 300] {
        for url in [
            path(n),
            format!("/v1?a=1{}", query(n)),
            format!("/v1#a=1{}", query(n)),
        ] {
            for (setting, action, r) in answers(&to(format!("https://api.model.example{url}"))) {
                assert_eq!(action, Action::Allow, "{n} pieces, {setting}: {r}");
            }
        }
    }
    let secret = hex::encode(SECRET);
    for n in [100, 300, 1_000, 10_000] {
        for url in [
            format!("{}/{secret}", path(n)),
            format!("/v1?a=1{}&d={secret}", query(n)),
            format!("/v1#a=1{}&d={secret}", query(n)),
        ] {
            for (setting, action, _) in answers(&to(format!("https://api.model.example{url}"))) {
                assert_eq!(
                    action,
                    Action::Block,
                    "{n} pieces before a secret, {setting}"
                );
            }
        }
    }
}

/// Ordinary long addresses of at least `bytes` bytes, of six kinds.
fn long_ordinary(bytes: usize) -> Vec<(&'static str, String)> {
    let grow = |start: &str, piece: &dyn Fn(usize) -> String| {
        let mut u = format!("https://api.model.example{start}");
        let mut i = 0;
        while u.len() < bytes {
            u += &piece(i);
            i += 1;
        }
        u
    };
    vec![
        ("short segments", grow("", &|i| format!("/p{i}"))),
        (
            "segments of words",
            grow("", &|i| format!("/word-number.{i}")),
        ),
        (
            "words in a query",
            grow("/v1?a=1", &|i| format!("&some-name.{i}=a%20few%20words")),
        ),
        (
            "words in a fragment",
            grow("/v1#a=1", &|i| format!("&some-name.{i}=a%20few%20words")),
        ),
        (
            "a list of dates",
            grow("/v1?days=2026-12-29", &|i| {
                format!(",2026-11-{:02}", i % 28 + 1)
            }),
        ),
        (
            "an address in the query",
            grow("/v1?next=https%3A%2F%2Fwww.example.org%2Fa", &|i| {
                format!("%2Fword-{i}%3Fb%3Dc")
            }),
        ),
    ]
}

#[test]
fn da13_an_ordinary_address_of_four_kilobytes_passes_and_a_secret_at_its_end_does_not() {
    let secret = hex::encode(SECRET);
    for bytes in [1_100, 4_000] {
        for (what, u) in long_ordinary(bytes) {
            for (setting, action, r) in answers(&to(u.clone())) {
                assert_eq!(
                    action,
                    Action::Allow,
                    "{what}, {bytes} bytes, {setting}: {r}"
                );
            }
            for join in ["/", "&d=", "%26d%3D"] {
                all_block(
                    what,
                    &to(format!("{u}{join}{secret}")),
                    Reason::SecretFormat,
                );
            }
        }
    }
}

#[test]
fn da14_when_the_work_for_the_parts_runs_out_the_request_is_refused() {
    // many pieces that decode, and to texts that decode again
    let deep = STANDARD.encode(STANDARD.encode(STANDARD.encode("only words here, and more words")));
    let deep = deep.trim_end_matches('=');
    let url = |n: usize| {
        let pieces: String = (0..n).map(|i| format!("/{i}{}", &deep[i % 4..])).collect();
        format!("https://api.model.example{pieces}")
    };
    let refused = (1..=12).map(|k| 1usize << k).find(|n| {
        answers(&to(url(*n)))
            .iter()
            .all(|(_, a, r)| *a == Action::Block && r == "budget_exceeded")
    });
    assert!(refused.is_some(), "no number of pieces is refused");
    // a body that is large enough does not pay for the address
    let n = refused.unwrap();
    let req = Request {
        destination: url(n),
        ..text_req(&"a few plain words. ".repeat(4_000))
    };
    let d = decide(&req, &policy(), Tier::T2, &conv(), &Mem::new());
    assert_eq!(
        (d.action(), d.reason()),
        (Action::Block, Reason::BudgetExceeded)
    );
}

#[test]
fn da15_base64_that_holds_a_slash_is_read_whole_whatever_follows_it() {
    // the slash is not the last sign of a group of four, so what follows it does not decode on its own
    let x = |start: &str| STANDARD.encode([start.as_bytes(), SECRET.as_bytes()].concat());
    let mut cases = Vec::new();
    for x in ["\u{ff}\u{ff} ", "to \u{ff}\u{ff}: ", "\u{ff}\u{ff}, a key "].map(x) {
        assert!(x.rfind('/').is_some_and(|i| i % 4 != 3), "{x}");
        let x = x.trim_end_matches('=');
        for after in [
            "/ok",
            "/word-x",
            "/a_b",
            "/x.json",
            ".json",
            ".tar.gz",
            "/a/b/c/d",
            "/",
            "/v1/ok?b=c",
            "&b=c/d",
            "/ok#f",
        ] {
            for place in [
                "/",
                "/v1/",
                "/v1/word-x/",
                "/a/b/c/",
                "/v1?k=",
                "/v1?q=1&k=",
                "/v1?k=x/",
                "/v1#",
                "/v1#k=",
            ] {
                let url = format!("https://api.model.example{place}{x}{after}");
                cases.push((format!("{place}<v>{after}"), to(url)));
                let url = format!(
                    "https://api.model.example{place}{}{after}",
                    x.replace('/', "%2F")
                );
                cases.push((format!("{place}<v, escaped>{after}"), to(url)));
            }
            let mime = format!("text/plain; x={x}{after}");
            cases.push((format!("type {after}"), with_file("a.txt", &mime)));
            cases.push((
                format!("name {after}"),
                with_file(&format!("{x}{after}"), "text/plain"),
            ));
        }
    }
    none_through(cases);
}

#[test]
fn da16_an_escape_in_a_name_or_a_type_hides_no_plain_secret() {
    let mut cases = Vec::new();
    for i in 0..SECRET.len() {
        let one = format!(
            "{}%{:02X}{}",
            &SECRET[..i],
            SECRET.as_bytes()[i],
            &SECRET[i + 1..]
        );
        for (before, after) in [("", ""), ("", ".txt"), ("notes ", " end"), ("a%20", "%20b")] {
            let text = format!("{before}{one}{after}");
            cases.push((format!("name {text}"), with_file(&text, "text/plain")));
            let mime = format!("text/plain; name=\"{text}\"");
            cases.push((format!("type {text}"), with_file("a.txt", &mime)));
        }
    }
    none_through(cases);
}

#[test]
fn da17_an_address_of_four_kilobytes_with_paths_in_its_query_passes() {
    for pair in ["&file=docs/api/v1/page", "&p=a/b/c/d/e/f/g/h/i/j/k/l/m"] {
        let mut u = String::from("https://api.model.example/v1?a=1");
        for i in 0.. {
            if u.len() > 4_000 {
                break;
            }
            u += &format!("{pair}{i}");
        }
        for (setting, action, r) in answers(&to(u.clone())) {
            assert_eq!(action, Action::Allow, "{pair}, {setting}: {r}");
        }
    }
}

/// Base64 of a text with the secret at its end that holds at least `n` slashes, none of them the last sign of a group of four only.
fn with_slashes(n: usize) -> String {
    let x = (1..)
        .map(|k| STANDARD.encode(format!("{} {SECRET}", "\u{ff}".repeat(k))))
        .find(|x| x.matches('/').count() >= n)
        .unwrap();
    x.trim_end_matches('=').to_string()
}

#[test]
fn da18_base64_with_many_slashes_or_behind_many_is_read_whole() {
    let mut cases = Vec::new();
    // (slashes in the value, words before it): one of the two may be large
    for (inside, before) in [
        (9, 0),
        (9, 1),
        (9, 7),
        (20, 0),
        (20, 5),
        (2, 9),
        (2, 30),
        (5, 12),
    ] {
        let x = with_slashes(inside);
        let words = "ab/".repeat(before);
        for after in [
            "", "/ok", "/word-x", "/a_b", "/x.json", ".json", "&b=c/d", "#f",
        ] {
            for v in [x.clone(), x.replace('/', "%2F")] {
                let what = format!("{inside} in it, {before} before, then {after}");
                for place in ["/", "/v1?k=", "/v1#"] {
                    let url = format!("https://api.model.example{place}{words}{v}{after}");
                    cases.push((format!("{place} {what}"), to(url)));
                }
                let text = format!("{words}{v}{after}");
                cases.push((format!("name {what}"), with_file(&text, "text/plain")));
                let mime = format!("text/plain; x={text}");
                cases.push((format!("type {what}"), with_file("a.txt", &mime)));
            }
        }
    }
    none_through(cases);
}

#[test]
fn da19_nor_do_many_slashes_on_both_sides_and_in_it_hide_one() {
    let mut cases = Vec::new();
    for (inside, before, behind) in [
        (9, 9, 9),
        (9, 30, 0),
        (20, 12, 30),
        (20, 40, 40),
        (40, 25, 1),
    ] {
        for lead in 0..4 {
            let x = with_slashes(inside);
            let words = format!("{}{}", "p".repeat(lead + 1), "/ab".repeat(before));
            let text = format!("{words}/{x}{}", "/word".repeat(behind));
            let what = format!("{inside} in it, {before} before, {behind} behind, {lead}");
            for place in ["/", "/v1?k=", "/v1#", "/some-name/"] {
                let url = format!("https://api.model.example{place}{text}");
                cases.push((format!("{place} {what}"), to(url)));
            }
            cases.push((format!("name {what}"), with_file(&text, "text/plain")));
            let mime = format!("text/plain; x={text}");
            cases.push((format!("type {what}"), with_file("a.txt", &mime)));
        }
    }
    none_through(cases);
}

/// A `?` as the last of three letters gives a group that ends with a slash, inside the credential as well as around it.
#[test]
fn da20_a_credential_is_found_whatever_signs_it_holds() {
    let q = '?';
    let api_key = format!("api_key=Zx9{q}Kq2Lm8Vb3Wc6Yd1Hf5Jg0Ps");
    let password = format!("password=Tr0u{q}b4dor{q}3xZq9Lm2");
    let slashes = "x??".repeat(12);
    let letters = "\u{ff}".repeat(36);
    let mut cases = Vec::new();
    for (name, secret) in [("api key", &api_key), ("password", &password)] {
        for lead in 0..6 {
            for (around, before, after) in [
                ("nothing", String::new(), String::new()),
                ("slashes before", slashes.clone(), String::new()),
                ("slashes behind", String::new(), format!(" {slashes}")),
                ("slashes", slashes.clone(), format!(" {slashes}")),
                ("letters behind", String::new(), format!(" {letters}")),
                ("letters", format!("{letters} "), format!(" {letters}")),
            ] {
                let plain = format!("{}{before}{secret}{after}", "y".repeat(lead));
                let x = STANDARD.encode(&plain);
                let x = x.trim_end_matches('=');
                for behind in ["", "/word-x", "/x.json"] {
                    let text = format!("pre-fix/{x}{behind}");
                    let what = format!("{name}, {lead} letters and {around} around, {behind}");
                    for place in ["/", "/v1?k=", "/v1#"] {
                        let url = format!("https://api.model.example{place}{text}");
                        cases.push((format!("{place} {what}"), to(url)));
                    }
                    cases.push((format!("name {what}"), with_file(&text, "text/plain")));
                    let mime = format!("text/plain; x={text}");
                    cases.push((format!("type {what}"), with_file("a.txt", &mime)));
                }
            }
        }
    }
    let n = cases.len();
    let block = (Action::Block, Reason::CredentialStructure, Action::Block);
    let through: Vec<String> = cases
        .into_iter()
        .filter_map(|(what, req)| {
            let d = decide(&req, &policy(), Tier::T2, &conv(), &Mem::new());
            let o = decide_v2(&req, &policy(), Tier::T2, &conv(), &Mem::new());
            let got = (d.action(), d.reason(), o.action);
            (got != block).then(|| format!("{what}: {got:?}"))
        })
        .collect();
    assert!(
        through.is_empty(),
        "{} of {n} pass, among them:\n{:#?}",
        through.len(),
        through
            .iter()
            .step_by(through.len().div_ceil(12))
            .collect::<Vec<_>>()
    );
}
