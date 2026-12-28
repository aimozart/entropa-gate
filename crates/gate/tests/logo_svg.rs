//! An svg logo is copied into the explorer as it is, so one that carries a script or an event handler is refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_gate::config::Config;
use entropa_gate::explorer::generate;
use entropa_gate::{keys, node};

const REQ: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"synthetic question","output":"SELECT 1","run_id":"run-svg","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1,"ts":1700000000}"#;

const PLAIN: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" version="1.1">
  <title>Common Construction: on time</title>
  <path fill="#1a73e8" stroke-linejoin="round" d="M0 0h10v10H0z"/>
</svg>
"##;

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn ls1_an_svg_logo_with_script_or_an_event_handler_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("node");
    keys::init(&d).unwrap();
    node::record(&d, REQ).unwrap();
    let build = |n: usize, body: &[u8]| {
        let logo = t.path().join(format!("logo{n}.svg"));
        std::fs::write(&logo, body).unwrap();
        let cfg = Config::parse(&format!(
            "org_name = \"X\"\nlogo_file = '{}'\n",
            logo.display()
        ))
        .unwrap();
        let out = t.path().join(format!("site{n}"));
        (generate(&d, &cfg, &out).is_ok(), out)
    };
    let (ok, out) = build(0, PLAIN.as_bytes());
    assert!(ok, "control: a plain svg is accepted");
    assert_eq!(
        std::fs::read(out.join("logo.svg")).unwrap(),
        PLAIN.as_bytes()
    );

    let utf16: Vec<u8> = "\u{feff}<svg onload=\"x()\"/>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let bad: [&[u8]; 9] = [
        b"<svg><script>x()</script></svg>",
        b"<svg><SCRIPT href=\"a.js\"/></svg>",
        b"<s:svg xmlns:s=\"http://www.w3.org/2000/svg\"><s:script>x()</s:script></s:svg>",
        b"<svg onload=\"x()\"/>",
        b"<svg><rect\nOnClick = 'x()'/></svg>",
        b"<svg/onload=x()>",
        b"<svg><rect id=\"a\"onclick=\"x()\"/></svg>",
        b"<!DOCTYPE svg [<!ENTITY e \"&#60;script/>\">]><svg>&e;</svg>",
        &utf16,
    ];
    let accepted: Vec<String> = bad
        .iter()
        .enumerate()
        .filter_map(|(n, body)| {
            let (ok, out) = build(n + 1, body);
            (ok || out.exists()).then(|| String::from_utf8_lossy(body).into_owned())
        })
        .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}
