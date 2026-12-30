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

/// Builds the explorer with `body` as the logo, through the command line: exit code, message, and whether output was made.
#[cfg(unix)]
fn with_logo(t: &std::path::Path, n: usize, body: &str) -> (i32, String, bool) {
    let logo = t.join(format!("l{n}.svg"));
    std::fs::write(&logo, body).unwrap();
    let cfg = t.join(format!("c{n}.toml"));
    std::fs::write(
        &cfg,
        format!("org_name = \"X\"\nlogo_file = '{}'\n", logo.display()),
    )
    .unwrap();
    let out = t.join(format!("s{n}"));
    let args: Vec<String> = [
        "explorer",
        "--dir",
        t.join("node").to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = entropa_gate::cli::run(&args, &mut std::io::empty(), &mut o, &mut e);
    (code, String::from_utf8_lossy(&e).into_owned(), out.exists())
}

// Unix only: loads the node key
#[cfg(unix)]
#[test]
fn ls2_an_svg_logo_holds_only_what_is_on_the_allow_list() {
    let t = tempfile::tempdir().unwrap();
    keys::init(&t.path().join("node")).unwrap();
    node::record(&t.path().join("node"), REQ).unwrap();
    let good = [
        PLAIN,
        r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 9 9">
  <!-- a comment -->
  <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff"/></linearGradient>
    <radialGradient id="h" href="#g" cx="1" cy="1" r="2"/><rect id="a" width="1" height="1"/></defs>
  <g transform="rotate(5)" class="c"><circle cx="1" cy="1" r="1" fill="url(#g)"/><ellipse rx="1" ry="2" stroke="url(#h)"/>
    <line x1="0" x2="1"/><polyline points="0,0 1,1"/><polygon points="0,0 1,1 1,0"/>
    <use href="#a"/><use xlink:href="#a" x="2"/>
    <text x="1" y="1" font-family="sans-serif">Café <tspan dx="1">© and co</tspan></text><desc>d</desc></g>
</svg>"##,
    ];
    let bad = [
        r#"<svg><iframe srcdoc="x"/></svg>"#,
        r#"<svg><a href="javascript:x()"><text>go</text></a></svg>"#,
        r#"<svg><a href="&#106;avascript:x()"/></svg>"#,
        r#"<svg><use href="&#x6A;avascript:x()"/></svg>"#,
        r#"<svg><use href="JaVaScRiPt:x()"/></svg>"#,
        r#"<svg><use href="https://example.test/a.svg#a"/></svg>"#,
        r#"<svg><use href="data:image/svg+xml,x#a"/></svg>"#,
        r##"<svg><use href="#a" xlink:href="b.svg#a"/></svg>"##,
        r##"<svg><g id="a"/><use href="#a" xlink:href="#a"/></svg>"##,
        r#"<svg><foreignObject><div/></foreignObject></svg>"#,
        r#"<svg><image href="x.png"/></svg>"#,
        r#"<svg><style>a{fill:url(x)}</style></svg>"#,
        r#"<svg><rect style="fill:url(https://example.test/x)"/></svg>"#,
        r#"<svg><rect fill="URL(https://example.test/x)"/></svg>"#,
        r#"<svg><rect fill="u\72l(https://example.test/x)"/></svg>"#,
        r#"<svg><rect fill="url(&quot;https://example.test/x&quot;)"/></svg>"#,
        r#"<svg><animate attributeName="href" to="javascript:x()"/></svg>"#,
        r#"<svg><set attributeName="onload" to="x()"/></svg>"#,
        r#"<svg><Script/></svg>"#,
        r#"<SVG/>"#,
        r#"<svg ONLOAD="x()"/>"#,
        r#"<svg xmlns="http://www.w3.org/1999/xhtml"/>"#,
        r#"<svg><g xmlns="http://www.w3.org/1999/xhtml"/></svg>"#,
        r#"<h:svg xmlns:h="http://www.w3.org/2000/svg"/>"#,
        r#"<?xml-stylesheet href="x.xsl"?><svg/>"#,
        r#"<!DOCTYPE svg><svg/>"#,
        r#"<svg><![CDATA[x]]></svg>"#,
        r#"<svg><title>&custom;</title></svg>"#,
        r#"<svg><title>a &amp; b</title></svg>"#,
        r#"<svg/><svg/>"#,
        r#"<svg><g></svg></g>"#,
        r#"<svg><g>"#,
        r#"<svg width=10/>"#,
        r#"<svg width="1" width="2"/>"#,
        r#"plain text"#,
        "<svg><rect fill=\"\njavascript:x()\"/></svg>",
        "<svg><use href=\"\njavascript:x()\"/></svg>",
        r#"<svg><rect fill="JAVASCRIPT:x()"/></svg>"#,
        r#"<svg><use href="JAVASCRIPT:x()"/></svg>"#,
    ];
    for (n, body) in good.iter().enumerate() {
        let (code, err, made) = with_logo(t.path(), n, body);
        assert!(code == 0 && made, "control {n} refused: {err}");
    }
    let accepted: Vec<&str> = bad
        .iter()
        .enumerate()
        .filter_map(|(n, body)| {
            let (code, err, made) = with_logo(t.path(), 100 + n, body);
            (code == 0 || made || !err.contains("svg")).then_some(*body)
        })
        .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

// Unix only: loads the node key; and Linux only: the kernel's symbol list says it is 0 bytes long and gives megabytes
#[cfg(unix)]
#[cfg(target_os = "linux")]
#[test]
fn ls3_a_logo_that_gives_more_than_its_size_says_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("node");
    keys::init(&d).unwrap();
    node::record(&d, REQ).unwrap();
    let source = "/proc/kallsyms";
    assert_eq!(std::fs::metadata(source).unwrap().len(), 0);
    assert!(std::fs::read(source).unwrap().len() > 200 * 1024);
    let logo = t.path().join("logo.png");
    std::os::unix::fs::symlink(source, &logo).unwrap();
    let cfg = Config::parse(&format!(
        "org_name = \"X\"\nlogo_file = '{}'\n",
        logo.display()
    ))
    .unwrap();
    let out = t.path().join("site");
    let made = generate(&d, &cfg, &out).is_ok();
    let copied = std::fs::metadata(out.join("logo.png")).map_or(0, |m| m.len());
    assert_eq!((made, copied), (false, 0), "(site made, bytes copied)");
}
