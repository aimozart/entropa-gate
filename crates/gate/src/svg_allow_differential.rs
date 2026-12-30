//! A second reader for the svg allow-list: whatever [`super::check`] accepts must, under an independent XML tokenizer
//! (`xmlparser`), be well-formed and hold only the listed elements and attributes. The lists are written out again here on
//! purpose, so a change to the checker does not change what it is held to.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use xmlparser::{ElementEnd, Token, Tokenizer};

const ELEMENTS: &str = "svg g path rect circle ellipse line polyline polygon defs linearGradient radialGradient stop title desc text tspan use";
const ATTRIBUTES: &str = "version viewBox preserveAspectRatio width height x y x1 y1 x2 y2 cx cy r rx ry fx fy d points dx dy rotate textLength lengthAdjust fill fill-opacity fill-rule clip-rule stroke stroke-width stroke-linecap stroke-linejoin stroke-miterlimit stroke-dasharray stroke-dashoffset stroke-opacity opacity transform id class offset stop-color stop-opacity gradientUnits gradientTransform spreadMethod font-family font-size font-weight text-anchor dominant-baseline letter-spacing";

fn listed(list: &str, name: &str) -> bool {
    list.split(' ').any(|n| n == name)
}

/// The characters XML 1.0 allows in a document.
fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

/// What the second reader objects to, if anything.
pub(super) fn objection(doc: &str) -> Option<String> {
    let doc = doc.strip_prefix('\u{feff}').unwrap_or(doc);
    if !doc.chars().all(xml_char) {
        return Some("a character XML does not allow".into());
    }
    let mut open: Vec<String> = Vec::new();
    let mut pending: Option<String> = None;
    let mut roots = 0;
    // the attributes of the element being read; the tokenizer lets one be given twice
    let mut given: Vec<(String, String)> = Vec::new();
    for token in Tokenizer::from(doc) {
        let token = match token {
            Ok(t) => t,
            Err(e) => return Some(format!("not XML: {e}")),
        };
        match token {
            Token::Declaration { .. } | Token::Comment { .. } => {}
            Token::ElementStart { prefix, local, .. } => {
                if !prefix.is_empty() || !listed(ELEMENTS, local.as_str()) {
                    return Some(format!("element {}:{}", prefix.as_str(), local.as_str()));
                }
                if open.is_empty() {
                    roots += 1;
                    if local.as_str() != "svg" {
                        return Some("a root that is not svg".into());
                    }
                }
                pending = Some(local.as_str().to_string());
                given.clear();
            }
            Token::Attribute {
                prefix,
                local,
                value,
                ..
            } => {
                let (p, n, v) = (prefix.as_str(), local.as_str(), value.as_str());
                let name = (p.to_string(), n.to_string());
                if given.contains(&name) || (n == "href" && given.iter().any(|g| g.1 == "href")) {
                    return Some(format!("attribute twice: {p}:{n}"));
                }
                given.push(name);
                let ok = match (p, n) {
                    ("", "xmlns") => v == "http://www.w3.org/2000/svg",
                    ("xmlns", "xlink") => v == "http://www.w3.org/1999/xlink",
                    ("" | "xlink", "href") => v.starts_with('#'),
                    ("", n) => listed(ATTRIBUTES, n),
                    _ => false,
                };
                let squeezed = v.split_whitespace().collect::<String>().to_lowercase();
                if !ok
                    || v.contains(['&', '<', '\\'])
                    || squeezed.contains("javascript:")
                    || squeezed.contains("data:")
                    || squeezed.matches("url(").count() != squeezed.matches("url(#").count()
                {
                    return Some(format!("attribute {p}:{n}={v:?}"));
                }
            }
            Token::ElementEnd { end, .. } => match end {
                ElementEnd::Open => open.extend(pending.take()),
                ElementEnd::Empty => pending = None,
                ElementEnd::Close(prefix, local) => {
                    if !prefix.is_empty() || open.pop().as_deref() != Some(local.as_str()) {
                        return Some("tags that do not match".into());
                    }
                }
            },
            Token::Text { text } => {
                if text.as_str().contains('&') || text.as_str().contains("]]>") {
                    return Some("a reference or ]]> in text".into());
                }
                if open.is_empty() && !text.as_str().trim().is_empty() {
                    return Some("text outside the root".into());
                }
            }
            other => return Some(format!("a token that is not allowed: {other:?}")),
        }
    }
    (roots != 1 || !open.is_empty()).then(|| "not one whole svg element".into())
}

/// A small fixed-seed generator, so a failure repeats.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

const PIECES: &[&str] = &[
    "<svg>",
    "</svg>",
    "<svg/>",
    "<g>",
    "</g>",
    "</g >",
    "</ g>",
    "<rect/>",
    "<title>",
    "</title>",
    "<text>",
    "</text>",
    "<use href=\"#a\"/>",
    "<script>",
    "</script>",
    "<a>",
    "<Svg>",
    "<x:g/>",
    "<!--",
    "-->",
    "--",
    "-",
    "<!-->",
    "<![CDATA[",
    "]]>",
    "<!DOCTYPE svg>",
    "<?pi?>",
    "<?xml ",
    "?>",
    "<?xml version=\"1.0\"?>",
    "version=\"1.0\"",
    " encoding=\"UTF-8\"",
    " standalone=\"no\"",
    "<",
    ">",
    "/",
    "/>",
    "</",
    "\"",
    "'",
    "=",
    " ",
    "\n",
    "\t",
    "\r",
    "&",
    "&amp;",
    "&#60;",
    ";",
    "\\",
    "a",
    "é",
    "#",
    ":",
    "url(#a)",
    "url(",
    ")",
    "javascript:",
    "data:",
    " xmlns=\"http://www.w3.org/2000/svg\"",
    " id=\"a\"",
    " fill=\"red\"",
    " onload=\"x\"",
    " href=\"#a\"",
    " xlink:href=\"#a\"",
    " width=\"1\"",
    "\u{feff}",
    "\u{85}",
    "\u{a0}",
    "\u{2028}",
    "\u{fffe}",
    "\u{ffff}",
    "\u{1}",
    "\u{7f}",
];

const SEEDS: &[&str] = &[
    "<svg/>",
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 9 9\"><title>t</title><path d=\"M0 0z\"/></svg>\n",
    "<svg><!-- c --><defs><linearGradient id=\"g\"><stop offset=\"0\"/></linearGradient></defs><g fill=\"url(#g)\"><text x=\"1\">a<tspan>b</tspan></text><use href=\"#g\"/></g></svg>",
];

fn generated(r: &mut Rng) -> String {
    let mut doc: String = if r.below(4) == 0 {
        (0..1 + r.below(8)).map(|_| r.pick(PIECES)).collect()
    } else {
        r.pick(SEEDS).to_string()
    };
    for _ in 0..r.below(4) {
        let mut at = r.below(doc.len() + 1);
        while !doc.is_char_boundary(at) {
            at -= 1;
        }
        match r.below(4) {
            0 if at < doc.len() => {
                doc.remove(at);
            }
            1 if at < doc.len() => doc.truncate(at),
            _ => doc.insert_str(at, r.pick(PIECES)),
        }
    }
    doc
}

#[test]
fn a_second_xml_reader_agrees_with_everything_the_allow_list_accepts() {
    let hostile = [
        "<?xml bogus?><svg/>",
        "<?xml ?><svg/>",
        "<?xml version=1.0?><svg/>",
        "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><svg/>",
        "<svg><title>a ]]> b</title></svg>",
        "<svg><title>\u{ffff}</title></svg>",
        "<svg><g id=\"\u{fffe}\"/></svg>",
        "<svg><!--a---></svg>",
        "<svg><!--></svg>-->",
        "<svg><g></g\u{a0}></svg>",
        "<svg\u{a0}id=\"a\"/>",
        "<svg id=\"a\"\u{2028}class=\"b\"/>",
        "<svg/>\u{a0}",
        "<svg><g id=\"a\"class=\"b\"/></svg>",
    ];
    let mut r = Rng(18);
    let (mut accepted, mut disputed) = (0, std::collections::BTreeMap::new());
    let cases = hostile
        .iter()
        .map(|s| (*s).to_string())
        .chain((0..300_000).map(|_| generated(&mut r)));
    for doc in cases {
        if super::check(doc.as_bytes()).is_err() {
            continue;
        }
        accepted += 1;
        if let Some(why) = objection(&doc) {
            // one example of each kind is enough to read
            let kind: String = why.chars().take(24).collect();
            disputed.entry(kind).or_insert((why, doc));
        }
    }
    assert!(
        accepted > 1_000,
        "only {accepted} generated files were accepted"
    );
    assert!(disputed.is_empty(), "{disputed:#?}");
}

/// The seeds of the fuzz target `svg_logo` are accepted, so a seed that goes stale fails here.
#[test]
fn every_seed_of_the_fuzz_target_is_accepted() {
    let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/svg_logo");
    let mut n = 0;
    for e in std::fs::read_dir(seeds).unwrap() {
        let p = e.unwrap().path();
        assert_eq!(super::check(&std::fs::read(&p).unwrap()), Ok(()), "{p:?}");
        n += 1;
    }
    assert!(n >= 3, "only {n} seeds");
}
