//! What an svg logo may hold. The file is read by a small strict parser and everything not listed here is refused: it is
//! an allow-list, not a sanitiser, and nothing in the file is rewritten.

const ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "defs",
    "linearGradient",
    "radialGradient",
    "stop",
    "title",
    "desc",
    "text",
    "tspan",
    "use",
];

/// Attributes whose value is free text within the rules of [`value_ok`].
const ATTRIBUTES: &[&str] = &[
    "version",
    "viewBox",
    "preserveAspectRatio",
    "width",
    "height",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "fx",
    "fy",
    "d",
    "points",
    "dx",
    "dy",
    "rotate",
    "textLength",
    "lengthAdjust",
    "fill",
    "fill-opacity",
    "fill-rule",
    "clip-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-opacity",
    "opacity",
    "transform",
    "id",
    "class",
    "offset",
    "stop-color",
    "stop-opacity",
    "gradientUnits",
    "gradientTransform",
    "spreadMethod",
    "font-family",
    "font-size",
    "font-weight",
    "text-anchor",
    "dominant-baseline",
    "letter-spacing",
];

const SVG_NS: &str = "http://www.w3.org/2000/svg";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const MAX_DEPTH: usize = 64;

/// `Err` names the first thing that is not allowed; the text never repeats the file.
pub(crate) fn check(bytes: &[u8]) -> Result<(), &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "text that is not UTF-8")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err("a control character");
    }
    let mut rest = declaration(text)?;
    let mut open: Vec<&str> = Vec::new();
    let mut rooted = false;
    loop {
        let at = rest.find('<').unwrap_or(rest.len());
        let (before, from) = rest.split_at(at);
        if before.contains('&') {
            return Err("an entity or character reference");
        }
        if open.is_empty() && !before.trim().is_empty() {
            return Err("text outside the svg element");
        }
        if from.is_empty() {
            break;
        }
        if let Some(comment) = from.strip_prefix("<!--") {
            let end = comment.find("--").ok_or("a comment that is not closed")?;
            rest = comment[end..]
                .strip_prefix("-->")
                .ok_or("two dashes inside a comment")?;
        } else if from.starts_with("<!") || from.starts_with("<?") {
            return Err("a DOCTYPE, CDATA section or processing instruction");
        } else if let Some(closing) = from.strip_prefix("</") {
            let end = closing.find('>').ok_or("a tag that is not closed")?;
            if open.pop() != Some(closing[..end].trim_end()) {
                return Err("tags that do not match");
            }
            rest = &closing[end + 1..];
        } else {
            let (name, self_closed, after) = start_tag(&from[1..])?;
            if open.is_empty() {
                if rooted || name != "svg" {
                    return Err("a file that is not one svg element");
                }
                rooted = true;
            }
            if !self_closed {
                if open.len() >= MAX_DEPTH {
                    return Err("elements nested too deeply");
                }
                open.push(name);
            }
            rest = after;
        }
    }
    if rooted && open.is_empty() {
        Ok(())
    } else {
        Err("a file that is not one whole svg element")
    }
}

/// The optional XML declaration, only at the very start and only for UTF-8.
fn declaration(text: &str) -> Result<&str, &'static str> {
    let Some(d) = text.strip_prefix("<?xml ") else {
        return Ok(text);
    };
    let end = d.find("?>").ok_or("a declaration that is not closed")?;
    let inner = d[..end].to_ascii_lowercase();
    if inner.contains('<') || (inner.contains("encoding") && !inner.contains("utf-8")) {
        return Err("a declaration for another encoding");
    }
    Ok(&d[end + 2..])
}

fn name_end(s: &str) -> usize {
    s.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '_')))
        .unwrap_or(s.len())
}

/// A start tag after its `<`: the element name, whether it closed itself, and what follows.
fn start_tag(s: &str) -> Result<(&str, bool, &str), &'static str> {
    let (name, mut rest) = s.split_at(name_end(s));
    if !ELEMENTS.contains(&name) {
        return Err("an element that is not on the list");
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut linked = false;
    loop {
        let trimmed = rest.trim_start();
        if let Some(after) = trimmed.strip_prefix("/>") {
            return Ok((name, true, after));
        }
        if let Some(after) = trimmed.strip_prefix('>') {
            return Ok((name, false, after));
        }
        if trimmed.len() == rest.len() {
            return Err("a tag that is not well formed");
        }
        let (attr, after) = trimmed.split_at(name_end(trimmed));
        let after = after
            .trim_start()
            .strip_prefix('=')
            .ok_or("an attribute without a value")?;
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''));
        let quote = quote.ok_or("an attribute value without quotes")?;
        let end = after[1..]
            .find(quote)
            .ok_or("an attribute value that is not closed")?;
        let value = &after[1..=end];
        if attr.is_empty() || seen.contains(&attr) {
            return Err("an attribute given twice or without a name");
        }
        seen.push(attr);
        match attr {
            "xmlns" if name == "svg" && value == SVG_NS => {}
            "xmlns:xlink" if name == "svg" && value == XLINK_NS => {}
            "href" | "xlink:href"
                if matches!(name, "use" | "linearGradient" | "radialGradient") =>
            {
                if linked || !value.strip_prefix('#').is_some_and(is_id) {
                    return Err("a link that does not point inside the file");
                }
                linked = true;
            }
            a if ATTRIBUTES.contains(&a) && value_ok(value) => {}
            _ => return Err("an attribute or attribute value that is not on the list"),
        }
        rest = &after[end + 2..];
    }
}

fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// No references, markup or CSS escapes; no script or data address; `url(` only as `url(#id)`.
fn value_ok(v: &str) -> bool {
    if v.contains(['&', '<', '\\']) {
        return false;
    }
    let plain: String = v
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if plain.contains("javascript:") || plain.contains("data:") {
        return false;
    }
    !plain.contains("url(")
        || v.trim()
            .strip_prefix("url(#")
            .and_then(|x| x.strip_suffix(')'))
            .is_some_and(is_id)
}

#[cfg(test)]
#[path = "svg_allow_differential.rs"]
mod differential;
