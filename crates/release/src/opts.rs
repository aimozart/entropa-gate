//! Strict option parsing (shared with entropa-check): an unknown option, a stray word, a missing value, or an option given twice that
//! may not repeat is a usage error. An option that takes a value takes the NEXT word as that value, whatever it looks like.

/// The options one command takes (all names include the leading `--`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Spec<'a> {
    /// Options with one value that may appear once.
    pub once: &'a [&'a str],
    /// Options with one value that may repeat.
    pub many: &'a [&'a str],
    /// Options without a value that may appear once.
    pub flags: &'a [&'a str],
}

/// The parsed options.
#[derive(Debug, Default)]
pub struct Opts(Vec<(String, String)>);

impl Opts {
    /// The value of an option that may appear once.
    pub fn one(&self, name: &str) -> Option<String> {
        self.all(name).into_iter().next()
    }
    /// Every value of an option, in order.
    pub fn all(&self, name: &str) -> Vec<String> {
        let named = self.0.iter().filter(|(k, _)| k == name);
        named.map(|(_, v)| v.clone()).collect()
    }
    /// Whether an option was given.
    pub fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }
}

/// Parse `args` (the words after the command). `None` = a usage error.
pub fn parse(args: &[String], spec: &Spec<'_>) -> Option<Opts> {
    let mut out = Opts::default();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let name = word.as_str();
        let repeats = spec.many.contains(&name);
        if out.has(name) && !repeats {
            return None;
        }
        let value = if spec.flags.contains(&name) {
            String::new()
        } else if repeats || spec.once.contains(&name) {
            words.next()?.clone()
        } else {
            return None;
        };
        out.0.push((word.clone(), value));
    }
    Some(out)
}
