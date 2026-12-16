//! `pack verify|install|list`: detector packs checked against the pinned public key (see the pack crate). The gate never fetches a
//! pack: a pack directory is brought to the node by hand and only checked here. Exit 0 ok, 1 refused (the closed code only), 2 usage.
use crate::opts::{self, Spec};
use std::io::Write;
use std::path::Path;

/// Run `pack ...` (`args[0]` is "pack"); returns the exit code.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "usage: entropa-gate pack verify --dir PACK --key HEX | install --dir PACK --key HEX --data NODE_DIR | list --data NODE_DIR --key HEX");
        2
    };
    let (once, need): (&[&str], &[&str]) = match args.get(1).map(String::as_str) {
        Some("verify") => (&["--dir", "--key"], &["--dir", "--key"]),
        Some("install") => (&["--dir", "--key", "--data"], &["--dir", "--key", "--data"]),
        Some("list") => (&["--data", "--key"], &["--data", "--key"]),
        _ => return usage(err),
    };
    let spec = Spec {
        once,
        many: &[],
        flags: &[],
    };
    let Some(o) = opts::parse(&args[2..], &spec) else {
        return usage(err);
    };
    if need.iter().any(|k| o.one(k).is_none()) {
        return usage(err);
    }
    let v = |k: &str| o.one(k).unwrap_or_default();
    let refused = |e: entropa_pack::PackError, err: &mut dyn Write| {
        let _ = writeln!(err, "refused: {}", e.as_str());
        1
    };
    match args[1].as_str() {
        "verify" => match entropa_pack::verify(Path::new(v("--dir")), v("--key")) {
            Ok(p) => {
                let _ = writeln!(out, "ok {} {} {}", p.name, p.version, p.manifest_sha256);
                0
            }
            Err(e) => refused(e, err),
        },
        "install" => {
            match entropa_pack::install(Path::new(v("--dir")), v("--key"), Path::new(v("--data"))) {
                Ok((p, true)) => {
                    let _ = writeln!(
                        out,
                        "installed {} {} {}",
                        p.name, p.version, p.manifest_sha256
                    );
                    0
                }
                Ok((_, false)) => {
                    let _ = writeln!(out, "ok already installed");
                    0
                }
                Err(e) => refused(e, err),
            }
        }
        _ => {
            let mut code = 0;
            for (name, version, r) in entropa_pack::list(Path::new(v("--data")), v("--key")) {
                match r {
                    Ok(p) => {
                        let _ = writeln!(out, "{name} {version} {} ok", p.manifest_sha256);
                    }
                    Err(e) => {
                        let _ = writeln!(out, "{name} {version} - {}", e.as_str());
                        code = 1;
                    }
                }
            }
            code
        }
    }
}
