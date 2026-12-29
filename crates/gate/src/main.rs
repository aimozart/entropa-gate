//! `entropa-gate` binary (a thin wrapper around `entropa_gate::cli::run`).
fn main() {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        eprintln!("entropa-gate: an argument is not UTF-8 text");
        std::process::exit(2);
    };
    let code = entropa_gate::cli::run(
        &args,
        &mut std::io::stdin(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}
