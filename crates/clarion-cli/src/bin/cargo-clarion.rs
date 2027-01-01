fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    // When invoked as `cargo clarion <subcmd>`, Cargo passes `cargo-clarion clarion <subcmd>`
    if args.get(1).map(|s| s.as_str()) == Some("clarion") {
        args.remove(1);
    }
    std::process::exit(clarion_cli::run(args));
}
