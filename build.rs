use std::env;
use std::process::Command;

// See .cargo/config.toml
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("wasi") {
        return;
    }
    let rustc = env::var("RUSTC").expect("RUSTC is set by cargo");
    let target = env::var("TARGET").expect("TARGET is set by cargo");
    let output = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc --print sysroot");
    let sysroot = String::from_utf8(output.stdout).expect("sysroot is UTF-8");
    println!(
        "cargo:rustc-link-search=native={}/lib/rustlib/{target}/lib/self-contained",
        sysroot.trim()
    );
}
