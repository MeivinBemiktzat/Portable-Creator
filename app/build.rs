use std::process::Command;
fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    let obj = format!("{out}/app.o");
    let ok = Command::new("i686-w64-mingw32-windres").args(["app.rc", &obj]).status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "windres failed");
    println!("cargo:rustc-link-arg-bins={obj}");
    println!("cargo:rustc-link-arg-bins=-static");
    println!("cargo:rustc-link-arg-bins=-Wl,--large-address-aware,--gc-sections,--dynamicbase,--nxcompat");
    for f in ["app.rc", "app.manifest", "app.ico", "../build/pc32.dll", "../build/pc64.dll", "../build/pc32.exe", "../build/pc64.exe"] { println!("cargo:rerun-if-changed={f}"); }
}
