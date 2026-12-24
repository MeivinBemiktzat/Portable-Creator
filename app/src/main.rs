#![windows_subsystem = "windows"]
mod convert; mod detect; mod lang; mod msi; mod pe; mod report; mod stamp; mod vfs; mod win; mod gui;
#[cfg(test)] mod tests;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// Command line: PortableCreator.exe --convert <installer> [--out <folder>] [--interactive]
struct Console(AtomicBool);
impl convert::Sink for Console {
    fn step(&self, s: convert::Step, p: i32, d: &str) { if p <= 0 || p == 100 || s == convert::Step::Verify { let _ = writeln!(std::io::stdout(), "[{s:?}] {d}"); } }
    fn cancel(&self) -> &AtomicBool { &self.0 }
}
fn main() {
    let a: Vec<String> = std::env::args_os().map(|x| x.to_string_lossy().into_owned()).collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("--msiexec") => {
            let raw = unsafe { let p = windows_sys::Win32::System::Environment::GetCommandLineW(); let mut n = 0; while *p.add(n) != 0 { n += 1; } String::from_utf16_lossy(std::slice::from_raw_parts(p, n)) };
            std::process::exit(msi::from_command_line(raw.split_once("--msiexec").map(|x| x.1).unwrap_or("")));
        }
        Some("--convert") if a.len() > 2 => {
            unsafe { windows_sys::Win32::System::Console::AttachConsole(u32::MAX); }
            let installer = std::fs::canonicalize(&a[2]).map(|p| PathBuf::from(p.to_string_lossy().trim_start_matches("\\\\?\\").to_string())).unwrap_or(PathBuf::from(&a[2]));
            let out = a.iter().position(|x| x == "--out").and_then(|i| a.get(i + 1)).map(PathBuf::from).unwrap_or_else(|| installer.parent().unwrap().into());
            let r = convert::convert(&convert::Options { installer, out, interactive: a.iter().any(|x| x == "--interactive") }, &Console(AtomicBool::new(false)));
            let _ = writeln!(std::io::stdout(), "{}", r.text());
            if let Some(f) = a.iter().position(|x| x == "--report").and_then(|i| a.get(i + 1)) { let _ = std::fs::write(f, r.text()); }
            std::process::exit(match r.status { report::Status::Clean | report::Status::Verified => 0, report::Status::Partial => 1, _ => 2 });
        }
        x => gui::run(x.map(PathBuf::from)),
    }
}
