//! Result of a conversion. Stored as UTF-8 lines "key<TAB>value" so that people and tools can read it.
use crate::win::*;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status { Clean, Verified, Partial, Failed }
impl Status {
    pub fn key(self) -> &'static str { match self { Status::Clean => "clean", Status::Verified => "verified", Status::Partial => "partial", Status::Failed => "failed" } }
    pub fn parse(s: &str) -> Status { match s { "clean" => Status::Clean, "verified" => Status::Verified, "partial" => Status::Partial, _ => Status::Failed } }
}
#[derive(Clone, PartialEq, Debug)]
pub struct Note { pub code: String, pub arg: String }
#[derive(Clone)]
pub struct Report {
    pub status: Status, pub name: String, pub version: String, pub installer: String, pub kind: String, pub os: String, pub level: u32,
    pub exe: String, pub size: u64, pub files: usize, pub seconds: u64, pub functions: String, pub notes: Vec<Note>, pub log: Vec<String>, pub root: PathBuf,
}
impl Default for Report { fn default() -> Self { Report { status: Status::Failed, name: String::new(), version: String::new(), installer: String::new(), kind: String::new(), os: String::new(), level: 3, exe: String::new(), size: 0, files: 0, seconds: 0, functions: "unchecked".into(), notes: vec![], log: vec![], root: PathBuf::new() } } }

/// Personal details never leave the computer: the user's name and folder are replaced.
pub fn scrub(t: &str, prof: &str, user: &str) -> String {
    let mut r = t.to_string();
    let rep = |r: String, a: &str, b: &str| -> String { if a.len() < 2 { return r; } let (l, al) = (r.to_ascii_lowercase(), a.to_ascii_lowercase()); let mut o = String::new(); let mut i = 0; while let Some(p) = l[i..].find(&al) { o += &r[i..i + p]; o += b; i += p + al.len(); } o + &r[i..] };
    r = rep(r, prof, "%USERPROFILE%");
    if user.len() > 2 { r = rep(r, &format!("\\{user}\\"), "\\%USERNAME%\\"); }
    // 8.3 form of the profile folder
    let short: String = user.chars().filter(|c| *c != ' ').take(6).collect(); if user.len() > 8 { r = rep(r, &format!("\\{short}~1"), "\\%USERNAME%"); }
    r
}
impl Report {
    pub fn note(&mut self, code: &str, arg: impl Into<String>) { let n = Note { code: code.into(), arg: arg.into() }; if !self.notes.contains(&n) { self.notes.push(n); } }
    pub fn has(&self, code: &str) -> bool { self.notes.iter().any(|n| n.code == code) }
    pub fn text(&self) -> String {
        let mut t = String::from("portable-creator-report\t1\n");
        let mut a = |k: &str, v: &str| { let v = v.replace(['\t', '\r', '\n'], " "); t += &format!("{k}\t{v}\n"); };
        a("creator", env!("CARGO_PKG_VERSION")); a("status", self.status.key()); a("functions", &self.functions); a("name", &self.name); a("version", &self.version); a("installer", &self.installer); a("kind", &self.kind); a("os", &self.os);
        a("level", &self.level.to_string()); a("exe", &self.exe); a("size", &self.size.to_string()); a("files", &self.files.to_string()); a("seconds", &self.seconds.to_string());
        for n in &self.notes { a("note", &format!("{}|{}", n.code, n.arg)); }
        for l in &self.log { a("log", l); }
        scrub(&t, &env("USERPROFILE"), &env("USERNAME"))
    }
    pub fn parse(t: &str) -> Option<Report> {
        let t = t.trim_start_matches('\u{feff}'); if !t.starts_with("portable-creator-report\t") { return None; }
        let mut r = Report::default();
        for l in t.lines() { let Some((k, v)) = l.split_once('\t') else { continue }; let s = v.to_string(); match k {
            "status" => r.status = Status::parse(v), "functions" => r.functions = s, "name" => r.name = s, "version" => r.version = s, "installer" => r.installer = s, "kind" => r.kind = s, "os" => r.os = s, "exe" => r.exe = s,
            "level" => r.level = v.parse().unwrap_or(3), "size" => r.size = v.parse().unwrap_or(0), "files" => r.files = v.parse().unwrap_or(0), "seconds" => r.seconds = v.parse().unwrap_or(0),
            "note" => { let (c, a) = v.split_once('|').unwrap_or((v, "")); r.note(c, a); } "log" => r.log.push(s), _ => {} } }
        Some(r)
    }
    pub fn load(p: &Path) -> Option<Report> { let mut r = Report::parse(&String::from_utf8_lossy(&std::fs::read(p).ok()?))?; if let Some(d) = p.parent().filter(|d| d.ends_with("Runtime")) { r.root = d.parent()?.into(); } Some(r) }
    pub fn file(&self) -> PathBuf { self.root.join("Runtime\\report.pcreport") }
    pub fn save(&self) { if self.root.as_os_str().len() > 0 && self.root.join("Runtime").is_dir() { let _ = std::fs::write(self.file(), self.text()); } }
}
