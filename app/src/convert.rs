//! The conversion: capture -> choose the program -> dependencies -> launch tests -> report.
use crate::{detect::*, msi, pe, report::*, stamp, vfs::Vfs, win::*};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Registry::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Step { Analyse, Capture, Assemble, Verify, Done }
pub struct Options { pub installer: PathBuf, pub out: PathBuf, pub interactive: bool }
pub trait Sink: Sync { fn step(&self, s: Step, pct: i32, detail: &str); fn cancel(&self) -> &AtomicBool; }

const PC32E: &[u8] = include_bytes!("../../build/pc32.exe"); const PC64E: &[u8] = include_bytes!("../../build/pc64.exe");
const PC32D: &[u8] = include_bytes!("../../build/pc32.dll"); const PC64D: &[u8] = include_bytes!("../../build/pc64.dll");
const LICENSES: &str = include_str!("../../runtime/minhook/LICENSE.txt");

type R<T> = Result<T, Note>;
fn no<T>(code: &str, arg: impl Into<String>) -> R<T> { Err(Note { code: code.into(), arg: arg.into() }) }
fn sleep(ms: u64) { std::thread::sleep(Duration::from_millis(ms)) }
fn fname(p: &Path) -> String { p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() }
fn log_lines(p: &Path) -> Vec<(String, String)> { String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).lines().filter_map(|l| l.split_once('\t').map(|(a, b)| (a.to_string(), b.trim().to_string()))).collect() }

pub fn convert(o: &Options, sink: &dyn Sink) -> Report {
    let t = Instant::now(); let mut r = Report { installer: fname(&o.installer), os: os_version(), ..Default::default() };
    let before = snapshot();
    if let Err(n) = work(o, sink, &mut r, &before) {
        let names = [lc(&r.name), "squirreltemp".into()].into(); leaks(&before, &names, &mut r);
        r.status = Status::Failed; r.notes.insert(0, n);
        // a failed conversion leaves nothing behind that could be mistaken for a working program
        if !r.root.as_os_str().is_empty() { collect_log(&mut r); if !remove(&r.root) { let p = r.root.display().to_string(); r.note("left", p); } r.root = PathBuf::new(); }
    }
    r.seconds = t.elapsed().as_secs(); r.save(); sink.step(Step::Done, 100, ""); r
}
fn remove(p: &Path) -> bool { for _ in 0..12 { if !p.exists() || std::fs::remove_dir_all(p).is_ok() { return true; } sleep(250); } false }

fn work(o: &Options, sink: &dyn Sink, r: &mut Report, before: &BTreeSet<String>) -> R<()> {
    sink.step(Step::Analyse, -1, "");
    let mut info = match detect(&o.installer) { Ok(i) => i, Err(e) if e == "format" || e == "msi" => return no("not-installer", ""), Err(e) => return no("unreadable", e) };
    r.name = info.name.clone(); r.version = info.version.clone(); r.kind = info.kind.name().into();
    if info.needs64 && !is64() { return no("needs64", ""); }
    let mut root = o.out.join(format!("{} Portable", info.name)); let mut n = 2;
    while root.exists() { root = o.out.join(format!("{} Portable ({n})", info.name)); n += 1; }
    if root.as_os_str().len() > 120 { return no("long-path", ""); }
    let rt = root.join("Runtime"); r.root = root.clone();
    for d in ["Runtime", "Data", "Files"] { if let Err(e) = std::fs::create_dir_all(root.join(d)) { return no("write", e.to_string()); } }
    for (n, b) in [("pc32.exe", PC32E), ("pc64.exe", PC64E), ("pc32.dll", PC32D), ("pc64.dll", PC64D), ("LICENSE-MinHook.txt", LICENSES.as_bytes())] { if let Err(e) = std::fs::write(rt.join(n), b) { return no("write", e.to_string()); } }
    let ini = rt.join("app.ini");
    ini_set(&ini, "App", "Name", &info.name); ini_set(&ini, "App", "Profile", &env("USERPROFILE"));

    sink.step(Step::Capture, 0, "");
    let mut shown = o.interactive || info.kind.silent().is_none();
    if info.kind == Kind::Msi {
        let c = sink.cancel();
        if let Err(e) = msi::apply(&o.installer, &root, &[], &|p, f| { sink.step(Step::Capture, p as i32, f); !c.load(Relaxed) }) { return if e == "cancel" { no("cancelled", "") } else { no("msi", e) }; }
    } else {
        let mut code = capture(o, info.kind, &root, if o.interactive { "" } else { info.kind.silent().unwrap_or(if info.kind == Kind::SevenZip { "/S" } else { "" }) }, shown, sink)?;
        // NsisMultiUser refuses a silent start until it is told for whom to install
        if !shown && code == "666660" { reset(&root); code = capture(o, info.kind, &root, "/S /allusers", false, sink)?; }
        if !shown && programs(&root).is_empty() { shown = true; reset(&root); code = capture(o, info.kind, &root, "", true, sink)?; }  // silent mode was not accepted
        if programs(&root).is_empty() { sample(&root, r); return no("nothing-installed", code); }
        if !["", "0", "3010", "1641"].contains(&code.as_str()) { r.note("installer-exit", code); }        // 3010, 1641: finished, wants a restart
    }
    let _ = shown;

    sink.step(Step::Assemble, -1, "");
    if sink.cancel().load(Relaxed) { return no("cancelled", ""); }
    let events = log_lines(&root.join("Data\\capture.log")); tidy(&root);
    let mut list = programs(&root); if list.is_empty() { sample(&root, r); return no("nothing-installed", ""); }
    let shorts = shortcuts(&root); rank(&mut list, &shorts, &info.name);
    // the installer did not say what it installs: use the name the program gives itself
    if info.guessed {
        let p = version(&list[0].path).product; let n = if p.is_empty() { info.name.clone() } else { clean_name(&p, &info.name) };
        let to = o.out.join(format!("{n} Portable"));
        if n != info.name && !to.exists() && to.as_os_str().len() <= 120 && std::fs::rename(&root, &to).is_ok() {
            for x in list.iter_mut() { if let Ok(q) = x.path.strip_prefix(&root) { x.path = to.join(q); } }
            root = to; r.root = root.clone(); info.name = n; r.name = info.name.clone();
        }
    }
    let rt = root.join("Runtime"); let ini = rt.join("app.ini"); ini_set(&ini, "App", "Name", &info.name);
    let main = list[0].clone(); let rel = main.path.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
    r.exe = rel.clone();
    if r.version.is_empty() { r.version = version(&main.path).version.replace(", ", ".").replace(',', "."); }
    ini_set(&ini, "App", "Exe", &rel); ini_set(&ini, "App", "Args", &main.args); ini_set(&ini, "App", "Level", "3");
    if let Some(d) = Vfs::new(&root).inside(&main.dir).filter(|d| !main.dir.is_empty() && d.is_dir()) { ini_set(&ini, "App", "Dir", &d.strip_prefix(&root).unwrap().to_string_lossy()); }
    own_keys(&root); dependencies(&root, &main.path, r); mechanisms(&root, &events, r);
    let launcher = root.join(format!("{}.exe", info.name));
    if let Err(e) = std::fs::copy(rt.join("pc32.exe"), &launcher) { return no("write", e.to_string()); }
    if !stamp::stamp(&launcher, &main.path, &info.name, &info.version) { r.note("no-icon", ""); }

    // launch test: full isolation first, a lighter level only when that fails
    let mut ok = false; let console = !main.pe.gui; let mut last = Note { code: "no-launch".into(), arg: String::new() };
    for level in [3u32, 2, 1] {
        ini_set(&ini, "App", "Level", &level.to_string()); r.level = level;
        let mut pass = true;
        for round in 0..2 {
            if sink.cancel().load(Relaxed) { return no("cancelled", ""); }
            sink.step(Step::Verify, ((3 - level) * 2 + round) as i32 * 16 + 8, if round == 0 { "first" } else { "second" });
            // the second start happens from another folder, to prove that no absolute path is needed
            let moved = PathBuf::from(format!("{}~", root.display())); let at = if round == 1 && (0..24).any(|i| { if i > 0 { sleep(250); } std::fs::rename(&root, &moved).is_ok() }) { &moved } else { &root };
            let v = launch(at, sink);
            if at == &moved { let mut back = false; for _ in 0..40 { if std::fs::rename(&moved, &root).is_ok() { back = true; break; } sleep(250); } if !back { r.root = moved; return no("locked", ""); } }
            else if round == 1 { r.note("not-moved", ""); }
            r.log.push(format!("level {level} start {}: {}", round + 1, v.summary));
            match v.result { Ok(extra) => if let Some(n) = extra { r.note(&n.code, n.arg); }, Err(n) => { last = n; pass = false; } }
            if !pass { break; }
        }
        if pass { ok = true; break; }
        if console || sink.cancel().load(Relaxed) { break; }
    }
    if sink.cancel().load(Relaxed) { return no("cancelled", ""); }
    if !ok { if last.code == "no-launch" && !ansi(&root) { last.code = "path-letters".into(); } return Err(last); }
    if r.level < 3 { r.note("level", r.level.to_string()); }

    if log_lines(&root.join("Data\\verify.log")).iter().any(|e| e.0 == "updater") { r.note("self-update", ""); }
    let names = captured_names(&root, &info.name);
    leaks(before, &names, r);
    let host: BTreeSet<String> = log_lines(&root.join("Data\\verify.log")).into_iter().filter(|(k, v)| k == "module" && foreign(v, &root)).map(|(_, v)| v).collect();
    for m in host { let l = lc(&m); if let Some(i) = l.find("\\dotnet\\") { r.note("host-module", &m[..i + 7]); } else if l.contains("\\common files\\") && !["ink", "textconv", "triedit", "vgx", "msinfo"].iter().any(|d| l.contains(&format!("\\microsoft shared\\{d}\\"))) { r.note("host-module", m); } else { r.log.push(format!("module of this computer: {m}")); } }
    collect_log(r); std::fs::remove_file(root.join("Data\\verify.log")).ok(); std::fs::remove_file(root.join("Data\\capture.log")).ok(); std::fs::remove_file(msi::shortcuts_file(&root)).ok();
    let files = walk(&root); r.files = files.len(); r.size = files.iter().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum();
    r.status = if r.notes.iter().any(|n| limits(&n.code)) { Status::Partial } else { Status::Verified };
    Ok(())
}
/// Findings that mean "not a complete portable program".
pub fn limits(code: &str) -> bool { ["driver", "service", "com-server", "level", "leak", "host-module", "net-missing", "net35", "webview", "no-window", "console", "not-moved", "msi-error", "installer-exit"].contains(&code) }

/// What appeared on the real computer although it should not have.
fn leaks(before: &BTreeSet<String>, names: &BTreeSet<String>, r: &mut Report) {
    for x in snapshot().difference(before) {
        let leaf = lc(x.rsplit('\\').next().unwrap_or(x)); r.log.push(format!("new on this computer: {x}"));
        if names.contains(&leaf) { r.note("leak", x.clone()); }
    }
}
fn collect_log(r: &mut Report) {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for f in ["capture.log", "verify.log"] { for (k, v) in log_lines(&r.root.join("Data").join(f)) { if k != "module" { *m.entry(format!("{}: {k} {v}", &f[..f.len() - 4])).or_default() += 1; } } }
    for (k, n) in m.into_iter().take(150) { r.log.push(if n > 1 { format!("{k} (x{n})") } else { k }); }
}
/// What was captured, for the report of a failed conversion.
fn sample(root: &Path, r: &mut Report) { let f = walk(root); r.log.push(format!("files: {}", f.len())); for x in f.iter().filter(|x| !x.starts_with(root.join("Runtime"))).take(40) { r.log.push(format!("file {}", x.strip_prefix(root).unwrap().display())); } }
fn reset(root: &Path) { remove(&root.join("Files")); remove(&root.join("Data")); for d in ["Files", "Data"] { std::fs::create_dir_all(root.join(d)).ok(); } }

/* ------------------------------------------------------------- capture */

fn capture(o: &Options, kind: Kind, root: &Path, args: &str, shown: bool, sink: &dyn Sink) -> R<String> {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(root.join("Runtime\\pc32.exe")); c.raw_arg(format!("/capture \"{}\" {args}", o.installer.display()));
    if let Ok(me) = std::env::current_exe() { c.env("PC_MSI", me); }
    if kind == Kind::Squirrel { c.env("PC_PLAIN", "1"); }                // it installs per user, and leaves through Explorer when elevated
    c.current_dir(o.installer.parent().unwrap_or(Path::new(".")));
    let mut ch = match c.spawn() { Ok(c) => leash(c), Err(e) => return no("blocked", e.to_string()) };
    let log = root.join("Data\\capture.log"); let mut state = (0u64, 0usize); let mut idle = Instant::now(); let mut last = Instant::now(); let label = if shown { "wait-user" } else { "" };
    sink.step(Step::Capture, -1, label);
    loop {
        if let Ok(Some(s)) = ch.try_wait() { if s.code() == Some(90) { return no("hive", ""); } break; }
        if sink.cancel().load(Relaxed) { stop(&mut ch); return no("cancelled", ""); }
        if last.elapsed().as_millis() > 1200 {
            last = Instant::now(); let files = walk(&root.join("Files")); let now = (log.metadata().map(|m| m.len()).unwrap_or(0) + files.last().and_then(|f| f.metadata().ok()).map(|m| m.len()).unwrap_or(0), files.len());
            if now != state { state = now; idle = Instant::now(); }
            sink.step(Step::Capture, -1, &if files.is_empty() { label.to_string() } else { format!("{label}#{}", files.len()) });
            if !shown && idle.elapsed().as_secs() > 180 { stop(&mut ch); reset(root); return Ok("timeout".into()); }  // probably waiting behind an invisible question
        }
        sleep(150);
    }
    let ev = log_lines(&log); if let Some((_, e)) = ev.iter().find(|e| e.0 == "start-failed") { return no("blocked", e.clone()); }
    Ok(ev.iter().rev().find(|e| e.0 == "installer-exit").map(|e| e.1.clone()).unwrap_or_default())
}
/// If this program is ended from outside, the installer it started must not stay behind.
fn leash(c: Child) -> Child {
    use std::os::windows::io::AsRawHandle; use windows_sys::Win32::System::JobObjects::*;
    static JOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let j = *JOB.get_or_init(|| unsafe {
        let j = CreateJobObjectW(std::ptr::null(), std::ptr::null()); let mut i: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed(); i.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(j, JobObjectExtendedLimitInformation, &i as *const _ as _, std::mem::size_of_val(&i) as u32); j as usize
    });
    unsafe { AssignProcessToJobObject(j as _, c.as_raw_handle() as _); } c
}
/// The job object of the launcher ends everything it started.
fn stop(c: &mut Child) { c.kill().ok(); c.wait().ok(); sleep(500); }

/* -------------------------------------------------- choosing the program */

#[derive(Clone)] pub struct Program { pub path: PathBuf, pub args: String, pub dir: String, pub pe: pe::Pe, pub size: u64, pub score: i64 }
fn helper(n: &str) -> bool { let n = lc(n); ["unins", "uninst", "setup", "install", "update", "updater", "crash", "report", "helper", "redist", "vcredist", "elevate", "service", "repair", "regsvr", "notification", "proxy", "dotnetfx", "bugreport", "feedback", "readme", "documentation", "website"].iter().any(|x| n.contains(x)) }
pub fn programs(root: &Path) -> Vec<Program> {
    let win = root.join("Files\\Windows"); let cache = ["\\package cache\\", "\\installshield installation information\\", "\\temp\\", "\\$plugins", "\\common files\\installshield\\"];
    walk(&root.join("Files")).into_iter().filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) && !p.starts_with(&win) && { let l = lc(&p.to_string_lossy()); !cache.iter().any(|c| l.contains(c)) })
        .filter_map(|p| { let pe = pe::read(&p)?; let size = p.metadata().ok()?.len(); Some(Program { path: p, args: String::new(), dir: String::new(), pe, size, score: 0 }) }).filter(|p| !lc(&fname(&p.path)).starts_with("unins")).collect()
}
fn key(s: &str) -> String { lc(s).chars().filter(|c| c.is_alphanumeric()).collect() }
fn rank(list: &mut Vec<Program>, shorts: &[msi::Shortcut], name: &str) {
    let want = key(name);
    for p in list.iter_mut() {
        let stem = p.path.file_stem().unwrap_or_default().to_string_lossy().into_owned(); let k = key(&stem); let depth = p.path.components().count() as i64;
        p.score = if p.pe.gui { 60 } else { 0 } - depth * 4 + (p.size as f64).log2() as i64;
        if !k.is_empty() && (want == k) { p.score += 60 } else if k.len() > 2 && (want.contains(&k) || k.contains(&want)) { p.score += 35 }
        else { let d = lc(&version(&p.path).description); if !d.is_empty() && key(&d).contains(&want) { p.score += 25; } }
        if helper(&stem) && !helper(name) { p.score -= 90; }
    }
    for s in shorts {
        let mut best = 0i64; let sk = key(&s.name);
        if sk == want { best += 70 } else if sk.contains(&want) || want.contains(&sk) { best += 40 }
        if helper(&s.name) { best -= 90; }
        for p in list.iter_mut() { if lc(&p.path.to_string_lossy()) == lc(&s.target) { let add = 80 + best; if add > 0 { p.score += add; if !s.args.contains("--processStart") { p.args = s.args.clone(); } p.dir = s.dir.clone(); } } }
    }
    list.sort_by_key(|p| std::cmp::Reverse(p.score));
}
/// Shortcuts the installer created; targets are translated into the portable folder.
fn shortcuts(root: &Path) -> Vec<msi::Shortcut> {
    let vfs = Vfs::new(root); let mut v = vec![];
    for l in String::from_utf8_lossy(&std::fs::read(msi::shortcuts_file(root)).unwrap_or_default()).lines() { let c: Vec<&str> = l.split('\t').collect(); if c.len() == 4 { v.push(msi::Shortcut { name: c[0].trim_end_matches(".lnk").into(), target: c[1].into(), args: c[2].into(), dir: c[3].into() }); } }
    for f in walk(&root.join("Files")) { if f.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) { if let Some(mut s) = read_link(&f) { s.name = f.file_stem().unwrap_or_default().to_string_lossy().into_owned(); v.push(s); } } }
    v.into_iter().filter_map(|mut s| {
        let p = if Path::new(&s.target).starts_with(root) { PathBuf::from(&s.target) } else { vfs.inside(&s.target)? };
        if let Some(i) = s.args.find("--processStart") {                 // Squirrel: the real program is in the newest app-x.y.z folder
            let e = s.args[i + 14..].trim().trim_matches('"').split('"').next()?.trim().to_string(); let base = p.parent()?;
            let q = walk(base).into_iter().filter(|x| fname(x).eq_ignore_ascii_case(&e) && x.parent() != Some(base)).max()?; s.target = q.to_string_lossy().into_owned(); s.args.clear(); s.dir.clear(); return Some(s);
        }
        if !p.is_file() { return None; }
        s.target = p.to_string_lossy().into_owned(); Some(s)
    }).collect()
}
#[repr(C)] struct Vt([usize; 24]);
fn read_link(f: &Path) -> Option<msi::Shortcut> {
    use windows_sys::Win32::System::Com::*; use windows_sys::core::GUID;
    const CLSID: GUID = GUID::from_u128(0x00021401_0000_0000_C000_000000000046); const LINK: GUID = GUID::from_u128(0x000214F9_0000_0000_C000_000000000046); const FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_C000_000000000046);
    type P = *mut *const Vt;
    unsafe {
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let mut l: P = std::ptr::null_mut(); if CoCreateInstance(&CLSID, std::ptr::null_mut(), CLSCTX_INPROC_SERVER, &LINK, &mut l as *mut P as _) < 0 { return None; }
        let rel = |p: P| { let f: unsafe extern "system" fn(P) -> u32 = std::mem::transmute((**p).0[2]); f(p); };
        let mut pf: P = std::ptr::null_mut(); let qi: unsafe extern "system" fn(P, *const GUID, *mut P) -> i32 = std::mem::transmute((**l).0[0]); if qi(l, &FILE, &mut pf) < 0 { rel(l); return None; }
        let load: unsafe extern "system" fn(P, *const u16, u32) -> i32 = std::mem::transmute((**pf).0[5]); let ok = load(pf, wp(f).as_ptr(), 0) >= 0; rel(pf);
        let mut b = vec![0u16; 1024]; let mut r = None;
        if ok {
            let path: unsafe extern "system" fn(P, *mut u16, i32, *mut u8, u32) -> i32 = std::mem::transmute((**l).0[3]); path(l, b.as_mut_ptr(), 1024, std::ptr::null_mut(), 4); let target = s(&b);
            let gs = |i: usize| { let mut b = vec![0u16; 1024]; let g: unsafe extern "system" fn(P, *mut u16, i32) -> i32 = std::mem::transmute((**l).0[i]); g(l, b.as_mut_ptr(), 1024); s(&b) };
            let ex = |t: String| { let mut b = vec![0u16; 1024]; windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW(w(&t).as_ptr(), b.as_mut_ptr(), 1024); s(&b) };
            r = Some(msi::Shortcut { name: String::new(), target: ex(target), args: gs(10), dir: ex(gs(8)) });
        }
        rel(l); r
    }
}

/* ---------------------------------------------------------- after capture */

/// Removes what only an installation needs.
fn tidy(root: &Path) {
    let f = root.join("Files");
    for d in ["Windows\\Installer", "Windows\\Prefetch", "Windows\\Temp", "Windows\\Logs", "Windows\\SoftwareDistribution", "Windows\\System32\\config", "ProgramData\\Package Cache", "ProgramData\\Microsoft\\Windows\\WER", "AppData\\Microsoft\\Windows\\Recent", "LocalAppData\\Temp", "LocalAppData\\Microsoft\\Windows", "LocalAppData\\CrashDumps", "LocalAppData\\Microsoft\\CLR_v4.0", "LocalAppData\\Microsoft\\CLR_v4.0_32"] { let p = f.join(d); if p.starts_with(&f) { std::fs::remove_dir_all(p).ok(); } }
    for c in 'A'..='Z' { std::fs::remove_dir(f.join(format!("Drive_{c}"))).ok(); }      // only succeeds when empty
}
fn own_keys(root: &Path) {
    let Ok(h) = Key::hive(root) else { return };
    const SHARED: [&str; 16] = ["microsoft", "classes", "policies", "wow6432node", "registeredapplications", "clients", "odbc", "intel", "nvidia corporation", "ati technologies", "amd", "khronos", "javasoft", "netscape", "mozillaplugins", "windows"];
    for r in ["HKCU\\Software", "HKLM\\Software"] { for k in h.open(r, 0).map(|k| k.subkeys()).unwrap_or_default() { if !SHARED.contains(&lc(&k).as_str()) { h.create(&format!("Owned\\{k}")); } } }
    h.open_to_all(true);
}
/// Adds runtime libraries which came from this computer and not from the installer.
fn dependencies(root: &Path, main: &Path, r: &mut Report) {
    let windir = env("SystemRoot"); let sys = |x64: bool| if x64 { if cfg!(target_pointer_width = "32") { "Sysnative" } else { "System32" } } else if is64() { "SysWOW64" } else { "System32" };
    let home = main.parent().unwrap().to_path_buf(); let files = walk(&root.join("Files")); let have: BTreeSet<String> = files.iter().map(|f| lc(&fname(f))).collect();
    let mut need: BTreeSet<(String, bool, bool)> = BTreeSet::new(); let mut todo = vec![]; let mut net = vec![]; let mut clr2 = false;
    for f in &files {
        let l = lc(&f.to_string_lossy()); if l.ends_with(".runtimeconfig.json") { net.push(f.clone()); }
        if l.ends_with(".exe.config") && f.starts_with(&home) { let t = std::fs::read_to_string(f).unwrap_or_default(); if t.contains("v2.0.50727") && !t.contains("v4.0") { clr2 = true; } }
        if !(l.ends_with(".exe") || l.ends_with(".dll") || l.ends_with(".pyd") || l.ends_with(".node") || l.ends_with(".ocx")) || l.contains("\\files\\windows\\") { continue; }
        if let Some(p) = pe::read(f) { if l.ends_with("\\webview2loader.dll") { r.note("webview", ""); } todo.push((p, f.starts_with(&home))); }
    }
    while let Some((p, near)) = todo.pop() {
        for d in p.imports.iter().filter(|d| pe::is_redist(d)) {
            if !need.insert((d.clone(), p.x64, near)) { continue; }
            let src = PathBuf::from(format!("{windir}\\{}\\{d}", sys(p.x64))); let over = root.join("Files\\Windows").join(if p.x64 || !is64() { "System32" } else { "SysWOW64" }).join(d);
            // libraries of the main program are resolved before the virtual layer starts: they must be beside it
            let beside = home.join(d); if near && beside.exists() { continue; }
            if !near && have.contains(d) { continue; }
            let from = if over.exists() { over.clone() } else { src }; let to = if near { &beside } else { &over };
            if from.exists() { if let Some(x) = to.parent() { std::fs::create_dir_all(x).ok(); } if from == *to || std::fs::copy(&from, to).is_ok() { r.note("added-dll", d.clone()); if let Some(q) = pe::read(to) { todo.push((q, near)); } continue; } }
            if near { r.note("missing-dll", d.clone()); }
        }
    }
    if clr2 { r.note("net35", ""); }
    // modern .NET: the shared framework travels with the program
    let mut confs: Vec<String> = net.iter().filter(|c| c.starts_with(&home)).filter_map(|c| std::fs::read_to_string(c).ok()).collect();
    if confs.is_empty() { confs.extend(bundled_config(main)); }
    for t in &confs {
        if t.contains("includedFrameworks") { continue; }
        let x64 = pe::read(main).map(|p| p.x64).unwrap_or(true); let pf = if x64 { std::env::var("ProgramW6432").unwrap_or(env("ProgramFiles")) } else { std::env::var("ProgramFiles(x86)").unwrap_or(env("ProgramFiles")) };
        let dst = root.join(if x64 || !is64() { "Files\\ProgramFiles\\dotnet" } else { "Files\\ProgramFilesX86\\dotnet" }); let host = PathBuf::from(format!("{pf}\\dotnet"));
        let mut fw: Vec<(String, String)> = vec![]; let mut rest = t.as_str();
        while let Some(i) = rest.find("\"name\"") { rest = &rest[i + 6..]; let q: Vec<&str> = rest.splitn(8, '"').collect(); if q.len() > 5 { fw.push((q[1].into(), q[5].into())); } }
        if fw.iter().any(|f| f.0.contains("WindowsDesktop") || f.0.contains("AspNetCore")) && !fw.iter().any(|f| f.0 == "Microsoft.NETCore.App") { let v = fw[0].1.clone(); fw.push(("Microsoft.NETCore.App".into(), v)); }
        for (n, v) in fw {
            let major = v.split('.').next().unwrap_or("0").to_string() + "."; let pick = |b: &Path| std::fs::read_dir(b.join("shared").join(&n)).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|x| x.starts_with(&major)).max_by_key(|x| x.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
            if pick(&dst).is_some() { continue; }
            match pick(&host) { Some(x) => { copy_dir(&host.join("host"), &dst.join("host")); if copy_dir(&host.join("shared").join(&n).join(&x), &dst.join("shared").join(&n).join(&x)) { r.note("added-net", format!("{n} {x}")); } else { r.note("net-missing", format!("{n} {v}")); } } None => r.note("net-missing", format!("{n} {v}")) }
        }
    }
}
/// Single-file .NET programs carry their runtimeconfig.json inside the executable.
fn bundled_config(exe: &Path) -> Option<String> {
    let b = std::fs::read(exe).ok()?; let k = b"\"runtimeOptions\""; let i = b.windows(k.len()).position(|x| x[0] == b'"' && x == k)?;
    let (mut depth, mut end) = (0i32, i); for (j, c) in b[i..].iter().enumerate().take(20000) { if *c == b'{' { depth += 1 } else if *c == b'}' { depth -= 1; if depth == 0 { end = i + j + 1; break; } } }
    Some(String::from_utf8_lossy(&b[i..end]).into_owned())
}
fn copy_dir(a: &Path, b: &Path) -> bool { let f = walk(a); !f.is_empty() && f.iter().all(|x| { let t = b.join(x.strip_prefix(a).unwrap()); std::fs::create_dir_all(t.parent().unwrap()).is_ok() && std::fs::copy(x, t).is_ok() }) }
/// Windows mechanisms that a folder cannot carry.
fn mechanisms(root: &Path, ev: &[(String, String)], r: &mut Report) {
    for (k, v) in ev { match k.as_str() {
        "driver" => r.note("driver", v.split('|').next().unwrap_or(v)),
        "service" => { let n = v.split('|').next().unwrap_or(v); let l = lc(v); r.note(if l.contains("update") || l.contains("maintenance") { "update-service" } else { "service" }, n); }
        "msi-actions" => r.note("msi-actions", v.clone()), "msi-error" => r.note("msi-error", v.clone()), "hive-error" => r.note("hive-error", v.clone()), "reboot" => r.note("reboot", ""), "task" => r.note("task", ""), _ => {} } }
    let Ok(h) = Key::hive(root) else { return }; let vfs = Vfs::new(root); let mut assoc = false;
    for c in ["HKLM\\Software\\Classes", "HKCU\\Software\\Classes"] {
        let Some(k) = h.open(c, 0) else { continue };
        for s in k.subkeys() { if s.starts_with('.') { assoc = true; } if k.open(&format!("{s}\\shellex"), 0).is_some() { r.note("shell-ext", ""); } }
        for s in k.open("CLSID", 0).map(|k| k.subkeys()).unwrap_or_default() { if let Some(p) = k.open(&format!("CLSID\\{s}\\LocalServer32"), 0).and_then(|k| k.get_str("")) { let e = p.trim_start_matches('"').split('"').next().unwrap_or("").to_string(); if vfs.inside(&e).is_some() { r.note("com-server", fname(Path::new(&e))); } } }
    }
    if assoc { r.note("assoc", ""); }
}

/* ------------------------------------------------------------ launch test */

struct Launch { result: Result<Option<Note>, Note>, summary: String }
fn launch(root: &Path, sink: &dyn Sink) -> Launch {
    let out = root.join("Data\\launch.txt"); std::fs::remove_file(&out).ok();
    let e = |c: &str, a: &str| Launch { result: Err(Note { code: c.into(), arg: a.into() }), summary: format!("{c} {a}") };
    use std::os::windows::process::CommandExt;
    let mut c = match Command::new(root.join("Runtime\\pc32.exe")).raw_arg(format!("/verify 40 \"{}\"", out.display())).spawn() { Ok(c) => leash(c), Err(x) => return e("blocked", &x.to_string()) };
    let t = Instant::now();
    loop { if let Ok(Some(_)) = c.try_wait() { break; } if sink.cancel().load(Relaxed) || t.elapsed().as_secs() > 110 { stop(&mut c); return e("no-launch", "timeout"); } sleep(100); }
    let l = log_lines(&out); std::fs::remove_file(&out).ok();
    let console = ini_exe(root).and_then(|p| pe::read(&p)).is_some_and(|p| !p.gui);
    let summary = l.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", "); Launch { result: judge(&l, console), summary }
}
fn ini_exe(root: &Path) -> Option<PathBuf> { let e = ini_get(&root.join("Runtime\\app.ini"), "App", "Exe"); (!e.is_empty()).then(|| root.join(e)) }
/// Success only with positive evidence: a window that stays and answers.
pub fn judge(l: &[(String, String)], console: bool) -> Result<Option<Note>, Note> {
    let g = |k: &str| l.iter().find(|x| x.0 == k).map(|x| x.1.as_str()); let n = |c: &str, a: &str| Note { code: c.into(), arg: a.into() };
    if g("exit") == Some("3763356465") { return Err(n("hive", "")); }                   // PC_NOHIVE
    if let Some(e) = g("start-failed") { return Err(n("blocked", e)); }
    if g("hung").is_some() { return Err(n("hung", "")); }
    if g("class").is_some() {
        let title = lc(g("window").unwrap_or("")); let words: Vec<&str> = title.split(|c: char| !c.is_alphanumeric()).collect();
        if ["error", "exception", "שגיאה"].iter().any(|b| words.contains(b)) || title.contains("microsoft .net") { return Err(n("error-dialog", format!("{} {}", g("window").unwrap_or(""), g("dialog").unwrap_or("")).trim().trim_end_matches('/').trim())); }
        let text = format!("{} {}", g("window").unwrap_or(""), g("dialog").unwrap_or("")); let t = lc(&text);
        const BAD: [&str; 20] = ["error", "failed", "failure", "not found", "missing", "cannot", "could not", "can't", "unable to", ".dll", "0xc0", "exception", "must install", "to run this application", "stopped working", "corrupt", "reinstall", "שגיאה", "נכשל", "לא נמצא"];
        if g("dialog").is_some() && BAD.iter().any(|b| t.contains(b)) { return Err(n("error-dialog", text.trim().trim_end_matches('/').trim())); }
        return if g("alive") == Some("0") { Err(n("crashed", g("exit").unwrap_or(""))) } else { Ok(None) };
    }
    let code: u32 = g("exit").and_then(|e| e.parse().ok()).unwrap_or(0);
    if code >= 0x8000_0000 { return Err(n("crashed", &format!("0x{code:08X}"))); }
    if console { return Ok(Some(n("console", ""))); }
    if g("alive").is_some_and(|a| a != "0") { return Ok(Some(n("no-window", ""))); }
    if g("exit") == Some("0") { return Err(n("closed-itself", "")); }
    Err(n("no-launch", g("exit").unwrap_or("")))
}
fn foreign(m: &str, root: &Path) -> bool { let m = m.trim_start_matches("\\??\\").trim_start_matches("\\\\?\\"); under(m, &env("SystemRoot")).is_none() && under(m, &root.to_string_lossy()).is_none() && !lc(m).contains(&lc(&format!("{}~", fname(root)))) && m.contains(":\\") }

/* --------------------------------------------------------------- leaks */

fn snapshot() -> BTreeSet<String> {
    let mut v = BTreeSet::new(); let pf = std::env::var("ProgramW6432").unwrap_or(env("ProgramFiles")); let l = env("LOCALAPPDATA");
    for d in [pf, env("ProgramFiles(x86)"), env("ProgramData"), env("APPDATA"), format!("{l}\\Programs"), l, env("SystemDrive") + "\\"] { if d.len() < 3 { continue; } for e in std::fs::read_dir(&d).into_iter().flatten().flatten() { v.insert(format!("{}\\{}", d.trim_end_matches('\\'), e.file_name().to_string_lossy())); } }
    for (h, n) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] { for f in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] { for k in Key::root(h).open("Software", f).map(|k| k.subkeys()).unwrap_or_default() { v.insert(format!("{n}\\Software\\{k}")); } } }
    v
}
fn captured_names(root: &Path, name: &str) -> BTreeSet<String> {
    let mut v: BTreeSet<String> = [lc(name)].into(); let f = root.join("Files");
    for d in ["ProgramFiles", "ProgramFilesX86", "ProgramData", "AppData", "LocalAppData", "LocalAppData\\Programs", "Drive_C"] { for e in std::fs::read_dir(f.join(d)).into_iter().flatten().flatten() { v.insert(lc(&e.file_name().to_string_lossy())); } }
    if let Some(k) = Key::hive(root).ok().and_then(|h| h.open("Owned", 0)) { v.extend(k.subkeys().iter().map(|k| lc(k))); }
    for x in ["microsoft", "programs", "temp", "packages", "common files", "crashdumps"] { v.remove(x); }
    v
}

/* --------------------------------------------------- optional clean check */

pub fn sandbox() -> Option<PathBuf> { ["Sysnative", "System32"].iter().map(|d| PathBuf::from(format!("{}\\{d}\\WindowsSandbox.exe", env("SystemRoot")))).find(|p| p.exists()) }
/// Starts the finished folder inside Windows Sandbox. Never needed for a conversion.
pub fn clean_check(r: &mut Report, cancel: &AtomicBool) -> Result<(), Note> {
    let Some(sb) = sandbox() else { return no("no-sandbox", "") };
    let copy = std::env::temp_dir().join(format!("PortableCreatorCheck{}", std::process::id())); remove(&copy); if !copy_dir(&r.root, &copy) { return no("write", ""); }
    let x = |p: &Path| p.display().to_string().replace('&', "&amp;"); let wsb = std::env::temp_dir().join(format!("PortableCreatorCheck{}.wsb", std::process::id()));
    let t = format!("<Configuration><Networking>Disable</Networking><MappedFolders><MappedFolder><HostFolder>{}</HostFolder><SandboxFolder>C:\\PortableTest</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder></MappedFolders><LogonCommand><Command>C:\\PortableTest\\Runtime\\pc32.exe /verify 60 C:\\PortableTest\\Data\\launch.txt</Command></LogonCommand></Configuration>", x(&copy));
    let go = std::fs::write(&wsb, t).is_ok() && Command::new(sb).arg(&wsb).spawn().is_ok(); let f = copy.join("Data\\launch.txt"); let s = Instant::now(); let mut l = vec![];
    while go && s.elapsed().as_secs() < 300 && !cancel.load(Relaxed) { l = log_lines(&f); if l.iter().any(|e| e.0 == "closed" || e.0 == "start-failed") { break; } sleep(500); }
    std::fs::remove_file(&wsb).ok(); let c2 = copy.clone(); std::thread::spawn(move || for _ in 0..600 { if remove(&c2) { break; } sleep(1000); });
    if !l.iter().any(|e| e.0 == "closed" || e.0 == "start-failed") { return no("clean-incomplete", ""); }
    r.log.push(format!("clean Windows: {}", l.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ")));
    match judge(&l, false) { Ok(None) => { if r.status == Status::Verified { r.status = Status::Clean; } else { r.note("clean-ok", ""); } r.save(); Ok(()) } Ok(Some(n)) => Err(n), Err(n) => { r.status = Status::Partial; r.note("clean-failed", n.arg.clone()); r.save(); Err(n) } }
}
