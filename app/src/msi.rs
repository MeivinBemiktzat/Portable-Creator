//! Applies a Windows Installer package to a portable folder.
//! The Windows Installer service cannot be virtualised, so its work is done here:
//! the engine in msi.dll evaluates features, conditions and folders ("costing"),
//! and files, registry, shortcuts and services are taken from the tables.
use crate::{vfs::Vfs, win::*};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Registry::*;

struct H(u32);
impl Drop for H { fn drop(&mut self) { unsafe { MsiCloseHandle(self.0); } } }

fn rec_str(r: u32, i: u32) -> String {
    let mut n = 0u32; let mut b = [0u16; 2];
    unsafe { if MsiRecordGetStringW(r, i, b.as_mut_ptr(), &mut n) != ERROR_MORE_DATA { return s(&b); } n += 1; let mut v = vec![0u16; n as usize]; MsiRecordGetStringW(r, i, v.as_mut_ptr(), &mut n); s(&v) }
}
/// Rows of a table; an absent table is simply empty.
fn rows(db: u32, cols: &str, table: &str) -> Vec<Vec<String>> {
    let mut out = vec![]; let n = cols.split(',').count() as u32;
    let q = format!("SELECT {} FROM `{table}`", cols.split(',').map(|c| format!("`{}`", c.trim())).collect::<Vec<_>>().join(","));
    unsafe {
        let mut v = 0; if MsiDatabaseOpenViewW(db, w(&q).as_ptr(), &mut v) != 0 { return out; }
        let v = H(v); if MsiViewExecute(v.0, 0) != 0 { return out; }
        loop { let mut r = 0; if MsiViewFetch(v.0, &mut r) != 0 { break; } let r = H(r); out.push((1..=n).map(|i| rec_str(r.0, i)).collect()); }
        MsiViewClose(v.0);
    }
    out
}
fn open_db(p: &Path) -> Option<H> { let mut db = 0; (unsafe { MsiOpenDatabaseW(wp(p).as_ptr(), std::ptr::null(), &mut db) } == 0).then_some(H(db)) }
fn template(db: u32) -> String {
    unsafe { let mut si = 0; if MsiGetSummaryInformationW(db, std::ptr::null(), 0, &mut si) != 0 { return String::new(); } let si = H(si);
        let (mut t, mut i, mut n) = (0, 0, 200u32); let mut b = [0u16; 200]; let mut ft: FILETIME = std::mem::zeroed();
        MsiSummaryInfoGetPropertyW(si.0, 7, &mut t, &mut i, &mut ft, b.as_mut_ptr(), &mut n); s(&b) }
}
/// Product name, version, manufacturer, 64-bit
pub fn summary(p: &Path) -> Option<(String, String, String, bool)> {
    let db = open_db(p)?; let m: HashMap<String, String> = rows(db.0, "Property,Value", "Property").into_iter().map(|mut r| (std::mem::take(&mut r[0]), std::mem::take(&mut r[1]))).collect();
    let g = |k: &str| m.get(k).cloned().unwrap_or_default(); let t = lc(&template(db.0));
    let stem = p.file_stem()?.to_string_lossy().into_owned();
    Some((crate::detect::clean_name(&g("ProductName"), &stem), g("ProductVersion"), g("Manufacturer"), t.contains("x64") || t.contains("arm64")))
}

pub struct Shortcut { pub name: String, pub target: String, pub args: String, pub dir: String }
pub fn shortcuts_file(root: &Path) -> PathBuf { root.join("Data\\shortcuts.txt") }
fn log(root: &Path, kind: &str, data: &str) { if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(root.join("Data\\capture.log")) { let _ = writeln!(f, "{kind}\t{data}"); } }

struct Engine { h: H }
impl Engine {
    fn path(&self, dir: &str) -> Option<String> {
        let mut n = 1024u32; let mut b = vec![0u16; 1024];
        (unsafe { MsiGetTargetPathW(self.h.0, w(dir).as_ptr(), b.as_mut_ptr(), &mut n) } == 0).then(|| s(&b))
    }
    fn feature(&self, f: &str) -> bool {
        let (mut a, mut b) = (0, 0); unsafe { MsiGetFeatureStateW(self.h.0, w(f).as_ptr(), &mut a, &mut b) == 0 && (b == INSTALLSTATE_LOCAL || b == INSTALLSTATE_SOURCE) }
    }
    fn fmt(&self, t: &str) -> String {
        if !t.contains(['[', '{']) { return t.into(); }
        unsafe { let r = H(MsiCreateRecord(1)); MsiRecordSetStringW(r.0, 0, w(t).as_ptr()); let mut n = 8192u32; let mut b = vec![0u16; 8192]; if MsiFormatRecordW(self.h.0, r.0, b.as_mut_ptr(), &mut n) == 0 { s(&b) } else { t.into() } }
    }
    fn prop(&self, k: &str) -> String { let mut n = 1024u32; let mut b = vec![0u16; 1024]; unsafe { MsiGetPropertyW(self.h.0, w(k).as_ptr(), b.as_mut_ptr(), &mut n); } s(&b) }
    fn cond(&self, c: &str) -> bool { c.is_empty() || unsafe { MsiEvaluateConditionW(self.h.0, w(c).as_ptr()) } != MSICONDITION_FALSE }
}

/// `msiexec` command line -> package and PROPERTY=value pairs
pub fn parse_cmd(c: &str) -> (Option<String>, Vec<(String, String)>, bool) {
    let mut toks = vec![]; let mut cur = String::new(); let mut q = false;
    for ch in c.chars() { if ch == '"' { q = !q } else if ch.is_whitespace() && !q { if !cur.is_empty() { toks.push(std::mem::take(&mut cur)); } } else { cur.push(ch) } }
    if !cur.is_empty() { toks.push(cur); }
    let (mut pkg, mut props, mut other) = (None, vec![], false); let mut it = toks.into_iter().peekable();
    while let Some(t) = it.next() {
        let l = lc(&t).replace('-', "/");
        if l == "/i" || l == "/package" || l == "/a" { pkg = it.next(); }
        else if l.starts_with("/i") && l.ends_with(".msi") { pkg = Some(t[2..].into()); }
        else if l.starts_with("/x") || l.starts_with("/uninstall") || l.starts_with("/p") || l.starts_with("/update") || l.starts_with("/f") { other = true; it.next(); }
        else if l == "/l" || l.starts_with("/l*") || l.starts_with("/log") || l.starts_with("/le") || l.starts_with("/li") || l.starts_with("/lv") { it.next(); }
        else if !t.starts_with('/') { if let Some((k, v)) = t.split_once('=') { props.push((k.into(), v.into())); } else if l.ends_with(".msi") { pkg = Some(t); } }
    }
    (pkg, props, other)
}

/// Entry point for the capture layer, which routes msiexec here.
pub fn from_command_line(c: &str) -> i32 {
    let root = PathBuf::from(env("PC_ROOT")); let (pkg, props, other) = parse_cmd(c);
    let Some(pkg) = pkg else { return if other { 0 } else { 1639 } };
    // bundles unpack their packages into folders that exist only inside the portable folder
    let at = Vfs::new(&root).inside(&pkg).filter(|p| p.is_file()).unwrap_or_else(|| PathBuf::from(&pkg));
    match apply(&at, &root, &props, &|_, _| true) { Ok(()) => 0, Err(e) => { log(&root, "msi-error", &e); 1603 } }
}

pub fn apply(pkg: &Path, root: &Path, props: &[(String, String)], progress: &dyn Fn(u32, &str) -> bool) -> Result<(), String> {
    let vfs = Vfs::new(root); std::fs::create_dir_all(root.join("Data")).map_err(|e| e.to_string())?;
    unsafe { MsiSetInternalUI(INSTALLUILEVEL_NONE, std::ptr::null_mut()); }
    let mut h = 0; let e = unsafe { MsiOpenPackageExW(wp(pkg).as_ptr(), 1 /* ignore machine state */, &mut h) };
    if e != 0 { return Err(format!("MsiOpenPackage {e}")); }
    let en = Engine { h: H(h) }; let db = H(unsafe { MsiGetActiveDatabase(en.h.0) });
    let set = |k: &str, v: &str| unsafe { MsiSetPropertyW(en.h.0, w(k).as_ptr(), w(v).as_ptr()); };
    set("ALLUSERS", "1"); set("Privileged", "1"); set("AdminUser", "1");
    for (k, v) in props { if k.chars().any(|c| c.is_lowercase()) { continue; } set(k, v); }
    // simple property assignments (custom action types 35 and 51) decide where many packages install
    let ca: HashMap<String, (u32, String, String)> = rows(db.0, "Action,Type,Source,Target", "CustomAction").into_iter().map(|r| (r[0].clone(), (r[1].parse().unwrap_or(0), r[2].clone(), r[3].clone()))).collect();
    let mut seq = rows(db.0, "Action,Condition,Sequence", "InstallExecuteSequence"); seq.sort_by_key(|r| r[2].parse::<i32>().unwrap_or(0));
    let mut scripts = 0;
    for a in ["CostInitialize", "FileCost"] { unsafe { MsiDoActionW(en.h.0, w(a).as_ptr()); } }
    let mut costed = false;
    for r in &seq {
        if r[0] == "CostFinalize" { unsafe { MsiDoActionW(en.h.0, w("CostFinalize").as_ptr()); } costed = true; continue; }
        if let Some((t, src, tgt)) = ca.get(&r[0]) {
            if !en.cond(&r[1]) { continue; }
            match t & 0x3f { 51 => set(src, &en.fmt(tgt)), 35 if costed => unsafe { MsiSetTargetPathW(en.h.0, w(src).as_ptr(), w(&en.fmt(tgt)).as_ptr()); }, 35 => set(src, &en.fmt(tgt)), 19 => {}, _ => scripts += 1 }
        }
    }
    if !costed { unsafe { MsiDoActionW(en.h.0, w("CostFinalize").as_ptr()); } }
    let lvl = en.prop("INSTALLLEVEL").parse().unwrap_or(1).max(1); unsafe { MsiSetInstallLevel(en.h.0, lvl); }
    if scripts > 0 { log(root, "msi-actions", &scripts.to_string()); }

    let comps = rows(db.0, "Component,Directory_,Attributes,KeyPath", "Component");
    let mut dir_of: HashMap<&str, &str> = HashMap::new(); let mut key_of: HashMap<&str, &str> = HashMap::new();
    // A component is wanted when one of its features is installed and its condition holds. The state of the component
    // itself is no guide: it is "nothing to do" whenever a newer copy of the file already exists on this computer.
    let mut on: HashMap<String, bool> = HashMap::new(); let mut feat: HashMap<String, bool> = HashMap::new();
    for r in rows(db.0, "Feature_,Component_", "FeatureComponents") { if en.feature(&r[0]) { feat.insert(r[1].clone(), true); } }
    for r in rows(db.0, "Component,Condition", "Component") { on.insert(r[0].clone(), feat.contains_key(&r[0]) && en.cond(&r[1])); }
    let all = !on.values().any(|v| *v);                                  // costing unavailable: take everything
    for c in &comps { key_of.insert(&c[0], &c[3]); if all || on.get(&c[0]) == Some(&true) { dir_of.insert(&c[0], &c[1]); } }
    let mut paths: HashMap<String, Option<String>> = HashMap::new();
    let mut target = |d: &str| -> Option<String> { paths.entry(d.to_string()).or_insert_with(|| en.path(d)).clone() };

    // files, grouped by cabinet
    let long = |n: &str| n.rsplit('|').next().unwrap_or(n).to_string();
    let mut want: HashMap<String, PathBuf> = HashMap::new(); let mut real: HashMap<String, String> = HashMap::new(); let mut loose = vec![]; let mut seqs: Vec<i32> = vec![];
    let word_nc = { let mut si = 0; let mut v = 0; let mut t = 0; let mut n = 0u32; let mut ft: FILETIME = unsafe { std::mem::zeroed() }; unsafe { MsiGetSummaryInformationW(db.0, std::ptr::null(), 0, &mut si); MsiSummaryInfoGetPropertyW(si, 15, &mut t, &mut v, &mut ft, std::ptr::null_mut(), &mut n); MsiCloseHandle(si); } v & 2 == 0 };
    for f in rows(db.0, "File,Component_,FileName,Attributes,Sequence", "File") {
        let Some(d) = dir_of.get(f[1].as_str()) else { continue }; let Some(t) = target(d) else { continue };
        let full = format!("{}\\{}", t.trim_end_matches('\\'), long(&f[2])); let Some(p) = vfs.inside(&full) else { continue };
        let at: u32 = f[3].parse().unwrap_or(0);
        if at & 0x2000 != 0 || (word_nc && at & 0x4000 == 0) { loose.push((d.to_string(), long(&f[2]), p.clone())); } else { want.insert(f[0].clone(), p.clone()); seqs.push(f[4].parse().unwrap_or(0)); }
        real.insert(f[0].clone(), full);
    }
    if want.is_empty() && loose.is_empty() && !root.join("Data\\capture.log").exists() { return Err("no files".into()); }   // inside a bundle such packages are normal
    let total = want.len() + loose.len(); let base = pkg.parent().unwrap_or(Path::new("."));
    let mut ctx = Cab { want, done: 0, total, base: base.into(), progress };
    let tmp = std::env::temp_dir().join(format!("pcmsi{}", std::process::id())); std::fs::create_dir_all(&tmp).ok();
    let mut media = rows(db.0, "LastSequence,Cabinet", "Media"); media.sort_by_key(|m| m[0].parse::<i32>().unwrap_or(0));
    let mut res = Ok(()); let mut from = 0;
    for m in &media {
        let last: i32 = m[0].parse().unwrap_or(0); let used = seqs.iter().any(|q| *q > from && *q <= last); from = last;
        if m[1].is_empty() || !used { continue; }
        let cab = if let Some(n) = m[1].strip_prefix('#') { let o = tmp.join("x.cab"); if !dump_stream(db.0, n, &o) { res = Err(format!("cabinet {n}")); break; } o } else { base.join(&m[1]) };
        if !cab.exists() { res = Err(format!("missing {}", m[1])); break; }
        if let Err(e) = ctx.extract(&cab) { res = Err(e); break; }
    }
    std::fs::remove_dir_all(&tmp).ok(); res?;
    if !loose.is_empty() {
        let dirs: HashMap<String, (String, String)> = rows(db.0, "Directory,Directory_Parent,DefaultDir", "Directory").into_iter().map(|r| (r[0].clone(), (r[1].clone(), r[2].clone()))).collect();
        for (d, n, p) in loose {
            let mut parts = vec![n]; let mut c = d; let mut g = 0;
            while let Some((up, def)) = dirs.get(&c) { if up.is_empty() || *up == c || g > 60 { break; } let src = long(def.rsplit(':').next().unwrap_or(def)); if src != "." { parts.push(src); } c = up.clone(); g += 1; }
            parts.reverse(); let from = base.join(parts.join("\\")); if let Some(q) = p.parent() { std::fs::create_dir_all(q).ok(); }
            std::fs::copy(&from, &p).map_err(|e| format!("{}: {e}", from.display()))?; ctx.done += 1;
            if !progress((ctx.done * 100 / total) as u32, &p.file_name().unwrap_or_default().to_string_lossy()) { return Err("cancel".into()); }
        }
    }
    if ctx.done == 0 && total > 0 { return Err("nothing extracted".into()); }

    let hive = Key::hive(root).map_err(|e| format!("registry {e}"))?;
    let put = |rt: i32, key: &str, name: &str, ty: u32, d: Option<&[u8]>| {
        let base = match rt { 0 => "HKLM\\Software\\Classes\\", 1 => "HKCU\\", -1 | 2 => "HKLM\\", _ => return };
        let key = key.replace("\\Wow6432Node", "").replace("\\WOW6432Node", "");
        if let (Some(k), Some(d)) = (hive.create(&format!("{base}{key}")), d) { k.set(name, ty, d); }
    };
    let ws = |t: &str| -> Vec<u8> { w(t).iter().flat_map(|c| c.to_le_bytes()).collect() };
    for r in rows(db.0, "Root,Key,Name,Value,Component_", "Registry") {
        if !dir_of.contains_key(r[4].as_str()) { continue; }
        let rt: i32 = r[0].parse().unwrap_or(9); let key = en.fmt(&r[1]); let name = en.fmt(&r[2]); let v = &r[3];
        if name == "*" || name == "-" || (name == "+" && v.is_empty()) { put(rt, &key, "", 0, None); continue; }
        if v.contains("[~]") { let mut b: Vec<u8> = v.split("[~]").filter(|x| !x.is_empty()).flat_map(|x| ws(&en.fmt(x))).collect(); b.extend([0, 0]); put(rt, &key, &name, REG_MULTI_SZ, Some(&b)); continue; }
        let v = en.fmt(v);
        if let Some(x) = v.strip_prefix("#x") { let b: Vec<u8> = x.as_bytes().chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect(); put(rt, &key, &name, REG_BINARY, Some(&b)); }
        else if let Some(x) = v.strip_prefix("#%") { put(rt, &key, &name, REG_EXPAND_SZ, Some(&ws(x))); }
        else if let Some(x) = v.strip_prefix("##") { put(rt, &key, &name, REG_SZ, Some(&ws(&format!("#{x}")))); }
        else if let Some(Ok(n)) = v.strip_prefix('#').map(|x| x.parse::<i64>()) { put(rt, &key, &name, REG_DWORD, Some(&(n as u32).to_le_bytes())); }
        else { put(rt, &key, &name, REG_SZ, Some(&ws(&v))); }
    }
    for r in rows(db.0, "CLSID,Context,Component_,ProgId_Default,Description,Argument", "Class") {
        let Some(f) = key_of.get(r[2].as_str()).and_then(|k| real.get(*k)) else { continue };
        put(0, &format!("CLSID\\{}", r[0]), "", REG_SZ, Some(&ws(&r[4]))); put(0, &format!("CLSID\\{}\\{}", r[0], r[1]), "", REG_SZ, Some(&ws(f)));
        if !r[3].is_empty() { put(0, &format!("CLSID\\{}\\ProgID", r[0]), "", REG_SZ, Some(&ws(&r[3]))); put(0, &format!("{}\\CLSID", r[3]), "", REG_SZ, Some(&ws(&r[0]))); }
    }
    for r in rows(db.0, "Name,ServiceType,Component_", "ServiceInstall") { if dir_of.contains_key(r[2].as_str()) { let t: u32 = r[1].parse().unwrap_or(16); log(root, if t & 3 != 0 { "driver" } else { "service" }, &format!("{}|{}", r[0], key_of.get(r[2].as_str()).and_then(|k| real.get(*k)).cloned().unwrap_or_default())); } }
    for r in rows(db.0, "Name,Value,Component_", "Environment") {
        let n = r[0].trim_start_matches(['=', '+', '-', '!', '*']); if dir_of.contains_key(r[2].as_str()) && !n.eq_ignore_ascii_case("path") && !r[1].contains("[~]") { ini_set(&root.join("Runtime\\app.ini"), "Environment", n, &en.fmt(&r[1])); }
    }
    for r in rows(db.0, "Directory_,Component_", "CreateFolder") { if dir_of.contains_key(r[1].as_str()) { if let Some(p) = target(&r[0]).and_then(|t| vfs.inside(t.trim_end_matches('\\'))) { std::fs::create_dir_all(p).ok(); } } }
    let mut sc = String::new();
    for r in rows(db.0, "Name,Component_,Target,Arguments,WkDir,Directory_", "Shortcut") {
        if !dir_of.contains_key(r[1].as_str()) { continue; }
        let t = if r[2].contains('[') { en.fmt(&r[2]) } else { match key_of.get(r[1].as_str()).and_then(|k| real.get(*k)) { Some(f) => f.clone(), None => continue } };
        let wd = if r[4].is_empty() { String::new() } else { target(&r[4]).unwrap_or_default() };
        sc += &format!("{}\t{t}\t{}\t{wd}\n", long(&r[0]), en.fmt(&r[3]));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(shortcuts_file(root)) { let _ = f.write_all(sc.as_bytes()); }
    log(root, "msi-applied", &en.prop("ProductName")); Ok(())
}

fn dump_stream(db: u32, name: &str, out: &Path) -> bool {
    unsafe {
        let mut v = 0; if MsiDatabaseOpenViewW(db, w(&format!("SELECT `Data` FROM `_Streams` WHERE `Name`='{name}'")).as_ptr(), &mut v) != 0 { return false; }
        let v = H(v); MsiViewExecute(v.0, 0); let mut r = 0; if MsiViewFetch(v.0, &mut r) != 0 { return false; } let r = H(r);
        let Ok(mut f) = std::fs::File::create(out) else { return false }; let mut b = vec![0u8; 1 << 18];
        loop { let mut n = b.len() as u32; if MsiRecordReadStream(r.0, 1, b.as_mut_ptr(), &mut n) != 0 { return false; } if n == 0 { return true; } if f.write_all(&b[..n as usize]).is_err() { return false; } }
    }
}

struct Cab<'a> { want: HashMap<String, PathBuf>, done: usize, total: usize, base: PathBuf, progress: &'a dyn Fn(u32, &str) -> bool }
#[repr(C)] struct FileInCabinet { name: *const u16, size: u32, err: u32, date: u16, time: u16, attr: u16, target: [u16; 260] }
#[repr(C)] struct CabInfo { path: *const u16, file: *const u16, disk: *const u16, set: u16, num: u16 }
type Cb = unsafe extern "system" fn(*mut Cab<'_>, u32, usize, usize) -> u32;
unsafe extern "system" fn on_cab(c: *mut Cab<'_>, code: u32, p1: usize, p2: usize) -> u32 {
    let c = &mut *c;
    match code {
        0x11 => { // SPFILENOTIFY_FILEINCABINET
            let f = &mut *(p1 as *mut FileInCabinet); let mut n = 0; while *f.name.add(n) != 0 { n += 1; }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(f.name, n));
            let Some(p) = c.want.get(&name) else { return 2 }; // skip
            if let Some(d) = p.parent() { std::fs::create_dir_all(d).ok(); }
            let t = wp(p); if t.len() > 259 { return 2; } f.target[..t.len()].copy_from_slice(&t);
            c.done += 1; if !(c.progress)((c.done * 100 / c.total.max(1)) as u32, &p.file_name().unwrap_or_default().to_string_lossy()) { return 0; }
            1
        }
        0x12 => { // SPFILENOTIFY_NEEDNEWCABINET
            let i = &*(p1 as *const CabInfo); let mut n = 0; while *i.file.add(n) != 0 { n += 1; }
            let f = String::from_utf16_lossy(std::slice::from_raw_parts(i.file, n));
            if !c.base.join(&f).exists() { return ERROR_FILE_NOT_FOUND; }
            let b = wp(&c.base); std::ptr::copy_nonoverlapping(b.as_ptr(), p2 as *mut u16, b.len().min(259)); 0
        }
        _ => 0,
    }
}
impl Cab<'_> {
    fn extract(&mut self, cab: &Path) -> Result<(), String> {
        unsafe {
            let m = LoadLibraryW(w("setupapi.dll").as_ptr()); let f = GetProcAddress(m, b"SetupIterateCabinetW\0".as_ptr()).ok_or("setupapi")?;
            let f: unsafe extern "system" fn(*const u16, u32, Cb, *mut Cab<'_>) -> i32 = std::mem::transmute(f);
            if f(wp(cab).as_ptr(), 0, on_cab, self) == 0 { return Err(format!("cabinet error {}", GetLastError())); }
        }
        Ok(())
    }
}
