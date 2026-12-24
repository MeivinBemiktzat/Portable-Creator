//! Small helpers above the raw Windows API.
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Registry::*;

pub fn w(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
pub fn wp(p: &Path) -> Vec<u16> { use std::os::windows::ffi::OsStrExt; p.as_os_str().encode_wide().chain(Some(0)).collect() }
pub fn s(b: &[u16]) -> String { let n = b.iter().position(|&c| c == 0).unwrap_or(b.len()); String::from_utf16_lossy(&b[..n]) }
pub fn env(k: &str) -> String { std::env::var(k).unwrap_or_default() }
pub fn lc(p: &str) -> String { p.to_lowercase() }

/// Strip a path prefix that ends on a component, ignoring case.
pub fn under<'a>(p: &'a str, base: &str) -> Option<&'a str> {
    let base = base.trim_end_matches('\\');
    if base.is_empty() || p.len() < base.len() || !p.is_char_boundary(base.len()) { return None; }
    let (a, b) = p.split_at(base.len());
    (a.eq_ignore_ascii_case(base) || lc(a) == lc(base)).then_some(b).filter(|b| b.is_empty() || b.starts_with('\\'))
}

/// Every file below `dir` (iterative, ignores links).
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![]; let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() { Ok(t) if t.is_symlink() => {} Ok(t) if t.is_dir() => todo.push(e.path()), Ok(_) => out.push(e.path()), _ => {} }
        }
    }
    out
}

pub struct Version { pub product: String, pub company: String, pub description: String, pub version: String }
pub fn version(p: &Path) -> Version {
    let mut r = Version { product: String::new(), company: String::new(), description: String::new(), version: String::new() };
    unsafe {
        let f = wp(p); let n = GetFileVersionInfoSizeW(f.as_ptr(), std::ptr::null_mut());
        if n == 0 { return r; }
        let mut b = vec![0u8; n as usize];
        if GetFileVersionInfoW(f.as_ptr(), 0, n, b.as_mut_ptr() as _) == 0 { return r; }
        let mut ptr = std::ptr::null_mut(); let mut len = 0u32; let mut langs = vec![];
        if VerQueryValueW(b.as_ptr() as _, w("\\VarFileInfo\\Translation").as_ptr(), &mut ptr, &mut len) != 0 && len >= 4 {
            let q = ptr as *const u16; for i in 0..(len / 4) as usize { langs.push(format!("{:04x}{:04x}", q.add(i * 2).read_unaligned(), q.add(i * 2 + 1).read_unaligned())); }
        }
        langs.extend(["040904b0", "040904e4", "000004b0", "00000000"].map(String::from));
        let get = |k: &str| -> String {
            for l in &langs {
                let mut ptr = std::ptr::null_mut(); let mut len = 0u32;
                if VerQueryValueW(b.as_ptr() as _, w(&format!("\\StringFileInfo\\{l}\\{k}")).as_ptr(), &mut ptr, &mut len) != 0 && len > 0 {
                    let v = s(std::slice::from_raw_parts(ptr as *const u16, len as usize)).trim().to_string(); if !v.is_empty() { return v; }
                }
            }
            String::new()
        };
        r.product = get("ProductName"); r.company = get("CompanyName"); r.description = get("FileDescription");
        r.version = get("ProductVersion"); if r.version.is_empty() { r.version = get("FileVersion"); }
    }
    r
}

/* ------------------------------------------------------------- registry */

pub struct Key(pub HKEY);
impl Drop for Key { fn drop(&mut self) { unsafe { RegCloseKey(self.0); } } }
impl Key {
    /// Private registry of a portable folder (Data\registry.dat).
    pub fn hive(root: &Path) -> Result<Key, u32> {
        let mut k: HKEY = std::ptr::null_mut();
        if let Ok(t) = std::env::var("PC_REGKEY") { return Key(HKEY_CURRENT_USER).leak().create(&t).ok_or(1); }
        let fresh = !root.join("Data\\registry.dat").exists();
        let e = unsafe { RegLoadAppKeyW(wp(&root.join("Data\\registry.dat")).as_ptr(), &mut k, KEY_ALL_ACCESS, 0, 0) };
        if e == 0 { let k = Key(k); if fresh { k.open_to_all(false); } Ok(k) } else { Err(e) }
    }
    /// Accounts differ between computers, so the private registry must not be tied to the one that created it.
    pub fn open_to_all(&self, deep: bool) {
        use windows_sys::Win32::Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, DACL_SECURITY_INFORMATION};
        unsafe {
            let mut sd = std::ptr::null_mut(); if ConvertStringSecurityDescriptorToSecurityDescriptorW(w("D:P(A;CI;KA;;;WD)(A;CI;KR;;;AC)").as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 { return; }
            fn go(k: &Key, sd: *mut core::ffi::c_void, deep: bool) { unsafe { RegSetKeySecurity(k.0, DACL_SECURITY_INFORMATION, sd); } if deep { for s in k.subkeys() { let mut h: HKEY = std::ptr::null_mut(); if unsafe { RegOpenKeyExW(k.0, w(&s).as_ptr(), 0, KEY_ALL_ACCESS, &mut h) } == 0 { go(&Key(h), sd, true); } } } }
            go(self, sd, deep); windows_sys::Win32::Foundation::LocalFree(sd);
        }
    }
    fn leak(self) -> std::mem::ManuallyDrop<Key> { std::mem::ManuallyDrop::new(self) }
    pub fn root(h: HKEY) -> std::mem::ManuallyDrop<Key> { Key(h).leak() }
    pub fn create(&self, p: &str) -> Option<Key> {
        let mut k: HKEY = std::ptr::null_mut();
        (unsafe { RegCreateKeyExW(self.0, w(p).as_ptr(), 0, std::ptr::null(), 0, KEY_ALL_ACCESS, std::ptr::null(), &mut k, std::ptr::null_mut()) } == 0).then_some(Key(k))
    }
    pub fn open(&self, p: &str, sam: u32) -> Option<Key> {
        let mut k: HKEY = std::ptr::null_mut();
        (unsafe { RegOpenKeyExW(self.0, w(p).as_ptr(), 0, KEY_READ | sam, &mut k) } == 0).then_some(Key(k))
    }
    pub fn subkeys(&self) -> Vec<String> {
        let mut v = vec![];
        for i in 0.. { let mut b = [0u16; 260]; let mut n = 260u32;
            if unsafe { RegEnumKeyExW(self.0, i, b.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 { break; }
            v.push(s(&b)); }
        v
    }
    pub fn set(&self, name: &str, ty: u32, d: &[u8]) { unsafe { RegSetValueExW(self.0, w(name).as_ptr(), 0, ty, d.as_ptr(), d.len() as u32); } }
    pub fn get_str(&self, name: &str) -> Option<String> {
        let mut b = vec![0u16; 2048]; let mut n = 4096u32; let mut t = 0;
        (unsafe { RegQueryValueExW(self.0, w(name).as_ptr(), std::ptr::null(), &mut t, b.as_mut_ptr() as _, &mut n) } == 0 && (t == REG_SZ || t == REG_EXPAND_SZ)).then(|| s(&b[..(n as usize / 2).min(2048)]))
    }
}

/// The file is created as UTF-16, otherwise Windows would lose Hebrew folder names.
pub fn ini_set(file: &Path, sec: &str, key: &str, val: &str) {
    if !file.exists() { std::fs::write(file, [0xFF, 0xFE]).ok(); }
    unsafe { windows_sys::Win32::System::WindowsProgramming::WritePrivateProfileStringW(w(sec).as_ptr(), w(key).as_ptr(), w(val).as_ptr(), wp(file).as_ptr()); }
}
pub fn ini_get(file: &Path, sec: &str, key: &str) -> String {
    let mut b = vec![0u16; 2048]; unsafe { windows_sys::Win32::System::WindowsProgramming::GetPrivateProfileStringW(w(sec).as_ptr(), w(key).as_ptr(), w("").as_ptr(), b.as_mut_ptr(), 2048, wp(file).as_ptr()); } s(&b)
}
pub fn is64() -> bool {
    std::env::var("ProgramW6432").is_ok()
}
pub fn os_version() -> String {
    Key::root(HKEY_LOCAL_MACHINE).open("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", KEY_WOW64_64KEY)
        .map(|k| format!("{} build {}", k.get_str("ProductName").unwrap_or_default(), k.get_str("CurrentBuild").unwrap_or_default())).unwrap_or_default()
}

/// Can programs that are not Unicode read this path on this computer?
pub fn ansi(p: &Path) -> bool {
    let s = wp(p); let mut lost = 0;
    unsafe { windows_sys::Win32::Globalization::WideCharToMultiByte(0, 0x400 /* no best fit */, s.as_ptr(), -1, std::ptr::null_mut(), 0, std::ptr::null(), &mut lost) }; lost == 0
}
