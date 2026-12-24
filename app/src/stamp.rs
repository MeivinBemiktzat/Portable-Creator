//! Gives the launcher the icon and the name of the application it starts.
use crate::win::*;
use std::path::Path;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::LibraryLoader::*;

unsafe extern "system" fn first(_: HMODULE, _: *const u16, name: *const u16, out: isize) -> i32 {
    let o = &mut *(out as *mut Vec<u16>);
    if (name as usize) >> 16 == 0 { *o = vec![0, name as usize as u16]; } else { let mut n = 0; while *name.add(n) != 0 { n += 1; } *o = std::slice::from_raw_parts(name, n + 1).to_vec(); }
    0
}
unsafe fn res(m: HMODULE, ty: usize, name: *const u16) -> Option<Vec<u8>> {
    let r = FindResourceW(m, name, ty as *const u16); if r.is_null() { return None; }
    let n = SizeofResource(m, r) as usize; let p = LockResource(LoadResource(m, r)) as *const u8; if p.is_null() { return None; }
    Some(std::slice::from_raw_parts(p, n).to_vec())
}
/// RT_GROUP_ICON directory and its images
pub fn icon(exe: &Path) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    unsafe {
        let m = LoadLibraryExW(wp(exe).as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE); if m.is_null() { return None; }
        let mut nm: Vec<u16> = vec![]; EnumResourceNamesW(m, 14 as *const u16, Some(first), &mut nm as *mut _ as isize);
        let r = (|| {
            if nm.is_empty() { return None; }
            let id = if nm[0] == 0 { nm[1] as usize as *const u16 } else { nm.as_ptr() };
            let mut g = res(m, 14, id)?; let n = u16::from_le_bytes([*g.get(4)?, *g.get(5)?]) as usize; let mut im = vec![];
            for i in 0..n { let o = 6 + i * 14 + 12; let id = u16::from_le_bytes([*g.get(o)?, *g.get(o + 1)?]); im.push(res(m, 3, id as usize as *const u16)?); g[o..o + 2].copy_from_slice(&((i + 1) as u16).to_le_bytes()); }
            Some((g, im))
        })();
        FreeLibrary(m); r
    }
}
fn node(key: &str, value: Option<&str>, raw: &[u8], text: bool, kids: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 6]; let pad = |b: &mut Vec<u8>| while b.len() % 4 != 0 { b.push(0) };
    b.extend(w(key).iter().flat_map(|c| c.to_le_bytes())); pad(&mut b);
    let vl = match value { Some(v) => { let v = w(v); b.extend(v.iter().flat_map(|c| c.to_le_bytes())); v.len() } None => { b.extend(raw); raw.len() } };
    for k in kids { pad(&mut b); b.extend(k); }
    let n = b.len() as u16; b[0..2].copy_from_slice(&n.to_le_bytes()); b[2..4].copy_from_slice(&(vl as u16).to_le_bytes()); b[4] = text as u8; b
}
fn version_block(name: &str, ver: &str) -> Vec<u8> {
    let p: Vec<u16> = ver.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse().unwrap_or(0)).chain([0; 4]).take(4).collect();
    let (hi, lo) = ((p[0] as u32) << 16 | p[1] as u32, (p[2] as u32) << 16 | p[3] as u32);
    let f: Vec<u8> = [0xFEEF04BDu32, 0x10000, hi, lo, hi, lo, 0x3f, 0, 0x40004, 1, 0, 0, 0].iter().flat_map(|x| x.to_le_bytes()).collect();
    let s = |k: &str, v: &str| node(k, Some(v), &[], true, &[]);
    let t = node("040904b0", None, &[], true, &[s("FileDescription", &format!("{name} (Portable)")), s("ProductName", &format!("{name} Portable")), s("FileVersion", ver), s("ProductVersion", ver), s("Comments", "Launcher made by Portable Creator")]);
    node("VS_VERSION_INFO", None, &f, false, &[node("StringFileInfo", None, &[], true, &[t]), node("VarFileInfo", None, &[], true, &[node("Translation", None, &[9, 4, 0xB0, 4], false, &[])])])
}
/// Cosmetic only: a failure leaves the plain launcher, which works the same.
pub fn stamp(launcher: &Path, exe: &Path, name: &str, ver: &str) -> bool {
    let ic = icon(exe).filter(|i| !i.1.is_empty());
    for _ in 0..5 {                                                       // a virus scanner may hold the new file for a moment
        let ok = unsafe {
            let h = BeginUpdateResourceW(wp(launcher).as_ptr(), 0); if h.is_null() { false } else {
                let put = |ty: usize, id: usize, lang: u16, d: &[u8]| UpdateResourceW(h, ty as _, id as _, lang, d.as_ptr() as _, d.len() as u32);
                if let Some((g, im)) = &ic { for (i, d) in im.iter().enumerate() { put(3, i + 1, 0x409, d); } put(14, 1, 0x409, g); }
                let v = version_block(name, if ver.is_empty() { "1.0.0" } else { ver }); put(16, 1, 0x409, &v);
                EndUpdateResourceW(h, 0) != 0
            }
        };
        if ok { return true; }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    false
}
