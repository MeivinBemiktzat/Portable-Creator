//! Recognises installer technologies in order to run them silently.
use crate::win::*;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind { Msi, Inno, Nsis, Burn, InstallShield, Squirrel, Advanced, Wise, SevenZip, IExpress, InstallAware, SetupFactory, BitRock, Install4j, Unknown }
impl Kind {
    pub fn name(self) -> &'static str { match self {
        Kind::Msi => "Windows Installer (MSI)", Kind::Inno => "Inno Setup", Kind::Nsis => "NSIS", Kind::Burn => "WiX Bundle", Kind::InstallShield => "InstallShield",
        Kind::Squirrel => "Squirrel", Kind::Advanced => "Advanced Installer", Kind::Wise => "Wise", Kind::SevenZip => "7-Zip SFX", Kind::IExpress => "IExpress",
        Kind::InstallAware => "InstallAware", Kind::SetupFactory => "Setup Factory", Kind::BitRock => "InstallBuilder", Kind::Install4j => "install4j", Kind::Unknown => "EXE" } }
    /// Command line for an unattended installation; None = show the installer's own window.
    pub fn silent(self) -> Option<&'static str> { Some(match self {
        Kind::Inno => "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOCANCEL", Kind::Nsis => "/S", Kind::Burn => "/quiet /norestart", Kind::InstallShield => "/s /v\"/qn REBOOT=ReallySuppress\"",
        Kind::Squirrel => "--silent", Kind::Advanced => "/exenoui /qn", Kind::Wise => "/s", Kind::InstallAware => "/s", Kind::SetupFactory => "/S", Kind::BitRock => "--mode unattended", Kind::Install4j => "-q",
        Kind::Msi => "", Kind::SevenZip | Kind::IExpress | Kind::Unknown => return None }) }
}
#[derive(Clone)]
pub struct Info { pub kind: Kind, /* the name is only the file name */ pub guessed: bool, pub name: String, pub version: String, pub company: String, pub size: u64, pub needs64: bool }

fn has(b: &[u8], n: &[u8]) -> bool { let f = n[0]; b.windows(n.len()).any(|x| x[0] == f && x == n) }
fn wide(s: &str) -> Vec<u8> { s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect() }

pub fn detect(p: &Path) -> Result<Info, String> {
    let mut f = std::fs::File::open(p).map_err(|e| e.to_string())?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    let mut head = vec![0u8; size.min(3 << 20) as usize]; f.read_exact(&mut head).map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; size.min(64 << 10) as usize]; f.seek(SeekFrom::End(-(tail.len() as i64))).ok(); f.read_exact(&mut tail).ok();
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        let (name, version, company, x64) = crate::msi::summary(p).ok_or("msi")?;
        return Ok(Info { kind: Kind::Msi, guessed: false, name, version, company, size, needs64: x64 });
    }
    if !head.starts_with(b"MZ") { return Err("format".into()); }
    let v = version(p); let desc = lc(&format!("{} {}", v.description, v.product));
    let k = if has(&head, b"Inno Setup") || has(&head, &wide("Inno Setup")) || has(&head, b"rDlPtS") { Kind::Inno }
        else if has(&head, b"NullsoftInst") || has(&head, b"Nullsoft.NSIS") { Kind::Nsis }
        else if has(&head[..head.len().min(4096)], b".wixburn") { Kind::Burn }
        else if has(&head, &wide("Squirrel")) && has(&head, &wide("Update.exe")) { Kind::Squirrel }
        else if has(&tail, b"ADVINSTSFX") || has(&head, &wide("Advanced Installer")) { Kind::Advanced }
        else if has(&head, &wide("InstallShield")) || has(&head, b"InstallShield") { Kind::InstallShield }
        else if has(&head, b"WiseMain") || has(&head, b"Wise Installation") { Kind::Wise }
        else if has(&head, b"InstallAware") || has(&head, &wide("InstallAware")) { Kind::InstallAware }
        else if has(&head, b"Setup Factory") || has(&head, &wide("Setup Factory")) { Kind::SetupFactory }
        else if has(&head, b"BitRock") || has(&tail, b"BitRock") { Kind::BitRock }
        else if has(&head, b"install4j") || has(&head, &wide("install4j")) { Kind::Install4j }
        else if desc.contains("7-zip installer") { Kind::Nsis } // Igor Pavlov's installer shares the /S switch
        else if has(&head, b"wextract") || has(&head, &wide("wextract")) { Kind::IExpress }
        else if has(&head, b"7z\xBC\xAF\x27\x1C") { Kind::SevenZip }
        else { Kind::Unknown };
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name = clean_name(if v.product.is_empty() { &stem } else { &v.product }, &stem);
    let e = u32::from_le_bytes(head.get(0x3c..0x40).and_then(|b| b.try_into().ok()).unwrap_or([0; 4])) as usize;
    let needs64 = head.get(e + 4..e + 6) == Some(&[0x64, 0x86]);
    Ok(Info { kind: k, guessed: v.product.is_empty() || k == Kind::Squirrel || k == Kind::SevenZip, name, version: if k == Kind::SevenZip { String::new() } else { v.version.clone() }.replace(", ", ".").replace(',', "."), company: v.company, size, needs64 })
}

/// "Foo 1.2 Setup" -> "Foo"
pub fn clean_name(n: &str, fallback: &str) -> String {
    let words: Vec<&str> = n.split([' ', '_']).filter(|x| !x.is_empty()).collect();
    let drop = |x: &str| { let l = lc(x.trim_matches(|c: char| "()[]-,".contains(c)));
        l.is_empty() || ["setup", "installer", "install", "installation", "x64", "x86", "64-bit", "32-bit", "win64", "win32", "version", "bootstrapper", "edition", "release", "stable", "for", "windows", "user", "sfx"].contains(&l.as_str())
        || (l.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()) && l.contains('.')) };
    let mut k = words.len(); while k > 1 && drop(words[k - 1]) && !(k == 2 && lc(words[0]) == "inno") { k -= 1; }
    let r: String = words[..k].join(" ").chars().map(|c| if "\\/:*?\"<>|".contains(c) || c < ' ' { ' ' } else { c }).collect();
    let r = r.trim().trim_end_matches('.').to_string();
    if r.len() < 2 || drop(&r) { let f = fallback.split(['-', '_', ' ']).next().unwrap_or("App"); if f.len() > 1 { f.into() } else { "App".into() } } else { r }
}
