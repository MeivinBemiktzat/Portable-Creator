//! Reads what is needed from an executable: architecture, subsystem, imports, .NET.
use std::path::Path;

#[derive(Default, Clone)]
pub struct Pe { pub x64: bool, pub gui: bool, pub imports: Vec<String> }

pub fn read(p: &Path) -> Option<Pe> { parse(&std::fs::read(p).ok()?) }
pub fn parse(b: &[u8]) -> Option<Pe> {
    let u16_ = |o: usize| b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_ = |o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    if b.get(..2)? != b"MZ" { return None; }
    let e = u32_(0x3c)? as usize; if b.get(e..e + 4)? != b"PE\0\0" { return None; }
    let (mach, ns, optsz) = (u16_(e + 4)?, u16_(e + 6)? as usize, u16_(e + 20)? as usize);
    let o = e + 24; let plus = u16_(o)? == 0x20b; let dirs = o + if plus { 112 } else { 96 };
    let mut r = Pe { x64: mach == 0x8664, gui: u16_(o + 68)? == 2, imports: vec![] };
    let off = |rva: u32| -> Option<usize> { (0..ns).find_map(|i| { let s = o + optsz + i * 40; let (vs, va, rs, rp) = (u32_(s + 8)?, u32_(s + 12)?, u32_(s + 16)?, u32_(s + 20)?); (rva >= va && rva < va + vs.max(rs)).then(|| (rva - va + rp) as usize) }) };
    let name = |rva: u32| -> Option<String> { let s = b.get(off(rva)?..)?; let n = s.iter().take(260).position(|c| *c == 0)?; Some(String::from_utf8_lossy(&s[..n]).to_lowercase()) };
    for (d, size, at) in [(1usize, 20usize, 12usize), (13, 32, 4)] {           // ordinary and delayed imports
        let rva = u32_(dirs + d * 8).unwrap_or(0); if rva == 0 { continue; }
        let Some(mut t) = off(rva) else { continue };
        for _ in 0..2000 { let n = u32_(t + at).unwrap_or(0); if n == 0 { break; } if let Some(x) = name(n) { r.imports.push(x); } t += size; }
    }
    Some(r)
}

/// Runtime libraries that are not part of Windows; same list as is_redist() in runtime/hook.c.
pub fn is_redist(n: &str) -> bool {
    !n.contains("_clr0400") && ["msvcp1", "vcruntime1", "concrt1", "vcomp1", "vccorlib1", "mfc1", "msvcr1", "atl1", "vcamp1", "d3dx9_", "d3dx10_", "d3dx11_", "xinput1_1", "xinput1_2", "xinput1_3", "xaudio2_7", "openal32", "d3dcompiler_43", "msvcr7", "msvcp7"].iter().any(|p| n.starts_with(p))
}
