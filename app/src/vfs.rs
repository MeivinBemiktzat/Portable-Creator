//! Where a location of the real computer lives inside a portable folder.
//! Must stay in step with setup_env() in runtime/launcher.c.
use crate::win::*;
use std::path::{Path, PathBuf};

pub struct Vfs { root: PathBuf, map: Vec<(String, &'static str)> }
impl Vfs {
    pub fn new(root: &Path) -> Vfs {
        let prof = env("USERPROFILE"); let pf = std::env::var("ProgramW6432").unwrap_or(env("ProgramFiles"));
        // the folders keep their original values while a layer is active
        let pd = std::env::var("PC_ENV_ProgramData").unwrap_or(env("ProgramData"));
        let map = vec![
            (pf, "ProgramFiles"), (env("ProgramFiles(x86)"), "ProgramFilesX86"), (pd, "ProgramData"), (env("SystemRoot"), "Windows"),
            (format!("{prof}\\AppData\\Roaming"), "AppData"), (format!("{prof}\\AppData\\LocalLow"), "LocalLow"), (format!("{prof}\\AppData\\Local"), "LocalAppData"),
            (prof, "Profile"), (env("PUBLIC"), "Public"), (env("SystemDrive"), "Drive_C"),
        ];
        Vfs { root: root.into(), map: map.into_iter().filter(|m| m.0.len() > 1).collect() }
    }
    /// C:\Program Files\X -> <root>\Files\ProgramFiles\X
    pub fn inside(&self, p: &str) -> Option<PathBuf> {
        self.map.iter().find_map(|(b, t)| under(p, b).map(|r| self.root.join("Files").join(format!("{t}{r}"))))
            .or_else(|| (p.get(1..3) == Some(":\\")).then(|| self.root.join("Files").join(format!("Drive_{}{}", p[..1].to_uppercase(), &p[2..]))))
    }
}
