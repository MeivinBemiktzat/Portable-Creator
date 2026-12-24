//! The window. Drawn natively with GDI/GDI+; laid out left-to-right and mirrored for Hebrew.
#![allow(dangerous_implicit_autorefs)] // the window state is only touched from the window's own thread
use crate::{convert::*, detect, lang, report::*, win::*};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::{Dwm::*, Gdi::*, GdiPlus::*};
use crate::report::Status;
use std::result::Result::{Err, Ok};
use windows_sys::Win32::System::{Com::*, LibraryLoader::GetModuleHandleW, Registry::*};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::{HiDpi::*, Shell::*, WindowsAndMessaging::*};

const W: i32 = 780; const H: i32 = 580; const WM_PROGRESS: u32 = WM_APP + 1; const WM_READY: u32 = WM_APP + 2; const WM_CLEAN: u32 = WM_APP + 3;

#[derive(Clone, Copy, PartialEq, Debug)] enum Id { Lang, Browse, Start, Out, Check, Back, Cancel, Open, Run, Export, Again, Works, Broken, Clean, Retry }
#[derive(Clone, Copy, PartialEq)] enum Screen { Home, Ready, Work, Result }
struct Live { step: Step, pct: i32, detail: String, report: Option<Report>, info: Option<Result<detect::Info, String>>, clean: Option<Note> }
struct Shared { live: Mutex<Live>, stop: AtomicBool, hwnd: usize }
impl Sink for Shared {
    fn step(&self, s: Step, p: i32, d: &str) { if let Ok(mut l) = self.live.lock() { l.step = s; l.pct = p; l.detail = d.into(); } unsafe { PostMessageW(self.hwnd as HWND, WM_PROGRESS, 0, 0); } }
    fn cancel(&self) -> &AtomicBool { &self.stop }
}
#[derive(Clone, Copy)] struct Colors { bg: u32, card: u32, text: u32, sub: u32, line: u32, accent: u32, hover: u32, soft: u32, ok: u32, warn: u32, bad: u32 }
const LIGHT: Colors = Colors { bg: 0xF4F6FB, card: 0xFFFFFF, text: 0x151B28, sub: 0x5A6477, line: 0xDDE3EE, accent: 0x2B66EA, hover: 0x1F55CC, soft: 0xE9F0FF, ok: 0x14875A, warn: 0xA96400, bad: 0xC4314B };
const DARK: Colors = Colors { bg: 0x11141B, card: 0x1A1F2A, text: 0xEDF1F8, sub: 0x9CA7BA, line: 0x2C3443, accent: 0x3F78F5, hover: 0x5A8CFA, soft: 0x1E2B4A, ok: 0x3CC48B, warn: 0xF0AE45, bad: 0xF26B80 };

struct Ui { hwnd: HWND, dpi: i32, he: bool, dark: bool, screen: Screen, hits: Vec<(RECT, Id)>, hover: Option<Id>, focus: Option<Id>, keys: bool, press: Option<Id>, file: PathBuf, info: Option<detect::Info>, out: PathBuf, show: bool, sh: Arc<Shared>, report: Report, foreign: bool, scroll: i32, room: i32, tick: u32, bar: f32, icon: HICON, closing: bool, cleaning: bool, notice: String }

macro_rules! l { ($u:expr, $h:expr, $e:expr) => { if $u.he { $h } else { $e } } }

fn settings() -> PathBuf { std::env::current_exe().unwrap_or_default().with_extension("ini") }
fn default_out() -> PathBuf {
    let ini = PathBuf::from(ini_get(&settings(), "Settings", "Folder")); if ini.is_absolute() && ini.is_dir() { return ini; }
    let d = std::env::current_exe().unwrap_or_default().parent().unwrap_or(Path::new("C:\\")).to_path_buf(); let t = d.join(".pcwrite");
    let ok = std::fs::write(&t, b"").is_ok(); std::fs::remove_file(&t).ok();
    if ok && !lc(&d.to_string_lossy()).contains("\\temp\\") && d.as_os_str().len() < 60 { d.join("Portable Apps") } else { PathBuf::from(env("USERPROFILE")).join("Desktop\\Portable Apps") }
}
fn is_dark() -> bool { let mut v = 1u32; let mut n = 4; unsafe { RegGetValueW(HKEY_CURRENT_USER, w("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize").as_ptr(), w("AppsUseLightTheme").as_ptr(), RRF_RT_REG_DWORD, null_mut(), &mut v as *mut _ as _, &mut n); } v == 0 }

/* ------------------------------------------------------------ painting */

struct Pen<'a> { dc: HDC, g: *mut GpGraphics, u: &'a mut Ui, c: Colors }
fn argb(c: u32) -> u32 { 0xFF000000 | c }
impl Pen<'_> {
    fn px(&self, v: i32) -> i32 { v * self.u.dpi / 96 }
    /// logical rectangle -> pixels, mirrored for Hebrew
    fn r(&self, x: i32, y: i32, w: i32, h: i32) -> RECT { let x = if self.u.he { W - x - w } else { x }; RECT { left: self.px(x), top: self.px(y), right: self.px(x + w), bottom: self.px(y + h) } }
    fn path(&self, r: RECT, rad: i32) -> *mut GpPath {
        let mut p = null_mut(); let d = (self.px(rad) * 2) as f32; let (x, y, w, h) = (r.left as f32, r.top as f32, (r.right - r.left - 1) as f32, (r.bottom - r.top - 1) as f32); let d = d.min(w).min(h);
        unsafe { GdipCreatePath(FillModeAlternate, &mut p); GdipAddPathArc(p, x, y, d, d, 180., 90.); GdipAddPathArc(p, x + w - d, y, d, d, 270., 90.); GdipAddPathArc(p, x + w - d, y + h - d, d, d, 0., 90.); GdipAddPathArc(p, x, y + h - d, d, d, 90., 90.); GdipClosePathFigure(p); } p
    }
    fn round(&self, r: RECT, rad: i32, fill: Option<u32>, line: Option<(u32, f32, bool)>) {
        unsafe {
            let p = self.path(r, rad);
            if let Some(f) = fill { let mut b = null_mut(); GdipCreateSolidFill(argb(f), &mut b); GdipFillPath(self.g, b as _, p); GdipDeleteBrush(b as _); }
            if let Some((c, t, dash)) = line { let mut q = null_mut(); GdipCreatePen1(argb(c), t * self.u.dpi as f32 / 96., UnitPixel, &mut q); if dash { GdipSetPenDashStyle(q, DashStyleDash); } GdipDrawPath(self.g, q, p); GdipDeletePen(q); }
            GdipDeletePath(p);
        }
    }
    fn dot(&self, cx: i32, cy: i32, rad: i32, c: u32) { let r = self.r(cx - rad, cy - rad, rad * 2, rad * 2); unsafe { let mut b = null_mut(); GdipCreateSolidFill(argb(c), &mut b); GdipFillEllipse(self.g, b as _, r.left as f32, r.top as f32, (r.right - r.left) as f32, (r.bottom - r.top) as f32); GdipDeleteBrush(b as _); } }
    fn arc(&self, cx: i32, cy: i32, rad: i32, from: f32, sweep: f32, c: u32, t: f32) { let r = self.r(cx - rad, cy - rad, rad * 2, rad * 2); unsafe { let mut q = null_mut(); GdipCreatePen1(argb(c), t * self.u.dpi as f32 / 96., UnitPixel, &mut q); GdipSetPenStartCap(q, LineCapRound); GdipSetPenEndCap(q, LineCapRound); GdipDrawArc(self.g, q, r.left as f32, r.top as f32, (r.right - r.left) as f32, (r.bottom - r.top) as f32, from, sweep); GdipDeletePen(q); } }
    /// strokes around a centre; symbols are never mirrored
    fn strokes(&self, cx: i32, cy: i32, s: f32, c: u32, t: f32, lines: &[&[(f32, f32)]]) {
        let k = self.u.dpi as f32 / 96.; let cx = if self.u.he { W - cx } else { cx } as f32 * k; let cy = cy as f32 * k;
        unsafe { let mut q = null_mut(); GdipCreatePen1(argb(c), t * k, UnitPixel, &mut q); GdipSetPenStartCap(q, LineCapRound); GdipSetPenEndCap(q, LineCapRound); GdipSetPenLineJoin(q, LineJoinRound);
            for l in lines { let p: Vec<PointF> = l.iter().map(|a| PointF { X: cx + a.0 * s * k, Y: cy + a.1 * s * k }).collect(); GdipDrawLines(self.g, q, p.as_ptr(), p.len() as i32); } GdipDeletePen(q); }
    }
    fn logo(&self, cx: i32, cy: i32, s: i32) {
        self.round(self.r(cx - s / 2, cy - s / 2, s, s), s * 22 / 100, Some(self.c.accent), None); let k = s as f32 / 100.;
        self.strokes(cx, cy, k, 0xFFFFFF, 8. * k, &[&[(0., 11.), (0., -26.)], &[(-14., -12.), (0., -26.), (14., -12.)], &[(-25., 5.), (-25., 26.), (25., 26.), (25., 5.)]]);
    }
    fn text(&self, t: &str, r: RECT, size: i32, bold: bool, c: u32, flags: u32) -> i32 {
        unsafe {
            let f = CreateFontW(-self.u.dpi * size / 96, 0, 0, 0, if bold { 600 } else { 400 }, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, w(if bold { "Segoe UI Semibold" } else { "Segoe UI" }).as_ptr());
            let old = SelectObject(self.dc, f as _); SetBkMode(self.dc, TRANSPARENT as i32); SetTextColor(self.dc, (c & 0xFF) << 16 | (c & 0xFF00) | c >> 16);
            let mut r = r; let t = w(t); let h = DrawTextW(self.dc, t.as_ptr(), -1, &mut r, flags | DT_NOPREFIX | if t.iter().any(|c| (0x590..0x600).contains(c)) { DT_RTLREADING } else { 0 });
            SelectObject(self.dc, old); DeleteObject(f as _); if flags & DT_CALCRECT != 0 && flags & DT_WORDBREAK == 0 { r.right - r.left } else { h }
        }
    }
    fn start(&self) -> u32 { if self.u.he { DT_RIGHT } else { DT_LEFT } }
    fn line(&self, t: &str, x: i32, y: i32, wd: i32, h: i32, size: i32, bold: bool, c: u32) { self.text(t, self.r(x, y, wd, h), size, bold, c, self.start() | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS); }
    fn mid(&self, t: &str, y: i32, h: i32, size: i32, bold: bool, c: u32) { self.text(t, self.r(40, y, W - 80, h), size, bold, c, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS); }
    fn width(&self, t: &str, size: i32, bold: bool) -> i32 { let v = self.text(t, RECT { left: 0, top: 0, right: 0, bottom: 0 }, size, bold, 0, DT_CALCRECT | DT_SINGLELINE); (v * 96 + self.u.dpi - 1) / self.u.dpi }
    fn ring(&self, id: Id, r: RECT, rad: i32) { if self.u.keys && self.u.focus == Some(id) { let o = self.px(3); self.round(RECT { left: r.left - o, top: r.top - o, right: r.right + o, bottom: r.bottom + o }, rad + 3, None, Some((self.c.accent, 2., false))); } }
    /// returns the width; style 0 filled, 1 outlined, 2 text only
    fn button(&mut self, id: Id, t: &str, x: i32, y: i32, style: u8) -> i32 {
        let wd = self.width(t, 15, true) + if style == 2 { 20 } else { 40 }; let h = if style == 2 { 32 } else { 40 }; let r = self.r(x, y, wd, h); let hot = self.u.hover == Some(id); let c = self.c;
        let tc = match style { 0 => { self.round(r, 10, Some(if hot { c.hover } else { c.accent }), None); 0xFFFFFF } 1 => { self.round(r, 10, Some(if hot { c.soft } else { c.card }), Some((c.line, 1.2, false))); c.text } _ => { if hot { self.round(r, 8, Some(c.soft), None); } if self.u.dark { 0x8FB2FF } else { c.accent } } };
        self.text(t, r, 15, true, tc, DT_CENTER | DT_VCENTER | DT_SINGLELINE); self.ring(id, r, 10); self.u.hits.push((r, id)); wd
    }
    fn symbol(&self, s: Status, cx: i32, cy: i32, rad: i32) {
        let c = match s { Status::Clean | Status::Verified => self.c.ok, Status::Partial => self.c.warn, _ => self.c.bad }; self.dot(cx, cy, rad, c); let k = rad as f32 / 28.; let ink = if self.u.dark { 0x11141B } else { 0xFFFFFF };
        match s { Status::Clean | Status::Verified => self.strokes(cx, cy, k, ink, 4. * k, &[&[(-11., 1.), (-3., 9.), (12., -8.)]]), Status::Partial => self.strokes(cx, cy, k, ink, 4.5 * k, &[&[(0., -13.), (0., 3.)], &[(0., 12.), (0., 12.5)]]), _ => self.strokes(cx, cy, k, ink, 4. * k, &[&[(-8., -8.), (8., 8.)], &[(8., -8.), (-8., 8.)]]) }
    }
}
fn mb(n: u64) -> String { if n >= 1 << 30 { format!("{:.1} GB", n as f64 / (1u64 << 30) as f64) } else { format!("{:.1} MB", n as f64 / 1048576.) } }

fn paint(p: &mut Pen) {
    let c = p.c; p.u.hits.clear();
    p.logo(54, 46, 40); p.line("Portable Creator", 86, 24, 360, 26, 19, true, c.text);
    p.line(l!(p.u, "הופך התקנה לתוכנה ניידת", "Turns an installer into a portable program"), 86, 48, 420, 20, 13, false, c.sub);
    let t = l!(p.u, "English", "עברית"); let wd = p.width(t, 15, true) + 20; p.button(Id::Lang, t, W - 30 - wd, 30, 2);
    match p.u.screen { Screen::Home => home(p), Screen::Ready => ready(p), Screen::Work => work(p), Screen::Result => result(p) }
}
fn dest(p: &mut Pen, y: i32) {
    let c = p.c; p.line(l!(p.u, "התיקייה הניידת תיווצר כאן", "The portable folder will be created in"), 56, y, 400, 20, 13, false, c.sub);
    let t = l!(p.u, "שינוי", "Change"); let wd = p.width(t, 15, true) + 20; let path = p.u.out.display().to_string();
    p.text(&path, p.r(56, y + 20, W - 130 - wd, 24), 15, false, c.text, p.start() | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS); p.button(Id::Out, t, W - 46 - wd, y + 8, 2);
}
fn home(p: &mut Pen) {
    let c = p.c; let r = p.r(30, 92, W - 60, 340); let hot = p.u.hover == Some(Id::Browse);
    p.round(r, 18, Some(if hot { c.soft } else { c.card }), Some((if hot { c.accent } else { c.line }, 1.6, true)));
    p.dot(W / 2, 192, 40, c.soft); let a = if p.u.dark { 0x8FB2FF } else { c.accent };
    p.strokes(W / 2, 192, 1., a, 3.6, &[&[(0., -15.), (0., 9.)], &[(-9., 0.), (0., 9.), (9., 0.)], &[(-15., 8.), (-15., 17.), (15., 17.), (15., 8.)]]);
    p.mid(l!(p.u, "גררו לכאן קובץ התקנה", "Drop an installer here"), 246, 34, 24, true, c.text); p.mid(l!(p.u, "קובצי EXE ו-MSI, או דוח בדיקה שמור", "EXE and MSI files, or a saved test report"), 280, 24, 15, false, c.sub);
    let t = l!(p.u, "בחירת קובץ", "Choose a file"); let wd = p.width(t, 15, true) + 40; p.button(Id::Browse, t, (W - wd) / 2, 326, 0);
    let n = p.u.notice.clone(); if !n.is_empty() { p.mid(&n, 384, 24, 14, true, c.bad); }
    dest(p, 450);
    p.line(l!(p.u, "הכול נעשה במחשב הזה, בלי להתקין דבר.", "Everything happens on this computer; nothing gets installed."), 56, 528, 520, 20, 13, false, c.sub);
    let v = env!("CARGO_PKG_VERSION"); let r = p.r(W - 110, 528, 54, 20); p.text(v, r, 13, false, c.sub, if p.u.he { DT_LEFT } else { DT_RIGHT } | DT_SINGLELINE);
}
fn ready(p: &mut Pen) {
    let c = p.c; let Some(i) = p.u.info.clone() else { p.mid(l!(p.u, "קורא את הקובץ…", "Reading the file…"), 240, 30, 17, false, c.sub); return };
    p.round(p.r(30, 92, W - 60, 128), 18, Some(c.card), Some((c.line, 1.2, false)));
    let r = p.r(56, 124, 64, 64); if !p.u.icon.is_null() { unsafe { DrawIconEx(p.dc, r.left, r.top, p.u.icon, r.right - r.left, r.bottom - r.top, 0, null_mut(), DI_NORMAL); } } else { p.logo(88, 156, 60); }
    p.line(&i.name, 140, 116, 560, 32, 22, true, c.text);
    let kind = if i.kind == detect::Kind::Unknown { l!(p.u, "סוג התקנה לא מוכר", "Unrecognised installer type").to_string() } else { i.kind.name().into() };
    let mut s = vec![]; if !i.version.is_empty() { s.push(format!("{} {}", l!(p.u, "גרסה", "Version"), i.version.trim())); } s.push(kind); s.push(mb(i.size)); p.line(&s.join("  ·  "), 140, 148, 560, 22, 14, false, c.sub); if !i.company.is_empty() { p.line(&i.company, 140, 170, 560, 22, 14, false, c.sub); }
    p.round(p.r(30, 236, W - 60, 176), 18, Some(c.card), Some((c.line, 1.2, false))); dest(p, 252);
    let b = p.r(56, 316, 22, 22); let forced = i.kind.silent().is_none(); let on = p.u.show || forced;
    p.round(b, 6, Some(if on { if forced { c.sub } else { c.accent } } else { c.card }), Some((if on { c.accent } else { c.sub }, if on { 0. } else { 1.4 }, false))); if on { p.strokes(67, 327, 0.5, 0xFFFFFF, 2.4, &[&[(-10., 0.), (-3., 7.), (10., -7.)]]); }
    let t = l!(p.u, "להציג את חלון ההתקנה", "Show the installer's window"); p.line(t, 88, 316, 600, 22, 15, false, c.text);
    if !forced { let r = p.r(52, 310, p.width(t, 15, false) + 46, 34); p.ring(Id::Check, r, 8); p.u.hits.push((r, Id::Check)); }
    p.text(if forced { l!(p.u, "להתקנה מסוג זה אין תמיד מצב שקט, ולכן ייתכן שהיא תיפתח ויהיה צורך להשלים אותה.", "This type of installer does not always have a silent mode; it may open and then has to be completed.") } else { l!(p.u, "כדאי לסמן רק אם רוצים לבחור בעצמכם רכיבים או שפה.", "Only needed to pick components or a language yourself.") }, p.r(88, 340, 600, 40), 13, false, c.sub, p.start() | DT_WORDBREAK);
    p.text(l!(p.u, "קובץ ההתקנה יופעל בסביבה מבודדת, וזה לא מגן מפני קובץ זדוני. המירו רק קבצים ממקור מוכר.", "The installer runs in a redirected environment, which does not protect against a malicious file. Convert only files you trust."), p.r(56, 428, W - 112, 40), 13, false, c.sub, p.start() | DT_WORDBREAK);
    let x = 30 + p.button(Id::Start, l!(p.u, "יצירת גרסה ניידת", "Create portable version"), 30, 504, 0) + 12; p.button(Id::Back, l!(p.u, "חזרה", "Back"), x, 504, 1);
}
fn work(p: &mut Pen) {
    let c = p.c; let (step, pct, detail) = { let l = p.u.sh.live.lock().unwrap(); (l.step, l.pct, l.detail.clone()) }; let stopping = p.u.sh.stop.load(Relaxed);
    p.round(p.r(30, 92, W - 60, 392), 18, Some(c.card), Some((c.line, 1.2, false)));
    let name = p.u.info.as_ref().map(|i| i.name.clone()).unwrap_or_default(); p.line(&name, 56, 110, 640, 32, 22, true, c.text);
    let (waits, count) = match detail.split_once('#') { Some((a, b)) => (a == "wait-user", b.to_string()), None => (detail == "wait-user", String::new()) };
    let sub = if stopping { l!(p.u, "מבטל ומנקה…", "Cancelling and cleaning up…") } else if waits && step == Step::Capture { l!(p.u, "חלון ההתקנה פתוח. השלימו אותו כרגיל, בלי לשנות את תיקיית ההתקנה.", "The installer is open. Complete it as usual and keep its default folder.") } else { l!(p.u, "אפשר להמשיך לעבוד. בזמן הבדיקה התוכנה תיפתח ותיסגר לבדה.", "You can keep working. The program will open and close by itself while it is tested.") };
    p.line(sub, 56, 142, W - 112, 24, 14, waits && !stopping, if waits && !stopping { if p.u.dark { 0x8FB2FF } else { c.accent } } else { c.sub });
    let names = [(Step::Analyse, l!(p.u, "זיהוי ההתקנה", "Recognise the installer")), (Step::Capture, l!(p.u, "התקנה לתוך התיקייה הניידת", "Install into the portable folder")), (Step::Assemble, l!(p.u, "השלמת רכיבים נדרשים", "Add required components")), (Step::Verify, l!(p.u, "בדיקת הפעלה", "Launch test"))];
    let cur = names.iter().position(|n| n.0 == step).unwrap_or(4);
    for (i, (_, t)) in names.iter().enumerate() {
        let y = 198 + i as i32 * 56; if i < 3 { let r = p.r(73, y + 16, 2, 26); p.round(r, 1, Some(if i < cur { c.ok } else { c.line }), None); }
        if i < cur { p.symbol(Status::Verified, 74, y, 13); } else if i == cur { p.arc(74, y, 11, 0., 360., c.line, 3.); let a = p.u.tick as f32 * 9. % 360.; p.arc(74, y, 11, a, 100., c.accent, 3.); } else { p.arc(74, y, 11, 0., 360., c.line, 2.); }
        p.line(t, 102, y - 14, 420, 28, 16, i == cur, if i > cur { c.sub } else { c.text });
        if i == cur { let d = match step { Step::Capture if !count.is_empty() => l!(p.u, format!("{count} קבצים"), format!("{count} files")), Step::Capture if pct > 0 => format!("{pct}%"), Step::Verify if detail == "first" => l!(p.u, "הפעלה ראשונה", "First start").into(), Step::Verify if detail == "second" => l!(p.u, "הפעלה מתיקייה אחרת", "Start from another folder").into(), _ => String::new() };
            let r = p.r(480, y - 14, W - 480 - 56, 28); p.text(&d, r, 14, false, c.sub, if p.u.he { DT_LEFT } else { DT_RIGHT } | DT_VCENTER | DT_SINGLELINE); }
    }
    let goal = match step { Step::Analyse => 3., Step::Capture if pct >= 0 => 5. + pct as f32 * 0.6, Step::Capture => 5. + 58. * (1. - (-(p.u.tick as f32) / 900.).exp()), Step::Assemble => 68., Step::Verify => 70. + pct as f32 * 0.3, Step::Done => 100. };
    p.u.bar += (goal - p.u.bar).max(0.) * 0.12; let bw = W - 112; p.round(p.r(56, 440, bw, 8), 4, Some(c.line), None); let f = (bw as f32 * p.u.bar / 100.) as i32; if f > 8 { p.round(p.r(56, 440, f, 8), 4, Some(c.accent), None); }
    if !stopping { p.button(Id::Cancel, l!(p.u, "ביטול", "Cancel"), 30, 504, 1); }
}
fn result(p: &mut Pen) {
    let c = p.c; let r = p.u.report.clone(); let failed = r.status == Status::Failed; let (t, s) = lang::status(p.u.he, &r);
    p.round(p.r(30, 92, W - 60, 392), 18, Some(c.card), Some((c.line, 1.2, false)));
    p.symbol(r.status, 84, 136, 26); p.line(t, 126, 108, W - 182, 30, 21, true, c.text); let s = if failed && !r.name.is_empty() { l!(p.u, format!("לא נוצרה גרסה ניידת של \u{200E}{}\u{200E}.", r.name), format!("No portable version of {} was created.", r.name)) } else { s.to_string() };
    p.line(&s, 126, 138, W - 182, 22, 14, false, c.sub);
    let mut y = 180;
    if !failed {
        let name = if r.version.is_empty() { r.name.clone() } else { format!("{} {}", r.name, r.version) }; p.line(&format!("{}  ·  {}", name, mb(r.size)), 56, y, W - 112, 22, 14, true, c.text); y += 30;
        p.line(l!(p.u, "בדיקת הפעלה", "Launch test"), 56, y, 170, 24, 14, false, c.sub);
        p.line(if p.u.cleaning { l!(p.u, "בודק ב-Windows נקי. זה עשוי לקחת כמה דקות…", "Checking on a clean Windows. This can take a few minutes…") } else { match r.status { Status::Clean => l!(p.u, "עברה, גם ב-Windows נקי", "Passed, also on a clean Windows"), _ if r.has("no-window") || r.has("console") => l!(p.u, "התוכנה פעלה, אך לא הוצג חלון", "The program ran but showed no window"), _ => l!(p.u, "עברה במחשב הזה", "Passed on this computer") } }, 200, y, W - 256, 24, 14, true, c.text); y += 30;
        p.line(l!(p.u, "כל היכולות עובדות", "All features work"), 56, y, 170, 24, 14, false, c.sub);
        match r.functions.as_str() { "works" => p.line(l!(p.u, "אישרתם שבדקתם", "Confirmed by you"), 200, y, 300, 24, 14, true, c.ok), "broken" => p.line(l!(p.u, "דיווחתם על תקלה", "You reported a problem"), 200, y, 300, 24, 14, true, c.warn), _ => {
            let q = l!(p.u, "טרם נבדק", "Not checked yet"); p.line(q, 200, y, 200, 24, 14, true, c.text);
            if !p.u.foreign { let x = 200 + p.width(q, 14, true) + 14; let x = x + p.button(Id::Works, l!(p.u, "בדקתי, הכול עובד", "I checked, it all works"), x, y - 4, 2) + 4; p.button(Id::Broken, l!(p.u, "משהו לא עובד", "Something is wrong"), x, y - 4, 2); } } }
        y += 38;
    }
    // findings, scrollable; limitations come first
    let mut ns: Vec<(u8, String)> = r.notes.iter().map(|n| (lang::severity(n, failed), lang::note(p.u.he, n))).collect(); ns.sort_by_key(|n| std::cmp::Reverse(n.0));
    if ns.is_empty() && !failed { ns.push((0, l!(p.u, "לא נמצאו מגבלות. מומלץ להפעיל את התוכנה ולבדוק את היכולות שחשובות לכם.", "No limitations were found. Start the program and check the features that matter to you.").into())); }
    p.round(p.r(56, y, W - 112, 1), 0, Some(c.line), None); y += 8; let bottom = 476; let clip = p.r(40, y, W - 80, bottom - y); let mut yy = y + 4 - p.u.scroll;
    unsafe { let rg = CreateRectRgn(clip.left, clip.top, clip.right, clip.bottom); SelectClipRgn(p.dc, rg); GdipSetClipRect(p.g, clip.left as f32, clip.top as f32, (clip.right - clip.left) as f32, (clip.bottom - clip.top) as f32, CombineModeReplace); DeleteObject(rg as _); }
    for (sv, t) in &ns { let h = p.text(t, p.r(84, 0, W - 150, 10), 14, false, 0, DT_CALCRECT | DT_WORDBREAK) * 96 / p.u.dpi + 1; p.dot(66, yy + 11, 4, match sv { 0 => c.sub, 1 => c.warn, _ => c.bad }); p.text(t, p.r(84, yy, W - 150, h + 4), 14, false, if *sv == 0 { c.sub } else { c.text }, p.start() | DT_WORDBREAK); yy += h + 8; }
    unsafe { SelectClipRgn(p.dc, null_mut()); GdipResetClip(p.g); }
    let total = yy + p.u.scroll - y; p.u.room = (total - (bottom - y)).max(0); if p.u.room > 0 { let vis = bottom - y; let th = (vis * vis / total).max(20); p.round(p.r(W - 46, y + (vis - th) * p.u.scroll / p.u.room, 4, th), 2, Some(c.line), None); }
    if p.u.cleaning { return; }
    let mut x = 30; let notice = p.u.notice.clone();
    if p.u.foreign { x += p.button(Id::Again, l!(p.u, "חזרה", "Back"), x, 504, 0) + 12; }
    else if failed { x += p.button(Id::Again, l!(p.u, "קובץ אחר", "Another file"), x, 504, 0) + 12; if !r.has("not-installer") && !r.has("needs64") { x += p.button(Id::Retry, l!(p.u, "ניסיון נוסף עם חלון התקנה", "Retry with the installer's window"), x, 504, 1) + 12; } x += p.button(Id::Export, l!(p.u, "שמירת דוח", "Save report"), x, 504, 1) + 12; }
    else { x += p.button(Id::Run, l!(p.u, "הפעלה", "Start"), x, 504, 0) + 10; x += p.button(Id::Open, l!(p.u, "פתיחת התיקייה", "Open folder"), x, 504, 1) + 10; x += p.button(Id::Export, l!(p.u, "שמירת דוח", "Save report"), x, 504, 1) + 10; if r.status != Status::Clean && sandbox().is_some() { x += p.button(Id::Clean, l!(p.u, "בדיקה ב-Windows נקי", "Test on clean Windows"), x, 504, 1) + 10; } x += p.button(Id::Again, l!(p.u, "המרה נוספת", "Convert another"), x, 504, 1) + 10; }
    let _ = x; if !notice.is_empty() { p.line(&notice, 34, 550, W - 68, 20, 13, false, c.sub); }
}

/* ------------------------------------------------------------- dialogs */

#[repr(C)] struct Vt([usize; 32]); type Obj = *mut *const Vt;
/// kind 0 open installer, 1 choose folder, 2 save report
unsafe fn dialog(u: &Ui, kind: u8, start: &str) -> Option<PathBuf> {
    use windows_sys::core::GUID; use windows_sys::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    let (cls, iid) = if kind == 2 { (0xC0B4E2F3_BA21_4773_8DBA_335EC946EB8Bu128, 0x84bccd23_5fde_4cdb_aea4_af64b83d78abu128) } else { (0xDC1C5A9C_E88A_4dde_A5A1_60F82A20AEF7, 0xd57c7288_d4ad_4768_be02_9d969532d960) };
    let mut d: Obj = null_mut(); if CoCreateInstance(&GUID::from_u128(cls), null_mut(), CLSCTX_INPROC_SERVER, &GUID::from_u128(iid), &mut d as *mut Obj as _) < 0 { return None; }
    macro_rules! call { ($o:expr, $i:expr, ($($t:ty),*), $($a:expr),*) => {{ let f: unsafe extern "system" fn(Obj, $($t),*) -> i32 = std::mem::transmute((**$o).0[$i]); f($o, $($a),*) }} }
    let names = [w(l!(u, "קובצי התקנה ודוחות", "Installers and reports")), w("*.exe;*.msi;*.pcreport"), w(l!(u, "דוח בדיקה", "Test report")), w("*.pcreport")]; let i = if kind == 2 { 2 } else { 0 }; let spec = [COMDLG_FILTERSPEC { pszName: names[i].as_ptr(), pszSpec: names[i + 1].as_ptr() }];
    if kind != 1 { call!(d, 4, (u32, *const COMDLG_FILTERSPEC), 1, spec.as_ptr()); }
    let mut o = 0u32; call!(d, 10, (*mut u32), &mut o); call!(d, 9, (u32), o | 0x40 | if kind == 1 { 0x20 } else { 0 });
    if kind == 2 { call!(d, 15, (*const u16), w(start).as_ptr()); call!(d, 22, (*const u16), w("pcreport").as_ptr()); }
    let mut r = None; if call!(d, 3, (HWND), u.hwnd) >= 0 { let mut it: Obj = null_mut(); if call!(d, 20, (*mut Obj), &mut it) >= 0 { let mut n: *mut u16 = null_mut(); if call!(it, 5, (u32, *mut *mut u16), 0x80058000, &mut n) >= 0 { let mut k = 0; while *n.add(k) != 0 { k += 1; } r = Some(PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(n, k)))); CoTaskMemFree(n as _); } call!(it, 2, (), ); } }
    call!(d, 2, (), ); r
}

/* ------------------------------------------------------------- actions */

fn open(u: &mut Ui, f: PathBuf) {
    if u.screen == Screen::Work || u.cleaning { return; }
    u.notice.clear(); u.scroll = 0;
    if f.extension().is_some_and(|e| e.eq_ignore_ascii_case("pcreport")) { match Report::load(&f) { Some(r) => { u.foreign = !r.root.join("Runtime\\app.ini").is_file(); u.report = r; u.screen = Screen::Result; } None => { u.notice = l!(u, "הקובץ אינו דוח תקין.", "The file is not a valid report.").into(); u.screen = Screen::Home; } } }
    else { u.info = None; u.file = f.clone(); u.screen = Screen::Ready; let sh = u.sh.clone(); std::thread::spawn(move || { let i = detect::detect(&f); sh.live.lock().unwrap().info = Some(i); unsafe { PostMessageW(sh.hwnd as HWND, WM_READY, 0, 0); } }); }
    redraw(u);
}
fn redraw(u: &Ui) { unsafe { InvalidateRect(u.hwnd, null(), 0); } }
fn begin(u: &mut Ui) {
    u.notice.clear();
    if std::fs::create_dir_all(&u.out).is_err() { u.notice = l!(u, "אי אפשר ליצור את תיקיית היעד.", "The destination folder cannot be created.").into(); u.screen = Screen::Home; return; }
    u.sh.stop.store(false, Relaxed); { let mut l = u.sh.live.lock().unwrap(); l.step = Step::Analyse; l.pct = -1; l.detail.clear(); l.report = None; }
    u.screen = Screen::Work; u.tick = 0; u.bar = 0.; u.foreign = false; u.scroll = 0; unsafe { SetTimer(u.hwnd, 1, 40, None); }
    let o = Options { installer: u.file.clone(), out: u.out.clone(), interactive: u.show }; let sh = u.sh.clone();
    std::thread::spawn(move || { let r = convert(&o, &*sh); sh.live.lock().unwrap().report = Some(r); unsafe { PostMessageW(sh.hwnd as HWND, WM_PROGRESS, 1, 0); } });
}
fn shell(u: &Ui, p: &Path) { unsafe { ShellExecuteW(u.hwnd, null(), wp(p).as_ptr(), null(), null(), SW_SHOWNORMAL); } }
unsafe fn act(u: *mut Ui, id: Id) {
    let u = &mut *u;
    match id {
        Id::Lang => { u.he = !u.he; ini_set(&settings(), "Settings", "Language", if u.he { "he" } else { "en" }); u.notice.clear(); }
        Id::Browse => if let Some(f) = dialog(u, 0, "") { open(u, f); },
        Id::Out => if let Some(f) = dialog(u, 1, "") { ini_set(&settings(), "Settings", "Folder", &f.to_string_lossy()); u.out = f; },
        Id::Check => u.show = !u.show, Id::Start => begin(u), Id::Back | Id::Again => { u.screen = Screen::Home; u.show = false; u.notice.clear(); }
        Id::Retry => { u.show = true; if u.file.exists() { begin(u) } else { u.screen = Screen::Home } }
        Id::Cancel => u.sh.stop.store(true, Relaxed), Id::Open => shell(u, &u.report.root), Id::Run => shell(u, &u.report.root.join(format!("{}.exe", u.report.name))),
        Id::Works | Id::Broken => { u.report.functions = if id == Id::Works { "works" } else { "broken" }.into(); u.report.save(); if id == Id::Broken { u.notice = l!(u, "אפשר לשמור את הדוח ולצרף אליו תיאור של מה שלא עובד.", "Save the report and add a description of what does not work.").into(); } }
        Id::Export => if let Some(f) = dialog(u, 2, &format!("{} report.pcreport", u.report.name)) { u.notice = if std::fs::write(&f, u.report.text()).is_ok() { l!(u, "הדוח נשמר. שם המשתמש שלכם הוסר ממנו.", "The report was saved without your user name.") } else { l!(u, "שמירת הדוח נכשלה.", "The report could not be saved.") }.into(); },
        Id::Clean => { u.cleaning = true; u.notice.clear(); u.sh.stop.store(false, Relaxed); let sh = u.sh.clone(); let mut r = u.report.clone(); std::thread::spawn(move || { let e = clean_check(&mut r, &sh.stop).err(); { let mut l = sh.live.lock().unwrap(); l.report = Some(r); l.clean = e; } PostMessageW(sh.hwnd as HWND, WM_CLEAN, 0, 0); }); }
    }
    u.hover = None; redraw(u);
}
unsafe fn theme(u: &mut Ui) { u.dark = is_dark(); let d = u.dark as i32; DwmSetWindowAttribute(u.hwnd, 20, &d as *const _ as _, 4); let c = if u.dark { DARK.bg } else { LIGHT.bg }; let c = (c & 0xFF) << 16 | (c & 0xFF00) | c >> 16; DwmSetWindowAttribute(u.hwnd, 35, &c as *const _ as _, 4); redraw(u); }

unsafe extern "system" fn proc(h: HWND, m: u32, wp_: WPARAM, lp: LPARAM) -> LRESULT {
    let u = GetWindowLongPtrW(h, GWLP_USERDATA) as *mut Ui; if u.is_null() { return DefWindowProcW(h, m, wp_, lp); }
    let at = |x: i32, y: i32| (*u).hits.iter().rev().find(|(r, _)| x >= r.left && x < r.right && y >= r.top && y < r.bottom).map(|a| a.1);
    let (mx, my) = ((lp & 0xFFFF) as i16 as i32, (lp >> 16 & 0xFFFF) as i16 as i32);
    match m {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed(); let dc = BeginPaint(h, &mut ps); let mut r: RECT = std::mem::zeroed(); GetClientRect(h, &mut r);
            let mem = CreateCompatibleDC(dc); let bm = CreateCompatibleBitmap(dc, r.right, r.bottom); let old = SelectObject(mem, bm as _); let mut g = null_mut(); GdipCreateFromHDC(mem, &mut g); GdipSetSmoothingMode(g, SmoothingModeAntiAlias); GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
            let c = if (*u).dark { DARK } else { LIGHT }; GdipGraphicsClear(g, argb(c.bg)); paint(&mut Pen { dc: mem, g, u: &mut *u, c }); GdipDeleteGraphics(g);
            BitBlt(dc, 0, 0, r.right, r.bottom, mem, 0, 0, SRCCOPY); SelectObject(mem, old); DeleteObject(bm as _); DeleteDC(mem); EndPaint(h, &ps); 0
        }
        WM_ERASEBKGND => 1,
        WM_TIMER => { (*u).tick += 1; redraw(&*u); 0 }
        WM_MOUSEMOVE => { let n = at(mx, my); if n != (*u).hover { (*u).hover = n; redraw(&*u); } let mut t = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: h, dwHoverTime: 0 }; TrackMouseEvent(&mut t); 0 }
        0x02A3 => { (*u).hover = None; redraw(&*u); 0 }
        WM_LBUTTONDOWN => { (*u).press = at(mx, my); (*u).keys = false; SetCapture(h); 0 }
        WM_LBUTTONUP => { ReleaseCapture(); let n = at(mx, my); if n.is_some() && n == (*u).press.take() { act(u, n.unwrap()); } 0 }
        WM_SETCURSOR if (lp & 0xFFFF) == 1 => { SetCursor(LoadCursorW(null_mut(), if (*u).hover.is_some() { IDC_HAND } else { IDC_ARROW })); 1 }
        WM_MOUSEWHEEL => { let d = (wp_ >> 16) as i16 as i32 / 3; (*u).scroll = ((*u).scroll - d).clamp(0, (*u).room); redraw(&*u); 0 }
        WM_KEYDOWN => {
            let ids: Vec<Id> = (*u).hits.iter().map(|x| x.1).collect(); let k = wp_ as u16;
            if k == VK_TAB && !ids.is_empty() { let cur = (*u).focus.and_then(|f| ids.iter().position(|i| *i == f)); let n = ids.len(); let back = GetKeyState(VK_SHIFT as i32) < 0; let i = match cur { Some(i) => if back { (i + n - 1) % n } else { (i + 1) % n }, None => if n > 1 { 1 } else { 0 } }; (*u).focus = Some(ids[i]); (*u).keys = true; redraw(&*u); }
            else if k == VK_RETURN || k == VK_SPACE { if let Some(f) = (*u).focus.filter(|f| (*u).keys && ids.contains(f)) { act(u, f); } else if k == VK_RETURN { let d = [Id::Start, Id::Run, Id::Browse, Id::Again].into_iter().find(|i| ids.contains(i)); if let Some(d) = d { act(u, d); } } }
            else if k == VK_ESCAPE { if let Some(d) = [Id::Cancel, Id::Back, Id::Again].into_iter().find(|i| ids.contains(i)) { act(u, d); } }
            else if k == VK_DOWN || k == VK_UP || k == VK_NEXT || k == VK_PRIOR { let d = if k == VK_DOWN || k == VK_NEXT { 40 } else { -40 }; (*u).scroll = ((*u).scroll + d).clamp(0, (*u).room); redraw(&*u); }
            else if k == b'O' as u16 && GetKeyState(VK_CONTROL as i32) < 0 && ids.contains(&Id::Browse) { act(u, Id::Browse); }
            0
        }
        WM_DROPFILES => { let mut b = vec![0u16; 2048]; let n = DragQueryFileW(wp_ as HDROP, 0, b.as_mut_ptr(), 2048); DragFinish(wp_ as HDROP); if n > 0 { SetForegroundWindow(h); open(&mut *u, PathBuf::from(s(&b))); } 0 }
        WM_READY => {
            let i = (*u).sh.live.lock().unwrap().info.take(); if (*u).screen != Screen::Ready { return 0; }
            match i { Some(Ok(i)) => { (*u).info = Some(i); if !(*u).icon.is_null() { DestroyIcon((*u).icon); (*u).icon = null_mut(); } let mut ic = null_mut(); let mut id = 0; let px = 64 * (*u).dpi / 96; let mut p = [0u16; 260]; let f = wp(&(*u).file); if f.len() <= 260 { p[..f.len()].copy_from_slice(&f); if PrivateExtractIconsW(p.as_ptr() as _, 0, px, px, &mut ic, &mut id, 1, 0) == 1 { (*u).icon = ic; } } }
                Some(Err(e)) => { let n = Note { code: if e == "format" || e == "msi" { "not-installer" } else { "unreadable" }.into(), arg: e }; (*u).notice = lang::note((*u).he, &n); (*u).screen = Screen::Home; } None => {} }
            redraw(&*u); 0
        }
        WM_PROGRESS => {
            if wp_ == 1 { let r = (*u).sh.live.lock().unwrap().report.take(); if let Some(r) = r { KillTimer(h, 1); if (*u).closing { DestroyWindow(h); return 0; } let cancelled = r.has("cancelled") && !r.has("left"); (*u).report = r; (*u).scroll = 0; (*u).screen = if cancelled { Screen::Ready } else { Screen::Result }; let mut f = FLASHWINFO { cbSize: std::mem::size_of::<FLASHWINFO>() as u32, hwnd: h, dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG, uCount: 3, dwTimeout: 0 }; FlashWindowEx(&mut f); SetWindowTextW(h, w("Portable Creator").as_ptr()); } }
            redraw(&*u); 0
        }
        WM_CLEAN => { let (r, e) = { let mut l = (*u).sh.live.lock().unwrap(); (l.report.take(), l.clean.take()) }; (*u).cleaning = false; if let Some(r) = r { (*u).report = r; } if let Some(e) = e { (*u).notice = lang::note((*u).he, &e); } redraw(&*u); 0 }
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => { theme(&mut *u); 0 }
        WM_DPICHANGED => { (*u).dpi = (wp_ & 0xFFFF) as i32; let r = &*(lp as *const RECT); SetWindowPos(h, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE); redraw(&*u); 0 }
        WM_CLOSE => { if (*u).screen == Screen::Work { (*u).closing = true; (*u).sh.stop.store(true, Relaxed); redraw(&*u); } else { (*u).sh.stop.store(true, Relaxed); DestroyWindow(h); } 0 }
        WM_DESTROY => { PostQuitMessage(0); 0 }
        _ => DefWindowProcW(h, m, wp_, lp),
    }
}

pub fn run(file: Option<PathBuf>) {
    unsafe {
        CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let mut tok = 0usize; let si = GdiplusStartupInput { GdiplusVersion: 1, DebugEventCallback: 0, SuppressBackgroundThread: 0, SuppressExternalCodecs: 0 }; GdiplusStartup(&mut tok, &si, null_mut());
        let inst = GetModuleHandleW(null()); let cn = w("PortableCreatorWindow"); let big = LoadImageW(inst, 1 as _, IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0); let small = LoadImageW(inst, 1 as _, IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
        let wc = WNDCLASSEXW { cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: 0, lpfnWndProc: Some(proc), cbClsExtra: 0, cbWndExtra: 0, hInstance: inst, hIcon: big as _, hCursor: LoadCursorW(null_mut(), IDC_ARROW), hbrBackground: null_mut(), lpszMenuName: null(), lpszClassName: cn.as_ptr(), hIconSm: small as _ }; RegisterClassExW(&wc);
        let st = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX; let h = CreateWindowExW(WS_EX_ACCEPTFILES, cn.as_ptr(), w("Portable Creator").as_ptr(), st, CW_USEDEFAULT, CW_USEDEFAULT, 100, 100, null_mut(), null_mut(), inst, null());
        let mut dpi = GetDpiForWindow(h) as i32; let mut mi: MONITORINFO = std::mem::zeroed(); mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32; GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mut mi); let a = mi.rcWork;
        while dpi > 72 && (a.bottom - a.top) < (H + 40) * dpi / 96 { dpi -= 12; }                // small screens: scale down instead of cutting off
        let sh = Arc::new(Shared { live: Mutex::new(Live { step: Step::Analyse, pct: -1, detail: String::new(), report: None, info: None, clean: None }), stop: AtomicBool::new(false), hwnd: h as usize });
        let he = ini_get(&settings(), "Settings", "Language") != "en";
        let u = Box::into_raw(Box::new(Ui { hwnd: h, dpi, he, dark: false, screen: Screen::Home, hits: vec![], hover: None, focus: None, keys: false, press: None, file: PathBuf::new(), info: None, out: default_out(), show: false, sh, report: Report::default(), foreign: false, scroll: 0, room: 0, tick: 0, bar: 0., icon: null_mut(), closing: false, cleaning: false, notice: String::new() }));
        SetWindowLongPtrW(h, GWLP_USERDATA, u as _); theme(&mut *u);
        let mut r = RECT { left: 0, top: 0, right: W * dpi / 96, bottom: H * dpi / 96 }; AdjustWindowRectExForDpi(&mut r, st, 0, WS_EX_ACCEPTFILES, dpi as u32); let (ww, hh) = (r.right - r.left, r.bottom - r.top);
        SetWindowPos(h, null_mut(), a.left + (a.right - a.left - ww) / 2, a.top + (a.bottom - a.top - hh) / 2, ww, hh, SWP_NOZORDER); ShowWindow(h, SW_SHOW);
        if let Some(f) = file { open(&mut *u, f); }
        let mut m: MSG = std::mem::zeroed(); while GetMessageW(&mut m, null_mut(), 0, 0) > 0 { TranslateMessage(&m); DispatchMessageW(&m); }
        GdiplusShutdown(tok);
    }
}
