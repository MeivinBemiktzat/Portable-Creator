use crate::{convert::judge, detect::clean_name, lang, msi::parse_cmd, report::*, win::under};
fn l(v: &[(&str, &str)]) -> Vec<(String, String)> { v.iter().map(|a| (a.0.into(), a.1.into())).collect() }

#[test] fn success_needs_a_healthy_window() {
    assert!(matches!(judge(&l(&[("window", "WinMerge"), ("class", "X"), ("alive", "1"), ("closed", "1")]), false), Ok(None)));
    let bad: [&[(&str, &str)]; 8] = [&[], &[("exit", "1"), ("alive", "0")], &[("exit", "3221225781"), ("alive", "0")], &[("window", "ShareX - Error"), ("class", "W"), ("alive", "1")],
        &[("window", "app"), ("class", "#32770"), ("dialog", "MSVCP140.dll was not found"), ("alive", "1")], &[("window", "app"), ("class", "W"), ("hung", "1"), ("alive", "1")], &[("start-failed", "5")], &[("window", "a"), ("class", "W"), ("alive", "0"), ("exit", "0")]];
    for b in bad { assert!(judge(&l(b), false).is_err(), "{b:?}"); }
}
#[test] fn doubtful_starts_are_only_partial() {
    for (e, c, code) in [(l(&[("alive", "1")]), false, "no-window"), (l(&[("exit", "0"), ("alive", "0")]), true, "console")] { let n = judge(&e, c).unwrap().unwrap(); assert_eq!(n.code, code); assert!(crate::convert::limits(code)); }
}
#[test] fn a_word_that_contains_error_is_fine() { assert!(judge(&l(&[("window", "Terrorbyte"), ("class", "W"), ("alive", "1")]), false).is_ok()); }
#[test] fn names() { for (a, b) in [("7-Zip 25.01 (x64 edition)", "7-Zip"), ("PuTTY release 0.81 (64-bit)", "PuTTY"), ("Notepad++ Installer", "Notepad++"), ("Setup", "file"), ("Inno Setup version 6.2.2", "Inno Setup"), ("A/B: C", "A B  C")] { assert_eq!(clean_name(a, "file-1.0"), b); } }
#[test] fn msiexec_line() {
    let (p, v, o) = parse_cmd(r#" /i "C:\a b\x.msi" /qn /l*v "C:\log.txt" TARGETDIR="C:\My App" ALLUSERS=1"#); assert_eq!(p.unwrap(), r"C:\a b\x.msi"); assert_eq!(v, vec![("TARGETDIR".into(), r"C:\My App".into()), ("ALLUSERS".into(), "1".into())]); assert!(!o);
    assert!(parse_cmd("/x {GUID} /qn").2);
}
#[test] fn report_round_trip() {
    let mut r = Report { status: Status::Partial, name: "Test".into(), size: 7, ..Default::default() }; r.note("service", "Foo|Bar"); r.note("service", "Foo|Bar"); r.log.push("a\tb".into());
    let q = Report::parse(&r.text()).unwrap(); assert!(q.status == Status::Partial && q.name == "Test" && q.size == 7 && q.notes == r.notes && q.notes.len() == 1 && q.log == ["a b"]); assert!(Report::parse("something else").is_none());
}
#[test] fn personal_details_are_removed() { let t = scrub(r"C:\Users\Israel Israeli\x c:\users\israel israeli\y D:\Israel Israeli\z C:\Users\ISRAEL~1\t", r"C:\Users\Israel Israeli", "Israel Israeli"); assert!(!t.to_lowercase().contains("israel"), "{t}"); }
#[test] fn prefixes() { assert_eq!(under(r"C:\Program Files\X", r"c:\program files"), Some(r"\X")); assert_eq!(under(r"C:\Program Files (x86)\X", r"C:\Program Files"), None); }
#[test] fn every_finding_has_wording() { for c in ["driver", "service", "com-server", "level", "leak", "host-module",  "net-missing", "net35", "webview", "no-window", "console", "not-moved", "blocked", "hung", "crashed", "no-launch", "closed-itself", "self-update", "msi-error", "installer-exit", "path-letters", "error-dialog", "msi", "nothing-installed", "locked", "cancelled"] { for he in [true, false] { assert_ne!(lang::note(he, &Note { code: c.into(), arg: "x".into() }), format!("{c} x")); } } }
