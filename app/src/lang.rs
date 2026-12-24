//! Wording of findings, in Hebrew and English.
use crate::{convert::limits, report::*};

pub fn status(he: bool, r: &Report) -> (&'static str, &'static str) {
    let s = r.status;
    if s == Status::Partial && r.notes.iter().filter(|n| limits(&n.code)).all(|n| ["no-window", "console", "not-moved"].contains(&n.code.as_str())) {
        return if he { ("הגרסה נוצרה, ונדרשת בדיקה שלכם", "התוכנה פועלת, אבל לא היה אפשר לאמת את ההפעלה באופן אוטומטי.") } else { ("Created, but please check it yourself", "The program runs, but its start could not be fully verified automatically.") };
    }
    match (s, he) {
        (Status::Clean, true) => ("הגרסה הניידת אומתה ב-Windows נקי", "התוכנה עלתה גם במחשב שאין בו שום רכיב שלה."),
        (Status::Verified, true) => ("הגרסה הניידת מוכנה", "התוכנה עלתה פעמיים, בפעם השנייה מתיקייה אחרת. הבדיקה נעשתה במחשב הזה."),
        (Status::Partial, true) => ("הגרסה עולה, אך אינה ניידת לגמרי", "יש יכולות שלא יעבדו או תלות שנשארה. הפירוט למטה."),
        (Status::Failed, true) => ("ההמרה לא הצליחה", "לא נוצרה גרסה ניידת."),
        (Status::Clean, false) => ("Verified on a clean Windows", "The program also started on a system that has none of its components."),
        (Status::Verified, false) => ("The portable version is ready", "The program started twice, the second time from another folder. Tested on this computer."),
        (Status::Partial, false) => ("It starts, but is not fully portable", "Some abilities will not work or a dependency remains. See below."),
        (Status::Failed, false) => ("The conversion did not succeed", "No portable version was created."),
    }
}
/// 0 information, 1 limitation, 2 failure
pub fn severity(n: &Note, failed: bool) -> u8 { if limits(&n.code) || n.code == "clean-failed" { 1 } else if failed && !["assoc", "shell-ext", "added-dll", "added-net", "update-service", "msi-actions", "reboot", "no-icon", "self-update", "task", "missing-dll", "clean-ok"].contains(&n.code.as_str()) { 2 } else { 0 } }

pub fn note(he: bool, n: &Note) -> String {
    let a = n.arg.as_str(); let mark = if he && !a.is_empty() { format!("\u{200E}{a}\u{200E}") } else { a.into() }; // keeps "C++" and paths in order inside Hebrew
    let p = |h: &str, e: &str| (if he { h } else { e }).replace("{}", &mark);
    match n.code.as_str() {
        "not-installer" => p("הקובץ אינו קובץ התקנה של Windows (EXE או MSI), או שהוא פגום.", "The file is not a Windows installer (EXE or MSI), or it is damaged."),
        "unreadable" => p("אי אפשר לקרוא את הקובץ: {}", "The file cannot be read: {}"),
        "needs64" => p("ההתקנה מיועדת ל-Windows של 64 סיביות, והמחשב הזה הוא 32 סיביות.", "This installer needs 64-bit Windows; this computer runs 32-bit."),
        "long-path" => p("נתיב תיקיית היעד ארוך מדי. בחרו תיקייה קרובה יותר לתחילת הכונן.", "The destination path is too long. Choose a folder closer to the root of the drive."),
        "write" => p("אי אפשר לכתוב לתיקיית היעד. {}", "The destination folder cannot be written. {}"),
        "msi" => p("חבילת ה-MSI לא נפרשה: {}", "The MSI package could not be applied: {}"),
        "installer-exit" => p("ההתקנה הסתיימה עם קוד שגיאה {}, וייתכן שחלק מהרכיבים חסרים.", "The installer ended with error code {}. Some components may be missing."),
        "msi-error" => p("אחת מחבילות ה-MSI שבתוך ההתקנה לא נפרשה: {}", "An MSI package inside the installer could not be applied: {}"),
        "nothing-installed" => p("ההתקנה הסתיימה בלי להתקין תוכנה (קוד {}). ייתכן שהיא בוטלה, שהיא דורשת אינטרנט, או שהיא מזהה סביבה מבודדת.", "The installer ended without installing a program (code {}). It may have been cancelled, need the internet, or detect the isolated environment."),
        "blocked" => p("Windows או תוכנת אנטי-וירוס חסמו את ההפעלה ({}).", "Windows or an antivirus blocked the start ({})."),
        "hive" | "hive-error" => p("אי אפשר ליצור את קובץ ההגדרות הפרטי של התוכנה. {}", "The program's private settings file could not be created. {}"),
        "locked" => p("קובץ בתיקייה נשאר תפוס אחרי הבדיקה. התיקייה נשארה בשם זמני.", "A file stayed in use after the test. The folder kept its temporary name."),
        "cancelled" => p("ההמרה בוטלה. הקבצים שנוצרו נמחקו.", "The conversion was cancelled. The files it created were removed."),
        "left" => p("נשארה תיקייה חלקית שלא נמחקה: {}", "An incomplete folder could not be removed: {}"),
        "hung" => p("חלון התוכנה נפתח אבל לא הגיב.", "The program's window opened but did not respond."),
        "error-dialog" => p("התוכנה הציגה הודעת שגיאה: {}", "The program showed an error: {}"),
        "crashed" => p("התוכנה קרסה מיד אחרי ההפעלה ({}).", "The program crashed right after starting ({})."),
        "closed-itself" => p("התוכנה נסגרה מיד ובלי שגיאה. בדרך כלל זה קורה כשהיא כבר פתוחה במחשב. סגרו אותה, גם ליד השעון, ונסו שוב.", "The program closed at once without an error. This usually means that it is already open on this computer. Close it, also next to the clock, and try again."),
        "path-letters" => p("התוכנה נסגרה מיד. ייתכן שהיא אינה מזהה את האותיות שבשם התיקייה. בחרו תיקיית יעד ששמה באנגלית ונסו שוב.", "The program closed at once. It may not understand the letters in the folder name. Choose a target folder with an English name and try again."),
        "no-launch" => p("התוכנה נסגרה בלי להציג חלון. ייתכן שהיא דורשת שירות, מנהל התקן או רישיון שקשור למחשב.", "The program closed without showing a window. It may need a service, a driver or a licence tied to the computer."),
        "driver" => p("ההתקנה כוללת מנהל התקן ({}). מנהל התקן אינו יכול להיות נייד, וכל יכולת שנשענת עליו לא תעבוד.", "The installer contains a driver ({}). Drivers cannot be portable; abilities that rely on it will not work."),
        "service" => p("שירות הרקע {} לא יפעל בגרסה הניידת.", "The background service {} will not run in the portable version."),
        "update-service" => p("שירות העדכון האוטומטי ({}) לא נכלל.", "The automatic update service ({}) is not included."),
        "com-server" => p("הרכיב {} נרשם ב-Windows לשימוש של תוכנות אחרות, ולא יהיה זמין להן.", "{} registers with Windows for use by other programs and will not be available to them."),
        "level" => p("התוכנה לא עלתה בבידוד מלא, ולכן היא רצה בבידוד קל יותר. חלק מההגדרות עלולות להישמר במחשב.", "The program did not start with full isolation, so it uses a lighter one. Some settings may be stored on the computer."),
        "leak" => p("נוסף למחשב עצמו, מחוץ לתיקייה הניידת: {}", "Added to the computer itself, outside the portable folder: {}"),
        "host-module" => p("התוכנה השתמשה ברכיב של המחשב הזה: {}", "The program used a component of this computer: {}"),
        "missing-dll" => p("אחד הרכיבים מבקש את הספרייה {}, שאינה כלולה בהתקנה ואינה קיימת במחשב הזה. גם בהתקנה רגילה היא הייתה חסרה.", "One component asks for the library {}, which is neither in the installer nor on this computer. A normal installation would lack it too."),
        "net-missing" => p("התוכנה דורשת {}. הרכיב לא נמצא במחשב הזה ולכן לא צורף.", "The program needs {}. It was not found on this computer, so it is not included."),
        "net35" => p("התוכנה דורשת ‎.NET Framework 3.5, שצריך להפעיל ב-Windows של כל מחשב.", "The program needs .NET Framework 3.5, which has to be enabled in Windows on each computer."),
        "webview" => p("התוכנה משתמשת ב-Microsoft Edge WebView2. הוא קיים ב-Windows 11 וברוב מחשבי Windows 10, אך אינו חלק מהתיקייה.", "The program uses Microsoft Edge WebView2. Windows 11 and most Windows 10 computers have it, but it is not part of the folder."),
        "no-window" => p("התוכנה פועלת אבל לא הציגה חלון. אם היא יושבת ליד השעון זה תקין, וכדאי לבדוק ידנית.", "The program is running but showed no window. That is normal for a tray program; please check it yourself."),
        "console" => p("זו תוכנת שורת פקודה, ולכן בדיקת ההפעלה חלקית.", "This is a command-line program, so the launch test is limited."),
        "not-moved" => p("לא היה אפשר לבדוק הפעלה מתיקייה אחרת.", "Starting from another folder could not be tested."),
        "task" => p("משימה מתוזמנת או חבילת Store שההתקנה ביקשה ליצור ב-Windows לא נוצרה.", "A scheduled task or Store package that the installer wanted to add to Windows was not created."),
        "self-update" => p("העדכון האוטומטי של התוכנה נחסם. כדי לעדכן, ממירים את קובץ ההתקנה של הגרסה החדשה.", "The automatic update of the program was blocked. To update it, convert the installer of the new version."),
        "added-dll" => p("צורפה ספריית מערכת נדרשת: {}", "Added a required runtime library: {}"),
        "added-net" => p("צורף רכיב נדרש: {}", "Added a required component: {}"),
        "msi-actions" => p("{} פעולות מיוחדות של ההתקנה לא בוצעו. לרוב אין לכך השפעה.", "{} special installer actions were skipped. This usually has no effect."),
        "shell-ext" => p("הפקודות של התוכנה לא יופיעו בלחיצה ימנית בסייר הקבצים.", "The program's commands will not appear in the Explorer right-click menu."),
        "assoc" => p("קבצים לא ייפתחו בתוכנה בלחיצה כפולה. אפשר לגרור אותם אליה או לפתוח מתוכה.", "Double-clicking files will not open them in this program. Drag them onto it or open them from inside."),
        "reboot" => p("ההתקנה ביקשה הפעלה מחדש של Windows. הבקשה נחסמה.", "The installer asked to restart Windows. The request was blocked."),
        "no-icon" => p("סמל התוכנה לא הועתק אל קובץ ההפעלה.", "The program's icon could not be copied to the launcher."),
        "no-sandbox" => p("Windows Sandbox אינו מופעל במחשב הזה.", "Windows Sandbox is not enabled on this computer."),
        "clean-incomplete" => p("הבדיקה ב-Windows נקי לא הסתיימה, ולכן לא השתנה דבר בתוצאה.", "The clean Windows check did not finish; the result is unchanged."),
        "clean-ok" => p("התוכנה עלתה גם ב-Windows נקי.", "The program also started on a clean Windows."),
        "clean-failed" => p("ב-Windows נקי התוכנה לא עלתה. {}", "The program did not start on a clean Windows. {}"),
        c => format!("{c} {a}"),
    }
}
