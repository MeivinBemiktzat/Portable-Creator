/* Portable Creator - launcher.
 *   App.exe [args]                      start the portable application
 *   pc32.exe /capture <exe> <args>      run an installer inside the virtual layer
 *   pc32.exe /verify <seconds> <out>    start the application, observe it, write the findings
 *   pcNN.exe /inject <pid>              helper for processes of the other bitness
 */
#include "common.h"
#include <shellapi.h>
#include <shlobj.h>
#include <sddl.h>

#define CAP 1024
static WCHAR g_root[CAP], g_rt[CAP], g_ini[CAP], g_temp[CAP], g_log[CAP], g_self[CAP];
static HANDLE g_job; static HKEY g_hive;

static BOOL hebrew(void) { return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_HEBREW; }
static void fail(PCW he, PCW en, PCW extra) {
    WCHAR m[1600]; BOOL h = hebrew();
    scpy(m, h ? he : en, 1600); if (extra) { scat(m, L"\n\n", 1600); scat(m, extra, 1600); }
    MessageBoxW(NULL, m, L"Portable", MB_ICONERROR | (h ? MB_RTLREADING | MB_RIGHT : 0));
}
static void ini(PCW key, PCW def, WCHAR *out, int cap) { GetPrivateProfileStringW(L"App", key, def, out, cap, g_ini); }
static BOOL is_dir(PCW p) { DWORD a = GetFileAttributesW(p); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
static BOOL is_file(PCW p) { DWORD a = GetFileAttributesW(p); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }
static void mkdirs(PCW p) { WCHAR b[CAP]; int i; scpy(b, p, CAP); for (i = 3; b[i]; i++) if (b[i] == '\\') { b[i] = 0; CreateDirectoryW(b, NULL); b[i] = '\\'; } CreateDirectoryW(b, NULL); }
static void rmtree(PCW p) {
    WCHAR b[CAP]; WIN32_FIND_DATAW f; HANDLE h;
    scpy(b, p, CAP); scat(b, L"\\*", CAP);
    if ((h = FindFirstFileW(b, &f)) != INVALID_HANDLE_VALUE) {
        do {
            if (!scmpi(f.cFileName, L".") || !scmpi(f.cFileName, L"..")) continue;
            scpy(b, p, CAP); scat(b, L"\\", CAP); scat(b, f.cFileName, CAP);
            if (f.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) RemoveDirectoryW(b);
            else if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree(b);
            else { if (f.dwFileAttributes & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(b, FILE_ATTRIBUTE_NORMAL); DeleteFileW(b); }
        } while (FindNextFileW(h, &f));
        FindClose(h);
    }
    RemoveDirectoryW(p);
}

/* ---- path map -------------------------------------------------------- */
static WCHAR *g_map; static int g_mapcap = 24000;
static void add(PCW prefix, PCW kind, PCW target) {
    WCHAR s[CAP];
    if (!prefix || slen(prefix) < 3) return;
    scat(g_map, prefix, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, kind, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, target, g_mapcap); scat(g_map, L"\n", g_mapcap);
    if (GetShortPathNameW(prefix, s, CAP) && scmpi(s, prefix)) {       /* C:\Users\LONGNA~1 */
        scat(g_map, s, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, kind, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, target, g_mapcap); scat(g_map, L"\n", g_mapcap);
    }
}
static void add_drive(PCW d, PCW kind, PCW folder) {                    /* "D:" is too short for add() */
    WCHAR t[CAP]; UINT ty; WCHAR r[4]; r[0] = d[0]; r[1] = ':'; r[2] = '\\'; r[3] = 0; ty = GetDriveTypeW(r);
    if (ty != DRIVE_FIXED && ty != DRIVE_REMOVABLE) return;
    scpy(t, g_root, CAP); scat(t, L"\\Files\\", CAP); scat(t, folder, CAP);
    scat(g_map, d, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, kind, g_mapcap); scat(g_map, L"\t", g_mapcap); scat(g_map, t, g_mapcap); scat(g_map, L"\n", g_mapcap);
}
static void addf(PCW base, PCW sub, PCW kind, PCW folder) {
    WCHAR p[CAP], t[CAP]; if (!base) return;
    scpy(p, base, CAP); scat(p, sub, CAP); scpy(t, g_root, CAP); scat(t, L"\\Files\\", CAP); scat(t, folder, CAP); add(p, kind, t);
}
static void profile_map(PCW prof, BOOL capture) {
    addf(prof, L"\\AppData\\Local\\Temp", L"x", L"Temp");
    addf(prof, L"\\AppData\\Roaming", L"o", L"AppData"); addf(prof, L"\\AppData\\LocalLow", L"o", L"LocalLow"); addf(prof, L"\\AppData\\Local", L"o", L"LocalAppData");
    addf(prof, L"", capture ? L"o" : L"d", L"Profile");
}
static void set_folder_env(PCW var, PCW priv, PCW folder, BOOL redirect) {
    WCHAR k[60], t[CAP]; WCHAR *old = envdup(var);
    scpy(k, L"PC_ENV_", 60); scat(k, var, 60); if (old) { SetEnvironmentVariableW(k, old); xfree(old); }
    scpy(t, g_root, CAP); scat(t, L"\\Files\\", CAP); scat(t, folder, CAP);
    if (priv) SetEnvironmentVariableW(priv, t);
    if (redirect) { mkdirs(t); SetEnvironmentVariableW(var, t); }
}
static void setup_env(PCW mode, int level) {
    BOOL cap = !scmpi(mode, L"capture"); WCHAR *pf, *pf86, *pd = envdup(L"ProgramData"), *win = envdup(L"SystemRoot"), *prof = envdup(L"USERPROFILE"), *pub = envdup(L"PUBLIC"), *sd = envdup(L"SystemDrive");
    WCHAR b[CAP], t[CAP], n[2] = { 0, 0 }; DWORD h = 5381; int i;
    pf = envdup(L"ProgramW6432"); if (!pf) pf = envdup(L"ProgramFiles");
    pf86 = envdup(L"ProgramFiles(x86)");
    g_map = xalloc(g_mapcap * 2);
    ini(L"LastRoot", L"", b, CAP);
    if (!cap && b[0] && scmpi(b, g_root)) add(b, L"t", g_root);        /* the folder moved: old absolute paths stay valid */
    for (i = 0; g_root[i]; i++) h = h * 33 + lower(g_root[i]);
    GetTempPathW(CAP, g_temp); scat(g_temp, L"PortableCreator_", CAP); utoa10(h, b); scat(g_temp, b, CAP); mkdirs(g_temp);
    add(g_temp, L"x", g_temp); scpy(t, L"\\", CAP); scat(t, sbase(g_temp), CAP); scat(t, L"\\", CAP); SetEnvironmentVariableW(L"PC_TEMP", t);
    addf(pf, L"", L"o", L"ProgramFiles"); addf(pf86, L"", L"o", L"ProgramFilesX86"); addf(pd, L"", L"o", L"ProgramData");
    if (win) { scpy(b, win, CAP); scat(b, L"\\Temp", CAP); add(b, L"x", b); }
    addf(win, L"", L"o", L"Windows");
    profile_map(prof, cap);
    ini(L"Profile", L"", b, CAP);                                        /* user folder of the computer that did the capture */
    if (b[0] && (!prof || scmpi(b, prof))) { profile_map(b, TRUE); }
    addf(pub, L"", L"o", L"Public");
    if (sd) { add_drive(sd, cap ? L"o" : L"r", L"Drive_C"); if (scmpi(sd, L"C:")) add_drive(L"C:", cap ? L"x" : L"r", L"Drive_C"); }
    { WCHAR d[3] = L"D:", f[12]; DWORD m = GetLogicalDrives(); int k;     /* other drives */
      for (k = 2; k < 26; k++) if ((m >> k) & 1) { d[0] = 'A' + k; if (!scmpi(d, L"C:") || (sd && !scmpi(d, sd))) continue; scpy(f, L"Drive_", 12); f[6] = d[0]; f[7] = 0; add_drive(d, cap ? L"o" : L"r", f); } }
    SetEnvironmentVariableW(L"PC_MAP", g_map);
    SetEnvironmentVariableW(L"PC_ROOT", g_root); SetEnvironmentVariableW(L"PC_MODE", mode);
    n[0] = '0' + level; SetEnvironmentVariableW(L"PC_LEVEL", n);
    if (sd && QueryDosDeviceW(sd, t, CAP)) SetEnvironmentVariableW(L"PC_DEVICE", t);
    scpy(b, g_root, CAP); scat(b, L"\\Data", CAP); mkdirs(b); scat(b, L"\\registry.dat", CAP); SetEnvironmentVariableW(L"PC_HIVE", b);
    if (scmpi(mode, L"run")) { scpy(g_log, g_root, CAP); scat(g_log, cap ? L"\\Data\\capture.log" : L"\\Data\\verify.log", CAP); SetEnvironmentVariableW(L"PC_LOG", g_log); }
    set_folder_env(L"APPDATA", L"PC_DIR_AppData", L"AppData", !cap); set_folder_env(L"LOCALAPPDATA", L"PC_DIR_LocalAppData", L"LocalAppData", !cap);
    set_folder_env(L"ProgramData", L"PC_DIR_ProgramData", L"ProgramData", !cap); set_folder_env(L"ALLUSERSPROFILE", NULL, L"ProgramData", !cap);
    scpy(t, g_root, CAP); scat(t, L"\\Files\\LocalLow", CAP); SetEnvironmentVariableW(L"PC_DIR_LocalLow", t);
    { WCHAR *o = envdup(L"TEMP"); if (o) SetEnvironmentVariableW(L"PC_ENV_TEMP", o); o = envdup(L"TMP"); if (o) SetEnvironmentVariableW(L"PC_ENV_TMP", o); }
    SetEnvironmentVariableW(L"TEMP", g_temp); SetEnvironmentVariableW(L"TMP", g_temp);
    scpy(t, g_root, CAP); scat(t, L"\\Files\\ProgramFiles\\dotnet", CAP); if (is_dir(t)) SetEnvironmentVariableW(L"DOTNET_ROOT", t);
    scpy(t, g_root, CAP); scat(t, L"\\Files\\ProgramFilesX86\\dotnet", CAP); if (is_dir(t)) SetEnvironmentVariableW(L"DOTNET_ROOT(x86)", t);
    if (!cap) {                                                          /* variables the installer registered */
        WCHAR *all = xalloc(16000), *p, *q, *v;
        GetPrivateProfileSectionW(L"Environment", all, 8000, g_ini);
        for (p = all; *p; p += slen(p) + 1) { for (q = p; *q && *q != '='; q++); if (!*q) continue; *q = 0; v = xalloc(16000); if (ExpandEnvironmentStringsW(q + 1, v, 8000)) SetEnvironmentVariableW(p, v); *q = '='; }
        xfree(all);
    }
}

/* ---- private registry ------------------------------------------------ */
static BOOL hive_load(void) {
    PSECURITY_DESCRIPTOR sd; BOOL fresh;
    WCHAR f[CAP], b[CAP]; LONG e; WCHAR *k = envdup(L"PC_REGKEY");
    if (k) { xfree(k); return TRUE; }
    scpy(f, g_root, CAP); scat(f, L"\\Data\\registry.dat", CAP); scpy(b, g_root, CAP); scat(b, L"\\Data\\registry.bak", CAP);
    fresh = !is_file(f); e = RegLoadAppKeyW(f, &g_hive, KEY_ALL_ACCESS, 0, 0);
    /* accounts differ between computers: everyone who can open the folder may use its registry */
    if (!e && fresh && ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;WD)(A;CI;KR;;;AC)", 1, &sd, NULL)) { RegSetKeySecurity(g_hive, DACL_SECURITY_INFORMATION, sd); LocalFree(sd); }
    if (e && is_file(b)) { CopyFileW(b, f, FALSE); e = RegLoadAppKeyW(f, &g_hive, KEY_ALL_ACCESS, 0, 0); }
    if (e) { WCHAR n[12]; utoa10(e, n); log_event(g_log[0] ? g_log : NULL, L"hive-error", n); g_hive = NULL; }
    return !e;
}
static void hive_close(void) {
    WCHAR f[CAP], b[CAP]; int i;
    if (!g_hive) return;
    RegFlushKey(g_hive); RegCloseKey(g_hive); g_hive = NULL;
    scpy(f, g_root, CAP); scat(f, L"\\Data\\registry.dat", CAP); scpy(b, g_root, CAP); scat(b, L"\\Data\\registry.bak", CAP);
    for (i = 0; i < 10; i++) { if (CopyFileW(f, b, FALSE)) break; Sleep(100); }   /* unloading is asynchronous */
}

/* ---- processes ------------------------------------------------------- */
static BOOL inject(HANDLE p) {
    WCHAR d[CAP]; scpy(d, g_rt, CAP);
    if (same_arch(p)) { scat(d, sizeof(void *) == 8 ? L"\\pc64.dll" : L"\\pc32.dll", CAP); return inject_dll(p, d); }
    else {
        WCHAR c[CAP], n[12]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 1; memset(&si, 0, sizeof si); si.cb = sizeof si;
        utoa10(GetProcessId(p), n); scpy(c, L"\"", CAP); scat(c, g_rt, CAP); scat(c, sizeof(void *) == 8 ? L"\\pc32.exe\" /inject " : L"\\pc64.exe\" /inject ", CAP); scat(c, n, CAP);
        if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return FALSE;
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return code == 0;
    }
}
/* token without administrator rights, so an installer cannot reach the real system */
static HANDLE limited_token(void) {
    HANDLE t, r = NULL; TOKEN_ELEVATION el; DWORD n; BYTE ub[200]; TOKEN_OWNER ow; PSECURITY_DESCRIPTOR sd; WCHAR s[300]; LPWSTR sid;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t)) return NULL;
    if (GetTokenInformation(t, TokenElevation, &el, sizeof el, &n) && el.TokenIsElevated && CreateRestrictedToken(t, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &r)) {
        if (GetTokenInformation(t, TokenUser, ub, sizeof ub, &n)) {
            ow.Owner = ((TOKEN_USER *)ub)->User.Sid; SetTokenInformation(r, TokenOwner, &ow, sizeof ow);
            if (ConvertSidToStringSidW(ow.Owner, &sid)) {
                scpy(s, L"D:(A;;GA;;;SY)(A;;GA;;;", 300); scat(s, sid, 300); scat(s, L")", 300);
                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(s, 1, &sd, NULL)) { BOOL p, d; PACL a; TOKEN_DEFAULT_DACL dd; if (GetSecurityDescriptorDacl(sd, &p, &a, &d)) { dd.DefaultDacl = a; SetTokenInformation(r, TokenDefaultDacl, &dd, sizeof dd + a->AclSize); } }
            }
        }
    }
    CloseHandle(t); return r;
}
static BOOL spawn(PCW exe, WCHAR *cmd, PCW dir, BOOL limited, BOOL inj, PROCESS_INFORMATION *pi) {
    STARTUPINFOW si; BOOL ok; HANDLE tok = limited ? limited_token() : NULL; DWORD e;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (tok) ok = CreateProcessAsUserW(tok, exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, dir, &si, pi);
    else ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, dir, &si, pi);
    if (!ok) return FALSE;
    AssignProcessToJobObject(g_job, pi->hProcess);
    if (inj && !inject(pi->hProcess)) { e = GetLastError(); log_event(g_log[0] ? g_log : NULL, L"inject-failed", exe ? exe : cmd); TerminateProcess(pi->hProcess, 1); SetLastError(e ? e : ERROR_ACCESS_DENIED); return FALSE; }
    ResumeThread(pi->hThread); return TRUE;
}
static DWORD job_count(void) { JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a; memset(&a, 0, sizeof a); QueryInformationJobObject(g_job, JobObjectBasicAccountingInformation, &a, sizeof a, NULL); return a.ActiveProcesses; }
static void make_job(BOOL kill) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; g_job = CreateJobObjectW(NULL, NULL); memset(&l, 0, sizeof l);
    if (kill) { l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &l, sizeof l); }
}
static void wait_job(HANDLE proc) {                                      /* no polling: the job signals when it is empty */
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); JOBOBJECT_ASSOCIATE_COMPLETION_PORT a; DWORD m; ULONG_PTR k; LPOVERLAPPED o;
    a.CompletionKey = NULL; a.CompletionPort = port;
    if (port && SetInformationJobObject(g_job, JobObjectAssociateCompletionPortInformation, &a, sizeof a) && job_count())
        while (job_count() && GetQueuedCompletionStatus(port, &m, &k, &o, 60000 * 5) + 1) if (m == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) break;
    WaitForSingleObject(proc, INFINITE);
}

/* ---- fonts ------------------------------------------------------------ */
static void fonts(BOOL load) {
    WCHAR d[CAP], p[CAP]; WIN32_FIND_DATAW f; HANDLE h;
    scpy(d, g_root, CAP); scat(d, L"\\Files\\Windows\\Fonts\\", CAP); scpy(p, d, CAP); scat(p, L"*.?t?", CAP);
    if ((h = FindFirstFileW(p, &f)) == INVALID_HANDLE_VALUE) return;
    do { scpy(p, d, CAP); scat(p, f.cFileName, CAP); if (load) AddFontResourceW(p); else RemoveFontResourceW(p); } while (FindNextFileW(h, &f));
    FindClose(h);
}

/* ---- verification ------------------------------------------------------ */
typedef struct { DWORD pids[256]; DWORD n; HWND best; int area; HWND all[64]; int nall; } FIND;
static BOOL CALLBACK enum_win(HWND h, LPARAM lp) {
    FIND *f = (FIND *)lp; DWORD pid, i; RECT r;
    GetWindowThreadProcessId(h, &pid);
    for (i = 0; i < f->n; i++) if (f->pids[i] == pid) {
        if (!IsWindowVisible(h) || !GetWindowRect(h, &r)) return TRUE;
        if (f->nall < 64) f->all[f->nall++] = h;
        {   /* a helper started from the temporary folder (an updater, for example) is no proof that the program itself works */
            HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); WCHAR n[CAP]; DWORD c = CAP; BOOL other = p && QueryFullProcessImageNameW(p, 0, n, &c) && sstri(n, sbase(g_temp));
            if (p) CloseHandle(p);
            if (other) return TRUE;
        }
        if ((r.right - r.left) * (r.bottom - r.top) > f->area) { f->area = (r.right - r.left) * (r.bottom - r.top); f->best = h; }
        return TRUE;
    }
    return TRUE;
}
static void find_windows(FIND *f) {
    struct { DWORD a, n; ULONG_PTR p[256]; } l; DWORD i; memset(f, 0, sizeof *f); memset(&l, 0, sizeof l);
    QueryInformationJobObject(g_job, JobObjectBasicProcessIdList, &l, sizeof l, NULL);
    for (i = 0; i < l.n && i < 256; i++) f->pids[f->n++] = (DWORD)l.p[i];
    EnumWindows(enum_win, (LPARAM)f);
}
static BOOL CALLBACK child_text(HWND h, LPARAM lp) { WCHAR t[300]; DWORD_PTR n = 0; t[0] = 0; if (SendMessageTimeoutW(h, WM_GETTEXT, 300, (LPARAM)t, SMTO_ABORTIFHUNG, 1000, &n) && n > 3) { scat((WCHAR *)lp, t, 900); scat((WCHAR *)lp, L" / ", 900); } return TRUE; }
static void verify(PCW out, int secs, PROCESS_INFORMATION *pi) {
    DWORD t0 = GetTickCount(), seen = 0, code = STILL_ACTIVE; FIND f; WCHAR b[1000], n[12]; HWND w = NULL, prev = NULL; int hung = 0; BOOL steady = FALSE;
    while (GetTickCount() - t0 < (DWORD)secs * (seen ? 2000 : 1000)) {   /* something is visible: allow a slow start */
        Sleep(250); find_windows(&f);
        if (f.best && f.area > 2500) {
            if (!seen || f.best != prev) { seen = GetTickCount(); prev = f.best; }
            w = f.best;                                                  /* a window without a caption may be a splash screen: wait longer */
            if (GetTickCount() - seen > ((GetWindowLongW(w, GWL_STYLE) & WS_CAPTION) == WS_CAPTION ? 5000u : 25000u)) { steady = TRUE; break; }
        } else seen = 0;
        if (!job_count()) break;
    }
    GetExitCodeProcess(pi->hProcess, &code);
    if (w && seen && steady) {
        DWORD_PTR res; hung = !SendMessageTimeoutW(w, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 5000, &res);
        b[0] = 0; GetWindowTextW(w, b, 300); log_event(out, L"window", b);
        hung |= sstri(b, L"error") ? 2 : 0;                              /* a window titled "error": keep its text for the report */
        GetClassNameW(w, b, 200); log_event(out, L"class", b);
        if (!scmpi(b, L"#32770") || (hung & 2)) { b[0] = 0; EnumChildWindows(w, child_text, (LPARAM)b); log_event(out, L"dialog", b); }
        if (hung & 1) log_event(out, L"hung", L"1");
    }
    if (code != STILL_ACTIVE) { utoa10(code, n); log_event(out, L"exit", n); }
    utoa10(job_count(), n); log_event(out, L"alive", n);
    utoa10(GetTickCount() - t0, n); log_event(out, L"ms", n);
    find_windows(&f); { int i; for (i = 0; i < f.nall; i++) PostMessageW(f.all[i], WM_CLOSE, 0, 0); }
    { int i; for (i = 0; i < 32 && job_count(); i++) Sleep(250); }
    log_event(out, L"closed", job_count() ? L"0" : L"1");
    TerminateJobObject(g_job, 0); Sleep(300);
}

/* ---- entry -------------------------------------------------------------- */
static PCW skip_arg(PCW c) { if (*c == '"') { c++; while (*c && *c != '"') c++; if (*c) c++; } else while (*c && *c != ' ') c++; while (*c == ' ') c++; return c; }
static void take(PCW *c, WCHAR *o, int cap) { PCW s = *c, e = skip_arg(s); int n = 0; if (*s == '"') { s++; while (s[n] && s[n] != '"') n++; } else while (s[n] && s[n] != ' ') n++; if (n >= cap) n = cap - 1; memcpy(o, s, n * 2); o[n] = 0; *c = e; }

static int run(void) {
    PCW args = skip_arg(GetCommandLineW()); WCHAR verb[40], a[CAP], exe[CAP], dir[CAP], extra[CAP]; WCHAR *cmd; PROCESS_INFORMATION pi; int level, i, cap; DWORD e, code = 0; PCW rest;
    HANDLE mx; DWORD t0; BOOL vf = FALSE; int secs = 0; WCHAR out[CAP];
    GetModuleFileNameW(NULL, g_self, CAP); scpy(g_root, g_self, CAP);
    for (i = slen(g_root); i && g_root[i] != '\\'; i--) ; g_root[i] = 0;
    if (!scmpi(sbase(g_root), L"Runtime")) for (; i && g_root[i] != '\\'; i--) g_root[i] = 0;
    if (i && g_root[i] == '\\') g_root[i] = 0;
    i = slen(g_root); if (i && g_root[i-1] == '\\') g_root[i-1] = 0;
    scpy(g_rt, g_root, CAP); scat(g_rt, L"\\Runtime", CAP); scpy(g_ini, g_rt, CAP); scat(g_ini, L"\\app.ini", CAP);

    rest = args; take(&rest, verb, 40);
    if (!scmpi(verb, L"/inject")) {
        HANDLE p; DWORD id = 0; WCHAR d[CAP]; PCW q = rest;
        while (*q >= '0' && *q <= '9') id = id * 10 + *q++ - '0';
        p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, id); scpy(d, g_rt, CAP); scat(d, sizeof(void *) == 8 ? L"\\pc64.dll" : L"\\pc32.dll", CAP);
        return (p && inject_dll(p, d)) ? 0 : 1;
    }
    if (!scmpi(verb, L"/capture")) {
        setup_env(L"capture", 3); SetEnvironmentVariableW(L"__COMPAT_LAYER", L"RunAsInvoker"); make_job(TRUE);
        if (!hive_load()) return 90;
        { PCW q = rest; take(&q, exe, CAP); for (i = slen(exe); i && exe[i] != '\\'; i--) ; exe[i] = 0; if (i) SetEnvironmentVariableW(L"PC_SRC", exe); }
        cmd = sdup(rest);
        if (!spawn(NULL, cmd, NULL, TRUE, TRUE, &pi)) { e = GetLastError(); utoa10(e, verb); log_event(g_log, L"start-failed", verb); return 91; }
        WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code); utoa10(code, verb); log_event(g_log, L"installer-exit", verb);
        for (i = 0; i < 4 * 8 && job_count(); i++) Sleep(250);           /* a started application may linger; children that still copy keep the log growing */
        { WIN32_FILE_ATTRIBUTE_DATA d0, d1; int quiet = 0; memset(&d0, 0, sizeof d0);
          while (job_count() && quiet < 24) { FIND f; find_windows(&f); GetFileAttributesExW(g_log, GetFileExInfoStandard, &d1); if (d1.nFileSizeLow == d0.nFileSizeLow && !f.best) quiet++; else quiet = f.best ? quiet + 1 : 0; d0 = d1; Sleep(500); } }
        TerminateJobObject(g_job, 0); Sleep(300); hive_close(); rmtree(g_temp); return 0;
    }
    if (!scmpi(verb, L"/verify")) { PCW q = rest; WCHAR n[20]; vf = TRUE; take(&q, n, 20); for (i = 0; n[i]; i++) secs = secs * 10 + n[i] - '0'; take(&q, out, CAP); args = q; SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX); }

    ini(L"Exe", L"", a, CAP);
    if (!a[0]) { fail(L"\x05D4\x05E7\x05D5\x05D1\x05E5 Runtime\\app.ini \x05D7\x05E1\x05E8 \x05D0\x05D5 \x05E4\x05D2\x05D5\x05DD.", L"Runtime\\app.ini is missing or damaged.", NULL); return 1; }
    scpy(exe, g_root, CAP); scat(exe, L"\\", CAP); scat(exe, a, CAP);
    if (!is_file(exe)) { fail(L"\x05E7\x05D5\x05D1\x05E5 \x05D4\x05EA\x05D5\x05DB\x05E0\x05D4 \x05DC\x05D0 \x05E0\x05DE\x05E6\x05D0:", L"The application file was not found:", exe); return 1; }
    level = GetPrivateProfileIntW(L"App", L"Level", 3, g_ini);
    scpy(a, g_root, CAP); scat(a, L"\\Data", CAP); mkdirs(a); scat(a, L"\\.write", CAP);
    { HANDLE h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
      if (h == INVALID_HANDLE_VALUE) { fail(L"\x05D0\x05D9\x05DF \x05D4\x05E8\x05E9\x05D0\x05EA \x05DB\x05EA\x05D9\x05D1\x05D4 \x05D1\x05EA\x05D9\x05E7\x05D9\x05D9\x05D4 \x05D4\x05E0\x05D9\x05D9\x05D3\x05EA. \x05D9\x05E9 \x05DC\x05D4\x05E2\x05D1\x05D9\x05E8 \x05D0\x05D5\x05EA\x05D4 \x05DC\x05DE\x05E7\x05D5\x05DD \x05E9\x05E0\x05D9\x05EA\x05DF \x05DC\x05DB\x05EA\x05D9\x05D1\x05D4.", L"The portable folder is read-only. Move it to a writable location.", g_root); return 1; } CloseHandle(h); }
    setup_env(vf ? L"verify" : L"run", level); WritePrivateProfileStringW(L"App", L"LastRoot", g_root, g_ini);
    scpy(a, sbase(g_temp), CAP); mx = CreateMutexW(NULL, FALSE, a);
    if (level >= 2 && !hive_load()) { fail(L"\x05DC\x05D0 \x05E0\x05D9\x05EA\x05DF \x05DC\x05D8\x05E2\x05D5\x05DF \x05D0\x05EA \x05E7\x05D5\x05D1\x05E5 \x05D4\x05D4\x05D2\x05D3\x05E8\x05D5\x05EA Data\\registry.dat.", L"The settings file Data\\registry.dat cannot be loaded.", NULL); return 1; }
    fonts(TRUE); make_job(vf);
    ini(L"Dir", L"", a, CAP); scpy(dir, g_root, CAP); if (a[0]) { scat(dir, L"\\", CAP); scat(dir, a, CAP); } else { scpy(dir, exe, CAP); for (i = slen(dir); i && dir[i] != '\\'; i--) ; dir[i] = 0; }
    ini(L"Args", L"", extra, CAP);
    cap = slen(exe) + slen(extra) + slen(args) + 10; cmd = xalloc(cap * 2);
    scpy(cmd, L"\"", cap); scat(cmd, exe, cap); scat(cmd, L"\"", cap); if (extra[0]) { scat(cmd, L" ", cap); scat(cmd, extra, cap); } if (*args) { scat(cmd, L" ", cap); scat(cmd, args, cap); }
    if (vf) SetEnvironmentVariableW(L"__COMPAT_LAYER", L"RunAsInvoker");
    if (!spawn(exe, cmd, dir, vf, level >= 2, &pi)) {
        e = GetLastError();
        if (e == ERROR_ELEVATION_REQUIRED && !vf) {
            SHELLEXECUTEINFOW s; memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.lpVerb = L"runas"; s.lpFile = g_self; s.lpParameters = args; s.nShow = SW_SHOWNORMAL;
            hive_close(); return ShellExecuteExW(&s) ? 0 : 1;
        }
        utoa10(e, verb);
        if (vf) { log_event(out, L"start-failed", verb); hive_close(); return 2; }
        { WCHAR m[600]; FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, e, 0, m, 600, NULL);
          fail(L"\x05D4\x05EA\x05D5\x05DB\x05E0\x05D4 \x05DC\x05D0 \x05D4\x05E6\x05DC\x05D9\x05D7\x05D4 \x05DC\x05E2\x05DC\x05D5\x05EA. \x05D0\x05DD \x05EA\x05D5\x05DB\x05E0\x05EA \x05D0\x05E0\x05D8\x05D9-\x05D5\x05D9\x05E8\x05D5\x05E1 \x05D7\x05E1\x05DE\x05D4 \x05D0\x05EA \x05EA\x05D9\x05E7\x05D9\x05D9\x05EA Runtime, \x05D9\x05E9 \x05DC\x05D4\x05D5\x05E1\x05D9\x05E3 \x05D0\x05D5\x05EA\x05D4 \x05DC\x05D7\x05E8\x05D9\x05D2\x05D9\x05DD.", L"The application could not be started. If an antivirus blocked the Runtime folder, add it to the exclusions.", m); }
        hive_close(); return 1;
    }
    t0 = GetTickCount();
    if (vf) verify(out, secs, &pi); else { SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1); wait_job(pi.hProcess); }
    GetExitCodeProcess(pi.hProcess, &code); hive_close(); CloseHandle(mx);
    if (!vf && code == PC_NOHIVE) fail(L"\x05DC\x05D0 \x05E0\x05D9\x05EA\x05DF \x05DC\x05D8\x05E2\x05D5\x05DF \x05D0\x05EA \x05E7\x05D5\x05D1\x05E5 \x05D4\x05D4\x05D2\x05D3\x05E8\x05D5\x05EA Data\\registry.dat.", L"The settings file Data\\registry.dat cannot be loaded.", NULL);
    else if (!vf && code && GetTickCount() - t0 < 4000) {      /* older programs cannot read a folder name outside the system language */
        BOOL lost = FALSE; WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, g_root, -1, NULL, 0, NULL, &lost);
        if (lost) fail(L"\x05D4\x05EA\x05D5\x05DB\x05E0\x05D4 \x05E0\x05E1\x05D2\x05E8\x05D4 \x05DE\x05D9\x05D3. \x05D9\x05D9\x05EA\x05DB\x05DF \x05E9\x05D4\x05D9\x05D0 \x05D0\x05D9\x05E0\x05D4 \x05DE\x05D6\x05D4\x05D4 \x05D0\x05EA \x05D4\x05D0\x05D5\x05EA\x05D9\x05D5\x05EA \x05E9\x05D1\x05E9\x05DD \x05D4\x05EA\x05D9\x05E7\x05D9\x05D9\x05D4. \x05DE\x05D5\x05DE\x05DC\x05E5 \x05DC\x05D4\x05E2\x05D1\x05D9\x05E8 \x05D0\x05EA \x05D4\x05EA\x05D9\x05E7\x05D9\x05D9\x05D4 \x05D4\x05E0\x05D9\x05D9\x05D3\x05EA \x05DC\x05DE\x05E7\x05D5\x05DD \x05E9\x05E9\x05DE\x05D5 \x05D1\x05D0\x05E0\x05D2\x05DC\x05D9\x05EA, \x05D5\x05DC\x05E0\x05E1\x05D5\x05EA \x05E9\x05D5\x05D1.", L"The program closed at once. It may not understand the letters in the folder name. Move the portable folder to a place with an English name and try again.", g_root);
    }
    { WCHAR m[CAP]; HANDLE o; scpy(m, sbase(g_temp), CAP); o = OpenMutexW(SYNCHRONIZE, FALSE, m);      /* the last instance cleans up */
      if (o) CloseHandle(o); else { fonts(FALSE); rmtree(g_temp); } }
    return 0;
}
void Entry(void) { ExitProcess(run()); }
