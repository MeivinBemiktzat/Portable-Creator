/* Portable Creator - in-process virtualisation layer.
 *
 * Loaded into every process of a portable application (and, while capturing,
 * into every process of the original installer). File and registry calls are
 * intercepted at the ntdll boundary, so every language runtime and installer
 * technology above it is covered.
 */
#include "common.h"
#include <winternl.h>
#include <shlobj.h>
#include <shellapi.h>
#include "minhook/MinHook.h"

#define MAXP 1100                       /* longest path (WCHARs) we virtualise */
#define OK(s) ((NTSTATUS)(s) >= 0)
#define ST_NO_MORE_FILES   ((NTSTATUS)0x80000006)
#define ST_NO_MORE_ENTRIES ((NTSTATUS)0x8000001A)
#define ST_NO_SUCH_FILE    ((NTSTATUS)0xC000000F)
#define ST_COLLISION       ((NTSTATUS)0xC0000035)
#define ST_NOT_FOUND       ((NTSTATUS)0xC0000034)
#define ST_PATH_NOT_FOUND  ((NTSTATUS)0xC000003A)
#define ST_ACCESS_DENIED   ((NTSTATUS)0xC0000022)
#define ST_OVERFLOW        ((NTSTATUS)0x80000005)
#define ST_TOO_SMALL       ((NTSTATUS)0xC0000023)

typedef struct { LARGE_INTEGER t[4]; ULONG Attributes; } BASIC_INFO;
typedef struct { LARGE_INTEGER t[4]; LARGE_INTEGER a, e; ULONG Attributes; } NETOPEN_INFO;

#define NTFN(ret, name, args) typedef ret (NTAPI *P##name) args; static P##name o_##name;
NTFN(NTSTATUS, NtCreateFile, (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG))
NTFN(NTSTATUS, NtOpenFile, (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG))
NTFN(NTSTATUS, NtQueryAttributesFile, (POBJECT_ATTRIBUTES, BASIC_INFO *))
NTFN(NTSTATUS, NtQueryFullAttributesFile, (POBJECT_ATTRIBUTES, NETOPEN_INFO *))
NTFN(NTSTATUS, NtQueryInformationByName, (POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG))
NTFN(NTSTATUS, NtSetInformationFile, (HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG))
NTFN(NTSTATUS, NtQueryDirectoryFile, (HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG, BOOLEAN, PUNICODE_STRING, BOOLEAN))
NTFN(NTSTATUS, NtQueryDirectoryFileEx, (HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG, ULONG, PUNICODE_STRING))
NTFN(NTSTATUS, NtOpenKey, (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES))
NTFN(NTSTATUS, NtOpenKeyEx, (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG))
NTFN(NTSTATUS, NtCreateKey, (PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING, ULONG, PULONG))
NTFN(NTSTATUS, NtSetValueKey, (HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG))
NTFN(NTSTATUS, NtDeleteValueKey, (HANDLE, PUNICODE_STRING))
NTFN(NTSTATUS, NtDeleteKey, (HANDLE))
NTFN(NTSTATUS, NtQueryValueKey, (HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG))
NTFN(NTSTATUS, NtEnumerateKey, (HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG))
NTFN(NTSTATUS, NtEnumerateValueKey, (HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG))
NTFN(NTSTATUS, NtQueryKey, (HANDLE, ULONG, PVOID, ULONG, PULONG))
NTFN(NTSTATUS, NtSetSecurityObject, (HANDLE, ULONG, PVOID))
NTFN(NTSTATUS, RtlWow64EnableFsRedirectionEx, (PVOID, PVOID *))
typedef NTSTATUS (NTAPI *PNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *PNtClose)(HANDLE);
typedef NTSTATUS (NTAPI *PRtlFormatCurrentUserKeyPath)(PUNICODE_STRING);
static PNtQueryObject p_NtQueryObject; static PNtClose p_NtClose;

static WCHAR *g_root, *g_ntroot, *g_log, *g_device, *g_msi, *g_src, *g_dlldir;
static WCHAR *g_tempname;                                    /* \PortableCreator_123\ */
static BOOL g_plain;                                         /* PC_PLAIN: this installer must see an ordinary user */
static int g_level, g_capture, g_verify, g_strict, g_wow;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static SRWLOCK g_lock = SRWLOCK_INIT;

/* ------------------------------------------------------------------ files */

typedef struct { WCHAR *prefix, *target; WCHAR kind; int len; } MAP;
static MAP g_map[96]; static int g_nmap;

static void parse_map(WCHAR *s) {
    while (s && *s && g_nmap < 96) {
        MAP *m = &g_map[g_nmap]; WCHAR *t = s;
        while (*t && *t != '\t') t++;
        if (!*t) break;
        *t++ = 0; m->prefix = s; m->len = slen(s); m->kind = *t; t += 2; m->target = t;
        while (*t && *t != '\n') t++;
        s = *t ? t + 1 : t; *t = 0; g_nmap++;
    }
}

static void us(UNICODE_STRING *u, PCW s) { u->Buffer = (PWSTR)s; u->Length = slen(s) * 2; u->MaximumLength = u->Length + 2; }
static void mkoa(OBJECT_ATTRIBUTES *oa, UNICODE_STRING *u, PCW s) {
    us(u, s); memset(oa, 0, sizeof *oa); oa->Length = sizeof *oa; oa->ObjectName = u; oa->Attributes = OBJ_CASE_INSENSITIVE;
}
static BOOL nt_attr(PCW p, ULONG *attr) {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING u; BASIC_INFO b;
    mkoa(&oa, &u, p);
    if (!OK(o_NtQueryAttributesFile(&oa, &b))) return FALSE;
    if (attr) *attr = b.Attributes;
    return TRUE;
}
static BOOL nt_mkdir(PCW p) {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING u; IO_STATUS_BLOCK io; HANDLE h; NTSTATUS st;
    mkoa(&oa, &u, p);
    st = o_NtCreateFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, FILE_OPEN_IF, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (OK(st)) p_NtClose(h);
    return OK(st);
}
/* create every missing parent of an overlay path */
static void make_parents(PCW p) {
    WCHAR *b = sdup(p); int i = slen(g_ntroot) + 1, n = slen(b);
    if (!b) return;
    for (; i < n; i++) if (b[i] == '\\') { b[i] = 0; if (!nt_attr(b, NULL)) nt_mkdir(b); b[i] = '\\'; }
    xfree(b);
}
static BOOL parent_exists(PCW p) {
    WCHAR *b = sdup(p); int i = b ? slen(b) : 0; BOOL r = FALSE; ULONG a;
    while (i > 0 && b[i] != '\\') i--;
    if (i > 6) { b[i] = 0; if (b[i-1] == ':') { b[i] = '\\'; b[i+1] = 0; } r = nt_attr(b, &a) && (a & FILE_ATTRIBUTE_DIRECTORY); }
    xfree(b); return r;
}

/* full \??\X:\... name of an OBJECT_ATTRIBUTES, FALSE when it is not a drive path */
static BOOL oa_path(POBJECT_ATTRIBUTES oa, WCHAR *out) {
    int n = 0, i, l;
    if (!oa || !oa->ObjectName) return FALSE;
    l = oa->ObjectName->Length / 2;
    if (oa->RootDirectory) {
        BYTE buf[MAXP * 2 + 32]; UNICODE_STRING *u = (UNICODE_STRING *)buf; ULONG r; int dn;
        if (l && oa->ObjectName->Buffer[0] == '\\') return FALSE;
        if (!OK(p_NtQueryObject(oa->RootDirectory, 1, buf, sizeof buf - 2, &r)) || !u->Buffer) return FALSE;
        u->Buffer[u->Length / 2] = 0;
        if (g_device && (dn = spfx(u->Buffer, g_device))) {
            WCHAR w[4] = L"C:"; GetEnvironmentVariableW(L"SystemDrive", w, 4);
            scpy(out, L"\\??\\", MAXP); scat(out, w, MAXP); scat(out, u->Buffer + dn, MAXP);
        } else if (!sncmpi(u->Buffer, L"\\??\\", 4)) scpy(out, u->Buffer, MAXP);
        else return FALSE;
        n = slen(out);
        if (l) { if (out[n-1] != '\\') out[n++] = '\\'; } else { out[n] = 0; }
    }
    if (n + l >= MAXP - 8) return FALSE;
    for (i = 0; i < l; i++) out[n + i] = oa->ObjectName->Buffer[i];
    n += l; out[n] = 0;
    if (!sncmpi(out, L"\\\\?\\", 4)) out[1] = '?';
    if (sncmpi(out, L"\\??\\", 4) || out[5] != ':' ) return FALSE;
    while (n > 7 && out[n-1] == '\\') out[--n] = 0;
    return TRUE;
}

/* C:\path -> path inside the portable folder. 0 = leave alone, 1 = overlay, 2 = plain translation */
static int map_path(PCW dos, WCHAR *out) {
    WCHAR tmp[MAXP]; int i;
    if (g_wow) {                         /* mirror the 32-bit view of System32 */
        WCHAR win[80]; int n = GetEnvironmentVariableW(L"SystemRoot", win, 70);
        if (n && spfx(dos, win)) {
            PCW rest = dos + n;
            int off = (g_tls != TLS_OUT_OF_INDEXES && TlsGetValue(g_tls) != NULL);
            if (spfx(rest, L"\\Sysnative")) { scpy(tmp, win, MAXP); scat(tmp, L"\\System32", MAXP); scat(tmp, rest + 10, MAXP); dos = tmp; }
            else if (!off && spfx(rest, L"\\System32")) { scpy(tmp, win, MAXP); scat(tmp, L"\\SysWOW64", MAXP); scat(tmp, rest + 9, MAXP); dos = tmp; }
        }
    }
    if (spfx(dos, g_root)) return 0;
    for (i = 0; i < g_nmap; i++) {
        MAP *m = &g_map[i]; PCW rest;
        if (!spfx(dos, m->prefix)) continue;
        rest = dos + m->len;
        if (m->kind == 'x') return 0;                        /* explicit pass-through */
        if (!*rest && m->kind != 't') return 0;              /* the shared folder itself */
        scpy(out, L"\\??\\", MAXP); scat(out, m->target, MAXP); scat(out, rest, MAXP);
        if (m->kind == 'r') {                                /* only below captured top folders */
            int k = 4 + slen(m->target) + 1; WCHAR c; ULONG a; BOOL ok;
            while (out[k] && out[k] != '\\') k++;
            if (!out[k]) { return nt_attr(out, NULL) ? 1 : 0; }
            c = out[k]; out[k] = 0; ok = nt_attr(out, &a); out[k] = c;
            if (!ok) return 0;
        } else if (m->kind == 'd' && rest[1] != '.') return 0; /* profile: only dot-folders */
        return m->kind == 't' ? 2 : 1;
    }
    return 0;
}

/* Runtime libraries that Windows itself does not ship. In a verification run
 * the copies of this computer are hidden, so a missing one cannot go unnoticed. */
static BOOL is_redist(PCW name) {
    static PCW const pre[] = { L"msvcp1", L"vcruntime1", L"concrt1", L"vcomp1", L"vccorlib1", L"mfc1", L"msvcr1", L"atl1", L"vcamp1", L"d3dx9_", L"d3dx10_", L"d3dx11_", L"xinput1_1", L"xinput1_2", L"xinput1_3", L"xaudio2_7", L"openal32", L"d3dcompiler_43", L"msvcr7", L"msvcp7", NULL };
    int i;
    if (sstri(name, L"_clr0400")) return FALSE;             /* private copies of the .NET Framework, part of Windows */
    for (i = 0; pre[i]; i++) if (!sncmpi(name, pre[i], slen(pre[i]))) return TRUE;
    return FALSE;
}
static BOOL hidden(PCW dos) {
    WCHAR win[80]; int n; PCW r;
    if (!g_strict) return FALSE;
    n = GetEnvironmentVariableW(L"SystemRoot", win, 70);
    if (!n || !spfx(dos, win)) return FALSE;
    r = dos + n;
    if (!(spfx(r, L"\\System32") || spfx(r, L"\\SysWOW64"))) return FALSE;
    return is_redist(sbase(dos));
}

static BOOL in_list(PCW s, int n, PCW const *l, BOOL prefix) {
    int i;
    for (i = 0; l[i]; i++) if (!sncmpi(s, l[i], slen(l[i])) && (prefix || slen(l[i]) == n)) return TRUE;
    return FALSE;
}
/* Folders of programs installed on this computer. An installer must believe that the computer is clean
 * (otherwise it upgrades, skips files or starts an old uninstaller), and a captured program must never
 * pick up files of a copy that happens to be installed. v = path in the portable folder.
 * 0 visible, 1 the hidden folder itself, 2 something below it */
static int masked(PCW dos, PCW v) {
    static PCW const roots[] = { L"ProgramFiles", L"ProgramFilesX86", L"ProgramData", L"AppData", L"LocalAppData", L"LocalLow", NULL };
    static PCW const shared[] = { L"Microsoft", L"Windows", L"Common Files", L"Package", L"Temp", L"Internet Explorer", L"MSBuild", L"Reference Assemblies", L"ModifiableWindowsApps", L"USO", L"VMware", L"Oracle", NULL };
    static PCW const host[] = { L"dotnet", L"Java", L"JavaSoft", NULL };
    PCW r = v + slen(g_ntroot), t; int n, end; WCHAR b[MAXP]; BOOL has;
    if (sncmpi(r, L"\\Files\\", 7)) return 0;
    r += 7; for (n = 0; r[n] && r[n] != '\\'; n++) ;
    if (!r[n] || !in_list(r, n, roots, FALSE)) return 0;
    t = r + n + 1;
    if (n == 12 && !sncmpi(r, L"LocalAppData\\Programs", 21) && (!r[21] || r[21] == '\\')) { if (!r[21]) return 0; t = r + 22; }
    for (n = 0; t[n] && t[n] != '\\'; n++) ;
    if (!n || in_list(t, n, shared, TRUE) || (g_src && spfx(dos, g_src))) return 0;
    if (!g_capture && !g_strict) has = TRUE; else has = in_list(t, n, host, FALSE);
    if (has) { end = (int)(t - v) + n; memcpy(b, v, end * 2); b[end] = 0; if (!nt_attr(b, NULL)) return 0; }
    return t[n] ? 2 : 1;
}

/* directory handles whose listing must be merged with the overlay */
typedef struct { HANDLE h, ov; WCHAR *path, *real; WCHAR mask[64]; int phase; } DIRENT_;
static DIRENT_ g_dirs[512];
static DIRENT_ *dir_slot(HANDLE h) { return &g_dirs[((ULONG_PTR)h >> 2) & 511]; }
static void dir_track(HANDLE h, PCW ov, PCW real) {
    DIRENT_ *d = dir_slot(h);
    if (!ov && d->h != h) return;
    AcquireSRWLockExclusive(&g_lock);
    if (d->ov) p_NtClose(d->ov);
    xfree(d->path); xfree(d->real); memset(d, 0, sizeof *d);
    if (ov) { d->path = sdup(ov); d->real = sdup(real); d->h = h; }
    ReleaseSRWLockExclusive(&g_lock);
}

static BOOL copy_up(PCW real, PCW ov) {
    make_parents(ov);
    if (!CopyFileW(real + 4, ov + 4, TRUE)) return FALSE;     /* \??\ prefix removed; both sides pass through */
    SetFileAttributesW(ov + 4, GetFileAttributesW(ov + 4) & ~FILE_ATTRIBUTE_READONLY);
    return TRUE;
}

#define WRITE_BITS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)

static NTSTATUS file_open(PHANDLE h, ACCESS_MASK acc, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, PLARGE_INTEGER alloc, ULONG attrs, ULONG share, ULONG disp, ULONG opt, PVOID ea, ULONG ealen, BOOL viaopen) {
    WCHAR p[MAXP], v[MAXP]; OBJECT_ATTRIBUTES noa; UNICODE_STRING nu; int kind; ULONG va = 0, ra = 0; BOOL ve, re; NTSTATUS st; int mask;
#define PASS (viaopen ? o_NtOpenFile(h, acc, oa, io, share, opt) : o_NtCreateFile(h, acc, oa, io, alloc, attrs, share, disp, opt, ea, ealen))
    /* we report administrator rights without having them: an ACL for administrators would lock the installer out */
    if (g_capture && oa && oa->SecurityDescriptor) { noa = *oa; noa.SecurityDescriptor = NULL; return file_open(h, acc, &noa, io, alloc, attrs, share, disp, opt, ea, ealen, viaopen); }
    if (g_level < 3 || (opt & FILE_OPEN_BY_FILE_ID) || !oa_path(oa, p)) { st = PASS; if (OK(st)) dir_track(*h, NULL, NULL); return st; }
    kind = map_path(p + 4, v);
    if (!kind) {
        if (hidden(p + 4)) return ST_NOT_FOUND;
        st = PASS; if (OK(st)) dir_track(*h, NULL, NULL); return st;
    }
    noa = *oa; us(&nu, v); noa.ObjectName = &nu; noa.RootDirectory = NULL; noa.SecurityDescriptor = NULL;
#define VIRT o_NtCreateFile(h, acc & ~ACCESS_SYSTEM_SECURITY, &noa, io, alloc, attrs, share, disp, opt, ea, ealen)
    if (kind == 2) { st = VIRT; if (OK(st)) dir_track(*h, NULL, NULL); return st; }
    ve = nt_attr(v, &va);
    mask = masked(p + 4, v);
    re = !mask && nt_attr(p, &ra);
    if (ve && !((va & FILE_ATTRIBUTE_DIRECTORY) && re && !(acc & (WRITE_BITS & ~FILE_WRITE_ATTRIBUTES)))) {
        st = VIRT; if (OK(st)) dir_track(*h, NULL, NULL); return st;
    }
    if (re) {
        if (!ve && hidden(p + 4)) return ST_NOT_FOUND;
        if (disp == FILE_CREATE) return ST_COLLISION;
        if ((acc & WRITE_BITS) || disp == FILE_SUPERSEDE || disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF || (opt & FILE_DELETE_ON_CLOSE)) {
            if (ra & FILE_ATTRIBUTE_DIRECTORY) {
                if (acc & DELETE) return ST_ACCESS_DENIED;    /* never touch folders of this computer */
                acc &= ~(WRITE_BITS); if (!acc) acc = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
                disp = FILE_OPEN;
                st = o_NtOpenFile(h, acc | SYNCHRONIZE, oa, io, share, opt);
                if (OK(st)) dir_track(*h, v, p);
                return st;
            }
            if (disp == FILE_OPEN || disp == FILE_OPEN_IF) { if (!copy_up(p, v)) return ST_ACCESS_DENIED; }
            else { make_parents(v); if (disp == FILE_OVERWRITE) disp = FILE_OVERWRITE_IF; }
            st = VIRT; if (OK(st)) dir_track(*h, NULL, NULL); return st;
        }
        st = PASS;
        if (OK(st)) { if (ra & FILE_ATTRIBUTE_DIRECTORY) dir_track(*h, v, p); else dir_track(*h, NULL, NULL); }
        return st;
    }
    if (disp == FILE_CREATE || disp == FILE_OPEN_IF || disp == FILE_OVERWRITE_IF || disp == FILE_SUPERSEDE) {
        if (!parent_exists(v)) { if (mask == 2 || !parent_exists(p)) return ST_PATH_NOT_FOUND; make_parents(v); }
        st = VIRT; if (OK(st)) dir_track(*h, NULL, NULL); return st;
    }
    if (mask == 2) return parent_exists(v) ? ST_NOT_FOUND : ST_PATH_NOT_FOUND;
    return (mask || parent_exists(v)) ? ST_NOT_FOUND : PASS;
}
static NTSTATUS NTAPI h_NtCreateFile(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, PLARGE_INTEGER al, ULONG at, ULONG sh, ULONG d, ULONG o, PVOID ea, ULONG el) { return file_open(h, a, oa, io, al, at, sh, d, o, ea, el, FALSE); }
static NTSTATUS NTAPI h_NtOpenFile(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, ULONG sh, ULONG o) { return file_open(h, a, oa, io, NULL, 0, sh, FILE_OPEN, o, NULL, 0, TRUE); }

/* redirect a by-name query; returns -1 when the original call must be used */
static int by_name(POBJECT_ATTRIBUTES oa, OBJECT_ATTRIBUTES *noa, UNICODE_STRING *nu, WCHAR *v) {
    WCHAR p[MAXP]; int k;
    if (g_level < 3 || !oa_path(oa, p)) return -1;
    k = map_path(p + 4, v);
    if (k == 0) return hidden(p + 4) ? 0 : -1;
    if (k == 1 && !nt_attr(v, NULL)) return (hidden(p + 4) || masked(p + 4, v)) ? 0 : -1;
    *noa = *oa; us(nu, v); noa->ObjectName = nu; noa->RootDirectory = NULL;
    return 1;
}
static NTSTATUS NTAPI h_NtQueryAttributesFile(POBJECT_ATTRIBUTES oa, BASIC_INFO *b) {
    WCHAR v[MAXP]; OBJECT_ATTRIBUTES n; UNICODE_STRING u; int r = by_name(oa, &n, &u, v);
    return r < 0 ? o_NtQueryAttributesFile(oa, b) : r ? o_NtQueryAttributesFile(&n, b) : ST_NOT_FOUND;
}
static NTSTATUS NTAPI h_NtQueryFullAttributesFile(POBJECT_ATTRIBUTES oa, NETOPEN_INFO *b) {
    WCHAR v[MAXP]; OBJECT_ATTRIBUTES n; UNICODE_STRING u; int r = by_name(oa, &n, &u, v);
    return r < 0 ? o_NtQueryFullAttributesFile(oa, b) : r ? o_NtQueryFullAttributesFile(&n, b) : ST_NOT_FOUND;
}
static NTSTATUS NTAPI h_NtQueryInformationByName(POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK io, PVOID b, ULONG l, ULONG c) {
    WCHAR v[MAXP]; OBJECT_ATTRIBUTES n; UNICODE_STRING u; int r = by_name(oa, &n, &u, v);
    return r < 0 ? o_NtQueryInformationByName(oa, io, b, l, c) : r ? o_NtQueryInformationByName(&n, io, b, l, c) : ST_NOT_FOUND;
}

typedef struct { ULONG Flags; HANDLE Root; ULONG Len; WCHAR Name[1]; } RENAME_INFO;
static NTSTATUS NTAPI h_NtSetInformationFile(HANDLE h, PIO_STATUS_BLOCK io, PVOID buf, ULONG len, ULONG cls) {
    if (g_level >= 3 && (cls == 10 || cls == 11 || cls == 65 || cls == 72) && buf && len >= sizeof(RENAME_INFO)) {
        RENAME_INFO *r = buf; WCHAR p[MAXP], v[MAXP]; int n = r->Len / 2;
        if (!r->Root && n > 6 && n < MAXP - 8 && r->Name[0] == '\\') {
            memcpy(p, r->Name, n * 2); p[n] = 0;
            if (!sncmpi(p, L"\\??\\", 4) && map_path(p + 4, v)) {
                ULONG sz = sizeof(RENAME_INFO) + slen(v) * 2 + 8; RENAME_INFO *q = xalloc(sz); NTSTATUS st;
                if (!q) return o_NtSetInformationFile(h, io, buf, len, cls);
                make_parents(v);
                q->Flags = r->Flags; q->Len = slen(v) * 2; memcpy(q->Name, v, q->Len);
                st = o_NtSetInformationFile(h, io, q, sz, cls);
                xfree(q); return st;
            }
        }
    }
    return o_NtSetInformationFile(h, io, buf, len, cls);
}

static void dir_offsets(ULONG cls, int *name, int *nlen) {
    *nlen = 60;
    switch (cls) {
    case 1: *name = 64; break; case 2: *name = 68; break; case 3: *name = 94; break;
    case 12: *name = 12; *nlen = 8; break; case 37: *name = 104; break; case 38: *name = 80; break;
    case 60: *name = 88; break; case 63: *name = 114; break; default: *name = 0;
    }
}
/* remove entries that the real folder already listed; FALSE when nothing is left */
static BOOL dir_filter(DIRENT_ *d, BYTE *buf, ULONG cls, ULONG_PTR *used) {
    int no, nl; BYTE *e = buf, *prev = NULL; WCHAR p[MAXP]; int base;
    dir_offsets(cls, &no, &nl); if (!no) return TRUE;
    scpy(p, d->real, MAXP); base = slen(p); if (p[base-1] != '\\') { p[base++] = '\\'; p[base] = 0; }
    for (;;) {
        ULONG next = *(ULONG *)e, n = *(ULONG *)(e + nl) / 2; WCHAR *nm = (WCHAR *)(e + no); BOOL drop;
        if (base + (int)n >= MAXP - 1) drop = FALSE;
        else { memcpy(p + base, nm, n * 2); p[base + n] = 0; drop = (n == 1 && nm[0] == '.') || (n == 2 && nm[0] == '.' && nm[1] == '.') || nt_attr(p, NULL); }
        if (drop) {
            if (!next) { if (!prev) return FALSE; *(ULONG *)prev = 0; return TRUE; }
            if (prev) { *(ULONG *)prev += next; e += next; }
            else { SIZE_T tail = *used - (e - buf) - next; memmove(e, e + next, tail); *used -= next; }
            continue;
        }
        if (!next) return TRUE;
        prev = e; e += next;
    }
}
static NTSTATUS dir_query(HANDLE h, HANDLE ev, PVOID apc, PVOID ctx, PIO_STATUS_BLOCK io, PVOID buf, ULONG len, ULONG cls, ULONG flags, PUNICODE_STRING name, BOOL ex) {
    DIRENT_ *d = dir_slot(h); NTSTATUS st; IO_STATUS_BLOCK lio;
#define DQ(H, FL, NM) (ex ? o_NtQueryDirectoryFileEx(H, ev, apc, ctx, io, buf, len, cls, FL, NM) : o_NtQueryDirectoryFile(H, ev, apc, ctx, io, buf, len, cls, !!((FL) & 2), NM, !!((FL) & 1)))
    if (d->h != h || !d->path) return DQ(h, flags, name);
    if (flags & 1) { if (d->ov) { p_NtClose(d->ov); d->ov = NULL; } d->phase = 0; }
    if (d->phase == 0) {
        if (name && name->Length && name->Length < sizeof d->mask) { memcpy(d->mask, name->Buffer, name->Length); d->mask[name->Length / 2] = 0; }
        st = DQ(h, flags, name);
        if (st != ST_NO_MORE_FILES && st != ST_NO_SUCH_FILE) return st;
        {
            OBJECT_ATTRIBUTES oa; UNICODE_STRING u; mkoa(&oa, &u, d->path);
            if (!OK(o_NtOpenFile(&d->ov, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &lio, 7, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT))) { d->ov = NULL; return st; }
            d->phase = 1;
        }
    } else st = ST_NO_MORE_FILES;
    for (;;) {
        UNICODE_STRING m; NTSTATUS s2;
        if (!d->ov) return ST_NO_MORE_FILES;
        us(&m, d->mask);
        s2 = DQ(d->ov, (d->phase == 1 ? 1 : 0) | (flags & 2), (d->phase == 1 && d->mask[0]) ? &m : NULL);
        d->phase = 2;
        if (!OK(s2)) { p_NtClose(d->ov); d->ov = NULL; if (io) { io->Status = st; io->Information = 0; } return s2 == ST_NO_SUCH_FILE || s2 == ST_NO_MORE_FILES ? st : s2; }
        if (dir_filter(d, buf, cls, &io->Information)) return s2;
    }
}
static NTSTATUS NTAPI h_NtQueryDirectoryFile(HANDLE h, HANDLE e, PVOID a, PVOID c, PIO_STATUS_BLOCK io, PVOID b, ULONG l, ULONG cl, BOOLEAN one, PUNICODE_STRING n, BOOLEAN re) { return dir_query(h, e, a, c, io, b, l, cl, (re ? 1 : 0) | (one ? 2 : 0), n, FALSE); }
static NTSTATUS NTAPI h_NtQueryDirectoryFileEx(HANDLE h, HANDLE e, PVOID a, PVOID c, PIO_STATUS_BLOCK io, PVOID b, ULONG l, ULONG cl, ULONG f, PUNICODE_STRING n) { return dir_query(h, e, a, c, io, b, l, cl, f, n, TRUE); }

static NTSTATUS NTAPI h_RtlWow64EnableFsRedirectionEx(PVOID v, PVOID *old) {
    NTSTATUS st = o_RtlWow64EnableFsRedirectionEx(v, old);
    if (OK(st) && g_tls != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls, v);
    return st;
}

/* --------------------------------------------------------------- registry */

static HANDLE g_hive; static WCHAR g_hivepath[400]; static WCHAR g_user[200];
#define REG_WRITE (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)
#define WOWBITS (KEY_WOW64_64KEY | KEY_WOW64_32KEY)

/* what we know about an open key: a real twin to merge with, or a deferred write */
typedef struct { HANDLE h, twin; WCHAR *vpath; HANDLE late; ULONG li, lj; } KEYENT;
static KEYENT g_keys[4096]; static SRWLOCK g_klock = SRWLOCK_INIT;
static KEYENT *key_slot(HANDLE h) { return &g_keys[((ULONG_PTR)h >> 2) & 4095]; }
static void key_track(HANDLE h, HANDLE twin, PCW lazy) {
    KEYENT *k = key_slot(h);
    if (k->h != h && !twin && !lazy) return;
    AcquireSRWLockExclusive(&g_klock);
    if (k->twin) p_NtClose(k->twin);
    if (k->late) p_NtClose(k->late);
    xfree(k->vpath); memset(k, 0, sizeof *k);
    if (twin || lazy) { k->h = h; k->twin = twin; k->vpath = lazy ? sdup(lazy) : NULL; k->li = (ULONG)-1; }
    ReleaseSRWLockExclusive(&g_klock);
}
static BOOL key_name(HANDLE h, WCHAR *out) {
    BYTE b[MAXP * 2 + 8]; ULONG r, n;
    if (!OK(o_NtQueryKey(h, 3, b, sizeof b - 4, &r))) return FALSE;
    n = *(ULONG *)b / 2; if (n >= MAXP - 4) return FALSE;
    memcpy(out, b + 4, n * 2); out[n] = 0; return TRUE;
}
static void strip_wow(WCHAR *p) {
    WCHAR *q; while ((q = (WCHAR *)sstri(p, L"\\Wow6432Node")) && (q[12] == 0 || q[12] == '\\')) memmove(q, q + 12, (slen(q + 12) + 1) * 2);
}
/* object attributes -> "HKCU\..." / "HKLM\..." ; FALSE when outside the virtual area */
static BOOL key_virtual(POBJECT_ATTRIBUTES oa, WCHAR *v, WCHAR *full) {
    int n = 0, l; PCW r; BOOL priv = FALSE;
    if (!oa || !oa->ObjectName) return FALSE;
    l = oa->ObjectName->Length / 2;
    full[0] = 0;
    if (oa->RootDirectory) {
        if (!key_name(oa->RootDirectory, full)) return FALSE;
        n = slen(full); if (l && oa->ObjectName->Buffer[0] != '\\') full[n++] = '\\';
    }
    if (n + l >= MAXP - 40) return FALSE;
    memcpy(full + n, oa->ObjectName->Buffer, l * 2); n += l; full[n] = 0;
    while (n && full[n-1] == '\\') full[--n] = 0;
    if (g_hivepath[0] && (l = spfx(full, g_hivepath))) { scpy(v, full + l + (full[l] == '\\'), MAXP); priv = TRUE; }
    else if ((l = spfx(full, L"\\REGISTRY\\MACHINE"))) { scpy(v, L"HKLM", MAXP); scat(v, full + l, MAXP); }
    else if ((l = spfx(full, g_user))) { scpy(v, L"HKCU", MAXP); scat(v, full + l, MAXP); }
    else {
        int ul = slen(g_user);
        if (sncmpi(full, g_user, ul) || !(l = spfx(full + ul, L"_Classes"))) return FALSE;
        scpy(v, L"HKCU\\Software\\Classes", MAXP); scat(v, full + ul + l, MAXP);
    }
    strip_wow(v);
    r = v; if (slen(r) <= 5) return FALSE;                /* the root itself */
    if (priv) {                                           /* rebuild the real location for merging */
        if (!sncmpi(v, L"HKLM", 4)) { scpy(full, L"\\REGISTRY\\MACHINE", MAXP); scat(full, v + 4, MAXP); }
        else { scpy(full, g_user, MAXP); scat(full, v + 4, MAXP); }
    }
    return TRUE;
}
static NTSTATUS priv_open(PHANDLE h, ACCESS_MASK a, PCW v) {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING u;
    mkoa(&oa, &u, v); oa.RootDirectory = g_hive;
    return o_NtOpenKey(h, a & ~(WOWBITS | ACCESS_SYSTEM_SECURITY), &oa);
}
static NTSTATUS priv_create(PHANDLE h, ACCESS_MASK a, PCW v, ULONG opts, PUNICODE_STRING cls, PULONG disp) {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING u; NTSTATUS st; WCHAR *b; int i; HANDLE t;
    mkoa(&oa, &u, v); oa.RootDirectory = g_hive;
    a &= ~(WOWBITS | ACCESS_SYSTEM_SECURITY); opts = 0;                 /* nothing in the hive is volatile */
    st = o_NtCreateKey(h, a, &oa, 0, cls, opts, disp);
    if (st != ST_NOT_FOUND && st != ST_PATH_NOT_FOUND) return st;
    if (!(b = sdup(v))) return st;
    for (i = 0; b[i]; i++) if (b[i] == '\\') {
        OBJECT_ATTRIBUTES o2; UNICODE_STRING u2; b[i] = 0; mkoa(&o2, &u2, b); o2.RootDirectory = g_hive;
        if (OK(o_NtCreateKey(&t, KEY_READ | KEY_CREATE_SUB_KEY, &o2, 0, NULL, 0, NULL))) p_NtClose(t);
        b[i] = '\\';
    }
    xfree(b);
    return o_NtCreateKey(h, a, &oa, 0, cls, opts, disp);
}
/* a vendor key the application owns never shows the values of this computer */
static BOOL owned(PCW v) {
    static PCW const shared[] = { L"Microsoft", L"Classes", L"Policies", L"RegisteredApplications", L"Clients", L"ODBC", L"Intel", L"NVIDIA Corporation", L"AMD", L"Khronos", L"JavaSoft", L"dotnet", L"Windows", L"OpenSSH", L"Wine", NULL };
    WCHAR k[200]; int i = 5, j; HANDLE h;
    if (sncmpi(v + 5, L"Software\\", 9)) return FALSE;
    if (g_capture) {                                      /* installers see a computer without other programs */
        for (j = 14; v[j] && v[j] != '\\'; j++) ;
        if (!in_list(v + 14, j - 14, shared, FALSE)) return TRUE;
        return !sncmpi(v + 14, L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\", 43);
    }
    scpy(k, L"Owned\\", 200); j = 6;
    for (i = 14; v[i] && v[i] != '\\' && j < 190; i++) k[j++] = v[i];
    k[j] = 0;
    if (!OK(priv_open(&h, KEY_READ, k))) return FALSE;
    p_NtClose(h); return TRUE;
}
static NTSTATUS real_open(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, PCW full, ULONG opts) {
    OBJECT_ATTRIBUTES n; UNICODE_STRING u;
    if (oa->RootDirectory) { mkoa(&n, &u, full); oa = &n; }
    return (opts && o_NtOpenKeyEx) ? o_NtOpenKeyEx(h, a, oa, opts) : o_NtOpenKey(h, a, oa);
}
static ACCESS_MASK ro(ACCESS_MASK a) { return KEY_READ | (a & WOWBITS); }

static NTSTATUS key_open(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, ULONG opts, BOOL ex) {
    WCHAR v[MAXP], full[MAXP]; HANDLE twin = NULL; NTSTATUS st; BOOL own;
    if (!g_hive || !key_virtual(oa, v, full)) {
        st = ex ? o_NtOpenKeyEx(h, a, oa, opts) : o_NtOpenKey(h, a, oa);
        if (OK(st)) key_track(*h, NULL, NULL);
        return st;
    }
    own = owned(v);
    st = priv_open(h, a, v);
    if (OK(st)) {
        if (own || !OK(real_open(&twin, ro(a), oa, full, 0))) twin = NULL;
        key_track(*h, twin, NULL); return st;
    }
    if (own) return ST_NOT_FOUND;
    if (a & (REG_WRITE | MAXIMUM_ALLOWED)) {
        st = real_open(h, ro(a), oa, full, opts);
        if (OK(st)) key_track(*h, NULL, v);
        return st;
    }
    st = real_open(h, a, oa, full, opts);
    if (OK(st)) key_track(*h, NULL, NULL);
    return st;
}
static NTSTATUS NTAPI h_NtOpenKey(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa) { return key_open(h, a, oa, 0, FALSE); }
static NTSTATUS NTAPI h_NtOpenKeyEx(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, ULONG o) { return key_open(h, a, oa, o, TRUE); }
static NTSTATUS NTAPI h_NtCreateKey(PHANDLE h, ACCESS_MASK a, POBJECT_ATTRIBUTES oa, ULONG ti, PUNICODE_STRING cls, ULONG opts, PULONG disp) {
    WCHAR v[MAXP], full[MAXP]; NTSTATUS st;
    if (!g_hive || !key_virtual(oa, v, full)) {
        st = o_NtCreateKey(h, a, oa, ti, cls, opts, disp);
        if (OK(st)) key_track(*h, NULL, NULL);
        return st;
    }
    st = key_open(h, a, oa, 0, FALSE);
    if (OK(st)) { if (disp) *disp = REG_OPENED_EXISTING_KEY; return st; }
    st = priv_create(h, a, v, opts, cls, disp);
    if (OK(st)) key_track(*h, NULL, NULL);
    return st;
}
/* deferred write: create the private key on first use */
static HANDLE key_late(HANDLE h) {
    KEYENT *k = key_slot(h);
    if (k->h != h || !k->vpath) return NULL;
    if (!k->late) { HANDLE n; if (OK(priv_create(&n, KEY_ALL_ACCESS, k->vpath, 0, NULL, NULL))) k->late = n; }
    return k->late;
}
static NTSTATUS NTAPI h_NtSetValueKey(HANDLE h, PUNICODE_STRING n, ULONG ti, ULONG ty, PVOID d, ULONG l) {
    HANDLE p = key_late(h); return o_NtSetValueKey(p ? p : h, n, ti, ty, d, l);
}
static NTSTATUS NTAPI h_NtDeleteValueKey(HANDLE h, PUNICODE_STRING n) {
    KEYENT *k = key_slot(h);
    if (k->h == h && k->vpath) return k->late ? o_NtDeleteValueKey(k->late, n) : 0;
    return o_NtDeleteValueKey(h, n);
}
static NTSTATUS NTAPI h_NtDeleteKey(HANDLE h) {
    KEYENT *k = key_slot(h);
    /* a key of this computer cannot be removed; saying so ends "delete until empty" loops */
    if (k->h == h && k->vpath && !k->late) return ST_ACCESS_DENIED;
    if (k->h == h && k->vpath) return o_NtDeleteKey(k->late);
    return o_NtDeleteKey(h);
}
/* primary / secondary handle of a merged key */
static BOOL pair(HANDLE h, HANDLE *a, HANDLE *b) {
    KEYENT *k = key_slot(h);
    if (k->h != h) return FALSE;
    if (k->twin) { *a = h; *b = k->twin; return TRUE; }
    if (k->late) { *a = k->late; *b = h; return TRUE; }
    return FALSE;
}
static NTSTATUS NTAPI h_NtQueryValueKey(HANDLE h, PUNICODE_STRING n, ULONG c, PVOID b, ULONG l, PULONG r) {
    HANDLE x, y; NTSTATUS st;
    if (!pair(h, &x, &y)) return o_NtQueryValueKey(h, n, c, b, l, r);
    st = o_NtQueryValueKey(x, n, c, b, l, r);
    return st == ST_NOT_FOUND ? o_NtQueryValueKey(y, n, c, b, l, r) : st;
}
static ULONG key_count(HANDLE h, BOOL values) {
    BYTE b[600]; ULONG r; NTSTATUS st = o_NtQueryKey(h, 2, b, sizeof b, &r);   /* KeyFullInformation */
    if (!OK(st) && st != ST_OVERFLOW) return 0;
    return *(ULONG *)(b + (values ? 32 : 20));
}
/* is entry j of the secondary key already present in the primary one? */
static BOOL dup_entry(HANDLE x, HANDLE y, ULONG j, BOOL values, NTSTATUS *st) {
    BYTE b[1200]; ULONG r; UNICODE_STRING u; HANDLE t; BYTE q[32];
    *st = values ? o_NtEnumerateValueKey(y, j, 0, b, sizeof b, &r) : o_NtEnumerateKey(y, j, 0, b, sizeof b, &r);
    if (*st == ST_OVERFLOW || !OK(*st)) return FALSE;
    /* KeyBasicInformation: name length at 12, name at 16; KeyValueBasicInformation: 8 / 12 */
    u.Length = u.MaximumLength = (USHORT)*(ULONG *)(b + (values ? 8 : 12)); u.Buffer = (PWSTR)(b + (values ? 12 : 16));
    if (values) { NTSTATUS s = o_NtQueryValueKey(x, &u, 0, q, sizeof q, &r); return s != ST_NOT_FOUND; }
    { OBJECT_ATTRIBUTES oa; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.RootDirectory = x; oa.ObjectName = &u; oa.Attributes = OBJ_CASE_INSENSITIVE;
      if (!OK(o_NtOpenKey(&t, KEY_READ, &oa))) return FALSE; p_NtClose(t); return TRUE; }
}
static NTSTATUS enum_merged(HANDLE h, HANDLE x, HANDLE y, ULONG i, ULONG c, PVOID b, ULONG l, PULONG r, BOOL values) {
    ULONG n = key_count(x, values), want, j = 0, seen = 0; NTSTATUS st; KEYENT *k = key_slot(h);
    if (i < n) return values ? o_NtEnumerateValueKey(x, i, c, b, l, r) : o_NtEnumerateKey(x, i, c, b, l, r);
    want = i - n;
    if (!values && k->li != (ULONG)-1 && k->li < want) { seen = k->li + 1; j = k->lj + 1; }   /* resume sequential listing */
    for (;; j++) {
        if (dup_entry(x, y, j, values, &st)) continue;
        if (!OK(st) && st != ST_OVERFLOW) return st;
        if (seen++ == want) break;
    }
    if (!values) { k->li = want; k->lj = j; }
    return values ? o_NtEnumerateValueKey(y, j, c, b, l, r) : o_NtEnumerateKey(y, j, c, b, l, r);
}
static NTSTATUS NTAPI h_NtEnumerateKey(HANDLE h, ULONG i, ULONG c, PVOID b, ULONG l, PULONG r) {
    HANDLE x, y; return pair(h, &x, &y) ? enum_merged(h, x, y, i, c, b, l, r, FALSE) : o_NtEnumerateKey(h, i, c, b, l, r);
}
static NTSTATUS NTAPI h_NtEnumerateValueKey(HANDLE h, ULONG i, ULONG c, PVOID b, ULONG l, PULONG r) {
    HANDLE x, y; return pair(h, &x, &y) ? enum_merged(h, x, y, i, c, b, l, r, TRUE) : o_NtEnumerateValueKey(h, i, c, b, l, r);
}
/* Private keys report the name of the location they stand for. Windows derives the user and machine
 * halves of HKEY_CLASSES_ROOT from this name. */
static BOOL public_name(HANDLE h, WCHAR *out) {
    WCHAR f[MAXP]; int l; PCW v;
    if (!g_hivepath[0] || !key_name(h, f) || !(l = spfx(f, g_hivepath)) || !f[l]) return FALSE;
    v = f + l + 1;
    if (!sncmpi(v, L"HKLM", 4) && (!v[4] || v[4] == '\\')) { scpy(out, L"\\REGISTRY\\MACHINE", MAXP); scat(out, v + 4, MAXP); return TRUE; }
    if (sncmpi(v, L"HKCU", 4) || (v[4] && v[4] != '\\')) return FALSE;
    scpy(out, g_user, MAXP);
    if (spfx(v, L"HKCU\\Software\\Classes")) { scat(out, L"_Classes", MAXP); scat(out, v + 21, MAXP); } else scat(out, v + 4, MAXP);
    return TRUE;
}
static NTSTATUS NTAPI h_NtQueryKey(HANDLE h, ULONG c, PVOID b, ULONG l, PULONG r) {
    if (c == 3 && g_hive) {
        WCHAR n[MAXP]; if (public_name(h, n)) {
            ULONG len = slen(n) * 2; if (r) *r = len + 4;
            if (l < 4) return ST_TOO_SMALL;
            *(ULONG *)b = len; memcpy((BYTE *)b + 4, n, l - 4 < len ? l - 4 : len);
            return l - 4 < len ? ST_OVERFLOW : 0;
        }
    }
    HANDLE x, y; NTSTATUS st = o_NtQueryKey(h, c, b, l, r);
    if ((c == 2 || c == 4) && (OK(st) || st == ST_OVERFLOW) && pair(h, &x, &y)) {
        /* sub-key count/longest name, value count/longest name/longest data (upper bounds are fine) */
        static const BYTE full[] = { 20, 24, 28, 32, 36, 40 }, cached[] = { 12, 16, 20, 24, 28, 0 };
        const BYTE *o = c == 2 ? full : cached; BYTE t[700]; ULONG rr; int i; HANDLE other = x == h ? y : x;
        NTSTATUS s2 = o_NtQueryKey(other, c, t, sizeof t, &rr);
        if (OK(s2) || s2 == ST_OVERFLOW) for (i = 0; i < 6; i++) if (o[i] && l >= (ULONG)o[i] + 4) {
            ULONG *p = (ULONG *)((BYTE *)b + o[i]), q = *(ULONG *)(t + o[i]);
            BOOL cnt = c == 2 ? (i == 0 || i == 3) : (i == 0 || i == 2);
            *p = cnt ? *p + q : (*p > q ? *p : q);
        }
    }
    return st;
}
static NTSTATUS NTAPI h_NtSetSecurityObject(HANDLE h, ULONG i, PVOID sd) {
    WCHAR n[MAXP]; NTSTATUS st;
    if (g_hive && public_name(h, n)) return 0;                /* permissions of one user would lock out the next computer */
    st = o_NtSetSecurityObject(h, i, sd);
    return (OK(st) || !g_capture) ? st : 0;                                   /* ACLs have no meaning inside the overlay */
}

static BOOL hive_open(void) {
    WCHAR *f = envdup(L"PC_HIVE"), *k = envdup(L"PC_REGKEY"); BOOL ok = FALSE; UNICODE_STRING u; WCHAR full[MAXP];
    PRtlFormatCurrentUserKeyPath fmt = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlFormatCurrentUserKeyPath");
    if (fmt && OK(fmt(&u))) { scpy(g_user, u.Buffer, 200); }
    if (k) {
        OBJECT_ATTRIBUTES oa; scpy(full, g_user, MAXP); scat(full, L"\\", MAXP); scat(full, k, MAXP);
        mkoa(&oa, &u, full); ok = OK(o_NtCreateKey(&g_hive, KEY_ALL_ACCESS, &oa, 0, NULL, 0, NULL));
    } else if (f) {
        typedef LONG (WINAPI *PLoad)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD); HKEY hk;
        PLoad p = (PLoad)(void *)GetProcAddress(LoadLibraryW(L"advapi32.dll"), "RegLoadAppKeyW");
        LONG e = p ? p(f, &hk, KEY_ALL_ACCESS, 0, 0) : 127;
        if (!e) { g_hive = hk; ok = TRUE; }
        else { WCHAR n[12]; utoa10(e, n); log_event(g_log, L"hive-error", n);
            /* never continue on the registry of the computer; only restricted helper processes, which cannot write there, may */
            { HMODULE nt = GetModuleHandleW(L"ntdll.dll"); HANDLE t; BYTE b[100]; ULONG r;
              NTSTATUS (NTAPI *po)(HANDLE, ACCESS_MASK, PHANDLE) = (void *)GetProcAddress(nt, "NtOpenProcessToken");
              NTSTATUS (NTAPI *pq)(HANDLE, ULONG, PVOID, ULONG, PULONG) = (void *)GetProcAddress(nt, "NtQueryInformationToken");
              if (po && pq && po(GetCurrentProcess(), TOKEN_QUERY, &t) >= 0) {
                  BOOL ok = pq(t, 25 /* integrity level */, b, sizeof b, &r) >= 0; CloseHandle(t);
                  if (ok && ((SID *)((TOKEN_MANDATORY_LABEL *)b)->Label.Sid)->SubAuthority[0] >= 0x2000) TerminateProcess(GetCurrentProcess(), PC_NOHIVE);
              } } }
    }
    if (ok) key_name(g_hive, g_hivepath);
    xfree(f); xfree(k); return ok;
}

/* --------------------------------------------------------------- processes */

typedef BOOL (WINAPI *PCPIW)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION, PHANDLE);
static PCPIW o_CPIW;

/* DOS path -> its location in the portable folder when it only exists there */
static WCHAR *to_overlay(PCW dos) {
    WCHAR v[MAXP]; ULONG a;
    if (!dos || g_level < 3 || dos[0] == 0 || dos[1] != ':' || slen(dos) > 1000) return NULL;
    if (!map_path(dos, v) || !nt_attr(v, &a)) return NULL;
    return sdup(v + 4);
}
/* first token of a command line; *rest points behind it */
static WCHAR *first_arg(PCW cmd, PCW *rest) {
    WCHAR *b = xalloc((slen(cmd) + 8) * 2); int i, n = slen(cmd);
    if (*cmd == '"') { for (i = 1; cmd[i] && cmd[i] != '"'; i++) b[i-1] = cmd[i]; b[i-1] = 0; *rest = cmd + i + (cmd[i] == '"'); return b; }
    for (i = 0; i <= n; i++) if (cmd[i] == ' ' || cmd[i] == 0) {      /* unquoted paths may contain spaces */
        WCHAR t[MAXP]; DWORD at; if (i >= MAXP - 5) break;
        memcpy(t, cmd, i * 2); t[i] = 0;
        at = GetFileAttributesW(t);
        if (at == INVALID_FILE_ATTRIBUTES) { scat(t, L".exe", MAXP); at = GetFileAttributesW(t); }
        if (at != INVALID_FILE_ATTRIBUTES && !(at & FILE_ATTRIBUTE_DIRECTORY) && t[1] == ':') { scpy(b, t, n + 8); *rest = cmd + i; return b; }
    }
    for (i = 0; cmd[i] && cmd[i] != ' '; i++) b[i] = cmd[i];
    b[i] = 0; *rest = cmd + i; return b;
}
static WCHAR *find_exe(PCW app, PCW cmd, PCW *rest) {
    WCHAR *a, f[MAXP]; *rest = L"";
    if (cmd) a = first_arg(cmd, rest); else a = NULL;
    if (app) { xfree(a); a = sdup(app); }
    if (a && a[0] && a[1] != ':' && SearchPathW(NULL, a, L".exe", MAXP, f, NULL)) { xfree(a); a = sdup(f); }
    return a;
}
/* environment without our variables, for programs that do not belong to the portable application */
static WCHAR *clean_env(void) {
    static PCW const names[] = { L"APPDATA", L"LOCALAPPDATA", L"ProgramData", L"ALLUSERSPROFILE", L"TEMP", L"TMP", NULL };
    WCHAR *e = GetEnvironmentStringsW(), *p, *out, *o; int n = 0;
    for (p = e; *p; p += slen(p) + 1) n += slen(p) + 1;
    out = o = xalloc((n + 8) * 4);
    for (p = e; *p; p += slen(p) + 1) {
        int i, skip = !sncmpi(p, L"PC_", 3) || !sncmpi(p, L"__COMPAT_LAYER=", 15);
        for (i = 0; names[i] && !skip; i++) {
            int l = slen(names[i]);
            if (!sncmpi(p, names[i], l) && p[l] == '=') {
                WCHAR k[40]; WCHAR *v; scpy(k, L"PC_ENV_", 40); scat(k, names[i], 40);
                if ((v = envdup(k))) { scpy(o, names[i], 40); scat(o, L"=", 40); scpy(o + slen(o), v, 1000); o += slen(o) + 1; xfree(v); skip = 1; }
            }
        }
        if (!skip) { scpy(o, p, slen(p) + 1); o += slen(p) + 1; }
    }
    *o = 0; FreeEnvironmentStringsW(e); return out;
}
static void inject_child(HANDLE p) {
    WCHAR d[MAXP]; scpy(d, g_dlldir, MAXP);
    if (same_arch(p)) { scat(d, sizeof(void *) == 8 ? L"\\pc64.dll" : L"\\pc32.dll", MAXP); inject_dll(p, d); }
    else {                                                   /* other bitness: a helper does it */
        WCHAR c[MAXP], n[12]; STARTUPINFOW si; PROCESS_INFORMATION pi; 
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        utoa10(GetProcessId(p), n);
        scpy(c, L"\"", MAXP); scat(c, g_dlldir, MAXP); scat(c, sizeof(void *) == 8 ? L"\\pc32.exe\" /inject " : L"\\pc64.exe\" /inject ", MAXP); scat(c, n, MAXP);
        if (o_CPIW(NULL, NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi, NULL)) { WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    }
}
static BOOL WINAPI h_CPIW(HANDLE tok, LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES s1, LPSECURITY_ATTRIBUTES s2, BOOL inh, DWORD fl, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi, PHANDLE nt) {
    PCW rest; WCHAR *exe = find_exe(app, cmd, &rest), *ov, *ncmd = NULL, *ndir = NULL, *cenv = NULL, win[80]; BOOL r, inside, chromium; DWORD e; PCW base; int n;
    if (!exe) return o_CPIW(tok, app, cmd, s1, s2, inh, fl, env, dir, si, pi, nt);
    base = sbase(exe);
    if (g_capture && g_msi && !scmpi(base, L"msiexec.exe")) {
        int cap = slen(rest) + slen(g_msi) + 40;
        log_event(g_log, L"msi", cmd ? cmd : L"");
        ncmd = xalloc(cap * 2); scpy(ncmd, L"\"", cap); scat(ncmd, g_msi, cap); scat(ncmd, L"\" --msiexec ", cap); scat(ncmd, rest, cap);
        r = o_CPIW(tok, NULL, ncmd, s1, s2, inh, fl, env, dir, si, pi, nt); e = GetLastError();
        xfree(ncmd); xfree(exe); SetLastError(e); return r;
    }
    /* requests that Windows would carry out outside the layer: scheduled tasks and Store packages */
    if (g_capture && ((!scmpi(base, L"schtasks.exe") && !sstri(rest, L"/query")) || (cmd && !scmpi(base, L"powershell.exe") && sstri(cmd, L"AppxPackage")))) {
        WCHAR c[MAXP]; DWORD k = GetSystemDirectoryW(c + 1, 200); c[0] = '"'; c[k + 1] = 0; scat(c, L"\\cmd.exe\" /c exit 0", MAXP);
        log_event(g_log, L"task", cmd ? cmd : L""); xfree(exe);
        return o_CPIW(tok, NULL, c, s1, s2, inh, fl, env, NULL, si, pi, nt);
    }
    if (g_capture && (!scmpi(base, L"pnputil.exe") || !scmpi(base, L"dpinst.exe") || !scmpi(base, L"dpinst64.exe"))) log_event(g_log, L"driver", exe);
    /* an updater that replaces the installation from a temporary copy cannot finish here, and may restart the program for ever */
    if (!g_capture && g_tempname && !scmpi(base, L"updater.exe") && sstri(exe, g_tempname)) {
        log_event(g_log, L"updater", exe); xfree(exe); SetLastError(ERROR_ACCESS_DENIED); return FALSE;
    }
    n = GetEnvironmentVariableW(L"SystemRoot", win, 60); if (n) scat(win, L"\\Sys", 80);
    ov = to_overlay(exe);
    inside = ov || spfx(exe, g_root) || g_capture || (g_tempname && sstri(exe, g_tempname)) ||        /* programs copy helpers to their temporary folder */
              (n && !sncmpi(exe, win, slen(win)));
    chromium = cmd && sstri(cmd, L"--type=") && !sstri(cmd, L"--service-sandbox-type=none") && !sstri(cmd, L"--type=crashpad-handler") && !sstri(cmd, L"--no-sandbox");
                                                            /* sandboxed helpers verify ntdll and must stay clean; they cannot write files anyway */
    if (ov) {
        int cap = slen(ov) + slen(rest) + 8; ncmd = xalloc(cap * 2);
        scpy(ncmd, L"\"", cap); scat(ncmd, ov, cap); scat(ncmd, L"\"", cap); scat(ncmd, rest, cap); app = ov; cmd = ncmd;
    }
    ndir = to_overlay(dir);
    if (!inside && !env) { cenv = clean_env(); env = cenv; fl |= CREATE_UNICODE_ENVIRONMENT; }
    r = o_CPIW(tok, app, cmd, s1, s2, inh, fl | ((inside && !chromium) ? CREATE_SUSPENDED : 0), env, ndir ? ndir : dir, si, pi, nt);
    e = GetLastError();
    if (r && inside && !chromium) { inject_child(pi->hProcess); if (!(fl & CREATE_SUSPENDED)) ResumeThread(pi->hThread); }
    if (g_log && r) log_event(g_log, inside ? L"process" : L"outside", exe);
    xfree(cenv); xfree(ncmd); xfree(ndir); xfree(ov); xfree(exe);
    SetLastError(e); return r;
}

/* ----------------------------------------------------------- shell folders */

static const struct { int csidl; GUID id; PCW env; } FOLD[] = {
    { 0x1a, { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D } }, L"PC_DIR_AppData" },
    { 0x1c, { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91 } }, L"PC_DIR_LocalAppData" },
    { -1,   { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD,0x18,0x16,0x73,0x43,0xC5,0xAF,0x16 } }, L"PC_DIR_LocalLow" },
    { 0x23, { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97 } }, L"PC_DIR_ProgramData" },
};
static WCHAR *g_fold[4];
static WCHAR *fold_id(const GUID *g) { int i; for (i = 0; i < 4; i++) if (!memcmp(g, &FOLD[i].id, 16)) return g_fold[i]; return NULL; }
static WCHAR *fold_cs(int c) { int i; for (i = 0; i < 4; i++) if (FOLD[i].csidl == (c & 0xff)) return g_fold[i]; return NULL; }
typedef HRESULT (WINAPI *PKFP)(const GUID *, DWORD, HANDLE, PWSTR *); static PKFP o_KFP;
typedef HRESULT (WINAPI *PKFI)(const GUID *, DWORD, HANDLE, LPITEMIDLIST *); static PKFI o_KFI;
typedef HRESULT (WINAPI *PGFW)(HWND, int, HANDLE, DWORD, LPWSTR); static PGFW o_GFW;
typedef HRESULT (WINAPI *PGFA)(HWND, int, HANDLE, DWORD, LPSTR); static PGFA o_GFA;
typedef HRESULT (WINAPI *PGFSW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR); static PGFSW o_GFSW;
typedef BOOL (WINAPI *PGSW)(HWND, LPWSTR, int, BOOL); static PGSW o_GSW;
typedef BOOL (WINAPI *PGSA)(HWND, LPSTR, int, BOOL); static PGSA o_GSA;
typedef HRESULT (WINAPI *PGFL)(HWND, int, HANDLE, DWORD, LPITEMIDLIST *); static PGFL o_GFL;
typedef HRESULT (WINAPI *PGSL)(HWND, int, LPITEMIDLIST *); static PGSL o_GSL;
typedef LPITEMIDLIST (WINAPI *PILC)(PCW); static PILC p_ILC;
static void ensure(PCW d) { WCHAR n[MAXP]; scpy(n, L"\\??\\", MAXP); scat(n, d, MAXP); if (!nt_attr(n, NULL)) { make_parents(n); nt_mkdir(n); } }

static HRESULT WINAPI h_KFP(const GUID *g, DWORD f, HANDLE t, PWSTR *out) {
    WCHAR *d = g ? fold_id(g) : NULL; LPVOID (WINAPI *al)(SIZE_T);
    if (!d || !out) return o_KFP(g, f, t, out);
    al = (void *)GetProcAddress(LoadLibraryW(L"ole32.dll"), "CoTaskMemAlloc");
    if (!al || !(*out = al((slen(d) + 1) * 2))) return E_OUTOFMEMORY;
    ensure(d); scpy(*out, d, slen(d) + 1); return S_OK;
}
static HRESULT WINAPI h_KFI(const GUID *g, DWORD f, HANDLE t, LPITEMIDLIST *o) { WCHAR *d = g ? fold_id(g) : NULL; if (!d || !p_ILC) return o_KFI(g, f, t, o); ensure(d); return (*o = p_ILC(d)) ? S_OK : E_FAIL; }
static HRESULT WINAPI h_GFW(HWND w, int c, HANDLE t, DWORD f, LPWSTR o) { WCHAR *d = fold_cs(c); if (!d || !o) return o_GFW(w, c, t, f, o); ensure(d); scpy(o, d, 260); return S_OK; }
static HRESULT WINAPI h_GFSW(HWND w, int c, HANDLE t, DWORD f, LPCWSTR s, LPWSTR o) {
    WCHAR *d = fold_cs(c); if (!d || !o) return o_GFSW(w, c, t, f, s, o);
    scpy(o, d, 260); if (s && *s) { if (*s != '\\') scat(o, L"\\", 260); scat(o, s, 260); } ensure(o); return S_OK;
}
static HRESULT WINAPI h_GFA(HWND w, int c, HANDLE t, DWORD f, LPSTR o) { WCHAR *d = fold_cs(c); if (!d || !o) return o_GFA(w, c, t, f, o); ensure(d); WideCharToMultiByte(CP_ACP, 0, d, -1, o, 260, NULL, NULL); return S_OK; }
static BOOL WINAPI h_GSW(HWND w, LPWSTR o, int c, BOOL cr) { WCHAR *d = fold_cs(c); if (!d || !o) return o_GSW(w, o, c, cr); ensure(d); scpy(o, d, 260); return TRUE; }
static BOOL WINAPI h_GSA(HWND w, LPSTR o, int c, BOOL cr) { WCHAR *d = fold_cs(c); if (!d || !o) return o_GSA(w, o, c, cr); ensure(d); WideCharToMultiByte(CP_ACP, 0, d, -1, o, 260, NULL, NULL); return TRUE; }
static HRESULT WINAPI h_GFL(HWND w, int c, HANDLE t, DWORD f, LPITEMIDLIST *o) { WCHAR *d = fold_cs(c); if (!d || !p_ILC) return o_GFL(w, c, t, f, o); ensure(d); return (*o = p_ILC(d)) ? S_OK : E_FAIL; }
static HRESULT WINAPI h_GSL(HWND w, int c, LPITEMIDLIST *o) { WCHAR *d = fold_cs(c); if (!d || !p_ILC) return o_GSL(w, c, o); ensure(d); return (*o = p_ILC(d)) ? S_OK : E_FAIL; }

/* -------------------------------------------------- capture-only behaviour */

static BOOL WINAPI h_IsUserAnAdmin(void) { return !g_plain; }
/* Objects that would let an installer continue outside the virtual layer: the Explorer automation used to start
 * programs "as the original user", and the task scheduler. */
typedef HRESULT (WINAPI *PCCI)(const GUID *, void *, DWORD, const GUID *, void **); static PCCI o_CCI;
static HRESULT WINAPI h_CCI(const GUID *c, void *u, DWORD x, const GUID *i, void **o) {
    static const GUID bad[] = {
        { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4,0x42,0x00,0xA0,0xC9,0x0A,0x8F,0x39 } },      /* ShellWindows */
        { 0xC08AFD90, 0xF2A1, 0x11D1, { 0x84,0x55,0x00,0xA0,0xC9,0x1F,0x38,0x80 } },      /* ShellBrowserWindow */
        { 0x0F87369F, 0xA4E5, 0x4CFC, { 0xBD,0x3E,0x73,0xE6,0x15,0x45,0x72,0xDD } },      /* TaskScheduler */
        { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } } };    /* TaskScheduler 1.0 */
    int k;
    for (k = 0; c && k < 4; k++) if (!memcmp(c, &bad[k], sizeof(GUID))) { log_event(g_log, k < 2 ? L"explorer" : L"task", L""); if (o) *o = NULL; return REGDB_E_CLASSNOTREG; }
    return o_CCI(c, u, x, i, o);
}
typedef BOOL (WINAPI *PCTM)(HANDLE, PSID, PBOOL); static PCTM o_CTM;
static BOOL WINAPI h_CTM(HANDLE t, PSID s, PBOOL r) {
    const BYTE *b = s;                                       /* S-1-5-32-544: local administrators */
    if (b && b[1] == 2 && *(DWORD *)(b + 8) == 32 && *(DWORD *)(b + 12) == 544) { *r = !g_plain; return TRUE; }
    return o_CTM(t, s, r);
}
NTFN(NTSTATUS, NtQueryInformationToken, (HANDLE, ULONG, PVOID, ULONG, PULONG))
static NTSTATUS NTAPI h_NtQueryInformationToken(HANDLE t, ULONG c, PVOID b, ULONG l, PULONG r) {
    NTSTATUS st = o_NtQueryInformationToken(t, c, b, l, r);
    if (OK(st) && b && l >= 4 && g_plain) { if (c == 20) *(DWORD *)b = 0; else if (c == 18) *(DWORD *)b = 3; }
    else if (OK(st) && b && l >= 4) {
        if (c == 20) *(DWORD *)b = 1;                        /* TokenElevation */
        else if (c == 18) *(DWORD *)b = 2;                   /* TokenElevationTypeFull */
        else if (c == 2 && l >= sizeof(TOKEN_GROUPS)) {      /* TokenGroups: administrators enabled */
            TOKEN_GROUPS *g = b; DWORD i;
            for (i = 0; i < g->GroupCount; i++) { const BYTE *s = g->Groups[i].Sid; if (s[1] == 2 && *(DWORD *)(s + 8) == 32 && *(DWORD *)(s + 12) == 544) g->Groups[i].Attributes = 7; }
        }
    }
    return st;
}
typedef BOOL (WINAPI *PSEW)(SHELLEXECUTEINFOW *); static PSEW o_SEW;
typedef BOOL (WINAPI *PSEA)(SHELLEXECUTEINFOA *); static PSEA o_SEA;
static BOOL WINAPI h_SEW(SHELLEXECUTEINFOW *i) {
    BOOL r; LPCWSTR v = i->lpVerb, f = i->lpFile; WCHAR *o; int url;
    url = f && (!sncmpi(f, L"http", 4));
    if (g_capture && url) { i->hInstApp = (HINSTANCE)42; i->hProcess = NULL; return TRUE; }
    if (g_capture && v && !scmpi(v, L"runas")) i->lpVerb = NULL;
    o = to_overlay(f); if (o) i->lpFile = o;
    r = o_SEW(i); i->lpVerb = v; i->lpFile = f; xfree(o); return r;
}
static BOOL WINAPI h_SEA(SHELLEXECUTEINFOA *i) {
    BOOL r; LPCSTR v = i->lpVerb;
    if (g_capture && v && (v[0] | 32) == 'r' && (v[1] | 32) == 'u' && (v[2] | 32) == 'n') i->lpVerb = NULL;
    r = o_SEA(i); i->lpVerb = v; return r;
}
#define FAKE_SVC ((SC_HANDLE)(ULONG_PTR)0x5C5C)
typedef SC_HANDLE (WINAPI *PCSW)(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR);
typedef SC_HANDLE (WINAPI *PCSA)(SC_HANDLE, LPCSTR, LPCSTR, DWORD, DWORD, DWORD, DWORD, LPCSTR, LPCSTR, LPDWORD, LPCSTR, LPCSTR, LPCSTR);
typedef SC_HANDLE (WINAPI *POSW)(LPCWSTR, LPCWSTR, DWORD); static POSW o_OSW;
typedef SC_HANDLE (WINAPI *POSA)(LPCSTR, LPCSTR, DWORD); static POSA o_OSA;
static SC_HANDLE WINAPI h_CSW(SC_HANDLE m, LPCWSTR n, LPCWSTR dn, DWORD a, DWORD ty, DWORD st, DWORD ec, LPCWSTR bin, LPCWSTR g, LPDWORD tag, LPCWSTR dep, LPCWSTR u, LPCWSTR pw) {
    WCHAR b[600]; (void)m;(void)dn;(void)a;(void)st;(void)ec;(void)g;(void)dep;(void)u;(void)pw;
    scpy(b, n ? n : L"?", 600); scat(b, L"|", 600); scat(b, bin ? bin : L"", 600);
    log_event(g_log, (ty & 3) ? L"driver" : L"service", b); if (tag) *tag = 1; SetLastError(0); return FAKE_SVC;
}
static SC_HANDLE WINAPI h_CSA(SC_HANDLE m, LPCSTR n, LPCSTR dn, DWORD a, DWORD ty, DWORD st, DWORD ec, LPCSTR bin, LPCSTR g, LPDWORD tag, LPCSTR dep, LPCSTR u, LPCSTR pw) {
    WCHAR x[200] = L"", y[400] = L""; (void)dn;(void)g;(void)dep;(void)u;(void)pw;
    if (n) MultiByteToWideChar(CP_ACP, 0, n, -1, x, 200);
    if (bin) MultiByteToWideChar(CP_ACP, 0, bin, -1, y, 400);
    return h_CSW(m, x, NULL, a, ty, st, ec, y, NULL, tag, NULL, NULL, NULL);
}
static SC_HANDLE WINAPI h_OSW(LPCWSTR m, LPCWSTR d, DWORD a) { SC_HANDLE h = o_OSW(m, d, a); return h ? h : o_OSW(m, d, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE); }
static SC_HANDLE WINAPI h_OSA(LPCSTR m, LPCSTR d, DWORD a) { SC_HANDLE h = o_OSA(m, d, a); return h ? h : o_OSA(m, d, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE); }
typedef BOOL (WINAPI *PSTS)(SC_HANDLE, DWORD, PVOID); static PSTS o_STSW, o_STSA, o_CSC, o_CSCA;
typedef BOOL (WINAPI *PSC1)(SC_HANDLE); static PSC1 o_CLS, o_DLS;
static BOOL WINAPI h_STSW(SC_HANDLE s, DWORD n, PVOID a) { return s == FAKE_SVC ? TRUE : o_STSW(s, n, a); }
static BOOL WINAPI h_STSA(SC_HANDLE s, DWORD n, PVOID a) { return s == FAKE_SVC ? TRUE : o_STSA(s, n, a); }
static BOOL WINAPI h_CSC(SC_HANDLE s, DWORD n, PVOID a) { return s == FAKE_SVC ? TRUE : o_CSC(s, n, a); }
static BOOL WINAPI h_CSCA(SC_HANDLE s, DWORD n, PVOID a) { return s == FAKE_SVC ? TRUE : o_CSCA(s, n, a); }
static BOOL WINAPI h_CLS(SC_HANDLE s) { return s == FAKE_SVC ? TRUE : o_CLS(s); }
static BOOL WINAPI h_DLS(SC_HANDLE s) { return s == FAKE_SVC ? TRUE : o_DLS(s); }
static BOOL WINAPI h_ExitWin(UINT f, DWORD r) { (void)f; (void)r; log_event(g_log, L"reboot", L""); return TRUE; }
static UINT run_msi(PCW pkg, PCW props) {
    WCHAR *c; int cap; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 1603;
    if (!pkg || !g_msi) return 1603;
    log_event(g_log, L"msi", pkg);
    cap = slen(pkg) + slen(g_msi) + (props ? slen(props) : 0) + 40; c = xalloc(cap * 2);
    scpy(c, L"\"", cap); scat(c, g_msi, cap); scat(c, L"\" --msiexec /i \"", cap); scat(c, pkg, cap); scat(c, L"\" ", cap); if (props) scat(c, props, cap);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (o_CPIW(NULL, NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi, NULL)) { WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    xfree(c); return code;
}
static UINT WINAPI h_MsiInstallW(LPCWSTR p, LPCWSTR c) { return run_msi(p, c); }
static UINT WINAPI h_MsiInstallA(LPCSTR p, LPCSTR c) {
    WCHAR a[MAXP] = L"", b[MAXP] = L""; if (p) MultiByteToWideChar(CP_ACP, 0, p, -1, a, MAXP); if (c) MultiByteToWideChar(CP_ACP, 0, c, -1, b, MAXP); return run_msi(a, b);
}

/* Packages installed on this computer: a bundle would skip everything it finds here. */
static UINT WINAPI h_MsiInfo(LPCWSTR p, LPCWSTR n, LPWSTR b, LPDWORD l) { (void)p; (void)n; (void)b; (void)l; return ERROR_UNKNOWN_PRODUCT; }
static UINT WINAPI h_MsiInfoEx(LPCWSTR p, LPCWSTR s, DWORD c, LPCWSTR n, LPWSTR b, LPDWORD l) { (void)p; (void)s; (void)c; (void)n; (void)b; (void)l; return ERROR_UNKNOWN_PRODUCT; }
static int  WINAPI h_MsiState(LPCWSTR p) { (void)p; return -1; }
static int  WINAPI h_MsiFeature(LPCWSTR p, LPCWSTR f) { (void)p; (void)f; return -1; }
static UINT WINAPI h_MsiRelated(LPCWSTR u, DWORD r, DWORD i, LPWSTR b) { (void)u; (void)r; (void)i; (void)b; return ERROR_NO_MORE_ITEMS; }

/* --------------------------------------------------------------- start-up */

static void hook(HMODULE m, const char *name, void *det, void *orig) {
    void *p = m ? (void *)GetProcAddress(m, name) : NULL;
    if (p && MH_CreateHook(p, det, orig) == MH_OK) MH_EnableHook(p);
}
#define HK(m, n) hook(m, #n, h_##n, &o_##n)

static void hook_module(PCW base, HMODULE m) {
    if (!scmpi(base, L"shell32.dll")) {
        if (!g_capture) {
            p_ILC = (PILC)(void *)GetProcAddress(m, "ILCreateFromPathW");
            hook(m, "SHGetKnownFolderPath", h_KFP, &o_KFP); hook(m, "SHGetKnownFolderIDList", h_KFI, &o_KFI);
            hook(m, "SHGetFolderPathW", h_GFW, &o_GFW); hook(m, "SHGetFolderPathA", h_GFA, &o_GFA);
            hook(m, "SHGetFolderPathAndSubDirW", h_GFSW, &o_GFSW);
            hook(m, "SHGetSpecialFolderPathW", h_GSW, &o_GSW); hook(m, "SHGetSpecialFolderPathA", h_GSA, &o_GSA);
            hook(m, "SHGetFolderLocation", h_GFL, &o_GFL); hook(m, "SHGetSpecialFolderLocation", h_GSL, &o_GSL);
        } else { void *d; hook(m, "IsUserAnAdmin", h_IsUserAnAdmin, &d); }
        hook(m, "ShellExecuteExW", h_SEW, &o_SEW); hook(m, "ShellExecuteExA", h_SEA, &o_SEA);
    } else if (g_capture && !scmpi(base, L"kernelbase.dll")) hook(m, "CheckTokenMembership", h_CTM, &o_CTM);
    else if (g_capture && !scmpi(base, L"sechost.dll")) {
        void *d;
        hook(m, "CreateServiceW", h_CSW, &d); hook(m, "CreateServiceA", h_CSA, &d); hook(m, "OpenSCManagerW", h_OSW, &o_OSW); hook(m, "OpenSCManagerA", h_OSA, &o_OSA);
        hook(m, "StartServiceW", h_STSW, &o_STSW); hook(m, "StartServiceA", h_STSA, &o_STSA); hook(m, "ChangeServiceConfig2W", h_CSC, &o_CSC); hook(m, "ChangeServiceConfig2A", h_CSCA, &o_CSCA);
        hook(m, "CloseServiceHandle", h_CLS, &o_CLS); hook(m, "DeleteService", h_DLS, &o_DLS);
    } else if (g_capture && !scmpi(base, L"user32.dll")) { void *d; hook(m, "ExitWindowsEx", h_ExitWin, &d); }
    else if (g_capture && !scmpi(base, L"combase.dll")) hook(m, "CoCreateInstance", h_CCI, &o_CCI);
    else if (g_capture && !scmpi(base, L"msi.dll")) { void *d; hook(m, "MsiInstallProductW", h_MsiInstallW, &d); hook(m, "MsiInstallProductA", h_MsiInstallA, &d);
        hook(m, "MsiGetProductInfoW", h_MsiInfo, &d); hook(m, "MsiGetProductInfoA", h_MsiInfo, &d); hook(m, "MsiGetProductInfoExW", h_MsiInfoEx, &d); hook(m, "MsiGetProductInfoExA", h_MsiInfoEx, &d);
        hook(m, "MsiQueryProductStateW", h_MsiState, &d); hook(m, "MsiQueryProductStateA", h_MsiState, &d); hook(m, "MsiQueryFeatureStateW", h_MsiFeature, &d); hook(m, "MsiQueryFeatureStateA", h_MsiFeature, &d);
        hook(m, "MsiEnumRelatedProductsW", h_MsiRelated, &d); hook(m, "MsiEnumRelatedProductsA", h_MsiRelated, &d); }
}
typedef struct { ULONG Flags; PCUNICODE_STRING Full, Base; PVOID DllBase; ULONG Size; } LDR_NOTE;
static void CALLBACK on_dll(ULONG reason, const LDR_NOTE *n, void *ctx) {
    WCHAR b[MAXP]; int l; (void)ctx;
    if (reason != 1) return;
    l = n->Base->Length / 2; if (l < 100) { memcpy(b, n->Base->Buffer, l * 2); b[l] = 0; hook_module(b, n->DllBase); }
    if (g_verify && (l = n->Full->Length / 2) < MAXP) { memcpy(b, n->Full->Buffer, l * 2); b[l] = 0; log_event(g_log, L"module", b); }
}

static void start(HMODULE self) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll"), kb; WCHAR *s, b[MAXP]; BOOL w = FALSE; int i;
    LONG (NTAPI *reg)(ULONG, void *, void *, void **); void *cookie;
    static PCW const mods[] = { L"kernelbase.dll", L"sechost.dll", L"user32.dll", L"shell32.dll", L"msi.dll", NULL };
    if (!(g_root = envdup(L"PC_ROOT"))) return;
    s = xalloc((slen(g_root) + 8) * 2); scpy(s, L"\\??\\", 5); scat(s, g_root, slen(g_root) + 8); g_ntroot = s;
    g_log = envdup(L"PC_LOG"); g_device = envdup(L"PC_DEVICE"); g_msi = envdup(L"PC_MSI"); g_src = envdup(L"PC_SRC"); g_tempname = envdup(L"PC_TEMP"); { WCHAR *q = envdup(L"PC_PLAIN"); g_plain = q != NULL; xfree(q); }
    s = envdup(L"PC_MODE"); if (s) { g_capture = !scmpi(s, L"capture"); g_verify = !scmpi(s, L"verify"); g_strict = g_verify; xfree(s); }
    s = envdup(L"PC_LEVEL"); g_level = s ? s[0] - '0' : 3; xfree(s);
    parse_map(envdup(L"PC_MAP"));
    GetModuleFileNameW(self, b, MAXP); i = slen(b); while (i && b[i] != '\\') i--; b[i] = 0; g_dlldir = sdup(b);
    IsWow64Process(GetCurrentProcess(), &w); g_wow = w; g_tls = TlsAlloc();
    for (i = 0; i < 4 && !g_capture; i++) g_fold[i] = envdup(FOLD[i].env);
    p_NtQueryObject = (void *)GetProcAddress(nt, "NtQueryObject"); p_NtClose = (void *)GetProcAddress(nt, "NtClose");
    /* originals first, so that helpers work before the hooks are active */
#define RAW(n) o_##n = (void *)GetProcAddress(nt, #n)
    RAW(NtCreateKey); RAW(NtOpenKey); RAW(NtQueryKey); RAW(NtCreateFile); RAW(NtOpenFile); RAW(NtQueryAttributesFile);
    hive_open();
    if (MH_Initialize() != MH_OK) return;
    if (g_level >= 3 || g_verify) {
        HK(nt, NtCreateFile); HK(nt, NtOpenFile); HK(nt, NtQueryAttributesFile); HK(nt, NtQueryFullAttributesFile); HK(nt, NtQueryInformationByName);
        HK(nt, NtSetInformationFile); HK(nt, NtQueryDirectoryFile); HK(nt, NtQueryDirectoryFileEx);
        if (g_wow) HK(nt, RtlWow64EnableFsRedirectionEx);
    }
    if (g_hive) {
        HK(nt, NtOpenKeyEx); HK(nt, NtOpenKey); HK(nt, NtCreateKey); HK(nt, NtSetValueKey); HK(nt, NtDeleteValueKey); HK(nt, NtDeleteKey);
        HK(nt, NtQueryValueKey); HK(nt, NtEnumerateKey); HK(nt, NtEnumerateValueKey); HK(nt, NtQueryKey);
    }
    HK(nt, NtSetSecurityObject);
    if (g_capture) { HK(nt, NtQueryInformationToken); }
    kb = GetModuleHandleW(L"kernelbase.dll");
    hook((kb && GetProcAddress(kb, "CreateProcessInternalW")) ? kb : GetModuleHandleW(L"kernel32.dll"), "CreateProcessInternalW", h_CPIW, &o_CPIW);
    for (i = 0; mods[i]; i++) { HMODULE m = GetModuleHandleW(mods[i]); if (m) hook_module(mods[i], m); }
    reg = (void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    if (reg) reg(0, on_dll, NULL, &cookie);
    log_event(g_log, L"hooked", g_hive ? L"registry" : L"no-registry");
}

BOOL WINAPI DllEntry(HINSTANCE h, DWORD why, LPVOID r) { (void)r; if (why == DLL_PROCESS_ATTACH) start(h); return TRUE; }
