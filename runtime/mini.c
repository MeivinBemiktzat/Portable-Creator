#include "common.h"

void *memcpy(void *d, const void *s, size_t n) { BYTE *a = d; const BYTE *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { volatile BYTE *a = d; while (n--) *a++ = (BYTE)c; return d; }
void *memmove(void *d, const void *s, size_t n) {
    BYTE *a = d; const BYTE *b = s;
    if (a < b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; }
    return d;
}
int memcmp(const void *x, const void *y, size_t n) {
    const BYTE *a = x, *b = y; for (; n--; a++, b++) if (*a != *b) return *a - *b; return 0;
}

int slen(PCW s) { int n = 0; while (s[n]) n++; return n; }
void scpy(WCHAR *d, PCW s, int cap) { int i = 0; for (; s[i] && i < cap - 1; i++) d[i] = s[i]; d[i] = 0; }
void scat(WCHAR *d, PCW s, int cap) { int n = slen(d); scpy(d + n, s, cap - n); }
WCHAR lower(WCHAR c) {
    if (c < 128) return (c >= 'A' && c <= 'Z') ? c + 32 : c;
    /* Latin-1, Greek and Cyrillic capitals: enough for user names and folders */
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
    if (c >= 0x391 && c <= 0x3A9) return c + 32;
    if (c >= 0x410 && c <= 0x42F) return c + 32;
    if (c >= 0x400 && c <= 0x40F) return c + 80;
    return c;
}
int sncmpi(PCW a, PCW b, int n) { for (; n > 0; n--, a++, b++) { if (lower(*a) != lower(*b)) return 1; if (!*a) return 0; } return 0; }
int scmpi(PCW a, PCW b) { while (*a && lower(*a) == lower(*b)) a++, b++; return lower(*a) != lower(*b); }
PCW sstri(PCW h, PCW n) { int l = slen(n); for (; *h; h++) if (!sncmpi(h, n, l)) return h; return NULL; }
PCW sbase(PCW p) { PCW r = p; for (; *p; p++) if (*p == '\\' || *p == '/') r = p + 1; return r; }
int spfx(PCW s, PCW p) {
    int n = slen(p);
    if (sncmpi(s, p, n)) return 0;
    return (s[n] == 0 || s[n] == '\\') ? n : 0;
}
void *xalloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
void xfree(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
WCHAR *sdup(PCW s) { int n = slen(s) + 1; WCHAR *r = xalloc(n * 2); if (r) memcpy(r, s, n * 2); return r; }
void utoa10(DWORD v, WCHAR *o) { WCHAR t[12]; int i = 0; do { t[i++] = '0' + v % 10; v /= 10; } while (v); while (i) *o++ = t[--i]; *o = 0; }
WCHAR *envdup(PCW name) {
    DWORD n = GetEnvironmentVariableW(name, NULL, 0); WCHAR *r;
    if (!n) return NULL;
    r = xalloc((n + 1) * 2); if (r) GetEnvironmentVariableW(name, r, n + 1);
    return r;
}
void log_event(PCW file, PCW kind, PCW data) {
    WCHAR *w; char *u; int n, cap; HANDLE h; DWORD wr;
    if (!file) return;
    cap = slen(kind) + slen(data) + 4;
    w = xalloc(cap * 2); u = xalloc(cap * 3); if (!w || !u) return;
    scpy(w, kind, cap); scat(w, L"\t", cap); scat(w, data, cap); scat(w, L"\n", cap);
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, u, cap * 3, NULL, NULL) - 1;
    h = CreateFileW(file, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, u, n, &wr, NULL); CloseHandle(h); }
    xfree(w); xfree(u);
}

BOOL same_arch(HANDLE p) {
    BOOL a = FALSE, b = FALSE;
    IsWow64Process(GetCurrentProcess(), &a); IsWow64Process(p, &b);
    return a == b;
}
BOOL inject_dll(HANDLE p, PCW dll) {
    SIZE_T n = (slen(dll) + 1) * 2, wr; DWORD code = 0; HANDLE t;
    void *m = VirtualAllocEx(p, NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) return FALSE;
    if (!WriteProcessMemory(p, m, dll, n, &wr)) return FALSE;
    t = CreateRemoteThread(p, NULL, 0, (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"), m, 0, NULL);
    if (!t) return FALSE;
    if (WaitForSingleObject(t, 20000) == WAIT_OBJECT_0) GetExitCodeThread(t, &code);
    CloseHandle(t);
    if (code) VirtualFreeEx(p, m, 0, MEM_RELEASE);
    return code != 0;
}
