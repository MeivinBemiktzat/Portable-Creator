/* Portable Creator runtime - definitions shared by the launcher and the hook DLL */
#ifndef PC_COMMON_H
#define PC_COMMON_H
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>

/* Environment block handed from the launcher to every virtualised process:
 *  PC_ROOT     portable folder (no trailing backslash)
 *  PC_MODE     "capture" | "run" | "verify"
 *  PC_LEVEL    3 = files+registry+folders, 2 = registry+folders
 *  PC_MAP      lines "prefix\tkind\ttarget\n"
 *              kind o=overlay, t=translate, r=overlay only when the top folder is captured
 *  PC_DEVICE   "\Device\HarddiskVolumeN" of the system drive
 *  PC_HIVE     private registry file
 *  PC_REGKEY   (testing only) ordinary HKCU sub key used instead of the hive
 *  PC_LOG      event log, one UTF-8 "kind\tdata" per line
 *  PC_MSI      program that applies MSI packages in capture mode
 *  PC_TEMP     \name\ of the private temporary folder
 *  PC_PLAIN    set when the installer must not believe that it is elevated
 *  PC_SRC      folder of the installer, always visible to it
 *  PC_ENV_*    original values of the variables the launcher replaced */

#define PC_NOHIVE 0xE0504331u               /* exit code: the private registry could not be opened */

/* tiny runtime, implemented in mini.c (no CRT is linked) */
typedef const WCHAR *PCW;
int  slen(PCW s);
void scpy(WCHAR *d, PCW s, int cap);
void scat(WCHAR *d, PCW s, int cap);
WCHAR lower(WCHAR c);
int  sncmpi(PCW a, PCW b, int n);          /* 0 when equal, case-insensitive */
int  scmpi(PCW a, PCW b);
PCW  sstri(PCW hay, PCW needle);
PCW  sbase(PCW path);                      /* file name part */
int  spfx(PCW s, PCW prefix);              /* path prefix ending on a component; returns length or 0 */
void *xalloc(SIZE_T n);
void xfree(void *p);
WCHAR *sdup(PCW s);
void utoa10(DWORD v, WCHAR *out);
WCHAR *envdup(PCW name);                   /* xalloc'ed or NULL */
void log_event(PCW logfile, PCW kind, PCW data);
BOOL inject_dll(HANDLE process, PCW dll);  /* same-architecture only */
BOOL same_arch(HANDLE process);
#endif
