/* The slice of the Win32 API the ProVoice engine uses, for building it as a
   32-bit Linux program (rusty_tts). Types and constants have their Win32
   values; functions are implemented in win32.c. Resources, files, INI
   reads and memory are real; playback, threads, messages and dialogs are
   inert, because this build only renders to memory (OpenBackend /
   GetPCMdata). */
#ifndef FBV_COMPAT_WINDOWS_H
#define FBV_COMPAT_WINDOWS_H

#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>

#if !defined(__i386__)
#error "ProVoice is a 32-bit x86 engine: build with -m32 or on i386"
#endif

#define WINAPI   __attribute__((stdcall))
#define CALLBACK __attribute__((stdcall))
#define APIENTRY WINAPI
#define __stdcall __attribute__((stdcall))
#define __cdecl   __attribute__((cdecl))

typedef unsigned char  BYTE;
typedef unsigned short WORD;
typedef unsigned int   DWORD;      /* 32 bits on i386 Linux, as on Win32 */
typedef int            BOOL;
typedef int            LONG;
typedef unsigned int   UINT;
typedef unsigned int   ULONG;
typedef short          SHORT;
typedef char           CHAR;
typedef unsigned short WCHAR;
typedef int            INT_PTR;
typedef unsigned int   UINT_PTR, ULONG_PTR, DWORD_PTR;
typedef int            LONG_PTR;
typedef UINT_PTR       WPARAM;
typedef LONG_PTR       LPARAM;
typedef LONG_PTR       LRESULT;
typedef void          *LPVOID;
typedef const void    *LPCVOID;
typedef char          *LPSTR;
typedef const char    *LPCSTR;
typedef BYTE          *LPBYTE;
typedef DWORD         *LPDWORD;
typedef WORD          *LPWORD;
typedef LONG          *LPLONG;
typedef BOOL          *LPBOOL;
typedef const WCHAR   *LPCWSTR;

typedef void *HANDLE;
typedef HANDLE HGLOBAL, HLOCAL, HINSTANCE, HMODULE, HRSRC, HWND, HMMIO, HWAVEOUT, HDC, HMENU, HFONT;
typedef int HFILE;
typedef UINT MMRESULT;

#define TRUE  1
#define FALSE 0
#ifndef NULL
#define NULL ((void *)0)
#endif
#define MAX_PATH 260
#define INFINITE 0xFFFFFFFFu
#define WAIT_TIMEOUT 258
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define HFILE_ERROR ((HFILE)-1)

#define LOWORD(l) ((WORD)((DWORD_PTR)(l) & 0xffff))
#define HIWORD(l) ((WORD)(((DWORD_PTR)(l) >> 16) & 0xffff))
#define MAKELONG(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))
#define MAKEINTRESOURCE(i) ((LPSTR)(ULONG_PTR)((WORD)(i)))
#define MAKEINTRESOURCEA MAKEINTRESOURCE
#define IS_INTRESOURCE(p) (((ULONG_PTR)(p) >> 16) == 0)
#define RT_STRING  MAKEINTRESOURCE(6)
#define RT_VERSION MAKEINTRESOURCE(16)

#define GMEM_FIXED     0x0000
#define GMEM_MOVEABLE  0x0002
#define GMEM_ZEROINIT  0x0040
#define GMEM_DDESHARE  0x2000
#define GHND           (GMEM_MOVEABLE | GMEM_ZEROINIT)
#define GPTR           (GMEM_FIXED | GMEM_ZEROINIT)

#define LOAD_LIBRARY_AS_DATAFILE 0x00000002
#define FILE_MAP_READ 0x0004
#define PAGE_READONLY 0x02
#define SEMAPHORE_ALL_ACCESS 0x1F0003
#define THREAD_PRIORITY_TIME_CRITICAL 15
#define CP_ACP 0

#define OF_READ 0x0000
#define OF_READWRITE 0x0002
#define OF_SHARE_EXCLUSIVE 0x0010
#define OF_CREATE 0x1000
#define OFS_MAXPATHNAME 128
typedef struct {
    BYTE cBytes, fFixedDisk;
    WORD nErrCode, Reserved1, Reserved2;
    CHAR szPathName[OFS_MAXPATHNAME];
} OFSTRUCT;

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    CHAR cFileName[MAX_PATH];
    CHAR cAlternateFileName[14];
} WIN32_FIND_DATAA;

typedef struct { LONG x, y; } POINT;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct {
    HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt;
} MSG;
#define PM_REMOVE 1

typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);
typedef INT_PTR (CALLBACK *DLGPROC)(HWND, UINT, WPARAM, LPARAM);

/* ---- dialogs and messages (inert) ---- */
#define WM_INITDIALOG 0x0110
#define WM_COMMAND    0x0111
#define WM_HSCROLL    0x0114
#define IDOK 1
#define IDCANCEL 2
#define MB_OK 0
#define MB_ICONHAND 0x10
#define MB_ICONEXCLAMATION 0x30
#define MB_TASKMODAL 0x2000
#define CB_ADDSTRING 0x0143
#define CB_GETCURSEL 0x0147
#define CB_SELECTSTRING 0x014D
#define SB_CTL 2
#define SB_LINELEFT 0
#define SB_LINERIGHT 1
#define SB_PAGELEFT 2
#define SB_PAGERIGHT 3
#define SB_THUMBPOSITION 4
#define SB_THUMBTRACK 5
#define SB_LEFT 6
#define SB_RIGHT 7

/* ---- kernel32 ---- */
HGLOBAL WINAPI GlobalAlloc(UINT flags, DWORD_PTR bytes);
HGLOBAL WINAPI GlobalReAlloc(HGLOBAL h, DWORD_PTR bytes, UINT flags);
HGLOBAL WINAPI GlobalFree(HGLOBAL h);
LPVOID  WINAPI GlobalLock(HGLOBAL h);
BOOL    WINAPI GlobalUnlock(HGLOBAL h);
HGLOBAL WINAPI GlobalHandle(LPCVOID p);

HMODULE WINAPI LoadLibraryA(LPCSTR path);
HMODULE WINAPI LoadLibraryExA(LPCSTR path, HANDLE file, DWORD flags);
BOOL    WINAPI FreeLibrary(HMODULE m);
DWORD   WINAPI GetModuleFileNameA(HMODULE m, LPSTR out, DWORD size);
HRSRC   WINAPI FindResourceA(HMODULE m, LPCSTR name, LPCSTR type);
HGLOBAL WINAPI LoadResource(HMODULE m, HRSRC r);
LPVOID  WINAPI LockResource(HGLOBAL h);
BOOL    WINAPI FreeResource(HGLOBAL h);
DWORD   WINAPI SizeofResource(HMODULE m, HRSRC r);
int     WINAPI LoadStringA(HINSTANCE m, UINT id, LPSTR out, int size);

DWORD   WINAPI GetFileAttributesA(LPCSTR path);
DWORD   WINAPI GetShortPathNameA(LPCSTR path, LPSTR out, DWORD size);
HANDLE  WINAPI FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA *fd);
BOOL    WINAPI FindNextFileA(HANDLE f, WIN32_FIND_DATAA *fd);
BOOL    WINAPI FindClose(HANDLE f);
DWORD   WINAPI GetPrivateProfileStringA(LPCSTR sect, LPCSTR key, LPCSTR def, LPSTR out, DWORD size, LPCSTR file);

HFILE   WINAPI OpenFile(LPCSTR path, OFSTRUCT *ofs, UINT style);
UINT    WINAPI _lread(HFILE h, LPVOID buf, UINT n);
UINT    WINAPI _lwrite(HFILE h, LPCSTR buf, UINT n);
LONG    WINAPI _llseek(HFILE h, LONG off, int origin);
HFILE   WINAPI _lclose(HFILE h);
DWORD   WINAPI GetFileSize(HANDLE h, LPDWORD high);
HANDLE  WINAPI CreateFileMappingA(HANDLE f, LPVOID sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name);
HANDLE  WINAPI OpenFileMappingA(DWORD access, BOOL inherit, LPCSTR name);
LPVOID  WINAPI MapViewOfFile(HANDLE m, DWORD access, DWORD hi, DWORD lo, DWORD_PTR n);
BOOL    WINAPI UnmapViewOfFile(LPCVOID p);
BOOL    WINAPI CloseHandle(HANDLE h);

HANDLE  WINAPI CreateThread(LPVOID sa, DWORD stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags, LPDWORD tid);
BOOL    WINAPI TerminateThread(HANDLE h, DWORD code);
DWORD   WINAPI SuspendThread(HANDLE h);
DWORD   WINAPI ResumeThread(HANDLE h);
BOOL    WINAPI SetThreadPriority(HANDLE h, int prio);
DWORD   WINAPI WaitForSingleObject(HANDLE h, DWORD ms);
HANDLE  WINAPI CreateSemaphoreA(LPVOID sa, LONG init, LONG max, LPCSTR name);
HANDLE  WINAPI OpenSemaphoreA(DWORD access, BOOL inherit, LPCSTR name);
BOOL    WINAPI ReleaseSemaphore(HANDLE h, LONG n, LPLONG prev);
DWORD   WINAPI GetCurrentThreadId(void);
DWORD   WINAPI GetCurrentProcessId(void);
void    WINAPI Sleep(DWORD ms);

int     WINAPI WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wn, LPSTR out, int n, LPCSTR def, LPBOOL used);
LPSTR   WINAPI CharUpperA(LPSTR s);
LPSTR   WINAPI CharLowerA(LPSTR s);
int     WINAPI lstrlenA(LPCSTR s);
LPSTR   WINAPI lstrcpyA(LPSTR d, LPCSTR s);
LPSTR   WINAPI lstrcpynA(LPSTR d, LPCSTR s, int n);
LPSTR   WINAPI lstrcatA(LPSTR d, LPCSTR s);
int     WINAPI lstrcmpiA(LPCSTR a, LPCSTR b);
int     __cdecl wsprintfA(LPSTR out, LPCSTR fmt, ...);
/* MSVC _itoa, renamed: static glibc has an internal _itoa of its own */
#define _itoa fbv_itoa
char   *_itoa(int v, char *out, int radix);

/* ---- user32 (inert) ---- */
UINT    WINAPI RegisterWindowMessageA(LPCSTR s);
BOOL    WINAPI PostMessageA(HWND w, UINT m, WPARAM wp, LPARAM lp);
BOOL    WINAPI PostThreadMessageA(DWORD tid, UINT m, WPARAM wp, LPARAM lp);
BOOL    WINAPI GetMessageA(MSG *m, HWND w, UINT lo, UINT hi);
BOOL    WINAPI PeekMessageA(MSG *m, HWND w, UINT lo, UINT hi, UINT rm);
int     WINAPI MessageBoxA(HWND w, LPCSTR text, LPCSTR cap, UINT type);
HWND    WINAPI GetActiveWindow(void);
HWND    WINAPI GetFocus(void);
HWND    WINAPI GetParent(HWND w);
HWND    WINAPI GetDlgItem(HWND w, int id);
LRESULT WINAPI SendDlgItemMessageA(HWND w, int id, UINT m, WPARAM wp, LPARAM lp);
BOOL    WINAPI CheckDlgButton(HWND w, int id, UINT check);
BOOL    WINAPI EnableWindow(HWND w, BOOL en);
BOOL    WINAPI EndDialog(HWND w, INT_PTR r);
INT_PTR WINAPI DialogBoxParamA(HINSTANCE i, LPCSTR t, HWND p, DLGPROC fn, LPARAM lp);
BOOL    WINAPI GetWindowRect(HWND w, RECT *r);
BOOL    WINAPI GetClientRect(HWND w, RECT *r);
BOOL    WINAPI ClientToScreen(HWND w, POINT *p);
BOOL    WINAPI MoveWindow(HWND w, int x, int y, int cx, int cy, BOOL repaint);
int     WINAPI SetScrollPos(HWND w, int bar, int pos, BOOL redraw);
int     WINAPI GetScrollPos(HWND w, int bar);
BOOL    WINAPI SetScrollRange(HWND w, int bar, int lo, int hi, BOOL redraw);

#endif
