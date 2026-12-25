/* The Win32 calls of the ProVoice engine, for its 32-bit Linux build.

   Real: PE resources (voice fonts are resource-only DLLs, read here without
   loading any code), files and their read-only "mappings", the Voices folder
   search, .INI reads, Global memory, and the ANSI string calls - with
   CharUpper/CharLower over Windows-1252, as the engine had them, since the
   French, German, Italian and Spanish fonts' dictionaries are upper-cased
   that way.

   Inert: waveOut, timers, threads, semaphores, messages and dialogs. This
   build renders only through OpenBackend / GetPCMdata, which none of them is
   on; the one thread OpenSpeech starts would only free buffers posted to it,
   and a render is one short process.

   Paths: the engine builds them with backslashes. GetModuleFileNameA gives
   it "<root>\FBVTV32.DLL" with <root> = $PROVOICE_ROOT in backslash form,
   and every file call turns them back and matches each component
   case-insensitively, because the voices folder mixes FBV_EN.DIC with
   fbv_fr.dic. */
#define _GNU_SOURCE
#include "windows.h"
#include "mmsystem.h"
#include "process.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ paths */

static const char *root(void)
{
    const char *r = getenv("PROVOICE_ROOT");
    return r && *r ? r : "/opt/provoice";
}

/* Win32 path -> an existing Linux path where one matches, component by
   component and case-insensitively; else the plain translation (for files
   about to be created). */
static void unix_path(const char *win, char *out, size_t size)
{
    char tmp[1024], cur[1024];
    size_t i, n = 0;
    for (i = 0; win[i] && n + 1 < sizeof tmp; i++)
        tmp[n++] = win[i] == '\\' ? '/' : win[i];
    tmp[n] = 0;
    snprintf(out, size, "%s", tmp);
    if (access(tmp, F_OK) == 0)
        return;

    cur[0] = 0;
    char *save = NULL, *part = strtok_r(tmp, "/", &save);
    if (tmp[0] != '/' && win[0] != '\\' && win[0] != '/')
        strcpy(cur, ".");
    while (part) {
        char next[1024];
        snprintf(next, sizeof next, "%s/%s", cur, part);
        if (access(next, F_OK) != 0) {
            DIR *d = opendir(cur[0] ? cur : "/");
            struct dirent *e;
            int found = 0;
            while (d && (e = readdir(d)))
                if (!strcasecmp(e->d_name, part)) {
                    snprintf(next, sizeof next, "%s/%s", cur, e->d_name);
                    found = 1;
                    break;
                }
            if (d)
                closedir(d);
            if (!found)
                return;                       /* keep the plain translation */
        }
        snprintf(cur, sizeof cur, "%s", next);
        part = strtok_r(NULL, "/", &save);
    }
    snprintf(out, size, "%s", cur);
}

/* --------------------------------------------------------------- handles */

enum { H_MODULE = 0x4d4f4431, H_MAPPING, H_FIND, H_DUMMY };

typedef struct {
    DWORD kind;
    BYTE *image;            /* the whole file */
    DWORD size;
    DWORD rsrc_off;         /* file offset of the resource section's root */
    DWORD rsrc_rva;         /* its RVA */
    DWORD rsrc_size;
    DWORD sect_n;
    BYTE *sects;            /* section headers, for RVA -> file offset */
    char  path[MAX_PATH];
} MODULE;

typedef struct { DWORD kind; BYTE *data; DWORD size; char name[MAX_PATH]; } MAPPING;
typedef struct { DWORD kind; DIR *d; char dir[1024]; char pat[MAX_PATH]; } FIND;

static DWORD dummy_handle = H_DUMMY;
static MODULE engine_module = { H_MODULE };

/* ------------------------------------------------------------- PE reader */

static DWORD rd32(const BYTE *p) { return p[0] | p[1] << 8 | p[2] << 16 | (DWORD)p[3] << 24; }
static WORD  rd16(const BYTE *p) { return (WORD)(p[0] | p[1] << 8); }

static long rva_to_off(const MODULE *m, DWORD rva)
{
    for (DWORD i = 0; i < m->sect_n; i++) {
        const BYTE *s = m->sects + 40 * i;
        DWORD va = rd32(s + 12), vsz = rd32(s + 8), raw = rd32(s + 20), rsz = rd32(s + 16);
        DWORD span = vsz > rsz ? vsz : rsz;
        if (rva >= va && rva < va + span)
            return rva - va < rsz ? (long)(raw + rva - va) : -1;
    }
    return -1;
}

static MODULE *pe_open(const char *winpath)
{
    char path[1024];
    struct stat st;
    unix_path(winpath, path, sizeof path);
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) || st.st_size < 0x40 || !S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }
    MODULE *m = calloc(1, sizeof *m);
    m->kind = H_MODULE;
    m->size = (DWORD)st.st_size;
    m->image = malloc(m->size);
    if (read(fd, m->image, m->size) != (ssize_t)m->size)
        goto bad;
    close(fd);
    fd = -1;
    snprintf(m->path, sizeof m->path, "%s", winpath);

    const BYTE *b = m->image;
    if (rd16(b) != 0x5a4d)
        goto bad;
    DWORD pe = rd32(b + 0x3c);
    if (pe + 24 > m->size || rd32(b + pe) != 0x4550)
        goto bad;
    const BYTE *coff = b + pe + 4;
    m->sect_n = rd16(coff + 2);
    WORD optsz = rd16(coff + 16);
    const BYTE *opt = coff + 20;
    WORD magic = rd16(opt);
    DWORD ddir = magic == 0x20b ? 112 : 96;     /* PE32+ / PE32 */
    if (optsz < ddir + 3 * 8)
        goto bad;
    m->rsrc_rva = rd32(opt + ddir + 16);
    m->rsrc_size = rd32(opt + ddir + 20);
    m->sects = (BYTE *)opt + optsz;
    if ((DWORD)(m->sects - b) + 40 * m->sect_n > m->size)
        goto bad;
    if (m->rsrc_rva) {
        long off = rva_to_off(m, m->rsrc_rva);
        if (off < 0)
            goto bad;
        m->rsrc_off = (DWORD)off;
    }
    return m;
bad:
    if (fd >= 0)
        close(fd);
    free(m->image);
    free(m);
    return NULL;
}

/* A directory entry's name against a Win32 resource name or id. */
static int name_match(const MODULE *m, DWORD name, LPCSTR want)
{
    if (IS_INTRESOURCE(want))
        return !(name & 0x80000000u) && (WORD)name == (WORD)(ULONG_PTR)want;
    if (!(name & 0x80000000u)) {
        if (want[0] == '#')                     /* "#123" is an id */
            return (WORD)name == (WORD)atoi(want + 1);
        return 0;
    }
    DWORD off = m->rsrc_off + (name & 0x7fffffffu);
    if (off + 2 > m->size)
        return 0;
    WORD len = rd16(m->image + off);
    if (off + 2 + 2u * len > m->size || strlen(want) != len)
        return 0;
    for (WORD i = 0; i < len; i++) {
        WORD c = rd16(m->image + off + 2 + 2 * i);
        if (c > 0x7f || toupper(c) != toupper((unsigned char)want[i]))
            return 0;
    }
    return 1;
}

/* The entry of `dir` (an offset in the resource section) matching `want`, or
   the first entry if want is NULL; its OffsetToData, or ~0. */
static DWORD dir_find(const MODULE *m, DWORD dir, LPCSTR want, int any)
{
    DWORD at = m->rsrc_off + dir;
    if (at + 16 > m->size)
        return ~0u;
    DWORD n = (DWORD)rd16(m->image + at + 12) + rd16(m->image + at + 14);
    for (DWORD i = 0; i < n; i++) {
        const BYTE *e = m->image + at + 16 + 8 * i;
        if (e + 8 > m->image + m->size)
            break;
        if (any || name_match(m, rd32(e), want))
            return rd32(e + 4);
    }
    return ~0u;
}

HRSRC WINAPI FindResourceA(HMODULE h, LPCSTR name, LPCSTR type)
{
    MODULE *m = h;
    if (!m || m->kind != H_MODULE || !m->rsrc_rva || !m->image)
        return NULL;
    DWORD t = dir_find(m, 0, type, 0);
    if (t == ~0u || !(t & 0x80000000u))
        return NULL;
    DWORD n = dir_find(m, t & 0x7fffffffu, name, 0);
    if (n == ~0u || !(n & 0x80000000u))
        return NULL;
    DWORD l = dir_find(m, n & 0x7fffffffu, NULL, 1);     /* the first language */
    if (l == ~0u || (l & 0x80000000u) || m->rsrc_off + l + 16 > m->size)
        return NULL;
    return (HRSRC)(m->image + m->rsrc_off + l);         /* IMAGE_RESOURCE_DATA_ENTRY */
}


HGLOBAL WINAPI LoadResource(HMODULE h, HRSRC r)
{
    MODULE *m = h;
    if (!m || m->kind != H_MODULE || !r)
        return NULL;
    long off = rva_to_off(m, rd32((const BYTE *)r));
    DWORD size = rd32((const BYTE *)r + 4);
    if (off < 0 || (DWORD)off + size > m->size)
        return NULL;
    return m->image + off;
}

LPVOID WINAPI LockResource(HGLOBAL h) { return h; }
BOOL WINAPI FreeResource(HGLOBAL h) { (void)h; return FALSE; }

DWORD WINAPI SizeofResource(HMODULE h, HRSRC r)
{
    (void)h;
    return r ? rd32((const BYTE *)r + 4) : 0;
}

int WINAPI LoadStringA(HINSTANCE h, UINT id, LPSTR out, int size)
{
    MODULE *m = h;
    if (size <= 0)
        return 0;
    out[0] = 0;
    if (!m || m->kind != H_MODULE || !m->image)
        return 0;
    HRSRC r = FindResourceA(h, MAKEINTRESOURCE(id / 16 + 1), RT_STRING);
    const BYTE *p = r ? LoadResource(h, r) : NULL;
    if (!p)
        return 0;
    DWORD left = SizeofResource(h, r);
    for (UINT i = 0; i < id % 16; i++) {
        if (left < 2)
            return 0;
        DWORD skip = 2 + 2u * rd16(p);
        if (skip > left)
            return 0;
        p += skip;
        left -= skip;
    }
    if (left < 2)
        return 0;
    int len = rd16(p), n = 0;
    for (; n < len && n < size - 1 && 2 + 2u * (n + 1) <= left; n++) {
        WORD c = rd16(p + 2 + 2 * n);
        out[n] = c < 256 ? (char)c : '?';
    }
    out[n] = 0;
    return n;
}

HMODULE WINAPI LoadLibraryExA(LPCSTR path, HANDLE file, DWORD flags)
{
    (void)file;
    (void)flags;
    return pe_open(path);
}

/* Only resource-only fonts are ever loaded as modules here: FBVSPCH.DLL (an
   optional speech add-on) is not present, so it is not found. */
HMODULE WINAPI LoadLibraryA(LPCSTR path) { return pe_open(path); }

BOOL WINAPI FreeLibrary(HMODULE h)
{
    MODULE *m = h;
    if (!m || m->kind != H_MODULE || m == &engine_module)
        return FALSE;
    free(m->image);
    free(m);
    return TRUE;
}

DWORD WINAPI GetModuleFileNameA(HMODULE h, LPSTR out, DWORD size)
{
    (void)h;
    char p[MAX_PATH];
    int n = snprintf(p, sizeof p, "%s/FBVTV32.DLL", root());
    for (int i = 0; i < n; i++)
        if (p[i] == '/')
            p[i] = '\\';
    if (!size)
        return 0;
    snprintf(out, size, "%s", p);
    return (DWORD)strlen(out);
}

/* The handle DllMain is given, and GetModuleFileNameA's answer for it. */
HINSTANCE fbv_engine_instance(void) { return &engine_module; }

/* ------------------------------------------------------- files, folders */

DWORD WINAPI GetFileAttributesA(LPCSTR path)
{
    char p[1024];
    struct stat st;
    unix_path(path, p, sizeof p);
    if (stat(p, &st))
        return INVALID_FILE_ATTRIBUTES;
    return S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : 0x80;
}

DWORD WINAPI GetShortPathNameA(LPCSTR path, LPSTR out, DWORD size)
{
    size_t n = strlen(path);
    if (n + 1 > size)
        return (DWORD)n + 1;
    memcpy(out, path, n + 1);
    return (DWORD)n;
}

static BOOL find_next(FIND *f, WIN32_FIND_DATAA *fd)
{
    struct dirent *e;
    while ((e = readdir(f->d))) {
        if (fnmatch(f->pat, e->d_name, FNM_CASEFOLD))
            continue;
        char full[2048];
        struct stat st;
        snprintf(full, sizeof full, "%s/%s", f->dir, e->d_name);
        if (stat(full, &st))
            continue;
        memset(fd, 0, sizeof *fd);
        fd->dwFileAttributes = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : 0x80;
        fd->nFileSizeLow = (DWORD)st.st_size;
        snprintf(fd->cFileName, sizeof fd->cFileName, "%s", e->d_name);
        return TRUE;
    }
    return FALSE;
}

HANDLE WINAPI FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATAA *fd)
{
    char win[1024];
    snprintf(win, sizeof win, "%s", pattern);
    char *slash = strrchr(win, '\\');
    if (!slash)
        return INVALID_HANDLE_VALUE;
    *slash = 0;
    FIND *f = calloc(1, sizeof *f);
    f->kind = H_FIND;
    unix_path(win, f->dir, sizeof f->dir);
    snprintf(f->pat, sizeof f->pat, "%s", slash + 1);
    if (!(f->d = opendir(f->dir)) || !find_next(f, fd)) {
        if (f->d)
            closedir(f->d);
        free(f);
        return INVALID_HANDLE_VALUE;
    }
    return f;
}

BOOL WINAPI FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd)
{
    FIND *f = h;
    return f && f->kind == H_FIND && find_next(f, fd);
}

BOOL WINAPI FindClose(HANDLE h)
{
    FIND *f = h;
    if (!f || f->kind != H_FIND)
        return FALSE;
    closedir(f->d);
    free(f);
    return TRUE;
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
        *--e = 0;
    return s;
}

DWORD WINAPI GetPrivateProfileStringA(LPCSTR sect, LPCSTR key, LPCSTR def, LPSTR out, DWORD size,
                                      LPCSTR file)
{
    char path[1024], line[1024];
    const char *val = def ? def : "";
    char found[1024];
    int in = 0;
    unix_path(file, path, sizeof path);
    FILE *f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            char *s = trim(line);
            if (*s == '[') {
                char *e = strchr(s, ']');
                if (e)
                    *e = 0;
                in = !strcasecmp(trim(s + 1), sect);
            } else if (in && *s && *s != ';') {
                char *eq = strchr(s, '=');
                if (!eq)
                    continue;
                *eq = 0;
                if (!strcasecmp(trim(s), key)) {
                    snprintf(found, sizeof found, "%s", trim(eq + 1));
                    val = found;
                    break;
                }
            }
        }
        fclose(f);
    }
    if (!size)
        return 0;
    snprintf(out, size, "%s", val);
    return (DWORD)strlen(out);
}

HFILE WINAPI OpenFile(LPCSTR path, OFSTRUCT *ofs, UINT style)
{
    char p[1024];
    unix_path(path, p, sizeof p);
    int flags = (style & OF_CREATE) ? O_RDWR | O_CREAT | O_TRUNC
              : (style & OF_READWRITE) ? O_RDWR : O_RDONLY;
    int fd = open(p, flags, 0644);
    if (ofs) {
        memset(ofs, 0, sizeof *ofs);
        ofs->cBytes = sizeof *ofs;
        snprintf(ofs->szPathName, sizeof ofs->szPathName, "%s", path);
        if (fd < 0)
            ofs->nErrCode = 2;
    }
    return fd < 0 ? HFILE_ERROR : fd;
}

UINT WINAPI _lread(HFILE h, LPVOID buf, UINT n)
{
    ssize_t r = read(h, buf, n);
    return r < 0 ? (UINT)HFILE_ERROR : (UINT)r;
}

UINT WINAPI _lwrite(HFILE h, LPCSTR buf, UINT n)
{
    ssize_t r = write(h, buf, n);
    return r < 0 ? (UINT)HFILE_ERROR : (UINT)r;
}

LONG WINAPI _llseek(HFILE h, LONG off, int origin)
{
    return (LONG)lseek(h, off, origin);
}

HFILE WINAPI _lclose(HFILE h)
{
    return h >= 0 && close(h) == 0 ? 0 : HFILE_ERROR;
}

DWORD WINAPI GetFileSize(HANDLE h, LPDWORD high)
{
    struct stat st;
    if (high)
        *high = 0;
    if (fstat((int)(intptr_t)h, &st))
        return (DWORD)-1;
    return (DWORD)st.st_size;
}

/* A mapping is the whole file read once; named ones are shared within the
   process, as OpenFileMappingA expects. They are never released: a render
   is one process. */
#define MAX_MAPS 64
static MAPPING *maps[MAX_MAPS];

HANDLE WINAPI CreateFileMappingA(HANDLE file, LPVOID sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    (void)sa;
    (void)prot;
    (void)hi;
    (void)lo;
    int fd = (int)(intptr_t)file;
    struct stat st;
    if (fstat(fd, &st))
        return NULL;
    MAPPING *m = calloc(1, sizeof *m);
    m->kind = H_MAPPING;
    m->size = (DWORD)st.st_size;
    m->data = malloc(m->size ? m->size : 1);
    if (pread(fd, m->data, m->size, 0) != (ssize_t)m->size) {
        free(m->data);
        free(m);
        return NULL;
    }
    if (name)
        snprintf(m->name, sizeof m->name, "%s", name);
    for (int i = 0; i < MAX_MAPS; i++)
        if (!maps[i]) {
            maps[i] = m;
            break;
        }
    return m;
}

HANDLE WINAPI OpenFileMappingA(DWORD access, BOOL inherit, LPCSTR name)
{
    (void)access;
    (void)inherit;
    for (int i = 0; name && i < MAX_MAPS; i++)
        if (maps[i] && maps[i]->name[0] && !strcmp(maps[i]->name, name))
            return maps[i];
    return NULL;
}

LPVOID WINAPI MapViewOfFile(HANDLE h, DWORD access, DWORD hi, DWORD lo, DWORD_PTR n)
{
    (void)access;
    (void)hi;
    (void)n;
    MAPPING *m = h;
    return m && m->kind == H_MAPPING && lo <= m->size ? m->data + lo : NULL;
}

BOOL WINAPI UnmapViewOfFile(LPCVOID p) { (void)p; return TRUE; }
BOOL WINAPI CloseHandle(HANDLE h) { (void)h; return TRUE; }

/* ----------------------------------------------------------------- memory */

/* A header in front of each block, so GlobalFree can tell a Global block
   from a resource pointer (LoadResource returns those, and the engine
   treats both as HGLOBALs). */
#define GMAGIC 0x47424c4bu
typedef struct { DWORD magic, size; DWORD pad[2]; } GHDR;    /* 16 bytes: keeps alignment */

static GHDR *ghdr(HGLOBAL h)
{
    GHDR *g = h ? (GHDR *)h - 1 : NULL;
    return g && g->magic == GMAGIC ? g : NULL;
}

HGLOBAL WINAPI GlobalAlloc(UINT flags, DWORD_PTR bytes)
{
    GHDR *g = (flags & GMEM_ZEROINIT) ? calloc(1, sizeof *g + bytes) : malloc(sizeof *g + bytes);
    if (!g)
        return NULL;
    g->magic = GMAGIC;
    g->size = (DWORD)bytes;
    return g + 1;
}

HGLOBAL WINAPI GlobalReAlloc(HGLOBAL h, DWORD_PTR bytes, UINT flags)
{
    GHDR *g = ghdr(h);
    if (!g)
        return NULL;
    DWORD old = g->size;
    GHDR *n = realloc(g, sizeof *n + bytes);
    if (!n)
        return NULL;
    if ((flags & GMEM_ZEROINIT) && bytes > old)
        memset((BYTE *)(n + 1) + old, 0, bytes - old);
    n->size = (DWORD)bytes;
    return n + 1;
}

HGLOBAL WINAPI GlobalFree(HGLOBAL h)
{
    GHDR *g = ghdr(h);
    if (g) {
        g->magic = 0;
        free(g);
    }
    return NULL;
}

LPVOID  WINAPI GlobalLock(HGLOBAL h) { return h; }
BOOL    WINAPI GlobalUnlock(HGLOBAL h) { (void)h; return TRUE; }
HGLOBAL WINAPI GlobalHandle(LPCVOID p) { return (HGLOBAL)p; }

/* ---------------------------------------------------------------- strings */

static int cp1252_upper(int c)
{
    if (c >= 'a' && c <= 'z')
        return c - 32;
    if (c >= 0xe0 && c <= 0xfe && c != 0xf7)
        return c - 32;
    switch (c) {
    case 0x9a: return 0x8a;
    case 0x9c: return 0x8c;
    case 0x9e: return 0x8e;
    case 0xff: return 0x9f;
    }
    return c;
}

static int cp1252_lower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    if (c >= 0xc0 && c <= 0xde && c != 0xd7)
        return c + 32;
    switch (c) {
    case 0x8a: return 0x9a;
    case 0x8c: return 0x9c;
    case 0x8e: return 0x9e;
    case 0x9f: return 0xff;
    }
    return c;
}

LPSTR WINAPI CharUpperA(LPSTR s)
{
    if (IS_INTRESOURCE(s))
        return (LPSTR)(ULONG_PTR)cp1252_upper((BYTE)(ULONG_PTR)s);
    for (BYTE *p = (BYTE *)s; *p; p++)
        *p = (BYTE)cp1252_upper(*p);
    return s;
}

LPSTR WINAPI CharLowerA(LPSTR s)
{
    if (IS_INTRESOURCE(s))
        return (LPSTR)(ULONG_PTR)cp1252_lower((BYTE)(ULONG_PTR)s);
    for (BYTE *p = (BYTE *)s; *p; p++)
        *p = (BYTE)cp1252_lower(*p);
    return s;
}

int   WINAPI lstrlenA(LPCSTR s) { return s ? (int)strlen(s) : 0; }
LPSTR WINAPI lstrcpyA(LPSTR d, LPCSTR s) { return strcpy(d, s); }
LPSTR WINAPI lstrcatA(LPSTR d, LPCSTR s) { return strcat(d, s); }
int   WINAPI lstrcmpiA(LPCSTR a, LPCSTR b) { return strcasecmp(a, b); }

LPSTR WINAPI lstrcpynA(LPSTR d, LPCSTR s, int n)
{
    if (n <= 0)
        return d;
    int i = 0;
    for (; i < n - 1 && s[i]; i++)
        d[i] = s[i];
    d[i] = 0;
    return d;
}

int __cdecl wsprintfA(LPSTR out, LPCSTR fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsprintf(out, fmt, ap);
    va_end(ap);
    return n;
}

char *_itoa(int v, char *out, int radix)
{
    (void)radix;                                    /* the engine only asks for 10 */
    sprintf(out, "%d", v);
    return out;
}

int WINAPI WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wn, LPSTR out, int n, LPCSTR def,
                               LPBOOL used)
{
    (void)cp;
    (void)flags;
    (void)def;
    if (used)
        *used = FALSE;
    int i = 0;
    for (; (wn < 0 || i < wn) && i < n; i++) {
        WCHAR c = w[i];
        out[i] = c < 256 ? (char)c : '?';
        if (!c)
            return i + 1;
    }
    if (n > 0 && wn < 0)
        out[n - 1] = 0;
    return i;
}

/* ------------------------------------------- threads and timing (inert) */

HANDLE WINAPI CreateThread(LPVOID sa, DWORD stack, LPTHREAD_START_ROUTINE fn, LPVOID arg, DWORD flags,
                           LPDWORD tid)
{
    (void)sa;
    (void)stack;
    (void)fn;
    (void)arg;
    (void)flags;
    if (tid)
        *tid = 2;
    return &dummy_handle;
}

uintptr_t _beginthread(void (*fn)(void *), unsigned stack, void *arg)
{
    (void)fn;
    (void)stack;
    (void)arg;
    return (uintptr_t)-1;
}

void _endthread(void) {}
BOOL  WINAPI TerminateThread(HANDLE h, DWORD c) { (void)h; (void)c; return TRUE; }
DWORD WINAPI SuspendThread(HANDLE h) { (void)h; return 0; }
DWORD WINAPI ResumeThread(HANDLE h) { (void)h; return 0; }
BOOL  WINAPI SetThreadPriority(HANDLE h, int p) { (void)h; (void)p; return TRUE; }
DWORD WINAPI WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; return 0; }
HANDLE WINAPI CreateSemaphoreA(LPVOID sa, LONG i, LONG m, LPCSTR n) { (void)sa; (void)i; (void)m; (void)n; return &dummy_handle; }
HANDLE WINAPI OpenSemaphoreA(DWORD a, BOOL i, LPCSTR n) { (void)a; (void)i; (void)n; return NULL; }
BOOL  WINAPI ReleaseSemaphore(HANDLE h, LONG n, LPLONG p) { (void)h; (void)n; if (p) *p = 0; return TRUE; }
DWORD WINAPI GetCurrentThreadId(void) { return 1; }
DWORD WINAPI GetCurrentProcessId(void) { return (DWORD)getpid(); }
void  WINAPI Sleep(DWORD ms) { usleep(ms * 1000u); }

DWORD WINAPI timeGetTime(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (DWORD)(t.tv_sec * 1000u + t.tv_nsec / 1000000);
}

MMRESULT WINAPI timeGetDevCaps(TIMECAPS *tc, UINT size) { (void)size; tc->wPeriodMin = 1; tc->wPeriodMax = 1000; return 0; }
MMRESULT WINAPI timeBeginPeriod(UINT p) { (void)p; return 0; }
MMRESULT WINAPI timeEndPeriod(UINT p) { (void)p; return 0; }
UINT WINAPI timeSetEvent(UINT d, UINT r, LPTIMECALLBACK fn, DWORD_PTR u, UINT f) { (void)d; (void)r; (void)fn; (void)u; (void)f; return 0; }
MMRESULT WINAPI timeKillEvent(UINT id) { (void)id; return 0; }

/* -------------------------------------------------- waveOut, mmio (none) */

UINT WINAPI waveOutGetNumDevs(void) { return 0; }
MMRESULT WINAPI waveOutGetDevCapsA(UINT_PTR id, WAVEOUTCAPSA *c, UINT s) { (void)id; (void)c; (void)s; return MMSYSERR_BADDEVICEID; }
MMRESULT WINAPI waveOutOpen(HWAVEOUT *h, UINT id, const WAVEFORMATEX *f, DWORD_PTR cb, DWORD_PTR i, DWORD fl)
{ (void)id; (void)f; (void)cb; (void)i; (void)fl; if (h) *h = NULL; return MMSYSERR_NODRIVER; }
MMRESULT WINAPI waveOutClose(HWAVEOUT h) { (void)h; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutPrepareHeader(HWAVEOUT h, WAVEHDR *w, UINT s) { (void)h; (void)w; (void)s; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutUnprepareHeader(HWAVEOUT h, WAVEHDR *w, UINT s) { (void)h; (void)w; (void)s; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutWrite(HWAVEOUT h, WAVEHDR *w, UINT s) { (void)h; (void)w; (void)s; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutPause(HWAVEOUT h) { (void)h; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutRestart(HWAVEOUT h) { (void)h; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutReset(HWAVEOUT h) { (void)h; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutGetVolume(HWAVEOUT h, LPDWORD v) { (void)h; if (v) *v = 0xffffffffu; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutSetVolume(HWAVEOUT h, DWORD v) { (void)h; (void)v; return MMSYSERR_INVALHANDLE; }
MMRESULT WINAPI waveOutGetID(HWAVEOUT h, UINT *id) { (void)h; if (id) *id = 0; return MMSYSERR_INVALHANDLE; }

HMMIO WINAPI mmioOpenA(LPSTR p, LPVOID i, DWORD f) { (void)p; (void)i; (void)f; return NULL; }
MMRESULT WINAPI mmioClose(HMMIO h, UINT f) { (void)h; (void)f; return 0; }
LONG WINAPI mmioWrite(HMMIO h, const char *b, LONG n) { (void)h; (void)b; (void)n; return -1; }
MMRESULT WINAPI mmioCreateChunk(HMMIO h, MMCKINFO *c, UINT f) { (void)h; (void)c; (void)f; return 1; }
MMRESULT WINAPI mmioAscend(HMMIO h, MMCKINFO *c, UINT f) { (void)h; (void)c; (void)f; return 1; }

/* ------------------------------------------------- messages, UI (inert) */

UINT WINAPI RegisterWindowMessageA(LPCSTR s) { (void)s; return 0xC100; }
BOOL WINAPI PostMessageA(HWND w, UINT m, WPARAM wp, LPARAM lp) { (void)w; (void)m; (void)wp; (void)lp; return TRUE; }
BOOL WINAPI PostThreadMessageA(DWORD t, UINT m, WPARAM wp, LPARAM lp) { (void)t; (void)m; (void)wp; (void)lp; return TRUE; }
BOOL WINAPI GetMessageA(MSG *m, HWND w, UINT lo, UINT hi) { (void)w; (void)lo; (void)hi; memset(m, 0, sizeof *m); return FALSE; }

/* "A message arrived": the only loops that wait on one are in Say's
   playback path, which this build does not take; answering lets one end. */
BOOL WINAPI PeekMessageA(MSG *m, HWND w, UINT lo, UINT hi, UINT rm)
{
    (void)hi;
    (void)rm;
    memset(m, 0, sizeof *m);
    m->hwnd = w;
    m->message = lo;
    return TRUE;
}

int WINAPI MessageBoxA(HWND w, LPCSTR text, LPCSTR cap, UINT type)
{
    (void)w;
    (void)type;
    fprintf(stderr, "provoice: %s: %s\n", cap ? cap : "", text ? text : "");
    return IDOK;
}

HWND WINAPI GetActiveWindow(void) { return NULL; }
HWND WINAPI GetFocus(void) { return NULL; }
HWND WINAPI GetParent(HWND w) { (void)w; return NULL; }
HWND WINAPI GetDlgItem(HWND w, int id) { (void)w; (void)id; return NULL; }
LRESULT WINAPI SendDlgItemMessageA(HWND w, int id, UINT m, WPARAM wp, LPARAM lp) { (void)w; (void)id; (void)m; (void)wp; (void)lp; return 0; }
BOOL WINAPI CheckDlgButton(HWND w, int id, UINT c) { (void)w; (void)id; (void)c; return FALSE; }
BOOL WINAPI EnableWindow(HWND w, BOOL e) { (void)w; (void)e; return FALSE; }
BOOL WINAPI EndDialog(HWND w, INT_PTR r) { (void)w; (void)r; return FALSE; }
INT_PTR WINAPI DialogBoxParamA(HINSTANCE i, LPCSTR t, HWND p, DLGPROC fn, LPARAM lp) { (void)i; (void)t; (void)p; (void)fn; (void)lp; return -1; }
BOOL WINAPI GetWindowRect(HWND w, RECT *r) { (void)w; memset(r, 0, sizeof *r); return FALSE; }
BOOL WINAPI GetClientRect(HWND w, RECT *r) { (void)w; memset(r, 0, sizeof *r); return FALSE; }
BOOL WINAPI ClientToScreen(HWND w, POINT *p) { (void)w; (void)p; return FALSE; }
BOOL WINAPI MoveWindow(HWND w, int x, int y, int cx, int cy, BOOL r) { (void)w; (void)x; (void)y; (void)cx; (void)cy; (void)r; return FALSE; }
int  WINAPI SetScrollPos(HWND w, int b, int p, BOOL r) { (void)w; (void)b; (void)p; (void)r; return 0; }
int  WINAPI GetScrollPos(HWND w, int b) { (void)w; (void)b; return 0; }
BOOL WINAPI SetScrollRange(HWND w, int b, int lo, int hi, BOOL r) { (void)w; (void)b; (void)lo; (void)hi; (void)r; return FALSE; }
