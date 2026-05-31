/*
 * Injected-DLL hooks.
 *
 * File redirection is done at the NT layer (ntdll!NtCreateFile / NtOpenFile)
 * rather than kernel32!CreateFileW. Every user-mode file open funnels through
 * these two routines, so this catches the CRT, Node, .NET, Python and AWS CLI
 * v2 *and* low-level callers (e.g. cmd.exe's `type`) that bypass kernel32.
 *
 * Process creation is hooked at the Win32 layer (CreateProcessW/A) to propagate
 * injection into the whole process tree.
 */
#include "hooks.h"
#include "MinHook.h"
#include "pathutil.h"
#include "inject.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <wchar.h>
#include <winternl.h>

#define MAX_REDIRECTS 4

typedef struct {
    WCHAR real[APH_PATHMAX];     /* canonicalized match key */
    WCHAR redirect[APH_PATHMAX]; /* redacted temp path */
} Redirect;

static Redirect g_redirects[MAX_REDIRECTS];
static int g_redirectCount = 0;
static WCHAR g_selfPath[APH_PATHMAX];
static int g_permissive = 0;
static int g_debug = 0;

static void dbg(const wchar_t *fmt, ...) {
    if (!g_debug) return;
    WCHAR path[APH_PATHMAX];
    DWORD n = GetEnvironmentVariableW(L"TEMP", path, APH_PATHMAX);
    if (n == 0 || n >= APH_PATHMAX) return;
    swprintf(path + wcslen(path), 32, L"\\aph_debug.log");
    FILE *f = _wfopen(path, L"a");
    if (!f) return;
    fwprintf(f, L"[pid %lu] ", GetCurrentProcessId());
    va_list ap; va_start(ap, fmt);
    vfwprintf(f, fmt, ap);
    va_end(ap);
    fwprintf(f, L"\n");
    fclose(f);
}

/* ---- original function pointers ---- */
typedef NTSTATUS (NTAPI *NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *NtOpenFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
    PIO_STATUS_BLOCK, ULONG, ULONG);
typedef BOOL (WINAPI *CreateProcessW_t)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
    LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *CreateProcessA_t)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
    LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

static NtCreateFile_t    o_NtCreateFile;
static NtOpenFile_t      o_NtOpenFile;
static CreateProcessW_t  o_CreateProcessW;
static CreateProcessA_t  o_CreateProcessA;

/* Return the redirect target for a Win32 path, or NULL if no match. */
static LPCWSTR match_redirect(LPCWSTR name) {
    if (!name || !*name || g_redirectCount == 0) return NULL;
    WCHAR canon[APH_PATHMAX];
    if (!aph_canon_path(name, canon, APH_PATHMAX)) return NULL;
    for (int i = 0; i < g_redirectCount; i++)
        if (wcscmp(canon, g_redirects[i].real) == 0) return g_redirects[i].redirect;
    return NULL;
}

/*
 * Inspect an OBJECT_ATTRIBUTES path and, if it targets a redirected file, return
 * the redirect target (a Win32 path). Only handles absolute opens (no
 * RootDirectory); relative opens pass through unchanged.
 */
/*
 * Resolve an OBJECT_ATTRIBUTES open path to a Win32 path and test it against the
 * redirect table. Handles both absolute opens (RootDirectory == NULL) and opens
 * relative to a directory handle (RootDirectory != NULL) -- the latter is how a
 * relative path like `type config` from inside the .aws folder arrives, and it
 * must be resolved or it bypasses redirection entirely.
 */
static LPCWSTR match_object_attributes(POBJECT_ATTRIBUTES oa) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return NULL;

    USHORT bytes = oa->ObjectName->Length;
    ULONG cch = bytes / sizeof(WCHAR);
    if (cch == 0 || cch >= APH_PATHMAX) return NULL;

    WCHAR name[APH_PATHMAX];
    memcpy(name, oa->ObjectName->Buffer, bytes);
    name[cch] = L'\0';

    WCHAR full[APH_PATHMAX];
    if (oa->RootDirectory) {
        /* Relative open: prepend the directory handle's path. */
        WCHAR dir[APH_PATHMAX];
        DWORD n = GetFinalPathNameByHandleW(oa->RootDirectory, dir, APH_PATHMAX, 0);
        if (n == 0 || n >= APH_PATHMAX) return NULL;
        LPWSTR d = dir;
        if (wcsncmp(d, L"\\\\?\\", 4) == 0) d += 4;
        swprintf(full, APH_PATHMAX, L"%s\\%s", d, name);
        return match_redirect(full);
    }

    LPWSTR p = name;
    if (wcsncmp(p, L"\\??\\", 4) == 0) p += 4;        /* NT device prefix */
    else if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;  /* Win32 long-path prefix */
    return match_redirect(p);
}

/* Build "\??\<win32path>" into out as a UNICODE_STRING. */
static void make_nt_path(UNICODE_STRING *us, WCHAR *out, size_t out_cch, LPCWSTR win32) {
    swprintf(out, out_cch, L"\\??\\%s", win32);
    us->Buffer = out;
    us->Length = (USHORT)(wcslen(out) * sizeof(WCHAR));
    us->MaximumLength = (USHORT)(us->Length + sizeof(WCHAR));
}

static NTSTATUS NTAPI h_NtCreateFile(PHANDLE h, ACCESS_MASK am, POBJECT_ATTRIBUTES oa,
        PIO_STATUS_BLOCK io, PLARGE_INTEGER as, ULONG fa, ULONG sa, ULONG cd,
        ULONG co, PVOID ea, ULONG eal) {
    LPCWSTR r = match_object_attributes(oa);
    if (r) {
        dbg(L"NtCreateFile redirect -> %s", r);
        WCHAR ntpath[APH_PATHMAX]; UNICODE_STRING us;
        make_nt_path(&us, ntpath, APH_PATHMAX, r);
        PUNICODE_STRING savedName = oa->ObjectName;
        HANDLE savedRoot = oa->RootDirectory;
        oa->ObjectName = &us;
        oa->RootDirectory = NULL; /* redirect path is absolute */
        NTSTATUS st = o_NtCreateFile(h, am, oa, io, as, fa, sa, cd, co, ea, eal);
        oa->ObjectName = savedName;
        oa->RootDirectory = savedRoot;
        return st;
    }
    return o_NtCreateFile(h, am, oa, io, as, fa, sa, cd, co, ea, eal);
}

static NTSTATUS NTAPI h_NtOpenFile(PHANDLE h, ACCESS_MASK am, POBJECT_ATTRIBUTES oa,
        PIO_STATUS_BLOCK io, ULONG sa, ULONG oo) {
    LPCWSTR r = match_object_attributes(oa);
    if (r) {
        dbg(L"NtOpenFile redirect -> %s", r);
        WCHAR ntpath[APH_PATHMAX]; UNICODE_STRING us;
        make_nt_path(&us, ntpath, APH_PATHMAX, r);
        PUNICODE_STRING savedName = oa->ObjectName;
        HANDLE savedRoot = oa->RootDirectory;
        oa->ObjectName = &us;
        oa->RootDirectory = NULL; /* redirect path is absolute */
        NTSTATUS st = o_NtOpenFile(h, am, oa, io, sa, oo);
        oa->ObjectName = savedName;
        oa->RootDirectory = savedRoot;
        return st;
    }
    return o_NtOpenFile(h, am, oa, io, sa, oo);
}

/* Inject this DLL into a freshly created (suspended) child, then resume it
 * unless the caller asked for it to stay suspended. Enforces the no-leak
 * policy: on injection failure the child is killed (unless permissive). */
static void handle_new_child(LPPROCESS_INFORMATION pi, BOOL callerWantedSuspended) {
    int ok = 0;
    if (aph_is_wow64(pi->hProcess) == 0)   /* same (native x64) bitness */
        ok = (aph_inject(pi->hProcess, pi->dwProcessId, g_selfPath, 15000) == 0);

    if (!ok && !g_permissive) {
        TerminateProcess(pi->hProcess, 1);
        return;
    }
    if (!callerWantedSuspended) ResumeThread(pi->hThread);
}

static BOOL WINAPI h_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir,
        LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL wantSusp = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok = o_CreateProcessW(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED,
                               env, dir, si, pi);
    if (ok) handle_new_child(pi, wantSusp);
    return ok;
}

static BOOL WINAPI h_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir,
        LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    BOOL wantSusp = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok = o_CreateProcessA(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED,
                               env, dir, si, pi);
    if (ok) handle_new_child(pi, wantSusp);
    return ok;
}

static void parse_redirects(void) {
    DWORD n = GetEnvironmentVariableW(L"APH_REDIRECTS", NULL, 0);
    if (n == 0) return;
    WCHAR *table = (WCHAR *)malloc(n * sizeof(WCHAR));
    if (!table) return;
    GetEnvironmentVariableW(L"APH_REDIRECTS", table, n);

    WCHAR *ctx = NULL;
    for (WCHAR *entry = wcstok_s(table, L";", &ctx);
         entry && g_redirectCount < MAX_REDIRECTS;
         entry = wcstok_s(NULL, L";", &ctx)) {
        WCHAR *bar = wcschr(entry, L'|');
        if (!bar) continue;
        *bar = L'\0';
        Redirect *rd = &g_redirects[g_redirectCount];
        aph_canon_path(entry, rd->real, APH_PATHMAX);
        wcsncpy_s(rd->redirect, APH_PATHMAX, bar + 1, _TRUNCATE);
        g_redirectCount++;
    }
    free(table);
}

int aph_hooks_install(HMODULE self) {
    GetModuleFileNameW(self, g_selfPath, APH_PATHMAX);
    g_permissive = (GetEnvironmentVariableW(L"APH_PERMISSIVE_CHILDREN", NULL, 0) > 0);
    g_debug = (GetEnvironmentVariableW(L"APH_DEBUG", NULL, 0) > 0);

    parse_redirects();
    dbg(L"install: redirectCount=%d", g_redirectCount);
    for (int i = 0; i < g_redirectCount; i++)
        dbg(L"  redirect[%d] real=%s -> %s", i, g_redirects[i].real, g_redirects[i].redirect);

    if (MH_Initialize() != MH_OK) { dbg(L"MH_Initialize failed"); return -1; }

    if (MH_CreateHookApi(L"ntdll", "NtCreateFile", h_NtCreateFile, (void **)&o_NtCreateFile) != MH_OK ||
        MH_CreateHookApi(L"ntdll", "NtOpenFile", h_NtOpenFile, (void **)&o_NtOpenFile) != MH_OK ||
        MH_CreateHookApi(L"kernel32", "CreateProcessW", h_CreateProcessW, (void **)&o_CreateProcessW) != MH_OK ||
        MH_CreateHookApi(L"kernel32", "CreateProcessA", h_CreateProcessA, (void **)&o_CreateProcessA) != MH_OK) {
        dbg(L"MH_CreateHookApi failed");
        return -2;
    }

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) { dbg(L"MH_EnableHook failed"); return -3; }
    dbg(L"hooks enabled");
    return 0;
}
