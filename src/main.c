/*
 * aws-profile-hider (Windows launcher)
 *
 * Redacts ~/.aws/config (and ~/.aws/credentials) down to the profile named by
 * AWS_PROFILE plus its dependency closure, writes the redacted copies to temp
 * files, then launches the requested command with an injected DLL that
 * transparently redirects opens of the real config paths to the redacted
 * copies -- for the child and every descendant process.
 *
 * If injection is required but fails, the launcher errors out and refuses to
 * run the command (no silent fallback).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "config_redact.h"
#include "pathutil.h"
#include "inject.h"

#define MAX_TARGETS 4

typedef struct {
    WCHAR canonReal[APH_PATHMAX]; /* canonicalized real path (match key) */
    WCHAR tempPath[APH_PATHMAX];  /* redacted temp file */
} Target;

static int env_is_one(const wchar_t *name) {
    const wchar_t *v = _wgetenv(name);
    return v && wcscmp(v, L"1") == 0;
}

static char *wide_to_acp(const wchar_t *w) {
    if (!w) return NULL;
    int n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc((size_t)n);
    if (!s) { perror("malloc"); exit(1); }
    WideCharToMultiByte(CP_ACP, 0, w, -1, s, n, NULL, NULL);
    return s;
}

/* Resolve a config path: honor an override env var, else <home>\.aws\<leaf>. */
static void resolve_path(const wchar_t *overrideEnv, const wchar_t *home,
                         const wchar_t *leaf, wchar_t *out, size_t cch) {
    const wchar_t *ov = overrideEnv ? _wgetenv(overrideEnv) : NULL;
    if (ov && *ov) {
        wcsncpy_s(out, cch, ov, _TRUNCATE);
    } else if (home && *home) {
        swprintf(out, cch, L"%s\\.aws\\%s", home, leaf);
    } else {
        out[0] = L'\0';
    }
}

/*
 * Redact one AWS file. On success (file existed and parsed) writes a temp file
 * and fills `t`; returns 1. Returns 0 if the file does not exist (nothing to
 * hide for it). Exits on hard errors.
 *
 * In dry_run mode, prints the redacted content to stdout instead of writing a
 * temp file and returns 0 (parity with the Linux DRY_RUN behavior).
 */
static int redact_file(const wchar_t *realPathW, const char *profileAcp,
                       int isCredentials, int dryRun, Target *t) {
    char *pathAcp = wide_to_acp(realPathW);
    AphConfig cfg;
    int rc = aph_parse_file(&cfg, pathAcp, isCredentials);
    free(pathAcp);
    if (rc == -1) return 0;             /* missing: nothing to redact */
    if (rc == -2) {
        fwprintf(stderr, L"aws-profile-hider: cannot read %s\n", realPathW);
        exit(1);
    }

    aph_mark_profile(&cfg, profileAcp, isCredentials);

    if (dryRun) {
        aph_write(&cfg, stdout);
        aph_free(&cfg);
        return 0;
    }

    WCHAR tmpDir[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmpDir) == 0) {
        fwprintf(stderr, L"aws-profile-hider: GetTempPath failed\n");
        exit(1);
    }
    if (GetTempFileNameW(tmpDir, L"aph", 0, t->tempPath) == 0) {
        fwprintf(stderr, L"aws-profile-hider: GetTempFileName failed\n");
        exit(1);
    }

    FILE *tf = _wfopen(t->tempPath, L"wb");
    if (!tf) {
        fwprintf(stderr, L"aws-profile-hider: cannot write temp file %s\n", t->tempPath);
        exit(1);
    }
    aph_write(&cfg, tf);
    fclose(tf);
    aph_free(&cfg);

    aph_canon_path(realPathW, t->canonReal, APH_PATHMAX);
    return 1;
}

/* Quote one argument per the CommandLineToArgvW rules. */
static void append_quoted(wchar_t **buf, size_t *len, size_t *cap, const wchar_t *arg) {
    int needQuote = (arg[0] == L'\0');
    for (const wchar_t *p = arg; *p && !needQuote; p++)
        if (*p == L' ' || *p == L'\t' || *p == L'"') needQuote = 1;

    /* Worst case: every char doubles (backslashes) plus quotes plus space. */
    size_t maxAdd = wcslen(arg) * 2 + 4;
    if (*len + maxAdd >= *cap) {
        *cap = (*cap + maxAdd) * 2;
        *buf = (wchar_t *)realloc(*buf, *cap * sizeof(wchar_t));
        if (!*buf) { perror("realloc"); exit(1); }
    }

    wchar_t *out = *buf + *len;
    if (*len) *out++ = L' ';

    if (!needQuote) {
        wcscpy(out, arg);
        *len += (size_t)(out - (*buf + *len)) + wcslen(out);
        return;
    }

    *out++ = L'"';
    for (const wchar_t *p = arg;; p++) {
        unsigned slashes = 0;
        while (*p == L'\\') { slashes++; p++; }
        if (*p == L'\0') {
            for (unsigned k = 0; k < slashes * 2; k++) *out++ = L'\\';
            break;
        } else if (*p == L'"') {
            for (unsigned k = 0; k < slashes * 2 + 1; k++) *out++ = L'\\';
            *out++ = L'"';
        } else {
            for (unsigned k = 0; k < slashes; k++) *out++ = L'\\';
            *out++ = *p;
        }
    }
    *out++ = L'"';
    *out = L'\0';
    *len = (size_t)(out - *buf);
}

static wchar_t *build_cmdline(int argc, wchar_t **argv, int start) {
    size_t cap = 256, len = 0;
    wchar_t *buf = (wchar_t *)malloc(cap * sizeof(wchar_t));
    if (!buf) { perror("malloc"); exit(1); }
    buf[0] = L'\0';
    for (int i = start; i < argc; i++) append_quoted(&buf, &len, &cap, argv[i]);
    return buf;
}

static void exe_dir(wchar_t *out, size_t cch) {
    GetModuleFileNameW(NULL, out, (DWORD)cch);
    wchar_t *slash = wcsrchr(out, L'\\');
    if (slash) slash[1] = L'\0';
}

int wmain(int argc, wchar_t **argv) {
    int dryRun = env_is_one(L"DRY_RUN");
    int configOnly = env_is_one(L"APH_CONFIG_ONLY");
    int permissiveChildren = env_is_one(L"APH_PERMISSIVE_CHILDREN");

    const wchar_t *profileW = _wgetenv(L"AWS_PROFILE");
    char *profileAcp = profileW ? wide_to_acp(profileW) : NULL;

    const wchar_t *home = _wgetenv(L"USERPROFILE");

    WCHAR configPath[APH_PATHMAX], credPath[APH_PATHMAX];
    resolve_path(L"AWS_CONFIG_FILE", home, L"config", configPath, APH_PATHMAX);
    resolve_path(L"AWS_SHARED_CREDENTIALS_FILE", home, L"credentials", credPath, APH_PATHMAX);

    Target targets[MAX_TARGETS];
    int targetCount = 0;

    if (configPath[0]) {
        Target t;
        if (redact_file(configPath, profileAcp, 0, dryRun, &t))
            targets[targetCount++] = t;
    }
    if (!dryRun && !configOnly && credPath[0]) {
        Target t;
        if (redact_file(credPath, profileAcp, 1, dryRun, &t))
            targets[targetCount++] = t;
    }

    free(profileAcp);

    if (dryRun) return 0; /* redacted config already printed to stdout */

    /* Build the APH_REDIRECTS table the DLL reads: real|temp;real|temp ... */
    if (targetCount > 0) {
        size_t cap = 64;
        for (int i = 0; i < targetCount; i++)
            cap += wcslen(targets[i].canonReal) + wcslen(targets[i].tempPath) + 2;
        wchar_t *table = (wchar_t *)malloc(cap * sizeof(wchar_t));
        if (!table) { perror("malloc"); return 1; }
        table[0] = L'\0';
        for (int i = 0; i < targetCount; i++) {
            if (i) wcscat(table, L";");
            wcscat(table, targets[i].canonReal);
            wcscat(table, L"|");
            wcscat(table, targets[i].tempPath);
        }
        _wputenv_s(L"APH_REDIRECTS", table);
        free(table);
    }

    /* Determine the command to run (default: cmd.exe). */
    wchar_t *cmdline;
    if (argc > 1) {
        cmdline = build_cmdline(argc, argv, 1);
    } else {
        const wchar_t *comspec = _wgetenv(L"ComSpec");
        if (!comspec || !*comspec) comspec = L"C:\\Windows\\System32\\cmd.exe";
        cmdline = _wcsdup(comspec);
    }

    STARTUPINFOW si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_SUSPENDED,
                        NULL, NULL, &si, &pi)) {
        fwprintf(stderr, L"aws-profile-hider: CreateProcess failed (%lu)\n", GetLastError());
        return 1;
    }

    int injectFailed = 0;
    if (targetCount > 0) {
        int wow = aph_is_wow64(pi.hProcess);
        if (wow != 0) {
            fwprintf(stderr,
                L"aws-profile-hider: target is %s; this build injects only x64. "
                L"Cannot hide profiles. Aborting.\n",
                wow == 1 ? L"32-bit" : L"of unknown bitness");
            injectFailed = 1;
        } else {
            wchar_t dir[APH_PATHMAX], dll[APH_PATHMAX];
            exe_dir(dir, APH_PATHMAX);
            swprintf(dll, APH_PATHMAX, L"%saph-hook64.dll", dir);
            int rc = aph_inject(pi.hProcess, pi.dwProcessId, dll, 15000);
            if (rc != 0) {
                fwprintf(stderr,
                    L"aws-profile-hider: DLL injection failed (code %d). "
                    L"Cannot hide profiles. Aborting.\n", rc);
                injectFailed = 1;
            }
        }
    }

    if (injectFailed) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        for (int i = 0; i < targetCount; i++) DeleteFileW(targets[i].tempPath);
        return 1;
    }

    /* The child propagates injection to its own children via the DLL's
     * CreateProcess hook; APH_PERMISSIVE_CHILDREN relaxes that to best-effort. */
    if (permissiveChildren) _wputenv_s(L"APH_PERMISSIVE_CHILDREN", L"1");

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    for (int i = 0; i < targetCount; i++) DeleteFileW(targets[i].tempPath);

    return (int)code;
}
