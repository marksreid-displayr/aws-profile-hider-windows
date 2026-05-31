#include "inject.h"

#include <stdio.h>

static void ready_event_name(WCHAR *buf, size_t cch, DWORD pid) {
    swprintf(buf, cch, L"Local\\aph_hooks_ready_%lu", (unsigned long)pid);
}

int aph_inject(HANDLE hProcess, DWORD pid, LPCWSTR dllPath, DWORD timeoutMs) {
    if (!hProcess || !dllPath) return -1;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return -1;
    FARPROC loadLib = GetProcAddress(k32, "LoadLibraryW");
    if (!loadLib) return -1;

    /* Create the readiness event before injecting so the DLL can open it. */
    WCHAR evName[64];
    ready_event_name(evName, 64, pid);
    HANDLE hReady = CreateEventW(NULL, TRUE /*manual reset*/, FALSE, evName);

    SIZE_T bytes = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    void *remote = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE,
                                  PAGE_READWRITE);
    if (!remote) { if (hReady) CloseHandle(hReady); return -2; }

    int rc = 0;
    HANDLE hThread = NULL;
    if (!WriteProcessMemory(hProcess, remote, dllPath, bytes, NULL)) {
        rc = -2;
        goto cleanup;
    }

    hThread = CreateRemoteThread(hProcess, NULL, 0,
                                 (LPTHREAD_START_ROUTINE)(void *)loadLib,
                                 remote, 0, NULL);
    if (!hThread) { rc = -2; goto cleanup; }

    WaitForSingleObject(hThread, timeoutMs);
    DWORD threadExit = 0;
    GetExitCodeThread(hThread, &threadExit);
    /* LoadLibraryW's return (HMODULE) is truncated to 32 bits in the thread
     * exit code; zero means the library failed to load. */
    if (threadExit == 0) { rc = -3; goto cleanup; }

    if (hReady) {
        DWORD w = WaitForSingleObject(hReady, timeoutMs);
        if (w != WAIT_OBJECT_0) { rc = -4; goto cleanup; }
    }

cleanup:
    if (hThread) CloseHandle(hThread);
    if (remote) VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    if (hReady) CloseHandle(hReady);
    return rc;
}

int aph_is_wow64(HANDLE hProcess) {
    USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(hProcess, &processMachine, &nativeMachine)) return -1;
    /* processMachine == UNKNOWN means the process is NOT running under WOW64. */
    return (processMachine != IMAGE_FILE_MACHINE_UNKNOWN) ? 1 : 0;
}
