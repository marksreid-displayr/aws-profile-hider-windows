/*
 * Injected hook DLL entry point.
 *
 * MinHook's MH_EnableHook suspends every other thread, which can deadlock under
 * the loader lock held during DLL_PROCESS_ATTACH. So hook installation is done
 * on a dedicated thread. Once hooks are live, the "hooks ready" event keyed by
 * this process's PID is set, which the injecting parent waits on before it
 * resumes the child's main thread.
 */
#include <windows.h>
#include <stdio.h>

#include "hooks.h"

static HMODULE g_self;

static void signal_ready(void) {
    WCHAR evName[64];
    swprintf(evName, 64, L"Local\\aph_hooks_ready_%lu", GetCurrentProcessId());
    HANDLE hEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, evName);
    if (hEv) {
        SetEvent(hEv);
        CloseHandle(hEv);
    }
}

static DWORD WINAPI init_thread(LPVOID param) {
    (void)param;
    if (aph_hooks_install(g_self) == 0) {
        signal_ready();
    }
    /* On failure: leave the readiness event unset so the injector times out and
     * enforces its no-leak policy rather than running with profiles exposed. */
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hinst;
        DisableThreadLibraryCalls(hinst);
        HANDLE h = CreateThread(NULL, 0, init_thread, NULL, 0, NULL);
        if (h) CloseHandle(h);
    }
    return TRUE;
}
