#ifndef APH_INJECT_H
#define APH_INJECT_H

#include <windows.h>

/*
 * Inject dllPath into the target process via CreateRemoteThread(LoadLibraryW),
 * then wait (up to timeoutMs) for the injected DLL to signal that its hooks are
 * installed. A named "hooks ready" event keyed by `pid` is created here before
 * injection; the DLL opens and sets it once MinHook is enabled.
 *
 * Returns 0 on success, or a negative error code:
 *   -1 bad argument / cannot resolve LoadLibraryW
 *   -2 remote allocation or write failed
 *   -3 remote LoadLibraryW returned NULL (DLL failed to load)
 *   -4 timed out waiting for hooks to become ready
 */
int aph_inject(HANDLE hProcess, DWORD pid, LPCWSTR dllPath, DWORD timeoutMs);

/*
 * Bitness check. Returns 1 if the process runs under WOW64 (i.e. 32-bit on a
 * 64-bit OS), 0 if it is native, -1 on error.
 */
int aph_is_wow64(HANDLE hProcess);

#endif /* APH_INJECT_H */
