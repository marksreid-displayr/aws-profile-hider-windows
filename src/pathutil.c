#include "pathutil.h"

#include <wchar.h>

BOOL aph_canon_path(LPCWSTR in, LPWSTR out, DWORD out_cch) {
    if (!in || !*in || out_cch == 0) return FALSE;

    WCHAR full[APH_PATHMAX];
    DWORD n = GetFullPathNameW(in, APH_PATHMAX, full, NULL);
    LPWSTR src;
    if (n == 0 || n >= APH_PATHMAX) {
        /* Fall back to the raw input if expansion fails or overflows. */
        src = (LPWSTR)in;
    } else {
        src = full;
    }

    if (wcsncmp(src, L"\\\\?\\", 4) == 0) src += 4;

    wcsncpy_s(out, out_cch, src, _TRUNCATE);
    CharLowerBuffW(out, (DWORD)wcslen(out));
    return TRUE;
}
