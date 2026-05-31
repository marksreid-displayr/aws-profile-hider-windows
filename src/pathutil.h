#ifndef APH_PATHUTIL_H
#define APH_PATHUTIL_H

#include <windows.h>

#define APH_PATHMAX 1024

/*
 * Canonicalize a path for comparison: expand to a full path, strip any
 * "\\?\" prefix, lower-case. Writes up to out_cch wide chars (NUL-terminated).
 * Returns TRUE on success.
 */
BOOL aph_canon_path(LPCWSTR in, LPWSTR out, DWORD out_cch);

#endif /* APH_PATHUTIL_H */
