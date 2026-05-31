#ifndef APH_HOOKS_H
#define APH_HOOKS_H

#include <windows.h>

/*
 * Parse APH_REDIRECTS, install the file/process hooks, and enable them.
 * `self` is the injected DLL's own module handle (used to re-inject into
 * child processes). Returns 0 on success, negative on failure.
 */
int aph_hooks_install(HMODULE self);

#endif /* APH_HOOKS_H */
