# AWS Profile Hider — Windows (Design)

A Windows port of [`aws-profile-hider`](../aws-profile-hider). Hides every AWS
profile except the one in `AWS_PROFILE` from a launched command **and all its
descendants**, so an LLM/agent tool cannot authenticate as any profile you did
not explicitly authorize.

The Linux original uses a setuid-root binary + mount namespace + bind mount.
Windows has none of those primitives, so the per-process file view is achieved
by **DLL injection + Win32 file-API hooking** (MinHook). This is the closest
faithful analog: the child sees a redacted `~\.aws\config` at the *real path*,
transparently, with no host-wide change.

---

## 1. What the Linux original does (recap)

1. Parse `~/.aws/config` into sections (`default`, `profile X`, `sso-session Y`,
   `services Z`).
2. From `AWS_PROFILE`, recursively resolve dependencies via `source_profile`,
   `sso_session`, `services`; mark reachable sections `keep`.
3. Write a redacted config containing only kept sections.
4. `unshare(CLONE_NEWNS)` + `MS_PRIVATE` + **bind-mount** the redacted file over
   `~/.aws/config` — a per-process-tree view, invisible to the host.
5. Permanently drop setuid-root privileges; assert root is unrecoverable.
6. `execvp` the command.

`AWS_PROFILE` unset/empty ⇒ redacted config is empty.

## 2. Mapping each step to Windows

| Linux step | Windows equivalent |
|---|---|
| Parse config | **Identical** — port the C parser verbatim (`config_redact.c`). |
| Resolve deps, mark `keep` | **Identical** — same recursive marker. |
| Write redacted temp | Write to a hardened per-user temp dir (`%TEMP%`, restrictive ACL). |
| Mount-namespace + bind mount | **DLL injection + hook `NtCreateFile`/`NtOpenFile`**: redirect any open of the real config path to the redacted temp. Per-process, no host change. |
| Re-inject into child processes | Hook `CreateProcessW`/`CreateProcessA` so descendants are injected too (the namespace was inherited automatically on Linux; on Windows we must propagate). |
| Drop setuid root, assert | **N/A.** Windows has no setuid. The launcher already runs as the user; the redacted file lives in the user's own temp. No privilege surface to drop. This half of the original simply does not exist here — a simpler security story, noted in §7. |
| `execvp` | `CreateProcess` (suspended) → inject → resume → wait → return child exit code. |

## 3. Why DLL injection over the alternatives

Considered and rejected as the *primary* mechanism:

- **`AWS_CONFIG_FILE` env redirect** — robust and trivial, but a curious child
  can `unset AWS_CONFIG_FILE` and read the default `%USERPROFILE%\.aws\config`
  directly. The original specifically defends against hardcoded-path reads; env
  redirect does not. (Kept as a fallback note in §8.)
- **Filesystem filter driver / ProjFS / WinFsp** — kernel-level and fully
  transparent, but requires a signed driver and install friction far beyond the
  spirit of a small utility.

Injection + Win32 file hook catches the open *at the path level*, regardless of
how the child resolved the path, mirroring the bind-mount guarantee.

## 4. Hook surface — what we intercept and why

Hook the **NT layer** — `ntdll!NtCreateFile` and `ntdll!NtOpenFile`. Every
user-mode file open funnels through these two routines: the AWS CLI v2 (frozen
Python / MSVCRT), Node/libuv, .NET, Python `botocore`, *and* low-level callers
that bypass kernel32 entirely.

> The original design hooked `CreateFileW`/`CreateFileA`. Testing disproved that:
> `cmd.exe`'s `type` opens files via `NtCreateFile` directly, so neither Win32
> hook fired. The NT layer is the only point that catches everyone, so it was
> promoted into v1. Cost: NT-namespace path handling — read the `OBJECT_ATTRIBUTES`
> `UNICODE_STRING`, strip the `\??\` / `\\?\` prefix, canonicalize, compare; on a
> match, temporarily swap `ObjectName` to `\??\<redacted-temp>` for the call.

Process-tree propagation: hook `CreateProcessW` + `CreateProcessA`. In the hook,
force `CREATE_SUSPENDED`, call the original, inject the matching-bitness DLL into
the new process, then `ResumeThread` unless the caller themselves asked for
suspended. Env vars carrying the redirect table inherit automatically; the
injected DLL re-reads them on attach.

## 5. Path matching (the crux)

Redirect an open iff the requested path canonicalizes to the configured target.

- At launch, canonicalize the target config path once (`GetFullPathNameW`, strip
  `\\?\`, lower-case) and pass it to the DLL.
- In the file hook: `GetFullPathNameW` on the incoming `lpFileName`, strip any
  `\\?\` prefix, normalize slashes and case, compare against the target. On match,
  substitute the redacted path and call the original with it.
- Handle: forward slashes, `\\?\` long-path prefix, case-insensitivity, and the
  NT `\??\` device prefix. (8.3 short names are an accepted edge gap for v1.)
- **Relative opens via a directory handle.** At the NT layer a relative path
  arrives as `OBJECT_ATTRIBUTES{ RootDirectory = <dir handle>, ObjectName =
  "config" }` — e.g. `type config` run from inside the `.aws` folder. These must
  be resolved (`GetFinalPathNameByHandleW` on the handle, then join the relative
  name) or they bypass redirection entirely. On a match, the redirect substitutes
  an absolute NT path and clears `RootDirectory`. (Found and fixed during testing;
  the original "skip if RootDirectory set" was a real leak.)

Multiple targets supported via a semicolon-separated redirect table
(`real|redacted;real2|redacted2`) — see §6 on credentials.

## 6. Config vs. credentials

The Linux original redacts **`config` only**. On many setups that suffices
(SSO/role profiles, no static keys). But `~\.aws\credentials` holds long-lived
`aws_access_key_id`/`aws_secret_access_key`; if a hidden profile's keys live
there, a child could still `aws --profile other` and read them directly.

**Decision for v1:** redact `config` for parity, and apply the *same section
redaction* to `credentials` when it exists (same parser, profile sections only —
credentials has no `profile ` prefix, sections are bare profile names). Both
paths go in the redirect table. This is a deliberate, documented improvement over
the original; can be disabled with `APH_CONFIG_ONLY=1`.

## 7. Security model (vs. the original)

- **No privilege escalation surface.** Launcher runs as the invoking user; no
  setuid, no root drop, no symlink race. The entire "temporarily drop / restore /
  permanently drop / assert" dance is gone.
- **Redacted temp** created in `%TEMP%` with an ACL granting only the current
  user; deleted by the launcher after the child exits (the child holds redirects
  to it for its lifetime, so it must persist until then — unlike the Linux
  inode-pin-then-unlink trick).
- **Not a sandbox.** A child that issues direct `ntdll`/syscall file opens, or
  injects/unhooks itself, can bypass v1. This is *friction against an LLM tool
  reading the wrong profile*, not a defense against hostile code. Same spirit as
  the original (which a determined process could also escape via `/proc` tricks),
  stated plainly.
- **AV/EDR.** Injection + inline hooks resemble malware and may be blocked on
  managed endpoints. Mitigate by Authenticode-signing both the exe and DLLs.

## 8. Out of scope for v1 (documented hardening path)

1. Direct-syscall runtimes that issue `syscall` without going through
   `ntdll`'s exported `NtCreateFile`/`NtOpenFile` (e.g. some pure Go static
   binaries). The NT-layer hook covers everything that calls the ntdll exports,
   but not code that inlines the syscall instruction.
2. 8.3 short-name path matching.
3. Signed-driver / ProjFS transparent layer.
4. `AWS_CONFIG_FILE` env redirect as a "lite, no-injection" mode for locked-down
   machines where injection is blocked. (Deliberately *not* a fallback — per
   requirement, injection failure is a hard error.)

## 9. Repository layout

```
aws-profile-hider-windows/
├─ README.md                 # usage, install, caveats (user-facing)
├─ DESIGN.md                 # this file
├─ CMakeLists.txt            # builds x64 + x86 exe and both DLLs
├─ .gitignore
├─ src/
│  ├─ main.c                 # launcher: parse → redact → spawn → inject → wait
│  ├─ config_redact.c/.h     # ported parser + dep resolver + redact-to-file
│  ├─ inject.c/.h            # CreateRemoteThread+LoadLibraryW, bitness select
│  └─ pathutil.c/.h          # canonicalize + compare (shared by exe and dll)
├─ hook/
│  ├─ dllmain.c              # DLL_PROCESS_ATTACH: read env, MinHook init
│  ├─ hooks.c                # CreateFileW/A + CreateProcessW/A detours
│  └─ aph-hook.def
├─ third_party/
│  └─ minhook/               # vendored or FetchContent
└─ test/
   ├─ test.ps1               # DRY_RUN parity tests (port of test.sh)
   ├─ test-integration.ps1   # launch real child, assert redacted view
   └─ fixtures/sample-config
```

## 10. Component responsibilities

**`main.c` (launcher `aws-profile-hider.exe`)**
1. Resolve config path: `AWS_CONFIG_FILE` or `%USERPROFILE%\.aws\config`;
   likewise credentials (unless `APH_CONFIG_ONLY=1`).
2. Parse + resolve deps + write redacted temp(s) (`config_redact`).
3. `DRY_RUN=1` ⇒ print redacted config to stdout and exit (test parity).
4. Build redirect table env var `APH_REDIRECTS=real|redacted;…` and target list.
5. `CreateProcessW(child, CREATE_SUSPENDED)` (default: `%COMSPEC%` if no args).
6. Detect child bitness (`IsWow64Process2`); inject matching `aph-hook{32,64}.dll`
   via `CreateRemoteThread`+`LoadLibraryW`.
7. `ResumeThread`; `WaitForSingleObject`; delete redacted temp(s); return child
   exit code.

**`config_redact.c`** — direct port. Replace `getline` (MSVC has none) with a
local getline or `fgets` loop. Section normalization (`default`,
`profile X`, `sso-session Y`, `services Z`) and `mark_dependencies` are byte-for-
byte the same logic. For `credentials`, sections are bare profile names (no
`profile ` prefix) — handled by a parser flag.

**`hook/dllmain.c` + `hooks.c`** — on attach: parse `APH_REDIRECTS`,
`MH_Initialize`, hook the four functions, `MH_EnableHook`. File hook redirects on
path match (§5). Process hook propagates injection (§4). Keep
`DLL_PROCESS_ATTACH` work minimal (no `LoadLibrary` under loader lock — MinHook's
trampoline alloc is fine; defer anything heavy to a spawned thread if needed).

**`inject.c`** — classic `VirtualAllocEx` + `WriteProcessMemory` +
`CreateRemoteThread(LoadLibraryW)`; pick DLL bitness from child image.

## 11. Build & toolchain

- **CMake + MSVC** (x64 and Win32 configs), MinHook via `FetchContent` or
  vendored. MinGW-w64 also supported.
- Output: `aws-profile-hider.exe`, `aph-hook64.dll`, `aph-hook32.dll`.
- Recommend Authenticode signing in `install` step to reduce AV friction.

## 12. Testing

- **`test.ps1`** — port of `test.sh`. Sets `DRY_RUN=1`, runs the launcher per
  profile, asserts present/absent sections for: unset, empty, `default`, `dev`,
  `prod` (source_profile + sso_session), `other` (services). Reuses the same
  fixture as the Linux test.
- **`test-integration.ps1`** — write a fixture config, launch
  `aws-profile-hider.exe cmd /c type %USERPROFILE%\.aws\config`, assert the output
  shows only kept sections (proves the hook works end-to-end), and that a
  *non-launched* `type` shows the full file (proves no host change). Repeat with a
  grandchild (`cmd /c cmd /c type …`) to prove process-tree propagation.

## 13. Decisions (resolved)

1. **Credentials redaction: on by default** (§6). Opt out with `APH_CONFIG_ONLY=1`.
   Validated as necessary — a real `~\.aws\credentials` `[default]` leaks through
   otherwise.
2. **x64 only.** No 32-bit DLL shipped; a 32-bit target is a hard error.
3. **Default child: `cmd.exe`** (`%COMSPEC%`).
4. **No fallback.** If injection is required and fails, the launcher errors and
   refuses to run — never a silent env-redirect downgrade.
