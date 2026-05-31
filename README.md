# AWS Profile Hider (Windows)

A Windows port of [`aws-profile-hider`](../aws-profile-hider). It hides every AWS
profile except the one you authorize from a launched command **and all of its
descendant processes** — so an LLM/agent tool cannot authenticate to AWS as any
profile other than the single one you allow.

The Linux original uses a setuid-root binary plus a mount namespace and bind
mount. Windows has none of those primitives, so the equivalent per-process view
is achieved with **DLL injection and NT-layer file-API hooking**: the launched
process (and its children) transparently see a redacted `~\.aws\config` and
`~\.aws\credentials` at their *real paths*. Nothing on disk changes, and no other
process is affected.

## How it works

1. **Parse** `%USERPROFILE%\.aws\config` (or `%AWS_CONFIG_FILE%`) and
   `%USERPROFILE%\.aws\credentials` (or `%AWS_SHARED_CREDENTIALS_FILE%`).
2. **Resolve dependencies** of `%AWS_PROFILE%` recursively via `source_profile`,
   `sso_session`, and `services`; keep only the reachable sections.
3. **Write redacted copies** to per-user temp files.
4. **Launch** the command suspended, **inject `aph-hook64.dll`**, and hook
   `ntdll!NtCreateFile` / `ntdll!NtOpenFile`. Any open of the real config or
   credentials path is redirected to the redacted copy. `CreateProcessW/A` is
   also hooked so the DLL re-injects into every descendant process.
5. **Resume** the command and wait; delete the temp files on exit; return the
   child's exit code.

If `AWS_PROFILE` is unset or empty, the redacted files are **empty** — no profile
is visible.

> The NT layer is hooked (not `CreateFileW`) because every user-mode file open —
> the AWS CLI v2, Node, .NET, Python `botocore`, even `cmd`'s `type` — funnels
> through `NtCreateFile`/`NtOpenFile`. Hooking there catches them all.

## Build

Requires Visual Studio (with the C/C++ workload; the bundled CMake + Ninja are
used) and network access on first build to fetch [MinHook](https://github.com/TsudaKageyu/minhook).

```powershell
pwsh build.ps1          # configure + build -> build\bin\
pwsh build.ps1 -Test    # build, then run the test suites
```

Outputs `build\bin\aws-profile-hider.exe` and `build\bin\aph-hook64.dll`. **The
DLL must sit next to the exe** — the launcher loads it by that path.

## Usage

Run any command prefixed by the launcher, with the target profile exported:

```powershell
$env:AWS_PROFILE = 'my-profile'
.\aws-profile-hider.exe aws s3 ls
```

With no command, it launches `cmd.exe`; inside that shell, `~\.aws\config` shows
only `my-profile` and its dependencies:

```powershell
$env:AWS_PROFILE = 'my-profile'
.\aws-profile-hider.exe
```

### Environment variables

| Variable | Effect |
|---|---|
| `AWS_PROFILE` | The one profile to expose (plus its dependency closure). Unset/empty ⇒ empty config. |
| `AWS_CONFIG_FILE` | Override the config path (default `%USERPROFILE%\.aws\config`). |
| `AWS_SHARED_CREDENTIALS_FILE` | Override the credentials path (default `%USERPROFILE%\.aws\credentials`). |
| `APH_CONFIG_ONLY=1` | Redact `config` only, leave `credentials` untouched. |
| `APH_PERMISSIVE_CHILDREN=1` | If a child process cannot be injected (e.g. wrong bitness), let it run anyway instead of killing it. Off by default. |
| `DRY_RUN=1` | Print the redacted **config** to stdout and exit; no injection. Used by the parity tests. |
| `APH_DEBUG=1` | Append hook diagnostics to `%TEMP%\aph_debug.log`. |

## Behavior and limits

- **x64 only.** The launcher and DLL are 64-bit. If the launched process — or
  any descendant — is 32-bit, injection fails. By default that is treated as a
  hard error: the process is refused/terminated rather than run with profiles
  exposed (`APH_PERMISSIVE_CHILDREN=1` relaxes this for descendants).
- **No silent fallback.** If injection is required but fails (blocked by AV/EDR,
  wrong bitness, etc.), the launcher aborts and does not run the command.
- **Credentials are redacted by default.** Unlike the Linux original (config
  only), this also redacts `~\.aws\credentials`, because long-lived keys for a
  hidden profile would otherwise remain readable. Disable with `APH_CONFIG_ONLY=1`.
- **Not a security sandbox.** This is friction to stop a cooperative tool from
  reading the wrong profile — not a defense against hostile code. A process that
  unhooks itself, issues raw syscalls, or reads credentials by another mechanism
  can bypass it.
- **AV/EDR.** Injection plus inline hooks look like malware; managed endpoints may
  block them. Authenticode-sign the exe and DLL to reduce friction.

## Tests

```powershell
pwsh test\test.ps1              # DRY_RUN section-redaction parity (port of test.sh)
pwsh test\test-integration.ps1  # real injection: child + grandchild see redacted view, disk untouched
```

## Layout

```
src/   main.c (launcher), config_redact.c (parser/resolver), pathutil.c, inject.c
hook/  dllmain.c (DLL entry), hooks.c (NtCreateFile/NtOpenFile/CreateProcess hooks)
test/  test.ps1, test-integration.ps1, fixtures/
```

See [DESIGN.md](DESIGN.md) for the full rationale and the Linux-to-Windows mapping.
