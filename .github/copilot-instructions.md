# Copilot Instructions

## Project Context

This is a C project that provides transparent `/etc/` path redirection for Termux on Android (aarch64). It enables Go-based CLIs (GitHub CLI, Terraform, Terragrunt, 1Password CLI, kubectl) and dynamic musl binaries (Claude Code's `linux-arm64-musl` build) to resolve DNS and verify TLS certificates without proot.

## Build & Validate

```bash
make          # Build all four artifacts: libtermux-etc-redirect.so, termux-etc-seccomp, termux-etc-mount, sigsys_launcher
make test     # Run Tier 1 unit tests, Tier 2 integration + faccessat2 SIGSYS + multithreaded clone-race + reentrancy + close-on-exec tests, Tier 3 integration + reentrancy + LD_PRELOAD parking + close-on-exec tests (LD_PRELOAD is set to the Tier 1 library for that run so the assertion is exercised)
make install  # Install .so to $PREFIX/lib/, the three binaries to $PREFIX/bin/
make clean    # Remove build/ directory
```

Compiler: `clang`. Build output: `build/`. No external dependencies beyond libc and Linux kernel headers.

## Architecture

Three tiers sharing a duplicated redirect table (`REDIRECT_TABLE`):

- **Tier 1** (`src/termux-etc-redirect.c` → `libtermux-etc-redirect.so`): `LD_PRELOAD` library intercepting libc functions (`open`, `openat`, `fopen`, `access`, `faccessat`, `stat`, `lstat`) via `dlsym(RTLD_NEXT, ...)`. Dynamically linked bionic/glibc binaries only.
- **Tier 2** (`src/termux-etc-seccomp.c` → `termux-etc-seccomp`): Hybrid seccomp `user_notif` + ptrace supervisor. Intercepts `openat` at kernel level via BPF and rewrites `SIGSYS` from Android's `faccessat2` trap to `-ENOSYS` so Go's runtime falls back. Uses `fork` + `SCM_RIGHTS` fd passing + `SECCOMP_IOCTL_NOTIF_ADDFD`. **Race-free ptrace model (TRACEME + blocking `waitpid`):** the child calls `ptrace(PTRACE_TRACEME)` + `raise(SIGSTOP)` *before* `execvp`, so `PTRACE_O_TRACECLONE|TRACEFORK|TRACEVFORK` is installed before any Go runtime thread is cloned; the parent's main thread runs a blocking `waitpid(-1, __WALL)` tracer loop (all ptrace ops on one OS thread) while a dedicated pthread runs `poll(notif_fd)` + handles `openat` redirects (linked with `-lpthread`). The notif thread is spawned before the ack is written to the child, so the child's first `execvp`-triggered `openat` always has a consumer. A `PTRACE_SEIZE` + `poll(notif_fd)` + `SIGCHLD` design races with Go's rapid `clone()` thread creation, so do not switch to it. Includes a reentrancy guard (`TERMUX_ETC_WRAP_ACTIVE` env var + `/proc/self/status:TracerPid`) that short-circuits to `execvp` when already wrapped; the guard runs before `build_prefix()` so the short-circuit is independent of `PREFIX` validation.
- **Tier 3** (`src/termux-etc-mount.c` → `termux-etc-mount`): Narrow seccomp `user_notif` supervisor for dynamic musl binaries. Same BPF filter as Tier 2 but no ptrace and no SIGSYS rewriting. Composes cleanly with `strace`/`gdb` and nested wrappers. Same reentrancy guard as Tier 2, checked before `$PREFIX` is parsed. Parks `LD_PRELOAD` in `TERMUX_ETC_LD_PRELOAD` immediately before `execve` (supervised path and short-circuit alike): the musl loader treats a bionic preload it cannot relocate as fatal, and a bionic descendant restores the shims from the parked copy in its shell rc file.
- **`sigsys_launcher`** (`src/sigsys_launcher.c`): Standalone SIGSYS-only ptrace supervisor using the same TRACEME + blocking-`waitpid` model, but with no seccomp filter and no `openat` redirect. Because it installs no `NEW_LISTENER` fd it is reentrancy-safe and composable, so `make test` uses it (not `termux-etc-seccomp` directly) to run the SIGSYS tests from any environment, including inside an already-wrapped shell.

## Key Constraints

- The redirect table is **duplicated** across all three source files. Any path change must be applied to all three. Tier 3's table is a superset (adds `/etc/services`).
- The BPF filter is **hardcoded for aarch64** (`AUDIT_ARCH_AARCH64`).
- **Fail-open design**: if the Termux destination doesn't exist, the original path is used unchanged.
- `$PREFIX` defaults to `/data/data/com.termux/files/usr`.
- `TERMUX_ETC_LD_PRELOAD` is a **contract**, not an implementation detail: Tier 3 parks `LD_PRELOAD` under that name and shell rc files (the `rios0rios0/dotfiles` `.zshenv`, whose Claude wrapper parks under the same name itself) restore it from there. Renaming it breaks every rc file that restores it.
- Tier 1 uses raw `syscall(__NR_faccessat, ...)` to check file existence, avoiding infinite recursion through the intercepted `access()`.
- Nesting `termux-etc-*` wrappers (Tier 2 → Tier 2, Tier 3 → Tier 2, etc.) is handled by the reentrancy guard — the inner wrapper short-circuits to `execvp` and relies on the outer filter. Both Tier 2 and Tier 3 also short-circuit when a tracer is already attached (`TracerPid > 0`), so running either under `strace` or `gdb` performs no redirects. Tier 3 holds no ptrace slot, so to trace with redirects active, run the tracer inside it (`termux-etc-mount strace <cmd>`).

## Testing

- `test/test-redirect.c`: Unit tests for Tier 1 — validates `fopen`, `open`, `access`, `stat` interception and unrelated-path passthrough.
- `test/test-faccessat2.c`: Validates Tier 2's ptrace SIGSYS-to-ENOSYS rewrite for a single-threaded `faccessat2`. Run via `sigsys_launcher` (not `termux-etc-seccomp`) so it works from any environment.
- `test/test-sigsys-threads.c`: Multithreaded regression test for the `clone()` race — 32 threads × 8 direct `faccessat2` syscalls, verifying no thread escapes the SIGSYS supervisor. Run via `sigsys_launcher`; exit 159 (SIGSYS kill) means a thread escaped.
- `test/test-seccomp-reentrancy.c`: Validates Tier 2's reentrancy guard — checks `TERMUX_ETC_WRAP_ACTIVE` export and nested invocation short-circuit.
- `test/test-mount.c`: Integration tests for Tier 3 — validates `/etc/resolv.conf` redirect, inherited-filter presence, unrelated-path passthrough, `LD_PRELOAD` parking (the target never sees it; `TERMUX_ETC_LD_PRELOAD` carries it), and reentrancy guard.
- `test/test-cloexec.c`: Run under both Tier 2 and Tier 3 — validates that a redirected file keeps the caller's `O_CLOEXEC` choice, and that a program started afterwards inherits only the descriptor opened without it. Skips inside a wrapped shell, where the installed outer wrapper answers its opens.
- `make test` runs all three tiers' tests plus smoke tests (`cat /etc/resolv.conf` under both Tier 2 and Tier 3). The SIGSYS tests run under `sigsys_launcher` so the full suite passes even from inside a wrapped shell. The Tier 3 run sets `LD_PRELOAD` to the Tier 1 library so the parking assertion is exercised rather than skipped, and a second check runs `sh -c` under the wrapper to prove the parked value reaches a bionic child intact.

## Code Style

- C with `-O2 -Wall -Wextra -Werror -fPIC -D_GNU_SOURCE`.
- SPDX license headers (`Apache-2.0`) on all source files.
- Functions use `snake_case`. Macros use `UPPER_CASE`. Type aliases use `snake_case` with descriptive suffix (e.g., `redirect_entry`, `open_fn`).

<!-- chlog:start -->
## Changelog (chlog) — MANDATORY

If the repository you are working in uses chlog (a `.chlog.yaml` or `.chlog.yml`
config file, or a `.changes/` directory, exists at the project root), the
following is binding and ALWAYS applies: whenever you make ANY change, you MUST
create a changelog fragment as part of the same change — automatically, without
being asked, before committing.

- Do NOT edit CHANGELOG.md directly; it is generated from fragments.
- Create the fragment with:
  `chlog new --kind <Kind> --body '<past-tense description>'`
- Write an apostrophe inside the single-quoted body as `'\''`.
- Valid kinds: Added, Changed, Deprecated, Removed, Fixed, Security
- Choose the kind that best matches the change (e.g., new feature → Added,
  bug fix → Fixed, behavior change → Changed, removal → Removed, security fix → Security).
- If the change is backward-INCOMPATIBLE with the public API (a breaking
  change), you MUST add the `--breaking` flag:
  `chlog new --kind <Kind> --breaking --body '<past-tense description>'`.
  This is the ONLY thing that triggers a major version bump — the kind alone
  never does (per SemVer, major = incompatible change). When unsure whether a
  change breaks compatibility, ask the user instead of guessing.
- Fragments are YAML files in `.changes/unreleased/`; stage them with your commit.
- `chlog check` fails the build when a fragment is missing — never skip it.
<!-- chlog:end -->
