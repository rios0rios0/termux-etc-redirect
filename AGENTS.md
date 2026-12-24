# AGENTS.md

This file provides guidance to AI coding agents (Claude Code, Codex, Cursor, GitHub Copilot) when working with code in this repository.

## Project Overview

Transparent `/etc/` path redirection for Termux on Android. Enables Go-based CLIs (GitHub CLI, Terraform, Terragrunt, 1Password CLI, kubectl) and dynamic musl binaries (Claude Code's `linux-arm64-musl` build) to resolve DNS and verify TLS certificates without proot. Three complementary C programs (Tiers 1-3) intercept file-access calls and rewrite hardcoded `/etc/` paths to their Termux `$PREFIX/etc/` equivalents. A fourth, `sigsys_launcher` (`src/sigsys_launcher.c`), is a SIGSYS-only ptrace supervisor with no seccomp filter; it installs no `NEW_LISTENER` fd, which makes it reentrancy-safe and is why `make test` runs the SIGSYS tests under it.

## Build & Test Commands

```bash
make              # Build all four artifacts: libtermux-etc-redirect.so (Tier 1),
                  # termux-etc-seccomp (Tier 2), termux-etc-mount (Tier 3),
                  # sigsys_launcher (SIGSYS-only ptrace supervisor)
make test         # Run every tier's tests (see Testing)
make install      # Install libtermux-etc-redirect.so to $PREFIX/lib/ and
                  # termux-etc-seccomp + termux-etc-mount + sigsys_launcher
                  # to $PREFIX/bin/
make clean        # Remove build/ directory
./scripts/install.sh  # Full build + install + create missing config files
```

The compiler is clang (`CC ?= clang`). Build artifacts go to `build/`.

## Architecture

The project has three tiers that share the same core redirect table but operate at different levels:

### Tier 1: `src/termux-etc-redirect.c` → `libtermux-etc-redirect.so`
An `LD_PRELOAD` shared library that intercepts libc functions (`open`, `openat`, `fopen`, `access`, `faccessat`, `stat`, `lstat`) via `dlsym(RTLD_NEXT, ...)`. Works only for dynamically linked bionic/glibc binaries. Each intercepted function calls `redirect()` which checks the path against `REDIRECT_TABLE`, builds the Termux-prefixed path, verifies the target exists (via raw syscall to avoid recursion), and returns the rewritten path.

### Tier 2: `src/termux-etc-seccomp.c` → `termux-etc-seccomp`
A hybrid seccomp + ptrace supervisor. Uses two complementary mechanisms:
1. **seccomp `user_notif`**: Intercepts `openat` syscalls via BPF and redirects `/etc/` paths to `$PREFIX/etc/`.
2. **ptrace SIGSYS suppression**: Android's seccomp policy blocks certain syscalls (like `faccessat2`) with `SECCOMP_RET_TRAP`, sending SIGSYS. The kernel calls `syscall_rollback()` which restores x0 to the original first argument (e.g., `AT_FDCWD = -100`), NOT `-ENOSYS`. The ptrace handler catches the SIGSYS stop, explicitly sets x0 to `-ENOSYS` via `PTRACE_SETREGSET`, and suppresses the signal. This lets Go's runtime see `-ENOSYS` and fall back to allowed syscalls (e.g., `faccessat`).

**Race-free ptrace model (TRACEME + blocking waitpid):** The previous `PTRACE_SEIZE` + `poll(notif_fd)` + `SIGCHLD` design raced with Go's rapid `clone()` thread creation — a thread could hit `faccessat2` before its `PTRACE_EVENT_CLONE` stop was drained, causing an unhandled SIGSYS. The current design uses TRACEME + SIGSTOP before exec: the child calls `ptrace(PTRACE_TRACEME)` + `raise(SIGSTOP)` before `execvp`, the parent waits for the stop (blocking), installs `PTRACE_O_TRACECLONE` before any Go thread exists, then continues. Two parent threads run concurrently: (1) the **TRACER thread** (main thread) runs a blocking `waitpid(-1, __WALL)` loop; (2) a **NOTIF thread** runs `poll(notif_fd)` + `handle_notification`. The notif thread is started before the ack is written to the child, so the child's first `execvp`-triggered `openat` always has a consumer.

**Why `SECCOMP_RET_ERRNO` cannot work:** Android's `SECCOMP_RET_TRAP` for `faccessat2` has higher BPF priority than user-installed `SECCOMP_RET_ERRNO` rules — it silently wins. ptrace is the only viable interception mechanism.

### Tier 3: `src/termux-etc-mount.c` → `termux-etc-mount`
A narrow seccomp supervisor tuned for dynamic musl binaries (Claude Code's `linux-arm64-musl` build, other Alpine-linked tools). Same BPF filter as Tier 2 (aarch64, `openat`-only) and the same SCM_RIGHTS fd-passing pattern, but:
- **No ptrace at all.** Avoids the "only one tracer per process" kernel rule, so a tracer can run inside Tier 3 (`termux-etc-mount strace <cmd>`), and a Tier 3 child can spawn a Tier 2 subprocess without collision. Under an outer tracer, Tier 3's reentrancy guard short-circuits and no redirects happen.
- **No SIGSYS rewriting.** musl/Node has no fallback for `statx` or `newfstatat` returning `-ENOSYS`; Tier 2's blanket rewrite surfaces as confusing `ENOSYS: lstat` errors in Claude. Tier 3 lets Android's global policy handle SIGSYS natively — Claude and similar workloads never trigger it during normal operation.
- **LD_PRELOAD parking.** `park_ld_preload()` copies `LD_PRELOAD` to `TERMUX_ETC_LD_PRELOAD` and removes it immediately before `execve`, on both the supervised path and the reentrancy short-circuit. The musl loader treats a bionic preload entry it cannot relocate as fatal (`Error relocating ...: symbol not found`, before `main()`), so the target must start without Termux's shims. Do not simply unset the variable: bionic descendants (the shell behind a Claude tool call, `make`, their scripts) need `termux-exec`'s shebang rewriting, or every `#!/usr/bin/env` script exits 127. A descendant restores the value from the parked copy in its shell rc file. `test/test-mount.c` asserts the target never sees `LD_PRELOAD`, and `make test` sets it to the Tier 1 library so the assertion is exercised rather than skipped.

### Key design decisions
- **Fail-open**: if the Termux destination file doesn't exist, the original path passes through unchanged.
- **BPF filter is aarch64-only** (`AUDIT_ARCH_AARCH64` hardcoded in the filter).
- **Redirect table is duplicated** across Tier 1, Tier 2, and Tier 3 source files — any path change must be applied to all three: `src/termux-etc-redirect.c`, `src/termux-etc-seccomp.c`, `src/termux-etc-mount.c`. Tier 3's table is a superset (adds `/etc/services`).
- **`$PREFIX` defaults to `/data/data/com.termux/files/usr`** when the environment variable is not set.
- **`TERMUX_ETC_LD_PRELOAD` is a contract, not an implementation detail.** Tier 3 parks `LD_PRELOAD` under that name and shells restore it from there; the `rios0rios0/dotfiles` Claude wrapper parks under the same name itself, so a wrapper and a redirector of different vintages still agree. Renaming it breaks every rc file that restores it.
- **Tier 2 keeps the TRACEME + blocking-`waitpid` model** described under Tier 2 above, with all ptrace ops on the main OS thread. `PTRACE_O_TRACECLONE|TRACEFORK|TRACEVFORK` ensures SIGSYS is caught on all Go runtime threads and spawned child processes. Tier 3 deliberately omits ptrace entirely — it relies on inherited seccomp filters.
- **Reentrancy guard (Tier 2 + Tier 3)**: on startup both supervisors check two signals — the `TERMUX_ETC_WRAP_ACTIVE` environment variable (exported by any outer `termux-etc-*` wrapper immediately before its `execve`) and `/proc/self/status:TracerPid`. If either is non-zero/present, the supervisor short-circuits to `execvp` and inherits the outer wrapper's already-installed filter. The kernel allows only one `SECCOMP_FILTER_FLAG_NEW_LISTENER` per task, so without this guard nested wrappers (e.g. Tier 3 → Tier 2 when Claude Code launches `op` whose wrapper invokes `termux-etc-seccomp`, or Tier 2 → Tier 2, or Tier 3 → Tier 3) would fail with `EBUSY` on the duplicate listener install. The proc `Seccomp:` field is deliberately **not** consulted — Termux's Android zygote leaves every app process at `Seccomp=2` from an inherited system filter, so that field cannot distinguish "our outer wrapper" from Android's always-on baseline.

## Testing

`make test` builds and runs every tier's tests plus `cat /etc/resolv.conf` smoke runs under Tier 2 and Tier 3. Each `test/*.c` header comment states what it checks. What those files don't say:

- The Tier 2 SIGSYS tests (`test-faccessat2`, `test-sigsys-threads`) run under `build/sigsys_launcher`, not `termux-etc-seccomp`, so the suite passes inside an already-wrapped shell, where a second `SECCOMP_FILTER_FLAG_NEW_LISTENER` fails with `EBUSY`. Exit 159 (SIGSYS kill) from `test-sigsys-threads` means a thread escaped the supervisor.
- `test-seccomp-reentrancy` and `test-mount` find their wrapper through `/proc/<PPID>/exe`; inside a wrapped shell they print `SKIP` for the nested case and still pass. `test-cloexec` finds it the same way and skips altogether, because there the installed outer wrapper answers its opens, not the build under test. Run all three from an unwrapped terminal to exercise them.
- For the Tier 3 run, `make test` sets `LD_PRELOAD` to the Tier 1 library so `test-mount`'s parking check (invariant 4) runs instead of skipping, and a `sh -c` check confirms the parked value reaches a bionic child.
- To run one test by hand, copy its line from the `test` target in the `Makefile` (e.g. `build/sigsys_launcher build/test-faccessat2`). The bare wrapper names resolve to whatever is installed in `$PREFIX/bin`.
- `test/test-terraform/main.tf` is a manual check outside `make test`: `termux-etc-seccomp terraform init`.

## Target Platform

Termux on Android aarch64. Requires Linux kernel seccomp `user_notif` support (`SECCOMP_RET_USER_NOTIF`, `SECCOMP_IOCTL_NOTIF_ADDFD`). No root required.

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
