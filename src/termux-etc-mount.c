/*
 * termux-etc-mount.c — narrow seccomp redirector for Termux (Tier 3)
 *
 * Intercepts openat() via seccomp user_notif and redirects a fixed set of
 * /etc/ paths to their Termux equivalents under $PREFIX/etc/. Unlike Tier 2
 * (termux-etc-seccomp), this supervisor does NOT ptrace the child and does
 * NOT rewrite SIGSYS to -ENOSYS. It is designed for dynamic musl binaries
 * (notably Claude Code's linux-arm64-musl build) whose libc issues DNS reads
 * through direct __syscall — invisible to LD_PRELOAD — and whose Node/V8
 * runtime tolerates no spurious ENOSYS.
 *
 * Tier 3 is also reentrancy-safe: if an outer wrapper of our own (Tier 2 or
 * another Tier 3) already installed a redirecting filter, or a debugger has
 * attached via ptrace, the supervisor machinery is skipped and the target is
 * execve'd directly. The inherited filter keeps redirecting.
 *
 * Detection of "we're already wrapped" uses the TERMUX_ETC_WRAP_ACTIVE env
 * var, not /proc/self/status: Android's zygote leaves every Termux process
 * with Seccomp=2 from an inherited system filter, so the proc field cannot
 * distinguish "our outer wrapper" from "Android's always-on baseline".
 *
 * The target's environment is also adjusted for the libc it runs under. A
 * musl loader treats an LD_PRELOAD entry it cannot relocate as fatal, and
 * Termux's preload shims (termux-exec, Tier 1 of this project) are bionic,
 * so LD_PRELOAD is parked in TERMUX_ETC_LD_PRELOAD before the execve: the
 * musl target starts clean, and a bionic descendant that restores the
 * variable from the parked copy gets the shims back -- see park_ld_preload().
 *
 * Usage: termux-etc-mount <command> [args...]
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#if !defined(__aarch64__)
#error "termux-etc-mount requires aarch64 (ARM64). Other architectures are not supported."
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/limits.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define TERMUX_DEFAULT_PREFIX "/data/data/com.termux/files/usr"

/*
 * Env-var marker set by the supervisor before execve'ing the target. Nested
 * invocations of termux-etc-mount (or termux-etc-seccomp, if the user wants
 * the two to compose) see this in their environment and short-circuit to a
 * plain execvp, relying on the outer wrapper's already-installed filter.
 *
 * Exported as a name distinct from "ACTIVE" so the meaning is unambiguous:
 * "an outer termux-etc-* wrapper has already installed a redirecting filter".
 */
#define TERMUX_ETC_WRAP_ENV "TERMUX_ETC_WRAP_ACTIVE"

/*
 * Where LD_PRELOAD is parked for the duration of the musl target, so that the
 * value survives into the target's environment without being loaded by the
 * musl loader. See park_ld_preload().
 */
#define TERMUX_ETC_PARKED_PRELOAD_ENV "TERMUX_ETC_LD_PRELOAD"

/*
 * Redirect table: source path -> destination suffix (appended to $PREFIX).
 *
 * This is a superset of Tier 1 / Tier 2 — it adds paths that dynamic musl
 * binaries (Claude Code, and anything else linked against Alpine's musl)
 * open via direct __syscall, which LD_PRELOAD cannot intercept:
 *   - /etc/ssl/cert.pem       : Node's default CA bundle location
 *   - /etc/services           : musl's getservbyname() data file
 */
typedef struct {
    const char *src;   /* Path the program tries to open */
    const char *dest;  /* Path relative to $PREFIX to redirect to */
} redirect_entry;

static const redirect_entry REDIRECT_TABLE[] = {
    /* DNS / network configuration */
    { "/etc/resolv.conf",       "/etc/resolv.conf" },
    { "/etc/hosts",             "/etc/hosts" },
    { "/etc/nsswitch.conf",     "/etc/nsswitch.conf" },
    { "/etc/services",          "/etc/services" },
    /* SSL CA certificates (Go + Node hardcoded paths) */
    { "/etc/ssl/certs/ca-certificates.crt", "/etc/tls/cert.pem" },
    { "/etc/pki/tls/certs/ca-bundle.crt",   "/etc/tls/cert.pem" },
    { "/etc/ssl/ca-bundle.pem",              "/etc/tls/cert.pem" },
    { "/etc/pki/tls/cacert.pem",             "/etc/tls/cert.pem" },
    { "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/tls/cert.pem" },
    { "/etc/ssl/cert.pem",                   "/etc/tls/cert.pem" },
    { NULL, NULL }
};

static char g_prefix[PATH_MAX];

static void build_prefix(void) {
    const char *p = getenv("PREFIX");
    if (!p || !*p) p = TERMUX_DEFAULT_PREFIX;
    size_t len = strlen(p);
    if (len >= sizeof(g_prefix)) {
        fprintf(stderr, "termux-etc-mount: PREFIX too long\n");
        exit(1);
    }
    memcpy(g_prefix, p, len + 1);
}

/*
 * Read TracerPid from /proc/self/status. Returns -1 on failure, 0 if no
 * tracer is attached, otherwise the tracer's pid. A non-zero value means we
 * can't safely install our own seccomp machinery (the tracer may be delivering
 * its own responses to the same notify fd, or it may race with our
 * PTRACE_SEIZE assumptions in child processes).
 */
static long read_tracer_pid(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long value = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            value = strtol(line + 10, NULL, 10);
            break;
        }
    }
    fclose(f);
    return value;
}

/*
 * Send a file descriptor over a Unix socket using SCM_RIGHTS.
 */
static int send_fd(int sock, int fd) {
    char buf[1] = {'F'};
    struct iovec iov = { .iov_base = buf, .iov_len = 1 };

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;

    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cmsg_buf.buf,
        .msg_controllen = sizeof(cmsg_buf.buf),
    };

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    return (sendmsg(sock, &msg, 0) >= 0) ? 0 : -1;
}

/*
 * Receive a file descriptor over a Unix socket using SCM_RIGHTS.
 */
static int recv_fd(int sock) {
    char buf[1];
    struct iovec iov = { .iov_base = buf, .iov_len = 1 };

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;

    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cmsg_buf.buf,
        .msg_controllen = sizeof(cmsg_buf.buf),
    };

    if (recvmsg(sock, &msg, 0) < 0) return -1;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET ||
        cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int)))
        return -1;

    int fd;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

/*
 * Read a NUL-terminated string from another process's memory.
 */
static ssize_t read_proc_string(pid_t pid, unsigned long addr,
                                char *buf, size_t bufsz) {
    char proc_mem[64];
    snprintf(proc_mem, sizeof(proc_mem), "/proc/%d/mem", (int)pid);

    int fd = open(proc_mem, O_RDONLY);
    if (fd < 0) return -1;

    ssize_t n = pread(fd, buf, bufsz - 1, (off_t)addr);
    close(fd);

    if (n <= 0) return -1;
    buf[n] = '\0';

    char *nul = memchr(buf, '\0', (size_t)n);
    return nul ? (nul - buf + 1) : -1;
}

/*
 * Check if `path` matches a redirectable file.
 * Returns fd to the Termux file, or -1 if no redirect needed.
 *
 * There is no access() check first: with O_CREAT stripped, open() itself
 * fails on a missing file, and on any -1 the caller lets the original path
 * through.
 */
static int try_redirect(const char *path, int original_flags) {
    if (!path || path[0] != '/') return -1;

    for (int i = 0; REDIRECT_TABLE[i].src; i++) {
        if (strcmp(path, REDIRECT_TABLE[i].src) != 0) continue;

        char redir[PATH_MAX];
        int n = snprintf(redir, sizeof(redir), "%s%s",
                         g_prefix, REDIRECT_TABLE[i].dest);
        if (n < 0 || (size_t)n >= sizeof(redir)) return -1;

        int flags = original_flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_WRONLY);
        if ((original_flags & O_ACCMODE) == O_WRONLY)
            flags = (flags & ~O_ACCMODE) | O_RDONLY;

        return open(redir, flags);
    }
    return -1;
}

/*
 * Install the seccomp-bpf filter that triggers USER_NOTIF on openat().
 * Identical to Tier 2 — aarch64-only, openat-only, everything else ALLOW.
 */
static int install_seccomp_filter(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

/*
 * Handle a single seccomp notification: redirect matching openat calls,
 * otherwise CONTINUE so the kernel executes the original syscall.
 */
static int handle_notification(int notif_fd) {
    struct seccomp_notif req;
    struct seccomp_notif_resp resp;

    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));

    if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
        if (errno == ENOENT) return 0;
        return -1;
    }

    resp.id = req.id;
    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    resp.val = 0;
    resp.error = 0;

    unsigned long path_addr = req.data.args[1];
    int flags = (int)req.data.args[2];
    char path_buf[PATH_MAX];

    if (path_addr == 0) goto pass_through;

    ssize_t path_len = read_proc_string(req.pid, path_addr,
                                        path_buf, sizeof(path_buf));
    if (path_len <= 0) goto pass_through;

    int redir_fd = try_redirect(path_buf, flags);
    if (redir_fd < 0) goto pass_through;

    if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) < 0) {
        close(redir_fd);
        return 0;
    }

    struct seccomp_notif_addfd addfd = {
        .id = req.id,
        .flags = SECCOMP_ADDFD_FLAG_SEND,
        .srcfd = (unsigned int)redir_fd,
        .newfd = 0,
        /* Close-on-exec belongs to the new descriptor, so the caller's choice
         * has to be passed on; the kernel accepts no other flag here. */
        .newfd_flags = (unsigned int)(flags & O_CLOEXEC),
    };

    int ret = ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
    close(redir_fd);

    if (ret >= 0) return 0;
    if (errno == ENOENT) return 0;

pass_through:
    if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0) {
        if (errno == ENOENT) return 0;
        return -1;
    }
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s <command> [args...]\n\n"
        "Narrow seccomp redirector for /etc/ paths — no ptrace, no SIGSYS\n"
        "rewriting. Intended for dynamic musl binaries (Claude Code,\n"
        "Alpine-linked tools) whose libc bypasses LD_PRELOAD.\n\n"
        "If the process already has a seccomp filter or tracer attached,\n"
        "the command is exec'd directly without adding another layer.\n\n"
        "LD_PRELOAD is parked in TERMUX_ETC_LD_PRELOAD for the command, so\n"
        "the musl loader never sees Termux's bionic shims while a bionic\n"
        "descendant can restore them from the parked copy.\n",
        argv0);
}

/*
 * Move LD_PRELOAD out of the target's way without losing it.
 *
 * Termux exports LD_PRELOAD for every session so that termux-exec can rewrite
 * `#!/usr/bin/env` and `#!/bin/sh` shebangs to their $PREFIX equivalents on
 * execve, and the same variable is how Tier 1 of this project is enabled.
 * Both libraries are bionic. A musl target cannot load them: musl's loader
 * maps the library, fails to resolve its bionic symbols, prints
 * "Error relocating ...: symbol not found" and exits before main().
 *
 * Unsetting the variable is the obvious fix, and what the Claude Code wrapper
 * used to do -- but the environment is inherited, so every bionic process the
 * target later spawns (the shell behind a tool call, make, the scripts they
 * run) is left without the shims too, and each `#!/usr/bin/env` script fails
 * with exit 127 under Claude while working from a plain Termux tab.
 *
 * Parking keeps both halves: the value is copied to TERMUX_ETC_LD_PRELOAD,
 * which the musl loader ignores, and LD_PRELOAD is removed. A bionic
 * descendant restores it from the copy; the natural place is the shell's rc
 * file, which the target's tool calls source and the target itself never does:
 *
 *     [ -z "$LD_PRELOAD" ] && [ -n "$TERMUX_ETC_LD_PRELOAD" ] \
 *         && export LD_PRELOAD="$TERMUX_ETC_LD_PRELOAD"
 *
 * An empty LD_PRELOAD is treated as absent. An already-parked value is
 * overwritten: a shell that restored the variable and then launches a nested
 * musl target through this wrapper wants the same round trip again. When the
 * copy cannot be made, LD_PRELOAD is still removed -- a target that starts
 * without the shims beats one that does not start at all.
 */
static void park_ld_preload(void) {
    const char *preload = getenv("LD_PRELOAD");
    if (preload != NULL && *preload != '\0'
            && setenv(TERMUX_ETC_PARKED_PRELOAD_ENV, preload, 1) < 0) {
        perror("termux-etc-mount: setenv(" TERMUX_ETC_PARKED_PRELOAD_ENV ")");
    }
    unsetenv("LD_PRELOAD");
}

/*
 * SIGCHLD handler. Sole purpose: interrupt poll() with EINTR so the event
 * loop can call waitpid(WNOHANG) and notice the supervised child's exit.
 * Without this the loop deadlocks when the child's final act isn't an
 * openat — e.g. `cat /etc/resolv.conf` emits one notification then exits;
 * poll(-1) would block forever on a listener fd that will never fire again.
 */
static volatile sig_atomic_t g_sigchld;
static void sigchld_handler(int sig) { (void)sig; g_sigchld = 1; }

int main(int argc, char *argv[]) {
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    /*
     * Reentrancy guard. Two conditions short-circuit us to a plain execvp:
     *
     *   1. TERMUX_ETC_WRAP_ACTIVE is set in our environment. This means an
     *      outer termux-etc-mount (or termux-etc-seccomp) already installed
     *      a redirecting filter for this process tree. Stacking another
     *      listener would double-service every openat and invites
     *      notification-routing bugs.
     *
     *   2. A tracer is attached (TracerPid > 0), e.g. strace or gdb. We
     *      still install a filter in that case would be safe in principle,
     *      but Tier 2 historically failed to PTRACE_SEIZE under an outer
     *      tracer; keeping Tier 3 consistent lets users pick this wrapper
     *      for debugging sessions too.
     *
     * Deliberately NOT checking /proc/self/status:Seccomp — on Termux the
     * Android zygote leaves every app process at Seccomp=2 from the system
     * filter, so that field cannot distinguish "our wrapper" from baseline.
     */
    if (getenv(TERMUX_ETC_WRAP_ENV) != NULL || read_tracer_pid() > 0) {
        /* The target is still a musl binary on this path: park before exec. */
        park_ld_preload();
        execvp(argv[1], &argv[1]);
        perror(argv[1]);
        return 127;
    }

    /* Only the supervised path needs $PREFIX, and build_prefix() exits on an
     * oversized value -- so it runs after the guard, as Tier 2 does, and a
     * nested or traced invocation execs the target whatever PREFIX holds. */
    build_prefix();

    /* SIGCHLD must interrupt poll() so we can reap a child that exited
     * without issuing a final openat. Do NOT set SA_RESTART — we need
     * EINTR delivery. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigchld_handler;
    sa.sa_flags = 0;
    sigaction(SIGCHLD, &sa, NULL);

    int sock_fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock_fds) < 0) {
        perror("termux-etc-mount: socketpair");
        return 1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("termux-etc-mount: fork");
        return 1;
    }

    if (child == 0) {
        /* --- Child --- */
        close(sock_fds[0]);

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
            perror("termux-etc-mount: prctl(NO_NEW_PRIVS)");
            _exit(1);
        }

        int notif_fd = install_seccomp_filter();
        if (notif_fd < 0) {
            perror("termux-etc-mount: seccomp install");
            _exit(1);
        }

        if (send_fd(sock_fds[1], notif_fd) < 0) {
            perror("termux-etc-mount: send_fd");
            _exit(1);
        }

        /* Wait for parent acknowledgement before exec. */
        char ack;
        if (read(sock_fds[1], &ack, 1) <= 0) {
            _exit(1);
        }

        close(notif_fd);
        close(sock_fds[1]);

        /* Mark the subtree as already-wrapped so nested invocations of
         * termux-etc-mount / termux-etc-seccomp short-circuit. */
        setenv(TERMUX_ETC_WRAP_ENV, "1", 1);
        park_ld_preload();

        execvp(argv[1], &argv[1]);
        perror(argv[1]);
        _exit(127);
    }

    /* --- Parent (supervisor) --- */
    close(sock_fds[1]);

    int notif_fd = recv_fd(sock_fds[0]);
    if (notif_fd < 0) {
        fprintf(stderr, "termux-etc-mount: failed to receive notif fd\n");
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }

    char ack = 'A';
    (void)!write(sock_fds[0], &ack, 1);
    close(sock_fds[0]);

    /*
     * Main event loop.
     *
     * Unlike Tier 2 there is no ptrace — SIGCHLD is only used to notice
     * the child's exit. The loop is a plain poll() on both the notify fd
     * and a wait-for-child path via waitpid(..., WNOHANG). When the child
     * exits, the notify fd's POLLHUP/POLLERR wakes us up too, but we
     * reap it explicitly to pick up a clean exit status.
     */
    for (;;) {
        int status;
        pid_t w = waitpid(child, &status, WNOHANG);
        if (w == child) {
            close(notif_fd);
            if (WIFEXITED(status)) return WEXITSTATUS(status);
            if (WIFSIGNALED(status)) {
                signal(WTERMSIG(status), SIG_DFL);
                raise(WTERMSIG(status));
            }
            return 1;
        }

        struct pollfd pfd = { .fd = notif_fd, .events = POLLIN };
        int ret = poll(&pfd, 1, -1);

        if (ret < 0) {
            if (errno == EINTR) continue;
            if (errno == EBADF || errno == EINVAL) break;
            continue;
        }

        if (ret > 0) {
            if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
                /* Child is gone — fall through to waitpid on next iter. */
                continue;
            }
            if (pfd.revents & POLLIN) {
                if (handle_notification(notif_fd) < 0) {
                    fprintf(stderr, "termux-etc-mount: handle_notification() "
                            "failed, exiting event loop\n");
                    break;
                }
            }
        }
    }

    close(notif_fd);
    int status = 0;
    waitpid(child, &status, 0);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        signal(WTERMSIG(status), SIG_DFL);
        raise(WTERMSIG(status));
    }
    return 1;
}
