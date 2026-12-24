/*
 * test-cloexec.c -- close-on-exec test for the openat redirect (Tier 2, Tier 3)
 *
 * Both supervisors open the Termux file themselves and inject the descriptor
 * into the calling program, so they decide whether it is closed on exec.
 * Validates that they pass on what the program asked for:
 *
 *   1. A redirected file opened with O_CLOEXEC has close-on-exec set.
 *   2. A redirected file opened without O_CLOEXEC does not.
 *   3. A program started afterwards inherits the second descriptor, and not
 *      the first.
 *
 * Run with: termux-etc-seccomp build/test-cloexec
 *      and: termux-etc-mount build/test-cloexec
 *
 * NOTE: Inside an already-wrapped shell, the reentrancy guard replaces the
 * wrapper with this program, and the outer, installed wrapper answers its
 * opens. This test would then judge that build instead of this one, so it
 * skips.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* In the table of both tiers, and missing on Android: if it opens, it was
 * redirected. */
#define REDIRECTED_PATH "/etc/resolv.conf"

static int test_descriptor_flag(int cloexec) {
    // given
    const char *how = cloexec ? "with O_CLOEXEC" : "without O_CLOEXEC";
    int want = cloexec ? FD_CLOEXEC : 0;

    // when
    int fd = open(REDIRECTED_PATH, O_RDONLY | cloexec);
    int fd_flags = fd < 0 ? -1 : fcntl(fd, F_GETFD);

    // then
    if (fd_flags < 0) {
        fprintf(stderr, "FAIL: open(%s) %s: %s\n", REDIRECTED_PATH, how,
                strerror(errno));
        return 1;
    }
    close(fd);
    if ((fd_flags & FD_CLOEXEC) != want) {
        fprintf(stderr, "FAIL: opened %s, but close-on-exec is %s\n", how,
                fd_flags & FD_CLOEXEC ? "set" : "not set");
        return 1;
    }
    printf("PASS: opened %s, close-on-exec is %s\n", how,
           fd_flags & FD_CLOEXEC ? "set" : "not set");
    return 0;
}

static int test_inheritance(char *self) {
    // given
    int closed = open(REDIRECTED_PATH, O_RDONLY | O_CLOEXEC);
    int kept = open(REDIRECTED_PATH, O_RDONLY);
    if (closed < 0 || kept < 0) {
        fprintf(stderr, "FAIL: open(%s): %s\n", REDIRECTED_PATH,
                strerror(errno));
        return 1;
    }
    char closed_arg[16], kept_arg[16];
    snprintf(closed_arg, sizeof(closed_arg), "%d", closed);
    snprintf(kept_arg, sizeof(kept_arg), "%d", kept);

    // when
    pid_t pid = fork();
    if (pid < 0) {
        perror("FAIL: fork");
        return 1;
    }
    if (pid == 0) {
        char *argv[] = { self, closed_arg, kept_arg, NULL };
        execvp(argv[0], argv);
        _exit(127);
    }
    int status;
    if (waitpid(pid, &status, 0) < 0) {
        perror("FAIL: waitpid");
        return 1;
    }

    // then
    close(closed);
    close(kept);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: the started program did not inherit exactly the "
                "descriptor opened without O_CLOEXEC (status=%d)\n", status);
        return 1;
    }
    printf("PASS: a started program inherits only the descriptor opened "
           "without O_CLOEXEC\n");
    return 0;
}

/* The program that test_inheritance() starts: 0 if it inherited the second
 * descriptor and not the first. The first one's number is free again here, so
 * the runtime may have reused it: compare the files, not only the numbers. */
static int check_inherited(int closed, int kept) {
    struct stat closed_file, kept_file;
    if (fstat(kept, &kept_file) != 0) {
        fprintf(stderr, "FAIL: did not inherit the descriptor opened without "
                "O_CLOEXEC\n");
        return 1;
    }
    if (fstat(closed, &closed_file) == 0 &&
        closed_file.st_dev == kept_file.st_dev &&
        closed_file.st_ino == kept_file.st_ino) {
        fprintf(stderr, "FAIL: inherited the descriptor opened with "
                "O_CLOEXEC\n");
        return 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc == 3) return check_inherited(atoi(argv[1]), atoi(argv[2]));

    printf("--- close-on-exec tests ---\n");

    char wrapper[PATH_MAX];
    char link[64];
    snprintf(link, sizeof(link), "/proc/%d/exe", (int)getppid());
    ssize_t n = readlink(link, wrapper, sizeof(wrapper) - 1);
    if (n <= 0) {
        fprintf(stderr, "FAIL: readlink(%s): %s\n", link, strerror(errno));
        return 1;
    }
    wrapper[n] = '\0';

    /* If PPID binary is no termux-etc-* wrapper, the shell is wrapped. */
    const char *base = strrchr(wrapper, '/');
    base = base ? base + 1 : wrapper;
    if (strcmp(base, "termux-etc-seccomp") != 0 &&
        strcmp(base, "termux-etc-mount") != 0) {
        printf("SKIP: close-on-exec tests skipped (PPID binary is '%s', not a "
               "termux-etc-* wrapper; run from a fresh terminal to test this "
               "build)\n", base);
        return 0;
    }

    int rc = 0;
    rc |= test_descriptor_flag(O_CLOEXEC);
    rc |= test_descriptor_flag(0);
    rc |= test_inheritance(argv[0]);
    if (rc == 0) printf("--- all tests passed ---\n");
    return rc;
}
