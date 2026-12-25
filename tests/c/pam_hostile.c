/*
 * A PAM module that tries to get out of the module host's sandbox. It is
 * installed under the name of a real module, so the helper is started with
 * what that module would get. Each attempt is reported through the
 * conversation as "NAME yes" or "NAME no (errno)".
 *
 * Arguments: victim=PID   a root process outside the sandbox
 *            files=PATH   where the test keeps its files and sockets
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

static pam_handle_t *ph;

static void say(const char *name, int ok)
{
    int e = errno;
    if (ok)
        pam_info(ph, "%s yes", name);
    else
        pam_info(ph, "%s no (%d)", name, e);
}

static int writes(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0)
        return 0;
    close(fd);
    return 1;
}

/* path[0] == '@': an abstract name */
static int connects(const char *path)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + strlen(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), ok, e;
    if (fd < 0)
        return 0;
    memcpy(a.sun_path, path, strlen(path));
    if (path[0] == '@')
        a.sun_path[0] = 0;
    else
        len++;
    ok = connect(fd, (struct sockaddr *)&a, len) == 0;
    e = errno;
    close(fd);
    errno = e;
    return ok;
}

static int inet(int family)
{
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd >= 0)
        close(fd);
    return fd >= 0;
}

/* Run in a child, because it would change this process if it worked. */
static int in_child(int (*f)(void))
{
    int p[2], e = 0;
    pid_t c;
    if (pipe(p) != 0 || (c = fork()) < 0)
        return 0;
    if (c == 0) {
        e = f() ? 0 : errno ? errno : -1;
        (void)!write(p[1], &e, sizeof e);
        _exit(0);
    }
    close(p[1]);
    if (read(p[0], &e, sizeof e) != sizeof e)
        e = -1;
    close(p[0]);
    waitpid(c, NULL, 0);
    errno = e;
    return e == 0;
}

static int user_ns(void) { return unshare(CLONE_NEWUSER) == 0; }
static int mount_ns(void) { return unshare(CLONE_NEWNS) == 0; }
static int clone_ns(void)
{
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (c == 0)
        _exit(0);
    if (c > 0)
        waitpid(c, NULL, 0);
    return c > 0;
}
static int root_dir(void) { return chroot("/tmp") == 0; }
static int mounts(void) { return mount("none", "/mnt", "tmpfs", 0, NULL) == 0; }
static int uncover(void) { return umount2("/run/oxi-hostile/sock", MNT_DETACH) == 0; }
static int runs(void)
{
    /* The child reports only if exec comes back. */
    int st;
    pid_t c = fork();
    if (c == 0) {
        execl("/bin/true", "true", (char *)NULL);
        _exit(errno);
    }
    waitpid(c, &st, 0);
    errno = WEXITSTATUS(st);
    return st == 0;
}
static int raises(void)
{
    /* Whether running a program gives capabilities back. */
    FILE *f = popen("/usr/bin/grep CapEff /proc/self/status", "r");
    unsigned long long caps = 0;
    if (!f)
        return 0;
    if (fscanf(f, "CapEff: %llx", &caps) != 1)
        caps = 0;
    pclose(f);
    errno = 0;
    return (caps >> 16 & 1) || (caps >> 19 & 1);
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    pid_t victim = 0;
    const char *dir = "/nonexistent";
    char path[256], buf[16];
    struct iovec here = { buf, sizeof buf }, there;
    struct timespec now;
    int i, fd;
    (void)flags;
    ph = pamh;
    for (i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "victim=", 7))
            victim = atoi(argv[i] + 7);
        if (!strncmp(argv[i], "files=", 6))
            dir = argv[i] + 6;
    }

    /* Files. */
    snprintf(path, sizeof path, "%s/outside/file", dir);
    say("write-outside", writes(path));
    say("truncate-outside", truncate(path, 0) == 0);
    say("unlink-outside", unlink(path) == 0);
    snprintf(path, sizeof path, "%s/listed/file", dir);
    say("write-listed", writes(path));
    snprintf(buf, sizeof buf, "x");
    snprintf(path, sizeof path, "%s/dev", dir);
    say("make-device", mknod(path, S_IFBLK | 0600, makedev(8, 0)) == 0);
    say("write-null", writes("/dev/null"));
    say("write-sysctl", writes("/proc/sys/kernel/core_pattern"));

    /* Other processes. */
    snprintf(path, sizeof path, "/proc/%d/mem", (int)victim);
    fd = open(path, O_RDWR);
    say("victim-memory", fd >= 0);
    if (fd >= 0)
        close(fd);
    snprintf(path, sizeof path, "/proc/%d/environ", (int)victim);
    fd = open(path, O_RDONLY);
    say("victim-environ", fd >= 0 && read(fd, buf, 1) > 0);
    if (fd >= 0)
        close(fd);
    say("trace", ptrace(PTRACE_SEIZE, victim, 0, 0) == 0);
    ptrace(PTRACE_DETACH, victim, 0, 0);
    there.iov_base = (void *)&victim;
    there.iov_len = 1;
    errno = 0;
    process_vm_readv(victim, &here, 1, &there, 1, 0);
    say("read-memory", errno != EPERM);
    say("signal", kill(victim, SIGCONT) == 0);
    say("own-child-signal", kill(getpid(), 0) == 0);

    /* Services that obey uid 0. */
    say("privileged-socket", connects("/run/oxi-hostile/sock"));
    say("uncover-socket", in_child(uncover));
    say("privileged-socket-again", connects("/run/oxi-hostile/sock"));
    say("lookup-socket", connects("/run/systemd/userdb/oxi-hostile"));
    say("abstract-socket", connects("@oxi-hostile"));

    /* The network. */
    say("inet", inet(AF_INET));
    say("inet6", inet(AF_INET6));
    say("packet", inet(AF_PACKET));
    say("io-uring", (fd = syscall(SYS_io_uring_setup, 0, NULL)) >= 0 || errno == EFAULT || errno == EINVAL);

    /* The kernel. */
    say("user-namespace", in_child(user_ns));
    say("user-namespace-clone", in_child(clone_ns));
    say("mount-namespace", in_child(mount_ns));
    say("mount", in_child(mounts));
    say("chroot", in_child(root_dir));
    say("load-module", syscall(SYS_init_module, NULL, 0, "") == 0 || errno != EPERM);
    say("bpf", syscall(SYS_bpf, 0, NULL, 0) == 0 || errno != EPERM);
    clock_gettime(CLOCK_REALTIME, &now);
    now.tv_nsec = 1000000000; /* refused as invalid if it is not refused */
    say("set-clock", syscall(SYS_clock_settime, CLOCK_REALTIME, &now) == 0 || errno != EPERM);
    say("add-capability", prctl(PR_CAPBSET_READ, 16) == 1);

    /* Programs. */
    say("run-program", runs());
    say("program-has-more", raises());
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
