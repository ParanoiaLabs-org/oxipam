#define _GNU_SOURCE
/*
 * pamtest: drive a PAM library through a scripted sequence of calls and
 * print everything an application can observe.
 *
 * The same binary is run against Linux-PAM and against the oxipam shim
 * (selected with LD_LIBRARY_PATH); the two transcripts must be identical.
 *
 * usage: pamtest SERVICE USER CONFDIR [--answers A1,A2,...] OP...
 *   USER and CONFDIR may be "-" for NULL.
 *
 * OPs:
 *   auth[:FLAGS] setcred[:FLAGS] acct[:FLAGS] open[:FLAGS] close[:FLAGS]
 *   chauthtok[:FLAGS]            FLAGS is a number (C syntax)
 *   set:ITEM=VALUE  set:ITEM     (no "=": set to NULL)
 *   get:ITEM
 *   putenv:STRING  getenv:NAME  envlist
 *   keyring        print this process's session keyring
 *   revoke-keyring revoke this process's session keyring, behind the
 *                  library's back, if it is a session's own ("_ses")
 *   loginuid       print this process's audit login uid
 *   auditsession   say whether this process's audit session changed
 *   ids            print this thread's real, effective and saved ids
 *   threadstate    print what a change of effective ids would have reset:
 *                  the dumpable flag and the parent-death signal
 *   drop-cap:N     give up capability N for good (bounding set too)
 *   userns:MAP     move into a new user namespace; MAP is the id map for
 *                  uids and gids alike, "INSIDE-OUTSIDE-COUNT,..."
 *   no-proc        move into a mount namespace where /proc is empty
 *   no-audit:ERRNO have the kernel refuse this process an audit socket
 *                  with ERRNO, as a kernel built without audit does
 *   limits         print this process's resource limits and priority
 *   procstate      print umask, groups and no_new_privs of this process
 *   delay:USEC
 *   sleep:MS           wait
 *   closefds           close every descriptor from 3 up
 *   reusefds:FILE      the same, then open FILE 16 times
 *   filesize:FILE      print the size of FILE
 *   fork-child-ends    fork; the child calls pam_end(PAM_DATA_SILENT) and
 *                      exits; the parent goes on
 *   fork-parent-exits  fork; the parent exits at once; the child goes on
 *   fork-both-go-on    fork; the child closes, opens and closes 20 sessions
 *                      while the parent does the same; then it exits
 *   become:UID[:MS]    drop to UID for good, as systemd's (sd-pam) does,
 *                      then sleep MS milliseconds
 *   end[:STATUS]                 (implicit at the end)
 *   ITEM: service user tty rhost ruser user_prompt xdisplay authtok_type
 *         authtok oldauthtok
 */
#include <security/pam_appl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/socket.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

static char *answers[64];
static int n_answers, next_answer;
static int conv_fail_after = -1;

static int conv(int num_msg, const struct pam_message **msg,
                struct pam_response **resp, void *appdata)
{
    struct pam_response *r;
    int i;

    (void)appdata;
    if (num_msg <= 0)
        return PAM_CONV_ERR;
    r = calloc((size_t)num_msg, sizeof(*r));
    if (!r)
        return PAM_BUF_ERR;
    for (i = 0; i < num_msg; i++) {
        printf("  CONV style=%d text=[%s]\n", msg[i]->msg_style,
               msg[i]->msg ? msg[i]->msg : "(null)");
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF ||
            msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            if (conv_fail_after >= 0 && next_answer >= conv_fail_after) {
                printf("  CONV fails\n");
                free(r);
                return PAM_CONV_ERR;
            }
            if (next_answer < n_answers) {
                r[i].resp = strdup(answers[next_answer++]);
            } else {
                r[i].resp = strdup("");
            }
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

static void delay_fn(int status, unsigned usec, void *appdata)
{
    (void)appdata;
    /* The delay is randomised; print only what must agree. */
    printf("  FAILDELAY status=%d nonzero=%d\n", status, usec > 0);
}

static int item_no(const char *name)
{
    static const struct { const char *n; int v; } t[] = {
        {"service", PAM_SERVICE}, {"user", PAM_USER}, {"tty", PAM_TTY},
        {"rhost", PAM_RHOST}, {"ruser", PAM_RUSER},
        {"user_prompt", PAM_USER_PROMPT}, {"xdisplay", PAM_XDISPLAY},
        {"authtok_type", PAM_AUTHTOK_TYPE}, {"authtok", PAM_AUTHTOK},
        {"oldauthtok", PAM_OLDAUTHTOK}, {"bogus", 99},
    };
    size_t i;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (!strcmp(t[i].n, name))
            return t[i].v;
    return -1;
}

static void report(pam_handle_t *pamh, const char *what, int rc)
{
    printf("%s -> %d (%s)\n", what, rc, pam_strerror(pamh, rc));
}

int main(int argc, char **argv)
{
    static struct pam_conv pc = { conv, NULL };
    pam_handle_t *pamh = NULL;
    const char *service, *user, *confdir;
    int i, rc, ended = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 4) {
        fprintf(stderr, "usage: pamtest SERVICE USER CONFDIR [--answers a,b] [--ruid N] OP...\n");
        return 2;
    }
    service = argv[1];
    user = strcmp(argv[2], "-") ? argv[2] : NULL;
    confdir = strcmp(argv[3], "-") ? argv[3] : NULL;
    i = 4;
    while (i < argc && !strncmp(argv[i], "--", 2)) {
        if (!strcmp(argv[i], "--answers") && i + 1 < argc) {
            char *tok, *save = NULL;
            for (tok = strtok_r(argv[i + 1], ",", &save); tok && n_answers < 64;
                 tok = strtok_r(NULL, ",", &save))
                answers[n_answers++] = tok;
            i += 2;
        } else if (!strcmp(argv[i], "--conv-fail-after") && i + 1 < argc) {
            conv_fail_after = atoi(argv[i + 1]);
            i += 2;
        } else if (!strcmp(argv[i], "--ruid") && i + 1 < argc) {
            /* Become what a setuid-root program is: someone's real uid,
             * root's effective uid. Modules decide by getuid() who asks. */
            uid_t r = (uid_t)strtoul(argv[i + 1], NULL, 10);
            if (setresuid(r, 0, 0) != 0) {
                perror("setresuid");
                return 2;
            }
            i += 2;
        } else {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }

    if (confdir)
        rc = pam_start_confdir(service, user, &pc, confdir, &pamh);
    else
        rc = pam_start(service, user, &pc, &pamh);
    report(NULL, "start", rc);
    if (rc != PAM_SUCCESS)
        return 0;
    pam_set_item(pamh, PAM_FAIL_DELAY, (const void *)delay_fn);

    for (; i < argc; i++) {
        char *op = argv[i];
        char *arg = strchr(op, ':');
        int flags = 0;

        /* After pam_end only the checks that need no handle. */
        if (ended && strncmp(op, "filesize", 8))
            break;

        if (arg)
            *arg++ = '\0';
        if (!strcmp(op, "auth") || !strcmp(op, "setcred") || !strcmp(op, "acct") ||
            !strcmp(op, "open") || !strcmp(op, "close") || !strcmp(op, "chauthtok")) {
            if (arg)
                flags = (int)strtol(arg, NULL, 0);
            if (!strcmp(op, "auth"))
                rc = pam_authenticate(pamh, flags);
            else if (!strcmp(op, "setcred"))
                rc = pam_setcred(pamh, flags);
            else if (!strcmp(op, "acct"))
                rc = pam_acct_mgmt(pamh, flags);
            else if (!strcmp(op, "open"))
                rc = pam_open_session(pamh, flags);
            else if (!strcmp(op, "close"))
                rc = pam_close_session(pamh, flags);
            else
                rc = pam_chauthtok(pamh, flags);
            report(pamh, op, rc);
        } else if (!strcmp(op, "set") && arg) {
            char *val = strchr(arg, '=');
            char label[128];
            if (val)
                *val++ = '\0';
            rc = pam_set_item(pamh, item_no(arg), val);
            snprintf(label, sizeof(label), "set %s", arg);
            report(pamh, label, rc);
        } else if (!strcmp(op, "get") && arg) {
            const void *v = (const void *)"<untouched>";
            rc = pam_get_item(pamh, item_no(arg), &v);
            printf("get %s -> %d [%s]\n", arg, rc, v ? (const char *)v : "(null)");
        } else if (!strcmp(op, "putenv") && arg) {
            report(pamh, "putenv", pam_putenv(pamh, arg));
        } else if (!strcmp(op, "getenv") && arg) {
            const char *v = pam_getenv(pamh, arg);
            printf("getenv %s -> [%s]\n", arg, v ? v : "(null)");
        } else if (!strcmp(op, "keyring")) {
            /* This process's session keyring: whose it is, whether it is
             * another one than when last asked, and what is in it. */
            static long last;
            char text[256];
            int keys[64];
            long i, n, id = syscall(SYS_keyctl, 0L, -3L, 0L);
            long user = syscall(SYS_keyctl, 0L, -4L, 0L);
            printf("keyring:");
            if (id < 0 || (n = syscall(SYS_keyctl, 6L, id, text, sizeof text)) < 0) {
                printf(" errno %d\n", errno);
            } else {
                printf(" %s, %s, holds", !last ? "first look" : last == id ? "the same" : "another", text);
                n = syscall(SYS_keyctl, 11L, id, keys, sizeof keys) / (long)sizeof keys[0];
                for (i = 0; i < n; i++) {
                    if (keys[i] == user)
                        printf(" the user keyring,");
                    if (syscall(SYS_keyctl, 6L, (long)keys[i], text, sizeof text) > 0)
                        printf(" %s", text);
                }
                printf("\n");
                last = id;
            }
        } else if (!strcmp(op, "revoke-keyring")) {
            /* What a program, or the user with keyctl(1), may do to the
             * session keyring while a session is open. */
            char text[256];
            long id = syscall(SYS_keyctl, 0L, -3L, 0L);
            size_t len = 0;
            /* Only a keyring made for a session ("_ses"): the user's
             * default one belongs to every process of the user on this
             * machine and would stay revoked after the test. */
            if (id >= 0 && syscall(SYS_keyctl, 6L, id, text, sizeof text) > 0)
                len = strlen(text);
            if (len < 5 || strcmp(text + len - 5, ";_ses"))
                printf("revoke-keyring: not a session's own keyring\n");
            else
                printf("revoke-keyring -> %d\n", syscall(SYS_keyctl, 3L, id) < 0 ? errno : 0);
        } else if (!strcmp(op, "auditsession")) {
            /* The kernel starts a new audit session whenever the login
             * uid is written, even with the value it has. The number
             * differs from run to run; whether it changed does not. */
            static char last[32];
            char text[32] = "";
            int fd = open("/proc/self/sessionid", O_RDONLY);
            ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
            if (fd >= 0)
                close(fd);
            if (n < 0)
                printf("auditsession: errno %d\n", errno);
            else if (!strcmp(text, "4294967295"))
                printf("auditsession: none\n");
            else {
                printf("auditsession: %s\n", !last[0] ? "first look" : !strcmp(last, text) ? "the same" : "another");
                strcpy(last, text);
            }
        } else if (!strcmp(op, "ids")) {
            uid_t ru, eu, su;
            gid_t rg, eg, sg;
            getresuid(&ru, &eu, &su);
            getresgid(&rg, &eg, &sg);
            printf("ids: uid %u/%u/%u gid %u/%u/%u\n", (unsigned)ru, (unsigned)eu, (unsigned)su,
                   (unsigned)rg, (unsigned)eg, (unsigned)sg);
        } else if (!strcmp(op, "threadstate")) {
            /* Asked for once, the parent-death signal stays until the
             * kernel sees the effective ids change. */
            static int asked;
            int sig = -1;
            if (!asked++)
                prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0);
            prctl(PR_GET_PDEATHSIG, &sig, 0, 0, 0);
            printf("threadstate: dumpable=%d pdeathsig=%d\n", prctl(PR_GET_DUMPABLE, 0, 0, 0, 0), sig);
        } else if (!strcmp(op, "drop-cap") && arg) {
            /* Root without one capability, as in a container or a unit
             * with a reduced bounding set. */
            struct { unsigned version; int pid; } hdr = { 0x20080522, 0 };
            struct { unsigned effective, permitted, inheritable; } data[2];
            unsigned cap = (unsigned)strtoul(arg, NULL, 10) % 64;
            rc = prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
            if (rc == 0 && (rc = (int)syscall(SYS_capget, &hdr, data)) == 0) {
                data[cap / 32].effective &= ~(1u << (cap % 32));
                data[cap / 32].permitted &= ~(1u << (cap % 32));
                data[cap / 32].inheritable &= ~(1u << (cap % 32));
                rc = (int)syscall(SYS_capset, &hdr, data);
            }
            printf("drop-cap %u -> %d\n", cap, rc ? errno : 0);
        } else if (!strcmp(op, "userns") && arg) {
            /* A container's view: a user namespace with the given ids
             * mapped. The map is written by a helper that stays outside,
             * since only from there may more than one's own id be mapped. */
            int ready[2], done[2], status = 0, bad = 0;
            pid_t me = getpid(), helper;
            char c = 0;
            fflush(stdout);
            if (pipe(ready) || pipe(done)) {
                perror("pipe");
                return 2;
            }
            helper = fork();
            if (helper == 0) {
                char path[64], map[256] = "", *tok, *save = NULL;
                const char *files[] = { "uid_map", "gid_map" };
                size_t f;
                close(ready[1]);
                for (tok = strtok_r(arg, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
                    unsigned long in, out_, n;
                    if (sscanf(tok, "%lu-%lu-%lu", &in, &out_, &n) == 3)
                        snprintf(map + strlen(map), sizeof map - strlen(map), "%lu %lu %lu\n", in, out_, n);
                }
                if (read(ready[0], &c, 1) != 1 || c != 'y')
                    _exit(3);
                for (f = 0; f < 2; f++) {
                    int fd;
                    snprintf(path, sizeof path, "/proc/%d/%s", (int)me, files[f]);
                    fd = open(path, O_WRONLY);
                    if (fd < 0 || write(fd, map, strlen(map)) != (ssize_t)strlen(map))
                        _exit(4);
                    close(fd);
                }
                _exit(0);
            }
            close(ready[0]);
            close(done[0]);
            close(done[1]);
            if (unshare(CLONE_NEWUSER) != 0) {
                bad = errno;
                c = 'n';
            } else {
                c = 'y';
            }
            if (write(ready[1], &c, 1) != 1)
                bad = bad ? bad : errno;
            close(ready[1]);
            waitpid(helper, &status, 0);
            if (!bad && !(WIFEXITED(status) && WEXITSTATUS(status) == 0))
                bad = -1;
            printf("userns -> %d\n", bad);
        } else if (!strcmp(op, "no-proc")) {
            /* What a kernel without audit looks like to a module: no
             * /proc/self/loginuid. Everything else in /proc goes too. */
            rc = unshare(CLONE_NEWNS) || mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
                 mount("none", "/proc", "tmpfs", 0, NULL);
            printf("no-proc -> %d\n", rc ? errno : 0);
        } else if (!strcmp(op, "no-audit") && arg) {
            /* socket(AF_NETLINK, ..., NETLINK_AUDIT) fails from here on. */
            unsigned e = (unsigned)strtoul(arg, NULL, 10);
            struct sock_filter filter[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 5),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 3),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9 /* NETLINK_AUDIT */, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (e & SECCOMP_RET_DATA)),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            };
            struct sock_fprog prog = { sizeof filter / sizeof filter[0], filter };
            rc = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
            printf("no-audit %u -> %d\n", e, rc ? errno : 0);
        } else if (!strcmp(op, "loginuid")) {
            /* This process's audit login uid. */
            char text[32] = "";
            int fd = open("/proc/self/loginuid", O_RDONLY);
            ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
            if (fd >= 0)
                close(fd);
            if (n < 0)
                printf("loginuid: errno %d\n", errno);
            else
                printf("loginuid: %s\n", text);
        } else if (!strcmp(op, "limits")) {
            /* What a module such as pam_limits did to this very process. */
            int r;
            printf("limits:");
            for (r = 0; r < 16; r++) {
                struct rlimit l;
                if (getrlimit(r, &l) == 0)
                    printf(" %d=%llu/%llu", r, (unsigned long long)l.rlim_cur,
                           (unsigned long long)l.rlim_max);
            }
            errno = 0;
            printf(" prio=%d\n", getpriority(PRIO_PROCESS, 0));
        } else if (!strcmp(op, "procstate")) {
            gid_t groups[64];
            int n = getgroups(64, groups), g;
            mode_t m = umask(0);
            umask(m);
            printf("procstate: umask=%03o nnp=%d groups=", (unsigned)m,
                   prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
            for (g = 0; g < n; g++)
                printf("%s%u", g ? "," : "", (unsigned)groups[g]);
            printf("\n");
        } else if (!strcmp(op, "envlist")) {
            char **env = pam_getenvlist(pamh), **e;
            printf("envlist:");
            for (e = env; e && *e; e++) {
                printf(" [%s]", *e);
                free(*e);
            }
            printf("\n");
            free(env);
        } else if (!strcmp(op, "delay") && arg) {
            report(pamh, "delay", pam_fail_delay(pamh, (unsigned)strtoul(arg, NULL, 0)));
        } else if (!strcmp(op, "sleep") && arg) {
            fflush(stdout);
            usleep((useconds_t)strtoul(arg, NULL, 0) * 1000);
        } else if (!strcmp(op, "closefds")) {
            /* What some daemons do before starting a child: close every
             * descriptor they do not know about. Linux-PAM keeps none open
             * between calls, so nothing may depend on one staying open. */
            fflush(stdout);
            close_range(3, ~0U, 0);
            printf("closed descriptors\n");
        } else if (!strcmp(op, "reusefds") && arg) {
            /* The same, and then the numbers are taken by the program's
             * own file. Nothing must be written to it by the library. */
            int k;
            fflush(stdout);
            close_range(3, ~0U, 0);
            for (k = 0; k < 16; k++)
                if (open(arg, O_WRONLY | O_CREAT | O_APPEND, 0600) < 0)
                    perror("open");
            printf("descriptors reused\n");
        } else if (!strcmp(op, "filesize") && arg) {
            struct stat st;
            if (stat(arg, &st) == 0)
                printf("filesize -> %ld\n", (long)st.st_size);
            else
                printf("filesize -> none\n");
        } else if (!strcmp(op, "fork-child-ends")) {
            /* What login and su do: the child that will become the user's
             * shell drops its copy of the handle without running cleanups;
             * the parent keeps the session. */
            pid_t child;
            int status = 0;
            fflush(stdout);
            child = fork();
            if (child == 0) {
                rc = pam_end(pamh, PAM_SUCCESS | PAM_DATA_SILENT);
                printf("child end -> %d\n", rc);
                fflush(stdout);
                _exit(0);
            }
            waitpid(child, &status, 0);
            printf("child exited %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        } else if (!strcmp(op, "fork-parent-exits")) {
            /* What systemd does: the parent goes away (it execs the
             * service) and a child stays behind to close the session. */
            pid_t parent = getpid();
            fflush(stdout);
            if (fork() != 0)
                _exit(0);
            while (getppid() == parent)
                usleep(1000);
            /* Long enough for anyone watching the parent's connection to
             * notice that it is gone. */
            usleep(50000);
            printf("parent gone\n");
        } else if (!strcmp(op, "fork-both-go-on")) {
            int i, bad = 0, status = 0;
            pid_t child;
            fflush(stdout);
            child = fork();
            for (i = 0; i < 20; i++) {
                bad += pam_close_session(pamh, 0) != PAM_SUCCESS;
                bad += pam_open_session(pamh, 0) != PAM_SUCCESS;
            }
            if (child == 0) {
                bad += pam_end(pamh, PAM_DATA_SILENT) != PAM_SUCCESS;
                _exit(bad);
            }
            waitpid(child, &status, 0);
            printf("failures: %d here, %d in the child\n", bad, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        } else if (!strcmp(op, "become")) {
            const char *ms = arg ? strchr(arg, ':') : NULL;
            uid_t uid = (uid_t)strtoul(arg ? arg : "0", NULL, 10);
            rc = setgroups(0, NULL) || setresgid(uid, uid, uid) || setresuid(uid, uid, uid);
            printf("become %u -> %d\n", (unsigned)uid, rc);
            if (ms)
                usleep((useconds_t)strtoul(ms + 1, NULL, 10) * 1000);
        } else if (!strcmp(op, "end")) {
            rc = pam_end(pamh, arg ? (int)strtol(arg, NULL, 0) : PAM_SUCCESS);
            printf("end -> %d\n", rc);
            ended = 1;
        } else {
            fprintf(stderr, "unknown op %s\n", op);
            return 2;
        }
    }
    if (!ended) {
        rc = pam_end(pamh, PAM_SUCCESS);
        printf("end -> %d\n", rc);
    }
    return 0;
}
