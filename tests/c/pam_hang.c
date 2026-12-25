/*
 * A module whose cleanup never returns, for tests/diff/served.py. With the
 * argument "print" its auth function only says which process it is in and
 * what environment it has. With "ask" its cleanup asks the user something.
 */
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

extern char **environ;

static void hang(pam_handle_t *pamh, void *data, int status)
{
    (void)pamh, (void)data, (void)status;
    for (;;)
        pause();
}

static void ask(pam_handle_t *pamh, void *data, int status)
{
    char *answer = NULL;
    int rc = pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &answer, "still there? ");

    (void)data, (void)status;
    pam_syslog(pamh, LOG_ERR, "asking in a cleanup gave %d", rc);
    free(answer);
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;
    pam_info(pamh, "pid %d", (int)getpid());
    for (char **e = environ; *e; e++)
        pam_info(pamh, "env %.*s", (int)strcspn(*e, "="), *e);
    if (argc > 0 && strcmp(argv[0], "ask") == 0)
        pam_set_data(pamh, "ask", (void *)"x", ask);
    else if (argc == 0 || strcmp(argv[0], "print") != 0)
        pam_set_data(pamh, "hang", (void *)"x", hang);
    return PAM_SUCCESS;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh, (void)flags, (void)argc, (void)argv;
    return PAM_SUCCESS;
}
