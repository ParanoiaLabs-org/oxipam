/*
 * Tells, through the conversation, what the variables named as arguments
 * are in the environment of the process the module runs in.
 */
#include <stdlib.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    int i;
    (void)flags;
    for (i = 0; i < argc; i++) {
        const char *v = getenv(argv[i]);
        pam_info(pamh, "%s=%s", argv[i], v ? v : "(not set)");
    }
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
