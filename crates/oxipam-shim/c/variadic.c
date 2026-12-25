/*
 * The four printf-style entry points of libpam.
 *
 * This is the only C in oxipam. Rust cannot define C-variadic functions on
 * a stable compiler, so these format the message and hand a plain string to
 * Rust. Nothing here looks at the handle.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct pam_handle pam_handle_t;

#define PAM_BUF_ERR 5

int oxipam_prompt_str(pam_handle_t *pamh, int style, char **response,
                      const char *msg);
void oxipam_syslog_str(const pam_handle_t *pamh, int priority,
                       const char *msg);

int pam_vprompt(pam_handle_t *pamh, int style, char **response,
                const char *fmt, va_list args)
{
    char *msg = NULL;
    int ret;

    if (response)
        *response = NULL;
    if (fmt == NULL || vasprintf(&msg, fmt, args) < 0)
        return PAM_BUF_ERR;
    ret = oxipam_prompt_str(pamh, style, response, msg);
    explicit_bzero(msg, strlen(msg));
    free(msg);
    return ret;
}

int pam_prompt(pam_handle_t *pamh, int style, char **response,
               const char *fmt, ...)
{
    va_list args;
    int ret;

    va_start(args, fmt);
    ret = pam_vprompt(pamh, style, response, fmt, args);
    va_end(args);
    return ret;
}

void pam_vsyslog(const pam_handle_t *pamh, int priority, const char *fmt,
                 va_list args)
{
    char *msg = NULL;
    int saved = errno;

    if (fmt == NULL)
        return;
    errno = saved; /* for %m */
    if (vasprintf(&msg, fmt, args) < 0)
        return;
    oxipam_syslog_str(pamh, priority, msg);
    free(msg);
    errno = saved;
}

void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    pam_vsyslog(pamh, priority, fmt, args);
    va_end(args);
}
