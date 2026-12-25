# pam_loginuid: what it does

Sources: `pam_loginuid(8)`; `proc(5)` on `/proc/[pid]/loginuid`;
`user_namespaces(7)`; the kernel's `linux/audit.h` and `audit(7)`
documentation of the audit netlink interface; and the compiled module of
Linux-PAM 1.7.3 run by `tests/diff/run.py` (`--only loginuid`,
`--only mod-tell`). "Observed" below means seen in those runs.

## Purpose (manual page)

The module sets the audit login uid of the process that was authenticated
to the uid of the PAM user, so that what the session does is attributed to
that login. It is meant for entry points (login, sshd, a display manager,
cron), not for su or sudo.

## Arguments

| Argument | Meaning |
|---|---|
| `require_auditd` | After setting the login uid, fail unless an audit daemon is running |
| anything else | Ignored, nothing logged (observed with `nonsense`, `debug`) |

## Functions

The module has three: acct_mgmt, open_session, close_session (observed:
those are the functions its library exports; the manual page names only
the session type).

| Function | Does |
|---|---|
| acct_mgmt | *Set the login uid* (below) |
| open_session | The same |
| close_session | Nothing; success (observed) |

## Set the login uid

The user is the PAM user; if no name is set the module asks for one with
libpam's default prompt (observed: `login:`).

If the name is not a known account: `PAM_SESSION_ERR`, and one log line at
priority *notice*: `error: login user-name 'NAME' does not exist`
(observed).

Otherwise the login uid of the calling process becomes the user's uid:

- Observed: from unset (4294967295) to the uid; unchanged and success when
  it already is that uid; overwritten when it was another uid (61000, then
  61017, then 0 in one process). The kernel can be configured to refuse a
  change once a login uid is set; a process whose login uid already is the
  right one must still get success there.
- Manual page: `PAM_IGNORE` when `/proc/self/loginuid` does not exist, or
  when the process runs inside a user namespace and the kernel does not
  allow the login uid to be written there.
- Manual page: any other error is `PAM_SESSION_ERR`.

With `require_auditd`, after the login uid was set: ask the kernel whether
an audit daemon is registered. If none is: one log line at priority *err*,
`required running auditd not detected`, and `PAM_SESSION_ERR`. Observed:
the login uid is set all the same. With a daemon running: success (manual
page; not observed, no audit daemon runs in the test sandbox).

## Not determined

- The log lines, if any, for errors other than the two above.
- Whether a kernel without audit support counts as "no audit daemon" under
  `require_auditd`. Choose the answer that does not let a login through
  that the administrator asked to have audited.

## Found by testing

By the implementer, from runs of the compiled modules of Linux-PAM 1.7.3
(nixpkgs) and 1.5.3 (Ubuntu) in `tests/diff/run.py`; the scenarios are
named, each also exists with `-auditd` for `require_auditd`. Both versions
behave alike in all of them. The test program got operations for this:
giving up a capability, moving into a user namespace, hiding `/proc`, and
having the kernel refuse it an audit socket.

The items above:

- **Log lines for other errors**, all at priority *err*, and all followed
  by a second line, `set_loginuid failed`, and `PAM_SESSION_ERR`:
  - `Cannot open /proc/self/loginuid: Permission denied` (the system's
    words for the error) when the file cannot be opened
    (`loginuid-dropped-root`);
  - `Error writing /proc/self/loginuid: Operation not permitted` when it
    can be opened and the kernel refuses the new value
    (`loginuid-fixed-change`: root without `CAP_AUDIT_CONTROL`, a login
    uid already set).

  When no user name can be had: `cannot determine user name` at priority
  *notice*, and `PAM_SESSION_ERR` (`loginuid-prompt-fails`).
- **A kernel without audit support under `require_auditd`** does *not*
  count as "no audit daemon" in the compiled module. Simulated: the
  kernel refuses the process an audit socket with each of the three errors
  that mean "not built in" (`EPROTONOSUPPORT`, `EINVAL`, `EAFNOSUPPORT`),
  with and without `/proc/self/loginuid` (`loginuid-no-audit-*`). The
  module returns what it would have returned without `require_auditd`
  (success, or `PAM_IGNORE` without the file) and logs nothing. So does a
  user namespace, where the kernel answers the question with
  `ECONNREFUSED` (`loginuid-user-namespace*-auditd`).

  **The code follows the compiled module here, not the description's
  advice to pick the stricter answer**, since the answer turned out to be
  observable and a stricter module would turn away logins that Linux-PAM
  lets in. It is one line to change:
  `Loginuid::auditd_is_there` in `crates/oxipam-core/src/modules/loginuid.rs`
  accepts `AUDITD_NO_AUDIT`; without that, a kernel without audit and a
  user namespace both fail `require_auditd`.

More than the description said, or other than it said:

- **The order of things.** The file is opened for reading and writing
  before its value is looked at: a process that may not write the file
  fails even when its login uid is the right one already
  (`loginuid-dropped-root-same`). With the file open, a value that is
  right already is left alone, and the audit session of the process stays
  the same (`loginuid-audit-session`); a kernel that refuses changes then
  does no harm (`loginuid-fixed-same`).
- **`PAM_IGNORE`.** Without the file (`loginuid-no-proc`). In a user
  namespace, whenever opening or writing fails, whatever the error: a
  login uid that is set (`loginuid-user-namespace-change`), a uid the
  namespace does not map (`loginuid-user-namespace-unmapped`), a file the
  process may not open (`loginuid-user-namespace-dropped-root`). Nothing
  is logged. A login uid that is not set yet can be written in a user
  namespace, and that is success (`loginuid-user-namespace`). A user
  namespace that maps every id to itself is not taken for one: the same
  refusal is an error there (`loginuid-user-namespace-identity`), which
  fits telling by `/proc/self/uid_map`, as the code does.
- **`require_auditd`** is checked after the login uid was set *and* after
  a `PAM_IGNORE`: without the file but with an audit system that has no
  daemon, the result is `PAM_SESSION_ERR` and the log line
  (`loginuid-no-proc-auditd`). It is not checked after an error: those end
  the call. A kernel that will not tell the process (`EPERM`, for want of
  `CAP_AUDIT_CONTROL`) counts as no daemon (`loginuid-fixed-same-auditd`).
- An unknown user is found before anything else is tried, `require_auditd`
  included (`loginuid-require-auditd-no-such-user`).

Not settled, and what the code does:

- **Reading the value fails** after the file was opened: the code goes on
  to write.
- **With an audit daemon running**, `require_auditd` succeeding is from
  the manual page only; none runs where the tests do.
- **A caller the daemon does not let effects through to** (an unprivileged
  one, section 5 of DESIGN.md) is not in the description at all. The
  module returns `PAM_IGNORE` for it, and with `require_auditd`
  `PAM_SESSION_ERR` and the log line, since nobody could be asked.
