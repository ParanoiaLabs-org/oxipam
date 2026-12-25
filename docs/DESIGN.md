# oxipam design

Working name: **oxipam**. A drop-in replacement for Linux-PAM whose engine is
written in Rust and runs outside the application's process.

Everything in section 3 and 4 was read from the Linux-PAM sources
(1.5.3, what Ubuntu 24.04 ships, and 1.7.3, what nixpkgs ships in
December 2026), not from memory. The exported symbol map and the dispatch
loop are identical in both versions.

## 1. What we are replacing, and where the risk is

Linux-PAM is a C library (`libpam.so.0`) that every login-ish program links:
sshd, sudo, su, login, cron, display managers, screen lockers. On each
`pam_start` it parses `/etc/pam.d/<service>` and `dlopen`s every listed
`pam_*.so` into the application's own address space. So:

- every PAM module, and every library a module pulls in, runs inside sshd
  and inside setuid-root sudo, with their memory and privileges;
- the password, in clear text, sits in the application's heap;
- nothing but the application enforces the order "authenticate, then check
  the account, then open the session".

## 2. Shape

```
 application (sshd, sudo, ...)            oxipamd (root, small, Rust)
 ┌───────────────────────────┐           ┌──────────────────────────────────┐
 │ libpam.so.0  (shim)       │  unix     │ peer credentials (SO_PEERCRED)   │
 │  - same C ABI             │  socket   │ policy: who may ask for what     │
 │  - keeps items + env      │◄─────────►│ pam.d parser                     │
 │  - runs the app's conv()  │ framed    │ stack evaluator (pure function)  │
 │  - applies process        │ messages  │ typestate transaction            │
 │    effects it is handed   │           │ native modules (Rust crates)     │
 └───────────────────────────┘           │ legacy host ──► helper process   │
                                         └──────────────────────────────────┘
```

Three pieces of code can touch an authentication:

1. **The shim**, `libpam.so.0` (plus `libpam_misc.so.0`). It exports exactly
   the Linux-PAM symbols with the same symbol versions. It holds no policy:
   it forwards the six stack calls to the daemon, answers conversation
   requests by calling the application's `conv` callback, keeps a local copy
   of items and environment so `pam_get_item`/`pam_getenv` return stable
   pointers, and applies a closed list of *process effects* (section 6).
   Rust `cdylib`; `unsafe` only at the C boundary; one small C file for the
   two variadic entry points, because Rust cannot define C-variadic functions
   on stable (checked on rustc 1.97).
2. **The daemon**, `oxipamd`. All crates it is built from are
   `#![forbid(unsafe_code)]`. It reads the same `/etc/pam.d` files, evaluates
   the stack with the same algorithm as `_pam_dispatch_aux`, and runs modules.
3. **Modules.** Native modules are Rust crates compiled into the daemon.
   A module with no native port runs in a separate helper process (section 8).

A second client, the **typed Rust client** (`oxipam-client`), is for new
programs: it speaks the wire protocol directly, has no C in it, and encodes
the legal call order in types (section 7).

### What changes compared with the first sketch

- **Process effects.** Several stock modules change the *calling process*:
  `pam_limits` (setrlimit), `pam_loginuid` (/proc/self/loginuid),
  `pam_umask`, `pam_keyinit` (session keyring), `pam_group` (setgroups),
  `pam_namespace`, `pam_selinux`. Out of process, those calls would hit the
  daemon, not the application. So the daemon never performs them; it returns
  a typed, closed list of effects and the shim applies them in the caller.
  The effect list is the only thing the daemon can make the shim *do*.
- **`pam_systemd` must be native.** It registers the calling PID with logind.
  Run in a helper it would register the helper. A native port passes the
  application's PID (from the socket's peer credentials) to logind and hands
  the session fd back to the shim to hold.
- **Policy at the socket.** A privileged daemon that anyone can ask to run a
  stack is a new attack surface, so the daemon decides by peer credentials
  what a caller may do (section 5). Classic PAM gets this for free because
  modules run with the caller's privileges.
- **Fork.** Applications fork with a live handle (login, sshd). A forked
  child detects the PID change, opens its own connection and re-attaches to
  the transaction with a secret token.

## 3. The ABI we match

### 3.1 Application interface (`<security/pam_appl.h>`, `_pam_types.h`)

| Symbol | Version node | Signature |
|---|---|---|
| `pam_start` | LIBPAM_1.0 | `int (const char *service, const char *user, const struct pam_conv *conv, pam_handle_t **pamh)` |
| `pam_start_confdir` | LIBPAM_1.4 | `int (const char *service, const char *user, const struct pam_conv *conv, const char *confdir, pam_handle_t **pamh)` |
| `pam_end` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int pam_status)` |
| `pam_authenticate` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_setcred` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_acct_mgmt` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_open_session` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_close_session` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_chauthtok` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int flags)` |
| `pam_set_item` | LIBPAM_1.0 | `int (pam_handle_t *pamh, int item_type, const void *item)` |
| `pam_get_item` | LIBPAM_1.0 | `int (const pam_handle_t *pamh, int item_type, const void **item)` |
| `pam_strerror` | LIBPAM_1.0 | `const char *(pam_handle_t *pamh, int errnum)` |
| `pam_putenv` | LIBPAM_1.0 | `int (pam_handle_t *pamh, const char *name_value)` |
| `pam_getenv` | LIBPAM_1.0 | `const char *(pam_handle_t *pamh, const char *name)` |
| `pam_getenvlist` | LIBPAM_1.0 | `char **(pam_handle_t *pamh)` |
| `pam_fail_delay` | LIBPAM_1.0 | `int (pam_handle_t *pamh, unsigned int musec_delay)` |

Structures (layout is part of the ABI; x86_64 and aarch64 LP64):

```c
struct pam_message  { int msg_style; const char *msg; };        /* 16 bytes, ptr at 8 */
struct pam_response { char *resp; int resp_retcode; };          /* 16 bytes */
struct pam_conv     { int (*conv)(int num_msg, const struct pam_message **msg,
                                  struct pam_response **resp, void *appdata_ptr);
                      void *appdata_ptr; };                     /* 16 bytes */
struct pam_xauth_data { int namelen; char *name; int datalen; char *data; };
```

`pam_handle_t` is opaque to applications and modules.

Return codes 0..31 (`_PAM_RETURN_VALUES` = 32): SUCCESS 0, OPEN_ERR 1,
SYMBOL_ERR 2, SERVICE_ERR 3, SYSTEM_ERR 4, BUF_ERR 5, PERM_DENIED 6,
AUTH_ERR 7, CRED_INSUFFICIENT 8, AUTHINFO_UNAVAIL 9, USER_UNKNOWN 10,
MAXTRIES 11, NEW_AUTHTOK_REQD 12, ACCT_EXPIRED 13, SESSION_ERR 14,
CRED_UNAVAIL 15, CRED_EXPIRED 16, CRED_ERR 17, NO_MODULE_DATA 18,
CONV_ERR 19, AUTHTOK_ERR 20, AUTHTOK_RECOVERY_ERR 21, AUTHTOK_LOCK_BUSY 22,
AUTHTOK_DISABLE_AGING 23, TRY_AGAIN 24, IGNORE 25, ABORT 26,
AUTHTOK_EXPIRED 27, MODULE_UNKNOWN 28, BAD_ITEM 29, CONV_AGAIN 30,
INCOMPLETE 31.

Flags: SILENT 0x8000, DISALLOW_NULL_AUTHTOK 0x1, ESTABLISH_CRED 0x2,
DELETE_CRED 0x4, REINITIALIZE_CRED 0x8, REFRESH_CRED 0x10,
CHANGE_EXPIRED_AUTHTOK 0x20; module-only PRELIM_CHECK 0x4000,
UPDATE_AUTHTOK 0x2000; data cleanup DATA_REPLACE 0x20000000,
DATA_SILENT 0x40000000.

Items: SERVICE 1, USER 2, TTY 3, RHOST 4, CONV 5, AUTHTOK 6, OLDAUTHTOK 7,
RUSER 8, USER_PROMPT 9, FAIL_DELAY 10, XDISPLAY 11, XAUTHDATA 12,
AUTHTOK_TYPE 13.

Message styles: PROMPT_ECHO_OFF 1, PROMPT_ECHO_ON 2, ERROR_MSG 3,
TEXT_INFO 4, RADIO_TYPE 5, BINARY_PROMPT 7. Limits: MAX_NUM_MSG 32,
MAX_MSG_SIZE 512, MAX_RESP_SIZE 512.

Ownership rules that are part of the contract:

- `pam_get_item`, `pam_getenv` return pointers into the handle. They stay
  valid until that item or variable is next changed, or `pam_end`.
- `pam_getenvlist` returns a `malloc`ed, NULL-terminated array of `malloc`ed
  strings; the caller frees each string and the array.
- The conversation callback returns a `malloc`ed array of `num_msg`
  `struct pam_response`, each `resp` `malloc`ed or NULL. The library (here:
  the shim) frees them, after overwriting the strings.
- `msg` is passed "Linux style": `msg` points to an array of `num_msg`
  pointers, each to one `struct pam_message`. We also make the array of
  structs contiguous, so a Solaris-style callback (`(*msg)[i]`) works too.
- Applications may not read or set AUTHTOK / OLDAUTHTOK (`PAM_BAD_ITEM`).
  In oxipam they never reach the application's memory at all.
- `pam_start` lower-cases the service name and keeps only the part after the
  last `/`.

### 3.2 Module interface (`pam_modules.h`, `pam_ext.h`, `pam_modutil.h`)

Needed in the same library because third-party modules link `libpam.so.0`
for it, and a few applications call parts of it.

| Symbol | Version node |
|---|---|
| `pam_set_data`, `pam_get_data`, `pam_get_user` | LIBPAM_1.0 |
| `pam_prompt`, `pam_vprompt`, `pam_syslog`, `pam_vsyslog` | LIBPAM_EXTENSION_1.0 |
| `pam_get_authtok` | LIBPAM_EXTENSION_1.1 |
| `pam_get_authtok_noverify`, `pam_get_authtok_verify` | LIBPAM_EXTENSION_1.1.1 |
| `pam_modutil_getpwnam`, `_getpwuid`, `_getgrnam`, `_getgrgid`, `_getspnam`, `_user_in_group_{nam_nam,nam_gid,uid_nam,uid_gid}`, `_getlogin`, `_read`, `_write` | LIBPAM_MODUTIL_1.0 |
| `pam_modutil_audit_write` | LIBPAM_MODUTIL_1.1 |
| `pam_modutil_drop_priv`, `pam_modutil_regain_priv` | LIBPAM_MODUTIL_1.1.3 |
| `pam_modutil_sanitize_helper_fds` | LIBPAM_MODUTIL_1.1.9 |
| `pam_modutil_search_key` | LIBPAM_MODUTIL_1.3.2 |
| `pam_modutil_check_user_in_passwd` | LIBPAM_MODUTIL_1.4.1 |

Module entry points, resolved by `dlsym` in the module:
`pam_sm_authenticate`, `pam_sm_setcred`, `pam_sm_acct_mgmt`,
`pam_sm_open_session`, `pam_sm_close_session`, `pam_sm_chauthtok`, all
`int (pam_handle_t *pamh, int flags, int argc, const char **argv)`.

### 3.3 `libpam_misc.so.0` (LIBPAM_MISC_1.0)

`misc_conv`, `pam_misc_paste_env`, `pam_misc_drop_env`, `pam_misc_setenv`,
`pam_binary_handler_fn`, `pam_binary_handler_free`, and the data symbols
`pam_misc_conv_warn_time`, `pam_misc_conv_die_time`,
`pam_misc_conv_warn_line`, `pam_misc_conv_die_line`, `pam_misc_conv_died`.
util-linux `login` and `su` use `misc_conv`.

### 3.4 `libpamc.so.0` (LIBPAMC_1.0)

`pamc_start`, `pamc_end`, `pamc_load`, `pamc_converse`, `pamc_disable`,
`pamc_list_agents`. Almost nothing uses it. Not planned; a stub library can
be shipped if a consumer turns up.

## 4. The behaviour we match

### 4.1 Finding and reading configuration

- Service file search order: `<confdir>/<service>` if `pam_start_confdir`
  was used; otherwise `/etc/pam.d/<service>`, then `/usr/lib/pam.d/<service>`
  (and a vendor directory if compiled in). If none of the directories exist,
  `/etc/pam.conf` (with a leading service column).
- The file for the service **and** the file `other` are both read. For each
  of the six stacks, the `other` entries are used only if the service has no
  entry of that kind.
- `#` starts a comment; a trailing `\` joins the next line (the backslash
  becomes a space). 1.5.3 limits a logical line to 1024 bytes and fails
  `pam_start` with `PAM_ABORT` beyond that; 1.7.3 has no limit. We follow
  1.7.3 (`libpam_internal/pam_line.c`).
- Fields: `[-]type control module-path [args...]`. `type` is auth, account,
  session, password (case-insensitive). A leading `-` only means "do not log
  if the module is missing"; the entry is still installed and returns
  `PAM_MODULE_UNKNOWN` when dispatched, like any other missing module.
- Tokens are split on space, tab, newline. A token that starts with `[` runs
  to the next `]`; the brackets are removed; `\]` inside becomes `]`.
- `control`: required, requisite, sufficient, optional, include, substack,
  or `[value=action ...]`.

  | keyword | success, new_authtok_reqd | ignore | everything else |
  |---|---|---|---|
  | required | ok | ignore | bad |
  | requisite | ok | ignore | die |
  | sufficient | done | ignore | ignore |
  | optional | ok | ignore | ignore |

  In the bracket form each `value` is one of the 32 return-code names or
  `default`; each `action` is ignore, ok, done, bad, die, reset or a positive
  jump count. Unlisted values default to bad. A parse error makes every
  value bad. Names are matched by prefix in table order, as the C code does.
- `include file`: splice in the lines of the same type from `file`, at the
  same stack level. `substack file`: the same one level deeper, preceded by
  a marker entry. At most 16 nested inclusions (1.7.3 counts includes and
  substacks together; 1.5.3 counted only substack depth). A failed include
  becomes a must-fail entry.
- Debian and Ubuntu patch in `@include file`, which splices every type.
  Supported in the `debian` flavor (section 4.4).
- An `auth` line creates two entries, one for `pam_sm_authenticate` and one
  for `pam_sm_setcred`; a `session` line creates open and close entries. The
  second entry shares the first one's cached return value.
- A missing module becomes a faulty entry: its function is absent and it
  returns `PAM_MODULE_UNKNOWN` when dispatched. A malformed
  line becomes a must-fail entry returning `PAM_PERM_DENIED`.

### 4.2 Evaluating a stack (`_pam_dispatch_aux`)

State: `status` (starts PERM_DENIED), `impression` (UNDEF, POSITIVE or
NEGATIVE), saved `(impression, status)` per substack level. For each entry,
in order:

1. On entering a deeper level, save the state for that level.
2. Substack markers are skipped. Must-fail entries yield PERM_DENIED. A
   missing function yields MODULE_UNKNOWN. Otherwise the module runs.
3. INCOMPLETE suspends the walk; the next call of the same function resumes
   at the same entry.
4. The action is looked up by the **cached** return value: for authenticate,
   acct_mgmt, open_session and chauthtok that is this run's value, which is
   also recorded; for setcred and close_session it is the value recorded
   when the paired authenticate/open_session entry ran ("frozen chain"),
   falling back to the current value if nothing was recorded. A value
   outside 0..31 is treated as PERM_DENIED with action bad.
5. Actions:
   - **reset**: restore the state saved for this level.
   - **ok / done**: if impression is UNDEF, or POSITIVE with status SUCCESS,
     then (unless the value is IGNORE and differs from the cached value) set
     impression POSITIVE and status to the value. `done` with a POSITIVE
     impression ends the current level.
   - **bad / die**: if impression is not NEGATIVE, set it NEGATIVE and
     status to the value (PERM_DENIED if the value is IGNORE). `die` ends
     the current level.
   - **ignore**: nothing.
   - **jump N**: in a frozen chain, first apply the ok rule. Then skip the
     next N entries of this level, counting a whole substack as one. If
     fewer than N remain, that is "bad jump": NEGATIVE, PERM_DENIED.
6. "Ends the current level" skips forward to the first entry with a lower
   level; evaluation continues there with the current state.
7. At the end, status SUCCESS without a POSITIVE impression becomes
   PERM_DENIED. An empty stack is PERM_DENIED.

`pam_authenticate` and `pam_chauthtok` clear AUTHTOK and OLDAUTHTOK before
and after, and apply the fail delay afterwards. `pam_chauthtok` rejects
PRELIM_CHECK/UPDATE_AUTHTOK from the application, runs the stack once with
PRELIM_CHECK, and only if that returns SUCCESS runs it again with
UPDATE_AUTHTOK. `pam_setcred` with flags 0 means ESTABLISH_CRED. All six
return SYSTEM_ERR if called from inside a module.

### 4.3 Environment and delay

- `pam_putenv("N=V")` sets, `"N="` sets empty, `"N"` deletes (BAD_ITEM if
  absent); a string starting with `=` is BAD_ITEM. New variables are
  appended; replaced ones keep their position.
- `pam_fail_delay` keeps the largest requested delay. After authenticate or
  chauthtok, if an application callback is set (item FAIL_DELAY) it is called
  always, with the status and the randomised delay; otherwise the library
  sleeps only on failure. The randomisation is base × (1 ± 0.5), from a
  linear congruential generator seeded with the start time.

### 4.4 Flavors

Distributions patch libpam itself. The engine imitates one of:

| | upstream (NixOS, Fedora, Arch) | debian (Debian, Ubuntu) |
|---|---|---|
| `@include file` | not understood (a broken line) | splices all types |
| jump action in setcred / close_session | also counts as `ok` | does not |

Found by running the differential tests against both Ubuntu's 1.5.3 and
nixpkgs' 1.7.3. The default is upstream; `oxipamd --flavor debian` selects
the other.

## 5. Who may ask the daemon for what

The daemon reads the caller's uid, gid and pid from the socket
(`SO_PEERCRED`); they cannot be forged. Default policy:

| Caller | May do |
|---|---|
| effective uid 0 | everything, any user, any service; may name a confdir |
| anyone else | `authenticate` and `acct_mgmt` only, and only for their own user name; `setcred` runs but yields no effects; `open_session`, `chauthtok`, confdir are refused; `close_session` only on a session that is open (see below) |

The second row is what `unix_chkpwd` enforces for classic PAM (a user may
check only their own password); screen lockers keep working. The daemon
enforces the fail delay itself for non-root callers, so a caller cannot skip
it to speed up guessing.

Closing is the one session call open to an unprivileged caller, and only
with the handle of a session that is open. Such a session was opened by a
privileged caller (nobody else can), and a process holds its handle only
by inheriting it. systemd does exactly this: the helper it forks for a
user's service manager, `(sd-pam)`, drops to the user's uid and calls
`pam_close_session` when the manager exits. While such a close runs, the
closer gets the process effects that the opener would get (releasing the
logind session is one).

With Linux-PAM that close runs with the child's own rights. Here it runs
with the daemon's, so the child must not have a say in what it does:

- Every call carries the application's view of the transaction (service,
  user, items, environment). Once a privileged caller has used a
  transaction, what an unprivileged one says about it is ignored; the
  stack runs on the state the privileged caller left.
- On a transaction of its own, an unprivileged caller cannot change the
  service or the user any more once it has authenticated: the
  authentication was for those.

Both rules are `Policy.adopt` in the Lean model. `tests/diff/heir.py`
plays such a child against the real daemon and tries to close as another
user, for another service, with an environment of its own.

A child shares its parent's socket, and `SO_PEERCRED` names whoever
connected. So the daemon asks the kernel for the sender of each message
(`SO_PASSCRED`). What a child writes on an inherited stream is judged by
the child's real uid, and what a running call asks (a prompt, a change of
the process) only the process that made the call can answer. A child
normally connects anew and joins the
transaction with its token. If the process that connected is gone, the
first of its children to claim the stream goes on with it instead (a
socket can be bound once, which makes the claim atomic): that saves three
round trips, and systemd kills `(sd-pam)` within moments of asking it to
close the session.

What was done with the daemon's rights is logged by the daemon, not left
to the child: it could keep quiet, and it is often dead before it could
write anything. The lines carry the child's name, which the child leaves on
the socket when it claims it, because `/proc` may have forgotten it by
then; the journal's trusted fields name `oxipamd`. What a dead process
would have had to do to itself while closing (release its logind session)
counts as done. The same goes for
a privileged caller that is killed during a call
(`tests/killed_caller.rs`): a call that has begun runs to its end, and the
lines that can no longer be delivered are logged in its name.

The real uid, which `pam_rootok` needs, is reported by the shim and believed
only when the peer is privileged.

"Privileged" is effective uid 0 or the daemon's own effective uid. The
second case is what lets an unprivileged daemon serve its own user (the
test suites run that way inside a build sandbox). It is not a loophole: a
process with the daemon's uid can already read what the daemon reads and
run the same code. For the system daemon, which runs as root, both cases
are the same.

The daemon also opens a pidfd for the peer and remembers its inode number
(pidfs, Linux 6.9 and later). Together with the boot id that names one
process, so a module that hands the peer's process id to another service
(pam_systemd to logind) can say which process it means. The pidfd is opened
after `connect`, which leaves a short gap in which the process id could be
reused; `SO_PEERPIDFD` would close it and is planned.

## 6. Process effects

A C module changes the process it is loaded into: `setrlimit`, `umask`,
the audit login uid. The engine is in another process, so a module asks
for an *effect*, and the shim performs it on the application. The list is a
closed enum, which makes it the complete list of things the daemon can make
an application do to itself:

`SetRlimit{resource, soft, hard}`, `SetPriority(nice)`, `SetUmask(mode)`,
`SetLoginUid(uid)`, `SetGroups(gids)`, `NoNewPrivs`,
`JoinSessionKeyring{uid, gid, flags}`, `RevokeSessionKeyring{flags}`,
`SetAmbientCaps(mask)`, `ReleaseLogindSession(id)`, `RequireAuditd`,
`HoldFd(fd)` (not implemented yet).

The two keyring effects are all of pam_keyinit that touches the kernel. Which
keyring was made, how many sessions are open and whether `revoke` was ever
asked for is remembered next to the application's handle and not in the
daemon, so a fork or a daemon restart leaves the right one to be revoked, or
none. To make the keyring the user's, the calling thread borrows the user's
real uid and gid for the two or three system calls it takes, by the system
calls themselves and not by the C library's wrappers, which would change
every thread; its effective and saved ids, and with them its capabilities,
stay as they are. If the thread could not be sure of getting its own ids
back, nothing is changed and the module fails.

`RequireAuditd` changes nothing. It is `pam_loginuid`'s question whether an
audit daemon is registered with the kernel, which the kernel answers
according to who asks: the application asks, and the typed client, which
defers every other effect, answers this one on the spot.

A result is 0 or an `errno`. Three effects say a little more, because the C
modules log, or return, differently by what went wrong: the constants next
to `Effect` in `oxipam-proto/src/wire.rs` name a keyring that was not there
to revoke, the id that could not be borrowed, a login uid that does not
exist to be set or could be opened but not written, and a kernel with no
audit system to ask. For these effects the shim logs nothing itself.

`ReleaseLogindSession` is there because logind accepts the release of a
session only from a process that is in it. The daemon is not; the
application is.

Effects are applied **in stack order, during the call**. When a module asks
for one, the daemon sends `Apply` to the client in the middle of the stack
call, the shim makes the system call and answers `Applied` with the `errno`,
and only then does the module return and the next module run. That is what
a C module would have done, and later modules depend on it: logind names a
session after the audit session id of the process, which exists only once
`pam_loginuid`'s write has happened, so `pam_systemd` must run after the
effect, not merely after the module that asked for it.

A client that cannot change its own process (the typed Rust client has no
`unsafe`) answers "deferred" and hands the list to the application.

Environment changes travel as environment, not as effects. Effects are
never requested for an unprivileged caller.

### Log lines

Linux-PAM's modules log with `syslog(3)` from inside the application. The
journal therefore files `pam_unix(sshd:auth): authentication failure; ...`
under `sshd-session`, with sshd's unit and process id, and that is where
administrators and tools such as fail2ban look for it. oxipam keeps that:

- A module's line (`Ctx::log`) is formatted as libpam formats it,
  `module(service:function): text`, and sent to a privileged caller as
  `Log`. The shim hands it to `syslog(3)` with the `authpriv` facility.
- libpam's own lines (a module that cannot be loaded, a bad jump, a parse
  error in a control field) travel the same way with libpam's `PAM `
  prefix, also while a transaction starts.
- When a transaction ends, modules' cleanups run and may log (pam_unix:
  "2 more authentication failures"). Those lines are sent before the
  final `Ended`.
- Lines for unprivileged callers stay in the daemon's log. What a module
  says about an attempt is for the administrator, not for the program
  that made the attempt.
- If the caller is gone, the line is dropped: with Linux-PAM the module
  would have died with the application.

A module that needs the caller's login name (`pam_modutil_getlogin`) gets
what `getlogin()` returns in the caller, worked out from the caller's
audit login id and utmp, not the daemon's.

### Audit records

libpam built with libaudit (nixpkgs', Debian's, Fedora's) reports every
stack function to the kernel's audit system: `op=PAM:authentication
grantors=pam_unix acct="alice" exe="/usr/bin/sshd" hostname=::1 addr=::1
terminal=ssh res=success`. The kernel stamps the record with the sender's
process, user, audit login id and session, so it has to come from the
application. The daemon sends the grantors with the result (the modules
whose success the result rests on, marked during the walk as libpam marks
them), and the client library writes the record over a netlink socket:
`oxipam-client/src/audit.rs`, no `unsafe`, used by the shim and by the
typed Rust client alike.

As with libpam: no audit system in the kernel, or a caller that may not
write audit records, changes nothing; a record that should have been
written and could not be turns the call into `PAM_SYSTEM_ERR`; a handle
that ends without any audited call leaves a `bad_ident` record.

For somebody at a terminal of this machine libaudit fills in the machine's
own name as `hostname`; so does this.

Differences: a host name in `PAM_RHOST` is not resolved to an address
(libaudit asks the resolver; a numeric address is passed through, which
is what sshd supplies by default). Records that modules write themselves
(`pam_modutil_audit_write`: pam_faillock) come from the helper process, so
the kernel stamps them with the helper's process id.

## 7. Types as proofs

- `PamCode` is a 32-variant enum; an out-of-range integer cannot exist in
  the engine. `Action` is an enum with `Jump(NonZeroU32)`.
- `ServiceName` and `UserName` are validated newtypes (no `/`, no NUL, no
  control characters; bounded length). A path cannot be smuggled in as a
  service name because the parser accepts only `ServiceName`.
- Secrets are `Secret` (zeroized on drop, no `Debug`, no `Clone`).
- `RootPeer` is a zero-sized token that only `PeerCred::require_root` can
  create. Functions that skip a step take it by value, so "who allowed this
  to run without authentication" is answered by the type checker.
- The transaction is a typestate:

  ```
  Tx<Fresh> ──authenticate──► Tx<Authenticated> ──acct_mgmt──► Tx<Authorized>
      │  skip_auth(RootPeer)        ▲                               │ open_session
      └─────────────────────────────┘                               ▼
                                                               Tx<InSession> ──close──► Tx<Closed>
  ```

  `open_session` does not exist on `Tx<Fresh>`. The daemon keeps the current
  state in an enum and the C-compatible path (which must accept the orders
  real applications use, e.g. cron and key-based sshd never call
  authenticate) reaches later states only through the `RootPeer` edges.
- The typed client crate gives new applications the same states at compile
  time.

## 8. Modules with no native port

C modules run in a helper process, `oxipam-modhost`, one per transaction,
started by the daemon when a stack first reaches such a module and kept
until `pam_end` (module data and its cleanup callbacks live there).

The helper is 20 lines of C that call into the same `libpam.so.0`, running
in *host mode*: a real `pam_handle_t` whose module-side API works locally
(items, environment, `pam_set_data`, `pam_get_authtok`, `pam_get_user`,
`pam_modutil_*`) and whose conversation and log go back to the daemon. The
daemon sends the transaction's state before each module call and takes the
changes back after it (`crates/oxipam-proto/src/hostwire.rs`).

The helper starts with an empty environment. Of the application's own it
sees the variables that modules read with `getenv` (`HOST_ENV` in
`hostwire.rs`: the X display for pam_xauth, the SSH agent for
pam_ssh_agent_auth and pam_rssh, ...), read from `/proc` for privileged
callers only. A variable that some module reads with `secure_getenv` is
not passed on: in a setuid program such as sudo that function hides it,
because it comes from the user, and in the helper it would not. pam_u2f
and `XDG_CONFIG_HOME` are the case in point.

Daemon and helper take turns by one table (`Phase::after`): every message
is sent and received through `Channel`, which refuses what is not in turn.
On the sending side the message is then not sent; on the receiving side the
helper counts as broken and the call fails. What follows from the table is
proved in `lean/Oxipam/HostTalk.lean`.

So an unported module still runs with the daemon's view of the transaction
and outside the application, and the application's process still loads no
module code. What the helper cannot do is act on the application: a module
that changes "its own process" (pam_namespace, pam_selinux, pam_cap,
pam_group) changes the helper. The daemon logs a warning for the ones it
knows; they need native ports with effects. `pam_systemd`, `pam_limits`,
`pam_loginuid`, `pam_umask` and `pam_keyinit` have them.

A native module names what it has not ported (`Module::not_ported`: a
function, and the arguments it is called with); the engine runs that from
the `.so` (`hosted::Fallback`). `pam_unix` does this for changing a
password on a NIS server.

`--prefer-legacy pam_x,pam_y` (NixOS: `security.oxipam.preferLegacy`) runs
a module from its `.so` although a native port exists. An escape hatch.

### Changing passwords

`pam_unix` writes `/etc/shadow`, `/etc/passwd` and `/etc/security/opasswd`
itself, through `pwfile.rs`. What the types and that file see to:

- it takes a `RootPeer` to change a password at all, and a `pwfile::Lock`
  to write a file. The lock is the one of `lckpwdf(3)`, so `useradd`,
  `chpasswd` and Linux-PAM wait for it and we for them; it also keeps the
  daemon's threads apart, which a `fcntl` lock alone does not. Nobody is
  talked to while it is held;
- a file is written next to the old one, flushed, and renamed over it. A
  crash or a full disk before the rename leaves the old file, after it the
  new one is whole. Owner, mode, ACLs and label carry over;
- lines that are not the user's are copied byte for byte. The C module
  prints every entry anew and loses comments and lines it cannot parse;
- new hashes come from the RustCrypto crates and are checked against the
  real library in both directions. `--hash-schemes` says which kinds the
  system's libcrypt knows (nixpkgs' leaves out `$5$`); others are neither
  made nor accepted, as with stock PAM. The NixOS module passes the list.

Different on purpose:

- `remember=` works on NixOS. The C module of nixpkgs looks for the old
  passwords in its own store path, where they cannot be written, and
  refuses every change;
- a failed write is logged with its reason. The C module only returns an
  error;
- where Linux-PAM 1.5.3 falls back to a DES hash (no kind named, or `des`
  and `bigcrypt`), this makes a SHA-512 one: DES looks at the first eight
  characters only;
- a symbolic link in place of a file stays one; its target is replaced.

### What the helper may do

The helper starts as root, as the application would have run the module.
Before it loads a module it gives up, for good, what the C modules in this
service's stacks have no use for. The engine works out what they need
(`crates/oxipam-core/src/sandbox.rs`) and puts it on the helper's command
line; the helper does it (`crates/oxipam-shim/src/sandbox.rs`). One helper
serves all C modules of a transaction, so it gets the union.

| Level | For | What is left |
|---|---|---|
| listed | Linux-PAM's own modules and pam_lastlog2, pam_sss, pam_ssh_agent_auth, pam_rssh, pam_google_authenticator, pam_oath, whose source was read for this | reading files; writing below the paths listed for the module (`dir=`, `file=` and the like are followed); capabilities to act on files as root or as the user and to write audit records; internet sockets and starting programs only where listed |
| wide | every other module (pam_u2f and pam_fprintd among them: device files and D-Bus are as good as root) | everything but loading kernel modules, tracing processes, raw I/O, BPF, rebooting, setting the clock |
| open | `pam_exec`, `pam_filter`, `pam_mkhomedir`, Debian's `pam_motd`: they run what the administrator chose | everything |

"Listed" is made of four parts, each for something the others cannot see:

- **Landlock**: writing, signals and abstract sockets.
- **A mount namespace** in which the sockets of privileged services (D-Bus,
  systemd, the Nix daemon, container daemons, `oxipamd`) are covered up.
  They obey anyone with uid 0, which would undo the rest, and neither
  Landlock nor seccomp sees which socket is connected to. The sockets that
  user lookups and logging go through stay.
- **Capabilities**, `no_new_privs`, no core files.
- **seccomp**: mounting, namespaces, `io_uring`, keyrings and the like;
  internet sockets (unless nsswitch.conf sends user lookups to the
  network) and `execve` where not listed. Programs that are started are
  held to the same limits.

What this is worth: a hole in a listed module no longer means the machine,
except for modules that write to `/etc` (`pam_pwhistory` when changing
passwords, `pam_unix` with `nis`): who can write `/etc/shadow` is root in the end. "Wide"
keeps CAP_SYS_ADMIN, because the module may mount something, so it slows an
attacker down and does not stop one. A socket that a privileged service
creates after the helper started is not covered. Files can be read, since
configuration may name one anywhere, so a listed module can still read
secrets; it has fewer ways to send them anywhere.

If the application changes the service or the user so that the modules need
more than the helper kept, the helper is replaced, and what its modules had
stored with `pam_set_data` is lost. A kernel without one of the parts runs
without that part: `oxipam-modhost --check listed write=/etc` says which
took effect. `--helper-sandbox off` (NixOS:
`security.oxipam.helperSandbox = false`) turns it all off.

### Who starts the helper, and what the daemon's own service may do

What a systemd unit forbids its service it forbids all of its children. If
the daemon started the helpers, its unit could forbid only what no C module
ever needs, which is little. So with `--modhost-socket PATH` (on NixOS
always) the daemon connects to a socket, and systemd starts one
`oxipam-modhost@.service` per connection. The helper says its process id,
the daemon answers with what would have been its arguments, and everything
after that is as before. The daemon holds a pidfd of it, to end a helper in
which a module hangs. If nobody answers, the daemon logs it and starts the
helper itself, which then has the daemon's limits: common modules work,
mounting ones do not. A private engine always starts its own.

`oxipamd.service` can then be held to what the Rust code does: a read-only
file system except for `/etc` (the password files) and its own socket, no
network, six capabilities, no new namespaces, no writable and executable
memory, systemd's `@system-service` calls without those that change users
or resources (`security.oxipam.hardenDaemon`). What is mounted after the daemon
has started (a removable disk, a user's `/run/user/UID`) appears inside as
it is outside, so the daemon starts after the local disks.

This is worth having and it is no wall. The daemon is the one that says who
may log in. Whoever takes it over can answer yes to sudo, write
`/etc/shadow`, or ask for a helper that runs `pam_exec`. The limits take
away the shortcuts (loading a kernel module, planting files elsewhere,
calling home) and leave an intruder with what a login service has to have.

## 9. What is checked by what

| Claim | Checked by | State |
|---|---|---|
| No memory unsafety in parser, evaluator, modules, daemon, client | rustc, `#![forbid(unsafe_code)]` | holds |
| Return codes and actions are always in range | rustc (enums) | holds |
| A session cannot be opened on an unauthenticated transaction without a root-peer token | rustc (typestate) | holds for the typed API |
| An unprivileged caller never opens a session or changes a password, and gets nowhere without authenticating as itself | Lean (`lean/Oxipam/Policy.lean`), on a model of the run-time table | proved |
| That model is the daemon's table | `tests/model/policy.py`: the real transaction against the model on all 360 inputs | tested exhaustively: 360 identical |
| A listed C module can do no more than what is listed for it | `tests/diff/sandbox.py`: a hostile module under the names of real ones, 33 ways out; the filter program is run by a unit test | tested: 3 harmless ones work for a module that needs nothing, 30 with the sandbox off |
| The daemon's service can write only below `/etc`, has no network and few rights | `checks.vm-daemon`: writing to 19 places from inside the running daemon's namespaces | see NOTES for the last VM run |
| A helper from the socket is the same helper | the side-by-side suite with `--served`; `tests/diff/served.py` for hanging modules, a dead socket and wrong answers | tested: 951 of 951, and 16 of 16 |
| `pam_env`, `pam_keyinit` and `pam_loginuid` do what the C modules do | 41, 98 and 63 scenarios; the keyrings, the thread's ids and the login uid listed before and after, also for a set-uid program, without the capabilities, in user namespaces and without an audit system | tested: identical on 1.7.3 and 1.5.3; `docs/specs/` lists what is not copied |
| Daemon and module helper never wait for each other, and a rogue helper gives one answer per call and asks only during one | Lean (`Talk.lean`, `HostTalk.lean`), on the table both send and receive through | proved for the table; the Rust table is equal on all 63 entries (`tests/model/talk.py`); rogue helpers against the real daemon in `tests/diff/served.py` |
| Application and daemon never wait for each other, no result is taken for the answer to another call, and the user is asked and the process changed only during a call | Lean (`Talk.lean`, `CallTalk.lean`), on the table both send and receive through | proved for the table; the Rust table is equal on all 160 entries (`tests/model/talk.py`); ends that break the rules in `crates/oxipam-daemon/tests/turns.rs` |
| Only the process that made a call can answer what the call asks | `crates/oxipam-daemon/tests/turns.rs`: a child answers on the socket it inherited | tested; the child is believed if the check is taken out |
| The lists leave the modules what they need | 44 scenarios (`mod-*` in `tests/diff/run.py`) with Linux-PAM's own modules at work | tested |
| An unprivileged process holding a handle that a privileged one used cannot change what a stack runs for | Lean (`Policy.adopt`), and `tests/model/policy.py` on 90 inputs; `tests/diff/heir.py` attacks the real daemon | proved for the model; 12 of 12 attacks refused |
| The walk terminates; an empty stack denies; success needs a module that returned success; a failure is final (no `reset`); `die` at top level runs nothing further; all-pass passes | Lean (`lean/Oxipam/Stack.lean`), on a model of 4.2 | proved |
| The Rust evaluator computes the same function as the Lean model | `tests/model/run.py`, random cases | tested: 300,000 identical |
| The Rust evaluator behaves like Linux-PAM's C | `tests/diff/run.py` against the real `libpam.so.0` | tested: all transcripts identical on 1.7.3 |
| The Lean model agrees with Linux-PAM's C | `tests/diff/run.py --model`: walks from those runs replayed in Lean | tested: 994 walks identical |
| Wire encoding round-trips, is canonical, injective and prefix-free | Lean (`lean/Oxipam/Wire.lean`, `Messages.lean`), codecs correct by construction | proved |
| The Rust reader and writer implement that format | `tests/model/wire.py`, valid, damaged and edge-case payloads | tested: 24,070 identical, the helper's messages among them |
| The shim behaves like libpam at the C ABI | the same C test program run against both libraries, transcripts compared | tested |
| C modules behave the same in the helper as in the application | the same suite with every module run from Linux-PAM's own `.so` | tested: all transcripts identical |
| `pam_limits` computes the same limits as the C module | 65 limits.conf scenarios, resulting limits of the process compared | tested: 65 of 65 on 1.7.3 |
| The system log gets the same lines, from the same program, at the same priority | `tests/diff/run.py` run as root serves `/dev/log` and compares every line of both libraries | tested: identical |
| The account files are only written by a root caller's transaction, and under the lock | rustc (`RootPeer`, `&Lock`) | holds for the native module |
| A password change writes the same files as the C module | about 110 `pw-*` scenarios in `tests/diff/run.py`; passwd, shadow and opasswd compared, salts aside | tested: identical, apart from `remember=` on nixpkgs (above) |
| The files survive a crash, a full disk and concurrent changes | `tests/diff/pwsafe.py`: killed at 65 system calls, a full `/etc`, 48 changes at once, half by the real library | tested: always the old file or the new one, none lost |
| New hashes are what other programs expect | `tests/diff/pwsafe.py`: each side checks what the other made; vectors from libxcrypt in unit tests | tested: 7 kinds on nixpkgs, 9 on Ubuntu |
| `pam_systemd` asks logind for the same session | a stand-in logind in `cargo test`; the real one in the VM test | tested: logind reports the same session properties on both machines |
| A NixOS system behaves the same after the switch | `checks.vm-login`: 24 observations and the PAM lines of the journal, stock against oxipam | see NOTES for the last VM run |
| The shim's `unsafe` blocks are sound | review; all side-by-side scenarios under valgrind (`tests/diff/run.py --valgrind`) | not proved; no memory error and no leak in 951 scenarios (planted ones are found); no Miri run |

Lean proves things about models. The link from model to shipped code is
testing. `lean/README.md` lists each theorem and what it does not cover.

## 10. NixOS

```nix
{
  inputs.oxipam.url = "...";
  # in a host:
  imports = [ oxipam.nixosModules.default ];
  security.oxipam.enable = true;
}
```

What the module does:

- runs `oxipamd` as a system service, up before `sysinit.target`;
- leaves `security.pam.services.*` and `/etc/pam.d` alone. NixOS already
  renders the stacks to files, and the daemon reads those files as they
  are. Module paths are matched by file name, so
  `/nix/store/…-linux-pam-…/lib/security/pam_unix.so` resolves to the
  native port;
- swaps the library **without rebuilding anything**
  (`security.oxipam.swapLibrary`, on by default).

### The swap

`system.replaceDependencies.replacements = [{ oldDependency = pkgs.linux-pam;
newDependency = cfg.package; }]`, checked against the nixpkgs source
(`nixos/modules/system/activation/top-level.nix`,
`pkgs/build-support/replace-dependencies.nix`). NixOS copies every store
path in the system closure that refers to linux-pam, with the reference
rewritten to oxipam. Nothing is compiled.

The replacement package (`nix/compat.nix`) is a copy of linux-pam's output
with `libpam.so.0` replaced by the shim, its own references rewritten, and
the helper and daemon added. Its name is `oxide-pam-<version>`: the
mechanism rewrites paths in place, so the name must be exactly as long as
`linux-pam-<version>`. The package asserts that, and that it holds no
reference back to linux-pam (which would send the rewrite into a loop).

Built here: a NixOS system with the option on. Its closure contains
`oxide-pam-1.7.3` and no `linux-pam-1.7.3` library output; `login` and
`sshd` resolve `libpam.so.0` to oxipam; nothing was recompiled.

Limits, all inherited from `replaceDependencies`:

- it uses import-from-derivation (the closure has to be built before it can
  be rewritten), so `nix flake check --no-build` and pure evaluation
  without building do not work for a host that enables it;
- the rewrite copies the affected paths at every system build: a few
  minutes and some disk, no compilation;
- the initrd is left alone (`cutoffPackages` defaults to it). Stage 1 does
  not use PAM, so nothing is lost;
- only this system's closure is rewritten. A program from `nix shell` or a
  `nix profile` still loads real Linux-PAM, and keeps working, because the
  `/etc/pam.d` files are untouched and the real modules are still in the
  store. It just is not protected;
- same-length names: a nixpkgs that renames the package needs a new
  stand-in name. The assertion says so at evaluation time.

The alternative is an overlay on `pam`, which rebuilds everything that
links it (systemd, openssh, sudo, shadow, …) and so most of the system.
`swapLibrary = false` is for that.

### Checks

`nix flake check` runs, inside the build sandbox and without root: the Lean
model against the Rust evaluator (100,000 cases) and codec, and the
differential suite against nixpkgs' real linux-pam, natively and with every
module run from its `.so` in the helper.

`checks.<system>.vm-login` boots the same NixOS configuration twice, stock
and with oxipam, runs the same script on both (ssh with right and wrong
passwords, what a session gets, logind's view of it, sudo, su, a console
login, a password change, logout) and fails on any difference. It needs
KVM to be quick; under software emulation it takes about half an hour.

The flake has nixpkgs as its only input and no `flake.lock` yet (see
NOTES). `flakeModules.default` is there for flake-parts users.

## 11. Licence note

Linux-PAM is dual BSD-3-Clause / GPL. The evaluator and parser here are new
code written to match the behaviour of `pam_dispatch.c`, `pam_handlers.c`
and `pam_misc.c`; the docs name those files where behaviour was taken from
them.

Some native modules are ports, written from the C source to behave the
same: `pam_limits`, `pam_unix`, `pam_env` and the small ones from Linux-PAM
(BSD-3-Clause or GPL), and `pam_systemd` from systemd's
`src/login/pam_systemd.c` (LGPL-2.1-or-later). `pam_keyinit` and
`pam_loginuid` are GPL only in Linux-PAM and are therefore not ports: they
were written from descriptions of what they do (`docs/specs/`).
`include/security` holds Linux-PAM's headers unmodified, under their own
licence.

The project is under LGPL-2.1-or-later. `COPYRIGHT.md` has the credits.
