# pam_keyinit: what it does

Sources: `pam_keyinit(8)`; `keyrings(7)`, `session-keyring(7)`,
`user-session-keyring(7)`, `user-keyring(7)`, `keyctl(2)`,
`credentials(7)`; and the compiled module of Linux-PAM 1.7.3 run by
`tests/diff/run.py` (`--only keyinit`, `--only mod-tell`). "Observed" below
means seen in those runs.

## Purpose (manual page)

The module makes sure the calling process has a session keyring of its own
and not the user's default one, so that keys of one login do not leak into
another login of the same user. A new session keyring gets a link to the
user's keyring. With `revoke`, a keyring the module made is revoked when
the session ends.

## Arguments

| Argument | Meaning |
|---|---|
| `force` | Replace the session keyring even if the process has one of its own |
| `revoke` | Revoke the keyring this module made when the session ends |
| `debug` | Log more (not reproduced here; see the end) |
| anything else | Ignored, nothing logged (observed with `nonsense`, `revoke=1`) |

## Functions

The module has four: authenticate, setcred, open_session, close_session.
It has no account or password function.

| Function | Does | Returns |
|---|---|---|
| authenticate | Nothing | Asks to be ignored (`PAM_IGNORE`): observed, in a stack where only success counts it does not count as success, and the keyring is untouched |
| setcred, `PAM_ESTABLISH_CRED` | *Set up* (below) | As set up |
| setcred, `PAM_DELETE_CRED` | *Tear down* (below) | Success observed |
| setcred, other flags (`PAM_REINITIALIZE_CRED`, `PAM_REFRESH_CRED`) | Nothing (observed) | Not determined: success or ignore |
| open_session | Counts one more open session, then *set up* | As set up |
| close_session | Counts one open session fewer; when none is left, *tear down* | Success, always (observed also with an unknown user and with no session open) |

## Set up

The user is the PAM user. If no name is set, the module asks for one with
the prompt `key user` (observed). Per the manual page, failing to get a
name is `PAM_SERVICE_ERR`.

If the name is not a known account: `PAM_USER_UNKNOWN`, and one log line at
priority *notice*: `Unable to look up user "NAME"` (observed).

Then, for the user's uid and primary gid:

1. If this process still has a keyring that this module made earlier and
   did not revoke: nothing happens, success. Observed with and without
   `force`: a second open_session, an open_session after a close_session
   that did not revoke, and an open_session after `PAM_USER` was changed to
   another user all leave the same keyring in place.
2. The new keyring is owned by the user: uid and gid of the new keyring are
   the user's uid and primary gid (observed: `61000;61000` for a user,
   `0;0` for root). The kernel gives a new key the ids of the thread that
   makes it, so the thread acts under the user's ids for the steps below
   and takes its own back afterwards, whatever happened. No other thread of
   the application may see its ids change. If the ids cannot be changed:
   `PAM_SESSION_ERR`.
3. Without `force`, under those ids: compare the process's session keyring
   with the user-session keyring, looking both up without asking the
   kernel to create anything.
   - The kernel has no key support (`ENOSYS`): nothing to do, success.
   - They are different keyrings: the process has a session keyring of its
     own already. It is left alone, success. Observed: a root process whose
     session keyring is root's default one keeps it when the PAM user is
     someone else, because the comparison is with that user's default
     keyring; a process with no session keyring at all gets a new one.
   - Any other error: `PAM_SESSION_ERR`, and nothing is logged. Observed:
     after the module revoked the keyring it had made, an open_session
     without `force` fails this way.
4. Join a new, anonymous session keyring (the kernel names it `_ses`) and
   link the user keyring into it. Observed: the new keyring holds
   `_uid.<uid>`. With `force` this replaces whatever the process had,
   including a revoked keyring (observed). An error here is
   `PAM_SESSION_ERR`.
5. Remember that keyring as made by this module.

## Tear down

If this module made a keyring that it has not revoked yet, and `revoke`
applies, revoke that keyring and forget it, so that a later set up makes a
new one (observed: open, close, open, close with `force revoke` gives two
different keyrings, each revoked at its close).

Observed about when this happens:

- With two sessions open, only the second close_session revokes.
- setcred with `PAM_DELETE_CRED` revokes a keyring that setcred with
  `PAM_ESTABLISH_CRED` made, with no session involved.
- A keyring made by setcred is revoked by the close_session that closes
  the last session.
- It works when the process has meanwhile given up root and become the
  user, and when `PAM_USER` has been changed since the keyring was made.
- With nothing to revoke, nothing happens and the result is still success.

Without `revoke`, nothing is ever revoked.

## Not determined

- Which call's arguments decide `revoke`: those of the call that made the
  keyring, or those of the call that tears down. They are the same in every
  scenario so far. A stack whose auth line and session line differ would
  show it.
- Whether setcred with `PAM_DELETE_CRED` revokes while a session is open.
- What setcred returns for flags it does nothing for.
- Results of errors while revoking.

## Not reproduced

- `debug`: its extra log lines carry keyring numbers, which differ from
  run to run. The argument is accepted and does nothing.

## Found by testing

By the implementer, from runs of the compiled modules of Linux-PAM 1.7.3
(nixpkgs) and 1.5.3 (Ubuntu) in `tests/diff/run.py`; the scenarios are
named. Both versions behave alike in all of them. Where a stack's own
result hides the module's, the `mod-keyinit-returns*` scenarios show it:
every return code jumps to a `pam_debug` line that says its name.

The items above:

- **Whose arguments decide `revoke`.** Neither the call that made the
  keyring nor the call that tears down, as such. A call that sets up
  (setcred with `PAM_ESTABLISH_CRED`, open_session) and has `revoke` among
  its arguments turns revoking on, and it stays on for the rest of the
  process: for a keyring made earlier by a call without `revoke`
  (`revoke-only-in-session`), for keyrings made later by such a call
  (`revoke-outlives-keyring`), and even if the call itself failed because
  the user is unknown or nobody answered the prompt
  (`revoke-seen-before-user`, `revoke-seen-before-prompt`). The arguments
  of close_session, of setcred with `PAM_DELETE_CRED` or the other flags,
  and of authenticate are not looked at (`revoke-only-in-session-close-alone`,
  `revoke-seen-by-delete`, `revoke-seen-by-refresh`, `revoke-seen-by-auth`).
  `force` is different: it counts for the call that has it and no other
  (`force-only-in-auth`).
- **`PAM_DELETE_CRED` while a session is open** revokes at once
  (`delete-cred-in-session`). It does not change the count of sessions: an
  open_session after it makes a new keyring, which the close that ends the
  last session revokes (`delete-cred-then-open`).
- **What setcred returns.** `PAM_IGNORE` for the flags it does nothing for
  (`tell-keyinit-setcred-reinitialize`, `-refresh`). With
  `PAM_DELETE_CRED`: `PAM_SUCCESS` only when it revoked a keyring,
  `PAM_IGNORE` when there was none to revoke or `revoke` is not on, with an
  unknown user too. With `PAM_ESTABLISH_CRED`: what set up returns, except
  that `PAM_SESSION_ERR` becomes `PAM_CRED_ERR` (`keyinit-returns-revoked`,
  `keyinit-no-setuid`); `PAM_USER_UNKNOWN` stays. `PAM_ESTABLISH_CRED` wins
  when both flags are given; no flags at all are libpam's
  `PAM_ESTABLISH_CRED`.
- **Errors while revoking** (`revoked-elsewhere*`: the keyring is revoked
  behind the module's back, so the module's own attempt fails):
  close_session still returns success, setcred with `PAM_DELETE_CRED`
  returns `PAM_CRED_ERR`, nothing is logged, and the keyring is forgotten
  all the same, so the next forced set up makes a new one. Without
  `revoke` it is never forgotten: a forced open_session then leaves the
  dead keyring in place (`revoked-elsewhere-no-revoke`).

More than the description said, or other than it said:

- **Counting sessions.** The count is taken before anything can fail: an
  open_session that fails (unknown user, no answer to the prompt, a session
  error) still counts (`failed-open-counts`, `prompt-fails-counts`,
  `failed-set-up-counts`). The count can go below zero: after a close with
  no session open, of two sessions opened it is the first close that
  revokes (`close-first-two-opens`). Tear down happens whenever the count
  is zero or less after a close.
- **No user name.** When asking for it fails, the module returns the code
  that failed (observed: `PAM_CONV_ERR`), not `PAM_SERVICE_ERR` as the
  manual page has it (`prompt-fails`). An empty answer is an unknown user
  `""`.
- **Acting as the user.** Only the real uid and gid seem to change: after a
  set up the thread has its ids back, the saved ones included, and neither
  the dumpable flag nor the parent-death signal has been reset, which the
  kernel does when effective ids change (`keyinit-ids*`,
  `keyinit-setuid-program*`). The gid is taken first. When an id cannot be
  had the module logs, at priority *err*, `Unable to change GID to N
  temporarily` or `Unable to change UID to N temporarily`, puts back what
  it had changed, and returns `PAM_SESSION_ERR` (`keyinit-no-setgid`,
  `keyinit-no-setuid`, `keyinit-user-namespace-unmapped`). A user who is
  the caller already needs nothing (`keyinit-no-setuid-root`).
- A process that has given up root can still set up and tear down for the
  user it has become (`dropped-root-*`).

Not copied, on purpose:

- **What revoking leaves behind in the thread.** After a call that revoked
  a keyring, the compiled module has left the thread's saved gid at the
  user's gid (`gid 0/0/61000` for a root process), and the dumpable flag
  and the parent-death signal are reset: it changes ids for the revoke and
  does not put all of them back. Seen by running `ids` and `threadstate`
  after a revoking close, which the scenarios kept in the suite do not do.
  oxipam revokes without changing any id: the keyring is the thread's own
  session keyring, and that is what the kernel asks for.

Not settled, and what the code does:

- **Linking the user keyring fails after the new keyring was joined.** No
  scenario gets there. The call returns `PAM_SESSION_ERR`, and the keyring
  counts as made by the module, so `revoke` covers it.
- **A kernel without keys** and errors of the join itself: as described,
  not seen.
- **Whose memory.** The compiled module remembers per process. oxipam
  remembers per PAM handle, which is the same for a program with one
  handle, and the tests have no other.
- **A caller the daemon does not let effects through to** (an unprivileged
  one, section 5 of DESIGN.md) is not in the description at all. For such
  a caller the module finds out who the user is as usual and then returns
  `PAM_IGNORE`.
