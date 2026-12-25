# oxipam working notes

Decisions, dead ends and the next step. Newest state at the top of each
section. `docs/DESIGN.md` is the design; this file is the log.

## Where things stand (2026-12-24)

- [x] Step 1: design note with the libpam ABI read from the 1.5.3 and 1.7.3
      sources (`docs/DESIGN.md`).
- [x] Step 2: shim + daemon. `libpam.so.0` exports the same symbols with
      the same version nodes as the real library (checked with readelf).
- [x] Step 3: typestate transaction (`typestate.rs`); native modules:
      permit, deny, debug, warn, rootok, nologin, faildelay, echo,
      localuser, shells, loginuid, umask, limits, systemd, unix (auth,
      account, session, password), env, keyinit.
- [x] Step 4: Lean. Stack model with 6 theorems, wire codecs correct by
      construction, three test bridges to the Rust code (`lean/README.md`).
      Call-order and peer-policy model with 10 theorems, compared with the
      engine on every input. Open: resumed walks; message order.
- [x] Step 5: flake, packages, sandbox checks, NixOS module, VM test.
      The swap without rebuilds works (DESIGN section 10).
- [x] Module host: C modules run in a helper process (DESIGN section 8).
- [x] Effects apply in stack order, during the call (DESIGN section 6).
- [x] Private engine when the daemon is down (`private.rs`).
- [x] Log lines come from the application, in Linux-PAM's words (DESIGN
      section 6); the side-by-side runner compares them.

### Test numbers

- `cargo test`: all pass.
- `tests/diff/all.sh` (the five suites below at once, about a minute, each
  in a mount namespace of its own). Transcripts and every system log line
  byte-identical:
  - nixpkgs linux-pam 1.7.3: 946 of 951; the other 5 differ on purpose
    (`remember=`, which cannot work in nixpkgs' build). The Lean model
    replays the 1036 stack walks of the run: all identical.
  - `--hosted --served` (every module but the six that act on the process
    from Linux-PAM's own `.so`, helpers from a socket as on NixOS): 951 of
    951.
  - `--private` (no daemon; each transaction starts its own engine): 941
    of 946, the same 5.
  - Ubuntu 24.04 linux-pam 1.5.3 (`--flavor debian`): 883 of 884; on the
    other (an include loop) the reference library segfaults and oxipam
    returns an error. `--hosted`: the same.
- `tests/diff/served.py`: helpers from a socket: a module that hangs, a
  dead socket, wrong answers, a helper that speaks out of turn; 16 of 16.
- `tests/diff/sandbox.py`: a hostile C module in the helper's sandbox, 12
  of 12 as expected (DESIGN section 8).
- `tests/diff/heir.py`: an unprivileged child with an inherited handle
  tries to choose what is closed; 12 of 12 attempts refused. With the rule
  taken out of the engine 6 succeed, so the test does look.
- `tests/model/run.py --random 300000`: Lean and Rust evaluators agree.
- `tests/model/wire.py`: 24,072 payloads, Lean and Rust codecs agree.
- `tests/model/policy.py`: all 450 inputs of the call-order and peer-policy
  tables, Lean model and the engine's real transaction agree.
- `tests/model/talk.py`: both tables of who says what when, 223 entries,
  Lean and Rust agree.
- `tests/diff/run.py --valgrind PROGRAM` (with `--part I/N` to split it):
  oxipam's side of all 951 scenarios under memcheck: no error, no leak. The
  63 `limits-*` transcripts differ under valgrind, which has limits of its
  own; one of them gives it too little memory to go on. Three planted bugs
  (a leak, a read past the end, a read after free) are found.
- Password changes and real-uid behaviour (36 scenarios, the driver made
  to look like a setuid-root program): identical in all modes.
- Verified against the real module by those runs: pam_permit, pam_deny,
  pam_debug, pam_unix (auth/account/session, 17 account shapes),
  pam_limits (upstream flavor only).
- pam_systemd: against a stand-in logind in `cargo test`; against the real
  one only in the VM test. See "VM test runs" below.
- pam_keyinit and pam_loginuid: written from `docs/specs/` and from these
  runs, not from the C source; 98 and 63 scenarios, identical on both
  versions. What is not copied is listed at the end of each description.
- NOT yet verified against the real module (written from reading the C
  source or, where marked in the code, from memory of it): warn, rootok,
  nologin, faildelay, echo, localuser, shells, umask.

### VM test runs

`checks.x86_64-linux.vm-login` needs KVM to be quick. This workspace has
none; QEMU falls back to software emulation when the build is told the
machine has the feature:

    nix build .#checks.x86_64-linux.vm-login -L \
      --option system-features "kvm nixos-test benchmark big-parallel uid-range"

That takes about 10 minutes here. Results are recorded below as they
come in; anything not listed has not been run.

- Run 3 (tree of commit 72faa89 plus test fixes): passed. Stock NixOS
  and NixOS with oxipam gave the same 24 observations: ssh with the
  right, a wrong and an unknown user's password; the PAM environment; id,
  umask, open-file limits, audit login uid, capabilities; logind's view
  of the ssh session (remote, service, type, class, scope, leader); the
  runtime directory; sudo right, wrong and not allowed; su and su -; a
  console login (seat, vt, tty, leader); a password change on the console,
  the new password working and the old one not; logout. The subtest with
  the daemon stopped passed too (su, ssh, sudo through a private engine).
  Reading that run's console log by hand showed what the test did not
  compare: logind refused every session release, because it takes one
  only from a process in the session, and PAM's log lines sat under
  `oxipamd` instead of `sshd-session`, `sudo` and `login`, with small
  differences in wording. Both are fixed since, and the test now compares
  the PAM lines of the two journals.
- Run 4 (commit dec856a; the test now also compares the PAM lines in the
  two journals): the 24 observations of run 3 identical again; the
  journal comparison failed the test, as it should. 19 distinct lines
  (program and text) identical on both machines, among them every sshd,
  sudo, su, login and passwd line. Two lines only on stock:
  `(sd-pam): pam_unix(systemd-user:session): session closed for user
  alice` (and bob). `(sd-pam)` is the helper systemd forks for a user's
  service manager; it drops to the user's uid and later calls
  `pam_close_session`. The daemon refuses the session stack to an
  unprivileged caller, so on oxipam that close never runs (logind cleans
  the session up itself, which is why nothing else differed). Fixed
  after this run: a process holding the handle of an open session may
  close it (DESIGN section 5; Lean model and theorems updated).
- Run 5: stopped by an error in the test itself.
- Run 6 (commit ef104fe; the test now also runs auditd on both machines
  and compares the PAM records): 24 observations identical. Audit: 35 of
  43 distinct records identical. The rest: libaudit fills in the machine's
  own name for local terminals, and pam_xauth granted su's session on
  stock only (the test's shell has DISPLAY, the helper did not see it).
  Journal: the two `(sd-pam)` lines still missing; the shim's reconnect
  took longer than systemd waits before SIGKILL. All fixed since.
- Run 7 (commit after caaa86a; both machines observed at the same time,
  two cores each: 8 minutes in place of 16): 24 observations identical; 43
  of 43 audit records identical but for each machine's own name, which the
  test now leaves out; 21 journal lines on both, the two `(sd-pam)` ones
  signed `oxipamd` because the helper was dead when the daemon wrote. Now
  written in the helper's name.
- Run 8 (commit af2bf50): audit identical on all 43. In the journal one of
  the closes was missing: handed to the helper, which died before writing
  it. The daemon now logs for unprivileged closers itself.
- Run 9 (commit ddc417b): every close runs and is logged (6 of 6 on both
  machines). Three lines too many or misnamed, all because the helper was
  dead: pam_systemd complained that it could not release its session, and
  once its name was no longer in /proc. Fixed after the run.
- Run 10 (commit 9e46d6a): **passed, all 26 observations identical**: the
  24 of run 3, the 21 distinct PAM lines of the journal and the 43
  distinct PAM records of the audit log (process ids, session numbers and
  the machine's own name left out). The subtest with the daemon stopped
  passed too. 6 minutes.
- Run 11 (commit 718434a, helper sandbox on): passed, all 26 identical;
  `oxipam-modhost --check` reports all six parts in effect on the NixOS
  kernel.
- Run 12 (commit f7b331c): passed, 27 of 27; new is sudo by SSH agent
  (pam_ssh_agent_auth), which could not have worked before that commit.
- Run 13 (commit d636804, passwords changed in Rust): 26 of 27. The
  journal of the *stock* machine lacked "(sd-pam): session closed for user
  bob". Stock (sd-pam) logs that itself just before it is killed, and most
  of these lines get lost (1 of 5 arrived); the test now fills in what
  stock would have logged and still demands the line from oxipam.
- Run 14 (commit 812e5c8): passed, 27 of 27, and all six sandbox checks.
- Runs 15 and 16: every comparison made was identical, but the checks of
  the daemon's limits failed, rightly. `ProtectSystem=strict` left /home,
  /root and all of /run writable for it, and the daemon killed each helper
  after it had said it was done, which systemd logged as a failed unit at
  every login that used a C module. The limits are now a quick test of
  their own, `vm-daemon` (one machine, 3 minutes).
- Run 17 (the commit "The daemon cannot write to /run either"): passed, 28
  of 28; new are the session's kernel keyrings (sshd and login run
  pam_keyinit in the test). `vm-daemon` passed: /etc and /run/oxipam are
  the only 2 of 19 places it can write to. All six sandbox checks passed.
- Run 18 (commit "Daemon and module helper talk by one table"): passed,
  28 of 28, and all seven sandbox checks (`model-talk` is new). `vm-daemon`
  not rerun: nothing it looks at changed.
- Run 19 (commit "pam_keyinit and pam_loginuid written from their
  descriptions"): passed, 28 of 28, and all seven sandbox checks; `vm-daemon`
  passed too. Seen in its log: systemd calls `oxipamd.service` started before the
  daemon listens, so a login in the first half second after a manual start
  falls back to a private engine. Harmless for root callers; `Type=notify`
  would close the gap.
- Run 20 (commit "Application and daemon talk by one table"): passed, 28 of
  28, all seven sandbox checks and `vm-daemon`.

## Decisions

- **Name** `oxipam` is a placeholder. Renaming is a search-and-replace.
- **Shim is Rust, not C.** A `cdylib` with `unsafe` only at the C boundary.
  One C file remains for `pam_prompt`/`pam_syslog`, because defining
  C-variadic functions is still unstable in Rust (checked on rustc 1.97:
  error E0658, feature `c_variadic`).
- **Process effects** (DESIGN section 6): the daemon never changes the
  caller's process; it asks the shim, with a closed enum, in the middle of
  the stack call, and gets the errno back. First version returned the list
  with the call's result. That was wrong for pam_systemd after
  pam_loginuid: logind names the session after the audit session id, which
  must exist before pam_systemd runs.
- **pam_systemd is native** and registers the *caller's* pid with logind
  over Varlink (systemd 258+). Run from its `.so` in the helper it would
  register the helper. No D-Bus client: an older logind is not supported.
- **Peer identity**: the daemon keeps the peer's pidfd inode number and
  passes it to logind with the boot id, so logind checks it is the same
  process.
- **Daemon down**: a root caller starts `oxipamd --stdio` for itself.
  Considered and dropped: running the engine inside the application
  (defeats the point), and a setuid helper for unprivileged callers (a new
  setuid program is the opposite of what this project is for; they fail
  closed and the service restarts within 100 ms).
- **Options file** `/etc/oxipam/oxipamd.conf`, one argument per line, so
  the service and a private engine run the same way.
- **No flake-parts in the flake itself.** nixpkgs is the only input; a
  `flakeModules.default` is exported for flake-parts users. Reason: fewer
  inputs for people who vendor this, and see "Environment facts".
- **Peer policy** (DESIGN section 5): root callers may do anything; others
  may authenticate and check only their own account.
- **Wire format** is positional and canonical (one message, one encoding) so
  it is easy to model in Lean.
- **State sync**: each stack call carries the application-visible items and
  environment both ways. AUTHTOK/OLDAUTHTOK never leave the daemon.
- **User database**: the daemon parses /etc/passwd, /etc/shadow, /etc/group
  itself. No NSS, so no C plugins loaded into the daemon. An nscd-protocol
  client (NixOS runs nsncd) is the planned way to reach non-file users.
- **Build tree** lives outside the shared folder (it is slow for
  `target/`); every commit is pushed to the copy in the share.

- Log lines travel back to the caller (2026-12-24). Linux-PAM's modules
  call syslog from inside sshd or sudo, so the journal files their lines
  under that program, and tools that read the journal by unit or program
  (fail2ban, people) expect them there. A privileged caller therefore
  gets `Reply::Log` and writes the line itself; lines for unprivileged
  callers stay in the daemon's log, since they are for the administrator.
  If the caller has gone away nothing is logged, as a dead process would
  not have logged either. `oxipamd --log-in-daemon` turns this off.
- `getlogin()` is computed for the caller (`login.rs`): audit login id
  first, then utmp for the terminal on its standard input. glibc 2.39 and
  2.44 both fall back to utmp when the login id is unset; checked with a
  small C program, because the source reads as if it did not.
- logind's `ReleaseSession` is an effect performed by the application:
  logind accepts it only from a process inside the session.

- An unprivileged child may close the session it inherited, and nothing it
  says about that session counts (DESIGN section 5). The first version of
  the rule (929c918) had the hole that is described there: the child could
  name another user or service, and the daemon ran that stack as root.
  Found by reading, one day old, never deployed. The lesson: Linux-PAM
  needs no such check because its modules run with the caller's rights;
  every "let X also do Y" here has to ask whose rights Y runs with.
- `(sd-pam)` closes its session in a race with systemd's SIGKILL. Three
  round trips to reconnect lost it, so the first heir of a dead process
  claims and uses the inherited stream.

- **Helper sandbox.** Until Dec 24 no scenario ran the C modules without a
  native port, apart from pam_xauth without a display. "All suites pass"
  said nothing about them, or about whether a sandbox leaves them enough.
  The 44 `mod-*` scenarios do. They found that libpam's own lines from
  inside the helper went to syslog under the helper's name (fixed).
- Porting password changes, what the comparison turned up:
  - nixpkgs builds libxcrypt without `$5$`. Stock PAM on NixOS refuses to
    make such hashes and lets nobody in with one; ours did both. Now
    `--hash-schemes`.
  - `pam_modutil_search_key` in the shim (used by C modules in the helper)
    minded the case of keys, where Linux-PAM does not. One implementation
    for both now (`oxipam-proto/src/keyfile.rs`).
  - Debian and Ubuntu's `obscure` option does nothing: its flag is bit 32
    and is passed on in an `unsigned int`. We accept it and do the same.
  - The test's own `/dev/log` was read only after each run. The kernel
    queues about ten lines; an eleventh made `syslog(3)` wait for ever.
  - The temporary file has one fixed name. That is safe under the lock, and
    what a crash leaves behind is gone after the next change. The C module
    uses random names, which stay in `/etc` with hashes in them.
- nixpkgs' Linux-PAM keeps old passwords (`remember=`, pam_pwhistory) in
  its own store path. On NixOS that is read-only, so those options fail
  there with stock PAM too, unless `file=` points elsewhere. The tests now
  mount the store read-only; before, they wrote into it.
- The needs of a service are worked out when its configuration is loaded,
  not when the helper starts: during a stack walk the configuration is
  taken out of the transaction. A first version looked there, found
  nothing and would have fallen back to no sandbox at all.

## Environment facts (checked 2026-12-24)

- This workspace: Ubuntu 24.04, root, real Linux-PAM 1.5.3 installed with
  `pam_debug.so`, so differential tests against the C library run here.
- No `/dev/kvm` here. NixOS VM tests run under software emulation (slow;
  see "VM test runs").
- GitHub is only reachable for repositories attached to the workspace, so
  `nix flake lock` cannot fetch here. No `flake.lock` is committed; builds
  here use `--no-write-lock-file --override-input nixpkgs path:<nixpkgs
  source in the store>`. On your machine: `nix flake lock` once.
- PID 1 of this container reaps orphans slowly: private engines show up
  as `<defunct>` for a second or two after a test run. Not a leak.
- nixpkgs unstable: linux-pam 1.7.3, systemd 262, Lean 4.35.0.
- Lean comes from nixpkgs (`nix build nixpkgs#lean4`); the Lean release
  host is not reachable from this workspace.
- Linux-PAM 1.5.3 and 1.7.3 have the same `libpam.map` and the same
  `_pam_dispatch_aux`.

## Things the differential tests taught us

- A leading `-` on the type does not skip a missing module; it only
  silences the log line. The entry still returns PAM_MODULE_UNKNOWN.
- `pam_deny`'s acct_mgmt returns PAM_AUTH_ERR, not PAM_ACCT_EXPIRED.
- `_pam_reset_timer` clears only the "set" flag; the stale delay value is
  still passed to the PAM_FAIL_DELAY callback later. Kept, because
  applications see it.
- `pam_chauthtok` with PRELIM/UPDATE flags from the application returns
  PAM_SYSTEM_ERR before the delay callback runs.
- **Debian patches the evaluator**: in setcred/close_session a jumping entry
  does not count as "ok" (upstream it does). Hence `--flavor debian`.
  `@include` is also Debian-only.
- Linux-PAM 1.5.3 overflows its stack on an include loop; 1.6+ limits the
  include depth to 16. We follow 1.7.3.
- An account whose passwd entry says "x" but has no shadow line gives
  PAM_AUTHINFO_UNAVAIL from pam_unix auth in both versions.

- **fork.** Two patterns exist in real programs and both are scenarios now.
  login and su: the child drops its copy of the handle
  (`pam_end(PAM_DATA_SILENT)`), the parent keeps the session. systemd: the
  parent execs away and a child (`sd-pam`) closes the session later. The
  second one found two bugs: the shim let go of the inherited connection
  before its own had joined (the daemon ends a transaction with its last
  connection), and the module helper had a parent-death signal, which
  Linux delivers when the *thread* that started it exits, i.e. when the
  first connection's thread ends.
- **Descriptors.** Linux-PAM holds no descriptor between calls, so a
  program may `closefrom(3)` between two PAM calls, and the number may be
  reused for its own file. The shim checks before every use that its
  descriptor still is its socket (device and inode); if not it neither
  writes to nor closes that number, and rejoins the transaction with the
  token. For that the daemon keeps a privileged caller's transaction for
  10 seconds after its last connection is lost without `pam_end`.
- **Daemon death.** Everything an application can see of a transaction
  lives in the handle and travels with each call, so the shim can start a
  transaction over when the daemon has lost it. Writing to the dead
  socket does not raise SIGPIPE (checked: the program survives).
- `pam_debug` can return PAM_MODULE_UNKNOWN on purpose, so "the native
  module returned MODULE_UNKNOWN" cannot mean "not ported, run the C
  one". A module now declares what it has not ported.
- Since 1.6, pam_unix never reads shadow itself; it always runs
  `unix_chkpwd`. pam_unix decides by `getuid()` whether to ask for the
  current password, so the helper has to carry the caller's real uid.

- Modelling the wire format in Lean showed the Rust writer did not limit
  the group list inside `Effect::SetGroups` while the reader does. Fixed.
- A test operation that revokes "this process's session keyring" revoked
  root's default one (`_uid_ses.0`) when the module under test had made
  none. That keyring belongs to every root process without a session
  keyring of its own, and the kernel keeps a revoked one for five minutes:
  every keyring scenario run in that time printed `errno 126` for
  both libraries, identically, and so passed for the wrong reason.
  `revoke-keyring` now touches only a keyring named `_ses`.
- pam_keyinit and pam_loginuid do more than their manual pages say, and
  some of it shows only in odd places: a set-uid program, root without a
  capability, a user namespace, no `/proc`, no audit socket. The test
  program can now make each of those (`drop-cap`, `userns`, `no-proc`,
  `no-audit`), and `ids` and `threadstate` show what a call left behind
  in the thread. Linux-PAM's pam_keyinit leaves the saved gid changed
  after it revokes a keyring.

- Comparing log lines (the runner serves `/dev/log`) found 152 scenarios
  that differed where transcripts had been identical for days: libpam's
  own complaints about a broken configuration, the order and priority of
  lines, a trailing newline, `DEFAULT` against `Default`. Whatever is not
  compared drifts.

## Dead ends

- Limiting `oxipamd.service` while it starts the helpers itself: a unit's
  limits hold for all children, so it could only forbid what no C module
  ever needs. Hence the helper socket (DESIGN section 8).

- **Linking the Lean executable with Ubuntu's `cc`.** The nixpkgs Lean
  runtime needs the libstdc++ it was built with; `LEAN_CC` must point at the
  nixpkgs gcc. `lean --run Main.lean` would avoid linking but is slow.

- **rustc cdylib for the shim.** rustc passes its own anonymous version
  script, which cannot be combined with Linux-PAM's named version nodes.
  The shim is a `staticlib` linked by `scripts/link-shim.sh` instead.
- **systemd socket activation in the daemon.** Adopting fd 3 needs one
  `unsafe` (`from_raw_fd`); the daemon binds its own socket to stay
  `forbid(unsafe_code)`. Revisit with a one-function helper crate if boot
  ordering becomes a problem.
- **`rustix::param::linux_secure()`** is not public API. The shim uses
  `getauxval(AT_SECURE)` through libc; the typed client never reads the
  socket override from the environment at all.

## Known gaps (not done)

- pam_unix: changing a password on a NIS server runs the C module in the
  helper. DES and bigcrypt hashes do not let anyone in and are not made.
- Audit records: written by the client library for every stack call
  (DESIGN section 6), unit-tested for their text and framing, and (see VM
  test runs) compared with libpam's in the VM with auditd. Records that
  modules write themselves (pam_faillock) come from the helper and carry
  its process id. The typed Rust client writes no `bad_ident` record. A
  host name in `PAM_RHOST` is not resolved to an address.
- `unix_chkpwd`'s own log lines ("password check failed for user (x)")
  do not appear: the native pam_unix checks passwords itself.
- No NSS: only users in /etc/passwd and /etc/shadow exist for the daemon.
  LDAP, systemd-homed and DynamicUser accounts are invisible to it.
- pam_systemd: no D-Bus fallback (needs logind's Varlink interface,
  systemd 258+), no `area=`, no `inhibit=`, no
  `default-capability-bounding-set=`, no JSON user records, no terminal
  context escape sequence (OSC 3008).
- A C module that asks the user something from a `pam_set_data` cleanup
  gets PAM_CONV_ERR: the application is in `pam_end` and not listening. With
  Linux-PAM it would get an answer.
- pam_lastlog2, pam_faillock, pam_mkhomedir,
  pam_succeed_if, pam_wheel, pam_access, pam_time, pam_securetty,
  pam_motd, pam_mail, pam_exec, pam_group, pam_xauth: no native port; they
  run from their `.so` in the helper. That is wrong for the ones that act
  on the calling process (pam_group: the daemon warns).
- Helper sandbox: pam_u2f needs `/dev` (keys are plugged in while it
  waits) and pam_fprintd the system D-Bus, either of which leads to root
  for a process with uid 0, so listing them would only look good. "Wide"
  stops little.
- pam_env with `user_readenv=1` runs from its `.so` (it reads a file as the
  user). pam_keyinit's `debug` lines, which name keyring numbers, are not
  logged. Linux-PAM 1.5.3's limit of 8192 bytes for a value is not imitated.
- pam_keyinit remembers its keyring per PAM handle, Linux-PAM's per
  process; it changes no id to revoke a keyring, where Linux-PAM's leaves
  the thread's saved gid at the user's. For an unprivileged caller, who
  gets no effects, pam_keyinit and pam_loginuid return PAM_IGNORE.
  `docs/specs/` has the details.
- Programs that a C module leaves behind (gnome-keyring-daemon started by
  pam_gnome_keyring) stay in the cgroup of the helper's unit
  (`KillMode=process` lets them live), not in the user's session, so
  logging out does not end them the way it does with Linux-PAM. Found by
  reading, not tested.
- An environment variable that the application sets for itself after it
  was started (`setenv`) does not reach C modules: `/proc` shows the
  environment it was started with.
- The peer's pidfd is opened after `connect`, not taken with
  `SO_PEERPIDFD`; see DESIGN section 5.
- `Effect::HoldFd`: on the wire, but descriptor passing is not implemented.
- libpam_misc.so.0 is Linux-PAM's own (it only calls libpam's public
  API); libpamc.so.0 likewise.
- An unprivileged caller with the daemon down fails closed
  (PAM_AUTHINFO_UNAVAIL).
- A private engine is reachable only through the descriptor it was started
  with: if the application closes that, the transaction is lost and the
  next call fails.
- Two processes cannot use one private engine at the same time (it has one
  stream). After a parent has died, two children that both go on with the
  handle would read each other's answers. With the daemon they do not.
- A caller in another pid namespace (a container with the socket bind
  mounted in) shows up with process id 0, which rustix's types do not
  allow for. Untested; do not mount the socket into containers.
- A daemon restart loses what the daemon remembered of open transactions
  (that authentication succeeded, module data, the helper process). The
  library starts such a transaction over on its next call, which a
  privileged caller does not notice (`tests/diff/daemon_restart.py`); an
  unprivileged one has to authenticate again. A call that was in flight
  when the daemon died fails and is not repeated.
- Item strings that are not UTF-8 are converted lossily.
- The shim's `unsafe` has had no Miri run. Valgrind is clean, see above.
- Debian's patched pam_limits is not imitated (`--flavor debian` affects
  the evaluator and pam_unix).
- pam_keyinit and pam_loginuid were first written as ports and then written
  again without their GPL-only source (`docs/specs/`). The repository's
  history begins after that. Commits named in these notes are from before.

## Next

1. `SO_PEERPIDFD`.
2. `Type=notify` for `oxipamd.service` (see VM run 19).
3. Miri for the parts of the shim that make no system calls.
4. An NSS-free way to non-file accounts (nscd protocol to nsncd, or
   systemd's userdb Varlink).
