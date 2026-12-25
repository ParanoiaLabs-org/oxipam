# Planned AI-powered code audits

Status: **planned. None has been run yet.** This file is the plan; results
will be in `docs/audits/`, one file per audit.

## Why

oxipam decides who may log in. Its authors' tests show that it behaves like
Linux-PAM where they thought to look. An audit is for where they did not.
AI reviewers are cheap enough to run before every release and on every
change to the risky parts, and they read all of it every time.

They are a second reader, not a certificate. People miss things and so do
models. Review by people is wanted as well ([SECURITY.md](../SECURITY.md)).

## Rules

1. **Independent.** A reviewer gets the source at one commit, the threat
   model below and nothing else: no design rationale, no list of known
   gaps, no earlier findings. Several reviewers look at the same scope
   without seeing each other's work.
2. **Adversarial.** The task is to break a stated claim, not to say whether
   the code looks fine.
3. **A finding counts when a test shows it.** Each reported problem is
   turned into a test that fails on the audited commit. No test, no
   finding. The test stays in the suite after the fix.
4. **Published whole.** Date, commit, scope, how the reviewers were
   instructed, every finding with its test and fix, and every false alarm
   with why it was one. A report with no false alarms listed was not
   written honestly.
5. **Repeated.** Before every release, and for any change to `unsafe`
   code, the wire format, the call policy or the sandbox.

## Threat model the reviewers get

- **A local user without privileges** who can connect to the daemon's
  socket, run setuid programs that use PAM, and inherit descriptors from
  them. Goal: authenticate as someone else, open a session, change a
  password, or make the daemon or a privileged program misbehave.
- **A remote user** who controls everything a login sends: user names,
  passwords, terminal and host names, timing. Goal: the same, or to crash
  the service so that nobody gets in.
- **A hostile or buggy C module** running in the helper. Goal: get out of
  the sandbox, speak for the daemon, or learn another login's secrets.
- **A hostile application** linked against `libpam.so.0`, passing bad
  pointers and calling in the wrong order. Goal: corrupt the library's
  state for a later, honest use in the same process.

Out of scope: an attacker who is already root, the kernel, and the C
modules themselves.

## Scope, in order

| # | What | The claim to break |
|---|---|---|
| 1 | `crates/oxipam-shim`: the `unsafe` code behind the C API | No call sequence or argument from an application or module corrupts memory |
| 2 | `crates/oxipam-daemon`, `typestate.rs`, `tx.rs` | A caller gets only what its kernel-reported identity allows |
| 3 | `crates/oxipam-proto`: the readers | No byte string makes a reader panic, loop or allocate without bound |
| 4 | `pwfile.rs`, `modules/unix.rs` | The account files are never left half written and only change for a root caller |
| 5 | `crates/oxipam-shim/src/sandbox.rs`, `crates/oxipam-core/src/sandbox.rs` | A listed module can do no more than its list |
| 6 | `nix/module.nix`, `nix/compat.nix` | Enabling the module cannot leave a system without a working login |
| 7 | Native modules against their C originals | No input makes a port let in someone the original refuses |

Tools that go with the reviewers, each on the same scope: valgrind
(`tests/diff/run.py --valgrind`) and Miri for 1, a fuzzer on the readers for 3, the side-by-side suite with
new scenarios for 7.

## Report template

```
# Audit N: <scope>
Date, commit, reviewers (how many, how instructed), time spent
## Findings
### N.1 <title>  severity, who can trigger it
What, test that shows it, fix, commit
## False alarms
What was reported, why it does not hold
## Not looked at
```
