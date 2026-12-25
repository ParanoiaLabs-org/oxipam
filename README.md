<p align="center">
  <a href="https://github.com/ParanoiaLabs-org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/brand/paranoia-labs-horizontal-on-dark.svg">
      <img src="docs/brand/paranoia-labs-horizontal-on-light.svg" alt="Paranoia Labs" width="260">
    </picture>
  </a>
</p>

# oxipam

**A drop-in replacement for Linux-PAM that takes authentication code out of
your programs.** `sshd`, `sudo` and `login` keep linking `libpam.so.0`, but
that library is now a thin shim. The stack itself runs in a small Rust
daemon, and C modules that have no Rust port run in a sandboxed helper.

A [Paranoia Labs](https://github.com/ParanoiaLabs-org) project.

> [!WARNING]
> **Experimental. Do not put this on a machine you care about yet.** It
> decides who may log in, and so far it has only run in virtual machines
> and test sandboxes, it knows only the accounts in `/etc/passwd` and
> `/etc/shadow`, and nobody outside the project has reviewed it.
> [Where it stands](#where-it-stands) has the whole list.

## Contents

- [The idea in two minutes](#the-idea-in-two-minutes)
- [Where it stands](#where-it-stands)
- [Drop it into NixOS](#drop-it-into-nixos)
- [Try it without installing anything](#try-it-without-installing-anything)
- [Check the claims yourself](#check-the-claims-yourself)
- [Planned AI-powered code audits](#planned-ai-powered-code-audits)
- [Layout](#layout)
- [Licence](#licence)

## The idea in two minutes

### 1. Where PAM runs today

With Linux-PAM, every program that asks "may this user in?" loads the PAM
library and then loads each configured module into its own process. A
dozen C modules from different authors run inside `sshd` and `sudo`, as
root, with the password in memory. A memory bug in any one of them is a
memory bug in the program that guards the door.

```mermaid
flowchart LR
  subgraph app["sshd, sudo, login (root)"]
    direction TB
    lib["libpam.so.0"] --> m1["pam_unix.so"]
    lib --> m2["pam_systemd.so"]
    lib --> m3["pam_limits.so"]
    lib --> m4["third-party .so"]
  end
```

### 2. Where it runs with oxipam

The library keeps its name, its symbols and its behaviour, so nothing has
to be rebuilt. But it only forwards each call over a Unix socket. The
stack is walked in `oxipamd`, whose Rust crates all forbid `unsafe` code.

```mermaid
flowchart LR
  subgraph app["sshd, sudo, login"]
    shim["libpam.so.0 (thin shim)"]
  end
  subgraph daemon["oxipamd (Rust, no unsafe)"]
    direction TB
    eval["stack evaluator"] --> native["native modules: unix, systemd, limits, env, ..."]
  end
  subgraph helper["oxipam-modhost (sandboxed)"]
    cmods["C modules without a port"]
  end
  shim -- "unix socket" --> eval
  eval -- "only if needed" --> cmods
```

### 3. The daemon decides by who is asking

The kernel tells the daemon who is on the other end of the socket. A root
caller may do what it could do with Linux-PAM. An unprivileged caller can
authenticate as itself and nothing more: it cannot open a session or
change a password. That table is modelled in Lean, with proofs about what
an unprivileged caller can never reach.

### 4. Changes to the calling process still happen in the calling process

Resource limits, the audit login id, the kernel keyring, the session's
logind registration: a module that sets these has to act on the program
that called PAM, not on the daemon. The daemon sends each one back as an
*effect* from a closed list, in stack order, and the shim applies it. That
list is everything the daemon can make an application do to itself.

### 5. C modules still work, at arm's length

A module without a Rust port runs from its original `.so` in a helper
process, one per login. The helper gives up what that module has no use
for before it loads it: writing outside listed paths, the network, most
capabilities, the sockets of other privileged services. A hostile module
written for the test suite gets 3 harmless things done out of 33 attempts;
with the sandbox off it gets 30.

### 6. It fails safe

If the daemon is down, a root caller starts a private engine for that one
transaction, so a stopped service cannot lock you out. An unprivileged
caller is refused. A daemon restart is invisible to a root caller.

### 7. You should not notice the switch

Log lines come from the application, under its name and in Linux-PAM's
words. So do audit records. The test suite runs one C program against
real Linux-PAM and against oxipam and compares every return code, prompt
and log line. A NixOS VM test boots stock NixOS and NixOS with oxipam and
compares 28 observations, from `ssh` and `sudo` to the journal, the audit
log and logind's view of the session.

## Where it stands

**Proved in Lean 4**, about models of the code, with no `sorry`:

| What | Says |
|---|---|
| Stack walk | Terminates; an empty stack refuses; success needs a module that returned success; a failed `required` or `requisite` is final |
| Wire format | Every message round-trips and has exactly one encoding; no encoding is a prefix of another |
| Call policy | An unprivileged caller never opens a session, never runs a password stack, and gets nowhere without authenticating as itself |
| Talk with the module helper | Daemon and helper never wait for each other; a helper that was taken over gets one answer per call and can prompt only during one |

The proofs are about Lean definitions. The link from each model to the
Rust code is a test, complete where the input space is small (the policy
table, the turn table) and randomised where it is not.
[lean/README.md](lean/README.md) lists every theorem and what it leaves
out.

**Guaranteed by the compiler:** no `unsafe` in the parser, evaluator,
native modules, daemon or client; return codes and control actions are
enums; with the typed Rust client, calling PAM functions in the wrong
order does not compile.

**Tested:**

| What | Result |
|---|---|
| Side by side with Linux-PAM 1.7.3 (nixpkgs) | 946 of 951 scenarios identical; the other 5 differ on purpose |
| Side by side with Linux-PAM 1.5.3 (Ubuntu 24.04) | 883 of 884; on the last the reference library crashes |
| The same with every module run from its C original in the helper | identical |
| Password files under a kill at 65 points, a full disk, 48 changes at once | always the old file or the new one |
| NixOS VM, stock against oxipam | 28 of 28 observations identical |
| What the daemon's own service can write to | `/etc` and its socket directory only, of 19 places tried |

**Not done:**

- It has never run on a real system, only in virtual machines and
  sandboxes.
- Accounts come from `/etc/passwd` and `/etc/shadow` only. Users from LDAP,
  SSSD, systemd-homed or `DynamicUser=` do not exist for it.
- The `unsafe` code at the C boundary of `libpam.so.0` has been reviewed
  by its author only. Valgrind finds no memory error or leak in it in any of
  the 951 side-by-side scenarios; it has had no Miri run.
- No review from outside the project. The planned audits are below.
- logind registration needs systemd 258 or later.

[docs/DESIGN.md](docs/DESIGN.md) section 9 lists each claim with what
checks it. [NOTES.md](NOTES.md) has every known gap.

## Drop it into NixOS

Nothing that links libpam is rebuilt. The module makes the store path
that programs were built with lead to oxipam in the finished system, and
leaves `security.pam.services` and `/etc/pam.d` exactly as they are.

### 1. Add the flake

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.oxipam = {
    url = "github:ParanoiaLabs-org/oxipam";
    # Build against your nixpkgs, so that it stands in for your linux-pam.
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, oxipam, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        oxipam.nixosModules.default
        { security.oxipam.enable = true; }
      ];
    };
  };
}
```

With flake-parts, `imports = [ inputs.oxipam.flakeModules.default ];` adds
the packages to `perSystem` and the module to `flake.nixosModules`.

### 2. Build first, switch later

```sh
nixos-rebuild build --flake .#myhost   # shows the cost: copying, no compiling
nixos-rebuild test  --flake .#myhost   # active until the next reboot
nixos-rebuild switch --flake .#myhost  # when you are satisfied
```

Keep a root shell open the first time.

### 3. See that it took

```sh
systemctl is-active oxipamd.service
journalctl -u oxipamd -b            # the daemon about itself
journalctl -t sshd-session -b       # what modules log: under the caller, as before
```

### 4. Go back

```sh
nixos-rebuild switch --rollback
```

or pick the previous generation at boot. The swap is part of the system
closure and nothing else: no state is migrated and nothing in `/etc` is
changed, so the previous generation is Linux-PAM again.

### Options

| Option | Default | What it does |
|---|---|---|
| `security.oxipam.enable` | `false` | Run `oxipamd` and swap the library |
| `security.oxipam.swapLibrary` | `true` | Swap through `system.replaceDependencies`, with no rebuilds. Turn off if you overlay `pkgs.pam` instead |
| `security.oxipam.preferLegacy` | `[ ]` | Modules to run from Linux-PAM's own `.so` although a Rust port exists, for example `[ "pam_unix" ]` |
| `security.oxipam.helperSandbox` | `true` | Sandbox the helper that runs C modules |
| `security.oxipam.hardenDaemon` | `true` | Hold the daemon's service to a read-only system but for `/etc`, no network and six capabilities |
| `security.oxipam.package` | this flake's | The package that stands in for `pkgs.linux-pam` |
| `security.oxipam.extraArgs` | `[ ]` | Extra arguments for `oxipamd` |

### Good to know

- The swap uses import-from-derivation and copies the affected store paths
  at every system build: a few minutes and some disk, no compilation.
- Only the system closure is rewritten. A program from `nix shell` still
  loads real Linux-PAM and keeps working.
- Modules with a Rust port: `pam_unix`, `pam_systemd`, `pam_limits`,
  `pam_env`, `pam_keyinit`, `pam_loginuid`, `pam_umask`, `pam_permit`,
  `pam_deny`, `pam_rootok`, `pam_nologin`, `pam_shells`, `pam_localuser`,
  `pam_faildelay`, `pam_echo`, `pam_warn`, `pam_debug`. Everything else
  runs from its `.so` in the helper. `oxipamd --list-modules` prints the
  list.

[docs/DESIGN.md](docs/DESIGN.md) section 10 has how the swap works and
where it stops.

## Try it without installing anything

On any Linux, from a checkout:

```sh
cargo build --release
scripts/link-shim.sh                  # -> target/shim/libpam.so.0
sudo target/release/oxipamd --socket /run/oxipam/pamd.sock &
LD_PRELOAD=$PWD/target/shim/libpam.so.0 some-pam-program
```

On Debian and Ubuntu start the daemon with `--flavor debian`.

## Check the claims yourself

```sh
cargo test                            # unit and end-to-end tests, no root needed
cd lean && lake build                 # checks every proof

# Each suite runs in a mount namespace of its own. Nothing on the machine
# changes. About a minute and a half:
sudo tests/diff/all.sh                # side by side with real Linux-PAM
sudo tests/diff/sandbox.py            # a hostile C module against the sandbox
sudo tests/diff/pwsafe.py             # password files under kills and a full disk
sudo tests/diff/served.py             # a module helper that breaks the rules

tests/model/run.py --random 300000    # Lean stack model against the Rust evaluator
tests/model/wire.py                   # Lean codecs against the Rust reader and writer
tests/model/policy.py                 # Lean call policy against the engine: all 450 inputs
tests/model/talk.py                   # Lean turn table against the Rust one: all 223 entries

nix flake check                       # the sandbox-safe ones of the above
nix build .#checks.x86_64-linux.vm-login -L    # stock NixOS against oxipam, needs KVM
nix build .#checks.x86_64-linux.vm-daemon -L   # what the daemon's service may do
```

No `flake.lock` is committed yet: run `nix flake lock` once in a checkout.

## Planned AI-powered code audits

None has been done yet. The plan, in [docs/AUDITS.md](docs/AUDITS.md):

- **Independent reviewers.** Each audit is run by AI sessions that get the
  code and the threat model, not the authors' conclusions.
- **By risk.** First the `unsafe` code at the C boundary, then who the
  daemon believes, then the password files, the sandbox and the NixOS
  module.
- **A finding counts when a test shows it.** Every reported problem is
  reproduced as a failing test before it is accepted, and the test stays.
- **Published whole.** Each audit lands in `docs/audits/` with its date,
  commit, scope, method, findings and false alarms.
- **Repeated.** Before every release, and whenever `unsafe` code changes.

An AI audit is a cheap, repeatable second reader. It does not replace
review by people, which is welcome: see [SECURITY.md](SECURITY.md).

## Layout

| Path | What | `unsafe` |
|---|---|---|
| `crates/oxipam-proto` | PAM constants, validated names, `Secret`, wire format | forbidden |
| `crates/oxipam-core` | pam.d parser, stack evaluator, typestate transaction, native modules | forbidden |
| `crates/oxipam-daemon` | `oxipamd`: peer credentials, policy, transactions | forbidden |
| `crates/oxipam-client` | transport; typestate API for new Rust programs | forbidden |
| `crates/oxipam-shim` | `libpam.so.0` with Linux-PAM's ABI and symbol versions | at the C boundary only |
| `crates/oxipam-shim/c` | `pam_prompt` and `pam_syslog` (C-variadic); the helper's `main` | C |
| `nix`, `flake.nix` | packages, sandbox checks, NixOS module, VM tests | |
| `lean` | Lean 4 models and proofs | |
| `include/security` | Linux-PAM's public headers, unmodified | |
| `tests/diff` | the same C program against Linux-PAM and oxipam | |
| `tests/model` | the Lean models against the Rust code | |

New Rust programs do not need the C API at all: `oxipam-client` has a
typestate interface in which calling things in the wrong order does not
compile.

## Licence

[LGPL-2.1-or-later](LICENSE): programs under any licence may link
`libpam.so.0`. [COPYRIGHT.md](COPYRIGHT.md) credits the authors of Linux-PAM
and systemd, whose code much of this was written to match, and says how the
two modules that are GPL only there were written without their source.
