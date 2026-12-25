# Lean

Lean 4 (v4.35.0, core library only; no Mathlib).

```sh
cd lean && lake build          # checks every proof, builds oxipam-model
```

If linking `oxipam-model` fails with undefined `std::__detail::…` symbols,
Lean's runtime and your system C++ library disagree; point `LEAN_CC` at the
compiler Lean was built with (on Nix: the `gcc` of the same nixpkgs).

## What is proved

All statements are about the Lean definitions in this directory. Each
`theorem` below is checked by Lean's kernel; none uses `sorry`, and
`#print axioms` shows only Lean's standard axioms (`propext`, `Quot.sound`,
and `Classical.choice` in one case).

### `Oxipam/Stack.lean`: the stack walk

A model of `_pam_dispatch_aux` (Linux-PAM) as ported in
`crates/oxipam-core/src/eval.rs`: control flags, jumps, substacks, `reset`,
frozen chains for `pam_setcred`/`pam_close_session`, both flavors
(upstream, Debian), suspension on `PAM_INCOMPLETE`.

| Theorem | Says |
|---|---|
| (definition of `go`) | The walk terminates for every configuration. Lean accepts the definition only with that proof (`step_lt`). |
| `dispatch_empty` | A service with no modules is refused. |
| `success_has_witness` | If a walk ends in `PAM_SUCCESS`, a module entry ran in that walk and returned `PAM_SUCCESS`. Any configuration, any mode, both flavors, any recorded values. |
| `failure_is_final` | Without `reset` actions: once an entry is evaluated with `bad` or `die` (failed `required`/`requisite`, broken line, value out of range), the walk cannot end in `PAM_SUCCESS`. |
| `die_at_top_is_last` | A top-level entry evaluated with `die` is the last one evaluated: nothing after a failed top-level `requisite` runs. |
| `all_ok_succeeds` | In `pam_authenticate`'s mode: a non-empty stack of top-level modules that all return `PAM_SUCCESS`, each with action `ok` for it, ends in `PAM_SUCCESS`. |
| `trace_sound` | The trace the theorems talk about records what each entry returned and, in `pam_authenticate`'s mode, the action its own configuration gives for that value. |

Not proved: the same properties for a walk resumed after `PAM_INCOMPLETE`
(only tested); anything about `reset` beyond the above; anything about what
modules themselves do.

### `Oxipam/Wire.lean`, `Oxipam/Messages.lean`: the wire format

`Codec α` bundles an encoder, a decoder and proofs of

- `roundtrip`: decoding an encoding returns the value and leaves the rest;
- `canonical`: accepted bytes are exactly the encoding of the value
  returned, and that value is one the encoder accepts.

The combinators (`u8`, `u32`, `u64`, `bytes`, `fixed`, `pair`, `opt`, `list`,
`refine`, `map`, `tagged`) each construct those proofs from their parts'.
`request` and `reply`, the two message types of the protocol, are built only
from combinators, so for both:

| Theorem | Says |
|---|---|
| `request_roundtrip`, `reply_roundtrip` | Every message the encoder accepts decodes to itself. |
| `request_canonical`, `reply_canonical` | Every payload the decoder accepts is the encoding of the message it returns: one message, one byte string. |
| `Codec.enc_injective` | Two different messages never share an encoding. |
| `Codec.prefix_free` | No encoding is a prefix of another. |

`Oxipam/HostMessages.lean` does the same for the messages between the daemon
and the helper that runs C modules: `toHost_roundtrip`, `toHost_canonical`,
`fromHost_roundtrip`, `fromHost_canonical`.

### `Oxipam/Talk.lean`, `Oxipam/HostTalk.lean`: who says what when

`Talk` is about any two parties that take turns, joined by two queues, each
with its own copy of the phase the talk is in. From one property of the
table of phases (`half_duplex`: in any phase only one of them may speak)
follows, for everything that can happen (`Reachable`):

| Theorem | Says |
|---|---|
| `never_refused` | If both send only what their own copy allows, neither ever receives something its copy does not allow. |
| `copies_agree` | When nothing is on its way, the two copies are the same. |
| `never_cross` | At most one direction is in use. |
| `no_deadlock` | They never wait for each other: until the talk is over, one of them can go on. |

`HostTalk` has the table of the daemon and the module helper, which both
programs send and receive through (`Channel` in `hostwire.rs`), and the
results above for it. The rest assumes nothing about the helper, which a C
module may have taken over. For whatever the daemon accepts:

| Theorem | Says |
|---|---|
| `one_result_per_call` | As many results as calls, but for the one that is running. |
| `one_reply_per_question` | As many answers as questions, but for the one that is open. |
| `question_only_in_call` | A question to the user is taken only while a module is running. |
| `after_end_only_logs` | After `End` only log lines and the goodbye are taken. |
| `closed_for_good` | After one message out of turn nothing is taken or sent any more. |

Not covered: time (a module may run for ever, a helper may log for ever),
and what a helper says in its turn. One that was taken over can answer
"success" to a call it was asked to make.

### `Oxipam/CallTalk.lean`: the same between application and daemon

The table is the one that `libpam.so.0` and `oxipamd` send and receive
through (`crates/oxipam-proto/src/turns.rs`). `never_refused` and
`no_deadlock` hold for it: no login hangs because the two ends disagree
whose turn it is. For one end on its own, whatever the other sends:

| Theorem | Says |
|---|---|
| `one_answer_per_request` | As many answers as requests, but for the one that is open. No result is left over to be taken for the answer to a later call. |
| `only_in_call` | The application takes a question for its user, or an order to change its process, only after a `Call` whose result has not come. |
| `hello_first` | A connection that got past its first message began with `Hello`. |
| `closed_for_good` | After one message out of turn nothing is taken or sent any more. |

Not covered: that processes can share a connection after a fork. That an
answer comes from the process that made the call is checked in the daemon,
and tested (`crates/oxipam-daemon/tests/turns.rs`), not proved.

### `Oxipam/Policy.lean`: who may call what

`step peer state function answer` is the engine's table of legal calls: the
next state, and whether a stack runs at all. A peer is privileged or not,
and asks for its own account or not. About peers that are **not**
privileged:

| Theorem | Says |
|---|---|
| `unprivileged_never_in_session` | Whatever they call, in whatever order, no session opens. |
| `unprivileged_runs_no_session_or_password_stack` | The open-session and password stacks never run for them: refused before any module is called. A close-session stack runs for them only on a session that is open. |
| `unprivileged_runs_only` | A stack runs for them in four cases only: authenticating as themselves, the account or credential stack once past `fresh`, and closing an open session. |
| `unprivileged_closes_only_inherited` | The session they close was opened by a privileged caller: among unprivileged calls alone no close-session stack ever runs. |
| `unprivileged_leaves_fresh_only_by_authenticating` | One call leaves `fresh` only if it is a successful authentication as themselves. |
| `unprivileged_progress_needs_authentication` | The same for any sequence of calls: if a new transaction got anywhere, one of the calls was that. |
| `failed_authentication_resets` | For anyone: outside a session, an authentication that is refused or fails puts the transaction back to `fresh`. |

`adopt` models whose word is taken for the service, user, items and
environment that every call carries:

| Theorem | Says |
|---|---|
| `heir_changes_nothing` | On a transaction a privileged caller has used, what an unprivileged one says about it is ignored. |
| `unprivileged_keeps_service_and_user` | Once past `fresh`, an unprivileged caller cannot move a transaction to another service or user. |
| `inherited_close_is_for_the_open_session` | So a close-session stack that runs for them runs for the service and user of the session that is open. |

The model distinguishes three answers of a stack (success, new password
required, anything else) and does not look inside a stack. "Authenticating
as itself" is an input here; that the engine computes it correctly (peer
uid to account name, and that no module changed the user meanwhile) is
ordinary Rust in `guarded_authenticate`.

Decoders are total functions on lists, so "never reads out of bounds" holds
of the model by construction. It says nothing about the Rust reader's memory
safety; that rests on Rust's bounds checks and `#![forbid(unsafe_code)]`.

## What connects the proofs to the code

Nothing here is a proof about the Rust or C source. The link is by test:

| Test | Compares | Last result |
|---|---|---|
| `tests/model/run.py --random N` | Lean stack model and Rust evaluator on random configurations, results, recorded values and suspensions: status, trace and recorded values | 300,000 of 300,000 identical |
| `tests/diff/run.py --model` | The daemon against real Linux-PAM (transcripts), then every stack walk the daemon did replayed in the Lean model | 793 of 793 transcripts identical to nixpkgs linux-pam 1.7.3; 1,664 of 1,664 distinct walks identical in the model |
| `tests/model/policy.py` | Lean policy table and the engine's real transaction, driven by a scripted module, on **every** input: next state and whether a stack ran (360), and what a caller may change (90) | 450 of 450 identical. Complete, not sampled |
| `tests/model/wire.py` | Rust reader/writer and Lean codecs on generated messages of all four kinds, damaged copies and edge cases: same accept/refuse, same bytes | 24,072 of 24,072 identical |
| `tests/model/talk.py` | The tables that application and daemon, and daemon and helper, send and receive through, and `CallTalk.next` and `HostTalk.next`, on **every** entry | 223 of 223 identical (160 and 63). Complete, not sampled |

Modelling who says what when found one: a C module that asks the user
something from a cleanup function left the helper waiting for an answer and
the daemon for the end, until a timeout of 10 seconds. The question is now
refused at once.

Doing the same for application and daemon found one more: the daemon took the
answer to a question from any process that held the socket. After a fork a
child, perhaps with fewer rights, could have answered a prompt for its
parent, or said that the parent's process had been changed. Only the process
that made the call can answer now.

Modelling the wire format found one bug: the Rust writer did not limit the
length of the group list inside `Effect::SetGroups`, which the reader does.
Fixed in the writer.

## Not modelled

- The C boundary of the shim (pointer handling, the conversation callback,
  the two C-variadic functions).
- How the engine decides that a peer is privileged or asks for its own
  account (the inputs of `Policy.step`), and how the daemon finds out who
  sent a message (`SO_PASSCRED`).
- The order of messages between application and daemon (that `Apply` and
  `Conv` only occur inside a call, that every call ends with one `Result`).
  The model covers what each message is, not when it may be sent.
- Configuration parsing, the modules, password hashing.
