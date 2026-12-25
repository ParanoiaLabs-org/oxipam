//! The stack evaluator: a port of `_pam_dispatch_aux` from Linux-PAM's
//! `pam_dispatch.c`, written as a pure function over a slice.
//!
//! It knows nothing about modules, files or sockets. The caller supplies a
//! closure that runs entry `i` and returns its integer result. That keeps
//! this function small enough to model line by line in Lean
//! (`lean/Oxipam/Stack.lean`) and to test against both the model and the C
//! library.
//!
//! Return values are `i32` here, not `PamCode`, on purpose: the C library
//! lets a module return any integer and has defined behaviour for values
//! outside 0..=31, and a module hosted from a legacy `.so` can still do
//! that. Native modules return `PamCode`, so for them the out-of-range
//! branches are dead.

use crate::action::{Action, Actions};
use oxipam_proto::code::{PamCode, RETURN_VALUES};

/// "No value recorded yet" (`_PAM_INVALID_RETVAL`).
pub const INVALID_RETVAL: i32 = -1;
/// Substack nesting limit (`PAM_SUBSTACK_MAX_LEVEL`).
pub const SUBSTACK_MAX_LEVEL: usize = 16;

const SUCCESS: i32 = PamCode::Success as i32;
const IGNORE: i32 = PamCode::Ignore as i32;
const INCOMPLETE: i32 = PamCode::Incomplete as i32;
const MUST_FAIL: i32 = PamCode::MUST_FAIL as i32;

/// The running verdict of a stack walk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Impression {
    Undef,
    Positive,
    Negative,
}

/// Whether this walk defines the recorded return values or replays them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Frozen {
    /// authenticate, acct_mgmt, open_session, chauthtok: record each value.
    PleaseFreeze,
    /// setcred, close_session: use the recorded value if there is one.
    MayBeFrozen,
    /// Use the recorded value; a missing one is an error. Linux-PAM defines
    /// this mode but no caller uses it.
    MustBeFrozen,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryKind {
    /// A module entry; the `run` closure produces its value.
    Module,
    /// A broken configuration line: always `PAM_PERM_DENIED`.
    MustFail,
    /// The marker that precedes a substack's entries.
    Substack,
}

/// The part of a configuration entry the evaluator needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EvalEntry {
    pub kind: EntryKind,
    /// Substack nesting level, below `SUBSTACK_MAX_LEVEL`.
    pub level: usize,
    pub actions: Actions,
}

/// State kept when a module returns `PAM_INCOMPLETE`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Suspended {
    pub depth: usize,
    pub status: i32,
    pub impression: Impression,
    pub substates: [(Impression, i32); SUBSTACK_MAX_LEVEL],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// The walk finished with this status.
    Finished(i32),
    /// A module returned `PAM_INCOMPLETE`; call again with this state.
    Incomplete(Suspended),
}

/// Where distributions patch the walk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Quirks {
    /// Upstream: in a frozen chain (setcred, close_session) an entry whose
    /// action is a jump also counts as `ok`. Debian and Ubuntu patch that
    /// out, so that the usual `[success=1 default=ignore] pam_unix.so` line
    /// does not make `pam_setcred` report pam_unix's result.
    pub frozen_jump_is_ok: bool,
}

impl Quirks {
    /// Linux-PAM as released (what NixOS, Fedora and Arch ship).
    pub const UPSTREAM: Quirks = Quirks { frozen_jump_is_ok: true };
    /// Linux-PAM as patched by Debian and Ubuntu.
    pub const DEBIAN: Quirks = Quirks { frozen_jump_is_ok: false };
}

/// Jump over `count` entries after entry `i`, staying within its level; a
/// substack and everything in it counts as one. Returns the entry the walk
/// is at afterwards and how many entries were still to skip when the level
/// ran out.
fn skip(entries: &[EvalEntry], mut i: usize, count: u32) -> (usize, u32) {
    let n = entries.len();
    let stack_level = entries[i].level;
    let mut left = count;
    while i + 1 < n && entries[i + 1].level >= stack_level && left > 0 {
        loop {
            i += 1;
            if !(i + 1 < n && entries[i + 1].level > stack_level) {
                break;
            }
        }
        left -= 1;
    }
    (i, left)
}

/// Whether a jump of `count` from entry `i` runs past the end of its
/// level: Linux-PAM's "bad jump in stack", which fails the stack.
pub fn jump_overruns(entries: &[EvalEntry], i: usize, count: u32) -> bool {
    skip(entries, i, count).1 != 0
}

/// Walk `entries`.
///
/// - `cached[i]` is the recorded return value of entry `i`
///   (`INVALID_RETVAL` if none). In `PleaseFreeze` mode it is written, in the
///   other modes read. `cached.len()` must equal `entries.len()`.
/// - `resume` continues a walk that returned `Outcome::Incomplete`.
/// - `run(i)` runs entry `i`, which is always of kind `Module`.
///
/// An empty `entries` yields `PAM_PERM_DENIED`, as Linux-PAM does for a
/// service with no modules of the requested type.
pub fn dispatch(
    entries: &[EvalEntry],
    quirks: Quirks,
    frozen: Frozen,
    cached: &mut [i32],
    resume: Option<Suspended>,
    run: &mut dyn FnMut(usize) -> i32,
) -> Outcome {
    dispatch_observed(entries, quirks, frozen, cached, resume, run, &mut |_, _, _| {})
}

/// [`dispatch`], reporting every evaluated entry to `observe` as
/// `(index, value returned, action taken)`. The value is the entry's own
/// (`PAM_PERM_DENIED` for a broken line), before any substitution. This is
/// the trace the Lean model defines; `model::Case` prints it.
pub fn dispatch_observed(
    entries: &[EvalEntry],
    quirks: Quirks,
    frozen: Frozen,
    cached: &mut [i32],
    resume: Option<Suspended>,
    run: &mut dyn FnMut(usize) -> i32,
    observe: &mut dyn FnMut(usize, i32, Action),
) -> Outcome {
    dispatch_granting(entries, quirks, frozen, cached, resume, run, observe, &mut |_| {})
}

/// [`dispatch_observed`], also reporting to `grant` every entry libpam
/// marks as a grantor: one whose success went into a positive result.
/// libpam lists these in the audit record of a successful call. The marks
/// do not influence the walk.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_granting(
    entries: &[EvalEntry],
    quirks: Quirks,
    frozen: Frozen,
    cached: &mut [i32],
    resume: Option<Suspended>,
    run: &mut dyn FnMut(usize) -> i32,
    observe: &mut dyn FnMut(usize, i32, Action),
    grant: &mut dyn FnMut(usize),
) -> Outcome {
    assert_eq!(entries.len(), cached.len());
    let n = entries.len();

    let (skip_depth, mut status, mut impression, mut substates) = match resume {
        Some(s) => (s.depth, s.status, s.impression, s.substates),
        None => (0, MUST_FAIL, Impression::Undef, [(Impression::Undef, MUST_FAIL); SUBSTACK_MAX_LEVEL]),
    };

    let mut prev_level = 0usize;
    let mut i = 0usize;
    while i < n {
        // `stack_level` is the level of the entry this iteration started on.
        // The C code keeps using it after a jump or an early exit has moved
        // the cursor, and so do we.
        let stack_level = entries[i].level;
        debug_assert!(stack_level < SUBSTACK_MAX_LEVEL);

        'body: {
            // Skip entries that already ran before a suspension.
            if i < skip_depth {
                break 'body;
            }

            // Remember the state on entering a substack.
            if prev_level < stack_level {
                substates[stack_level] = (impression, status);
            }

            let retval = match entries[i].kind {
                EntryKind::MustFail => MUST_FAIL,
                EntryKind::Substack => break 'body,
                EntryKind::Module => run(i),
            };

            if retval == INCOMPLETE {
                return Outcome::Incomplete(Suspended { depth: i, status, impression, substates });
            }

            let cached_retval = match frozen {
                Frozen::PleaseFreeze => {
                    cached[i] = retval;
                    retval
                }
                Frozen::MayBeFrozen if cached[i] == INVALID_RETVAL => retval,
                Frozen::MayBeFrozen | Frozen::MustBeFrozen => cached[i],
            };

            // An out-of-range value is a failed module.
            let raw = retval;
            let (retval, action) = if (0..RETURN_VALUES as i32).contains(&cached_retval) {
                (retval, entries[i].actions.0[cached_retval as usize])
            } else {
                (MUST_FAIL, Action::Bad)
            };
            observe(i, raw, action);

            let mut decision_made = false;
            match action {
                Action::Reset => {
                    (impression, status) = substates[stack_level];
                }
                Action::Ok | Action::Done => {
                    if impression == Impression::Undef
                        || (impression == Impression::Positive && status == SUCCESS)
                    {
                        // With a frozen chain we can get here with IGNORE;
                        // do not let that become the status.
                        if retval != IGNORE || cached_retval == retval {
                            impression = Impression::Positive;
                            status = retval;
                        }
                    }
                    if impression == Impression::Positive {
                        if retval == SUCCESS {
                            grant(i);
                        }
                        if action == Action::Done {
                            decision_made = true;
                        }
                    }
                }
                Action::Bad | Action::Die => {
                    if impression != Impression::Negative {
                        impression = Impression::Negative;
                        status = if retval == IGNORE { MUST_FAIL } else { retval };
                    }
                    if action == Action::Die {
                        decision_made = true;
                    }
                }
                Action::Ignore => {}
                Action::Jump(count) => {
                    // In a frozen chain a jumping entry also counts as
                    // "required".
                    if quirks.frozen_jump_is_ok
                        && frozen != Frozen::PleaseFreeze
                        && (impression == Impression::Undef
                            || (impression == Impression::Positive && status == SUCCESS))
                        && (retval != IGNORE || cached_retval == retval)
                    {
                        if impression == Impression::Undef && retval == SUCCESS {
                            grant(i);
                        }
                        impression = Impression::Positive;
                        status = retval;
                    }

                    let left;
                    (i, left) = skip(entries, i, count.get());
                    if left != 0 {
                        // "bad jump in stack"
                        impression = Impression::Negative;
                        status = MUST_FAIL;
                    }
                }
            }

            if decision_made {
                // Leave the current level.
                while i + 1 < n && entries[i + 1].level >= stack_level {
                    i += 1;
                }
            }
        }

        prev_level = stack_level;
        i += 1;
    }

    // Sanity check: success needs a positive impression.
    if status == SUCCESS && impression != Impression::Positive {
        status = MUST_FAIL;
    }
    Outcome::Finished(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::parse_bracket;

    const AUTH_ERR: i32 = PamCode::AuthErr as i32;
    const PERM_DENIED: i32 = PamCode::PermDenied as i32;
    const USER_UNKNOWN: i32 = PamCode::UserUnknown as i32;

    fn m(level: usize, actions: Actions) -> EvalEntry {
        EvalEntry { kind: EntryKind::Module, level, actions }
    }

    fn sub(level: usize) -> EvalEntry {
        EvalEntry { kind: EntryKind::Substack, level, actions: Actions::all(Action::Bad) }
    }

    /// Run with fixed per-entry results; return (status, which entries ran).
    fn run(entries: &[EvalEntry], results: &[i32]) -> (i32, Vec<usize>) {
        let mut cached = vec![INVALID_RETVAL; entries.len()];
        let mut ran = Vec::new();
        let out = dispatch(entries, Quirks::UPSTREAM, Frozen::PleaseFreeze, &mut cached, None, &mut |i| {
            ran.push(i);
            results[i]
        });
        match out {
            Outcome::Finished(s) => (s, ran),
            Outcome::Incomplete(_) => panic!("unexpected suspension"),
        }
    }

    #[test]
    fn empty_stack_denies() {
        assert_eq!(run(&[], &[]).0, PERM_DENIED);
    }

    #[test]
    fn required_failure_is_sticky_but_keeps_running() {
        let e = [m(0, Actions::required()), m(0, Actions::required())];
        assert_eq!(run(&e, &[AUTH_ERR, SUCCESS]), (AUTH_ERR, vec![0, 1]));
        assert_eq!(run(&e, &[SUCCESS, SUCCESS]), (SUCCESS, vec![0, 1]));
        // First failure wins.
        assert_eq!(run(&e, &[USER_UNKNOWN, AUTH_ERR]).0, USER_UNKNOWN);
    }

    #[test]
    fn requisite_failure_stops() {
        let e = [m(0, Actions::requisite()), m(0, Actions::required())];
        assert_eq!(run(&e, &[AUTH_ERR, SUCCESS]), (AUTH_ERR, vec![0]));
    }

    #[test]
    fn sufficient_success_stops_unless_already_failed() {
        let e = [m(0, Actions::sufficient()), m(0, Actions::required())];
        assert_eq!(run(&e, &[SUCCESS, AUTH_ERR]), (SUCCESS, vec![0]));
        assert_eq!(run(&e, &[AUTH_ERR, SUCCESS]), (SUCCESS, vec![0, 1]));

        let e = [m(0, Actions::required()), m(0, Actions::sufficient()), m(0, Actions::required())];
        // A prior required failure cannot be rescued by `sufficient`, and the
        // walk does not stop there either.
        assert_eq!(run(&e, &[AUTH_ERR, SUCCESS, SUCCESS]), (AUTH_ERR, vec![0, 1, 2]));
    }

    #[test]
    fn only_optional_ignores_denies() {
        let e = [m(0, Actions::optional())];
        assert_eq!(run(&e, &[AUTH_ERR]).0, PERM_DENIED);
        assert_eq!(run(&e, &[SUCCESS]).0, SUCCESS);
        // `required` returning IGNORE alone also denies.
        let e = [m(0, Actions::required())];
        assert_eq!(run(&e, &[IGNORE]).0, PERM_DENIED);
    }

    #[test]
    fn jump_skips_and_bad_jump_fails() {
        let j1 = parse_bracket("success=1 default=ignore");
        let e = [m(0, j1.clone()), m(0, Actions::requisite()), m(0, Actions::required())];
        // The common Debian idiom: on success skip pam_deny, land on permit.
        assert_eq!(run(&e, &[SUCCESS, AUTH_ERR, SUCCESS]), (SUCCESS, vec![0, 2]));
        assert_eq!(run(&e, &[AUTH_ERR, AUTH_ERR, SUCCESS]), (AUTH_ERR, vec![0, 1]));

        // Jump past the end.
        let j5 = parse_bracket("success=5 default=ignore");
        let e = [m(0, j5), m(0, Actions::required())];
        assert_eq!(run(&e, &[SUCCESS, SUCCESS]), (PERM_DENIED, vec![0]));
    }

    #[test]
    fn jump_counts_substack_as_one() {
        let j1 = parse_bracket("success=1 default=ignore");
        let e = [
            m(0, j1),
            sub(0),
            m(1, Actions::required()),
            m(1, Actions::required()),
            m(0, Actions::required()),
        ];
        assert_eq!(run(&e, &[SUCCESS, 0, AUTH_ERR, AUTH_ERR, SUCCESS]), (SUCCESS, vec![0, 4]));
    }

    #[test]
    fn done_and_die_only_leave_their_substack() {
        let e = [
            sub(0),
            m(1, Actions::sufficient()),
            m(1, Actions::required()),
            m(0, Actions::required()),
        ];
        assert_eq!(run(&e, &[0, SUCCESS, AUTH_ERR, SUCCESS]), (SUCCESS, vec![1, 3]));
        assert_eq!(run(&e, &[0, SUCCESS, AUTH_ERR, AUTH_ERR]), (AUTH_ERR, vec![1, 3]));

        let e = [
            sub(0),
            m(1, Actions::requisite()),
            m(1, Actions::required()),
            m(0, Actions::required()),
        ];
        // `die` in the substack still lets the outer entry run; the failure
        // stays.
        assert_eq!(run(&e, &[0, AUTH_ERR, SUCCESS, SUCCESS]), (AUTH_ERR, vec![1, 3]));
    }

    #[test]
    fn reset_restores_substack_entry_state() {
        let reset = parse_bracket("success=ok default=reset");
        let e = [
            m(0, Actions::required()),
            sub(0),
            m(1, Actions::required()),
            m(1, reset),
        ];
        // Outer success, inner failure, then reset: back to outer success.
        assert_eq!(run(&e, &[SUCCESS, 0, AUTH_ERR, AUTH_ERR]).0, SUCCESS);
    }

    #[test]
    fn out_of_range_value_is_perm_denied() {
        let e = [m(0, Actions::optional()), m(0, Actions::required())];
        assert_eq!(run(&e, &[99, SUCCESS]).0, PERM_DENIED);
        assert_eq!(run(&e, &[-7, SUCCESS]).0, PERM_DENIED);
    }

    #[test]
    fn frozen_chain_replays_recorded_values() {
        // auth: sufficient(success) stops before the second entry.
        let e = [m(0, Actions::sufficient()), m(0, Actions::required())];
        let mut cached = vec![INVALID_RETVAL; 2];
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::PleaseFreeze, &mut cached, None, &mut |i| [SUCCESS, AUTH_ERR][i]);
        assert_eq!(out, Outcome::Finished(SUCCESS));
        assert_eq!(cached, vec![SUCCESS, INVALID_RETVAL]);

        // setcred: first entry's setcred fails, but the recorded value says
        // "success/done"; the status carries the current failure.
        let mut ran = Vec::new();
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::MayBeFrozen, &mut cached, None, &mut |i| {
            ran.push(i);
            [PamCode::CredErr as i32, SUCCESS][i]
        });
        assert_eq!(out, Outcome::Finished(PamCode::CredErr as i32));
        assert_eq!(ran, vec![0]);
    }

    #[test]
    fn frozen_chain_ignore_does_not_become_status() {
        let e = [m(0, Actions::required()), m(0, Actions::required())];
        let mut cached = vec![SUCCESS, SUCCESS];
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::MayBeFrozen, &mut cached, None, &mut |i| [IGNORE, SUCCESS][i]);
        assert_eq!(out, Outcome::Finished(SUCCESS));
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::MayBeFrozen, &mut cached, None, &mut |_| IGNORE);
        assert_eq!(out, Outcome::Finished(PERM_DENIED));
    }

    #[test]
    fn frozen_jump_differs_between_upstream_and_debian() {
        use crate::action::parse_bracket;
        // setcred with nothing recorded: `[default=1] A` then `optional B`.
        let e = [m(0, parse_bracket("default=1")), m(0, Actions::optional())];
        let run = |q| {
            let mut cached = vec![INVALID_RETVAL; 2];
            dispatch(&e, q, Frozen::MayBeFrozen, &mut cached, None, &mut |_| SUCCESS)
        };
        assert_eq!(run(Quirks::UPSTREAM), Outcome::Finished(SUCCESS));
        assert_eq!(run(Quirks::DEBIAN), Outcome::Finished(PERM_DENIED));
    }

    #[test]
    fn incomplete_suspends_and_resumes() {
        let e = [m(0, Actions::required()), m(0, Actions::required()), m(0, Actions::required())];
        let mut cached = vec![INVALID_RETVAL; 3];
        let mut ran = Vec::new();
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::PleaseFreeze, &mut cached, None, &mut |i| {
            ran.push(i);
            [SUCCESS, INCOMPLETE, SUCCESS][i]
        });
        let Outcome::Incomplete(s) = out else { panic!() };
        assert_eq!(s.depth, 1);
        let out = dispatch(&e, Quirks::UPSTREAM, Frozen::PleaseFreeze, &mut cached, Some(s), &mut |i| {
            ran.push(i);
            SUCCESS
        });
        assert_eq!(out, Outcome::Finished(SUCCESS));
        assert_eq!(ran, vec![0, 1, 1, 2]);
    }
}
