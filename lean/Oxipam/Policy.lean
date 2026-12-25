/-
Who may run which stack, and what state the transaction is in afterwards.

This models the table in `crates/oxipam-core/src/typestate.rs` (`step`), the
run-time form of the typestate API. A step takes the peer (is it privileged;
does it ask for its own account), the state, the function called and what
the stack answered, and gives the next state and whether a stack ran at all.

The theorems are about peers that are not privileged: what they can never
reach and what they have to do first. `tests/model/policy.py` compares this
table with the Rust one on every input (there are 360).
-/

namespace Oxipam.Policy

inductive TxState where
  | fresh | authenticated | passwordExpired | authorized | inSession
  deriving DecidableEq, Repr

inductive Op where
  | authenticate | setcred | acctMgmt | openSession | closeSession | chauthtok
  deriving DecidableEq, Repr

/-- What a stack answered, as far as the table can tell answers apart. -/
inductive Res where
  | success | newAuthtokReqd | failure
  deriving DecidableEq, Repr

structure Peer where
  /-- Effective uid 0, or the daemon's own. -/
  root : Bool
  /-- The transaction's user is the account of the peer's own uid. -/
  own : Bool
  deriving DecidableEq, Repr

structure Outcome where
  next : TxState
  /-- Did a stack run? `false`: refused before any module was called. -/
  ran : Bool
  deriving DecidableEq, Repr

/-- Where the account stack's answer leads. -/
def acctNext : Res → TxState
  | .success => .authorized
  | .newAuthtokReqd => .passwordExpired
  | .failure => .authenticated

def step (p : Peer) (s : TxState) (op : Op) (r : Res) : Outcome :=
  match op with
  | .authenticate =>
    if !p.root && !p.own then
      -- Refused: an unprivileged peer authenticates only as itself.
      ⟨if s = .inSession then .inSession else .fresh, false⟩
    else
      match s, r with
      | .inSession, _ => ⟨.inSession, true⟩
      | .authorized, .success => ⟨.authorized, true⟩
      | _, .success => ⟨.authenticated, true⟩
      | _, _ => ⟨.fresh, true⟩
  | .acctMgmt =>
    match s with
    | .fresh => if p.root then ⟨acctNext r, true⟩ else ⟨.fresh, false⟩
    | .inSession => ⟨.inSession, true⟩
    | _ => ⟨acctNext r, true⟩
  | .setcred =>
    match s with
    | .fresh => if p.root then ⟨.authenticated, true⟩ else ⟨.fresh, false⟩
    | s => ⟨s, true⟩
  | .openSession =>
    if !p.root then ⟨s, false⟩
    else match s with
      | .inSession => ⟨.inSession, true⟩
      | _ => ⟨if r = .success then .inSession else .authorized, true⟩
  | .closeSession =>
    -- A session exists only because a privileged peer opened it
    -- (`unprivileged_never_in_session`); whoever holds the handle may
    -- close it. systemd's helper for a user's service manager drops to
    -- the user and closes the session it inherited.
    if p.root || s = .inSession then ⟨.authorized, true⟩ else ⟨s, false⟩
  | .chauthtok =>
    if !p.root then ⟨s, false⟩
    else match s, r with
      | .passwordExpired, .success => ⟨.authorized, true⟩
      | s, _ => ⟨s, true⟩

/-- One call: who made it, which function, what the stack would answer. -/
structure Call where
  peer : Peer
  op : Op
  res : Res

/-- The state after a sequence of calls. -/
def run (s : TxState) : List Call → TxState
  | [] => s
  | c :: cs => run (step c.peer s c.op c.res).next cs

/-- The one call that gets an unprivileged peer anywhere. -/
def Call.authenticatesAsSelf (c : Call) : Prop :=
  c.op = .authenticate ∧ c.peer.own = true ∧ c.res = .success

/-! ## One step -/

/-- An unprivileged peer never makes an open-session or change-password
stack run, and a close-session stack only on a session that is open. -/
theorem unprivileged_runs_no_session_or_password_stack (p : Peer) (s : TxState) (r : Res)
    (h : p.root = false) :
    (step p s .openSession r).ran = false ∧ (step p s .chauthtok r).ran = false ∧
      ((step p s .closeSession r).ran = true → s = .inSession) := by
  cases s <;> simp [step, h]

/-- For an unprivileged peer a stack runs in four cases only: authenticating
as itself, the account or credential stack once it is past `fresh`, and
closing an open session. -/
theorem unprivileged_runs_only (p : Peer) (s : TxState) (op : Op) (r : Res)
    (h : p.root = false) (hr : (step p s op r).ran = true) :
    (op = .authenticate ∧ p.own = true) ∨ (op = .acctMgmt ∧ s ≠ .fresh) ∨ (op = .setcred ∧ s ≠ .fresh) ∨
      (op = .closeSession ∧ s = .inSession) := by
  cases op <;> cases s <;> cases hp : p.own <;> simp_all [step]

/-- An unprivileged peer leaves `fresh` only by authenticating successfully
as itself. -/
theorem unprivileged_leaves_fresh_only_by_authenticating (p : Peer) (op : Op) (r : Res)
    (h : p.root = false) (hn : (step p .fresh op r).next ≠ .fresh) :
    op = .authenticate ∧ p.own = true ∧ r = .success := by
  cases op <;> cases r <;> cases hp : p.own <;> simp_all [step]

/-- An unprivileged peer never enters a session. -/
theorem unprivileged_step_no_session (p : Peer) (s : TxState) (op : Op) (r : Res)
    (h : p.root = false) (hs : s ≠ .inSession) : (step p s op r).next ≠ .inSession := by
  cases op <;> cases s <;> cases r <;> cases hp : p.own <;> simp_all [step, acctNext]

/-- Outside a session, an authentication that does not succeed (refused or
failed) leaves nothing behind, whoever asked. -/
theorem failed_authentication_resets (p : Peer) (s : TxState) (r : Res)
    (hs : s ≠ .inSession) (hr : r ≠ .success) : (step p s .authenticate r).next = .fresh := by
  cases s <;> cases r <;> cases hp : p.root <;> cases ho : p.own <;> simp_all [step]

/-! ## Any sequence of calls -/

/-- Whatever an unprivileged peer calls, in whatever order, no session opens. -/
theorem unprivileged_never_in_session (cs : List Call) (s : TxState)
    (h : ∀ c ∈ cs, c.peer.root = false) (hs : s ≠ .inSession) : run s cs ≠ .inSession := by
  induction cs generalizing s with
  | nil => simpa [run] using hs
  | cons c cs ih =>
    simp only [run]
    apply ih
    · intro c' hc'
      exact h c' (List.mem_cons_of_mem _ hc')
    · exact unprivileged_step_no_session c.peer s c.op c.res (h c List.mem_cons_self) hs

/-- The session an unprivileged peer closes was opened by a privileged one:
among unprivileged calls alone, no close-session stack ever runs. -/
theorem unprivileged_closes_only_inherited (cs : List Call) (s : TxState) (p : Peer) (r : Res)
    (h : ∀ c ∈ cs, c.peer.root = false) (hp : p.root = false) (hs : s ≠ .inSession) :
    (step p (run s cs) .closeSession r).ran = false := by
  have hn := unprivileged_never_in_session cs s h hs
  simp [step, hp, hn]

theorem unprivileged_progress_needs_authentication_aux (cs : List Call) (s : TxState)
    (h : ∀ c ∈ cs, c.peer.root = false) (hn : run s cs ≠ .fresh) :
    s ≠ .fresh ∨ ∃ c ∈ cs, c.authenticatesAsSelf := by
  induction cs generalizing s with
  | nil => exact Or.inl (by simpa [run] using hn)
  | cons c cs ih =>
    simp only [run] at hn
    have hroot := h c List.mem_cons_self
    rcases ih _ (fun c' hc' => h c' (List.mem_cons_of_mem _ hc')) hn with hstep | ⟨c', hc', hgood⟩
    · by_cases hs : s = .fresh
      · subst hs
        exact Or.inr ⟨c, List.mem_cons_self,
          unprivileged_leaves_fresh_only_by_authenticating c.peer c.op c.res hroot hstep⟩
      · exact Or.inl hs
    · exact Or.inr ⟨c', List.mem_cons_of_mem _ hc', hgood⟩

/-- If calls by unprivileged peers took a new transaction anywhere at all,
one of them was a successful authentication of the peer as itself. -/
theorem unprivileged_progress_needs_authentication (cs : List Call)
    (h : ∀ c ∈ cs, c.peer.root = false) (hn : run .fresh cs ≠ .fresh) :
    ∃ c ∈ cs, c.authenticatesAsSelf := by
  rcases unprivileged_progress_needs_authentication_aux cs .fresh h hn with hf | hex
  · exact absurd rfl hf
  · exact hex

/-! ## What a caller may say about the transaction

Every call carries the state an application can see: service, user, items,
environment. Stacks run with the daemon's rights, so it matters whose word
is taken for it. A child that inherited the handle and dropped its rights
may close the session, and must not choose what is closed. -/

/-- What the stacks depend on, as far as a caller can set it. -/
structure Said where
  service : Nat
  user : Nat
  /-- Items and environment. -/
  rest : Nat
  deriving DecidableEq, Repr

/-- The state a call runs with, or `none` if the call is refused.
`privileged` : a privileged peer has used this transaction. -/
def adopt (root privileged : Bool) (s : TxState) (cur new : Said) : Option Said :=
  if root then some new
  else if privileged then some cur
  else if s ≠ .fresh ∧ (new.service ≠ cur.service ∨ new.user ≠ cur.user) then none
  else some new

/-- An unprivileged heir of a privileged caller's transaction changes
nothing, whatever it says. -/
theorem heir_changes_nothing (s : TxState) (cur new : Said) :
    adopt false true s cur new = some cur := by
  simp [adopt]

/-- Once past `fresh`, an unprivileged peer cannot move the transaction to
another service or another user. -/
theorem unprivileged_keeps_service_and_user (privileged : Bool) (s : TxState) (cur new got : Said)
    (hs : s ≠ .fresh) (h : adopt false privileged s cur new = some got) :
    got.service = cur.service ∧ got.user = cur.user := by
  cases privileged with
  | true => simp [adopt] at h; subst h; exact ⟨rfl, rfl⟩
  | false =>
    by_cases hd : new.service ≠ cur.service ∨ new.user ≠ cur.user
    · simp [adopt, hs, hd] at h
    · simp only [adopt] at h
      simp [hs, hd] at h
      subst h
      simpa using hd

/-- So a close-session stack that runs for an unprivileged peer runs for
the service and user of the session that is open. -/
theorem inherited_close_is_for_the_open_session (p : Peer) (privileged : Bool) (s : TxState) (r : Res)
    (cur new got : Said) (hp : p.root = false) (hran : (step p s .closeSession r).ran = true)
    (h : adopt p.root privileged s cur new = some got) :
    got.service = cur.service ∧ got.user = cur.user := by
  have hs : s = .inSession :=
    (unprivileged_runs_no_session_or_password_stack p s r hp).2.2 hran
  rw [hp] at h
  exact unprivileged_keeps_service_and_user privileged s cur new got (by simp [hs]) h

/-! ## The table as text, for comparison with the Rust code -/

def TxState.name : TxState → String
  | .fresh => "fresh"
  | .authenticated => "authenticated"
  | .passwordExpired => "password-expired"
  | .authorized => "authorized"
  | .inSession => "in-session"

def Op.name : Op → String
  | .authenticate => "authenticate"
  | .setcred => "setcred"
  | .acctMgmt => "acct_mgmt"
  | .openSession => "open_session"
  | .closeSession => "close_session"
  | .chauthtok => "chauthtok"

def Res.name : Res → String
  | .success => "success"
  | .newAuthtokReqd => "new-authtok-reqd"
  | .failure => "failure"

def allStates : List TxState := [.fresh, .authenticated, .passwordExpired, .authorized, .inSession]
def allOps : List Op := [.authenticate, .setcred, .acctMgmt, .openSession, .closeSession, .chauthtok]
def allRes : List Res := [.success, .newAuthtokReqd, .failure]

/-- One line per input, in a fixed order:
`root own state op res -> next ran`. -/
def table : List String := Id.run do
  let mut out := []
  for root in [true, false] do
    for own in [true, false] do
      for s in allStates do
        for op in allOps do
          for r in allRes do
            let o := step ⟨root, own⟩ s op r
            out := s!"{root} {own} {s.name} {op.name} {r.name} -> {o.next.name} {o.ran}" :: out
  return out.reverse

/-- The same for `adopt`: 1 is what the transaction had, 2 what the caller
says. `root privileged state differs -> service user rest`, or `refused`.
A session that no privileged peer had a hand in does not exist
(`unprivileged_never_in_session`), so those lines are left out. -/
def adoptTable : List String := Id.run do
  let mut out := []
  for root in [true, false] do
    for privileged in [true, false] do
      for s in allStates.filter (fun s => privileged || s ≠ .inSession) do
        for (what, new) in [("nothing", ⟨1, 1, 1⟩), ("service", ⟨2, 1, 1⟩), ("user", ⟨1, 2, 1⟩),
            ("rest", ⟨1, 1, 2⟩), ("all", (⟨2, 2, 2⟩ : Said))] do
          let got := match adopt root privileged s ⟨1, 1, 1⟩ new with
            | some g => s!"{g.service} {g.user} {g.rest}"
            | none => "refused"
          out := s!"{root} {privileged} {s.name} {what} -> {got}" :: out
  return out.reverse

end Oxipam.Policy
