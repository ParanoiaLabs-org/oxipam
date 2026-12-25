/-
A model of the stack walk: Linux-PAM's `_pam_dispatch_aux`, as ported in
`crates/oxipam-core/src/eval.rs`. The definitions follow the Rust function
branch for branch; `tests/model` runs both on the same inputs.

What is proved here is proved about this model. That the Rust code computes
the same function is tested, not proved.
-/

namespace Oxipam.Stack

/-! ## Constants (from `_pam_types.h`) -/

def SUCCESS : Int := 0
def PERM_DENIED : Int := 6
def IGNORE : Int := 25
def INCOMPLETE : Int := 31
/-- `_PAM_RETURN_VALUES` -/
def RETURN_VALUES : Int := 32
/-- `_PAM_INVALID_RETVAL` -/
def INVALID_RETVAL : Int := -1

/-! ## Configuration -/

inductive Action where
  | ignore | ok | done | bad | die | reset
  | jump (count : Nat)
  deriving DecidableEq, Repr, Inhabited

/-- Actions that count against the stack (`required`, `requisite`). -/
def Action.isBad : Action → Bool
  | .bad | .die => true
  | _ => false

inductive Impression where
  | undef | positive | negative
  deriving DecidableEq, Repr, Inhabited

inductive Frozen where
  /-- authenticate, acct_mgmt, open_session, chauthtok -/
  | pleaseFreeze
  /-- setcred, close_session -/
  | mayBeFrozen
  | mustBeFrozen
  deriving DecidableEq, Repr

inductive Kind where
  | module | mustFail | substack
  deriving DecidableEq, Repr

structure Entry where
  kind : Kind
  level : Nat
  /-- One action per return value, 32 of them. -/
  actions : Array Action
  deriving Repr

instance : Inhabited Entry := ⟨⟨.mustFail, 0, #[]⟩⟩

structure Cfg where
  entries : Array Entry
  /-- Upstream: true. Debian and Ubuntu: false. -/
  frozenJumpIsOk : Bool
  mode : Frozen

def Cfg.n (c : Cfg) : Nat := c.entries.size
def Cfg.get (c : Cfg) (i : Nat) : Entry := c.entries.getD i default
def Cfg.level (c : Cfg) (i : Nat) : Nat := (c.get i).level

/-- Pick the action for a recorded return value. An out-of-range value is a
failed module: the value becomes `PERM_DENIED` and the action `bad`. -/
def resolve (e : Entry) (raw cachedRet : Int) : Int × Action :=
  if 0 ≤ cachedRet ∧ cachedRet < RETURN_VALUES then
    (raw, e.actions.getD cachedRet.toNat .bad)
  else
    (PERM_DENIED, .bad)

/-! ## State -/

structure St where
  status : Int
  imp : Impression
  /-- State saved on entering each substack level. -/
  subs : Nat → Impression × Int

def St.init : St := ⟨PERM_DENIED, .undef, fun _ => (.undef, PERM_DENIED)⟩

/-- One evaluated entry: which, what it returned, what was done about it. -/
structure Ev where
  i : Nat
  raw : Int
  action : Action
  deriving Repr, DecidableEq

structure Walk where
  i : Nat
  prev : Nat
  st : St
  cached : Nat → Int
  /-- Evaluated entries, newest first. -/
  trace : List Ev
  /-- Set when a module returned `INCOMPLETE` at this index. -/
  halt : Option Nat

/-! ## Moving the cursor -/

/-- `while i+1 < n && level[i+1] > lvl { i += 1 }` -/
def skipDeeper (n : Nat) (lv : Nat → Nat) (lvl : Nat) (i : Nat) : Nat :=
  if i + 1 < n ∧ lv (i + 1) > lvl then skipDeeper n lv lvl (i + 1) else i
termination_by n - i

/-- `while i+1 < n && level[i+1] >= lvl { i += 1 }`: leave the level. -/
def leaveLevel (n : Nat) (lv : Nat → Nat) (lvl : Nat) (i : Nat) : Nat :=
  if i + 1 < n ∧ lv (i + 1) ≥ lvl then leaveLevel n lv lvl (i + 1) else i
termination_by n - i

/-- Skip `left` entries of this level; a substack with all it contains is
one entry. Returns the new cursor and how many could not be skipped. -/
def jumpSkip (n : Nat) (lv : Nat → Nat) (lvl : Nat) : (left : Nat) → (i : Nat) → Nat × Nat
  | 0, i => (i, 0)
  | left + 1, i =>
    if i + 1 < n ∧ lv (i + 1) ≥ lvl then
      jumpSkip n lv lvl left (skipDeeper n lv lvl (i + 1))
    else
      (i, left + 1)

theorem le_skipDeeper (n lv lvl i) : i ≤ skipDeeper n lv lvl i := by
  fun_induction skipDeeper n lv lvl i with
  | case1 i _ ih => omega
  | case2 i _ => omega

theorem le_leaveLevel (n lv lvl i) : i ≤ leaveLevel n lv lvl i := by
  fun_induction leaveLevel n lv lvl i with
  | case1 i _ ih => omega
  | case2 i _ => omega

theorem le_jumpSkip (n lv lvl left i) : i ≤ (jumpSkip n lv lvl left i).1 := by
  induction left generalizing i with
  | zero => simp [jumpSkip]
  | succ k ih =>
    simp only [jumpSkip]
    split
    · have := ih (skipDeeper n lv lvl (i + 1))
      have := le_skipDeeper n lv lvl (i + 1)
      omega
    · simp

/-- Leaving level 0 always reaches the last entry. -/
theorem leaveLevel_zero (n lv i) (h : i < n) : leaveLevel n lv 0 i = n - 1 := by
  fun_induction leaveLevel n lv 0 i with
  | case1 i h' ih => exact ih (by omega)
  | case2 i h' => simp at h'; omega

/-! ## One entry -/

def St.canImprove (st : St) : Bool :=
  st.imp = .undef ∨ (st.imp = .positive ∧ st.status = SUCCESS)

/-- The effect of an action on the verdict. `badJump` says the jump ran off
the end of its level. -/
def applyAction (fj : Bool) (mode : Frozen) (lvl : Nat) (retval cachedRet : Int)
    (a : Action) (badJump : Bool) (st : St) : St :=
  match a with
  | .reset => { st with imp := (st.subs lvl).1, status := (st.subs lvl).2 }
  | .ok | .done =>
    -- With a frozen chain we can get here with IGNORE; it must not become
    -- the status.
    if st.canImprove ∧ (retval ≠ IGNORE ∨ cachedRet = retval) then
      { st with imp := .positive, status := retval }
    else st
  | .bad | .die =>
    if st.imp ≠ .negative then
      { st with imp := .negative, status := if retval = IGNORE then PERM_DENIED else retval }
    else st
  | .ignore => st
  | .jump _ =>
    let st1 :=
      if fj ∧ mode ≠ .pleaseFreeze ∧ st.canImprove ∧ (retval ≠ IGNORE ∨ cachedRet = retval) then
        { st with imp := .positive, status := retval }
      else st
    if badJump then { st1 with imp := .negative, status := PERM_DENIED } else st1

/-- `done` with a positive impression, or `die`, ends the current level. -/
def decided (a : Action) (st : St) : Bool :=
  (a = .done ∧ st.imp = .positive) ∨ a = .die

/-- The value the action is chosen by: the one recorded by the walk that
froze the chain, if there is one. -/
def cachedRet (mode : Frozen) (raw old : Int) : Int :=
  match mode with
  | .pleaseFreeze => raw
  | .mayBeFrozen => if old = INVALID_RETVAL then raw else old
  | .mustBeFrozen => old

def record (mode : Frozen) (cached : Nat → Int) (i : Nat) (raw : Int) : Nat → Int :=
  match mode with
  | .pleaseFreeze => fun j => if j = i then raw else cached j
  | _ => cached

/-- Where a jump lands, and how many entries it could not skip. -/
def cursor (c : Cfg) (lvl i : Nat) (a : Action) : Nat × Nat :=
  match a with
  | .jump k => jumpSkip c.n c.level lvl k i
  | _ => (i, 0)

theorem le_cursor (c : Cfg) (lvl i a) : i ≤ (cursor c lvl i a).1 := by
  unfold cursor
  split
  · exact le_jumpSkip ..
  · simp

/-- Remember the verdict on entering a deeper level. -/
def enter (prev lvl : Nat) (st : St) : St :=
  if prev < lvl then
    { st with subs := fun l => if l = lvl then (st.imp, st.status) else st.subs l }
  else st

/-- What evaluating one entry produced. -/
structure Out where
  next : Nat
  st : St
  action : Action

/-- Evaluate entry `i`, which returned `raw`; `old` is its recorded value. -/
def evalEntry (c : Cfg) (lvl i : Nat) (e : Entry) (raw old : Int) (st : St) : Out :=
  let cr := cachedRet c.mode raw old
  let ra := resolve e raw cr
  let js := cursor c lvl i ra.2
  let st' := applyAction c.frozenJumpIsOk c.mode lvl ra.1 cr ra.2 (js.2 != 0) st
  let i' := if decided ra.2 st' then leaveLevel c.n c.level lvl js.1 else js.1
  ⟨i' + 1, st', ra.2⟩

/-- A broken configuration line fails without running anything. -/
def rawOf (e : Entry) (ran : Int) : Int :=
  if e.kind = .module then ran else PERM_DENIED

/-- One iteration of the loop, for `w.i < n`. -/
def step (c : Cfg) (run : Nat → Int) (skipDepth : Nat) (w : Walk) : Walk :=
  let e := c.get w.i
  if w.i < skipDepth then
    -- Already ran before a suspension.
    { w with i := w.i + 1, prev := e.level }
  else
    let st := enter w.prev e.level w.st
    if e.kind = .substack then
      { w with i := w.i + 1, prev := e.level, st := st }
    else
      let raw := rawOf e (run w.i)
      if raw = INCOMPLETE then
        { w with st := st, halt := some w.i }
      else
        let o := evalEntry c e.level w.i e raw (w.cached w.i) st
        { i := o.next, prev := e.level, st := o.st,
          cached := record c.mode w.cached w.i raw,
          trace := ⟨w.i, raw, o.action⟩ :: w.trace, halt := none }

/-- Case analysis on `step`, so that proofs need not unfold it. -/
theorem step_cases {c : Cfg} {run : Nat → Int} {sd : Nat} {w : Walk} (P : Walk → Prop)
    (hskip : w.i < sd → P { w with i := w.i + 1, prev := (c.get w.i).level })
    (hsub : (c.get w.i).kind = .substack →
      P { w with i := w.i + 1, prev := (c.get w.i).level,
                 st := enter w.prev (c.get w.i).level w.st })
    (hinc : rawOf (c.get w.i) (run w.i) = INCOMPLETE →
      P { w with st := enter w.prev (c.get w.i).level w.st, halt := some w.i })
    (heval : (c.get w.i).kind ≠ .substack → rawOf (c.get w.i) (run w.i) ≠ INCOMPLETE →
      P { i := (evalEntry c (c.get w.i).level w.i (c.get w.i) (rawOf (c.get w.i) (run w.i))
                  (w.cached w.i) (enter w.prev (c.get w.i).level w.st)).next,
          prev := (c.get w.i).level,
          st := (evalEntry c (c.get w.i).level w.i (c.get w.i) (rawOf (c.get w.i) (run w.i))
                  (w.cached w.i) (enter w.prev (c.get w.i).level w.st)).st,
          cached := record c.mode w.cached w.i (rawOf (c.get w.i) (run w.i)),
          trace := ⟨w.i, rawOf (c.get w.i) (run w.i),
                    (evalEntry c (c.get w.i).level w.i (c.get w.i) (rawOf (c.get w.i) (run w.i))
                      (w.cached w.i) (enter w.prev (c.get w.i).level w.st)).action⟩ :: w.trace,
          halt := none }) :
    P (step c run sd w) := by
  unfold step
  simp only
  split
  · exact hskip ‹_›
  · split
    · exact hsub ‹_›
    · split
      · exact hinc ‹_›
      · exact heval ‹_› ‹_›

theorem evalEntry_lt (c : Cfg) (lvl i e raw old st) : i < (evalEntry c lvl i e raw old st).next := by
  simp only [evalEntry]
  have h1 := le_cursor c lvl i (resolve e raw (cachedRet c.mode raw old)).2
  split
  · have := le_leaveLevel c.n c.level lvl (cursor c lvl i (resolve e raw (cachedRet c.mode raw old)).2).1
    omega
  · omega

/-- Every step that does not suspend moves the cursor forward. -/
theorem step_lt (c : Cfg) (run sd) (w : Walk) :
    (step c run sd w).halt = none → w.i < (step c run sd w).i := by
  apply step_cases (P := fun w' => w'.halt = none → w.i < w'.i)
  · intro _ _; simp
  · intro _ _; simp
  · intro _ h; simp at h
  · intro _ _ _; exact evalEntry_lt ..

/-! ## The walk

Lean accepts `go` only with a proof that it terminates: every call moves the
cursor forward (`step_lt`). So the model cannot loop, whatever the
configuration. -/

set_option linter.unusedVariables false in
def go (c : Cfg) (run : Nat → Int) (sd : Nat) (w : Walk) : Walk :=
  if w.i < c.n then
    let w' := step c run sd w
    if h : w'.halt = none then go c run sd w' else w'
  else w
termination_by c.n - w.i
decreasing_by
  have := step_lt c run sd w h
  omega

/-- Success needs a positive impression. -/
def finish (st : St) : Int :=
  if st.status = SUCCESS ∧ st.imp ≠ .positive then PERM_DENIED else st.status

inductive Outcome where
  | finished (status : Int)
  /-- A module returned `INCOMPLETE` at `depth`; call again with this state. -/
  | incomplete (depth : Nat) (st : St)

structure Result where
  outcome : Outcome
  cached : Nat → Int
  trace : List Ev

def Walk.start (st : St) (cached : Nat → Int) : Walk := ⟨0, 0, st, cached, [], none⟩

def Walk.result (w : Walk) : Result :=
  match w.halt with
  | some d => ⟨.incomplete d w.st, w.cached, w.trace⟩
  | none => ⟨.finished (finish w.st), w.cached, w.trace⟩

/-- A walk from the start. -/
def dispatch (c : Cfg) (run : Nat → Int) (cached : Nat → Int) : Result :=
  (go c run 0 (Walk.start St.init cached)).result

/-- Continue a walk that returned `incomplete depth st`. -/
def resume (c : Cfg) (run : Nat → Int) (cached : Nat → Int) (depth : Nat) (st : St) : Result :=
  (go c run depth (Walk.start st cached)).result

/-! ## Theorems -/

/-- Anything that holds at the start and is kept by every step holds at the
end. -/
theorem go_inv {c : Cfg} {run : Nat → Int} {sd : Nat} (P : Walk → Prop)
    (hstep : ∀ w, P w → w.i < c.n → P (step c run sd w)) (w : Walk) (hw : P w) :
    P (go c run sd w) := by
  fun_induction go c run sd w with
  | case1 w hlt w' _ ih => exact ih (hstep w hw hlt)
  | case2 w hlt w' _ => exact hstep w hw hlt
  | case3 w hlt => exact hw

/-- **A service with no modules is refused.** -/
theorem dispatch_empty (c : Cfg) (run cached) (h : c.entries = #[]) :
    (dispatch c run cached).outcome = .finished PERM_DENIED := by
  unfold dispatch go
  simp [Cfg.n, h, Walk.start, Walk.result, finish, St.init, SUCCESS, PERM_DENIED]

/-! ### No success unless a module said so -/

/-- Some module entry ran and returned `SUCCESS`. -/
def Witness (c : Cfg) (run : Nat → Int) (tr : List Ev) : Prop :=
  ∃ ev ∈ tr, (c.get ev.i).kind = .module ∧ run ev.i = SUCCESS ∧ ev.raw = SUCCESS

/-- A positive verdict of `SUCCESS`, current or saved, has a witness. -/
def Grounded (c : Cfg) (run : Nat → Int) (st : St) (tr : List Ev) : Prop :=
  (st.imp = .positive → st.status = SUCCESS → Witness c run tr) ∧
  (∀ l, st.subs l = (.positive, SUCCESS) → Witness c run tr)

theorem Witness.mono {c run tr} (ev : Ev) (h : Witness c run tr) : Witness c run (ev :: tr) := by
  obtain ⟨e, he, h⟩ := h
  exact ⟨e, List.mem_cons_of_mem _ he, h⟩

theorem Grounded.mono {c run st tr} (ev : Ev) (h : Grounded c run st tr) :
    Grounded c run st (ev :: tr) :=
  ⟨fun a b => (h.1 a b).mono ev, fun l hl => (h.2 l hl).mono ev⟩

theorem Grounded.enter {c run st tr} (prev lvl : Nat) (h : Grounded c run st tr) :
    Grounded c run (enter prev lvl st) tr := by
  unfold Stack.enter
  split
  · refine ⟨h.1, fun l hl => ?_⟩
    simp only at hl
    split at hl
    · injection hl with h1 h2; exact h.1 h1 h2
    · exact h.2 l hl
  · exact h

/-- `applyAction` sets a positive `SUCCESS` only from `retval = SUCCESS`. -/
theorem applyAction_grounded {c run tr} (fj mode lvl retval cr a bj) (st : St)
    (h : Grounded c run st tr) (hw : retval = SUCCESS → Witness c run tr) :
    Grounded c run (applyAction fj mode lvl retval cr a bj st) tr := by
  unfold applyAction
  split
  · exact ⟨fun a b => h.2 lvl (by ext <;> simp_all), h.2⟩
  all_goals (try split) <;> (try split) <;> (try split) <;>
    first
    | exact h
    | exact ⟨fun _ b => hw b, h.2⟩
    | exact ⟨fun a _ => by simp at a, h.2⟩

theorem resolve_fst (e : Entry) (raw cr : Int) :
    (resolve e raw cr).1 = raw ∨ (resolve e raw cr).1 = PERM_DENIED := by
  unfold resolve; split <;> simp

theorem evalEntry_grounded {c : Cfg} {run : Nat → Int} {tr : List Ev} (lvl i : Nat) (e : Entry)
    (raw old : Int) (st : St) (h : Grounded c run st tr) (hw : raw = SUCCESS → Witness c run tr) :
    Grounded c run (evalEntry c lvl i e raw old st).st tr := by
  simp only [evalEntry]
  apply applyAction_grounded _ _ _ _ _ _ _ _ h
  intro h0
  rcases resolve_fst e raw (cachedRet c.mode raw old) with h1 | h1
  · exact hw (h1 ▸ h0)
  · rw [h1] at h0; simp [PERM_DENIED, SUCCESS] at h0

theorem step_grounded {c : Cfg} {run : Nat → Int} {sd : Nat} (w : Walk)
    (h : Grounded c run w.st w.trace) :
    Grounded c run (step c run sd w).st (step c run sd w).trace := by
  apply step_cases (P := fun w' => Grounded c run w'.st w'.trace)
  · intro _; exact h
  · intro _; exact h.enter _ _
  · intro _; exact h.enter _ _
  · intro _ _
    apply evalEntry_grounded
    · exact (h.enter _ _).mono _
    · intro h0
      refine ⟨_, List.mem_cons_self, ?_⟩
      simp only [rawOf] at h0 ⊢
      split at h0
      · simp_all
      · simp [PERM_DENIED, SUCCESS] at h0

theorem finish_success {st : St} (h : finish st = SUCCESS) :
    st.imp = .positive ∧ st.status = SUCCESS := by
  unfold finish at h
  split at h
  · simp [PERM_DENIED, SUCCESS] at h
  · rename_i hn
    refine ⟨?_, h⟩
    by_cases hp : st.imp = .positive
    · exact hp
    · exact absurd ⟨h, hp⟩ hn

/-- **No success unless a module said so.** If a walk from the start ends in
`SUCCESS`, then at least one module entry ran in this walk and returned
`SUCCESS`. This holds for every configuration, every mode, both flavors and
whatever the recorded values are. -/
theorem success_has_witness (c : Cfg) (run : Nat → Int) (cached : Nat → Int)
    (h : (dispatch c run cached).outcome = .finished SUCCESS) :
    Witness c run (dispatch c run cached).trace := by
  have inv := go_inv (c := c) (run := run) (sd := 0)
    (fun w => Grounded c run w.st w.trace)
    (fun w hw _ => step_grounded w hw) (Walk.start St.init cached)
    ⟨by simp [Walk.start, St.init], by simp [Walk.start, St.init, PERM_DENIED, SUCCESS]⟩
  unfold dispatch Walk.result at h ⊢
  split at h
  · simp at h
  · rename_i hh
    injection h with h
    obtain ⟨h1, h2⟩ := finish_success h
    exact inv.1 h1 h2

theorem dispatch_trace (c : Cfg) (run : Nat → Int) (cached : Nat → Int) :
    (dispatch c run cached).trace = (go c run 0 (Walk.start St.init cached)).trace := by
  unfold dispatch Walk.result
  split <;> rfl

/-! ### What the trace records -/

/-- Each trace entry is what the model computed for that entry. In the mode
used by `pam_authenticate` and `pam_acct_mgmt` the action is the one the
entry's own configuration gives for the value it returned. -/
theorem trace_sound (c : Cfg) (run : Nat → Int) (cached : Nat → Int) (ev : Ev)
    (hev : ev ∈ (dispatch c run cached).trace) :
    ev.raw = rawOf (c.get ev.i) (run ev.i) ∧
    (c.mode = .pleaseFreeze → ev.action = (resolve (c.get ev.i) ev.raw ev.raw).2) := by
  have inv := go_inv (c := c) (run := run) (sd := 0)
    (fun w => ∀ ev ∈ w.trace, ev.raw = rawOf (c.get ev.i) (run ev.i) ∧
      (c.mode = .pleaseFreeze → ev.action = (resolve (c.get ev.i) ev.raw ev.raw).2))
    (fun w hw _ => by
      apply step_cases (P := fun w' => ∀ ev ∈ w'.trace, ev.raw = rawOf (c.get ev.i) (run ev.i) ∧
        (c.mode = .pleaseFreeze → ev.action = (resolve (c.get ev.i) ev.raw ev.raw).2))
      · intro _; exact hw
      · intro _; exact hw
      · intro _; exact hw
      · intro _ _ ev hev
        rcases List.mem_cons.mp hev with rfl | h
        · refine ⟨rfl, fun hm => ?_⟩
          simp [evalEntry, cachedRet, hm]
        · exact hw ev h)
    (Walk.start St.init cached) (by simp [Walk.start])
  unfold dispatch Walk.result at hev
  split at hev <;> exact inv ev hev

/-! ### A failure cannot be undone -/

/-- No entry uses the `reset` action. -/
def NoReset (c : Cfg) : Prop := ∀ e ∈ c.entries, ∀ a ∈ e.actions, a ≠ .reset

theorem default_actions : (default : Entry).actions = #[] := rfl

theorem get_actions_mem (c : Cfg) (i : Nat) (a : Action) (ha : a ∈ (c.get i).actions) :
    ∃ e ∈ c.entries, a ∈ e.actions := by
  unfold Cfg.get at ha
  by_cases h : i < c.entries.size
  · exact ⟨c.entries[i], Array.getElem_mem h, by simpa [Array.getD, h] using ha⟩
  · simp [Array.getD, h, default_actions] at ha

theorem resolve_ne_reset {c : Cfg} (hn : NoReset c) (i : Nat) (raw cr : Int) :
    (resolve (c.get i) raw cr).2 ≠ .reset := by
  unfold resolve
  split
  · by_cases h : cr.toNat < (c.get i).actions.size
    · obtain ⟨e, he, ha⟩ := get_actions_mem c i _ (Array.getElem_mem h)
      simpa [Array.getD, h] using hn e he _ ha
    · simp [Array.getD, h]
  · simp

theorem applyAction_negative (fj mode lvl retval cr) (a : Action) (bj) (st : St)
    (ha : a ≠ .reset) (hneg : st.imp = .negative) :
    (applyAction fj mode lvl retval cr a bj st).imp = .negative := by
  unfold applyAction
  split
  · exact absurd rfl ha
  all_goals simp [St.canImprove, hneg]
  all_goals (split <;> simp [hneg])

theorem applyAction_bad (fj mode lvl retval cr) (a : Action) (bj) (st : St) (ha : a.isBad) :
    (applyAction fj mode lvl retval cr a bj st).imp = .negative := by
  cases a <;> simp [Action.isBad] at ha <;> (unfold applyAction; simp only; split <;> simp_all)

theorem enter_imp (prev lvl : Nat) (st : St) : (enter prev lvl st).imp = st.imp := by
  unfold enter; split <;> rfl

theorem finish_negative {st : St} (h : st.imp = .negative) : finish st ≠ SUCCESS := by
  intro hf
  have := (finish_success hf).1
  rw [h] at this
  cases this

/-- **A failure cannot be undone.** In a configuration without `reset`
actions: if any entry was evaluated with the action `bad` or `die` (a failed
`required` or `requisite` module, a broken line, a module returning a value
out of range), the walk does not end in `SUCCESS`, whatever comes after. -/
theorem failure_is_final (c : Cfg) (run : Nat → Int) (cached : Nat → Int) (hn : NoReset c)
    (ev : Ev) (hev : ev ∈ (dispatch c run cached).trace) (hb : ev.action.isBad) :
    (dispatch c run cached).outcome ≠ .finished SUCCESS := by
  have inv := go_inv (c := c) (run := run) (sd := 0)
    (fun w => (∃ ev ∈ w.trace, ev.action.isBad) → w.st.imp = .negative)
    (fun w hw _ => by
      apply step_cases (P := fun w' => (∃ ev ∈ w'.trace, ev.action.isBad) → w'.st.imp = .negative)
      · intro _; exact hw
      · intro _ h; simp only [enter_imp]; exact hw h
      · intro _ h; simp only [enter_imp]; exact hw h
      · intro _ _ ⟨ev, hev, hb⟩
        simp only [evalEntry] at hev hb ⊢
        rcases List.mem_cons.mp hev with rfl | h
        · exact applyAction_bad _ _ _ _ _ _ _ _ hb
        · apply applyAction_negative _ _ _ _ _ _ _ _ (resolve_ne_reset hn _ _ _)
          simp only [enter_imp]
          exact hw ⟨ev, h, hb⟩)
    (Walk.start St.init cached) (by simp [Walk.start])
  unfold dispatch Walk.result at hev ⊢
  split
  · simp
  · rename_i hh
    simp only [hh] at hev
    intro h
    injection h with h
    exact finish_negative (inv ⟨ev, hev, hb⟩) h

/-! ### `requisite` stops the walk -/

theorem evalEntry_die (c : Cfg) (i : Nat) (e : Entry) (raw old : Int) (st : St)
    (hd : (evalEntry c 0 i e raw old st).action = .die) (hi : i < c.n) :
    (evalEntry c 0 i e raw old st).next = c.n := by
  simp only [evalEntry] at hd ⊢
  simp only [hd, cursor, decided]
  simp [leaveLevel_zero _ _ _ hi]
  omega

/-- **`die` at the top level ends the walk.** If a top-level entry is
evaluated with the action `die` (a failed `requisite`), it is the last entry
evaluated: nothing after it runs. -/
theorem die_at_top_is_last (c : Cfg) (run : Nat → Int) (cached : Nat → Int)
    (ev : Ev) (hev : ev ∈ (dispatch c run cached).trace)
    (hd : ev.action = .die) (hl : c.level ev.i = 0) :
    (dispatch c run cached).trace.head? = some ev := by
  have inv := go_inv (c := c) (run := run) (sd := 0)
    (fun w => ∀ ev ∈ w.trace, ev.action = .die → c.level ev.i = 0 →
      c.n ≤ w.i ∧ w.trace.head? = some ev)
    (fun w hw hlt => by
      have none_yet : ∀ ev ∈ w.trace, ev.action = .die → c.level ev.i = 0 → False :=
        fun ev h1 h2 h3 => by have := (hw ev h1 h2 h3).1; omega
      apply step_cases (P := fun w' => ∀ ev ∈ w'.trace, ev.action = .die → c.level ev.i = 0 →
        c.n ≤ w'.i ∧ w'.trace.head? = some ev)
      · intro _ ev h1 h2 h3; exact (none_yet ev h1 h2 h3).elim
      · intro _ ev h1 h2 h3; exact (none_yet ev h1 h2 h3).elim
      · intro _ ev h1 h2 h3; exact (none_yet ev h1 h2 h3).elim
      · intro _ _ ev h1 h2 h3
        rcases List.mem_cons.mp h1 with rfl | h
        · simp only [Cfg.level] at h3
          simp only [h3] at h2 ⊢
          simp [evalEntry_die c w.i _ _ _ _ h2 hlt]
        · exact (none_yet ev h h2 h3).elim)
    (Walk.start St.init cached) (by simp [Walk.start])
  rw [dispatch_trace] at hev ⊢
  exact (inv ev hev hd hl).2

/-! ### A stack whose modules all pass, passes -/

theorem go_done (c : Cfg) (run : Nat → Int) (sd : Nat) (w : Walk)
    (h : (go c run sd w).halt = none) : c.n ≤ (go c run sd w).i := by
  fun_induction go c run sd w with
  | case1 w hlt w' hh ih => exact ih h
  | case2 w hlt w' hh => exact absurd h hh
  | case3 w hlt => omega

/-- **All pass, so the stack passes.** In the mode used by
`pam_authenticate`: if the stack is not empty, every entry is a top-level
module entry whose action for `SUCCESS` is `ok`, and every module returns
`SUCCESS`, the walk ends in `SUCCESS`. -/
theorem all_ok_succeeds (c : Cfg) (run : Nat → Int) (cached : Nat → Int)
    (hmode : c.mode = .pleaseFreeze) (hne : 0 < c.n)
    (hall : ∀ i, i < c.n → (c.get i).kind = .module ∧ (c.get i).level = 0 ∧
      (resolve (c.get i) SUCCESS SUCCESS).2 = .ok ∧ run i = SUCCESS) :
    (dispatch c run cached).outcome = .finished SUCCESS := by
  have inv := go_inv (c := c) (run := run) (sd := 0)
    (fun w => w.halt = none ∧
      ((w.i = 0 ∧ w.st.imp = .undef) ∨ (0 < w.i ∧ w.st.imp = .positive ∧ w.st.status = SUCCESS)))
    (fun w hw hlt => by
      obtain ⟨hk, hlv, hact, hrun⟩ := hall w.i hlt
      apply step_cases (P := fun w' => w'.halt = none ∧
        ((w'.i = 0 ∧ w'.st.imp = .undef) ∨ (0 < w'.i ∧ w'.st.imp = .positive ∧ w'.st.status = SUCCESS)))
      · intro h; omega
      · intro h; rw [hk] at h; cases h
      · intro h; simp [rawOf, hk, hrun, SUCCESS, INCOMPLETE] at h
      · intro _ _
        refine ⟨rfl, Or.inr ?_⟩
        have hres : resolve (c.get w.i) SUCCESS SUCCESS = (SUCCESS, .ok) := by
          have h1 := hact
          unfold resolve at h1 ⊢
          split at h1 <;> simp_all
        have himp : (enter w.prev 0 w.st).canImprove = true := by
          rcases hw.2 with ⟨_, h1⟩ | ⟨_, h1, h2⟩
          · simp [St.canImprove, enter_imp, h1]
          · simp [St.canImprove, enter, h1, h2]
        simp only [rawOf, hk, hrun, hlv, evalEntry, cachedRet, hmode, hres, ite_true, cursor,
          applyAction, himp, decided]
        simp [SUCCESS, IGNORE])
    (Walk.start St.init cached) (by simp [Walk.start, St.init])
  have hdone := go_done c run 0 (Walk.start St.init cached) inv.1
  unfold dispatch Walk.result
  simp only [inv.1]
  rcases inv.2 with ⟨h, _⟩ | ⟨_, h1, h2⟩
  · omega
  · simp [finish, h1, h2]

/-! ### Resuming

The same three safety properties hold for a walk continued after
`PAM_INCOMPLETE`, provided the saved state it continues from is itself
grounded. They are not restated here: a suspension spans two calls, and the
state passes through the caller in between. `tests/model` exercises
suspension and resumption against the Rust evaluator instead. -/

end Oxipam.Stack
