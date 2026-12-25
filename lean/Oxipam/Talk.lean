/-
Two parties that talk in turns over a pair of queues.

A `Protocol` is a table: the phase a talk is in, and the phase after each
message, if that message may be sent then. Each party keeps its own copy of
the phase and moves it on when it sends and when it receives. A message
that was sent and not yet received makes the copies differ, so it is not
obvious that a party never refuses what the other rightly sent, or that the
two never end up waiting for each other.

Both follow from one property of the table, `half_duplex`: in any phase
only one party may speak. This file proves that for every such table;
`Oxipam.HostTalk` has the table of the daemon and its helper.
-/

namespace Oxipam.Talk

inductive Side where
  | left | right
  deriving DecidableEq, Repr

structure Protocol where
  Phase : Type
  Msg : Type
  sender : Msg → Side
  next : Phase → Msg → Option Phase
  /-- Whose turn it is. -/
  turn : Phase → Side
  half_duplex : ∀ p m p', next p m = some p' → sender m = turn p

namespace Protocol

variable (P : Protocol)

/-- The phase after several messages. -/
def run : P.Phase → List P.Msg → Option P.Phase
  | p, [] => some p
  | p, m :: ms =>
    match P.next p m with
    | none => none
    | some p' => run p' ms

theorem run_append (p : P.Phase) (ms ns : List P.Msg) :
    P.run p (ms ++ ns) = (P.run p ms).bind (fun q => P.run q ns) := by
  induction ms generalizing p with
  | nil => rfl
  | cons m ms ih =>
    simp only [List.cons_append, run]
    cases P.next p m with
    | none => rfl
    | some p' => exact ih p'

/-- Both parties' copies of the phase, and what is on its way. The oldest
message is the first. -/
structure Config where
  left : P.Phase
  right : P.Phase
  toLeft : List P.Msg
  toRight : List P.Msg

/-- What can happen next. Sending asks the sender's own copy; receiving asks
nothing (`never_refused` is about what it finds). -/
inductive Step : P.Config → P.Config → Prop where
  | sendRight (c : P.Config) (m : P.Msg) (p : P.Phase) (hs : P.sender m = .left)
      (h : P.next c.left m = some p) :
      Step c { c with left := p, toRight := c.toRight ++ [m] }
  | sendLeft (c : P.Config) (m : P.Msg) (p : P.Phase) (hs : P.sender m = .right)
      (h : P.next c.right m = some p) :
      Step c { c with right := p, toLeft := c.toLeft ++ [m] }
  | recvRight (c : P.Config) (m : P.Msg) (ms : List P.Msg) (p : P.Phase)
      (hq : c.toRight = m :: ms) (h : P.next c.right m = some p) :
      Step c { c with right := p, toRight := ms }
  | recvLeft (c : P.Config) (m : P.Msg) (ms : List P.Msg) (p : P.Phase)
      (hq : c.toLeft = m :: ms) (h : P.next c.left m = some p) :
      Step c { c with left := p, toLeft := ms }

/-- Everything that can come of a talk that begins in phase `p`. -/
inductive Reachable (p : P.Phase) : P.Config → Prop where
  | start : Reachable p ⟨p, p, [], []⟩
  | step (c d : P.Config) : Reachable p c → P.Step c d → Reachable p d

/-- One queue is empty, and working off the other one brings its receiver to
where the sender is. -/
def Good (c : P.Config) : Prop :=
  (c.toLeft = [] ∧ P.run c.right c.toRight = some c.left) ∨
    (c.toRight = [] ∧ P.run c.left c.toLeft = some c.right)

theorem run_one (p q r : P.Phase) (ms : List P.Msg) (m : P.Msg) (h : P.run p ms = some q)
    (hn : P.next q m = some r) : P.run p (ms ++ [m]) = some r := by
  simp [run_append, h, run, hn]

/-- With messages on their way to a party, it is not that party's turn: its
own copy says so. -/
theorem cannot_interrupt (p q : P.Phase) (m : P.Msg) (ms : List P.Msg)
    (h : P.run p (m :: ms) = some q) : P.turn p = P.sender m := by
  simp only [run] at h
  split at h
  · cases h
  · rename_i p' hp
    exact (P.half_duplex _ _ _ hp).symm

/-- Queues hold only what the other side says. -/
def Sorted (c : P.Config) : Prop :=
  (∀ m ∈ c.toLeft, P.sender m = .right) ∧ (∀ m ∈ c.toRight, P.sender m = .left)

theorem step_sorted {c d : P.Config} (hc : P.Sorted c) (h : P.Step c d) : P.Sorted d := by
  obtain ⟨hl, hr⟩ := hc
  cases h with
  | sendRight m p hs h =>
    refine ⟨hl, fun x hx => ?_⟩
    rcases List.mem_append.mp hx with hx | hx
    · exact hr x hx
    · simp at hx; exact hx ▸ hs
  | sendLeft m p hs h =>
    refine ⟨fun x hx => ?_, hr⟩
    rcases List.mem_append.mp hx with hx | hx
    · exact hl x hx
    · simp at hx; exact hx ▸ hs
  | recvRight m ms p hq h => exact ⟨hl, fun x hx => hr x (hq ▸ List.mem_cons_of_mem _ hx)⟩
  | recvLeft m ms p hq h => exact ⟨fun x hx => hl x (hq ▸ List.mem_cons_of_mem _ hx), hr⟩

theorem step_good {c d : P.Config} (hs : P.Sorted c) (hc : P.Good c) (h : P.Step c d) : P.Good d := by
  obtain ⟨l, r, tl, tr⟩ := c
  obtain ⟨sl, sr⟩ := hs
  simp only [Good] at hc
  cases h with
  | sendRight m p hm h =>
    simp only at h sl sr
    rcases hc with ⟨h0, hr⟩ | ⟨h0, hl⟩
    · exact .inl ⟨h0, P.run_one _ _ _ _ _ hr h⟩
    · -- The left one speaks, so nothing is on its way to it.
      cases tl with
      | nil =>
        simp only [run, Option.some.injEq] at hl
        subst hl; subst h0
        exact .inl ⟨rfl, by simp [run, h]⟩
      | cons x xs =>
        have h1 := P.cannot_interrupt _ _ _ _ hl
        have h2 := P.half_duplex _ _ _ h
        have h3 := sl x List.mem_cons_self
        rw [← h2, hm, h3] at h1
        cases h1
  | sendLeft m p hm h =>
    simp only at h sl sr
    rcases hc with ⟨h0, hr⟩ | ⟨h0, hl⟩
    · cases tr with
      | nil =>
        simp only [run, Option.some.injEq] at hr
        subst hr; subst h0
        exact .inr ⟨rfl, by simp [run, h]⟩
      | cons x xs =>
        have h1 := P.cannot_interrupt _ _ _ _ hr
        have h2 := P.half_duplex _ _ _ h
        have h3 := sr x List.mem_cons_self
        rw [← h2, hm, h3] at h1
        cases h1
    · exact .inr ⟨h0, P.run_one _ _ _ _ _ hl h⟩
  | recvRight m ms p hq h =>
    simp only at hq h
    subst hq
    rcases hc with ⟨h0, hr⟩ | ⟨h0, _⟩
    · simp only [run, h] at hr
      exact .inl ⟨h0, hr⟩
    · cases h0
  | recvLeft m ms p hq h =>
    simp only at hq h
    subst hq
    rcases hc with ⟨h0, _⟩ | ⟨h0, hl⟩
    · cases h0
    · simp only [run, h] at hl
      exact .inr ⟨h0, hl⟩

theorem reachable_good {p : P.Phase} {c : P.Config} (h : P.Reachable p c) : P.Sorted c ∧ P.Good c := by
  induction h with
  | start => exact ⟨⟨by simp, by simp⟩, .inl ⟨rfl, rfl⟩⟩
  | step c d _ hs ih => exact ⟨P.step_sorted ih.1 hs, P.step_good ih.1 ih.2 hs⟩

/-! ## What every such protocol has -/

/-- **Whatever arrives is expected.** If both parties send only what their
own copy of the phase allows, neither ever receives a message that its copy
does not allow. -/
theorem never_refused {p : P.Phase} {c : P.Config} (h : P.Reachable p c) :
    (∀ m ms, c.toRight = m :: ms → P.next c.right m ≠ none) ∧
      (∀ m ms, c.toLeft = m :: ms → P.next c.left m ≠ none) := by
  obtain ⟨_, hg⟩ := P.reachable_good h
  constructor
  · intro m ms hq hn
    rcases hg with ⟨_, hr⟩ | ⟨h0, _⟩
    · simp [hq, run, hn] at hr
    · simp [hq] at h0
  · intro m ms hq hn
    rcases hg with ⟨h0, _⟩ | ⟨_, hl⟩
    · simp [hq] at h0
    · simp [hq, run, hn] at hl

/-- **The copies agree** whenever nothing is on its way. -/
theorem copies_agree {p : P.Phase} {c : P.Config} (h : P.Reachable p c)
    (hl : c.toLeft = []) (hr : c.toRight = []) : c.left = c.right := by
  rcases (P.reachable_good h).2 with ⟨_, h1⟩ | ⟨_, h1⟩
  · simpa [hr, run] using h1.symm
  · simpa [hl, run] using h1

/-- **Messages never cross**: at most one direction is in use. -/
theorem never_cross {p : P.Phase} {c : P.Config} (h : P.Reachable p c) :
    c.toLeft = [] ∨ c.toRight = [] := by
  rcases (P.reachable_good h).2 with ⟨h0, _⟩ | ⟨h0, _⟩
  · exact .inl h0
  · exact .inr h0

/-- **They never wait for each other**: as long as the talk is in a phase
that has a next message, something can happen. -/
theorem no_deadlock {p : P.Phase} {c : P.Config} (h : P.Reachable p c)
    (hn : ∃ m, P.next c.left m ≠ none) : ∃ d, P.Step c d := by
  have hf := P.never_refused h
  obtain ⟨l, r, tl, tr⟩ := c
  cases tr with
  | cons m ms =>
    cases hm : P.next r m with
    | none => exact absurd hm (hf.1 m ms rfl)
    | some q => exact ⟨_, .recvRight _ m ms q rfl hm⟩
  | nil =>
    cases tl with
    | cons m ms =>
      cases hm : P.next l m with
      | none => exact absurd hm (hf.2 m ms rfl)
      | some q => exact ⟨_, .recvLeft _ m ms q rfl hm⟩
    | nil =>
      have he : l = r := P.copies_agree h rfl rfl
      subst he
      obtain ⟨m, hm⟩ := hn
      cases hq : P.next l m with
      | none => exact absurd hq hm
      | some q =>
        cases hs : P.sender m with
        | left => exact ⟨_, .sendRight _ m q hs hq⟩
        | right => exact ⟨_, .sendLeft _ m q hs hq⟩

end Protocol
end Oxipam.Talk
