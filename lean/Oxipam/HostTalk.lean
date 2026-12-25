/-
Who says what when, between the daemon and the helper that runs C modules.

The table is `Phase::after` in `crates/oxipam-proto/src/hostwire.rs`, which
both programs send and receive through (`Channel`). `tests/model/talk.py`
compares the two tables on every entry.

The first part puts the general results of `Oxipam.Talk` to use: a daemon and
a helper that keep to the table understand each other and never hang. The
second part is about a daemon whose helper does *not* keep to it, because
the C module in it has taken it over.
-/
import Oxipam.Talk
import Oxipam.HostMessages

namespace Oxipam.HostTalk

open Oxipam.Talk

inductive Kind where
  | start | invoke | convReply | end_ | ready | conv | log | done | ended
  deriving DecidableEq, Repr

inductive Phase where
  | greeting | briefing | idle | running | asking | ending | closed
  deriving DecidableEq, Repr

/-- The daemon is the left one. -/
def sender : Kind → Side
  | .start | .invoke | .convReply | .end_ => .left
  | .ready | .conv | .log | .done | .ended => .right

def next : Phase → Kind → Option Phase
  | .greeting, .ready => some .briefing
  | .briefing, .start => some .idle
  | .idle, .invoke => some .running
  | .idle, .end_ => some .ending
  | .running, .conv => some .asking
  | .running, .log => some .running
  | .running, .done => some .idle
  | .asking, .convReply => some .running
  | .ending, .log => some .ending
  | .ending, .ended => some .closed
  | _, _ => none

def turn : Phase → Side
  | .briefing | .idle | .asking => .left
  | .greeting | .running | .ending | .closed => .right

def host : Protocol where
  Phase := Phase
  Msg := Kind
  sender := sender
  next := next
  turn := turn
  half_duplex := by
    intro p m p' h
    cases p <;> cases m <;> first | rfl | cases h

/-- The kind of a message as it is on the wire. -/
def kindTo : Wire.ToHost → Kind
  | .invoke .. => .invoke | .convReply .. => .convReply | .end_ .. => .end_ | .start .. => .start

def kindFrom : Wire.FromHost → Kind
  | .conv .. => .conv | .log .. => .log | .done .. => .done | .ended => .ended | .ready .. => .ready

/-- The type of a message says who sends it. -/
theorem kind_sender (a : Wire.ToHost) (b : Wire.FromHost) :
    sender (kindTo a) = .left ∧ sender (kindFrom b) = .right := by
  constructor
  · cases a <;> rfl
  · cases b <;> rfl

/-! ## Two that keep to the table -/

/-- Neither ever receives something out of turn. `p` is `idle` for a helper
that the daemon started and `greeting` for one that the service manager
did. -/
theorem never_refused {p : Phase} {c : host.Config} (h : host.Reachable p c) :
    (∀ m ms, c.toRight = m :: ms → next c.right m ≠ none) ∧
      (∀ m ms, c.toLeft = m :: ms → next c.left m ≠ none) :=
  host.never_refused h

/-- The two never wait for each other: until the daemon has heard the
helper's `ended`, there is something that one of them can do. -/
theorem no_deadlock {p : Phase} {c : host.Config} (h : host.Reachable p c)
    (hn : c.left ≠ Phase.closed) : ∃ d, host.Step c d := by
  refine host.no_deadlock h ?_
  obtain ⟨l, r, tl, tr⟩ := c
  cases l
  · exact ⟨.ready, by simp [host, next]⟩
  · exact ⟨.start, by simp [host, next]⟩
  · exact ⟨.invoke, by simp [host, next]⟩
  · exact ⟨.done, by simp [host, next]⟩
  · exact ⟨.convReply, by simp [host, next]⟩
  · exact ⟨.ended, by simp [host, next]⟩
  · exact absurd rfl hn

/-! ## A daemon on its own

What the daemon sent and received, in order, is a list of kinds that its
copy of the phase accepted: `run p ms = some q`. Nothing is assumed about
where the helper's messages come from. -/

def run : Phase → List Kind → Option Phase := host.run

theorem run_cons (p : Phase) (m : Kind) (ms : List Kind) :
    run p (m :: ms) = (next p m).bind (fun q => run q ms) := by
  show host.run p (m :: ms) = _
  have h : host.next p m = next p m := rfl
  simp only [Protocol.run, h]
  cases next p m <;> rfl

theorem run_nil (p : Phase) : run p [] = some p := rfl

def count (k : Kind) (ms : List Kind) : Nat := ms.countP (· == k)

/-- Is a module running? -/
def Phase.inCall : Phase → Nat
  | .running | .asking => 1
  | _ => 0

/-- Is a question open? -/
def Phase.inQuestion : Phase → Nat
  | .asking => 1
  | _ => 0

/-- **One answer to each call.** As many results as calls, but for the one
that is running. So a helper cannot answer a call that was not made, or
answer one twice and have the second taken for the next. -/
theorem one_result_per_call (p q : Phase) (ms : List Kind) (h : run p ms = some q) :
    count .invoke ms + p.inCall = count .done ms + q.inCall := by
  induction ms generalizing p with
  | nil => simp [run_nil] at h; subst h; simp [count]
  | cons m ms ih =>
    rw [run_cons] at h
    cases hn : next p m with
    | none => simp [hn] at h
    | some r =>
      simp only [hn, Option.bind_some] at h
      have := ih r h
      cases p <;> cases m <;> simp [next] at hn <;> subst hn <;>
        simp [count, Phase.inCall] at this ⊢ <;> omega

/-- **One answer to each question**, and the daemon gives it only when
asked. -/
theorem one_reply_per_question (p q : Phase) (ms : List Kind) (h : run p ms = some q) :
    count .conv ms + p.inQuestion = count .convReply ms + q.inQuestion := by
  induction ms generalizing p with
  | nil => simp [run_nil] at h; subst h; simp [count]
  | cons m ms ih =>
    rw [run_cons] at h
    cases hn : next p m with
    | none => simp [hn] at h
    | some r =>
      simp only [hn, Option.bind_some] at h
      have := ih r h
      cases p <;> cases m <;> simp [next] at hn <;> subst hn <;>
        simp [count, Phase.inQuestion] at this ⊢ <;> omega

/-- **Questions reach the application only from a running module.** When the
daemon takes a question, one more call was made than was answered. A helper
cannot prompt for a password while nothing is being authenticated. -/
theorem question_only_in_call (p q : Phase) (ms : List Kind) (hp : p.inCall = 0)
    (h : run p (ms ++ [.conv]) = some q) : count .invoke ms = count .done ms + 1 := by
  have ha : run p (ms ++ [.conv]) = (run p ms).bind (fun r => run r [.conv]) := host.run_append p ms [.conv]
  rw [ha] at h
  cases hr : run p ms with
  | none => simp [hr] at h
  | some r =>
    simp only [hr, Option.bind_some, run_cons] at h
    have hrun : r = .running := by
      cases r <;> simp [next] at h <;> rfl
    subst hrun
    have := one_result_per_call p .running ms hr
    have h1 : Phase.inCall .running = 1 := rfl
    omega

/-- **After `end` no module runs and nobody is asked**: all that is still
taken from the helper is log lines and its goodbye. -/
theorem after_end_only_logs (ms : List Kind) (q : Phase) (h : run .ending ms = some q) :
    ∀ m ∈ ms, m = .log ∨ m = .ended := by
  induction ms with
  | nil => simp
  | cons m ms ih =>
    rw [run_cons] at h
    intro x hx
    cases m <;> simp [next] at h
    · rcases List.mem_cons.mp hx with rfl | hx
      · exact .inl rfl
      · exact ih h x hx
    · -- after `ended`: closed, so nothing follows
      cases ms with
      | nil => simp at hx; exact .inr hx
      | cons m' ms' => rw [run_cons] at h; cases m' <;> simp [next] at h

/-! ### Out of turn

`Channel::recv` moves to `closed` when a message is not one, or not in
turn. -/

def hear (p : Phase) (m : Option Kind) : Phase :=
  match m with
  | none => .closed
  | some m => (next p m).getD .closed

/-- **Broken off is over**: after one message out of turn, nothing a helper
sends is taken any more, and nothing is sent to it. -/
theorem closed_for_good (ms : List (Option Kind)) (m : Kind) :
    ms.foldl hear .closed = .closed ∧ next (ms.foldl hear .closed) m = none := by
  have h : ms.foldl hear .closed = .closed := by
    induction ms with
    | nil => rfl
    | cons x xs ih =>
      have : hear .closed x = .closed := by
        cases x with
        | none => rfl
        | some k => cases k <;> rfl
      simpa [List.foldl, this] using ih
  exact ⟨h, by rw [h]; cases m <;> rfl⟩

/-! ## The table as text, for comparison with the Rust code -/

def Kind.name : Kind → String
  | .start => "Start" | .invoke => "Invoke" | .convReply => "ConvReply" | .end_ => "End"
  | .ready => "Ready" | .conv => "Conv" | .log => "Log" | .done => "Done" | .ended => "Ended"

def Phase.name : Phase → String
  | .greeting => "Greeting" | .briefing => "Briefing" | .idle => "Idle" | .running => "Running"
  | .asking => "Asking" | .ending => "Ending" | .closed => "Closed"

def allKinds : List Kind := [.start, .invoke, .convReply, .end_, .ready, .conv, .log, .done, .ended]
def allPhases : List Phase := [.greeting, .briefing, .idle, .running, .asking, .ending, .closed]

def table : List String :=
  allPhases.flatMap fun p => allKinds.map fun k =>
    s!"{p.name} {k.name} -> {((next p k).map Phase.name).getD "refused"}"

end Oxipam.HostTalk
