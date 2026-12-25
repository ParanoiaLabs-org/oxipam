/-
Who says what when, between an application and the daemon.

The table is `Phase::after` in `crates/oxipam-proto/src/turns.rs`, which the
library in the application and the daemon both send and receive through.
`tests/model/talk.py` compares the two tables on every entry.

The first part puts the general results of `Oxipam.Talk` to use: an
application and a daemon that keep to the table understand each other and
never hang. The second part is about one end on its own, whatever the other
end does.
-/
import Oxipam.Talk
import Oxipam.Messages

namespace Oxipam.CallTalk

open Oxipam.Talk

inductive Kind where
  | hello | start | attach | call | convReply | applied | end_
  | helloOk | started | attached | conv | apply | log | result | ended | error
  deriving DecidableEq, Repr

inductive Phase where
  | fresh | greeting | idle | starting | attaching | calling | asking | applying | ending | closed
  deriving DecidableEq, Repr

/-- The application is the left one. -/
def sender : Kind → Side
  | .hello | .start | .attach | .call | .convReply | .applied | .end_ => .left
  | _ => .right

def next : Phase → Kind → Option Phase
  | .fresh, .hello => some .greeting
  | .greeting, .helloOk => some .idle
  | .greeting, .error => some .closed
  | .idle, .start => some .starting
  | .idle, .attach => some .attaching
  | .idle, .call => some .calling
  | .idle, .end_ => some .ending
  | .starting, .log => some .starting
  | .starting, .started => some .idle
  | .starting, .error => some .idle
  | .attaching, .attached => some .idle
  | .attaching, .error => some .idle
  | .calling, .conv => some .asking
  | .calling, .apply => some .applying
  | .calling, .log => some .calling
  | .calling, .result => some .idle
  | .calling, .error => some .idle
  | .asking, .convReply => some .calling
  | .applying, .applied => some .calling
  | .ending, .log => some .ending
  | .ending, .ended => some .idle
  | _, _ => none

def turn : Phase → Side
  | .fresh | .idle | .asking | .applying => .left
  | _ => .right

def app : Protocol where
  Phase := Phase
  Msg := Kind
  sender := sender
  next := next
  turn := turn
  half_duplex := by
    intro p m p' h
    cases p <;> cases m <;> first | rfl | cases h

/-- The kind of a message as it is on the wire. -/
def kindOfRequest : Wire.Request → Kind
  | .hello .. => .hello | .start .. => .start | .attach .. => .attach | .call .. => .call
  | .convReply .. => .convReply | .end_ .. => .end_ | .applied .. => .applied

def kindOfReply : Wire.Reply → Kind
  | .helloOk .. => .helloOk | .started .. => .started | .attached .. => .attached | .conv .. => .conv
  | .result .. => .result | .ended => .ended | .error .. => .error | .apply .. => .apply | .log .. => .log

/-- The type of a message says who sends it. -/
theorem kind_sender (a : Wire.Request) (b : Wire.Reply) :
    sender (kindOfRequest a) = .left ∧ sender (kindOfReply b) = .right := by
  constructor
  · cases a <;> rfl
  · cases b <;> rfl

/-! ## Two that keep to the table -/

/-- Neither ever receives something out of turn. -/
theorem never_refused {c : app.Config} (h : app.Reachable Phase.fresh c) :
    (∀ m ms, c.toRight = m :: ms → next c.right m ≠ none) ∧
      (∀ m ms, c.toLeft = m :: ms → next c.left m ≠ none) :=
  app.never_refused h

/-- **A login never hangs because of the protocol**: until the daemon has
turned the application away, there is something that one of the two can do. -/
theorem no_deadlock {c : app.Config} (h : app.Reachable Phase.fresh c)
    (hn : c.left ≠ Phase.closed) : ∃ d, app.Step c d := by
  refine app.no_deadlock h ?_
  obtain ⟨l, r, tl, tr⟩ := c
  cases l
  · exact ⟨.hello, by simp [app, next]⟩
  · exact ⟨.helloOk, by simp [app, next]⟩
  · exact ⟨.call, by simp [app, next]⟩
  · exact ⟨.started, by simp [app, next]⟩
  · exact ⟨.attached, by simp [app, next]⟩
  · exact ⟨.result, by simp [app, next]⟩
  · exact ⟨.convReply, by simp [app, next]⟩
  · exact ⟨.applied, by simp [app, next]⟩
  · exact ⟨.ended, by simp [app, next]⟩
  · exact absurd rfl hn

/-! ## One end on its own

What one end sent and received, in order, is a list of kinds that its copy
of the phase accepted: `run p ms = some q`. Nothing is assumed about the
other end. -/

def run : Phase → List Kind → Option Phase := app.run

theorem run_cons (p : Phase) (m : Kind) (ms : List Kind) :
    run p (m :: ms) = (next p m).bind (fun q => run q ms) := by
  show app.run p (m :: ms) = _
  have h : app.next p m = next p m := rfl
  simp only [Protocol.run, h]
  cases next p m <;> rfl

theorem run_nil (p : Phase) : run p [] = some p := rfl

theorem run_append (p : Phase) (ms ns : List Kind) :
    run p (ms ++ ns) = (run p ms).bind (fun q => run q ns) := app.run_append p ms ns

/-- `log` aside, what the application asks for and what it is answered. -/
def asks : Kind → Bool
  | .hello | .start | .attach | .call | .end_ => true
  | _ => false

def answers : Kind → Bool
  | .helloOk | .started | .attached | .result | .ended | .error => true
  | _ => false

def count (f : Kind → Bool) (ms : List Kind) : Nat := ms.countP f

/-- Is a request of the application's open? -/
def Phase.open_ : Phase → Nat
  | .fresh | .idle | .closed => 0
  | _ => 1

/-- **One answer to each request.** The result of a call is the answer to
that call: none is left over to be taken for the answer to the next. -/
theorem one_answer_per_request (p q : Phase) (ms : List Kind) (h : run p ms = some q) :
    count asks ms + p.open_ = count answers ms + q.open_ := by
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
        simp [count, List.countP_cons, Phase.open_, asks, answers] at this ⊢ <;> omega

/-- Is a stack running? -/
def Phase.inCall : Phase → Bool
  | .calling | .asking | .applying => true
  | _ => false

/-- What a message leaves behind it is a call, if it was one, or if a call
was running and this is not the end of it. -/
theorem call_or_in_call (p q : Phase) (m : Kind) (h : next p m = some q) (hq : q.inCall = true) :
    m = .call ∨ (p.inCall = true ∧ m ≠ .result ∧ m ≠ .error) := by
  cases p <;> cases m <;> simp [next] at h <;> subst h <;> simp [Phase.inCall] at hq ⊢

theorem since_the_call (p q : Phase) (ms : List Kind) (h : run p ms = some q) (hq : q.inCall = true) :
    (p.inCall = true ∧ Kind.result ∉ ms ∧ Kind.error ∉ ms) ∨
      ∃ before after, ms = before ++ .call :: after ∧ Kind.result ∉ after ∧ Kind.error ∉ after := by
  induction ms generalizing p with
  | nil => simp [run_nil] at h; subst h; simp [hq]
  | cons m ms ih =>
    rw [run_cons] at h
    cases hn : next p m with
    | none => simp [hn] at h
    | some r =>
      simp only [hn, Option.bind_some] at h
      rcases ih r h with ⟨hr, h1, h2⟩ | ⟨before, after, he, h1, h2⟩
      · rcases call_or_in_call p r m hn hr with rfl | ⟨hp, n1, n2⟩
        · exact .inr ⟨[], ms, rfl, h1, h2⟩
        · refine .inl ⟨hp, ?_, ?_⟩
          · intro hx
            rcases List.mem_cons.mp hx with hx | hx
            · exact n1 hx.symm
            · exact h1 hx
          · intro hx
            rcases List.mem_cons.mp hx with hx | hx
            · exact n2 hx.symm
            · exact h2 hx
      · exact .inr ⟨m :: before, after, by rw [he]; rfl, h1, h2⟩

/-- **Nobody is asked and nothing is changed outside a call.** When an
application takes a question for its user, or an order to change its
process, it has made a call and not had the answer yet: there is a `call`
in what went before, and no `result` or `error` after it. This holds
whatever the other end sends. -/
theorem only_in_call (p q : Phase) (ms : List Kind) (m : Kind) (hm : m = .conv ∨ m = .apply)
    (hp : p.inCall = false) (h : run p (ms ++ [m]) = some q) :
    ∃ before after, ms = before ++ .call :: after ∧ Kind.result ∉ after ∧ Kind.error ∉ after := by
  rw [run_append] at h
  cases hr : run p ms with
  | none => simp [hr] at h
  | some r =>
    have hc : r.inCall = true := by
      simp only [hr, Option.bind_some, run_cons] at h
      rcases hm with rfl | rfl <;> cases r <;> simp [next] at h <;> rfl
    rcases since_the_call p r ms hr hc with ⟨h1, _⟩ | h1
    · rw [hp] at h1; cases h1
    · exact h1

/-- **The daemon runs nothing for a stranger**: whatever came first, if a
connection got past its first message, that message was `hello`. -/
theorem hello_first (q : Phase) (m : Kind) (ms : List Kind) (h : run .fresh (m :: ms) = some q) :
    m = .hello := by
  rw [run_cons] at h
  cases m <;> simp [next] at h <;> rfl

/-! ### Out of turn

`Channel::recv` moves to `closed` when a message is not one, or not in
turn. -/

def hear (p : Phase) (m : Option Kind) : Phase :=
  match m with
  | none => .closed
  | some m => (next p m).getD .closed

/-- **Broken off is over**: after one message out of turn nothing more is
taken, and nothing is sent. -/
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
  | .hello => "Hello" | .start => "Start" | .attach => "Attach" | .call => "Call" | .convReply => "ConvReply"
  | .applied => "Applied" | .end_ => "End" | .helloOk => "HelloOk" | .started => "Started"
  | .attached => "Attached" | .conv => "Conv" | .apply => "Apply" | .log => "Log" | .result => "Result"
  | .ended => "Ended" | .error => "Error"

def Phase.name : Phase → String
  | .fresh => "Fresh" | .greeting => "Greeting" | .idle => "Idle" | .starting => "Starting"
  | .attaching => "Attaching" | .calling => "Calling" | .asking => "Asking" | .applying => "Applying"
  | .ending => "Ending" | .closed => "Closed"

def allKinds : List Kind :=
  [.hello, .start, .attach, .call, .convReply, .applied, .end_, .helloOk, .started, .attached, .conv, .apply,
    .log, .result, .ended, .error]
def allPhases : List Phase :=
  [.fresh, .greeting, .idle, .starting, .attaching, .calling, .asking, .applying, .ending, .closed]

def table : List String :=
  allPhases.flatMap fun p => allKinds.map fun k =>
    s!"{p.name} {k.name} -> {((next p k).map Phase.name).getD "refused"}"

end Oxipam.CallTalk
