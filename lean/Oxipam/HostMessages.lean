/-
The messages between the daemon and the helper that runs C modules
(`crates/oxipam-proto/src/hostwire.rs`), from the same codecs as the
messages between application and daemon.
-/
import Oxipam.Messages

namespace Oxipam.Wire

structure HostState where
  state : State
  authtok : Option Bytes
  oldauthtok : Option Bytes
  failUser : Option Nat
  login : Option Bytes

def hostState : Codec HostState :=
  map (state ×ᶜ optStr ×ᶜ optStr ×ᶜ opt u32 ×ᶜ optStr)
    (fun (s, a, o, f, l) => ⟨s, a, o, f, l⟩)
    (fun h => (h.state, h.authtok, h.oldauthtok, h.failUser, h.login))
    (fun _ => rfl) (fun _ => rfl)

/-! ## Daemon to helper -/

inductive ToHost where
  | invoke (path : Bytes) (op : UInt8) (flags : Nat) (args : List Bytes) (ruid rgid : Nat)
      (env : List Bytes) (st : HostState)
  | convReply (rc : Nat) (replies : List (Option Bytes))
  | end_ (status : Nat)
  | start (args : List Bytes)

inductive ToTag where
  | invoke | convReply | end_ | start

namespace ToTag

def tagOf : ToTag → UInt8
  | invoke => 1 | convReply => 2 | end_ => 3 | start => 4

def ofTag (t : UInt8) : Option ToTag :=
  if t = 1 then some invoke else if t = 2 then some convReply
  else if t = 3 then some end_ else if t = 4 then some start else none

theorem ofTag_tagOf (i : ToTag) : ofTag (tagOf i) = some i := by cases i <;> rfl

theorem tagOf_ofTag (t : UInt8) (i : ToTag) (h : ofTag t = some i) : tagOf i = t := by
  unfold ofTag at h
  repeat' split at h
  all_goals first
    | (injection h with h; subst h; subst_vars; rfl)
    | cases h

def Payload : ToTag → Type
  | invoke => Bytes × UInt8 × Nat × List Bytes × Nat × Nat × List Bytes × HostState
  | convReply => Nat × List (Option Bytes)
  | end_ => Nat
  | start => List Bytes

def codec : (i : ToTag) → Codec (Payload i)
  | invoke => str ×ᶜ ReqTag.op ×ᶜ u32 ×ᶜ list str MAX_LIST (by decide) ×ᶜ u32 ×ᶜ u32 ×ᶜ
      list str MAX_LIST (by decide) ×ᶜ hostState
  | convReply => u32 ×ᶜ list optStr MAX_LIST (by decide)
  | end_ => u32
  | start => list str MAX_LIST (by decide)

end ToTag

def toHost : Codec ToHost :=
  map (tagged ToTag.tagOf ToTag.ofTag ToTag.ofTag_tagOf ToTag.tagOf_ofTag ToTag.codec)
    (fun
      | ⟨.invoke, (p, o, f, a, u, g, e, s)⟩ => .invoke p o f a u g e s
      | ⟨.convReply, (c, r)⟩ => .convReply c r
      | ⟨.end_, s⟩ => .end_ s
      | ⟨.start, a⟩ => .start a)
    (fun
      | .invoke p o f a u g e s => ⟨.invoke, (p, o, f, a, u, g, e, s)⟩
      | .convReply c r => ⟨.convReply, (c, r)⟩
      | .end_ s => ⟨.end_, s⟩
      | .start a => ⟨.start, a⟩)
    (fun b => by cases b <;> rfl)
    (fun ⟨i, x⟩ => by cases i <;> rfl)

/-! ## Helper to daemon -/

inductive FromHost where
  | conv (msgs : List (Nat × Bytes))
  | log (prio : UInt8) (text : Bytes)
  | done (code : Nat) (st : HostState) (delay : Option Nat)
  | ended
  | ready (pid : Nat)

inductive FromTag where
  | conv | log | done | ended | ready

namespace FromTag

def tagOf : FromTag → UInt8
  | conv => 1 | log => 2 | done => 3 | ended => 4 | ready => 5

def ofTag (t : UInt8) : Option FromTag :=
  if t = 1 then some conv else if t = 2 then some log else if t = 3 then some done
  else if t = 4 then some ended else if t = 5 then some ready else none

theorem ofTag_tagOf (i : FromTag) : ofTag (tagOf i) = some i := by cases i <;> rfl

theorem tagOf_ofTag (t : UInt8) (i : FromTag) (h : ofTag t = some i) : tagOf i = t := by
  unfold ofTag at h
  repeat' split at h
  all_goals first
    | (injection h with h; subst h; subst_vars; rfl)
    | cases h

def Payload : FromTag → Type
  | conv => List (Nat × Bytes)
  | log => UInt8 × Bytes
  | done => Nat × HostState × Option Nat
  | ended => Unit
  | ready => Nat

def codec : (i : FromTag) → Codec (Payload i)
  | conv => list (u32 ×ᶜ str) MAX_LIST (by decide)
  | log => u8 ×ᶜ str
  | done => u32 ×ᶜ hostState ×ᶜ opt u32
  | ended => unit
  | ready => u32

end FromTag

def fromHost : Codec FromHost :=
  map (tagged FromTag.tagOf FromTag.ofTag FromTag.ofTag_tagOf FromTag.tagOf_ofTag FromTag.codec)
    (fun
      | ⟨.conv, m⟩ => .conv m
      | ⟨.log, (p, t)⟩ => .log p t
      | ⟨.done, (c, s, d)⟩ => .done c s d
      | ⟨.ended, _⟩ => .ended
      | ⟨.ready, p⟩ => .ready p)
    (fun
      | .conv m => ⟨.conv, m⟩
      | .log p t => ⟨.log, (p, t)⟩
      | .done c s d => ⟨.done, (c, s, d)⟩
      | .ended => ⟨.ended, ()⟩
      | .ready p => ⟨.ready, p⟩)
    (fun b => by cases b <;> rfl)
    (fun ⟨i, x⟩ => by cases i <;> rfl)

/-! ## What this gives -/

theorem toHost_roundtrip (m : ToHost) (h : toHost.valid m) :
    toHost.decodeExact (toHost.enc m) = some m :=
  toHost.decodeExact_enc m h

theorem toHost_canonical (bs : Bytes) (m : ToHost) (h : toHost.decodeExact bs = some m) :
    toHost.valid m ∧ toHost.enc m = bs :=
  toHost.enc_of_decodeExact bs m h

theorem fromHost_roundtrip (m : FromHost) (h : fromHost.valid m) :
    fromHost.decodeExact (fromHost.enc m) = some m :=
  fromHost.decodeExact_enc m h

theorem fromHost_canonical (bs : Bytes) (m : FromHost) (h : fromHost.decodeExact bs = some m) :
    fromHost.valid m ∧ fromHost.enc m = bs :=
  fromHost.enc_of_decodeExact bs m h

end Oxipam.Wire
