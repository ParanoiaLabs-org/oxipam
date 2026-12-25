/-
The messages of the oxipam protocol, assembled from the codecs in
`Oxipam.Wire`. Field order, tags and limits follow
`crates/oxipam-proto/src/wire.rs`.

Because every codec carries its proofs, `Codec.decodeExact_enc` and
`Codec.enc_of_decodeExact` apply to `request` and `reply` as they stand; the
theorems at the end only restate them for these two.
-/
import Oxipam.Wire

namespace Oxipam.Wire

/-- `MAX_BYTES` -/
def MAX_BYTES : Nat := 65536
/-- `MAX_LIST` -/
def MAX_LIST : Nat := 4096
/-- `TOKEN_LEN` -/
def TOKEN_LEN : Nat := 32

def str : Codec Bytes := bytes MAX_BYTES (by decide)
def optStr : Codec (Option Bytes) := opt str

/-! ## State -/

structure State where
  service : Bytes
  user : Option Bytes
  tty : Option Bytes
  rhost : Option Bytes
  ruser : Option Bytes
  userPrompt : Option Bytes
  xdisplay : Option Bytes
  authtokType : Option Bytes
  xauth : Option (Bytes × Bytes)
  env : List Bytes

def state : Codec State :=
  map (str ×ᶜ optStr ×ᶜ optStr ×ᶜ optStr ×ᶜ optStr ×ᶜ optStr ×ᶜ optStr ×ᶜ optStr ×ᶜ
        opt (str ×ᶜ str) ×ᶜ list str MAX_LIST (by decide))
    (fun (a, b, c, d, e, f, g, h, i, j) => ⟨a, b, c, d, e, f, g, h, i, j⟩)
    (fun s => (s.service, s.user, s.tty, s.rhost, s.ruser, s.userPrompt, s.xdisplay,
               s.authtokType, s.xauth, s.env))
    (fun _ => rfl) (fun _ => rfl)

/-! ## Effects -/

inductive Effect where
  | setRlimit (resource soft hard : Nat)
  | setPriority (nice : Nat)
  | setUmask (mode : Nat)
  | setLoginUid (uid : Nat)
  | setGroups (gids : List Nat)
  | holdFd (index : Nat)
  | noNewPrivs
  | setAmbientCaps (mask : Nat)
  | releaseLogindSession (id : Bytes)
  | joinSessionKeyring (uid gid flags : Nat)
  | revokeSessionKeyring (flags : Nat)
  | requireAuditd

inductive EffTag where
  | setRlimit | setPriority | setUmask | setLoginUid | setGroups | holdFd
  | noNewPrivs | setAmbientCaps | releaseLogindSession | joinSessionKeyring | revokeSessionKeyring
  | requireAuditd

namespace EffTag

def tagOf : EffTag → UInt8
  | setRlimit => 1 | setPriority => 2 | setUmask => 3 | setLoginUid => 4
  | setGroups => 5 | holdFd => 7 | noNewPrivs => 8
  | setAmbientCaps => 9 | releaseLogindSession => 10
  | joinSessionKeyring => 11 | revokeSessionKeyring => 12 | requireAuditd => 13

def ofTag (t : UInt8) : Option EffTag :=
  if t = 1 then some setRlimit else if t = 2 then some setPriority
  else if t = 3 then some setUmask else if t = 4 then some setLoginUid
  else if t = 5 then some setGroups
  else if t = 7 then some holdFd else if t = 8 then some noNewPrivs
  else if t = 9 then some setAmbientCaps else if t = 10 then some releaseLogindSession
  else if t = 11 then some joinSessionKeyring else if t = 12 then some revokeSessionKeyring
  else if t = 13 then some requireAuditd else none

theorem ofTag_tagOf (i : EffTag) : ofTag (tagOf i) = some i := by cases i <;> rfl

theorem tagOf_ofTag (t : UInt8) (i : EffTag) (h : ofTag t = some i) : tagOf i = t := by
  unfold ofTag at h
  repeat' split at h
  all_goals first
    | (injection h with h; subst h; subst_vars; rfl)
    | cases h

def Payload : EffTag → Type
  | setRlimit => Nat × Nat × Nat
  | setPriority => Nat
  | setUmask => Nat
  | setLoginUid => Nat
  | setGroups => List Nat
  | holdFd => Nat
  | noNewPrivs => Unit
  | setAmbientCaps => Nat
  | releaseLogindSession => Bytes
  | joinSessionKeyring => Nat × Nat × Nat
  | revokeSessionKeyring => Nat
  | requireAuditd => Unit

def codec : (i : EffTag) → Codec (Payload i)
  | setRlimit => u32 ×ᶜ u64 ×ᶜ u64
  | setPriority => u32
  | setUmask => u32
  | setLoginUid => u32
  | setGroups => list u32 MAX_LIST (by decide)
  | holdFd => u32
  | noNewPrivs => unit
  | setAmbientCaps => u64
  | releaseLogindSession => str
  | joinSessionKeyring => u32 ×ᶜ u32 ×ᶜ u32
  | revokeSessionKeyring => u32
  | requireAuditd => unit

end EffTag

def effect : Codec Effect :=
  map (tagged EffTag.tagOf EffTag.ofTag EffTag.ofTag_tagOf EffTag.tagOf_ofTag EffTag.codec)
    (fun
      | ⟨.setRlimit, (r, s, h)⟩ => .setRlimit r s h
      | ⟨.setPriority, n⟩ => .setPriority n
      | ⟨.setUmask, m⟩ => .setUmask m
      | ⟨.setLoginUid, u⟩ => .setLoginUid u
      | ⟨.setGroups, g⟩ => .setGroups g
      | ⟨.holdFd, i⟩ => .holdFd i
      | ⟨.noNewPrivs, _⟩ => .noNewPrivs
      | ⟨.setAmbientCaps, m⟩ => .setAmbientCaps m
      | ⟨.releaseLogindSession, i⟩ => .releaseLogindSession i
      | ⟨.joinSessionKeyring, (u, g, f)⟩ => .joinSessionKeyring u g f
      | ⟨.revokeSessionKeyring, f⟩ => .revokeSessionKeyring f
      | ⟨.requireAuditd, _⟩ => .requireAuditd)
    (fun
      | .setRlimit r s h => ⟨.setRlimit, (r, s, h)⟩
      | .setPriority n => ⟨.setPriority, n⟩
      | .setUmask m => ⟨.setUmask, m⟩
      | .setLoginUid u => ⟨.setLoginUid, u⟩
      | .setGroups g => ⟨.setGroups, g⟩
      | .holdFd i => ⟨.holdFd, i⟩
      | .noNewPrivs => ⟨.noNewPrivs, ()⟩
      | .setAmbientCaps m => ⟨.setAmbientCaps, m⟩
      | .releaseLogindSession i => ⟨.releaseLogindSession, i⟩
      | .joinSessionKeyring u g f => ⟨.joinSessionKeyring, (u, g, f)⟩
      | .revokeSessionKeyring f => ⟨.revokeSessionKeyring, f⟩
      | .requireAuditd => ⟨.requireAuditd, ()⟩)
    (fun b => by cases b <;> rfl)
    (fun ⟨i, x⟩ => by cases i <;> rfl)

/-! ## Requests (client to daemon) -/

inductive Request where
  | hello (version ruid rgid : Nat)
  | start (service : Bytes) (user confdir : Option Bytes)
  | attach (token : Bytes)
  | call (op : UInt8) (flags : Nat) (state : State)
  | convReply (rc : Nat) (replies : List (Option Bytes))
  | end_ (status : Nat)
  | applied (results : List Nat)

inductive ReqTag where
  | hello | start | attach | call | convReply | end_ | applied

namespace ReqTag

def tagOf : ReqTag → UInt8
  | hello => 1 | start => 2 | attach => 3 | call => 4 | convReply => 5 | end_ => 6
  | applied => 7

def ofTag (t : UInt8) : Option ReqTag :=
  if t = 1 then some hello else if t = 2 then some start
  else if t = 3 then some attach else if t = 4 then some call
  else if t = 5 then some convReply else if t = 6 then some end_
  else if t = 7 then some applied else none

theorem ofTag_tagOf (i : ReqTag) : ofTag (tagOf i) = some i := by cases i <;> rfl

theorem tagOf_ofTag (t : UInt8) (i : ReqTag) (h : ofTag t = some i) : tagOf i = t := by
  unfold ofTag at h
  repeat' split at h
  all_goals first
    | (injection h with h; subst h; subst_vars; rfl)
    | cases h

def Payload : ReqTag → Type
  | hello => Nat × Nat × Nat
  | start => Bytes × Option Bytes × Option Bytes
  | attach => Bytes
  | call => UInt8 × Nat × State
  | convReply => Nat × List (Option Bytes)
  | end_ => Nat
  | applied => List Nat

/-- The six stack operations are numbered 1 to 6 (`Op`). -/
def op : Codec UInt8 := refine u8 (fun b => 1 ≤ b && b ≤ 6)

def codec : (i : ReqTag) → Codec (Payload i)
  | hello => u32 ×ᶜ u32 ×ᶜ u32
  | start => str ×ᶜ optStr ×ᶜ optStr
  | attach => fixed TOKEN_LEN
  | call => op ×ᶜ u32 ×ᶜ state
  | convReply => u32 ×ᶜ list optStr MAX_LIST (by decide)
  | end_ => u32
  | applied => list u32 MAX_LIST (by decide)

end ReqTag

def request : Codec Request :=
  map (tagged ReqTag.tagOf ReqTag.ofTag ReqTag.ofTag_tagOf ReqTag.tagOf_ofTag ReqTag.codec)
    (fun
      | ⟨.hello, (v, u, g)⟩ => .hello v u g
      | ⟨.start, (s, u, c)⟩ => .start s u c
      | ⟨.attach, t⟩ => .attach t
      | ⟨.call, (o, f, s)⟩ => .call o f s
      | ⟨.convReply, (rc, rs)⟩ => .convReply rc rs
      | ⟨.end_, s⟩ => .end_ s
      | ⟨.applied, r⟩ => .applied r)
    (fun
      | .hello v u g => ⟨.hello, (v, u, g)⟩
      | .start s u c => ⟨.start, (s, u, c)⟩
      | .attach t => ⟨.attach, t⟩
      | .call o f s => ⟨.call, (o, f, s)⟩
      | .convReply rc rs => ⟨.convReply, (rc, rs)⟩
      | .end_ s => ⟨.end_, s⟩
      | .applied r => ⟨.applied, r⟩)
    (fun b => by cases b <;> rfl)
    (fun ⟨i, x⟩ => by cases i <;> rfl)

/-! ## Replies (daemon to client) -/

inductive Reply where
  | helloOk (version : Nat)
  | started (token : Bytes) (state : State)
  | attached (state : State)
  | conv (msgs : List (Nat × Bytes))
  | result (code : Nat) (state : State) (delay : Option Nat) (grantors : Bytes)
  | ended
  | error (code : Nat) (text : Bytes)
  | apply (effects : List Effect)
  | log (prio : UInt8) (text : Bytes)

inductive RepTag where
  | helloOk | started | attached | conv | result | ended | error | apply | log

namespace RepTag

def tagOf : RepTag → UInt8
  | helloOk => 1 | started => 2 | attached => 3 | conv => 4 | result => 5 | ended => 6 | error => 7
  | apply => 8 | log => 9

def ofTag (t : UInt8) : Option RepTag :=
  if t = 1 then some helloOk else if t = 2 then some started
  else if t = 3 then some attached else if t = 4 then some conv
  else if t = 5 then some result else if t = 6 then some ended
  else if t = 7 then some error else if t = 8 then some apply
  else if t = 9 then some log else none

theorem ofTag_tagOf (i : RepTag) : ofTag (tagOf i) = some i := by cases i <;> rfl

theorem tagOf_ofTag (t : UInt8) (i : RepTag) (h : ofTag t = some i) : tagOf i = t := by
  unfold ofTag at h
  repeat' split at h
  all_goals first
    | (injection h with h; subst h; subst_vars; rfl)
    | cases h

def Payload : RepTag → Type
  | helloOk => Nat
  | started => Bytes × State
  | attached => State
  | conv => List (Nat × Bytes)
  | result => Nat × State × Option Nat × Bytes
  | ended => Unit
  | error => Nat × Bytes
  | apply => List Effect
  | log => UInt8 × Bytes

/-- A syslog level: 0 to 7. -/
def prio : Codec UInt8 := refine u8 (fun b => b ≤ 7)

def codec : (i : RepTag) → Codec (Payload i)
  | helloOk => u32
  | started => fixed TOKEN_LEN ×ᶜ state
  | attached => state
  | conv => list (u32 ×ᶜ str) MAX_LIST (by decide)
  | result => u32 ×ᶜ state ×ᶜ opt u32 ×ᶜ str
  | ended => unit
  | error => u32 ×ᶜ str
  | apply => list effect MAX_LIST (by decide)
  | log => prio ×ᶜ str

end RepTag

def reply : Codec Reply :=
  map (tagged RepTag.tagOf RepTag.ofTag RepTag.ofTag_tagOf RepTag.tagOf_ofTag RepTag.codec)
    (fun
      | ⟨.helloOk, v⟩ => .helloOk v
      | ⟨.started, (t, s)⟩ => .started t s
      | ⟨.attached, s⟩ => .attached s
      | ⟨.conv, m⟩ => .conv m
      | ⟨.result, (c, s, d, g)⟩ => .result c s d g
      | ⟨.ended, _⟩ => .ended
      | ⟨.error, (c, t)⟩ => .error c t
      | ⟨.apply, e⟩ => .apply e
      | ⟨.log, (p, t)⟩ => .log p t)
    (fun
      | .helloOk v => ⟨.helloOk, v⟩
      | .started t s => ⟨.started, (t, s)⟩
      | .attached s => ⟨.attached, s⟩
      | .conv m => ⟨.conv, m⟩
      | .result c s d g => ⟨.result, (c, s, d, g)⟩
      | .ended => ⟨.ended, ()⟩
      | .error c t => ⟨.error, (c, t)⟩
      | .apply e => ⟨.apply, e⟩
      | .log p t => ⟨.log, (p, t)⟩)
    (fun b => by cases b <;> rfl)
    (fun ⟨i, x⟩ => by cases i <;> rfl)

/-! ## What this gives -/

/-- A request the encoder accepts decodes to itself. -/
theorem request_roundtrip (m : Request) (h : request.valid m) :
    request.decodeExact (request.enc m) = some m :=
  request.decodeExact_enc m h

/-- A payload the request decoder accepts is the encoding of the request it
returns, and of no other: there is no second way to write any request. -/
theorem request_canonical (bs : Bytes) (m : Request) (h : request.decodeExact bs = some m) :
    request.valid m ∧ request.enc m = bs :=
  request.enc_of_decodeExact bs m h

theorem reply_roundtrip (m : Reply) (h : reply.valid m) :
    reply.decodeExact (reply.enc m) = some m :=
  reply.decodeExact_enc m h

theorem reply_canonical (bs : Bytes) (m : Reply) (h : reply.decodeExact bs = some m) :
    reply.valid m ∧ reply.enc m = bs :=
  reply.enc_of_decodeExact bs m h

end Oxipam.Wire
