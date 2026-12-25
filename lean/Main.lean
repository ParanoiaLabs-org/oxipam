/-
`oxipam-model`: run the Lean model of the stack walk on cases from standard
input, one per line, and print what it computes. `tests/model/run.py` feeds
the same cases to the Rust evaluator and compares.

Case:    MODE FJ;ENTRIES;CACHED;RESULTS;RESULTS2
  MODE     0 please-freeze, 1 may-be-frozen, 2 must-be-frozen
  FJ       1 upstream, 0 Debian
  ENTRIES  entries separated by `|`, each `K LEVEL A0,A1,...,A31`
           K is m (module), f (must fail), s (substack);
           an action is 0 ignore, -1 ok, -2 done, -3 bad, -4 die, -5 reset,
           or a jump count > 0 (Linux-PAM's own encoding)
  CACHED   recorded value per entry
  RESULTS  what each module returns
  RESULTS2 what each returns after a suspension (may be empty)

Output:  `F status` or `I depth`, then `T i:raw:action,...` (in order) and
`C cached,...`; after a suspension with RESULTS2, ` > ` and the same again.
-/
import Oxipam.Stack
import Oxipam.Messages
import Oxipam.Policy
import Oxipam.HostTalk
import Oxipam.CallTalk

open Oxipam.Stack

def trim (s : String) : String := s.trimAscii.toString

def parseInts (s : String) : Array Int :=
  if (trim s).isEmpty then #[] else
    ((s.splitOn ",").map fun t => (trim t).toInt?.getD 0).toArray

def parseAction (n : Int) : Action :=
  if n = 0 then .ignore
  else if n = -1 then .ok
  else if n = -2 then .done
  else if n = -3 then .bad
  else if n = -4 then .die
  else if n = -5 then .reset
  else if n > 0 then .jump n.toNat
  else .bad

def showAction : Action → String
  | .ignore => "0" | .ok => "-1" | .done => "-2" | .bad => "-3" | .die => "-4" | .reset => "-5"
  | .jump k => toString k

def parseEntry (s : String) : Entry :=
  match (trim s).splitOn " " with
  | [k, lvl, acts] =>
    { kind := if k = "m" then .module else if k = "s" then .substack else .mustFail,
      level := lvl.toNat?.getD 0,
      actions := (parseInts acts).map parseAction }
  | _ => default

def showResult (n : Nat) (r : Result) : String :=
  let head := match r.outcome with
    | .finished s => s!"F {s}"
    | .incomplete d _ => s!"I {d}"
  let tr := ",".intercalate (r.trace.reverse.map fun ev => s!"{ev.i}:{ev.raw}:{showAction ev.action}")
  let ca := ",".intercalate ((List.range n).map fun i => toString (r.cached i))
  s!"{head} T {tr} C {ca}"

def runCase (line : String) : String :=
  match line.splitOn ";" with
  | [hd, ents, cached, res, res2] =>
    let hdw : List String := (trim hd).splitOn " "
    let mode := match hdw.head? with
      | some "0" => Frozen.pleaseFreeze
      | some "1" => Frozen.mayBeFrozen
      | _ => Frozen.mustBeFrozen
    let fj := hdw.getD 1 "1" == "1"
    let entries := if (trim ents).isEmpty then #[] else ((ents.splitOn "|").map parseEntry).toArray
    let c : Cfg := { entries, frozenJumpIsOk := fj, mode }
    let ca := parseInts cached
    let r1v := parseInts res
    let r2v := parseInts res2
    let r := dispatch c (fun i => r1v.getD i 0) (fun i => ca.getD i (-1))
    let out := showResult c.n r
    match r.outcome with
    | .incomplete d st =>
      if r2v.isEmpty then out
      else out ++ " > " ++ showResult c.n (resume c (fun i => r2v.getD i 0) r.cached d st)
    | _ => out
  | _ => "E bad case"

/-! ## Wire mode

`oxipam-model wire` reads `Q hex` (a request payload), `R hex` (a reply
payload), `D hex` (daemon to helper) or `H hex` (helper to daemon) per line and prints `ok hex` with the message decoded and encoded
again by the verified codecs, or `err` if the decoder refuses it. -/

def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

def unhex : List Char → Option (List UInt8)
  | [] => some []
  | a :: b :: rest => do
    let hi ← hexVal a
    let lo ← hexVal b
    let tl ← unhex rest
    pure (UInt8.ofNat (hi * 16 + lo) :: tl)
  | _ => none

def hexDigit (n : Nat) : Char := if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def hex (bs : List UInt8) : String :=
  String.ofList (bs.flatMap fun b => [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)])

def wireCase (line : String) : String :=
  let line := trim line
  let kind := line.take 1
  let body := trim (line.drop 1).toString
  match unhex body.toList with
  | none => "err"
  | some bs =>
    let again : Option (List UInt8) :=
      if kind.toString == "Q" then (Oxipam.Wire.request.decodeExact bs).map Oxipam.Wire.request.enc
      else if kind.toString == "R" then (Oxipam.Wire.reply.decodeExact bs).map Oxipam.Wire.reply.enc
      else if kind.toString == "D" then (Oxipam.Wire.toHost.decodeExact bs).map Oxipam.Wire.toHost.enc
      else if kind.toString == "H" then (Oxipam.Wire.fromHost.decodeExact bs).map Oxipam.Wire.fromHost.enc
      else none
    match again with
    | some out => "ok " ++ hex out
    | none => "err"

partial def loop (f : String → String) (h : IO.FS.Stream) (out : IO.FS.Stream) : IO Unit := do
  let line ← h.getLine
  if line.isEmpty then return
  let line := trim line
  if !line.isEmpty then out.putStrLn (f line)
  loop f h out

def main (args : List String) : IO Unit := do
  if args.head? == some "policy" then
    -- The whole call-order and peer-policy table (`Oxipam.Policy.table`).
    for line in Oxipam.Policy.table do
      IO.println line
    -- ... and what a caller may say about a transaction (`adopt`).
    for line in Oxipam.Policy.adoptTable do
      IO.println line
    return
  if args.head? == some "talk" then
    -- Who says what when between daemon and helper (`Oxipam.HostTalk.next`).
    for line in Oxipam.HostTalk.table do
      IO.println line
    -- ... and between application and daemon (`Oxipam.CallTalk.next`).
    for line in Oxipam.CallTalk.table do
      IO.println line
    return
  let f := if args.head? == some "wire" then wireCase else runCase
  loop f (← IO.getStdin) (← IO.getStdout)
