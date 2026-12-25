/-
The wire format between the libpam shim and the daemon
(`crates/oxipam-proto/src/wire.rs`), as a library of codecs that are correct
by construction.

A `Codec α` carries its encoder, its decoder and two proofs:

* `roundtrip`: decoding an encoded value gives the value back, and leaves
  whatever followed it untouched;
* `canonical`: if the decoder accepts some bytes, then those bytes are
  exactly the encoding of the value it returned (and the value is one the
  encoder accepts).

Every combinator below builds the proofs for its result from the proofs of
its parts, so a codec assembled from them cannot be wrong in either
direction. The message codecs at the end of the file are such assemblies.

As with the stack model: this is proved about the Lean definitions. That
the Rust reader and writer implement the same format is tested
(`tests/model/wire.py`), not proved.
-/

namespace Oxipam.Wire

abbrev Bytes := List UInt8

structure Codec (α : Type) where
  /-- The values the encoder accepts. -/
  valid : α → Prop
  enc : α → Bytes
  /-- Decode a value from the front; return it and the unread rest. -/
  dec : Bytes → Option (α × Bytes)
  roundtrip : ∀ a rest, valid a → dec (enc a ++ rest) = some (a, rest)
  canonical : ∀ bs a rest, dec bs = some (a, rest) → valid a ∧ bs = enc a ++ rest

namespace Codec

variable {α β : Type}

/-- Decode a whole payload: nothing may be left over (`Reader::finish`). -/
def decodeExact (c : Codec α) (bs : Bytes) : Option α :=
  match c.dec bs with
  | some (a, []) => some a
  | _ => none

/-- Decoding an encoding gives the value back. -/
theorem decodeExact_enc (c : Codec α) (a : α) (h : c.valid a) :
    c.decodeExact (c.enc a) = some a := by
  have := c.roundtrip a [] h
  simp only [List.append_nil] at this
  simp [decodeExact, this]

/-- Whatever the decoder accepts is the one encoding of what it returns:
one message, one byte string. -/
theorem enc_of_decodeExact (c : Codec α) (bs : Bytes) (a : α)
    (h : c.decodeExact bs = some a) : c.valid a ∧ c.enc a = bs := by
  unfold decodeExact at h
  split at h
  · rename_i a' heq
    injection h with h
    subst h
    have := c.canonical bs a' [] heq
    exact ⟨this.1, by simpa using this.2.symm⟩
  · cases h

/-- Two valid values with the same encoding are the same value. -/
theorem enc_injective (c : Codec α) (a b : α) (ha : c.valid a) (hb : c.valid b)
    (h : c.enc a = c.enc b) : a = b := by
  have h1 := c.decodeExact_enc a ha
  have h2 := c.decodeExact_enc b hb
  rw [h] at h1
  rw [h1] at h2
  injection h2

/-- No encoding is a proper prefix of another: a reader never has to guess
where a value ends. -/
theorem prefix_free (c : Codec α) (a b : α) (r s : Bytes) (ha : c.valid a) (hb : c.valid b)
    (h : c.enc a ++ r = c.enc b ++ s) : a = b ∧ r = s := by
  have h1 := c.roundtrip a r ha
  have h2 := c.roundtrip b s hb
  rw [h, h2] at h1
  injection h1 with h1
  injection h1 with h1 h3
  exact ⟨h1.symm, h3.symm⟩

end Codec

/-! ## Primitive codecs -/

/-- One byte. -/
def u8 : Codec UInt8 where
  valid _ := True
  enc b := [b]
  dec
    | [] => none
    | b :: r => some (b, r)
  roundtrip := by intros; rfl
  canonical := by
    intro bs a rest h
    cases bs with
    | nil => cases h
    | cons b r => simp at h; simp [h]

/-- Nothing at all (a message with no fields). -/
def unit : Codec Unit where
  valid _ := True
  enc _ := []
  dec bs := some ((), bs)
  roundtrip := by intros; rfl
  canonical := by intro bs a rest h; simp at h; simp [h]

theorem toNat_ofNat_mod (n : Nat) : (UInt8.ofNat (n % 256)).toNat = n % 256 := by
  simp [UInt8.toNat_ofNat']

/-- A 32-bit unsigned integer, little endian. -/
def u32 : Codec Nat where
  valid v := v < 2 ^ 32
  enc v := [UInt8.ofNat (v % 256), UInt8.ofNat (v / 256 % 256),
            UInt8.ofNat (v / 65536 % 256), UInt8.ofNat (v / 16777216 % 256)]
  dec
    | b0 :: b1 :: b2 :: b3 :: r =>
      some (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat, r)
    | _ => none
  roundtrip := by
    intro v rest hv
    simp only [List.cons_append, List.nil_append, toNat_ofNat_mod]
    congr 2
    omega
  canonical := by
    intro bs a rest h
    match bs, h with
    | b0 :: b1 :: b2 :: b3 :: r, h =>
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have h0 := b0.toNat_lt
      have h1 := b1.toNat_lt
      have h2 := b2.toNat_lt
      have h3 := b3.toNat_lt
      refine ⟨by omega, ?_⟩
      have e0 : (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat) % 256
          = b0.toNat := by omega
      have e1 : (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat) / 256 % 256
          = b1.toNat := by omega
      have e2 : (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat) / 65536 % 256
          = b2.toNat := by omega
      have e3 : (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat) / 16777216 % 256
          = b3.toNat := by omega
      simp only [List.cons_append, List.nil_append, e0, e1, e2, e3, UInt8.ofNat_toNat]

/-- A 64-bit unsigned integer, little endian: two 32-bit halves, low first. -/
def u64 : Codec Nat where
  valid v := v < 2 ^ 64
  enc v := u32.enc (v % 2 ^ 32) ++ u32.enc (v / 2 ^ 32)
  dec bs :=
    match u32.dec bs with
    | none => none
    | some (lo, r) =>
      match u32.dec r with
      | none => none
      | some (hi, r') => some (lo + 2 ^ 32 * hi, r')
  roundtrip := by
    intro v rest hv
    have h1 := u32.roundtrip (v % 2 ^ 32) (u32.enc (v / 2 ^ 32) ++ rest) (by show _ < _; omega)
    have h2 := u32.roundtrip (v / 2 ^ 32) rest (by show _ < _; omega)
    simp only [List.append_assoc, h1, h2]
    congr 2
    omega
  canonical := by
    intro bs a rest h
    split at h
    · cases h
    · rename_i lo r h1
      split at h
      · cases h
      · rename_i hi r' h2
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨v1, rfl⟩ := u32.canonical _ _ _ h1
        obtain ⟨v2, rfl⟩ := u32.canonical _ _ _ h2
        have v1 : lo < 2 ^ 32 := v1
        have v2 : hi < 2 ^ 32 := v2
        refine ⟨by show _ < _; omega, ?_⟩
        have e1 : (lo + 2 ^ 32 * hi) % 2 ^ 32 = lo := by omega
        have e2 : (lo + 2 ^ 32 * hi) / 2 ^ 32 = hi := by omega
        simp only [e1, e2, List.append_assoc]

/-- Exactly `n` raw bytes (the transaction token). -/
def fixed (n : Nat) : Codec Bytes where
  valid b := b.length = n
  enc b := b
  dec bs := if n ≤ bs.length then some (bs.take n, bs.drop n) else none
  roundtrip := by
    intro a rest h
    subst h
    simp
  canonical := by
    intro bs a rest h
    split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨by simp; omega, by simp⟩
    · cases h

/-- A byte string of at most `max` bytes: a `u32` length, then the bytes. -/
def bytes (max : Nat) (hmax : max < 2 ^ 32) : Codec Bytes where
  valid b := b.length ≤ max
  enc b := u32.enc b.length ++ b
  dec bs :=
    match u32.dec bs with
    | none => none
    | some (n, r) => if n ≤ max ∧ n ≤ r.length then some (r.take n, r.drop n) else none
  roundtrip := by
    intro a rest h
    have h1 := u32.roundtrip a.length (a ++ rest) (by show _ < _; omega)
    simp only [List.append_assoc, h1]
    simp [h]
  canonical := by
    intro bs a rest h
    split at h
    · cases h
    · rename_i n r h1
      split at h
      · rename_i hn
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨_, rfl⟩ := u32.canonical _ _ _ h1
        have hl : (List.take n r).length = n := by simp; omega
        exact ⟨by rw [hl]; exact hn.1, by rw [hl]; simp⟩
      · cases h

/-! ## Combinators -/

variable {α β : Type}

/-- One value, then another. -/
def pair (c : Codec α) (d : Codec β) : Codec (α × β) where
  valid p := c.valid p.1 ∧ d.valid p.2
  enc p := c.enc p.1 ++ d.enc p.2
  dec bs :=
    match c.dec bs with
    | none => none
    | some (a, r) =>
      match d.dec r with
      | none => none
      | some (b, r') => some ((a, b), r')
  roundtrip := by
    intro p rest h
    have h1 := c.roundtrip p.1 (d.enc p.2 ++ rest) h.1
    have h2 := d.roundtrip p.2 rest h.2
    simp only [List.append_assoc, h1, h2]
  canonical := by
    intro bs p rest h
    split at h
    · cases h
    · rename_i a r h1
      split at h
      · cases h
      · rename_i b r' h2
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨v1, rfl⟩ := c.canonical _ _ _ h1
        obtain ⟨v2, rfl⟩ := d.canonical _ _ _ h2
        exact ⟨⟨v1, v2⟩, by simp⟩

infixr:35 " ×ᶜ " => pair

/-- The same bytes read as another type, through a bijection. -/
def map (c : Codec α) (f : α → β) (g : β → α) (hfg : ∀ b, f (g b) = b) (hgf : ∀ a, g (f a) = a) :
    Codec β where
  valid b := c.valid (g b)
  enc b := c.enc (g b)
  dec bs :=
    match c.dec bs with
    | none => none
    | some (a, r) => some (f a, r)
  roundtrip := by
    intro b rest h
    simp only [c.roundtrip (g b) rest h, hfg]
  canonical := by
    intro bs b rest h
    split at h
    · cases h
    · rename_i a r h1
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      obtain ⟨v, rfl⟩ := c.canonical _ _ _ h1
      exact ⟨by rw [hgf]; exact v, by rw [hgf]⟩

/-- Only the values that pass a test (an enumeration inside a byte). -/
def refine (c : Codec α) (p : α → Bool) : Codec α where
  valid a := c.valid a ∧ p a = true
  enc := c.enc
  dec bs :=
    match c.dec bs with
    | none => none
    | some (a, r) => if p a then some (a, r) else none
  roundtrip := by
    intro a rest h
    simp only [c.roundtrip a rest h.1, h.2, ite_true]
  canonical := by
    intro bs a rest h
    split at h
    · cases h
    · rename_i a' r h1
      split at h
      · rename_i hp
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨v, rfl⟩ := c.canonical _ _ _ h1
        exact ⟨⟨v, hp⟩, rfl⟩
      · cases h

/-- An optional value: byte 0, or byte 1 and the value. Any other byte is
rejected; that is what makes the encoding canonical. -/
def opt (c : Codec α) : Codec (Option α) where
  valid
    | none => True
    | some a => c.valid a
  enc
    | none => [0]
    | some a => 1 :: c.enc a
  dec
    | [] => none
    | t :: r =>
      if t = 0 then some (none, r)
      else if t = 1 then
        match c.dec r with
        | none => none
        | some (a, r') => some (some a, r')
      else none
  roundtrip := by
    intro a rest h
    cases a with
    | none => simp
    | some a => simp [c.roundtrip a rest h]
  canonical := by
    intro bs a rest h
    cases bs with
    | nil => cases h
    | cons t r =>
      simp only at h
      split at h
      · rename_i ht
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        simp [ht]
      · split at h
        · rename_i ht
          split at h
          · cases h
          · rename_i a' r' h1
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl⟩ := h
            obtain ⟨v, rfl⟩ := c.canonical _ _ _ h1
            exact ⟨v, by simp [ht]⟩
        · cases h

/-- Decode exactly `n` values in a row. -/
def decN (c : Codec α) : Nat → Bytes → Option (List α × Bytes)
  | 0, bs => some ([], bs)
  | n + 1, bs =>
    match c.dec bs with
    | none => none
    | some (a, r) =>
      match decN c n r with
      | none => none
      | some (as, r') => some (a :: as, r')

def encAll (c : Codec α) : List α → Bytes
  | [] => []
  | a :: as => c.enc a ++ encAll c as

theorem decN_roundtrip (c : Codec α) (l : List α) (rest : Bytes) (h : ∀ a ∈ l, c.valid a) :
    decN c l.length (encAll c l ++ rest) = some (l, rest) := by
  induction l with
  | nil => rfl
  | cons a as ih =>
    have h1 := c.roundtrip a (encAll c as ++ rest) (h a List.mem_cons_self)
    have h2 := ih (fun x hx => h x (List.mem_cons_of_mem _ hx))
    simp only [List.length_cons, decN, encAll, List.append_assoc, h1, h2]

theorem decN_canonical (c : Codec α) (n : Nat) (bs : Bytes) (l : List α) (rest : Bytes)
    (h : decN c n bs = some (l, rest)) :
    l.length = n ∧ (∀ a ∈ l, c.valid a) ∧ bs = encAll c l ++ rest := by
  induction n generalizing bs l with
  | zero =>
    simp only [decN, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    simp [encAll]
  | succ n ih =>
    simp only [decN] at h
    split at h
    · cases h
    · rename_i a r h1
      split at h
      · cases h
      · rename_i as r' h2
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨v, rfl⟩ := c.canonical _ _ _ h1
        obtain ⟨hl, hv, rfl⟩ := ih _ _ h2
        refine ⟨by simp [hl], ?_, by simp [encAll]⟩
        intro x hx
        rcases List.mem_cons.mp hx with rfl | hx
        · exact v
        · exact hv x hx

/-- A list of at most `max` values: a `u32` count, then the values. -/
def list (c : Codec α) (max : Nat) (hmax : max < 2 ^ 32) : Codec (List α) where
  valid l := l.length ≤ max ∧ ∀ a ∈ l, c.valid a
  enc l := u32.enc l.length ++ encAll c l
  dec bs :=
    match u32.dec bs with
    | none => none
    | some (n, r) => if n ≤ max then decN c n r else none
  roundtrip := by
    intro l rest h
    have h1 := u32.roundtrip l.length (encAll c l ++ rest) (by show _ < _; omega)
    simp only [List.append_assoc, h1, h.1, ite_true]
    exact decN_roundtrip c l rest h.2
  canonical := by
    intro bs l rest h
    split at h
    · cases h
    · rename_i n r h1
      split at h
      · rename_i hn
        obtain ⟨_, rfl⟩ := u32.canonical _ _ _ h1
        obtain ⟨hl, hv, rfl⟩ := decN_canonical c _ _ _ _ h
        exact ⟨⟨by omega, hv⟩, by simp [hl]⟩
      · cases h

/-- A tagged union: one tag byte chooses which codec reads the rest. The
tag table must be a bijection between the tags in use and the cases. -/
def tagged {ι : Type} {P : ι → Type} (tagOf : ι → UInt8) (ofTag : UInt8 → Option ι)
    (h1 : ∀ i, ofTag (tagOf i) = some i) (h2 : ∀ t i, ofTag t = some i → tagOf i = t)
    (c : ∀ i, Codec (P i)) : Codec (Σ i, P i) where
  valid s := (c s.1).valid s.2
  enc s := tagOf s.1 :: (c s.1).enc s.2
  dec
    | [] => none
    | t :: r =>
      match ofTag t with
      | none => none
      | some i =>
        match (c i).dec r with
        | none => none
        | some (x, r') => some (⟨i, x⟩, r')
  roundtrip := by
    intro s rest h
    simp only [List.cons_append, h1, (c s.1).roundtrip s.2 rest h]
  canonical := by
    intro bs s rest h
    cases bs with
    | nil => cases h
    | cons t r =>
      simp only at h
      split at h
      · cases h
      · rename_i i hi
        split at h
        · cases h
        · rename_i x r' hx
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨v, rfl⟩ := (c i).canonical _ _ _ hx
          exact ⟨v, by simp [h2 t i hi]⟩

end Oxipam.Wire
