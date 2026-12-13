/-
  MoleAnalysis.lean
  Formal verification (pure Lean 4 v4.28.0 stdlib, zero external dependencies) of:
    1. Characteristic-2 quadratic forms, alternating polar forms, UOV oil-space
       annihilation, MAYO diagonal whipping polar cancellation, and non-degenerate
       symplectic quadratic forms over F_2^{2m} (zero radical + Witt half-dimension
       bound |W| <= 2^m for every totally isotropic subspace W).
    2. Algebraic soundness and syntactic PolyExpr AST degree upper bounds of two
       proposed VOLEitH circuit compressions for MOLE:
         (a) VOLE-IHAT b-bit Binary-Tree Anchor Selector (N <= 2^b, Bool Lagrange
             iff soundness + zero-padding canonicality + linked PolyExpr AST
             syntactic degree upper bound <= b + dP, giving <= 9 for b <= 7, dP = 2)
         (b) VOLE-ACT B-bit Carry-Lookahead Credit Adder (exact arithmetic + linked
             PolyExpr AST evaluation and syntactic degree upper bound B + 1 <= 9)
    3. Exact MOLE VOLEitH wire-byte scaling conservation plus accompanying
       degree-arithmetic and single-state Keccak crossover conservation laws.
-/

namespace MoleAnalysis

-- ============================================================================
-- Section 1: Characteristic-2 Quadratic Forms, UOV, MAYO & Symplectic Bounds
-- ============================================================================

/-- Minimal algebraic interface for a commutative ring of characteristic 2
    (covering F_2, F_16, F_256, F_{2^128}, and all binary extension fields). -/
class Char2Ring (R : Type) where
  zero : R
  one  : R
  add  : R → R → R
  mul  : R → R → R
  add_comm  : ∀ a b : R, add a b = add b a
  add_assoc : ∀ a b c : R, add (add a b) c = add a (add b c)
  zero_add  : ∀ a : R, add zero a = a
  add_self  : ∀ a : R, add a a = zero
  mul_comm  : ∀ a b : R, mul a b = mul b a
  mul_assoc : ∀ a b c : R, mul (mul a b) c = mul a (mul b c)
  one_mul   : ∀ a : R, mul one a = a
  zero_mul  : ∀ a : R, mul zero a = zero
  left_distrib : ∀ a b c : R, mul a (add b c) = add (mul a b) (mul a c)

namespace Char2Ring

variable {R : Type} [Char2Ring R]

theorem add_zero (a : R) : add a zero = a := by
  rw [add_comm, zero_add]

theorem mul_zero (a : R) : mul a zero = zero := by
  rw [mul_comm, zero_mul]

theorem right_distrib (a b c : R) : mul (add a b) c = add (mul a c) (mul b c) := by
  rw [mul_comm, left_distrib, mul_comm c a, mul_comm c b]

/-- Finite sum of `f 0 + f 1 + ... + f (n - 1)` in a `Char2Ring`. -/
def sumNat : (n : Nat) → (Nat → R) → R
  | 0, _     => zero
  | n + 1, f => add (sumNat n f) (f n)

theorem sumNat_zero (n : Nat) (f : Nat → R) (h : ∀ i, i < n → f i = zero) :
    sumNat n f = zero := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [sumNat]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h k (Nat.lt_succ_self k), zero_add]

theorem sumNat_add (n : Nat) (f g : Nat → R) :
    sumNat n (fun i => add (f i) (g i)) = add (sumNat n f) (sumNat n g) := by
  induction n with
  | zero => simp [sumNat, zero_add]
  | succ k ih =>
    simp only [sumNat, ih]
    rw [add_assoc, ← add_assoc (sumNat k g), add_comm (sumNat k g) (f k),
        add_assoc (f k), ← add_assoc]

theorem sumNat_congr (n : Nat) (f g : Nat → R) (h : ∀ i, i < n → f i = g i) :
    sumNat n f = sumNat n g := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [sumNat]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h k (Nat.lt_succ_self k)]

/-- Pointwise vector addition on `Nat → R`. -/
def vecAdd (x y : Nat → R) : Nat → R := fun i => add (x i) (y i)

/-- The zero vector `Nat → R`. -/
def vecZero : Nat → R := fun _ => zero

/-- Homogeneous upper-triangular quadratic form `P(x) = sum_{0 <= i <= j < n} c(i,j) x_i x_j`. -/
def evalQuad (n : Nat) (c : Nat → Nat → R) (x : Nat → R) : R :=
  sumNat n (fun i =>
    sumNat n (fun j =>
      if i ≤ j then mul (c i j) (mul (x i) (x j)) else zero))

/-- Polar form `B_P(x, y) = P(x + y) + P(x) + P(y)` (in char 2, subtraction is addition). -/
def polar (P : (Nat → R) → R) (x y : Nat → R) : R :=
  add (add (P (vecAdd x y)) (P x)) (P y)

/-- Fundamental Lemma (Characteristic-2 Polar Symmetry and Zero Diagonal):
    For any map `P` with `P(0) = 0`, its polar form is symmetric (`polar P x y = polar P y x`)
    and vanishes on the diagonal (`polar P x x = 0`). When `P` is quadratic (proved separately
    below via `evalQuad` expansion), `polar P` is additionally bilinear, giving the alternating
    2-form prerequisite for exterior-algebra and divided-power wedge attacks
    (Merz-Ran 2026/2181, Li-Tao 2026/2272). -/
theorem polar_self_zero (P : (Nat → R) → R) (h0 : P vecZero = zero) (x : Nat → R) :
    polar P x x = zero := by
  have hxx : vecAdd x x = vecZero := by
    funext i
    exact add_self (x i)
  unfold polar
  rw [hxx, h0, zero_add, add_self]

theorem polar_comm (P : (Nat → R) → R) (x y : Nat → R) :
    polar P x y = polar P y x := by
  have hxy : vecAdd x y = vecAdd y x := by
    funext i
    exact add_comm (x i) (y i)
  unfold polar
  rw [hxy, add_assoc, add_comm (P x) (P y), ← add_assoc]

theorem evalQuad_zero (n : Nat) (c : Nat → Nat → R) :
    evalQuad n c vecZero = zero := by
  unfold evalQuad
  apply sumNat_zero
  intro i _
  apply sumNat_zero
  intro j _
  split
  · simp [vecZero, mul_zero]
  · rfl

/-- UOV Oil-Space Annihilation Theorem:
    If the oil-oil block `P_3` vanishes (`c i j = 0` for all `i >= v, j >= v`),
    then for every vector `u` in the oil subspace `O = {x : forall i < v, x_i = 0}`,
    the public map evaluates identically to zero (`P(u) = 0`). -/
theorem uov_oil_eval_zero (v o : Nat) (c : Nat → Nat → R)
    (hP3 : ∀ i j, v ≤ i → v ≤ j → c i j = zero)
    (u : Nat → R) (hu : ∀ i, i < v → u i = zero) :
    evalQuad (v + o) c u = zero := by
  unfold evalQuad
  apply sumNat_zero
  intro i _
  apply sumNat_zero
  intro j _
  split
  · by_cases hi : i < v
    · rw [hu i hi, zero_mul, mul_zero]
    · have hi' : v ≤ i := Nat.le_of_not_lt hi
      by_cases hj : j < v
      · rw [hu j hj, mul_zero, mul_zero]
      · have hj' : v ≤ j := Nat.le_of_not_lt hj
        rw [hP3 i j hi' hj', zero_mul]
  · rfl

/-- UOV Bilinear Polar Vanishing on `O x O`:
    Every pair of oil vectors `(u, w) in O x O` is simultaneously annihilated
    by the bilinear polar form `B_P(u, w) = 0`. Thus `O` is a totally isotropic
    subspace for all `m` polar 2-forms of a UOV or MAYO public key. -/
theorem uov_oil_polar_zero (v o : Nat) (c : Nat → Nat → R)
    (hP3 : ∀ i j, v ≤ i → v ≤ j → c i j = zero)
    (u w : Nat → R)
    (hu : ∀ i, i < v → u i = zero)
    (hw : ∀ i, i < v → w i = zero) :
    polar (evalQuad (v + o) c) u w = zero := by
  have huw : ∀ i, i < v → vecAdd u w i = zero := by
    intro i hi
    simp only [vecAdd, hu i hi, hw i hi, zero_add]
  unfold polar
  rw [uov_oil_eval_zero v o c hP3 (vecAdd u w) huw,
      uov_oil_eval_zero v o c hP3 u hu,
      uov_oil_eval_zero v o c hP3 w hw,
      zero_add, zero_add]

/-- MAYO Whipping Cross-Polar Term:
    Given `k` input blocks `x_0, ..., x_{k-1}` and whipping scalars `E(a, b)`,
    the cross-block polar sum is `sum_{0 <= a < b < k} E(a, b) * B_P(x_a, x_b)`. -/
def mayoWhipCross (k : Nat) (E : Nat → Nat → R) (P : (Nat → R) → R)
    (xs : Nat → Nat → R) : R :=
  sumNat k (fun a =>
    sumNat k (fun b =>
      if a < b then mul (E a b) (polar P (xs a) (xs b)) else zero))

/-- MAYO Diagonal Whipping Polar Cancellation Theorem (Ostuzzi 2026/2247):
    For ANY vector `u` (not even in the oil space `O`!), duplicating `u` across
    the `k` whipped blocks cancels EVERY off-diagonal cross-polar term
    `E_{a,b} B_P(u, u) = 0` identically in characteristic 2. This is the exact
    geometric polar-cancellation amplification absent from plain UOV (`k = 1`). -/
theorem mayo_whipping_diagonal_cancellation (k : Nat) (E : Nat → Nat → R)
    (P : (Nat → R) → R) (h0 : P vecZero = zero) (u : Nat → R) :
    mayoWhipCross k E P (fun _ => u) = zero := by
  unfold mayoWhipCross
  apply sumNat_zero
  intro a _
  apply sumNat_zero
  intro b _
  split
  · rw [polar_self_zero P h0 u, mul_zero]
  · rfl

/-- Canonical non-degenerate hyperbolic quadratic form on `R^{2m}`:
    `Q_m(x) = sum_{i=0}^{m-1} x_{2i} * x_{2i+1}`. -/
def symplecticQuad (m : Nat) (x : Nat → R) : R :=
  sumNat m (fun i => mul (x (2 * i)) (x (2 * i + 1)))

/-- Canonical symplectic alternating bilinear form on `R^{2m}`:
    `B_m(x, y) = sum_{i=0}^{m-1} (x_{2i} * y_{2i+1} + x_{2i+1} * y_{2i})`. -/
def symplecticPolar (m : Nat) (x y : Nat → R) : R :=
  sumNat m (fun i => add (mul (x (2 * i)) (y (2 * i + 1)))
                         (mul (x (2 * i + 1)) (y (2 * i))))

theorem add_cancel_left (a b : R) : add (add a b) a = b := by
  rw [add_comm a b, add_assoc, add_self, add_zero]

/-- Exact Polar Identity for `Q_m(x) = sum x_{2i} x_{2i+1}` over ANY `Char2Ring`:
    Unlike the degenerate diagonal map `x_k^2` (whose characteristic-2 polar form
    vanishes identically), `Q_m` has the full-rank alternating polar form `B_m`. -/
theorem symplecticQuad_polar_eq (m : Nat) (x y : Nat → R) :
    polar (symplecticQuad m) x y = symplecticPolar m x y := by
  unfold polar symplecticQuad symplecticPolar
  rw [← sumNat_add, ← sumNat_add]
  apply sumNat_congr
  intro i _
  simp only [vecAdd]
  rw [right_distrib, left_distrib, left_distrib]
  -- ((a + b) + (c + d)) + a + d = b + c
  rw [add_assoc (add (mul (x (2 * i)) (x (2 * i + 1))) (mul (x (2 * i)) (y (2 * i + 1)))),
      add_comm (add (mul (y (2 * i)) (x (2 * i + 1))) (mul (y (2 * i)) (y (2 * i + 1)))),
      ← add_assoc (add (mul (x (2 * i)) (x (2 * i + 1))) (mul (x (2 * i)) (y (2 * i + 1)))),
      add_cancel_left,
      add_assoc (mul (x (2 * i)) (y (2 * i + 1))),
      add_assoc (mul (y (2 * i)) (x (2 * i + 1))),
      add_self, add_zero, mul_comm (y (2 * i)) (x (2 * i + 1))]

end Char2Ring

/-- Instantiate `Char2Ring Bool` for the binary field `F_2`. -/
instance : Char2Ring Bool where
  zero := false
  one  := true
  add  := xor
  mul  := and
  add_comm  := by intro a b; cases a <;> cases b <;> rfl
  add_assoc := by intro a b c; cases a <;> cases b <;> cases c <;> rfl
  zero_add  := by intro a; cases a <;> rfl
  add_self  := by intro a; cases a <;> rfl
  mul_comm  := by intro a b; cases a <;> cases b <;> rfl
  mul_assoc := by intro a b c; cases a <;> cases b <;> cases c <;> rfl
  one_mul   := by intro a; cases a <;> rfl
  zero_mul  := by intro a; cases a <;> rfl
  left_distrib := by intro a b c; cases a <;> cases b <;> cases c <;> rfl

theorem sumNat_bool_single (m i : Nat) (hi : i < m) (f : Nat → Bool)
    (hother : ∀ r, r < m → r ≠ i → f r = false) :
    Char2Ring.sumNat m f = f i := by
  induction m with
  | zero => omega
  | succ k ih =>
    simp only [Char2Ring.sumNat]
    by_cases hik : i < k
    · have hfk : f k = false := hother k (Nat.lt_succ_self k) (by omega)
      have hrec := ih hik (fun r hr hne => hother r (Nat.lt_succ_of_lt hr) hne)
      rw [hrec, hfk]
      exact Char2Ring.add_zero (f i)
    · have heq : i = k := by omega
      subst heq
      have hz : Char2Ring.sumNat i f = false :=
        Char2Ring.sumNat_zero i f (fun r hr => hother r (Nat.lt_succ_of_lt hr) (by omega))
      rw [hz]
      exact Char2Ring.zero_add (f i)

/-- Non-Degeneracy of the Canonical Symplectic Polar Form on `F_2^{2m}`:
    For every nonzero vector `x in F_2^{2m}`, there exists a paired basis vector
    `y` with `B_{Q_m}(x, y) = 1`. Consequently the polar radical (kernel) is `{0}`. -/
theorem symplecticPolar_nondegenerate (m : Nat) (x : Nat → Bool)
    (hnz : ∃ k, k < 2 * m ∧ x k = true) :
    ∃ y : Nat → Bool, Char2Ring.symplecticPolar m x y = true := by
  rcases hnz with ⟨k, hk, hxk⟩
  let i := k / 2
  have hi : i < m := by omega
  by_cases heven : k % 2 = 0
  · have hk_eq : k = 2 * i := by omega
    refine ⟨fun j => decide (j = 2 * i + 1), ?_⟩
    unfold Char2Ring.symplecticPolar
    rw [sumNat_bool_single m i hi]
    · have h2 : 2 * i ≠ 2 * i + 1 := by omega
      show xor (x (2 * i) && decide (2 * i + 1 = 2 * i + 1))
               (x (2 * i + 1) && decide (2 * i = 2 * i + 1)) = true
      rw [decide_eq_true rfl, decide_eq_false h2, ← hk_eq, hxk]
      simp
    · intro r _ hne
      have hne1 : 2 * r + 1 ≠ 2 * i + 1 := by omega
      have hne2 : 2 * r ≠ 2 * i + 1 := by omega
      show xor (x (2 * r) && decide (2 * r + 1 = 2 * i + 1))
               (x (2 * r + 1) && decide (2 * r = 2 * i + 1)) = false
      rw [decide_eq_false hne1, decide_eq_false hne2]
      simp
  · have hk_eq : k = 2 * i + 1 := by omega
    refine ⟨fun j => decide (j = 2 * i), ?_⟩
    unfold Char2Ring.symplecticPolar
    rw [sumNat_bool_single m i hi]
    · have h1 : 2 * i + 1 ≠ 2 * i := by omega
      show xor (x (2 * i) && decide (2 * i + 1 = 2 * i))
               (x (2 * i + 1) && decide (2 * i = 2 * i)) = true
      rw [decide_eq_false h1, decide_eq_true rfl, ← hk_eq, hxk]
      simp
    · intro r _ hne
      have hne1 : 2 * r + 1 ≠ 2 * i := by omega
      have hne2 : 2 * r ≠ 2 * i := by omega
      show xor (x (2 * r) && decide (2 * r + 1 = 2 * i))
               (x (2 * r + 1) && decide (2 * r = 2 * i)) = false
      rw [decide_eq_false hne1, decide_eq_false hne2]
      simp

/-- Trivial Radical Corollary: `B_{Q_m}(x, y) = 0` for all `y` forces `x = 0` on `[0, 2m)`. -/
theorem symplectic_radical_trivial (m : Nat) (x : Nat → Bool)
    (hrad : ∀ y : Nat → Bool, Char2Ring.symplecticPolar m x y = false) :
    ∀ k, k < 2 * m → x k = false := by
  intro k hk
  cases hxk : x k with
  | false => rfl
  | true =>
    rcases symplecticPolar_nondegenerate m x ⟨k, hk, hxk⟩ with ⟨y, hy⟩
    rw [hrad y] at hy
    contradiction

-- ============================================================================
-- Witt / Symplectic Half-Dimension Bound over F_2^{2m}: |W| <= 2^m
-- ============================================================================

/-- Standard `F_2` inner product on the low `n` bits of natural numbers `u, v`. -/
def dotF2 : (n : Nat) → Nat → Nat → Bool
  | 0, _, _     => false
  | n + 1, u, v => xor (dotF2 n u v) (u.testBit n && v.testBit n)

/-- Symplectic bit-pair swap on `2m` bits: swaps bit `2i` with bit `2i + 1` for `i < m`. -/
def sympSwap : Nat → Nat → Nat
  | 0, _     => 0
  | m + 1, v =>
    sympSwap m v
      + (if v.testBit (2 * m) then 2 ^ (2 * m + 1) else 0)
      + (if v.testBit (2 * m + 1) then 2 ^ (2 * m) else 0)

/-- Finite integer sum `f 0 + ... + f (N - 1)`. -/
def sumInt : (N : Nat) → (Nat → Int) → Int
  | 0, _     => 0
  | N + 1, f => sumInt N f + f N

/-- Character sign `(-1)^b` for `b : Bool`. -/
def signOfBool (b : Bool) : Int := if b then -1 else 1

theorem sumInt_congr (N : Nat) (f g : Nat → Int) (h : ∀ i, i < N → f i = g i) :
    sumInt N f = sumInt N g := by
  induction N with
  | zero => rfl
  | succ k ih =>
    simp only [sumInt]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h k (Nat.lt_succ_self k)]

theorem sumInt_split (a b : Nat) (f : Nat → Int) :
    sumInt (a + b) f = sumInt a f + sumInt b (fun i => f (a + i)) := by
  induction b with
  | zero => simp [sumInt]
  | succ k ih =>
    rw [← Nat.add_assoc, sumInt, ih, sumInt]
    omega

theorem sumInt_add (N : Nat) (f g : Nat → Int) :
    sumInt N (fun i => f i + g i) = sumInt N f + sumInt N g := by
  induction N with
  | zero => rfl
  | succ k ih =>
    simp only [sumInt, ih]
    omega

theorem sumInt_neg (N : Nat) (f : Nat → Int) :
    sumInt N (fun i => - f i) = - sumInt N f := by
  induction N with
  | zero => rfl
  | succ k ih =>
    simp only [sumInt, ih]
    omega

theorem sumInt_mul_const (N : Nat) (c : Int) (f : Nat → Int) :
    sumInt N (fun i => f i * c) = sumInt N f * c := by
  induction N with
  | zero => simp [sumInt]
  | succ k ih =>
    simp only [sumInt, ih, Int.add_mul]

theorem sumInt_const (N : Nat) (c : Int) :
    sumInt N (fun _ => c) = (N : Int) * c := by
  induction N with
  | zero => simp [sumInt]
  | succ k ih =>
    simp only [sumInt, ih, Int.natCast_succ, Int.add_mul, Int.one_mul]

theorem sumInt_le (N : Nat) (f g : Nat → Int) (h : ∀ i, i < N → f i ≤ g i) :
    sumInt N f ≤ sumInt N g := by
  induction N with
  | zero => exact Int.le_refl 0
  | succ k ih =>
    simp only [sumInt]
    have h1 := ih (fun i hi => h i (Nat.lt_succ_of_lt hi))
    have h2 := h k (Nat.lt_succ_self k)
    omega

theorem sumInt_swap (M N : Nat) (f : Nat → Nat → Int) :
    sumInt M (fun i => sumInt N (fun j => f i j))
    = sumInt N (fun j => sumInt M (fun i => f i j)) := by
  induction M with
  | zero =>
    simp only [sumInt]
    symm
    have hz : sumInt N (fun _ => (0 : Int)) = (N : Int) * 0 := sumInt_const N 0
    simpa using hz
  | succ k ih =>
    simp only [sumInt, ih]
    rw [← sumInt_add]

theorem testBit_add_pow_hi (x n k : Nat) (hk : k < n) :
    (x + 2 ^ n).testBit k = x.testBit k := by
  rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
  have hpow : 2 ^ n = 2 ^ (n - k) * 2 ^ k := by
    rw [← Nat.pow_add, Nat.sub_add_cancel (Nat.le_of_lt hk)]
  have hdiv : (x + 2 ^ n) / 2 ^ k = x / 2 ^ k + 2 ^ (n - k) := by
    rw [hpow, Nat.add_mul_div_right _ _ (Nat.two_pow_pos k)]
  have heven : 2 ^ (n - k) % 2 = 0 := by
    cases hnk : n - k with
    | zero => omega
    | succ d => rw [Nat.pow_succ]; omega
  rw [hdiv]
  have hmod : (x / 2 ^ k + 2 ^ (n - k)) % 2 = (x / 2 ^ k) % 2 := by omega
  rw [hmod]

theorem testBit_add_pow_eq (x n : Nat) (hx : x < 2 ^ n) :
    (x + 2 ^ n).testBit n = true := by
  rw [Nat.testBit_eq_decide_div_mod_eq]
  have hdiv : (x + 2 ^ n) / 2 ^ n = 1 := by
    have h1 : x + 2 ^ n = x + 1 * 2 ^ n := by simp
    rw [h1, Nat.add_mul_div_right _ _ (Nat.two_pow_pos n), Nat.div_eq_of_lt hx]
  rw [hdiv]
  rfl

theorem xor_add_two_pow_lo (x c n : Nat) (hx : x < 2 ^ n) (hc : c < 2 ^ n) :
    (x + 2 ^ n) ^^^ c = (x ^^^ c) + 2 ^ n := by
  apply Nat.eq_of_testBit_eq
  intro j
  have hxc : x ^^^ c < 2 ^ n := Nat.xor_lt_two_pow hx hc
  by_cases hjn : j < n
  · rw [Nat.testBit_xor, testBit_add_pow_hi x n j hjn,
        testBit_add_pow_hi (x ^^^ c) n j hjn, Nat.testBit_xor]
  · by_cases heq : j = n
    · subst heq
      rw [Nat.testBit_xor, testBit_add_pow_eq x j hx, testBit_add_pow_eq (x ^^^ c) j hxc,
          Nat.testBit_lt_two_pow hc]
      rfl
    · have hgt : n < j := by omega
      have hx2 : x + 2 ^ n < 2 ^ j := by
        have hp : 2 ^ (n + 1) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        rw [Nat.pow_succ] at hp
        omega
      have hc2 : c < 2 ^ j := by
        have hp : 2 ^ n ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        omega
      have hxc2 : (x ^^^ c) + 2 ^ n < 2 ^ j := by
        have hp : 2 ^ (n + 1) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        rw [Nat.pow_succ] at hp
        omega
      rw [Nat.testBit_xor, Nat.testBit_lt_two_pow hx2, Nat.testBit_lt_two_pow hc2,
          Nat.testBit_lt_two_pow hxc2]
      rfl

theorem xor_add_two_pow_hi (x c' n : Nat) (hx : x < 2 ^ n) (hc' : c' < 2 ^ n) :
    x ^^^ (c' + 2 ^ n) = (x ^^^ c') + 2 ^ n := by
  rw [Nat.xor_comm, xor_add_two_pow_lo c' x n hc' hx, Nat.xor_comm]

theorem xor_both_add_two_pow (x c' n : Nat) (hx : x < 2 ^ n) (hc' : c' < 2 ^ n) :
    (x + 2 ^ n) ^^^ (c' + 2 ^ n) = x ^^^ c' := by
  apply Nat.eq_of_testBit_eq
  intro j
  have hxc : x ^^^ c' < 2 ^ n := Nat.xor_lt_two_pow hx hc'
  by_cases hjn : j < n
  · rw [Nat.testBit_xor, testBit_add_pow_hi x n j hjn,
        testBit_add_pow_hi c' n j hjn, Nat.testBit_xor]
  · by_cases heq : j = n
    · subst heq
      rw [Nat.testBit_xor, testBit_add_pow_eq x j hx, testBit_add_pow_eq c' j hc',
          Nat.testBit_lt_two_pow hxc]
      rfl
    · have hgt : n < j := by omega
      have hx2 : x + 2 ^ n < 2 ^ j := by
        have hp : 2 ^ (n + 1) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        rw [Nat.pow_succ] at hp
        omega
      have hc2 : c' + 2 ^ n < 2 ^ j := by
        have hp : 2 ^ (n + 1) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        rw [Nat.pow_succ] at hp
        omega
      have hxc2 : x ^^^ c' < 2 ^ j := by
        have hp : 2 ^ n ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
        omega
      rw [Nat.testBit_xor, Nat.testBit_lt_two_pow hx2, Nat.testBit_lt_two_pow hc2,
          Nat.testBit_lt_two_pow hxc2]
      rfl

/-- XOR-translation invariance of sums over `[0, 2^n)`. -/
theorem sumInt_xor_shift (n c : Nat) (hc : c < 2 ^ n) (f : Nat → Int) :
    sumInt (2 ^ n) (fun x => f (x ^^^ c)) = sumInt (2 ^ n) f := by
  induction n generalizing c f with
  | zero =>
    have hc0 : c = 0 := by omega
    subst hc0
    simp [sumInt]
  | succ k ih =>
    have hsplit : 2 ^ (k + 1) = 2 ^ k + 2 ^ k := by rw [Nat.pow_succ]; omega
    rw [hsplit, sumInt_split, sumInt_split]
    by_cases hck : c < 2 ^ k
    · have h1 := ih c hck f
      have h2 := ih c hck (fun x => f (x + 2 ^ k))
      have hcongr : sumInt (2 ^ k) (fun x => f ((2 ^ k + x) ^^^ c))
          = sumInt (2 ^ k) (fun x => f ((x ^^^ c) + 2 ^ k)) := by
        apply sumInt_congr
        intro x hx
        rw [Nat.add_comm (2 ^ k) x, xor_add_two_pow_lo x c k hx hck]
      rw [h1, hcongr, h2]
      have hswap : sumInt (2 ^ k) (fun x => f (x + 2 ^ k))
          = sumInt (2 ^ k) (fun x => f (2 ^ k + x)) := by
        apply sumInt_congr; intro x _; rw [Nat.add_comm]
      rw [hswap]
    · let c' := c - 2 ^ k
      have hc' : c' < 2 ^ k := by omega
      have hceq : c = c' + 2 ^ k := by omega
      have hcongr1 : sumInt (2 ^ k) (fun x => f (x ^^^ c))
          = sumInt (2 ^ k) (fun x => f ((x ^^^ c') + 2 ^ k)) := by
        apply sumInt_congr
        intro x hx
        rw [hceq, xor_add_two_pow_hi x c' k hx hc']
      have hcongr2 : sumInt (2 ^ k) (fun x => f ((2 ^ k + x) ^^^ c))
          = sumInt (2 ^ k) (fun x => f (x ^^^ c')) := by
        apply sumInt_congr
        intro x hx
        rw [hceq, Nat.add_comm (2 ^ k) x, xor_both_add_two_pow x c' k hx hc']
      rw [hcongr1, hcongr2, ih c' hc' (fun x => f (x + 2 ^ k)), ih c' hc' f, Int.add_comm]
      have hswap : sumInt (2 ^ k) (fun x => f (x + 2 ^ k))
          = sumInt (2 ^ k) (fun x => f (2 ^ k + x)) := by
        apply sumInt_congr; intro x _; rw [Nat.add_comm]
      rw [hswap]

theorem dotF2_xor_left (n u v w : Nat) :
    dotF2 n (u ^^^ v) w = xor (dotF2 n u w) (dotF2 n v w) := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [dotF2, ih, Nat.testBit_xor]
    cases dotF2 k u w <;> cases dotF2 k v w <;>
    cases u.testBit k <;> cases v.testBit k <;> cases w.testBit k <;> rfl

theorem dotF2_xor_right (n u v w : Nat) :
    dotF2 n u (v ^^^ w) = xor (dotF2 n u v) (dotF2 n u w) := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [dotF2, ih, Nat.testBit_xor]
    cases dotF2 k u v <;> cases dotF2 k u w <;>
    cases u.testBit k <;> cases v.testBit k <;> cases w.testBit k <;> rfl

theorem dotF2_zero_right (n u : Nat) : dotF2 n u 0 = false := by
  induction n with
  | zero => rfl
  | succ k ih => simp [dotF2, ih]

theorem dotF2_two_pow (n k u : Nat) (hk : k < n) :
    dotF2 n (2 ^ k) u = u.testBit k := by
  induction n with
  | zero => omega
  | succ m ih =>
    simp only [dotF2]
    by_cases hkm : k < m
    · rw [ih hkm, Nat.testBit_two_pow]
      have hne : k ≠ m := by omega
      rw [decide_eq_false hne]
      simp
    · have heq : k = m := by omega
      subst heq
      have hlow : dotF2 k (2 ^ k) u = false := by
        clear ih hk hkm
        have haux : ∀ t, t ≤ k → dotF2 t (2 ^ k) u = false := by
          intro t ht
          induction t with
          | zero => rfl
          | succ s ihs =>
            simp only [dotF2, ihs (by omega), Nat.testBit_two_pow]
            have hne : k ≠ s := by omega
            rw [decide_eq_false hne]
            rfl
        exact haux k (Nat.le_refl k)
      rw [hlow, Nat.testBit_two_pow, decide_eq_true rfl]
      simp

theorem sympSwap_lt (m v : Nat) : sympSwap m v < 2 ^ (2 * m) := by
  induction m with
  | zero => simp [sympSwap]
  | succ k ih =>
    simp only [sympSwap]
    have h1 : 2 ^ (2 * (k + 1)) = 4 * 2 ^ (2 * k) := by
      have : 2 * (k + 1) = 2 * k + 2 := by omega
      rw [this, Nat.pow_add]
      omega
    have h2 : 2 ^ (2 * k + 1) = 2 * 2 ^ (2 * k) := by rw [Nat.pow_succ]; omega
    cases v.testBit (2 * k) <;> cases v.testBit (2 * k + 1) <;> simp <;> omega

theorem sympSwap_testBit (m v j : Nat) (hj : j < 2 * m) :
    (sympSwap m v).testBit j =
      if j % 2 = 0 then v.testBit (j + 1) else v.testBit (j - 1) := by
  induction m with
  | zero => omega
  | succ k ih =>
    simp only [sympSwap]
    have hlow : sympSwap k v < 2 ^ (2 * k) := sympSwap_lt k v
    -- Rewrite `low + b0 + b1` cleanly using bit bounds
    let low := sympSwap k v
    let a := if v.testBit (2 * k + 1) then 2 ^ (2 * k) else 0
    let b := if v.testBit (2 * k) then 2 ^ (2 * k + 1) else 0
    have hrearr : low + b + a = (low + a) + b := by omega
    rw [hrearr]
    have hlow_a : low + a < 2 ^ (2 * k + 1) := by
      have hp : 2 ^ (2 * k + 1) = 2 * 2 ^ (2 * k) := by rw [Nat.pow_succ]; omega
      dsimp only [a]
      cases v.testBit (2 * k + 1) <;> simp <;> omega
    by_cases hjk : j < 2 * k
    · have hjk1 : j < 2 * k + 1 := by omega
      have hb_step : ((low + a) + b).testBit j = (low + a).testBit j := by
        cases hvb : v.testBit (2 * k) with
        | false => simp [b, hvb]
        | true =>
          simp only [b, hvb, ↓reduceIte]
          exact testBit_add_pow_hi (low + a) (2 * k + 1) j hjk1
      have ha_step : (low + a).testBit j = low.testBit j := by
        cases hva : v.testBit (2 * k + 1) with
        | false => simp [a, hva]
        | true =>
          simp only [a, hva, ↓reduceIte]
          exact testBit_add_pow_hi low (2 * k) j hjk
      rw [hb_step, ha_step]
      exact ih hjk
    · by_cases hj0 : j = 2 * k
      · subst hj0
        have hmod : (2 * k) % 2 = 0 := by omega
        simp only [hmod, ↓reduceIte]
        have hb_step : ((low + a) + b).testBit (2 * k) = (low + a).testBit (2 * k) := by
          cases hvb : v.testBit (2 * k) with
          | false => simp [b, hvb]
          | true =>
            simp only [b, hvb, ↓reduceIte]
            exact testBit_add_pow_hi (low + a) (2 * k + 1) (2 * k) (by omega)
        rw [hb_step]
        cases hva : v.testBit (2 * k + 1) with
        | false =>
          simp only [a, hva]
          simpa using Nat.testBit_lt_two_pow hlow
        | true =>
          simp only [a, hva, ↓reduceIte]
          exact testBit_add_pow_eq low (2 * k) hlow
      · have hj1 : j = 2 * k + 1 := by omega
        subst hj1
        have hmod : (2 * k + 1) % 2 ≠ 0 := by omega
        have hsub : 2 * k + 1 - 1 = 2 * k := by omega
        simp only [hmod, ↓reduceIte, hsub]
        cases hvb : v.testBit (2 * k) with
        | false =>
          simp only [b, hvb]
          simpa using Nat.testBit_lt_two_pow hlow_a
        | true =>
          simp only [b, hvb, ↓reduceIte]
          exact testBit_add_pow_eq (low + a) (2 * k + 1) hlow_a

theorem sympSwap_invol (m v : Nat) (hv : v < 2 ^ (2 * m)) :
    sympSwap m (sympSwap m v) = v := by
  apply Nat.eq_of_testBit_eq
  intro j
  by_cases hj : j < 2 * m
  · rw [sympSwap_testBit m (sympSwap m v) j hj]
    by_cases he : j % 2 = 0
    · simp only [he, ↓reduceIte]
      have hj1 : j + 1 < 2 * m := by omega
      have hne : (j + 1) % 2 ≠ 0 := by omega
      rw [sympSwap_testBit m v (j + 1) hj1]
      simp [hne]
    · simp only [he, ↓reduceIte]
      have hj1 : j - 1 < 2 * m := by omega
      have he1 : (j - 1) % 2 = 0 := by omega
      have hadd : j - 1 + 1 = j := by omega
      rw [sympSwap_testBit m v (j - 1) hj1]
      simp [he1, hadd]
  · have hlt1 : sympSwap m (sympSwap m v) < 2 ^ j := by
      have hp : 2 ^ (2 * m) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
      have hs := sympSwap_lt m (sympSwap m v)
      omega
    have hlt2 : v < 2 ^ j := by
      have hp : 2 ^ (2 * m) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
      omega
    rw [Nat.testBit_lt_two_pow hlt1, Nat.testBit_lt_two_pow hlt2]

theorem sympSwap_add_hi_bits (m x b0 b1 : Nat)
    (hx : x < 2 ^ (2 * m)) (hb0 : b0 ≤ 1) (hb1 : b1 ≤ 1) :
    sympSwap (m + 1) (x + b0 * 2 ^ (2 * m) + b1 * 2 ^ (2 * m + 1))
    = sympSwap m x + b1 * 2 ^ (2 * m) + b0 * 2 ^ (2 * m + 1) := by
  let v := x + b0 * 2 ^ (2 * m) + b1 * 2 ^ (2 * m + 1)
  have h1 : sympSwap m v = sympSwap m x := by
    have hlow : ∀ k, k ≤ m → sympSwap k v = sympSwap k x := by
      intro k hk
      induction k with
      | zero => rfl
      | succ t iht =>
        simp only [sympSwap, iht (by omega)]
        have ht0 : 2 * t < 2 * m := by omega
        have ht1 : 2 * t + 1 < 2 * m := by omega
        have hlt_xa : x + b0 * 2 ^ (2 * m) < 2 ^ (2 * m + 1) := by
          have hp : 2 ^ (2 * m + 1) = 2 * 2 ^ (2 * m) := by rw [Nat.pow_succ]; omega
          have hb0c : b0 = 0 ∨ b0 = 1 := by omega
          rcases hb0c with rfl | rfl <;> simp <;> omega
        have htb : ∀ j, j < 2 * m → v.testBit j = x.testBit j := by
          intro j hj
          have hb1s : v.testBit j = (x + b0 * 2 ^ (2 * m)).testBit j := by
            have hb1c : b1 = 0 ∨ b1 = 1 := by omega
            rcases hb1c with rfl | rfl
            · simp [v]
            · simpa [v] using testBit_add_pow_hi (x + b0 * 2 ^ (2 * m)) (2 * m + 1) j (by omega)
          have hb0s : (x + b0 * 2 ^ (2 * m)).testBit j = x.testBit j := by
            have hb0c : b0 = 0 ∨ b0 = 1 := by omega
            rcases hb0c with rfl | rfl
            · simp
            · simpa using testBit_add_pow_hi x (2 * m) j hj
          rw [hb1s, hb0s]
        rw [htb (2 * t) ht0, htb (2 * t + 1) ht1]
    exact hlow m (Nat.le_refl m)
  have hlt_xa : x + b0 * 2 ^ (2 * m) < 2 ^ (2 * m + 1) := by
    have hp : 2 ^ (2 * m + 1) = 2 * 2 ^ (2 * m) := by rw [Nat.pow_succ]; omega
    have hb0c : b0 = 0 ∨ b0 = 1 := by omega
    rcases hb0c with rfl | rfl <;> simp <;> omega
  have hv0 : v.testBit (2 * m) = (b0 == 1) := by
    have hb1s : v.testBit (2 * m) = (x + b0 * 2 ^ (2 * m)).testBit (2 * m) := by
      have hb1c : b1 = 0 ∨ b1 = 1 := by omega
      rcases hb1c with rfl | rfl
      · simp [v]
      · simpa [v] using testBit_add_pow_hi (x + b0 * 2 ^ (2 * m)) (2 * m + 1) (2 * m) (by omega)
    rw [hb1s]
    have hb0c : b0 = 0 ∨ b0 = 1 := by omega
    rcases hb0c with rfl | rfl
    · simpa using Nat.testBit_lt_two_pow hx
    · simpa using testBit_add_pow_eq x (2 * m) hx
  have hv1 : v.testBit (2 * m + 1) = (b1 == 1) := by
    have hb1c : b1 = 0 ∨ b1 = 1 := by omega
    rcases hb1c with rfl | rfl
    · simpa [v] using Nat.testBit_lt_two_pow hlt_xa
    · simpa [v] using testBit_add_pow_eq (x + b0 * 2 ^ (2 * m)) (2 * m + 1) hlt_xa
  show sympSwap (m + 1) v = sympSwap m x + b1 * 2 ^ (2 * m) + b0 * 2 ^ (2 * m + 1)
  simp only [sympSwap, h1, hv0, hv1]
  have hb0c : b0 = 0 ∨ b0 = 1 := by omega
  have hb1c : b1 = 0 ∨ b1 = 1 := by omega
  rcases hb0c with rfl | rfl <;> rcases hb1c with rfl | rfl <;> simp <;> omega

/-- `sympSwap m` preserves sums over `[0, 2^(2m))`. -/
theorem sumInt_sympSwap (m : Nat) (f : Nat → Int) :
    sumInt (2 ^ (2 * m)) (fun x => f (sympSwap m x)) = sumInt (2 ^ (2 * m)) f := by
  induction m generalizing f with
  | zero => simp [sympSwap, sumInt]
  | succ k ih =>
    let B := 2 ^ (2 * k)
    have h4 : 2 ^ (2 * (k + 1)) = ((B + B) + B) + B := by
      have : 2 * (k + 1) = 2 * k + 2 := by omega
      rw [this, Nat.pow_add]
      dsimp [B]; omega
    have h2 : 2 ^ (2 * k + 1) = 2 * B := by rw [Nat.pow_succ]; dsimp [B]; omega
    rw [h4, sumInt_split, sumInt_split, sumInt_split,
            sumInt_split, sumInt_split, sumInt_split]
    have c00 : sumInt B (fun x => f (sympSwap (k + 1) x))
        = sumInt B (fun x => f (sympSwap k x)) := by
      apply sumInt_congr; intro x hx
      have hs := sympSwap_add_hi_bits k x 0 0 hx (by omega) (by omega)
      simpa using congrArg f hs
    have c10 : sumInt B (fun x => f (sympSwap (k + 1) (B + x)))
        = sumInt B (fun x => f (sympSwap k x + 2 * B)) := by
      apply sumInt_congr; intro x hx
      have hs := sympSwap_add_hi_bits k x 1 0 hx (by omega) (by omega)
      rw [Nat.add_comm B x]
      simpa [B, h2] using congrArg f hs
    have c01 : sumInt B (fun x => f (sympSwap (k + 1) (B + B + x)))
        = sumInt B (fun x => f (sympSwap k x + B)) := by
      apply sumInt_congr; intro x hx
      have hs := sympSwap_add_hi_bits k x 0 1 hx (by omega) (by omega)
      have harg : B + B + x = x + 0 * 2 ^ (2 * k) + 1 * 2 ^ (2 * k + 1) := by dsimp [B]; rw [h2]; omega
      rw [harg]
      simpa [B, h2] using congrArg f hs
    have c11 : sumInt B (fun x => f (sympSwap (k + 1) (B + B + B + x)))
        = sumInt B (fun x => f (sympSwap k x + 3 * B)) := by
      apply sumInt_congr; intro x hx
      have hs := sympSwap_add_hi_bits k x 1 1 hx (by omega) (by omega)
      have harg : B + B + B + x = x + 1 * 2 ^ (2 * k) + 1 * 2 ^ (2 * k + 1) := by dsimp [B]; rw [h2]; omega
      have hout : sympSwap k x + 1 * 2 ^ (2 * k) + 1 * 2 ^ (2 * k + 1) = sympSwap k x + 3 * B := by
        dsimp [B]; rw [h2]; omega
      rw [harg, hs, hout]
    rw [c00, c10, c01, c11,
        ih f,
        ih (fun x => f (x + 2 * B)),
        ih (fun x => f (x + B)),
        ih (fun x => f (x + 3 * B))]
    have r1 : sumInt B (fun x => f (x + B)) = sumInt B (fun x => f (B + x)) := by
      apply sumInt_congr; intro x _; rw [Nat.add_comm]
    have r2 : sumInt B (fun x => f (x + 2 * B)) = sumInt B (fun x => f (B + B + x)) := by
      apply sumInt_congr; intro x _; congr 1; omega
    have r3 : sumInt B (fun x => f (x + 3 * B)) = sumInt B (fun x => f (B + B + B + x)) := by
      apply sumInt_congr; intro x _; congr 1; omega
    rw [r1, r2, r3]
    dsimp only [B]
    omega

/-- `dotF2 (2*m) (sympSwap m u) v = symplecticPolar m u.testBit v.testBit`. -/
theorem dotF2_sympSwap_eq_symplecticPolar (m u v : Nat) :
    dotF2 (2 * m) (sympSwap m u) v
    = Char2Ring.symplecticPolar m u.testBit v.testBit := by
  have hgen : ∀ k, k ≤ m →
      dotF2 (2 * k) (sympSwap m u) v = Char2Ring.symplecticPolar k u.testBit v.testBit := by
    intro k hk
    induction k with
    | zero => rfl
    | succ t iht =>
      have hstep : 2 * (t + 1) = (2 * t + 1) + 1 := by omega
      rw [hstep, dotF2, dotF2, iht (by omega)]
      simp only [Char2Ring.symplecticPolar, Char2Ring.sumNat]
      have ht0 : 2 * t < 2 * m := by omega
      have ht1 : 2 * t + 1 < 2 * m := by omega
      rw [sympSwap_testBit m u (2 * t) ht0, sympSwap_testBit m u (2 * t + 1) ht1]
      have he0 : (2 * t) % 2 = 0 := by omega
      have he1 : (2 * t + 1) % 2 ≠ 0 := by omega
      have hs1 : 2 * t + 1 - 1 = 2 * t := by omega
      simp only [he0, he1, hs1, ↓reduceIte]
      show xor (xor (Char2Ring.symplecticPolar t u.testBit v.testBit)
                    (u.testBit (2 * t + 1) && v.testBit (2 * t)))
               (u.testBit (2 * t) && v.testBit (2 * t + 1))
         = xor (Char2Ring.symplecticPolar t u.testBit v.testBit)
               (xor (u.testBit (2 * t) && v.testBit (2 * t + 1))
                    (u.testBit (2 * t + 1) && v.testBit (2 * t)))
      cases Char2Ring.symplecticPolar t u.testBit v.testBit <;>
      cases u.testBit (2 * t) <;> cases v.testBit (2 * t + 1) <;>
      cases u.testBit (2 * t + 1) <;> cases v.testBit (2 * t) <;> rfl
  exact hgen m (Nat.le_refl m)

theorem exists_bit_true_of_pos (n u : Nat) (hpos : 0 < u) (hlt : u < 2 ^ n) :
    ∃ k, k < n ∧ u.testBit k = true := by
  induction n generalizing u with
  | zero => omega
  | succ m ih =>
    by_cases hm : u < 2 ^ m
    · rcases ih u hpos hm with ⟨k, hk, htk⟩
      exact ⟨k, Nat.lt_succ_of_lt hk, htk⟩
    · refine ⟨m, Nat.lt_succ_self m, ?_⟩
      have hu' : u - 2 ^ m < 2 ^ m := by rw [Nat.pow_succ] at hlt; omega
      have heq : u = (u - 2 ^ m) + 2 ^ m := by omega
      rw [heq]
      exact testBit_add_pow_eq (u - 2 ^ m) m hu'

theorem signOfBool_xor_true (b : Bool) :
    signOfBool (xor b true) = - signOfBool b := by
  cases b <;> rfl

/-- Witt / Symplectic Half-Dimension Bound on `F_2^{2m}`:
    For ANY dimension `2m` and ANY linear subspace `W subset F_2^{2m}` that is
    totally isotropic for the non-degenerate alternating polar form `B_{Q_m}`,
    the cardinality of `W` satisfies `|W| <= 2^m` (maximal isotropic dimension `<= m`).
    This establishes the exact geometric obstruction on non-degenerate alternating
    quadratic forms in characteristic 2 via character orthogonality. -/
theorem symplectic_isotropic_card_le (m : Nat) (W : Nat → Bool)
    (h0 : W 0 = true)
    (hadd : ∀ u v, u < 2 ^ (2 * m) → v < 2 ^ (2 * m) →
      W u = true → W v = true → W (u ^^^ v) = true)
    (hiso : ∀ u v, u < 2 ^ (2 * m) → v < 2 ^ (2 * m) →
      W u = true → W v = true →
      Char2Ring.symplecticPolar m u.testBit v.testBit = false) :
    sumInt (2 ^ (2 * m)) (fun u => if W u then 1 else 0) ≤ (2 ^ m : Int) := by
  let N := 2 ^ (2 * m)
  let cardW : Int := sumInt N (fun u => if W u then 1 else 0)
  let I : Nat → Int := fun x =>
    sumInt N (fun u => if W u then signOfBool (dotF2 (2 * m) x u) else 0)
  -- Step 1: Double-sum evaluation gives `sum_{x < N} I(x) = N = 2^(2m)`.
  have hS : sumInt N I = (N : Int) := by
    dsimp only [I]
    rw [sumInt_swap]
    have hinner : ∀ u, u < N →
        sumInt N (fun x => if W u then signOfBool (dotF2 (2 * m) x u) else 0)
        = if u = 0 then (N : Int) else 0 := by
      intro u hu
      by_cases hu0 : u = 0
      · subst hu0
        simp only [h0, ↓reduceIte]
        have hc : sumInt N (fun x => signOfBool (dotF2 (2 * m) x 0)) = sumInt N (fun _ => 1) := by
          apply sumInt_congr; intro x _; rw [dotF2_zero_right]; rfl
        rw [hc, sumInt_const]
        omega
      · simp only [hu0, ↓reduceIte]
        cases hwu : W u with
        | false =>
          have hz := sumInt_const N 0
          simpa using hz
        | true =>
          simp only [↓reduceIte]
          have hpos : 0 < u := Nat.pos_of_ne_zero hu0
          rcases exists_bit_true_of_pos (2 * m) u hpos hu with ⟨k, hk, htk⟩
          have hc_lt : 2 ^ k < N := Nat.pow_lt_pow_right (by decide) hk
          have hshift := sumInt_xor_shift (2 * m) (2 ^ k) hc_lt
            (fun x => signOfBool (dotF2 (2 * m) x u))
          have hneg : sumInt N (fun x => signOfBool (dotF2 (2 * m) (x ^^^ 2 ^ k) u))
              = - sumInt N (fun x => signOfBool (dotF2 (2 * m) x u)) := by
            rw [← sumInt_neg]
            apply sumInt_congr
            intro x _
            rw [dotF2_xor_left, dotF2_two_pow (2 * m) k u hk, htk, signOfBool_xor_true]
          have heq : sumInt N (fun x => signOfBool (dotF2 (2 * m) x u))
              = - sumInt N (fun x => signOfBool (dotF2 (2 * m) x u)) :=
            hshift.symm.trans hneg
          omega
    rw [sumInt_congr N _ _ hinner]
    have hpick : ∀ k, 0 < k → sumInt k (fun u => if u = 0 then (N : Int) else 0) = (N : Int) := by
      intro k hk
      induction k with
      | zero => omega
      | succ t iht =>
        simp only [sumInt]
        by_cases ht : t = 0
        · subst ht; simp [sumInt]
        · have hpos : 0 < t := Nat.pos_of_ne_zero ht
          rw [iht hpos]
          simp [ht]
    exact hpick N (Nat.two_pow_pos (2 * m))
  -- Step 2: Pointwise lower bound `I(x) >= if W (sympSwap m x) then cardW else 0`.
  have hcard_nonneg : 0 ≤ cardW := by
    have hz : sumInt N (fun _ => (0 : Int)) = 0 := by simpa using sumInt_const N 0
    rw [← hz]
    apply sumInt_le
    intro u _
    cases W u <;> simp
  have hpoint : ∀ x, x < N → (if W (sympSwap m x) then cardW else 0) ≤ I x := by
    intro x hx
    cases hwx : W (sympSwap m x) with
    | true =>
      simp only [↓reduceIte]
      have heq : I x = cardW := by
        apply sumInt_congr
        intro u hu
        cases hwu : W u with
        | false => rfl
        | true =>
          simp only [↓reduceIte]
          have hsx_lt : sympSwap m x < N := sympSwap_lt m x
          have hdot : dotF2 (2 * m) x u = false := by
            have hinv : sympSwap m (sympSwap m x) = x := sympSwap_invol m x hx
            rw [← hinv, dotF2_sympSwap_eq_symplecticPolar]
            exact hiso (sympSwap m x) u hsx_lt hu hwx hwu
          rw [hdot]; rfl
      omega
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      by_cases hall : ∀ u, u < N → W u = true → dotF2 (2 * m) x u = false
      · have heq : I x = cardW := by
          apply sumInt_congr
          intro u hu
          cases hwu : W u with
          | false => rfl
          | true =>
            simp only [↓reduceIte, hall u hu hwu]; rfl
        omega
      · -- There exists `u0 in W` with `<x, u0> = 1`; XOR by `u0` proves `I(x) = 0`.
        have hex : ∃ u0, u0 < N ∧ W u0 = true ∧ dotF2 (2 * m) x u0 = true := by
          have haux : ∀ k, (¬ ∀ u, u < k → W u = true → dotF2 (2 * m) x u = false) →
              ∃ u0, u0 < k ∧ W u0 = true ∧ dotF2 (2 * m) x u0 = true := by
            intro k
            induction k with
            | zero => intro h; exfalso; apply h; intro u hu; omega
            | succ t iht =>
              intro h
              by_cases ht : W t = true ∧ dotF2 (2 * m) x t = true
              · exact ⟨t, Nat.lt_succ_self t, ht.1, ht.2⟩
              · have hprev : ¬ ∀ u, u < t → W u = true → dotF2 (2 * m) x u = false := by
                  intro h1; apply h; intro u hu hwu
                  by_cases hut : u < t
                  · exact h1 u hut hwu
                  · have hueq : u = t := by omega
                    subst hueq
                    cases hdt : dotF2 (2 * m) x u with
                    | false => rfl
                    | true => exact absurd ⟨hwu, hdt⟩ ht
                rcases iht hprev with ⟨u0, hu0, hwu0, hdu0⟩
                exact ⟨u0, Nat.lt_succ_of_lt hu0, hwu0, hdu0⟩
          exact haux N hall
        rcases hex with ⟨u0, hu0, hwu0, hdu0⟩
        have hshift := sumInt_xor_shift (2 * m) u0 hu0
          (fun u => if W u then signOfBool (dotF2 (2 * m) x u) else 0)
        have hneg : sumInt N (fun u => if W (u ^^^ u0) then signOfBool (dotF2 (2 * m) x (u ^^^ u0)) else 0)
            = - I x := by
          rw [← sumInt_neg]
          apply sumInt_congr
          intro u hu
          have hiff : W (u ^^^ u0) = W u := by
            cases hwu : W u with
            | true => exact hadd u u0 hu hu0 hwu hwu0
            | false =>
              cases hwxu : W (u ^^^ u0) with
              | false => rfl
              | true =>
                have hback := hadd (u ^^^ u0) u0 (Nat.xor_lt_two_pow hu hu0) hu0 hwxu hwu0
                rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero] at hback
                rw [hwu] at hback; contradiction
          rw [hiff]
          cases W u with
          | false => simp
          | true =>
            simp only [↓reduceIte]
            rw [dotF2_xor_right, hdu0, signOfBool_xor_true]
        have heq : I x = - I x := hshift.symm.trans hneg
        omega
  -- Step 3: Sum over `x` and apply `sympSwap` invariance to get `cardW * cardW <= 2^(2m)`.
  have hsq : cardW * cardW ≤ (N : Int) := by
    have hle := sumInt_le N (fun x => if W (sympSwap m x) then cardW else 0) I hpoint
    rw [hS] at hle
    have hsw := sumInt_sympSwap m (fun x => if W x then cardW else 0)
    have hfac : sumInt N (fun x => if W x then cardW else 0) = cardW * cardW := by
      have h1 : sumInt N (fun x => if W x then cardW else 0)
          = sumInt N (fun x => (if W x then (1 : Int) else 0) * cardW) := by
        apply sumInt_congr; intro x _; cases W x <;> simp
      rw [h1, sumInt_mul_const]
    rw [hsw, hfac] at hle
    exact hle
  -- Step 4: `cardW^2 <= (2^m)^2` and `0 <= cardW` implies `cardW <= 2^m`.
  have hN_sq : (N : Int) = (2 ^ m : Int) * (2 ^ m : Int) := by
    have hnat : N = 2 ^ m * 2 ^ m := by
      dsimp only [N]
      rw [← Nat.pow_add]
      congr 1; omega
    exact_mod_cast hnat
  rw [hN_sq] at hsq
  by_cases hle : cardW ≤ (2 ^ m : Int)
  · exact hle
  · have hgt : (2 ^ m : Int) < cardW := by omega
    have h2pos : (0 : Int) < (2 ^ m : Int) := by
      have hp : 0 < 2 ^ m := Nat.two_pow_pos m
      exact Int.natCast_pos.mpr hp
    have hmul1 : (2 ^ m : Int) * (2 ^ m : Int) < cardW * (2 ^ m : Int) :=
      Int.mul_lt_mul_of_pos_right hgt h2pos
    have hmul2 : cardW * (2 ^ m : Int) < cardW * cardW :=
      Int.mul_lt_mul_of_pos_left hgt (by omega)
    omega


-- ============================================================================
-- Section 2A: VOLE-IHAT Binary-Tree Anchor Selector (Soundness & Padding)
-- ============================================================================

/-- Extract bit `j` of natural number `u`. -/
def bitOfNat (u j : Nat) : Bool := (u >>> j) % 2 == 1

/-- Convert a `b`-bit little-endian boolean vector to a natural number `< 2^b`. -/
def bitsToNat : (b : Nat) → (Nat → Bool) → Nat
  | 0, _     => 0
  | b + 1, x => bitsToNat b x + (if x b then 2 ^ b else 0)

theorem bitsToNat_lt (b : Nat) (x : Nat → Bool) : bitsToNat b x < 2 ^ b := by
  induction b with
  | zero => simp [bitsToNat]
  | succ k ih =>
    simp only [bitsToNat, Nat.pow_succ]
    cases x k <;> simp <;> omega

theorem bitOfNat_bitsToNat (b : Nat) (x : Nat → Bool) :
    ∀ j, j < b → bitOfNat (bitsToNat b x) j = x j := by
  induction b with
  | zero => intro j hj; omega
  | succ k ih =>
    intro j hj
    simp only [bitsToNat, bitOfNat, Nat.shiftRight_eq_div_pow]
    by_cases hjk : j < k
    · have hdiv : (bitsToNat k x + if x k then 2 ^ k else 0) / 2 ^ j
          = bitsToNat k x / 2 ^ j + (if x k then 2 ^ (k - j) else 0) := by
        cases x k with
        | false => simp
        | true =>
          have hpow : 2 ^ k = 2 ^ (k - j) * 2 ^ j := by
            rw [← Nat.pow_add, Nat.sub_add_cancel (Nat.le_of_lt hjk)]
          rw [if_pos rfl, if_pos rfl, hpow, Nat.add_mul_div_right _ _ (Nat.two_pow_pos j)]
      rw [hdiv]
      have heven : (if x k then 2 ^ (k - j) else 0) % 2 = 0 := by
        cases x k with
        | false => simp
        | true =>
          have hpos : 1 ≤ k - j := by omega
          have h2 : 2 ^ (k - j) = 2 * 2 ^ (k - j - 1) := by
            cases hkj : k - j with
            | zero => omega
            | succ d => rw [Nat.pow_succ, Nat.mul_comm]; rfl
          rw [if_pos rfl, h2]
          omega
      have hmod : (bitsToNat k x / 2 ^ j + if x k then 2 ^ (k - j) else 0) % 2
          = (bitsToNat k x / 2 ^ j) % 2 := by
        omega
      rw [hmod]
      have hrec := ih j hjk
      simp only [bitOfNat, Nat.shiftRight_eq_div_pow] at hrec
      exact hrec
    · have hjeq : j = k := by omega
      subst hjeq
      have hlt := bitsToNat_lt j x
      cases hxj : x j with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
        rw [Nat.div_eq_of_lt hlt]
        rfl
      | true =>
        simp only [↓reduceIte]
        have hdiv : (bitsToNat j x + 2 ^ j) / 2 ^ j = 1 := by
          have : bitsToNat j x + 2 ^ j = bitsToNat j x + 1 * 2 ^ j := by simp
          rw [this, Nat.add_mul_div_right _ _ (Nat.two_pow_pos j), Nat.div_eq_of_lt hlt]
        rw [hdiv]
        rfl

theorem nat_eq_of_bits_eq (b u v : Nat) (hu : u < 2 ^ b) (hv : v < 2 ^ b)
    (hbits : ∀ j, j < b → bitOfNat u j = bitOfNat v j) : u = v := by
  induction b generalizing u v with
  | zero => omega
  | succ k ih =>
    have hlow : u / 2 < 2 ^ k ∧ v / 2 < 2 ^ k := by
      rw [Nat.pow_succ] at hu hv
      omega
    have h0 := hbits 0 (Nat.zero_lt_succ k)
    simp only [bitOfNat, Nat.shiftRight_zero] at h0
    have hmod : u % 2 = v % 2 := by
      have hu2 : u % 2 = 0 ∨ u % 2 = 1 := by omega
      have hv2 : v % 2 = 0 ∨ v % 2 = 1 := by omega
      rcases hu2 with h1 | h1 <;> rcases hv2 with h2 | h2 <;> simp [h1, h2] at h0 ⊢
    have hdiv : u / 2 = v / 2 := by
      apply ih (u / 2) (v / 2) hlow.1 hlow.2
      intro j hj
      have hj1 := hbits (j + 1) (Nat.succ_lt_succ hj)
      simp only [bitOfNat, Nat.shiftRight_eq_div_pow] at hj1 ⊢
      have hpow : 2 ^ (j + 1) = 2 * 2 ^ j := by rw [Nat.pow_succ, Nat.mul_comm]
      rw [hpow, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul] at hj1
      exact hj1
    omega

/-- Degree-`b` Lagrange indicator polynomial `chi_u(x) = prod_{j < b} (x_j == bit(u, j))`. -/
def lagrangeChi : (b : Nat) → (Nat → Bool) → Nat → Bool
  | 0, _, _     => true
  | b + 1, x, u => lagrangeChi b x u && (x b == bitOfNat u b)

theorem lagrangeChi_eq_true_iff (b : Nat) (x : Nat → Bool) (u : Nat) (hu : u < 2 ^ b) :
    lagrangeChi b x u = true ↔ u = bitsToNat b x := by
  have hall : ∀ k, lagrangeChi k x u = true ↔ ∀ j, j < k → x j = bitOfNat u j := by
    intro k
    induction k with
    | zero => simp [lagrangeChi]
    | succ t ih =>
      simp only [lagrangeChi, Bool.and_eq_true, beq_iff_eq, ih]
      constructor
      · intro ⟨h1, h2⟩ j hj
        by_cases hjt : j < t
        · exact h1 j hjt
        · have : j = t := by omega
          subst this; exact h2
      · intro h
        exact ⟨fun j hj => h j (Nat.lt_succ_of_lt hj), h t (Nat.lt_succ_self t)⟩
  rw [hall b]
  constructor
  · intro h
    apply nat_eq_of_bits_eq b u (bitsToNat b x) hu (bitsToNat_lt b x)
    intro j hj
    rw [bitOfNat_bitsToNat b x j hj, ← h j hj]
  · intro heq j hj
    subst heq
    exact (bitOfNat_bitsToNat b x j hj).symm

/-- XOR sum `xor_{u < N} chi_u(x)`: the single degree-`b` range constraint
    replacing all `2*MAX_ANCHORS` one-hot + parity + weight constraints in VOLE-IHAT. -/
def selectorRangeXor (b : Nat) (x : Nat → Bool) : Nat → Bool
  | 0     => false
  | N + 1 => xor (selectorRangeXor b x N) (lagrangeChi b x N)

/-- VOLE-IHAT Binary-Tree Anchor Selector Range Soundness Theorem:
    For ANY bit-width `b` and ANY anchor-set size `N <= 2^b`, the single
    degree-`b` constraint `xor_{u < N} chi_u(x) = 1` holds IF AND ONLY IF
    the decoded index `bitsToNat b x` lies strictly inside `[0, N)`. -/
theorem selectorRangeXor_eq_true_iff (b N : Nat) (hN : N ≤ 2 ^ b) (x : Nat → Bool) :
    selectorRangeXor b x N = true ↔ bitsToNat b x < N := by
  induction N with
  | zero => simp [selectorRangeXor]
  | succ k ih =>
    have hk_le : k ≤ 2 ^ b := Nat.le_of_succ_le hN
    have hk_lt : k < 2 ^ b := Nat.lt_of_lt_of_le (Nat.lt_succ_self k) hN
    simp only [selectorRangeXor]
    have hrec := ih hk_le
    have hchi := lagrangeChi_eq_true_iff b x k hk_lt
    by_cases hlt : bitsToNat b x < k
    · have h1 : selectorRangeXor b x k = true := hrec.mpr hlt
      have hne : k ≠ bitsToNat b x := by omega
      have h2 : lagrangeChi b x k = false := by
        cases hc : lagrangeChi b x k with
        | false => rfl
        | true  => exact absurd (hchi.mp hc) hne
      rw [h1, h2]
      simp [Nat.lt_succ_of_lt hlt]
    · have h1 : selectorRangeXor b x k = false := by
        cases hs : selectorRangeXor b x k with
        | false => rfl
        | true  => exact absurd (hrec.mp hs) hlt
      rw [h1, Bool.false_xor, hchi]
      omega

/-- Byte-Packed Selector Padding Non-Malleability Theorem:
    Pinning the unused high padding bits `b .. b + pad - 1` of the witness byte
    to zero guarantees that the full byte decodes identically to `[0, N)`,
    eliminating witness malleability on unused bits (matching upstream `b[u] = 0`). -/
theorem selector_zero_padding_canonical (b pad : Nat) (x : Nat → Bool)
    (hpad : ∀ j, b ≤ j → j < b + pad → x j = false) :
    bitsToNat (b + pad) x = bitsToNat b x := by
  induction pad with
  | zero => rfl
  | succ p ih =>
    have hprev : bitsToNat (b + p) x = bitsToNat b x :=
      ih (fun j hlo hhi => hpad j hlo (by omega))
    have htop : x (b + p) = false := hpad (b + p) (by omega) (by omega)
    rw [← Nat.add_assoc, bitsToNat, hprev, htop]
    simp


-- ============================================================================
-- Section 2B: VOLE-ACT B-Bit Carry-Lookahead Adder (Arithmetic + Linked AST)
-- ============================================================================

/-- Pure algebraic carry-lookahead recurrence for `B`-bit addition `a + b + cin`:
    propagate `p_j = a_j xor b_j` (deg 1), generate `g_j = a_j && b_j` (deg 2),
    `c_{j+1} = g_j xor (p_j && c_j)`. -/
def claCarry : (B : Nat) → (a b : Nat) → Bool → Bool
  | 0, _, _, cin     => cin
  | B + 1, a, b, cin =>
    let cPrev := claCarry B a b cin
    let aj := bitOfNat a B
    let bj := bitOfNat b B
    let pj := xor aj bj
    let gj := aj && bj
    xor gj (pj && cPrev)

/-- `B`-bit sum reconstructed from the carry-lookahead carries. -/
def claSum : (B : Nat) → (a b : Nat) → Bool → Nat
  | 0, _, _, _       => 0
  | B + 1, a, b, cin =>
    let sLow := claSum B a b cin
    let cPrev := claCarry B a b cin
    let bit := xor (xor (bitOfNat a B) (bitOfNat b B)) cPrev
    sLow + (if bit then 2 ^ B else 0)

theorem full_adder_nat (a b c : Bool) :
    (if xor (xor a b) c then 1 else 0) + 2 * (if xor (a && b) (xor a b && c) then 1 else 0)
    = (if a then 1 else 0) + (if b then 1 else 0) + (if c then 1 else 0) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem mod_pow_succ_split (x B : Nat) :
    x % 2 ^ (B + 1) = x % 2 ^ B + (if bitOfNat x B then 2 ^ B else 0) := by
  have h1 : x % 2 ^ (B + 1) = x % 2 ^ B + ((x / 2 ^ B) % 2) * 2 ^ B := by
    have hpow : 2 ^ (B + 1) = 2 ^ B * 2 := Nat.pow_succ 2 B
    rw [hpow, Nat.mod_mul, Nat.mul_comm (2 ^ B)]
  rw [h1]
  simp only [bitOfNat, Nat.shiftRight_eq_div_pow]
  have h01 : (x / 2 ^ B) % 2 = 0 ∨ (x / 2 ^ B) % 2 = 1 := by omega
  rcases h01 with h | h <;> simp [h]

/-- Exact Carry-Lookahead Arithmetic Correctness Theorem (All Block Widths `B`):
    For EVERY block width `B` (including `B = 8` for VOLE-ACT byte blocks),
    EVERY `a, b`, and EVERY carry-in `cin`, the carry-lookahead circuit computes
    exact integer addition `a % 2^B + b % 2^B + cin` with zero error. -/
theorem cla_matches_nat_add (B a b : Nat) (cin : Bool) :
    claSum B a b cin + (if claCarry B a b cin then 2 ^ B else 0)
    = a % 2 ^ B + b % 2 ^ B + (if cin then 1 else 0) := by
  induction B with
  | zero =>
    cases cin <;> simp [claSum, claCarry] <;> omega
  | succ k ih =>
    simp only [claSum, claCarry]
    rw [mod_pow_succ_split a k, mod_pow_succ_split b k]
    have hfa := full_adder_nat (bitOfNat a k) (bitOfNat b k) (claCarry k a b cin)
    have hpow : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
    rw [hpow]
    have hscale :
        (if xor (xor (bitOfNat a k) (bitOfNat b k)) (claCarry k a b cin) then 2 ^ k else 0) +
        (if xor (bitOfNat a k && bitOfNat b k)
                (xor (bitOfNat a k) (bitOfNat b k) && claCarry k a b cin)
         then 2 * 2 ^ k else 0)
        = (if bitOfNat a k then 2 ^ k else 0) +
          (if bitOfNat b k then 2 ^ k else 0) +
          (if claCarry k a b cin then 2 ^ k else 0) := by
      cases bitOfNat a k <;> cases bitOfNat b k <;> cases claCarry k a b cin <;> simp <;> omega
    omega

/-- Explicit `F_2` polynomial circuit AST linking QuickSilver evaluation and formal degree. -/
inductive PolyExpr where
  | const (b : Bool)
  | var (id : Nat)
  | add (e1 e2 : PolyExpr)
  | mul (e1 e2 : PolyExpr)
  deriving Repr

/-- Boolean evaluation of a `PolyExpr` under witness assignment `env`. -/
def PolyExpr.eval (env : Nat → Bool) : PolyExpr → Bool
  | .const b    => b
  | .var id     => env id
  | .add e1 e2  => xor (e1.eval env) (e2.eval env)
  | .mul e1 e2  => e1.eval env && e2.eval env

/-- Syntactic QuickSilver degree upper bound of a `PolyExpr` AST.
    Note: computed structurally via `max` (for `add`) and `+` (for `mul`), so it
    upper-bounds the true algebraic degree; variable aliasing (e.g., `aVar = bVar`)
    or public zero constants can cause cancellations that strictly lower true
    algebraic degree below `PolyExpr.deg`. -/
def PolyExpr.deg : PolyExpr → Nat
  | .const _    => 0
  | .var _      => 1
  | .add e1 e2  => max e1.deg e2.deg
  | .mul e1 e2  => e1.deg + e2.deg

/-- Symbolic `PolyExpr` AST for the degree-`b` Lagrange indicator `chi_u(x)`. -/
def lagrangeChiExpr (xVar : Nat → Nat) (u : Nat) : Nat → PolyExpr
  | 0     => .const true
  | b + 1 =>
    let factor := if bitOfNat u b then .var (xVar b) else .add (.var (xVar b)) (.const true)
    .mul (lagrangeChiExpr xVar u b) factor

/-- Semantic equivalence between `lagrangeChiExpr` and `lagrangeChi`. -/
theorem lagrangeChiExpr_eval_eq (b u : Nat) (xVar : Nat → Nat) (env : Nat → Bool) :
    (lagrangeChiExpr xVar u b).eval env = lagrangeChi b (fun j => env (xVar j)) u := by
  induction b with
  | zero => rfl
  | succ k ih =>
    simp only [lagrangeChiExpr, lagrangeChi]
    cases bitOfNat u k
    · simp only [Bool.false_eq_true, ↓reduceIte, PolyExpr.eval, ih]
      cases env (xVar k) <;> rfl
    · simp only [↓reduceIte, PolyExpr.eval, ih]
      cases env (xVar k) <;> rfl

/-- Syntactic AST degree upper bound of `lagrangeChiExpr`: equals `b`. -/
theorem lagrangeChiExpr_deg_eq (b u : Nat) (xVar : Nat → Nat) :
    (lagrangeChiExpr xVar u b).deg = b := by
  induction b with
  | zero => rfl
  | succ k ih =>
    simp only [lagrangeChiExpr]
    cases bitOfNat u k <;> simp [PolyExpr.deg, ih]

/-- Symbolic `PolyExpr` AST for the binary-tree range constraint `xor_{u < N} chi_u(x)`. -/
def selectorRangeExpr (xVar : Nat → Nat) (b : Nat) : Nat → PolyExpr
  | 0     => .const false
  | N + 1 => .add (selectorRangeExpr xVar b N) (lagrangeChiExpr xVar N b)

/-- Semantic equivalence between `selectorRangeExpr` and `selectorRangeXor`. -/
theorem selectorRangeExpr_eval_eq (b N : Nat) (xVar : Nat → Nat) (env : Nat → Bool) :
    (selectorRangeExpr xVar b N).eval env = selectorRangeXor b (fun j => env (xVar j)) N := by
  induction N with
  | zero => rfl
  | succ k ih =>
    simp only [selectorRangeExpr, PolyExpr.eval, selectorRangeXor, ih, lagrangeChiExpr_eval_eq]

/-- Syntactic AST degree upper bound of `selectorRangeExpr`: at most `b`. -/
theorem selectorRangeExpr_deg_le (b N : Nat) (xVar : Nat → Nat) :
    (selectorRangeExpr xVar b N).deg ≤ b := by
  induction N with
  | zero => simp [selectorRangeExpr, PolyExpr.deg]
  | succ k ih =>
    simp only [selectorRangeExpr, PolyExpr.deg, lagrangeChiExpr_deg_eq]
    omega

/-- Symbolic `PolyExpr` AST for the weighted anchor combination `sum_{u < N} chi_u(x) * P_u`. -/
def selectorCombineExpr (xVar : Nat → Nat) (pExpr : Nat → PolyExpr) (b : Nat) : Nat → PolyExpr
  | 0     => .const false
  | N + 1 => .add (selectorCombineExpr xVar pExpr b N) (.mul (lagrangeChiExpr xVar N b) (pExpr N))

/-- Syntactic AST degree upper bound of `selectorCombineExpr`: at most `b + dP`
    (giving `<= 8` for `b = 6, dP = 2` and `<= 9` for `b = 7, dP = 2`, i.e., `N <= 128`). -/
theorem selectorCombineExpr_deg_le (b N dP : Nat) (xVar : Nat → Nat) (pExpr : Nat → PolyExpr)
    (hP : ∀ u, u < N → (pExpr u).deg ≤ dP) :
    (selectorCombineExpr xVar pExpr b N).deg ≤ b + dP := by
  induction N with
  | zero => simp [selectorCombineExpr, PolyExpr.deg]
  | succ k ih =>
    have hk := ih (fun u hu => hP u (Nat.lt_succ_of_lt hu))
    have htop := hP k (Nat.lt_succ_self k)
    simp only [selectorCombineExpr, PolyExpr.deg, lagrangeChiExpr_deg_eq]
    omega

/-- Symbolic `B`-bit carry-lookahead polynomial AST (both operands secret witness bits). -/
def claCarryExpr (aVar bVar : Nat → Nat) (cinExpr : PolyExpr) : Nat → PolyExpr
  | 0     => cinExpr
  | B + 1 =>
    let aE := PolyExpr.var (aVar B)
    let bE := PolyExpr.var (bVar B)
    let pE := PolyExpr.add aE bE
    let gE := PolyExpr.mul aE bE
    PolyExpr.add gE (PolyExpr.mul pE (claCarryExpr aVar bVar cinExpr B))

/-- Symbolic `B`-bit carry-lookahead polynomial AST when operand `b` is public (`d` in `t' + d`). -/
def claCarryExprPublic (aVar : Nat → Nat) (bPub : Nat) (cinExpr : PolyExpr) : Nat → PolyExpr
  | 0     => cinExpr
  | B + 1 =>
    let aE := PolyExpr.var (aVar B)
    let bE := PolyExpr.const (bitOfNat bPub B)
    let pE := PolyExpr.add aE bE
    let gE := PolyExpr.mul aE bE
    PolyExpr.add gE (PolyExpr.mul pE (claCarryExprPublic aVar bPub cinExpr B))

/-- Exact Semantic Equivalence Between the Carry Polynomial AST and `claCarry`. -/
theorem claCarryExpr_eval_eq_claCarry (B a b : Nat) (aVar bVar : Nat → Nat)
    (cinExpr : PolyExpr) (env : Nat → Bool)
    (ha : ∀ j, j < B → env (aVar j) = bitOfNat a j)
    (hb : ∀ j, j < B → env (bVar j) = bitOfNat b j) :
    (claCarryExpr aVar bVar cinExpr B).eval env = claCarry B a b (cinExpr.eval env) := by
  induction B with
  | zero => rfl
  | succ k ih =>
    simp only [claCarryExpr, PolyExpr.eval, claCarry]
    rw [ih (fun j hj => ha j (Nat.lt_succ_of_lt hj))
           (fun j hj => hb j (Nat.lt_succ_of_lt hj)),
        ha k (Nat.lt_succ_self k), hb k (Nat.lt_succ_self k)]

/-- Syntactic AST Degree Upper Bound of `claCarryExpr`:
    Starting from a committed degree-1 inter-byte carry (`cinExpr.deg = 1`),
    the AST carry-out polynomial has syntactic degree upper bound `B + 1`
    (`9` for `B = 8`), guaranteeing algebraic degree `<= B + 1`. -/
theorem claCarryExpr_deg_eq (B : Nat) (aVar bVar : Nat → Nat) (cinExpr : PolyExpr)
    (hcin : cinExpr.deg = 1) :
    (claCarryExpr aVar bVar cinExpr B).deg = B + 1 := by
  induction B with
  | zero => simpa [claCarryExpr] using hcin
  | succ k ih =>
    simp only [claCarryExpr, PolyExpr.deg, ih]
    omega

/-- Semantic Equivalence and Byte-0 Syntactic Degree Bound for Public Operand `d`
    (`t' + d` in VOLE-ACT): when `b` is public (`const`) and `cinExpr = .const false`
    (byte 0), evaluating `claCarryExprPublic` still equals `claCarry` identically,
    while the syntactic AST degree upper bound drops to `B` (`8` at `B = 8`) instead
    of `B + 1`; bytes 1..7 (`cinExpr.deg = 1`) have syntactic degree upper bound
    `B + 1` (`9` at `B = 8`). -/
theorem claCarryExprPublic_eval_and_deg (B a bPub : Nat) (aVar : Nat → Nat)
    (env : Nat → Bool) (ha : ∀ j, j < B → env (aVar j) = bitOfNat a j) :
    (claCarryExprPublic aVar bPub (.const false) B).eval env = claCarry B a bPub false ∧
    (claCarryExprPublic aVar bPub (.const false) B).deg = B := by
  induction B with
  | zero => simp [claCarryExprPublic, PolyExpr.eval, PolyExpr.deg, claCarry]
  | succ k ih =>
    rcases ih (fun j hj => ha j (Nat.lt_succ_of_lt hj)) with ⟨heval, hdeg⟩
    constructor
    · simp only [claCarryExprPublic, PolyExpr.eval, claCarry]
      rw [heval, ha k (Nat.lt_succ_self k)]
    · simp only [claCarryExprPublic, PolyExpr.deg, hdeg]
      omega


-- ============================================================================
-- Section 3: Exact MOLE Wire-Byte Conservation & Quantified Crossover Laws
-- ============================================================================

/-- Exact FAEST v3 / vole-mole VOLEitH proof byte-size function (per-mask aligned). -/
def voleithProofBytes (witB deg tau tOpen nMult secparB labelB : Nat) : Nat :=
  let corrRows := witB + labelB
  let voleCorr := corrRows * (tau - 1)
  let nMask := (deg - 1) + 4
  let cmult := nMask * ((nMult + 7) / 8)
  let voleChk := 4 * secparB
  let qsProof := (deg - 1) * secparB
  let bavcOpen := tau * (2 * secparB) + tOpen * secparB
  let tail := secparB + 16 + 4
  voleCorr + cmult + voleChk + witB + qsProof + bavcOpen + tail

/-- Exact VOLEitH proof byte-size function with cross-mask bit-packed `c_mult`. -/
def voleithProofBytesBitpack (witB deg tau tOpen nMult secparB labelB : Nat) : Nat :=
  let corrRows := witB + labelB
  let voleCorr := corrRows * (tau - 1)
  let nMask := (deg - 1) + 4
  let cmult := (nMask * nMult + 7) / 8
  let voleChk := 4 * secparB
  let qsProof := (deg - 1) * secparB
  let bavcOpen := tau * (2 * secparB) + tOpen * secparB
  let tail := secparB + 16 + 4
  voleCorr + cmult + voleChk + witB + qsProof + bavcOpen + tail

/-- Exact Linear Witness-to-Wire Scaling Conservation Theorem (per-mask aligned):
    Reducing a MOLE witness by `deltaW` bytes reduces the wire proof size by
    EXACTLY `tau * deltaW` bytes whenever `tau >= 1`. -/
theorem mole_witness_scaling_conservation
    (witB deltaW deg tau tOpen nMult secparB labelB : Nat)
    (htau : 1 ≤ tau) :
    voleithProofBytes (witB + deltaW) deg tau tOpen nMult secparB labelB
    = voleithProofBytes witB deg tau tOpen nMult secparB labelB + tau * deltaW := by
  dsimp only [voleithProofBytes]
  have h1 : (witB + deltaW + labelB) * (tau - 1)
      = (witB + labelB) * (tau - 1) + deltaW * (tau - 1) := by
    have : witB + deltaW + labelB = (witB + labelB) + deltaW := by omega
    rw [this, Nat.add_mul]
  have h2 : deltaW * (tau - 1) + deltaW = tau * deltaW := by
    calc
      deltaW * (tau - 1) + deltaW = deltaW * (tau - 1) + deltaW * 1 := by simp
      _ = deltaW * ((tau - 1) + 1) := by rw [← Nat.mul_add]
      _ = deltaW * tau := by rw [Nat.sub_add_cancel htau]
      _ = tau * deltaW := Nat.mul_comm _ _
  omega

/-- Exact Linear Witness-to-Wire Scaling Conservation Theorem (cross-mask bit-packed). -/
theorem mole_witness_scaling_conservation_bitpack
    (witB deltaW deg tau tOpen nMult secparB labelB : Nat)
    (htau : 1 ≤ tau) :
    voleithProofBytesBitpack (witB + deltaW) deg tau tOpen nMult secparB labelB
    = voleithProofBytesBitpack witB deg tau tOpen nMult secparB labelB + tau * deltaW := by
  dsimp only [voleithProofBytesBitpack]
  have h1 : (witB + deltaW + labelB) * (tau - 1)
      = (witB + labelB) * (tau - 1) + deltaW * (tau - 1) := by
    have : witB + deltaW + labelB = (witB + labelB) + deltaW := by omega
    rw [this, Nat.add_mul]
  have h2 : deltaW * (tau - 1) + deltaW = tau * deltaW := by
    calc
      deltaW * (tau - 1) + deltaW = deltaW * (tau - 1) + deltaW * 1 := by simp
      _ = deltaW * ((tau - 1) + 1) := by rw [← Nat.mul_add]
      _ = deltaW * tau := by rw [Nat.sub_add_cancel htau]
      _ = tau * deltaW := Nat.mul_comm _ _
  omega

/-- Quantified Single-State Keccak Crossover Law (Bit-Packed AG-CRT, `306` gates):
    For EVERY protocol witness `witB`, Keccak count `kKeccak`, repetition count `tau >= 1`,
    threshold `tOpen`, and label width `labelB`, moving from 2-state `d = 9` (`witB + 100 * kKeccak`)
    to 1-state `d = 32` (`witB`) changes total wire size by EXACTLY `1248 - 100 * kKeccak * tau`
    bytes (`1248 = 1835 - 587`, apples-to-apples bit-packed AG-CRT). -/
theorem mole_1state_keccak_crossover_bitpack
    (witB kKeccak tau tOpen labelB : Nat) (htau : 1 ≤ tau) :
    voleithProofBytesBitpack witB 32 tau tOpen 306 16 labelB + tau * (100 * kKeccak)
    = voleithProofBytesBitpack (witB + 100 * kKeccak) 9 tau tOpen 306 16 labelB + 1248 := by
  rw [mole_witness_scaling_conservation_bitpack witB (100 * kKeccak) 9 tau tOpen 306 16 labelB htau]
  dsimp only [voleithProofBytesBitpack]
  omega

/-- Quantified Single-State Keccak Crossover Law (Byte-Aligned P^1 CRT, `312` gates):
    For EVERY protocol witness `witB`, Keccak count `kKeccak`, repetition count `tau >= 1`,
    threshold `tOpen`, and label width `labelB`, moving from 2-state `d = 9` to 1-state `d = 32`
    changes total wire size by EXACTLY `1265 - 100 * kKeccak * tau` bytes (`23 * (39 + 16)`). -/
theorem mole_1state_keccak_crossover_p1
    (witB kKeccak tau tOpen labelB : Nat) (htau : 1 ≤ tau) :
    voleithProofBytes witB 32 tau tOpen 312 16 labelB + tau * (100 * kKeccak)
    = voleithProofBytes (witB + 100 * kKeccak) 9 tau tOpen 312 16 labelB + 1265 := by
  rw [mole_witness_scaling_conservation witB (100 * kKeccak) 9 tau tOpen 312 16 labelB htau]
  dsimp only [voleithProofBytes]
  omega

end MoleAnalysis

-- Print axioms for EVERY theorem in MoleAnalysis (100% coverage, zero sorryAx / zero custom axioms)
#print axioms MoleAnalysis.Char2Ring.add_zero
#print axioms MoleAnalysis.Char2Ring.mul_zero
#print axioms MoleAnalysis.Char2Ring.right_distrib
#print axioms MoleAnalysis.Char2Ring.sumNat_zero
#print axioms MoleAnalysis.Char2Ring.sumNat_add
#print axioms MoleAnalysis.Char2Ring.sumNat_congr
#print axioms MoleAnalysis.Char2Ring.polar_self_zero
#print axioms MoleAnalysis.Char2Ring.polar_comm
#print axioms MoleAnalysis.Char2Ring.evalQuad_zero
#print axioms MoleAnalysis.Char2Ring.uov_oil_eval_zero
#print axioms MoleAnalysis.Char2Ring.uov_oil_polar_zero
#print axioms MoleAnalysis.Char2Ring.mayo_whipping_diagonal_cancellation
#print axioms MoleAnalysis.Char2Ring.add_cancel_left
#print axioms MoleAnalysis.Char2Ring.symplecticQuad_polar_eq
#print axioms MoleAnalysis.sumNat_bool_single
#print axioms MoleAnalysis.symplecticPolar_nondegenerate
#print axioms MoleAnalysis.symplectic_radical_trivial
#print axioms MoleAnalysis.sumInt_congr
#print axioms MoleAnalysis.sumInt_split
#print axioms MoleAnalysis.sumInt_add
#print axioms MoleAnalysis.sumInt_neg
#print axioms MoleAnalysis.sumInt_mul_const
#print axioms MoleAnalysis.sumInt_const
#print axioms MoleAnalysis.sumInt_le
#print axioms MoleAnalysis.sumInt_swap
#print axioms MoleAnalysis.testBit_add_pow_hi
#print axioms MoleAnalysis.testBit_add_pow_eq
#print axioms MoleAnalysis.xor_add_two_pow_lo
#print axioms MoleAnalysis.xor_add_two_pow_hi
#print axioms MoleAnalysis.xor_both_add_two_pow
#print axioms MoleAnalysis.sumInt_xor_shift
#print axioms MoleAnalysis.dotF2_xor_left
#print axioms MoleAnalysis.dotF2_xor_right
#print axioms MoleAnalysis.dotF2_zero_right
#print axioms MoleAnalysis.dotF2_two_pow
#print axioms MoleAnalysis.sympSwap_lt
#print axioms MoleAnalysis.sympSwap_testBit
#print axioms MoleAnalysis.sympSwap_invol
#print axioms MoleAnalysis.sympSwap_add_hi_bits
#print axioms MoleAnalysis.sumInt_sympSwap
#print axioms MoleAnalysis.dotF2_sympSwap_eq_symplecticPolar
#print axioms MoleAnalysis.exists_bit_true_of_pos
#print axioms MoleAnalysis.signOfBool_xor_true
#print axioms MoleAnalysis.symplectic_isotropic_card_le
#print axioms MoleAnalysis.bitsToNat_lt
#print axioms MoleAnalysis.bitOfNat_bitsToNat
#print axioms MoleAnalysis.nat_eq_of_bits_eq
#print axioms MoleAnalysis.lagrangeChi_eq_true_iff
#print axioms MoleAnalysis.selectorRangeXor_eq_true_iff
#print axioms MoleAnalysis.selector_zero_padding_canonical
#print axioms MoleAnalysis.full_adder_nat
#print axioms MoleAnalysis.mod_pow_succ_split
#print axioms MoleAnalysis.cla_matches_nat_add
#print axioms MoleAnalysis.lagrangeChiExpr_eval_eq
#print axioms MoleAnalysis.lagrangeChiExpr_deg_eq
#print axioms MoleAnalysis.selectorRangeExpr_eval_eq
#print axioms MoleAnalysis.selectorRangeExpr_deg_le
#print axioms MoleAnalysis.selectorCombineExpr_deg_le
#print axioms MoleAnalysis.claCarryExpr_eval_eq_claCarry
#print axioms MoleAnalysis.claCarryExpr_deg_eq
#print axioms MoleAnalysis.claCarryExprPublic_eval_and_deg
#print axioms MoleAnalysis.mole_witness_scaling_conservation
#print axioms MoleAnalysis.mole_witness_scaling_conservation_bitpack
#print axioms MoleAnalysis.mole_1state_keccak_crossover_bitpack
#print axioms MoleAnalysis.mole_1state_keccak_crossover_p1
