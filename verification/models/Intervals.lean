import Std

namespace Masque

abbrev Range := Nat × Nat

def covers (r : Range) (x : Nat) : Prop := r.1 ≤ x ∧ x ≤ r.2

def covered : List Range → Nat → Prop
  | [], _ => False
  | r :: tail, x => covers r x ∨ covered tail x

theorem covered_append (l r : List Range) (x : Nat) :
    covered (l ++ r) x ↔ covered l x ∨ covered r x := by
  induction l with
  | nil => simp [covered]
  | cons h t ih => simp [covered, ih, or_assoc]

theorem covered_reverse (rs : List Range) (x : Nat) :
    covered rs.reverse x ↔ covered rs x := by
  induction rs with
  | nil => simp [covered]
  | cons h t ih => simp [covered_append, covered, ih, or_comm]

def ValidList : List Range → Prop
  | [] => True
  | r :: t => r.1 ≤ r.2 ∧ ValidList t

def StartsSorted : List Range → Prop
  | [] => True
  | [_] => True
  | a :: b :: t => a.1 ≤ b.1 ∧ StartsSorted (b :: t)

def Canonical : List Range → Prop
  | [] => True
  | [r] => r.1 ≤ r.2
  | a :: b :: t => a.1 ≤ a.2 ∧ a.2 + 1 < b.1 ∧ Canonical (b :: t)

theorem startsSorted_tail (a : Range) (t : List Range) (h : StartsSorted (a :: t)) :
    StartsSorted t := by
  cases t with
  | nil => trivial
  | cons _ _ => exact h.2

theorem startsSorted_le_mem (a : Range) (t : List Range) (h : StartsSorted (a :: t))
    (r : Range) (hr : r ∈ t) : a.1 ≤ r.1 := by
  induction t generalizing a with
  | nil => simp at hr
  | cons b u ih =>
    simp at hr
    rcases hr with rfl | hr
    · exact h.1
    · exact Nat.le_trans h.1 (ih b h.2 hr)

theorem canonical_head_valid (a : Range) (t : List Range) (h : Canonical (a :: t)) :
    a.1 ≤ a.2 := by
  cases t with
  | nil => exact h
  | cons _ _ => exact h.1

theorem canonical_tail (a : Range) (t : List Range) (h : Canonical (a :: t)) :
    Canonical t := by
  cases t with
  | nil => trivial
  | cons _ _ => exact h.2.2

theorem canonical_startsSorted (rs : List Range) (h : Canonical rs) : StartsSorted rs := by
  match rs with
  | [] => trivial
  | [_] => trivial
  | a :: b :: t =>
    have h1 : a.1 ≤ b.1 := by have := h.1; have := h.2.1; omega
    exact ⟨h1, canonical_startsSorted (b :: t) h.2.2⟩

theorem canonical_validList (rs : List Range) (h : Canonical rs) : ValidList rs := by
  match rs with
  | [] => trivial
  | [r] => exact ⟨h, trivial⟩
  | a :: b :: t => exact ⟨h.1, canonical_validList (b :: t) h.2.2⟩

theorem canonical_sep_mem (a : Range) (t : List Range) (h : Canonical (a :: t))
    (r : Range) (hr : r ∈ t) : a.2 + 1 < r.1 := by
  match t with
  | [] => simp at hr
  | b :: u =>
    simp at hr
    rcases hr with rfl | hr
    · exact h.2.1
    · have ha1 : a.2 + 1 < b.1 := h.2.1
      have hb : b.1 ≤ b.2 := canonical_head_valid b u h.2.2
      have hRest := canonical_sep_mem b u h.2.2 r hr
      omega

theorem canonical_concat (l : List Range) (r : Range) (hl : Canonical l) (hr : r.1 ≤ r.2)
    (hSep : ∀ prev, l.getLast? = some prev → prev.2 + 1 < r.1) :
    Canonical (l ++ [r]) := by
  match l with
  | [] => exact hr
  | [a] => exact ⟨hl, hSep a rfl, hr⟩
  | a :: b :: t =>
    refine ⟨hl.1, hl.2.1, canonical_concat (b :: t) r hl.2.2 hr ?_⟩
    intro prev hLast
    exact hSep prev (by simpa [List.getLast?] using hLast)

def RevCanonical : List Range → Prop
  | [] => True
  | [r] => r.1 ≤ r.2
  | last :: prev :: rest => last.1 ≤ last.2 ∧ prev.2 + 1 < last.1 ∧ RevCanonical (prev :: rest)

theorem revCanonical_canonical_reverse (acc : List Range) (h : RevCanonical acc) :
    Canonical acc.reverse := by
  match acc with
  | [] => trivial
  | [r] => exact h
  | last :: prev :: rest =>
    have hRest : Canonical (prev :: rest).reverse := revCanonical_canonical_reverse (prev :: rest) h.2.2
    have hConcat : Canonical ((prev :: rest).reverse ++ [last]) := by
      refine canonical_concat _ last hRest h.1 ?_
      intro p hp
      have hLast : (prev :: rest).reverse.getLast? = some prev := by simp
      rw [hLast] at hp
      cases hp
      exact h.2.1
    simpa [List.reverse_cons] using hConcat

/-- Production left-scan merge over start-sorted inclusive intervals. -/
def mergeStep (acc : List Range) (r : Range) : List Range :=
  match acc with
  | [] => [r]
  | last :: rest =>
    if r.1 ≤ last.2 + 1 then
      (last.1, max last.2 r.2) :: rest
    else
      r :: last :: rest

def mergeSorted (rs : List Range) : List Range :=
  (rs.foldl mergeStep []).reverse

def MergeInv (acc rem : List Range) : Prop :=
  RevCanonical acc ∧ ∀ last rest, acc = last :: rest → ∀ r ∈ rem, last.1 ≤ r.1

theorem mergeStep_preserves (acc : List Range) (r : Range) (rem : List Range)
    (hInv : MergeInv acc (r :: rem)) (hr : r.1 ≤ r.2) (hSort : StartsSorted (r :: rem)) :
    MergeInv (mergeStep acc r) rem := by
  rcases hInv with ⟨hRev, hBound⟩
  cases acc with
  | nil =>
    refine ⟨hr, ?_⟩
    intro last rest hEq z hz
    cases hEq
    exact startsSorted_le_mem r rem hSort z hz
  | cons last rest =>
    have hLastBound : last.1 ≤ r.1 := hBound last rest rfl r (by simp)
    have hLastValid : last.1 ≤ last.2 := by
      cases rest with
      | nil => exact hRev
      | cons _ _ => exact hRev.1
    by_cases touch : r.1 ≤ last.2 + 1
    · have hStep : mergeStep (last :: rest) r = (last.1, max last.2 r.2) :: rest := by
        simp [mergeStep, touch]
      rw [hStep]
      have hNewValid : last.1 ≤ max last.2 r.2 := Nat.le_trans hLastValid (Nat.le_max_left _ _)
      constructor
      · cases rest with
        | nil => exact hNewValid
        | cons prev u =>
          exact ⟨hNewValid, hRev.2.1, hRev.2.2⟩
      · intro l rs hEq z hz
        cases hEq
        exact Nat.le_trans hLastBound (startsSorted_le_mem r rem hSort z hz)
    · have hStep : mergeStep (last :: rest) r = r :: last :: rest := by
        simp [mergeStep, touch]
      rw [hStep]
      constructor
      · exact ⟨hr, by omega, hRev⟩
      · intro l rs hEq z hz
        cases hEq
        exact startsSorted_le_mem r rem hSort z hz

theorem mergeStep_covered (acc : List Range) (r : Range)
    (hBound : ∀ last rest, acc = last :: rest → last.1 ≤ r.1) (x : Nat) :
    covered (mergeStep acc r) x ↔ covers r x ∨ covered acc x := by
  cases acc with
  | nil => simp [mergeStep, covered]
  | cons last rest =>
    have hle : last.1 ≤ r.1 := hBound last rest rfl
    by_cases touch : r.1 ≤ last.2 + 1
    · simp only [mergeStep, touch, ↓reduceIte, covered, covers]
      by_cases hRest : covered rest x
      · simp [hRest]
      · simp [hRest]; omega
    · simp [mergeStep, touch, covered]

theorem merge_fold_spec (rs acc : List Range) (hVal : ValidList rs) (hSort : StartsSorted rs)
    (hInv : MergeInv acc rs) :
    RevCanonical (rs.foldl mergeStep acc) ∧
    (∀ x, covered (rs.foldl mergeStep acc) x ↔ covered rs x ∨ covered acc x) := by
  induction rs generalizing acc with
  | nil =>
    refine ⟨hInv.1, ?_⟩
    intro x
    simp [covered]
  | cons r rem ih =>
    have hStepInv := mergeStep_preserves acc r rem hInv hVal.1 hSort
    have hRest := ih (mergeStep acc r) hVal.2 (startsSorted_tail r rem hSort) hStepInv
    refine ⟨hRest.1, ?_⟩
    intro x
    have hBound : ∀ last rest, acc = last :: rest → last.1 ≤ r.1 :=
      fun last rest hEq => hInv.2 last rest hEq r (by simp)
    rw [List.foldl_cons, hRest.2 x, mergeStep_covered acc r hBound x]
    simp [covered, or_left_comm, or_comm]

theorem mergeSorted_canonical (rs : List Range) (hVal : ValidList rs) (hSort : StartsSorted rs) :
    Canonical (mergeSorted rs) := by
  have hInit : MergeInv [] rs := ⟨trivial, fun _ _ h => nomatch h⟩
  exact revCanonical_canonical_reverse _ (merge_fold_spec rs [] hVal hSort hInit).1

theorem mergeSorted_membership (rs : List Range) (hVal : ValidList rs) (hSort : StartsSorted rs)
    (x : Nat) : covered (mergeSorted rs) x ↔ covered rs x := by
  have hInit : MergeInv [] rs := ⟨trivial, fun _ _ h => nomatch h⟩
  have hCov := (merge_fold_spec rs [] hVal hSort hInit).2 x
  simp only [mergeSorted, covered_reverse, hCov, covered, or_false]

theorem mergeSorted_nested_example : mergeSorted [(1, 100), (2, 5), (20, 30)] = [(1, 100)] := rfl

#print axioms covered_append
#print axioms covered_reverse
#print axioms startsSorted_tail
#print axioms startsSorted_le_mem
#print axioms canonical_head_valid
#print axioms canonical_tail
#print axioms canonical_startsSorted
#print axioms canonical_validList
#print axioms canonical_sep_mem
#print axioms canonical_concat
#print axioms revCanonical_canonical_reverse
#print axioms mergeStep_preserves
#print axioms mergeStep_covered
#print axioms merge_fold_spec
#print axioms mergeSorted_canonical
#print axioms mergeSorted_membership
#print axioms mergeSorted_nested_example
end Masque

namespace Masque

/-- Production `slice::partition_point(|&(start, _)| start <= addr)` on `Array Range`. -/
def partitionPointLoop (xs : Array Range) (x lo hi : Nat) : Nat :=
  if h : lo < hi then
    let mid := lo + (hi - lo) / 2
    if hmid : mid < xs.size then
      if xs[mid].1 ≤ x then
        partitionPointLoop xs x (mid + 1) hi
      else
        partitionPointLoop xs x lo mid
    else lo
  else lo
termination_by hi - lo
decreasing_by
  all_goals
    simp_wf
    omega

def partitionPoint (xs : Array Range) (x : Nat) : Nat :=
  partitionPointLoop xs x 0 xs.size

def containsInterval (x : Nat) (xs : Array Range) : Bool :=
  let idx := partitionPoint xs x
  if h : 0 < idx ∧ idx - 1 < xs.size then
    decide (x ≤ xs[idx - 1].2)
  else
    false

theorem startsSorted_get_mono (rs : List Range) (hSort : StartsSorted rs) :
    ∀ i j (hi : i < rs.length) (hj : j < rs.length), i ≤ j → rs[i].1 ≤ rs[j].1 := by
  induction rs with
  | nil =>
    intro i _ hi
    simp at hi
  | cons a t ih =>
    intro i j hi hj hij
    cases i with
    | zero =>
      cases j with
      | zero => exact Nat.le_refl _
      | succ j' =>
        simp at hj
        exact startsSorted_le_mem a t hSort t[j'] (List.getElem_mem hj)
    | succ i' =>
      cases j with
      | zero => omega
      | succ j' =>
        exact ih (startsSorted_tail a t hSort) i' j' (Nat.lt_of_succ_lt_succ hi)
          (Nat.lt_of_succ_lt_succ hj) (Nat.le_of_succ_le_succ hij)

theorem partitionPointLoop_spec (xs : Array Range) (x lo hi : Nat)
    (hSort : StartsSorted xs.toList) (hBound : hi ≤ xs.size) (hLoHi : lo ≤ hi)
    (hLeft : ∀ i, i < lo → ∀ (_ : i < xs.size), xs[i].1 ≤ x)
    (hRight : ∀ i, hi ≤ i → ∀ (_ : i < xs.size), x < xs[i].1) :
    let idx := partitionPointLoop xs x lo hi
    idx ≤ xs.size ∧
    (∀ i, i < idx → ∀ (_ : i < xs.size), xs[i].1 ≤ x) ∧
    (∀ i, idx ≤ i → ∀ (_ : i < xs.size), x < xs[i].1) := by
  generalize hn : hi - lo = n
  induction n using Nat.strongRecOn generalizing lo hi with
  | ind n ih =>
    rw [partitionPointLoop]
    by_cases hlt : lo < hi
    · rw [dite_eq_left_of_eq_true (eq_true hlt)]
      dsimp only
      let mid := lo + (hi - lo) / 2
      have hmid_sz : mid < xs.size := by omega
      have hmid_lo : lo ≤ mid := by omega
      have hmid_hi : mid < hi := by omega
      rw [dite_eq_left_of_eq_true (eq_true hmid_sz)]
      split
      · rename_i hcond
        refine ih (hi - (mid + 1)) (by omega) (mid + 1) hi hBound (by omega) ?_ hRight rfl
        intro i hi_lt hsz
        have hi_le_mid : i ≤ mid := by omega
        have hMono := startsSorted_get_mono xs.toList hSort i mid (by simpa using hsz) (by simpa using hmid_sz) hi_le_mid
        simp only [Array.getElem_toList] at hMono
        exact Nat.le_trans hMono hcond
      · rename_i hcond
        have hgt : x < xs[mid].1 := Nat.lt_of_not_le hcond
        refine ih (mid - lo) (by omega) lo mid (by omega) hmid_lo hLeft ?_ rfl
        intro i hmid_le hsz
        have hMono := startsSorted_get_mono xs.toList hSort mid i (by simpa using hmid_sz) (by simpa using hsz) hmid_le
        simp only [Array.getElem_toList] at hMono
        exact Nat.lt_of_lt_of_le hgt hMono
    · have hEq : lo = hi := by omega
      rw [dite_eq_right_of_eq_false (eq_false hlt)]
      refine ⟨by omega, hLeft, ?_⟩
      intro i hlo hsz
      exact hRight i (by omega) hsz

theorem covered_iff_exists_get (rs : List Range) (x : Nat) :
    covered rs x ↔ ∃ i, ∃ (h : i < rs.length), covers rs[i] x := by
  induction rs with
  | nil => simp [covered]
  | cons a t ih =>
    constructor
    · intro h
      rcases h with ha | ht
      · exact ⟨0, by simp, ha⟩
      · obtain ⟨i, hi, hcov⟩ := ih.mp ht
        exact ⟨i + 1, by simp [hi], hcov⟩
    · rintro ⟨i, hi, hcov⟩
      cases i with
      | zero => exact Or.inl hcov
      | succ i' => exact Or.inr (ih.mpr ⟨i', Nat.lt_of_succ_lt_succ hi, hcov⟩)

theorem canonical_sep_get (rs : List Range) (hCan : Canonical rs) :
    ∀ i j (hi : i < rs.length) (hj : j < rs.length), i < j → rs[i].2 + 1 < rs[j].1 := by
  induction rs with
  | nil =>
    intro i _ hi
    simp at hi
  | cons a t ih =>
    intro i j hi hj hij
    cases i with
    | zero =>
      cases j with
      | zero => omega
      | succ j' =>
        simp at hj
        exact canonical_sep_mem a t hCan t[j'] (List.getElem_mem hj)
    | succ i' =>
      cases j with
      | zero => omega
      | succ j' =>
        exact ih (canonical_tail a t hCan) i' j' (Nat.lt_of_succ_lt_succ hi)
          (Nat.lt_of_succ_lt_succ hj) (Nat.lt_of_succ_lt_succ hij)

theorem containsInterval_iff (xs : Array Range) (hCan : Canonical xs.toList) (x : Nat) :
    containsInterval x xs = true ↔ covered xs.toList x := by
  have hSort := canonical_startsSorted xs.toList hCan
  have hSpec := partitionPointLoop_spec xs x 0 xs.size hSort (Nat.le_refl _) (Nat.zero_le _)
    (fun _ hi _ => nomatch hi) (fun _ hle hsz => by omega)
  rcases hSpec with ⟨hIdxLe, hLeft, hRight⟩
  change partitionPoint xs x ≤ xs.size at hIdxLe
  change ∀ i, i < partitionPoint xs x → ∀ (hsz : i < xs.size), xs[i].1 ≤ x at hLeft
  change ∀ i, partitionPoint xs x ≤ i → ∀ (hsz : i < xs.size), x < xs[i].1 at hRight
  dsimp only [containsInterval]
  constructor
  · intro hTrue
    by_cases hPos : 0 < partitionPoint xs x ∧ partitionPoint xs x - 1 < xs.size
    · rw [dite_eq_left_of_eq_true (eq_true hPos)] at hTrue
      simp only [decide_eq_true_eq] at hTrue
      have hStart : xs[partitionPoint xs x - 1].1 ≤ x := hLeft (partitionPoint xs x - 1) (by omega) hPos.2
      rw [covered_iff_exists_get]
      exact ⟨partitionPoint xs x - 1, by simpa using hPos.2, by simpa [Array.getElem_toList] using hStart, by simpa [Array.getElem_toList] using hTrue⟩
    · rw [dite_eq_right_of_eq_false (eq_false hPos)] at hTrue
      cases hTrue
  · intro hCov
    rw [covered_iff_exists_get] at hCov
    obtain ⟨j, hjLen, hjCov⟩ := hCov
    have hjSz : j < xs.size := by simpa using hjLen
    have hjLt : j < partitionPoint xs x := by
      by_cases hjGe : partitionPoint xs x ≤ j
      · have := hRight j hjGe hjSz
        have hj1 := hjCov.1
        simp only [Array.getElem_toList] at hj1
        omega
      · omega
    have hPos : 0 < partitionPoint xs x ∧ partitionPoint xs x - 1 < xs.size := ⟨by omega, by omega⟩
    rw [dite_eq_left_of_eq_true (eq_true hPos)]
    simp only [decide_eq_true_eq]
    by_cases hjLast : j = partitionPoint xs x - 1
    · have hj2 := hjCov.2
      simp only [Array.getElem_toList, hjLast] at hj2
      exact hj2
    · have hjStrict : j < partitionPoint xs x - 1 := by omega
      have hSep := canonical_sep_get xs.toList hCan j (partitionPoint xs x - 1) hjLen (by simpa using hPos.2) hjStrict
      have hStart : xs[partitionPoint xs x - 1].1 ≤ x := hLeft (partitionPoint xs x - 1) (by omega) hPos.2
      have hj2 := hjCov.2
      simp only [Array.getElem_toList] at hSep hj2
      omega

#print axioms startsSorted_get_mono
#print axioms partitionPointLoop_spec
#print axioms covered_iff_exists_get
#print axioms canonical_sep_get
#print axioms containsInterval_iff
end Masque

namespace Masque

/-- Production two-cursor intersection over two canonical interval lists. -/
def intersectTwoCursor : List Range → List Range → List Range
  | [], _ => []
  | _, [] => []
  | a :: as, b :: bs =>
    let lo := max a.1 b.1
    let hi := min a.2 b.2
    let tail :=
      if a.2 < b.2 then
        intersectTwoCursor as (b :: bs)
      else
        intersectTwoCursor (a :: as) bs
    if lo ≤ hi then (lo, hi) :: tail else tail
termination_by xs ys => xs.length + ys.length

theorem intersectTwoCursor_mem_bounds (a b : List Range)
    (ha : Canonical a) (hb : Canonical b) (r : Range) (hr : r ∈ intersectTwoCursor a b) :
    r.1 ≤ r.2 ∧ (∀ la ra, a = la :: ra → la.1 ≤ r.1) ∧ (∀ lb rb, b = lb :: rb → lb.1 ≤ r.1) := by
  match a, b with
  | [], _ =>
    simp [intersectTwoCursor] at hr
  | _ :: _, [] =>
    simp [intersectTwoCursor] at hr
  | ha0 :: ta, hb0 :: tb =>
    unfold intersectTwoCursor at hr
    dsimp only at hr
    by_cases hcmp : ha0.2 < hb0.2
    · have haTail := canonical_tail ha0 ta ha
      simp only [hcmp, ↓reduceIte] at hr
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte, List.mem_cons] at hr
        rcases hr with rfl | hrTail
        · refine ⟨hnonempty, ?_, ?_⟩
          · intro _ _ hEq; cases hEq; exact Nat.le_max_left _ _
          · intro _ _ hEq; cases hEq; exact Nat.le_max_right _ _
        · have ih := intersectTwoCursor_mem_bounds ta (hb0 :: tb) haTail hb r hrTail
          refine ⟨ih.1, ?_, ih.2.2⟩
          intro _ _ hEq
          cases hEq
          cases ta with
          | nil => simp [intersectTwoCursor] at hrTail
          | cons a1 as1 =>
            have ha01 := canonical_head_valid ha0 (a1 :: as1) ha
            have haSep : ha0.2 + 1 < a1.1 := canonical_sep_mem ha0 (a1 :: as1) ha a1 (by simp)
            have ha1 := ih.2.1 a1 as1 rfl
            omega
      · simp only [hnonempty, ↓reduceIte] at hr
        have ih := intersectTwoCursor_mem_bounds ta (hb0 :: tb) haTail hb r hr
        refine ⟨ih.1, ?_, ih.2.2⟩
        intro _ _ hEq
        cases hEq
        cases ta with
        | nil => simp [intersectTwoCursor] at hr
        | cons a1 as1 =>
          have ha01 := canonical_head_valid ha0 (a1 :: as1) ha
          have haSep : ha0.2 + 1 < a1.1 := canonical_sep_mem ha0 (a1 :: as1) ha a1 (by simp)
          have ha1 := ih.2.1 a1 as1 rfl
          omega
    · have hbTail := canonical_tail hb0 tb hb
      simp only [hcmp, ↓reduceIte] at hr
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte, List.mem_cons] at hr
        rcases hr with rfl | hrTail
        · refine ⟨hnonempty, ?_, ?_⟩
          · intro _ _ hEq; cases hEq; exact Nat.le_max_left _ _
          · intro _ _ hEq; cases hEq; exact Nat.le_max_right _ _
        · have ih := intersectTwoCursor_mem_bounds (ha0 :: ta) tb ha hbTail r hrTail
          refine ⟨ih.1, ih.2.1, ?_⟩
          intro _ _ hEq
          cases hEq
          cases tb with
          | nil => simp [intersectTwoCursor] at hrTail
          | cons b1 bs1 =>
            have hb01 := canonical_head_valid hb0 (b1 :: bs1) hb
            have hbSep : hb0.2 + 1 < b1.1 := canonical_sep_mem hb0 (b1 :: bs1) hb b1 (by simp)
            have hb1 := ih.2.2 b1 bs1 rfl
            omega
      · simp only [hnonempty, ↓reduceIte] at hr
        have ih := intersectTwoCursor_mem_bounds (ha0 :: ta) tb ha hbTail r hr
        refine ⟨ih.1, ih.2.1, ?_⟩
        intro _ _ hEq
        cases hEq
        cases tb with
        | nil => simp [intersectTwoCursor] at hr
        | cons b1 bs1 =>
          have hb01 := canonical_head_valid hb0 (b1 :: bs1) hb
          have hbSep : hb0.2 + 1 < b1.1 := canonical_sep_mem hb0 (b1 :: bs1) hb b1 (by simp)
          have hb1 := ih.2.2 b1 bs1 rfl
          omega
termination_by a.length + b.length

theorem canonical_cons_sep (r : Range) (tail : List Range) (hr : r.1 ≤ r.2)
    (hCan : Canonical tail) (hSep : ∀ t ∈ tail, r.2 + 1 < t.1) :
    Canonical (r :: tail) := by
  cases tail with
  | nil => exact hr
  | cons t ts => exact ⟨hr, hSep t (by simp), hCan⟩

theorem intersectTwoCursor_canonical (a b : List Range) (ha : Canonical a) (hb : Canonical b) :
    Canonical (intersectTwoCursor a b) := by
  match a, b with
  | [], _ => simp [intersectTwoCursor]; trivial
  | _ :: _, [] => simp [intersectTwoCursor]; trivial
  | ha0 :: ta, hb0 :: tb =>
    unfold intersectTwoCursor
    dsimp only
    by_cases hcmp : ha0.2 < hb0.2
    · have haTail := canonical_tail ha0 ta ha
      have hTailCan := intersectTwoCursor_canonical ta (hb0 :: tb) haTail hb
      simp only [hcmp, ↓reduceIte]
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte]
        refine canonical_cons_sep _ _ hnonempty hTailCan ?_
        intro t ht
        have htBound := intersectTwoCursor_mem_bounds ta (hb0 :: tb) haTail hb t ht
        cases ta with
        | nil => simp [intersectTwoCursor] at ht
        | cons a1 as1 =>
          have haSep : ha0.2 + 1 < a1.1 := canonical_sep_mem ha0 (a1 :: as1) ha a1 (by simp)
          have htGe := htBound.2.1 a1 as1 rfl
          omega
      · simp only [hnonempty, ↓reduceIte]
        exact hTailCan
    · have hbTail := canonical_tail hb0 tb hb
      have hTailCan := intersectTwoCursor_canonical (ha0 :: ta) tb ha hbTail
      simp only [hcmp, ↓reduceIte]
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte]
        refine canonical_cons_sep _ _ hnonempty hTailCan ?_
        intro t ht
        have htBound := intersectTwoCursor_mem_bounds (ha0 :: ta) tb ha hbTail t ht
        cases tb with
        | nil => simp [intersectTwoCursor] at ht
        | cons b1 bs1 =>
          have hbSep : hb0.2 + 1 < b1.1 := canonical_sep_mem hb0 (b1 :: bs1) hb b1 (by simp)
          have htGe := htBound.2.2 b1 bs1 rfl
          omega
      · simp only [hnonempty, ↓reduceIte]
        exact hTailCan
termination_by a.length + b.length

theorem intersectTwoCursor_membership (a b : List Range) (ha : Canonical a) (hb : Canonical b)
    (x : Nat) : covered (intersectTwoCursor a b) x ↔ covered a x ∧ covered b x := by
  match a, b with
  | [], _ => simp [intersectTwoCursor, covered]
  | _ :: _, [] => simp [intersectTwoCursor, covered]
  | ha0 :: ta, hb0 :: tb =>
    unfold intersectTwoCursor
    dsimp only
    by_cases hcmp : ha0.2 < hb0.2
    · have haTail := canonical_tail ha0 ta ha
      have ih := intersectTwoCursor_membership ta (hb0 :: tb) haTail hb x
      have hDisjoint : ¬ (covers ha0 x ∧ covered tb x) := by
        rintro ⟨ha0x, htbx⟩
        rw [covered_iff_exists_get] at htbx
        obtain ⟨j, hjLen, hjCov⟩ := htbx
        have hjSep := canonical_sep_mem hb0 tb hb tb[j] (List.getElem_mem hjLen)
        have h1 := ha0x.2
        have h2 := hjCov.1
        omega
      simp only [hcmp, ↓reduceIte]
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte, covered, ih, covers]
        constructor
        · rintro (⟨h1, h2⟩ | ⟨hta, htb⟩)
          · exact ⟨Or.inl ⟨by omega, by omega⟩, Or.inl ⟨by omega, by omega⟩⟩
          · exact ⟨Or.inr hta, htb⟩
        · rintro ⟨ha0x | htax, hb0x | htbx⟩
          · exact Or.inl ⟨by omega, by omega⟩
          · exact False.elim (hDisjoint ⟨ha0x, htbx⟩)
          · exact Or.inr ⟨htax, Or.inl hb0x⟩
          · exact Or.inr ⟨htax, Or.inr htbx⟩
      · simp only [hnonempty, ↓reduceIte, ih, covered, covers]
        constructor
        · intro ⟨hta, htb⟩
          exact ⟨Or.inr hta, htb⟩
        · rintro ⟨ha0x | htax, hb0x | htbx⟩
          · have h1 := ha0x.1; have h2 := ha0x.2; have h3 := hb0x.1; have h4 := hb0x.2
            omega
          · exact False.elim (hDisjoint ⟨ha0x, htbx⟩)
          · exact ⟨htax, Or.inl hb0x⟩
          · exact ⟨htax, Or.inr htbx⟩
    · have hbTail := canonical_tail hb0 tb hb
      have ih := intersectTwoCursor_membership (ha0 :: ta) tb ha hbTail x
      have hDisjoint : ¬ (covered ta x ∧ covers hb0 x) := by
        rintro ⟨htax, hb0x⟩
        rw [covered_iff_exists_get] at htax
        obtain ⟨i, hiLen, hiCov⟩ := htax
        have hiSep := canonical_sep_mem ha0 ta ha ta[i] (List.getElem_mem hiLen)
        have h1 := hb0x.2
        have h2 := hiCov.1
        omega
      simp only [hcmp, ↓reduceIte]
      by_cases hnonempty : max ha0.1 hb0.1 ≤ min ha0.2 hb0.2
      · simp only [hnonempty, ↓reduceIte, covered, ih, covers]
        constructor
        · rintro (⟨h1, h2⟩ | ⟨hta, htb⟩)
          · exact ⟨Or.inl ⟨by omega, by omega⟩, Or.inl ⟨by omega, by omega⟩⟩
          · exact ⟨hta, Or.inr htb⟩
        · rintro ⟨ha0x | htax, hb0x | htbx⟩
          · exact Or.inl ⟨by omega, by omega⟩
          · exact Or.inr ⟨Or.inl ha0x, htbx⟩
          · exact False.elim (hDisjoint ⟨htax, hb0x⟩)
          · exact Or.inr ⟨Or.inr htax, htbx⟩
      · simp only [hnonempty, ↓reduceIte, ih, covered, covers]
        constructor
        · intro ⟨hta, htb⟩
          exact ⟨hta, Or.inr htb⟩
        · rintro ⟨ha0x | htax, hb0x | htbx⟩
          · have h1 := ha0x.1; have h2 := ha0x.2; have h3 := hb0x.1; have h4 := hb0x.2
            omega
          · exact ⟨Or.inl ha0x, htbx⟩
          · exact False.elim (hDisjoint ⟨htax, hb0x⟩)
          · exact ⟨Or.inr htax, htbx⟩
termination_by a.length + b.length

#print axioms intersectTwoCursor_mem_bounds
#print axioms canonical_cons_sep
#print axioms intersectTwoCursor_canonical
#print axioms intersectTwoCursor_membership
end Masque
