import Std

namespace Masque

abbrev Range := Nat × Nat

def covers (r : Range) (x : Nat) := r.1 ≤ x ∧ x ≤ r.2

def covered : List Range → Nat → Prop
  | [], _ => False
  | r :: tail, x => covers r x ∨ covered tail x

theorem covered_append (l r : List Range) (x : Nat) :
    covered (l ++ r) x ↔ covered l x ∨ covered r x := by
  induction l with
  | nil => simp [covered]
  | cons h t ih => simp [covered, ih, or_assoc]

/-- A right-fold membership model. The production canonical left scan can merge more cells. -/
def insertRange (r : Range) : List Range → List Range
  | [] => [r]
  | h :: t => if r.1 ≤ h.1 ∧ h.1 ≤ r.2 + 1 then
      (r.1, max r.2 h.2) :: t else r :: h :: t

theorem inserted_membership (r : Range) (rs : List Range) (x : Nat) :
    covered (insertRange r rs) x ↔ covers r x ∨ covered rs x := by
  cases rs with
  | nil => simp [insertRange, covered]
  | cons h t =>
    by_cases touch : r.1 ≤ h.1 ∧ h.1 ≤ r.2 + 1
    · by_cases inTail : covered t x
      · simp [insertRange, touch, covered, inTail]
      · simp [insertRange, touch, covered, covers, inTail]; omega
    · simp [insertRange, touch, covered]

theorem merged_membership (rs : List Range) (x : Nat) :
    covered (rs.foldr insertRange []) x ↔ covered rs x := by
  induction rs with
  | nil => rfl
  | cons h t ih =>
    simp only [List.foldr_cons, inserted_membership, ih]
    simp [covered]

/-- Binary lookup is valid for any search-tree decomposition with all left
    ends below the pivot and all right starts above it. -/
inductive RangeIndex where
  | empty
  | node (left : RangeIndex) (pivot : Range) (right : RangeIndex)

def contents : RangeIndex → List Range
  | .empty => []
  | .node l r h => contents l ++ r :: contents h

def search (x : Nat) : RangeIndex → Bool
  | .empty => false
  | .node l r h => if x < r.1 then search x l else if r.2 < x then search x h else true

def ordered : RangeIndex → Prop
  | .empty => True
  | .node l r h => r.1 ≤ r.2 ∧ ordered l ∧ ordered h ∧
    (∀ x, covered (contents l) x → x < r.1) ∧ (∀ x, covered (contents h) x → r.2 < x)

theorem search_membership (tree : RangeIndex) (x : Nat) (valid : ordered tree) :
    search x tree = true ↔ covered (contents tree) x := by
  induction tree with
  | empty => simp [search, covered, contents]
  | node l r h il ih =>
    obtain ⟨hr, hl, hh, before, after⟩ := valid
    have left := il hl
    have right := ih hh
    have lb := before x
    have rb := after x
    simp only [contents, covered_append, covered, covers]
    by_cases low : x < r.1
    · have absent : ¬ covered (contents h) x := by intro hit; have := rb hit; omega
      simp [search, low, left, absent, Nat.not_le_of_lt low]
    · by_cases high : r.2 < x
      · have absent : ¬ covered (contents l) x := by intro hit; have := lb hit; omega
        simp [search, low, high, right, absent, Nat.not_le_of_lt high]
      · have h₁ : r.1 ≤ x := by omega
        have h₂ : x ≤ r.2 := by omega
        simp [search, low, high, h₁, h₂]

#print axioms covered_append
#print axioms inserted_membership
#print axioms merged_membership
#print axioms search_membership
end Masque

namespace Masque

def overlap (a b : Range) : Range := (max a.1 b.1, min a.2 b.2)

theorem overlap_covers (a b : Range) (x : Nat) :
    covers (overlap a b) x ↔ covers a x ∧ covers b x := by
  simp only [covers, overlap]
  omega

theorem overlaps_with_one (a : Range) (rs : List Range) (x : Nat) :
    covered (rs.map (overlap a)) x ↔ covers a x ∧ covered rs x := by
  induction rs with
  | nil => simp [covered]
  | cons h t ih => simp [covered, overlap_covers, ih, and_or_left]

theorem intersection_membership (ls rs : List Range) (x : Nat) :
    covered (ls.flatMap (fun a => rs.map (overlap a))) x ↔
    covered ls x ∧ covered rs x := by
  induction ls with
  | nil => simp [covered]
  | cons h t ih =>
    simp [covered, covered_append, overlaps_with_one, ih, or_and_right]

#print axioms overlap_covers
#print axioms overlaps_with_one
#print axioms intersection_membership
end Masque
