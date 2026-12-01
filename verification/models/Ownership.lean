import Std

namespace Masque

/-- Heap slot and reverse lookup must agree for every key and index. -/
def Indexed (slots : Nat → Option Nat) (positions : Nat → Option Nat) :=
  ∀ k i, slots i = some k ↔ positions k = some i

def exchange (i j k : Nat) := if k = i then j else if k = j then i else k

theorem exchange_twice (i j k : Nat) : exchange i j (exchange i j k) = k := by
  by_cases a : k = i <;> by_cases b : k = j <;> simp_all [exchange]

theorem heap_swap_indices (slots positions : Nat → Option Nat) (i j : Nat)
    (h : Indexed slots positions) :
    Indexed (fun k => slots (exchange i j k)) (fun k => (positions k).map (exchange i j)) := by
  intro key idx
  change slots (exchange i j idx) = some key ↔ (positions key).map (exchange i j) = some idx
  rw [h key (exchange i j idx)]
  cases hp : positions key with
  | none => simp
  | some k =>
    simp only [Option.map_some, Option.some.injEq]
    constructor
    · intro hk
      rw [hk, exchange_twice]
    · intro hk
      rw [← hk, exchange_twice]

theorem unique_heap_position (slots positions : Nat → Option Nat) (h : Indexed slots positions)
    (a : slots i = some k) (b : slots j = some k) : i = j := by
  have x := (h k i).mp a
  have y := (h k j).mp b
  simp_all

def releaseOwned (owner : Option Nat) (requester : Nat) : Option Nat :=
  if owner = some requester then none else owner

theorem stale_release_preserves_owner (live stale : Nat) (distinct : live ≠ stale) :
    releaseOwned (some live) stale = some live := by simp [releaseOwned, distinct]

theorem charge_release (used amount limit : Nat) (admitted : used + amount ≤ limit) :
    used + amount ≤ limit ∧ used + amount - amount = used := by omega

/-- A node publishes one prepared component at a time. The published prefix
    can be observed. Failed preparation has no component to publish. -/
def publishPrefix (old fresh : Nat → Nat) (count i : Nat) :=
  if i < count then fresh i else old i

theorem failed_prepare (old fresh : Nat → Nat) : publishPrefix old fresh 0 = old := by
  funext i
  simp [publishPrefix]

theorem publication_window (old fresh : Nat → Nat) (n i : Nat) :
    (i < n → publishPrefix old fresh n i = fresh i) ∧
    (n ≤ i → publishPrefix old fresh n i = old i) := by simp [publishPrefix]; omega

def deployNode (fleet : Nat → Nat) (node revision : Nat) (i : Nat) :=
  if i = node then revision else fleet i

theorem rollback_one_node (fleet : Nat → Nat) (node rev : Nat) :
    deployNode (deployNode fleet node rev) node (fleet node) = fleet := by
  funext i
  by_cases h : i = node <;> simp_all [deployNode]

#print axioms exchange_twice
#print axioms heap_swap_indices
#print axioms unique_heap_position
#print axioms stale_release_preserves_owner
#print axioms charge_release
#print axioms failed_prepare
#print axioms publication_window
#print axioms rollback_one_node
end Masque

namespace Masque

def setAt (map : Nat → Option Nat) (atKey : Nat) (value : Option Nat) (key : Nat) :=
  if key = atKey then value else map key

/-- Insert into an unused tail slot and publish its reverse entry. -/
theorem heap_insert_indices (slots positions : Nat → Option Nat) (i key : Nat)
    (indexed : Indexed slots positions) (free : slots i = none) (fresh : positions key = none) :
    Indexed (setAt slots i (some key)) (setAt positions key (some i)) := by
  intro k j
  by_cases hk : k = key
  · subst k
    by_cases hj : j = i
    · simp [setAt, hj]
    · have absent : slots j ≠ some key := by
        intro h
        have := (indexed key j).mp h
        simp_all
      simp [setAt, hj, Ne.symm hj, absent]
  · by_cases hj : j = i
    · subst j
      have absent : positions k ≠ some i := by
        intro h
        have := (indexed k i).mpr h
        simp_all
      simp [setAt, hk, Ne.symm hk, absent]
    · simpa [setAt, hk, hj] using indexed k j

/-- Sift repairs compose swaps. Cancellation swaps the removed key to the
    tail, then deletes this matching pair of entries. -/
theorem heap_delete_indices (slots positions : Nat → Option Nat) (i key : Nat)
    (indexed : Indexed slots positions) (present : slots i = some key) :
    Indexed (setAt slots i none) (setAt positions key none) := by
  have back := (indexed key i).mp present
  intro k j
  by_cases hk : k = key
  · subst k
    by_cases hj : j = i
    · simp [setAt, hj]
    · have absent : slots j ≠ some key := by
        intro h
        have unique := (indexed key j).mp h
        rw [back] at unique
        exact hj (Option.some.inj unique).symm
      simp [setAt, hj, absent]
  · by_cases hj : j = i
    · subst j
      have absent : positions k ≠ some i := by
        intro h
        have unique := (indexed k i).mpr h
        rw [present] at unique
        exact hk (Option.some.inj unique).symm
      simp [setAt, hk, absent]
    · simpa [setAt, hk, hj] using indexed k j

structure Lease where
  owner : Nat
  extra : Nat
deriving DecidableEq

/-- A present lease has one reference plus its overlap count. The roster
    reservation and the currently live owner can differ during reload. -/
def claimPinned (reservation : Option Nat) (who : Nat) (live : Option Lease) :
    Option Lease := do
  if reservation != some who then none else
    match live with
    | none => some ⟨who, 0⟩
    | some old => if old.owner = who then some ⟨who, old.extra + 1⟩ else none

def dropLease (live : Lease) : Option Lease :=
  match live.extra with
  | 0 => none
  | n+1 => some ⟨live.owner, n⟩

theorem pinned_overlap_release (who n : Nat) :
    (claimPinned (some who) who (some ⟨who, n⟩)).bind dropLease = some ⟨who, n⟩ := by
  simp [claimPinned, dropLease]

theorem pinned_owner_isolation (live newcomer n : Nat) (h : live ≠ newcomer) :
    claimPinned (some newcomer) newcomer (some ⟨live, n⟩) = none := by
  simp [claimPinned, h]

theorem final_lease_release (owner : Nat) : dropLease ⟨owner, 0⟩ = none := rfl

#print axioms heap_insert_indices
#print axioms heap_delete_indices
#print axioms pinned_overlap_release
#print axioms pinned_owner_isolation
#print axioms final_lease_release
end Masque
