import Std

namespace Masque

structure Stream where
  requestOpen : Bool
  responseOpen : Bool
  queued : Nat
  serialized : Nat
  accepted : Nat
deriving DecidableEq

inductive Action where
  | requestFin | requestReset | stopReceived | closeResponse | idleTimeout
  | enqueue | serialize | accept
deriving DecidableEq

def step (s : Stream) : Action → Stream
  | .requestFin | .requestReset => { s with requestOpen := false }
  | .stopReceived => s
  | .closeResponse => { s with responseOpen := false, queued := 0 }
  | .idleTimeout => { s with queued := 0, requestOpen := false, responseOpen := false }
  | .enqueue => if s.responseOpen then { s with queued := s.queued + 1 } else s
  | .serialize => if s.queued > 0 then
      { s with queued := s.queued - 1, serialized := s.serialized + 1 } else s
  | .accept => if s.serialized > 0 then
      { s with serialized := s.serialized - 1, accepted := s.accepted + 1 } else s

def Safe (s : Stream) := s.responseOpen = false → s.queued = 0

theorem safe_step (s : Stream) (a : Action) (h : Safe s) : Safe (step s a) := by
  cases a <;> simp_all [Safe, step] <;> split <;> simp_all

theorem safe_trace (s : Stream) (events : List Action) (h : Safe s) :
    Safe (events.foldl step s) := by
  induction events generalizing s with
  | nil => exact h
  | cons a rest ih => exact ih (step s a) (safe_step s a h)

theorem reset_only_request (s : Stream) : (step s .requestReset).responseOpen = s.responseOpen := rfl

theorem other_stream (states : Nat → Stream) (i j : Nat) (a : Action) (h : i ≠ j) :
    (fun k => if k = i then step (states k) a else states k) j = states j := by simp [Ne.symm h]

/-- After cancellation, rank counts outstanding cleanup obligations. Fair
    service and external completion must eventually retire one obligation at
    each positive rank. This assumption allows arbitrarily many stutters. -/
theorem eventually_released (rank : Nat → Nat)
    (progress : ∀ i, 0 < rank i → ∃ j, i < j ∧ rank j < rank i)
    (i : Nat) : ∃ j, i ≤ j ∧ rank j = 0 := by
  generalize hn : rank i = n
  induction n using Nat.strongRecOn generalizing i with
  | ind n ih =>
    by_cases hz : n = 0
    · exact ⟨i, Nat.le_refl i, hn.trans hz⟩
    · obtain ⟨k, hk, hdec⟩ := progress i (by omega)
      obtain ⟨j, hj, hzero⟩ := ih (rank k) (by omega) k rfl
      exact ⟨j, by omega, hzero⟩

theorem chunk_invariance (consume : σ → UInt8 → σ) (s : σ) (xs ys : List UInt8) :
    (xs ++ ys).foldl consume s = ys.foldl consume (xs.foldl consume s) :=
  List.foldl_append

theorem adjacent_union (lo hi lo' hi' x : Nat)
    (ordered : lo ≤ lo') (touch : lo' ≤ hi + 1) :
    (lo ≤ x ∧ x ≤ max hi hi') ↔ (lo ≤ x ∧ x ≤ hi) ∨ (lo' ≤ x ∧ x ≤ hi') := by omega

theorem intersect_range (a b c d x : Nat) :
    (max a c ≤ x ∧ x ≤ min b d) ↔ (a ≤ x ∧ x ≤ b) ∧ (c ≤ x ∧ x ≤ d) := by omega

#print axioms safe_step
#print axioms safe_trace
#print axioms reset_only_request
#print axioms other_stream
#print axioms eventually_released
#print axioms chunk_invariance
#print axioms adjacent_union
#print axioms intersect_range
end Masque

namespace Masque
inductive Association where
  | unknown | closed | ordinary | pending | active
deriving Repr, DecidableEq

inductive Input where
  | drop | abortRequest | decodeContext
deriving Repr, DecidableEq

def native : Association → Bool → Input
  | .unknown, _ | .closed, _ => .drop
  | .ordinary, _ => .abortRequest
  | .active, true => .drop
  | .active, false | .pending, _ => .decodeContext

theorem ordinary_input (unread : Bool) : native .ordinary unread = .abortRequest := rfl
#print axioms ordinary_input
end Masque

namespace Masque

inductive SendPhase where
  | ready | sending | dataSent | terminal
deriving DecidableEq

inductive ResetDuty where
  | required | mayDefer | none
deriving DecidableEq

/-- Receipt records a transport obligation. The transport may already have
    queued RESET_STREAM when the application first observes STOP_SENDING. -/
def onStop : SendPhase → ResetDuty
  | .ready | .sending => .required
  | .dataSent => .mayDefer
  | .terminal => .none

theorem stop_before_fin (p : SendPhase) (h : p = .ready ∨ p = .sending) :
    onStop p = .required := by rcases h with h | h <;> simp [h, onStop]

theorem stop_after_fin : onStop .dataSent = .mayDefer := rfl

theorem stop_independent_of_cleanup (s : Stream) : step s .stopReceived = s := rfl

theorem close_keeps_serialized (s : Stream) :
    (step s .closeResponse).serialized = s.serialized := rfl

theorem idle_timeout_keeps_serialized (s : Stream) :
    (step s .idleTimeout).serialized = s.serialized := rfl

#print axioms stop_before_fin
#print axioms stop_after_fin
#print axioms stop_independent_of_cleanup
#print axioms close_keeps_serialized
#print axioms idle_timeout_keeps_serialized
end Masque

/-- Finite projection consumed by the Rust BFS correspondence check.
    Omit stutters and apply the two-ID bound only at the model boundary. -/
def main : IO Unit := do
  for request in [false, true] do
    for response in [false, true] do
      for q in [:3] do
        for s in [:3] do
          for k in [:3] do
            let before : Masque.Stream := ⟨request, response, q, s, k⟩
            for a in [Masque.Action.requestFin, .requestReset, .stopReceived, .closeResponse,
                      .idleTimeout, .enqueue, .serialize, .accept] do
              let after := Masque.step before a
              if after != before && after.queued + after.serialized + after.accepted ≤ 2 then
                IO.println s!"edge {request} {response} {q} {s} {k} {after.requestOpen} {after.responseOpen} {after.queued} {after.serialized} {after.accepted}"

namespace Masque

/-- A shutdown rank for a single stream. Serializing decreases the weight of
    a queued datagram. Accepted datagrams have no remaining queue obligation. -/
def drainRank (s : Stream) : Nat :=
  (if s.requestOpen then 1 else 0) + (if s.responseOpen then 1 else 0) +
  2 * s.queued + s.serialized

def Released (s : Stream) : Prop :=
  s.requestOpen = false ∧ s.responseOpen = false ∧ s.queued = 0 ∧ s.serialized = 0

theorem zero_iff_released (s : Stream) : drainRank s = 0 ↔ Released s := by
  rcases s with ⟨r, w, q, p, k⟩
  cases r <;> cases w <;> simp [drainRank, Released] <;> omega

theorem cleanup_nonincreasing (s : Stream) (a : Action) (h : a ≠ .enqueue) :
    drainRank (step s a) ≤ drainRank s := by
  rcases s with ⟨r, w, q, p, k⟩
  by_cases hq : q > 0 <;> by_cases hp : p > 0 <;>
    cases a <;> cases r <;> cases w <;> simp_all [drainRank, step] <;> omega

/-- An enabled action actually serviced after shutdown makes strict progress. -/
def Services (s : Stream) : Action → Prop
  | .requestFin | .requestReset => s.requestOpen = true
  | .closeResponse => s.responseOpen = true ∨ s.queued > 0
  | .idleTimeout => s.requestOpen = true ∨ s.responseOpen = true ∨ s.queued > 0
  | .serialize => s.queued > 0
  | .accept => s.serialized > 0
  | _ => False

theorem service_decreases (s : Stream) (a : Action) (h : Services s a) :
    drainRank (step s a) < drainRank s := by
  rcases s with ⟨r, w, q, p, k⟩
  cases a <;> cases r <;> cases w <;> simp_all [Services, drainRank, step] <;> omega

/-- Start at the committed cancellation/timeout. Admission has stopped.
    At positive rank fair scheduling and external completion eventually
    service an enabled action of this stream. Other streams may stutter. -/
theorem cleanup_eventually_releases (s : Nat → Stream) (action : Nat → Action)
    (trace : ∀ k, s (k+1) = step (s k) (action k))
    (closedAdmission : ∀ k, action k ≠ .enqueue)
    (fair : ∀ k, 0 < drainRank (s k) → ∃ j, k ≤ j ∧ Services (s j) (action j))
    (i : Nat) : ∃ j, i ≤ j ∧ Released (s j) := by
  have anti : ∀ {a b : Nat}, a ≤ b → drainRank (s b) ≤ drainRank (s a) := by
    intro a b hab
    induction hab with
    | refl => exact Nat.le_refl _
    | @step n _ ih =>
      rw [trace n]
      exact Nat.le_trans (cleanup_nonincreasing _ _ (closedAdmission n)) ih
  have progress : ∀ k, 0 < drainRank (s k) → ∃ j, k < j ∧ drainRank (s j) < drainRank (s k) := by
    intro k positive
    obtain ⟨j, hkj, served⟩ := fair k positive
    refine ⟨j+1, by omega, ?_⟩
    rw [trace j]
    exact Nat.lt_of_lt_of_le (service_decreases _ _ served) (anti hkj)
  obtain ⟨j, hij, zero⟩ := eventually_released _ progress i
  exact ⟨j, hij, (zero_iff_released _).mp zero⟩

/-- Actions under local shard or kernel control; none wait on peer frames. -/
def LocalAction : Action → Prop
  | .closeResponse | .idleTimeout | .serialize | .accept => True
  | _ => False

theorem local_service_exists (s : Stream) (h : 0 < drainRank s) :
    ∃ a, LocalAction a ∧ Services s a := by
  rcases s with ⟨r, w, q, p, k⟩
  by_cases hq : r = true ∨ w = true ∨ q > 0
  · exact ⟨.idleTimeout, trivial, by simp [Services, hq]⟩
  · refine ⟨.accept, trivial, ?_⟩
    simp only [not_or, Bool.not_eq_true, Nat.not_lt, Nat.le_zero] at hq
    rcases hq with ⟨rfl, rfl, rfl⟩
    simp only [drainRank] at h
    simp only [Services]
    simp at h
    omega

/-- Even if the peer never sends FIN, RESET, or STOP_SENDING, local idle
    timeout and kernel drain eventually release every stream once admission stops. -/
theorem silent_peer_eventually_releases (s : Nat → Stream) (action : Nat → Action)
    (trace : ∀ k, s (k+1) = step (s k) (action k))
    (closedAdmission : ∀ k, action k ≠ .enqueue)
    (localFair : ∀ k, 0 < drainRank (s k) →
        ∃ j, k ≤ j ∧ LocalAction (action j) ∧ Services (s j) (action j))
    (i : Nat) : ∃ j, i ≤ j ∧ Released (s j) :=
  cleanup_eventually_releases s action trace closedAdmission
    (fun k pos => let ⟨j, hkj, _, served⟩ := localFair k pos; ⟨j, hkj, served⟩) i

#print axioms zero_iff_released
#print axioms cleanup_nonincreasing
#print axioms service_decreases
#print axioms cleanup_eventually_releases
#print axioms local_service_exists
#print axioms silent_peer_eventually_releases
end Masque
