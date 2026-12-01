import Std

namespace Masque

/-- Every legal QSID maps to a representable QUIC client bidi stream ID. -/
theorem qsid_stream_bound (q : Nat) (legal : q < 2 ^ 60) : 4 * q < 2 ^ 62 := by
  omega

#print axioms qsid_stream_bound
end Masque
