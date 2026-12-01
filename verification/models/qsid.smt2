; RFC 9297 section 2.1. The application maps QSID to client bidi stream ID.
(set-logic QF_LIA)
(declare-const q Int)
(assert (and (<= 0 q) (< q 1152921504606846976)))
(check-sat)
(assert (not (and (<= 0 (* 4 q)) (< (* 4 q) 4611686018427387904))))
(check-sat)
