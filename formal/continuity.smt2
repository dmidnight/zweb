; Counterexample checks over mathematical integers. Each pair first admits the
; fault under a weakened rule and then checks the specified invariant.
(set-logic QF_LIA)

; Backup v is stale. An issued grant carries the old duty + recovery epochs.
; In the original history the duty was revoked before the store was lost.
(declare-const saved Int)
(declare-const grantDuty Int)
(declare-const grantRecovery Int)
(declare-const restoredRecovery Int)
(declare-const revoked Int)
(assert (and (>= saved 0) (>= grantRecovery 0) (= grantDuty saved) (> revoked saved)))
(define-fun worksAfterRestore () Bool
  (and (= saved grantDuty) (= grantRecovery restoredRecovery)))
(push)
(assert worksAfterRestore)
(check-sat) ; sat with local duty check and reused recovery epoch
(assert (> restoredRecovery grantRecovery))
(check-sat) ; unsat after external fencing
(pop)

; Simultaneous use of a single exclusive duty. Ignore unrelated duties.
(declare-const t Int)
(declare-const from Int)
(declare-const until Int)
(declare-const incumbentTermEnd Int)
(declare-const suspendFrom Int)
(declare-const resumeAt Int)
(define-fun acting () Bool (and (<= from t) (< t until)))
(define-fun incumbent () Bool
  (and (< t incumbentTermEnd) (or (< t suspendFrom) (>= t resumeAt))))
(push)
(assert (and (< from until) (< suspendFrom resumeAt) acting incumbent))
(check-sat) ; sat with an independently scheduled suspension
(assert (and (<= suspendFrom from) (>= resumeAt until)))
(check-sat) ; unsat when the suspension covers the acting interval
(pop)

; Concurrent overbooking of one resource bucket, assuming no refund or resize.
(declare-const available Int)
(declare-const a Int)
(declare-const b Int)
(push)
(assert (and (> a 0) (> b 0) (<= a available) (<= b available)))
(assert (> (+ a b) available))
(check-sat) ; sat when both workers spend from a shared stale snapshot
(assert (<= b (- available a)))
(check-sat) ; unsat when the second reservation sees the first
(pop)

; Could verified quorum be lost solely because a member chooses not to vote?
; E seats eligible, P participating. The floor here is absolute.
(declare-const eligible Int)
(declare-const participating Int)
(declare-const floor Int)
(push)
(assert (and (> floor 0) (>= eligible floor)
             (>= participating 0) (<= participating eligible)))
(assert (< participating floor))
(check-sat) ; sat under an attendance-only trigger
(assert (< eligible floor))
(check-sat) ; unsat under a certified eligible-seat trigger
(pop)
