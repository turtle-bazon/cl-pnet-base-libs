(in-package #:cl-pnet)

;;; Concurrent-table compatibility wrappers.
;;;
;;; The backends' registries (fd -> connection, handle -> buffers, ...) are
;;; cl-cht tables, not CL hash tables: cl-cht implements its own chained or
;;; SIMD-probed buckets and per-shard locks, so concurrent access from worker
;;; threads is safe and the SBCL hash-table grow bug cannot trigger. These
;;; wrappers keep the familiar call shape (key before table) so the backend
;;; sources read unchanged.

(defun cht-gethash (key table &optional default)
  "Like GETHASH, including the optional DEFAULT."
  (multiple-value-bind (value present-p) (cl-cht:cht-get table key)
    (if present-p value default)))
(defun (setf cht-gethash) (value key table &optional default)
  "Like (SETF (GETHASH KEY TABLE)), including the DEFAULT argument that
INCF/CALLF pass through when the place was read with one."
  (declare (ignore default))
  (cl-cht:cht-put table key value))
(defun cht-remhash (key table) (cl-cht:cht-rem table key))
(defun cht-maphash (function table) (cl-cht:cht-map function table))
(defun cht-clrhash (table) (cl-cht:cht-clr table))
(defun cht-hash-table-count (table) (cl-cht:cht-count table))
