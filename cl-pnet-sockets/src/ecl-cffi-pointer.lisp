(in-package #:cl-pnet-sockets)

;;; ECL's MAKE-POINTER takes its address as an :UNSIGNED-LONG C argument.
;;; That is 32 bits on 64-bit Windows, where C's LONG is 32 bits even though
;;; pointers are 64 bits.  Every CFFI pointer operation that leaves a heap
;;; address as a pointer - MAKE-POINTER, INC-POINTER, MEM-APTR, and the slot
;;; pointer accessors built on them - therefore signals
;;;
;;;   <address> is not of type (INTEGER 0 4294967295)
;;;
;;; for any heap address above 4 GiB.  Construct the foreign data with an
;;; :UNSIGNED-LONG-LONG argument instead, which is pointer-width on both
;;; 32-bit and 64-bit ECL builds.  CFFI's exported symbols import these
;;; functions from CFFI-SYS, so replacing the CFFI-SYS definitions updates
;;; all callers, including compiler-macro expansions of MEM-APTR and the
;;; static-vectors package.
#+(and ecl long-long)
(progn
  (defun %ecl-pointer-from-address (address)
    (ffi:c-inline (address) (:unsigned-long-long) :object
                  "ecl_make_foreign_data(ECL_NIL, 0, (void*)#0)"
                  :side-effects t :one-liner t))

  (defun %ecl-inc-pointer (ptr offset)
    (%ecl-pointer-from-address (+ (ffi:pointer-address ptr) offset)))

  (setf (fdefinition 'cffi-sys:make-pointer) #'%ecl-pointer-from-address
        (fdefinition 'cffi-sys:inc-pointer) #'%ecl-inc-pointer))
