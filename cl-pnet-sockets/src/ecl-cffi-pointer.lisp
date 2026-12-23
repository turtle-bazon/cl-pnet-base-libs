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
;;;
;;; ECL's default compiler may emit bytecode rather than C, and FFI:C-INLINE
;;; is only available to the C backend.  Use EXT:WITH-BACKEND to call
;;; ECL_MAKE_FOREIGN_DATA through the DFFI in bytecode (and interpreted) code,
;;; matching what CFFI itself does for foreign calls.  Choose the argument
;;; type by the platform's pointer width rather than by C's LONG: on 64-bit
;;; Windows LONG is 32 bits, while on 32-bit systems LONG-LONG is wider than a
;;; pointer and would pass the wrong argument shape.
#+(and ecl long-long)
(progn
  (defparameter *ecl-make-foreign-data*
    (si:find-foreign-symbol "ecl_make_foreign_data"
                            :default :pointer-void 0))

  (defparameter *ecl-pointer-address-type*
    (if (= 8 (ffi:size-of-foreign-type :pointer-void))
        :unsigned-long-long
        :unsigned-long))

  (defun %ecl-pointer-from-address (address)
    (ext:with-backend
      :bytecodes
      (if *ecl-make-foreign-data*
          (si::call-cfun *ecl-make-foreign-data* :object
                         (list :object :unsigned-long
                               *ecl-pointer-address-type*)
                         (list nil 0 address))
          (error "ECL cannot resolve ECL_MAKE_FOREIGN_DATA"))
      :c/c++
      (ffi:c-inline (address) (:unsigned-long-long) :object
                    "ecl_make_foreign_data(ECL_NIL, 0, (void*)#0)"
                    :side-effects t :one-liner t)))

  (defun %ecl-inc-pointer (ptr offset)
    (%ecl-pointer-from-address (+ (ffi:pointer-address ptr) offset)))

  (setf (fdefinition 'cffi-sys:make-pointer) #'%ecl-pointer-from-address
        (fdefinition 'cffi-sys:inc-pointer) #'%ecl-inc-pointer))
