;;; Nothing may outlive `make test`.
;;;
;;; A suite that leaves an event loop running goes on logging for ever - 33 GB of
;;; it, once - and holds its ports. That is not hypothetical tidiness: six stale
;;; copies of a test once held the port, a client talked to a server that was not
;;; the one under test, and an hour went into a defect that did not exist.
;;;
;;; This is the assertion that a suite stopped what it started. `make test` runs it
;;; last, after every other target, and it fails the build rather than printing a
;;; note. The ports come from the command line, because the list of them belongs to
;;; the Makefile next to the suites that bind them.
;;;
;;; A connect rather than a bind, deliberately: this asks whether something is
;;; *listening*, which is the question that matters. A port can be free for
;;; binding and still have a leaked server on it only if the server is not
;;; accepting, and a leaked listener is the case worth catching.
;;;
;;; Run: sbcl --non-interactive --load tests/check-no-leaks.lisp -- 18443 18501

(require :asdf)

;; On ECL builds that default to the bytecode compiler, the systems under
;; test include inline FFI for the C backend.  Turn it on before compiling
;; them, matching pnet-backend.lisp so this standalone check runs the same
;; configuration as the rest of the suite.
#+ecl
(when (member :ecl-bytecmp *features*)
  (funcall (find-symbol "INSTALL-C-COMPILER" :ext)))

(push (merge-pathnames "cl-pnet-sockets/"
                       (uiop:ensure-directory-pathname (or (uiop:getenv "CL_PNET_ROOT")
                                     (and *load-truename*
                                          (truename (merge-pathnames
                                                     "../../" (make-pathname :name nil :type nil
                                                                          :defaults *load-truename*)))))))
      asdf:*central-registry*)
(ql:quickload :cl-pnet-sockets)

(in-package #:cl-user)

(defun say (&rest a)
  (apply #'format t a)
  (terpri)
  (force-output))

(defun port-args ()
  "The ports from the command line, ignoring arguments that are not numbers."
  (let ((ports nil))
    (dolist (arg (uiop:command-line-arguments))
      (handler-case (push (parse-integer arg) ports)
        (error () nil)))
    (nreverse ports)))

(defun listening-p (port)
  "Whether something accepts a connection on PORT."
  (let ((fd (cl-pnet-sockets:c-socket cl-pnet-sockets:+af-inet+
                                      cl-pnet-sockets:+sock-stream+ 0))
        (addr (cl-pnet-sockets:make-sockaddr-in "127.0.0.1" port)))
    (unwind-protect
         (handler-case
             (progn
               (when (< (cl-pnet-sockets:c-connect fd addr
                                                   cl-pnet-sockets:+sockaddr-size+) 0)
                 (return-from listening-p nil))
               t)
           (error () nil))
      (cffi:foreign-free addr)
      (when (>= fd 0) (ignore-errors (cl-pnet-sockets:c-close fd))))))

(defun main ()
  (let* ((ports (port-args))
         (held (remove-if-not #'listening-p ports)))
    (if held
        (progn
          (say "FAIL: something is still listening on ~{~D~^, ~}" held)
          (uiop:quit 1))
        (progn
          (say "PASS: nothing is listening on ~D suite port~:P"
               (length ports) (length ports))
          (uiop:quit 0)))))

(main)