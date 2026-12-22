;;; Helpers shared by the tests/ suites: the one event loop each suite process
;;; is allowed, and the stub app the TLS suites answer with.
;;;
;;; Loaded with (load (merge-pathnames "test-utils.lisp" *load-pathname*))
;;; after the systems, so *load-pathname* is the suite doing the loading. The
;;; IN-PACKAGE is load-bearing, not tidy: asdf leaves *package* wherever the
;;; last system file put it, so without it these definitions would land in a
;;; package the suite cannot see. Everything here is CL-USER, always.
(in-package #:cl-user)

;;; Where the repository lives. CL_PNET_ROOT wins when set, so a checkout at
;;; any path - or under another name - works; otherwise it is the directory
;;; above this file, which holds no matter the working directory or the
;;; machine. Nothing here may hardcode a home directory: these suites run on
;;; arbitrary systems. The make-pathname strips this file's name first:
;;; merging "../" onto a file path keeps the filename and resolves beside
;;; the file instead of above it.
(defvar *repo-root*
  (uiop:ensure-directory-pathname (or (uiop:getenv "CL_PNET_ROOT")
                (and *load-truename*
                     (truename (merge-pathnames
                                "../../" (make-pathname :name nil :type nil
                                                     :defaults *load-truename*))))
                (error "Cannot locate the repository: set CL_PNET_ROOT"))))

(defvar *test-certs-dir*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "CL_PNET_TEST_CERTS")
       (and (boundp '*pnet-test-certs-dir*) *pnet-test-certs-dir*)
       (merge-pathnames "build/test-certs/" *repo-root*))))

(defvar *loop-thread* nil "The one event loop this process is allowed.")

(defun ensure-loop ()
  "Start the event loop, or start it again if the last one has finished.

The loop runs until stopped, and each case stops its server when done; if the
loop thread has finished between cases, the next one needs a replacement
running to bind and serve - otherwise it runs against a loop that no longer
exists: a server that binds and never answers, which reads like a server fault
and is not one.

Two sleeps, both earned. libev has one loop per process, and a second
event-loop-run while the first is still being released aborts the process -
hence 0.3 before starting a replacement. And a thread that has not reached its
run yet holds nothing, so a registration made in the gap is picked up late -
hence 0.2 after starting one.

A loop error kills the thread whether it is caught or not; the handler-case is
there so the death leaves a line saying so (\"EL: ...\") instead of a suite
that quietly stops dispatching halfway through."
  (when (and *loop-thread*
             (not (bordeaux-threads:thread-alive-p *loop-thread*)))
    (setf *loop-thread* nil)
    (sleep 0.3))
  (unless *loop-thread*
    (setf *loop-thread*
          (bordeaux-threads:make-thread
           (lambda ()
             (handler-case (cl-pnet:event-loop-run)
               (serious-condition (c) (format t "  EL: ~A~%" c))))
           :name "event-loop"))
    (sleep 0.2))
  *loop-thread*)

(defun echo-app (env)
  "The stub app: 200 with 'hello <path>' as text/plain."
  (list 200
        (list (cons "content-type" "text/plain"))
        (format nil "hello ~A" (getf env :path-info))))

(defun test-cert (name)
  "A certificate file from the generated test store, by name."
  (merge-pathnames name *test-certs-dir*))

(defun wait-until (predicate timeout)
  "True when PREDICATE answers within TIMEOUT seconds. Counted rather than timed,
so no clock is needed, and bounded, so a callback that never fires fails a check
instead of hanging the suite."
  (loop repeat (truncate (* timeout 100))
        do (when (funcall predicate) (return t))
           (sleep 0.01))
  (funcall predicate))

(defun check-backend! (&optional expected)
  "Fail fast on a stale fasl cache, not deep in the run.

event-loop.lisp is chosen per backend at compile time, and the Makefile keys
the ASDF cache by backend and SSL backend, so a correctly selected run never
mixes backends. If someone reuses an old shared cache or loads a stale image,
the fasl built for the other backend can load fine and then misdispatch
everything after it - once observed as an undefined function from the wrong
backend instead of anything diagnosable. cl-pnet:*backend* is the compiled-in
answer; it must match what this run asked for, or the build is mixed. If this
fires, run make clean-cache and go again. EXPECTED pins a backend (suites
that only run on one); otherwise the pushed feature decides, defaulting to
puma."
  (let ((want (or expected
                  (cond ((member :pnet-backend-libev *features*) :libev)
                        ((member :pnet-backend-libuv *features*) :libuv)
                        ((member :pnet-backend-puma *features*) :puma)
                        (t :puma)))))
    (unless (eql cl-pnet:*backend* want)
      (error "backend mismatch: asked for ~A, but cl-pnet was built for ~A (stale fasl cache - run make clean-cache)"
             want cl-pnet:*backend*))))
