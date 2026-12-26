;;;; work-pool.lisp - bounded workers for work that must not run on a loop.
(in-package #:cl-pnet)

;;; The event loops must never wait.  Some work - a file read, a blocking
;;; library call, a CPU-heavy handler - cannot be made non-blocking at the
;;; syscall level on every platform, so it runs here and reports back to the
;;; loop that submitted it.  The pool is deliberately bounded: an unbounded
;;; queue turns a slow disk into an OOM, and a silent one hides the problem.
;;;
;;; This is the transitional executor.  A later io_uring executor keeps the
;;; same SUBMIT-WORK/CALL-ON-LOOP contract but does not park a thread.

(defvar *work-pool-size* 4
  "Worker threads.  Separate from the event-loop worker count: these block on
files and libraries, those run loops.")
(defvar *work-pool-queue-limit* 1024
  "Maximum queued jobs.  SUBMIT-WORK returns NIL when it is reached, so the
caller can answer 503 instead of growing memory without bound.")

(defstruct (work-item (:constructor %make-work-item))
  thunk
  on-success
  on-error
  loop)

(defvar *work-pool-lock* (bt:make-lock "cl-pnet work pool"))
(defvar *work-pool-queue-head* nil)
(defvar *work-pool-queue-tail* nil)
(defvar *work-pool-pending* 0)
(defvar *work-pool-semaphore* (bt:make-semaphore))
(defvar *work-pool-threads* nil)
(defvar *work-pool-running-p* nil)
(defvar *work-pool-stopping-p* nil)

(defun %work-pool-pop ()
  "The oldest queued item, or NIL.  Caller holds *WORK-POOL-LOCK*."
  (let ((cell *work-pool-queue-head*))
    (when cell
      (setf *work-pool-queue-head* (cdr cell))
      (unless *work-pool-queue-head*
        (setf *work-pool-queue-tail* nil))
      (decf *work-pool-pending*)
      (car cell))))

(defun %work-pool-worker ()
  (loop
    (bt:wait-on-semaphore *work-pool-semaphore*)
    (let ((item (bt:with-lock-held (*work-pool-lock*)
                  (if *work-pool-stopping-p*
                      nil
                      (%work-pool-pop)))))
      (cond
        ((null item)
         (when (bt:with-lock-held (*work-pool-lock*) *work-pool-stopping-p*)
           (return)))
        (t
         (let ((result nil) (condition nil) (ok nil))
           (handler-case
               (progn
                 (setf result (funcall (work-item-thunk item))
                       ok t))
             (error (e) (setf condition e)))
           (let ((item item) (result result) (condition condition) (ok ok))
             (%call-on-loop-persistent
              (lambda ()
                (if ok
                    (when (work-item-on-success item)
                      (funcall (work-item-on-success item) result))
                    (when (work-item-on-error item)
                      (funcall (work-item-on-error item) condition))))
              :loop (work-item-loop item)))))))))

(defun %work-pool-start ()
  (unless (bt:with-lock-held (*work-pool-lock*) *work-pool-running-p*)
    (bt:with-lock-held (*work-pool-lock*)
      (unless *work-pool-running-p*
        (setf *work-pool-stopping-p* nil
              *work-pool-running-p* t
              *work-pool-threads* nil)
        (dotimes (i (max 1 *work-pool-size*))
          (push (bt:make-thread #'%work-pool-worker
                                :name (format nil "cl-pnet-work-~D" i))
                *work-pool-threads*))))))

(defun submit-work (thunk &key on-success on-error (loop (current-loop)))
  "Run THUNK on a worker, then call ON-SUCCESS with its value or ON-ERROR with
the condition, on LOOP's thread.  LOOP defaults to the calling loop's handle;
capture it on the loop that owns the request.

Returns T when queued, NIL when the pool is full or stopping.  The callbacks
never run on the caller's thread, also not when the caller is the loop."
  (unless (functionp thunk)
    (error "SUBMIT-WORK: ~S is not a function" thunk))
  (%work-pool-start)
  (let ((item (%make-work-item :thunk thunk
                               :on-success on-success
                               :on-error on-error
                               :loop loop))
        (cell nil))
    (bt:with-lock-held (*work-pool-lock*)
      (when (or *work-pool-stopping-p*
                (>= *work-pool-pending* *work-pool-queue-limit*))
        (return-from submit-work nil))
      (setf cell (list item))
      (if *work-pool-queue-tail*
          (setf (cdr *work-pool-queue-tail*) cell)
          (setf *work-pool-queue-head* cell))
      (setf *work-pool-queue-tail* cell)
      (incf *work-pool-pending*))
    (bt:signal-semaphore *work-pool-semaphore*)
    t))

(defun stop-work-pool ()
  "Stop the pool, waiting for running jobs to finish.  A job blocked forever
will hold this up; callers that need a bounded stop must cancel the job
first.  The next SUBMIT-WORK starts the pool again."
  (let ((threads nil))
    (bt:with-lock-held (*work-pool-lock*)
      (when *work-pool-running-p*
        (setf *work-pool-stopping-p* t
              threads *work-pool-threads*)
        (dotimes (i (length threads))
          (bt:signal-semaphore *work-pool-semaphore*))))
    (dolist (thread threads)
      (ignore-errors (bt:join-thread thread)))
    (bt:with-lock-held (*work-pool-lock*)
      (setf *work-pool-threads* nil
            *work-pool-running-p* nil
            *work-pool-stopping-p* nil
            *work-pool-queue-head* nil
            *work-pool-queue-tail* nil
            *work-pool-pending* 0))
    nil))
