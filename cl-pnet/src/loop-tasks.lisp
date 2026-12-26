;;;; loop-tasks.lisp - CALL-ON-LOOP: run work on a loop's thread, in order.
(in-package #:cl-pnet)

;;; Every backend has a way to have a specific loop run a thunk, but none
;;; keeps per-loop order.  With one loop that did not matter; with one loop
;;; per worker, a task posted from a file worker must run on the loop that
;;; owns the connection, and tasks for that loop must run in the order they
;;; were posted.  The queue here is therefore keyed by CURRENT-LOOP's handle:
;;; one FIFO and one "drain already fired" flag per loop.

(defstruct (loop-task (:constructor %make-loop-task (thunk persistent)))
  thunk
  persistent)

(defstruct (loop-task-queue (:constructor %make-loop-task-queue))
  head
  tail
  (firing nil)
  ;; Incremented whenever a loop-start hook takes responsibility for firing
  ;; this queue.  A poster whose fire failed checks this before salvaging or
  ;; dropping the queue, so it can never steal a queue the hook just scheduled.
  (wake-count 0))

(defvar *loop-task-queues* (cl-cht:make-cht :test 'eql :mode :sharded)
  "loop handle -> LOOP-TASK-QUEUE.")
(defvar *loop-task-deferred* (cl-cht:make-cht :test 'eql :mode :sharded)
  "loop handle -> LOOP-TASK-QUEUE of persistent tasks waiting for a loop start.")
(defvar *loop-task-lock* (bt:make-lock "cl-pnet loop tasks"))

(defun %loop-task-queue (key)
  "KEY's queue, creating it.  Caller holds *LOOP-TASK-LOCK*."
  (or (cht-gethash key *loop-task-queues*)
      (setf (cht-gethash key *loop-task-queues*)
            (%make-loop-task-queue))))

(defun %loop-task-append (queue task)
  "Append TASK's cell to QUEUE.  Caller holds *LOOP-TASK-LOCK*."
  (let ((cell (list task)))
    (if (loop-task-queue-tail queue)
        (setf (cdr (loop-task-queue-tail queue)) cell)
        (setf (loop-task-queue-head queue) cell))
    (setf (loop-task-queue-tail queue) cell)))

(defun %loop-task-defer (key task)
  "Append persistent TASK to KEY's deferred queue.  Caller holds *LOOP-TASK-LOCK*."
  (let ((queue (or (cht-gethash key *loop-task-deferred*)
                   (setf (cht-gethash key *loop-task-deferred*)
                         (%make-loop-task-queue)))))
    (%loop-task-append queue task)))

(defun %loop-tasks-pop (key)
  "The oldest task for KEY, or NIL.  Clears the firing flag on an empty queue."
  (bt:with-lock-held (*loop-task-lock*)
    (let ((queue (cht-gethash key *loop-task-queues*)))
      (when queue
        (let ((cell (loop-task-queue-head queue)))
          (cond
            (cell
             (setf (loop-task-queue-head queue) (cdr cell))
             (unless (loop-task-queue-head queue)
               (setf (loop-task-queue-tail queue) nil))
             (loop-task-thunk (car cell)))
            (t
             (setf (loop-task-queue-firing queue) nil)
             (cht-remhash key *loop-task-queues*)
             nil)))))))

(defun %loop-tasks-drain ()
  "Run every task queued for this loop, oldest first.  A task that signals is
reported and the rest still run: one broken task must not strand the others."
  (let ((key (current-loop)))
    (loop for task = (%loop-tasks-pop key)
          while task
          do (handler-case (funcall (the function task))
               (error (e)
                 (ignore-errors
                  (format *error-output* "~&cl-pnet: call-on-loop task failed: ~A~%" e)
                  (finish-output *error-output*)))))))

(defun %loop-tasks-loop-started ()
  "Schedule tasks that could not be fired before this loop started.
Called by every backend once it is marked running and before its first poll."
  (let ((key (current-loop))
        (fire nil))
    (bt:with-lock-held (*loop-task-lock*)
      (let ((deferred (cht-gethash key *loop-task-deferred*)))
        (when deferred
          (cht-remhash key *loop-task-deferred*)
          (let ((queue (or (cht-gethash key *loop-task-queues*)
                           (setf (cht-gethash key *loop-task-queues*)
                                 (%make-loop-task-queue)))))
            ;; Deferred tasks were queued before anything now in the live
            ;; queue (a poster may have seen the running flag before this
            ;; hook ran), so they go in front, preserving FIFO order.
            (when (loop-task-queue-head deferred)
              (setf (cdr (loop-task-queue-tail deferred))
                    (loop-task-queue-head queue))
              (setf (loop-task-queue-head queue)
                    (loop-task-queue-head deferred))
              (unless (loop-task-queue-tail queue)
                (setf (loop-task-queue-tail queue)
                      (loop-task-queue-tail deferred)))))))
      (let ((queue (cht-gethash key *loop-task-queues*)))
        (when queue
          (setf (loop-task-queue-firing queue) t)
          (incf (loop-task-queue-wake-count queue))
          (setf fire t))))
    (when fire
      (%loop-fire-on key #'%loop-tasks-drain))
    t))

(defun %call-on-loop-internal (thunk key persistent)
  "Queue THUNK for KEY.  PERSISTENT tasks survive a failed fire and wait for
the loop's next start; non-persistent tasks keep CALL-ON-LOOP's drop contract.
Returns T when queued or scheduled, NIL when dropped."
  (let ((task (%make-loop-task (coerce thunk 'function) persistent))
        (queue nil)
        (wake-count 0)
        (fire nil))
    (bt:with-lock-held (*loop-task-lock*)
      (setf queue (%loop-task-queue key))
      (%loop-task-append queue task)
      (setf wake-count (loop-task-queue-wake-count queue))
      (unless (loop-task-queue-firing queue)
        (setf (loop-task-queue-firing queue) t
              fire t)))
    (cond
      ((not fire) t)
      ((%loop-fire-on key #'%loop-tasks-drain) t)
      (t
       ;; No loop runs to take the queue.  A loop-start hook may have grabbed
       ;; this queue in the meantime (wake-count changed, or the queue already
       ;; drained); that is a successful delivery.  A different live queue
       ;; object means ours was drained and another enqueue created a new one,
       ;; which must not be touched.  Otherwise salvage only persistent tasks
       ;; into the deferred queue and drop the rest, exactly the old contract
       ;; for CALL-ON-LOOP callers.
       (let ((rescued nil))
         (bt:with-lock-held (*loop-task-lock*)
           (let ((live (cht-gethash key *loop-task-queues*)))
             (cond
               ((null live)
                (setf rescued t))
               ((not (eq live queue))
                (setf rescued t))
               ((/= (loop-task-queue-wake-count live) wake-count)
                (setf rescued t))
               (t
                (cht-remhash key *loop-task-queues*)
                (loop for cell = (loop-task-queue-head live) then (cdr cell)
                      while cell
                      do (let ((task (car cell)))
                           (when (loop-task-persistent task)
                             (%loop-task-defer key task))))))))
         (cond (rescued t)
               (persistent t)
               (t nil)))))))

(defun call-on-loop (thunk &key loop)
  "Run THUNK on LOOP's thread, after the tasks queued for that loop before it.
LOOP is a handle from CURRENT-LOOP; NIL means this thread's loop.

Never runs THUNK on the calling thread, also not on the target loop's own
thread: it runs at that loop's next turn.  Returns T when THUNK is queued,
NIL when no loop runs to take it (THUNK then never runs)."
  (%call-on-loop-internal thunk (or loop (current-loop)) nil))

(defun %call-on-loop-persistent (thunk &key loop)
  "Internal: queue THUNK for LOOP even before the loop is running.
Used by the work pool, whose completions must not be lost when a worker
finishes between SUBMIT-WORK and EVENT-LOOP-RUN.  The task is delivered at
the loop's next start; the public CALL-ON-LOOP contract is unchanged."
  (%call-on-loop-internal thunk (or loop (current-loop)) t))

(%register-loop-start-hook #'%loop-tasks-loop-started)
