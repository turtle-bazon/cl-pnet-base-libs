;;;; loop-tasks.lisp - CALL-ON-LOOP: run work on a loop's thread, in order.
(in-package #:cl-pnet)

;;; Every backend has a way to have a specific loop run a thunk, but none
;;; keeps per-loop order.  With one loop that did not matter; with one loop
;;; per worker, a task posted from a file worker must run on the loop that
;;; owns the connection, and tasks for that loop must run in the order they
;;; were posted.  The queue here is therefore keyed by CURRENT-LOOP's handle:
;;; one FIFO and one "drain already fired" flag per loop.

(defstruct (loop-task-queue (:constructor %make-loop-task-queue))
  head
  tail
  (firing nil))

(defvar *loop-task-queues* (cl-cht:make-cht :test 'eql :mode :sharded)
  "loop handle -> LOOP-TASK-QUEUE.")
(defvar *loop-task-lock* (bt:make-lock "cl-pnet loop tasks"))

(defun %loop-task-queue (key)
  "KEY's queue, creating it.  Caller holds *LOOP-TASK-LOCK*."
  (or (cht-gethash key *loop-task-queues*)
      (setf (cht-gethash key *loop-task-queues*)
            (%make-loop-task-queue))))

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
             (car cell))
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

(defun call-on-loop (thunk &key loop)
  "Run THUNK on LOOP's thread, after the tasks queued for that loop before it.
LOOP is a handle from CURRENT-LOOP; NIL means this thread's loop.

Never runs THUNK on the calling thread, also not on the target loop's own
thread: it runs at that loop's next turn.  Returns T when THUNK is queued,
NIL when no loop runs to take it (THUNK then never runs)."
  (let* ((key (or loop (current-loop)))
         (cell (list (coerce thunk 'function)))
         (fire nil))
    (bt:with-lock-held (*loop-task-lock*)
      (let ((queue (%loop-task-queue key)))
        (if (loop-task-queue-tail queue)
            (setf (cdr (loop-task-queue-tail queue)) cell)
            (setf (loop-task-queue-head queue) cell))
        (setf (loop-task-queue-tail queue) cell)
        (unless (loop-task-queue-firing queue)
          (setf (loop-task-queue-firing queue) t
                fire t))))
    (cond ((not fire) t)
          ((%loop-fire-on key #'%loop-tasks-drain) t)
          (t
           ;; No loop runs, so nothing queued can run: drop the queue, so that
           ;; a loop started later does not run tasks long after their callers
           ;; were told NIL.
           (bt:with-lock-held (*loop-task-lock*)
             (cht-remhash key *loop-task-queues*))
           nil))))
