(in-package #:cl-pnet-tls-lock)

;;; A small reentrant mutex whose current thread's acquisitions can all be
;;; released around user callbacks and loop-pump waits, then restored.
;;;
;;; BORDEAUX-THREADS' root-level recursive-lock API does not offer this
;;; portably: on SBCL its ACQUIRE- and RELEASE-RECURSIVE-LOCK are fallback
;;; no-ops, and only WITH-RECURSIVE-LOCK-HELD does the real work. Tracking the
;;; owner and recursion count here gives the release-all operation the same
;;; meaning on every implementation.

(defstruct (tls-lock (:constructor %make-tls-lock))
  name
  mutex
  condition
  (owner nil)
  (count 0))

(defun make-tls-lock (&optional name)
  "Make a reentrant lock called NAME."
  (%make-tls-lock :name name
                  :mutex (bordeaux-threads:make-lock name)
                  :condition (bordeaux-threads:make-condition-variable
                              :name name)))

(defun %assert-owner (lock self)
  (unless (eq (tls-lock-owner lock) self)
    (error "TLS lock ~A is not held by this thread" (tls-lock-name lock))))

(defun %acquire-count (lock count)
  "Acquire LOCK for the current thread, raising its recursion count by COUNT.
COUNT must be positive."
  (check-type count (integer 1))
  (let ((self (bordeaux-threads:current-thread)))
    (bordeaux-threads:with-lock-held ((tls-lock-mutex lock))
      (loop
        (let ((owner (tls-lock-owner lock)))
          (cond
            ((null owner)
             (setf (tls-lock-owner lock) self
                   (tls-lock-count lock) count)
             (return))
            ((eq owner self)
             (incf (tls-lock-count lock) count)
             (return))
            (t
             (bordeaux-threads:condition-wait
              (tls-lock-condition lock)
              (tls-lock-mutex lock)))))))
    lock))

(defun acquire-tls-lock (lock)
  "Acquire LOCK, recursively when this thread already holds it."
  (%acquire-count lock 1))

(defun release-tls-lock (lock)
  "Release one acquisition of LOCK held by the current thread."
  (let ((self (bordeaux-threads:current-thread)))
    (bordeaux-threads:with-lock-held ((tls-lock-mutex lock))
      (%assert-owner lock self)
      (let ((count (decf (tls-lock-count lock))))
        (when (zerop count)
          (setf (tls-lock-owner lock) nil)
          (bordeaux-threads:condition-notify (tls-lock-condition lock))))))
  nil)

(defun %release-all (lock)
  "Release all of LOCK's acquisitions held by the current thread, returning
their count."
  (let ((self (bordeaux-threads:current-thread)))
    (bordeaux-threads:with-lock-held ((tls-lock-mutex lock))
      (%assert-owner lock self)
      (let ((count (tls-lock-count lock)))
        (setf (tls-lock-count lock) 0
              (tls-lock-owner lock) nil)
        (bordeaux-threads:condition-notify (tls-lock-condition lock))
        count))))

(defmacro with-tls-lock-held ((lock) &body body)
  "Evaluate BODY holding LOCK, recursively when already held."
  (let ((l (gensym "LOCK")))
    `(let ((,l ,lock))
       (acquire-tls-lock ,l)
       (unwind-protect
            (locally ,@body)
         (release-tls-lock ,l)))))

(defmacro without-tls-lock ((lock) &body body)
  "Evaluate BODY with every acquisition of LOCK held by the current thread
released, then restore the same recursion depth. Only valid inside
WITH-TLS-LOCK-HELD."
  (let ((l (gensym "LOCK"))
        (count (gensym "COUNT")))
    `(let* ((,l ,lock)
            (,count (%release-all ,l)))
       (unwind-protect
            (locally ,@body)
         (%acquire-count ,l ,count)))))
