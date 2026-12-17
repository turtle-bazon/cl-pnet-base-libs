;;;; async-file.lisp - file work on the pool, callbacks on the submitting loop.
(in-package #:cl-pnet)

;;; The portable executor for file operations.  Everything the kernel would
;;; block on happens in a work-pool thread; the callback runs on the loop that
;;; asked for it.  The API is deliberately the one an io_uring executor can
;;; implement later, so callers do not change when the executor does.

(defun read-file-async (path &key (offset 0) count on-success on-error
                                   (loop (current-loop)))
  "Read PATH (or COUNT octets from OFFSET) on a worker.  ON-SUCCESS receives
an (UNSIGNED-BYTE 8) vector.  Returns T when queued, NIL when the pool is
full; the callback runs on LOOP."
  (submit-work
   (lambda ()
     (with-open-file (in path :direction :input :element-type '(unsigned-byte 8))
       (let* ((size (file-length in))
              (end (if count (min size (+ offset count)) size))
              (length (max 0 (- end offset))))
         (when (plusp offset)
           (file-position in offset))
         (let ((buffer (make-array length :element-type '(unsigned-byte 8))))
           (read-sequence buffer in)
           buffer))))
   :on-success on-success
   :on-error on-error
   :loop loop))

(defun write-file-async (path data &key (if-exists :supersede) on-success on-error
                                      (loop (current-loop)))
  "Write DATA (an octet vector) to PATH on a worker.  ON-SUCCESS receives the
number of octets written.  Returns T when queued, NIL when the pool is full."
  (check-type data (vector (unsigned-byte 8)))
  (submit-work
   (lambda ()
     (with-open-file (out path :direction :output
                               :if-exists if-exists
                               :if-does-not-exist :create
                               :element-type '(unsigned-byte 8))
       (write-sequence data out)
       (finish-output out)
       (length data)))
   :on-success on-success
   :on-error on-error
   :loop loop))

(defun file-size-async (path &key on-success on-error (loop (current-loop)))
  "The size of PATH on a worker.  Useful before a ranged read or a send."
  (submit-work
   (lambda ()
     (with-open-file (in path :direction :input :element-type '(unsigned-byte 8))
       (file-length in)))
   :on-success on-success
   :on-error on-error
   :loop loop))
