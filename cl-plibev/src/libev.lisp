(in-package #:cl-plibev)

;;; Load libev itself
(define-foreign-library libev
  (:unix "libev.so.4")
  (:unix "libev.so")
  ;; macOS runners and Homebrew installations put libev in /opt/homebrew/lib
  ;; (arm64) or /usr/local/lib (Intel).  SIP strips DYLD_FALLBACK_LIBRARY_PATH
  ;; from shell-launched processes, so give CFFI the keg directories directly.
  (:darwin "libev.dylib"
           :search-path ("/opt/homebrew/lib/" "/usr/local/lib/"
                         "/opt/homebrew/opt/libev/lib/"
                         "/usr/local/opt/libev/lib/"))
  (:windows "ev.dll")
  (t (:default "libev")))

(use-foreign-library libev)

;;; libev constants
(defconstant +ev-read+ 1)
(defconstant +ev-write+ 2)
(defvar +ev-iofdset+ #x80)

;;; Struct offsets (x86-64, from C offsetof checks)
;;; ev_io layout (48 bytes): active(0) pending(4) priority(8) data(16) cb(24) next(32) fd(40) events(44)
;;; ev_timer layout (48 bytes): active(0) pending(4) priority(8) data(16) cb(24) at(32) repeat(40)
;;; ev_signal layout (48 bytes): active(0) pending(4) priority(8) data(16) cb(24) signum(40)
(defconstant +ev-io-size+ 48)
(defconstant +ev-timer-size+ 48)
(defconstant +ev-signal-size+ 48)

;;; Internal: init base watcher fields (active=0, pending=0, priority=0, data=NULL, cb=cb)
(defun ev-init (w cb)
  (setf (cffi:mem-ref w :int 0) 0        ; active
        (cffi:mem-ref w :int 4) 0        ; pending
        (cffi:mem-ref w :int 8) 0        ; priority
        (cffi:mem-ref w :pointer 16) (cffi:null-pointer)  ; data
        (cffi:mem-ref w :pointer 24) cb)) ; cb

(defun ev-io-init (w callback fd events)
  (ev-init w callback)
  (setf (cffi:mem-ref w :int 40) fd          ; fd
        (cffi:mem-ref w :unsigned-int 44) (logior events +ev-iofdset+))) ; events | EV__IOFDSET

(defun ev-io-set (w fd events)
  (setf (cffi:mem-ref w :int 40) fd
        (cffi:mem-ref w :unsigned-int 44) (logior events +ev-iofdset+)))

(defun ev-timer-init (w callback after repeat)
  (ev-init w callback)
  (setf (cffi:mem-ref w :double 32) after    ; at
        (cffi:mem-ref w :double 40) repeat)) ; repeat

(defun ev-timer-set (w after repeat)
  (setf (cffi:mem-ref w :double 32) after
        (cffi:mem-ref w :double 40) repeat))

(defun ev-signal-init (w callback signum)
  (ev-init w callback)
  (setf (cffi:mem-ref w :int 40) signum))    ; signum

(defun ev-signal-set (w signum)
  (setf (cffi:mem-ref w :int 40) signum))

;;; ev_async - the wakeup primitive, and the only correct way to stop a loop from
;;; another thread.
;;;
;;; ev_break sets the loop's done flag, which the loop reads on its next
;;; iteration. From inside the loop that is enough, because it is about to
;;; iterate. From another thread it is not: measured on this libev, the loop kept
;;; running with a 50ms timer waking it every tick and the join never returned.
;;; ev_async_send is libev's supported wakeup - its callback runs on the loop's
;;; own thread, where ev_break is known to work.
;;;
;;; The signatures matter and are not what the header suggests, because this
;;; libev is built with EV_MULTIPLICITY (libev.h's EV_P_ carries the loop through,
;;; while /usr/include/ev.h declares the loopless form). Verified against the
;;; shared library rather than assumed:
;;;
;;;   - ev_async_start/ev_async_stop take (loop, w).
;;;   - ev_async_send takes (loop, w) too, and it writes the watcher's `sent`
;;;     flag at offset 32 - `movl $1,0x20(%rsi)` in ev_async_send, with the
;;;     watcher in %rsi. Passing only the watcher puts it in %rdi, where libev
;;;     reads *loop* fields, and the send is silently dropped: no error, no
;;;     callback, and the loop never wakes. That is what a one-argument binding
;;;     does, and it looks exactly like a wakeup that does not work.
;;;
;;; ev_async_init is not a symbol: every libev _init is a static inline in the
;;; header, which is why ev-io-init, ev-timer-init and ev-signal-init here are
;;; Lisp too. In the header ev_async_init is exactly ev_init, so that is all this
;;; is - plus zeroing, because libev expects `sent` to start at 0 and a fresh
;;; foreign-alloc does not promise it.

(defconstant +ev-async-size+
  ;; active(0) pending(4) priority(8) data(16) cb(24) sent(32), padded to 40.
  ;; ev-io-size (48) is larger and both are watcher structs, so allocate that.
  +ev-io-size+)

(defun ev-zero (w size)
  "Zero SIZE octets at W."
  (declare (type (unsigned-byte 8) size))
  (loop for i from 0 below size
        do (setf (cffi:mem-ref w :unsigned-char i) 0)))

(defun ev-async-init (w callback)
  (ev-zero w +ev-async-size+)
  (ev-init w callback))

(defun ev-async-start (loop w)
  (cffi:foreign-funcall "ev_async_start" :pointer loop :pointer w :void))

(defun ev-async-stop (loop w)
  (cffi:foreign-funcall "ev_async_stop" :pointer loop :pointer w :void))

(defun ev-async-send (loop w)
  (cffi:foreign-funcall "ev_async_send" :pointer loop :pointer w :void))

;;; libev core functions (proper C functions, no wrapper needed)
(defun ev-default-loop () (cffi:foreign-funcall "ev_default_loop" :unsigned-int 0 :pointer))

(defun ev-loop-new (flags)
  (cffi:foreign-funcall "ev_loop_new" :unsigned-int flags :pointer))

(defun ev-loop-destroy (loop)
  (cffi:foreign-funcall "ev_loop_destroy" :pointer loop :void))

(defun ev-run (loop flags)
  (cffi:foreign-funcall "ev_run" :pointer loop :unsigned-int flags :void))

(defun ev-break (loop how)
  (cffi:foreign-funcall "ev_break" :pointer loop :unsigned-int how :void))

(defun ev-io-start (loop w)
  (cffi:foreign-funcall "ev_io_start" :pointer loop :pointer w :void))

(defun ev-io-stop (loop w)
  (cffi:foreign-funcall "ev_io_stop" :pointer loop :pointer w :void))

;; ev_timer_start adds libev's cached loop time (mn_now), which ev_run only
;; refreshes on entry and at the top of each iteration. After a long off-loop
;; pause a timer would be born already expired, so refresh the clock first.
(defun ev-now-update (loop)
  (cffi:foreign-funcall "ev_now_update" :pointer loop :void))

(defun ev-timer-start (loop w)
  (cffi:foreign-funcall "ev_timer_start" :pointer loop :pointer w :void))

(defun ev-timer-stop (loop w)
  (cffi:foreign-funcall "ev_timer_stop" :pointer loop :pointer w :void))

(defun ev-signal-start (loop w)
  (cffi:foreign-funcall "ev_signal_start" :pointer loop :pointer w :void))

(defun ev-signal-stop (loop w)
  (cffi:foreign-funcall "ev_signal_stop" :pointer loop :pointer w :void))

;;; Size accessors (constant, no wrapper)
(defun ev-io-size () +ev-io-size+)
(defun ev-timer-size () +ev-timer-size+)
(defun ev-signal-size () +ev-signal-size+)
