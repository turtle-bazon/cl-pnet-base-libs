(in-package #:cl-pnet)

;;; Loop-start hooks.  Backends call %RUN-LOOP-START-HOOKS on their own thread
;;; once the loop is marked running and before the first poll, so work that
;;; arrived while no loop was running (for example a work-pool completion) can
;;; be scheduled on the loops that just started.  Registered at load time by
;;; LOOP-TASKS; kept here because this file is compiled before the backends.
(defvar *loop-start-hooks* nil)
(defvar *loop-start-hooks-lock* (bt:make-lock "cl-pnet loop start hooks"))

(defun %register-loop-start-hook (function)
  (bt:with-lock-held (*loop-start-hooks-lock*)
    (pushnew function *loop-start-hooks* :test #'eq))
  function)

(defun %run-loop-start-hooks ()
  "Run registered loop-start hooks on the calling (loop) thread."
  (let ((hooks (bt:with-lock-held (*loop-start-hooks-lock*)
                 (reverse *loop-start-hooks*))))
    (dolist (hook hooks)
      (handler-case (funcall (the function hook))
        (error (e)
          (ignore-errors
           (format *error-output*
                   "~&cl-pnet: loop-start hook failed: ~A~%" e)
           (finish-output *error-output*)))))))

#+(and (or pnet-backend-libuv windows) (not pnet-backend-puma))
(progn
  (defvar *backend* :libuv)
  (declaim (inline event-loop-run event-loop-stop
                   tcp-listen tcp-connect tcp-read tcp-write tcp-close
                   tcp-listen-close udp-listen udp-recv udp-send udp-send-batch udp-client udp-close
                   timer-start timer-stop
                   signal-start signal-stop))
  (defun event-loop-run ()
    "Run the event loop on the calling thread until EVENT-LOOP-STOP stops it."
    (event-loop-run/libuv))

  (defun event-loop-run-once ()
    "Run the event loop once (non-blocking)."
    (event-loop-run-once/libuv))

  (defun event-loop-stop () (event-loop-stop/libuv))
  (defun tcp-listen (address port &key (backlog 128) read-cb on-accept on-error
                                    reuseport v6only family)
    (tcp-listen/libuv address port :backlog backlog :read-cb read-cb
                      :on-accept on-accept :on-error on-error
                      :reuseport reuseport :v6only v6only :family family))
  (defun tcp-read (connection callback) (tcp-read/libuv connection callback))
  (defun tcp-write (connection data &key on-error on-write)
    (tcp-write/libuv connection data on-error on-write))
  (defun tcp-connect (address port &key read-cb on-connect on-error)
    (tcp-connect/libuv address port :read-cb read-cb
                       :on-connect on-connect :on-error on-error))
  (defun unix-connect (path &key read-cb on-connect on-error)
    (unix-connect/libuv path :read-cb read-cb
                        :on-connect on-connect :on-error on-error))
  (defun tcp-close (connection) (tcp-close/libuv connection))
  (defun tcp-listen-close (listener) (tcp-listen-close/libuv listener))
  (defun udp-listen (address port &key reuseport)
    (udp-listen/libuv address port :reuseport reuseport))
  (defun udp-client (address port) (udp-client/libuv address port))
  (defun udp-recv (socket callback &optional shared batch batch-size buffer-size)
    (udp-recv/libuv socket callback shared batch batch-size buffer-size))
  (defun udp-send (socket data address &key on-error)
    (udp-send/libuv socket data address on-error))
  (defun udp-send-batch (socket items on-error)
    (udp-send-batch/libuv socket items on-error))
  (defun udp-close (socket) (udp-close/libuv socket))
  (defun timer-start (timeout repeat callback)
    (timer-start/libuv timeout repeat callback))
  (defun timer-stop (handle) (timer-stop/libuv handle))
  (defun signal-start (signal callback)
    (signal-start/libuv signal callback))
  (defun signal-stop (handle) (signal-stop/libuv handle))
  (defun %loop-fire (thunk)
    "Run THUNK on the loop's thread at its next iteration. T when queued, NIL
when no loop runs to take it. Order is not kept here: CALL-ON-LOOP keeps it."
    (%loop-fire/libuv thunk))
  (defun current-loop ()
    "A handle for the loop this thread runs: each thread's key in per-thread
mode, :SHARED otherwise. Handles are opaque; pass one back to CALL-ON-LOOP."
    (%current-loop/libuv))
  (defun %loop-fire-on (loop thunk)
    "Run THUNK on LOOP's thread at its next iteration, where LOOP is a handle
from CURRENT-LOOP. T when queued, NIL when that loop is not running."
    (%loop-fire-on/libuv loop thunk))
  (defun fd-watch (fd &key on-readable on-writable)
    "Watch FD, which the loop does not own and never closes: ON-READABLE and
ON-WRITABLE are called with the watcher on the loop's thread, again and again
while FD stays ready (level-triggered). Either may be NIL. Safe from any
thread; from another thread than the loop's the watcher is armed on the loop.
Call FD-UNWATCH before closing FD. Returns the FD-WATCHER."
    (fd-watch/libuv fd on-readable on-writable))
  (defun fd-unwatch (watcher)
    "Stop WATCHER. No callback of it runs after this returns on the loop's
thread; from another thread, none runs after the loop's current iteration.
Idempotent; never closes the fd."
    (fd-unwatch/libuv watcher))
  (defun drain-close-callbacks (&optional max-iterations)
    ;; As the libev twin: an explicit NIL is "no argument", not a bound.
    ;; LOOP's REPEAT of NIL is a type error, and the two backends must agree
    ;; on what NIL means.
    (if max-iterations
        (drain-close-callbacks/libuv max-iterations)
        (drain-close-callbacks/libuv)))
  (defun listener-bound-address (listener)
    (tcp-bound-endpoint/libuv (listener-handle listener)))
  (defun listener-bound-port (listener)
    (nth-value 1 (tcp-bound-endpoint/libuv (listener-handle listener))))
  (defun socket-bound-address (socket)
    (udp-bound-endpoint/libuv (connection-handle socket)))
  (defun socket-bound-port (socket)
    (nth-value 1 (udp-bound-endpoint/libuv (connection-handle socket))))
  ;; Declared, not defined: this file is compiled before the backend, and a
  ;; reference to a variable the compiler has never seen is an undefined
  ;; variable at compile time even when it exists by run time. A defvar here
  ;; would bind it to NIL and stop the backend's own defvar from ever filling
  ;; it in, since defvar only assigns to an unbound variable.
  (declaim (special *uv-fd-handles*))
  (defun fd-loop-owned-p (fd)
    (not (null (cht-gethash fd *uv-fd-handles*))))
  (defun connection-fileno (connection)
    (connection-fileno/libuv connection))
  (defun connection-local-port (connection)
    (connection-local-port/libuv connection)))

#+(or pnet-backend-puma)
(progn
  (defvar *backend* :puma)
  (declaim (inline event-loop-run event-loop-stop
                   tcp-listen tcp-connect tcp-read tcp-write tcp-close
                   tcp-listen-close udp-listen udp-recv udp-send udp-send-batch udp-client udp-close
                   timer-start timer-stop
                   signal-start signal-stop))

  (defun event-loop-run ()
    "Run the puma event loop on the calling thread."
    (event-loop-run/puma))

  (defun event-loop-run-once ()
    "Run the puma event loop once (non-blocking)."
    (event-loop-run-once/puma))
  (defun event-loop-stop () (event-loop-stop/puma))
  (defun tcp-listen (address port &key (backlog 128) read-cb on-accept on-error
                                    reuseport v6only family)
    (tcp-listen/puma address port :backlog backlog :read-cb read-cb
                     :on-accept on-accept :on-error on-error
                     :reuseport reuseport :v6only v6only :family family))
  (defun tcp-read (connection callback) (tcp-read/puma connection callback))
  (defun tcp-write (connection data &key on-error on-write)
    (tcp-write/puma connection data on-error on-write))
  (defun tcp-connect (address port &key read-cb on-connect on-error)
    (tcp-connect/puma address port :read-cb read-cb
                      :on-connect on-connect :on-error on-error))
  (defun unix-connect (path &key read-cb on-connect on-error)
    (unix-connect/puma path :read-cb read-cb
                       :on-connect on-connect :on-error on-error))
  (defun tcp-close (connection) (tcp-close/puma connection))
  (defun tcp-listen-close (listener) (tcp-listen-close/puma listener))
  (defun udp-listen (address port &key reuseport)
    (udp-listen/puma address port :reuseport reuseport))
  (defun udp-client (address port) (udp-client/puma address port))
  (defun udp-recv (socket callback &optional shared batch batch-size buffer-size)
    (udp-recv/puma socket callback shared batch batch-size buffer-size))
  (defun udp-send (socket data address &key on-error)
    (udp-send/puma socket data address on-error))
  (defun udp-send-batch (socket items on-error)
    (udp-send-batch/puma socket items on-error))
  (defun udp-close (socket) (udp-close/puma socket))
  (defun timer-start (timeout repeat callback)
    (timer-start/puma timeout repeat callback))
  (defun timer-stop (handle) (timer-stop/puma handle))
  (defun signal-start (signal callback)
    (signal-start/puma signal callback))
  (defun signal-stop (handle) (signal-stop/puma handle))
  (defun %loop-fire (thunk)
    "Run THUNK on the loop's thread at its next iteration. T when queued, NIL
when no loop runs to take it. Order is not kept here: CALL-ON-LOOP keeps it."
    (%loop-fire/puma thunk))
  (defun current-loop ()
    "A handle for the loop this thread runs: each thread's key in per-thread
mode, :SHARED otherwise. Handles are opaque; pass one back to CALL-ON-LOOP."
    (%current-loop/puma))
  (defun %loop-fire-on (loop thunk)
    "Run THUNK on LOOP's thread at its next iteration, where LOOP is a handle
from CURRENT-LOOP. T when queued, NIL when that loop is not running."
    (%loop-fire-on/puma loop thunk))
  (defun fd-watch (fd &key on-readable on-writable)
    "Watch FD, which the loop does not own and never closes: ON-READABLE and
ON-WRITABLE are called with the watcher on the loop's thread, again and again
while FD stays ready (level-triggered). Either may be NIL. Safe from any
thread; from another thread than the loop's the watcher is armed on the loop.
Call FD-UNWATCH before closing FD. Returns the FD-WATCHER."
    (fd-watch/puma fd on-readable on-writable))
  (defun fd-unwatch (watcher)
    "Stop WATCHER. No callback of it runs after this returns on the loop's
thread; from another thread, none runs after the loop's current iteration.
Idempotent; never closes the fd."
    (fd-unwatch/puma watcher))
  (defun drain-close-callbacks (&optional max-iterations)
    (if max-iterations
        (drain-close-callbacks/puma max-iterations)
        (drain-close-callbacks/puma)))
  (defun listener-bound-address (listener)
    (tcp-bound-endpoint/puma (listener-handle listener)))
  (defun listener-bound-port (listener)
    (nth-value 1 (tcp-bound-endpoint/puma (listener-handle listener))))
  (defun socket-bound-address (socket)
    (udp-bound-endpoint/puma (connection-handle socket)))
  (defun socket-bound-port (socket)
    (nth-value 1 (udp-bound-endpoint/puma (connection-handle socket))))
  ;; Declared, not defined: this file is compiled before the puma backend. A
  ;; defvar here would bind it to NIL and stop the backend's own defvar from
  ;; filling it in, since defvar only assigns to an unbound variable.
  (declaim (special *fd->conn* *fd->handle* *fd->listeners*))
  (defun fd-loop-owned-p (fd)
    (or (not (null (cht-gethash fd *fd->conn*)))
        (not (null (cht-gethash fd *fd->handle*)))
        (not (null (cht-gethash fd *fd->listeners*)))))
  (defun connection-fileno (connection)
    (connection-fileno/puma connection))
  (defun connection-local-port (connection)
    (connection-local-port/puma connection))
  (defun connection-take-over (connection)
    (connection-take-over/puma connection)))

#-(or pnet-backend-libuv windows pnet-backend-puma)
(progn
  (defvar *backend* :libev)
  (declaim (inline event-loop-run event-loop-stop
                   tcp-listen tcp-connect tcp-read tcp-write tcp-close
                   tcp-listen-close udp-listen udp-recv udp-send udp-send-batch udp-client udp-close
                   timer-start timer-stop
                   signal-start signal-stop))

  (defun event-loop-run ()
    "Run the event loop on the calling thread until EVENT-LOOP-STOP stops it."
    (event-loop-run/libev))

  (defun event-loop-run-once ()
    "Run the event loop once (non-blocking)."
    (event-loop-run-once/libev))

(defun event-loop-stop () (event-loop-stop/libev))
  (defun tcp-listen (address port &key (backlog 128) read-cb on-accept on-error
                                    reuseport v6only family)
    (tcp-listen/libev address port :backlog backlog :read-cb read-cb
                      :on-accept on-accept :on-error on-error
                      :reuseport reuseport :v6only v6only :family family))
  (defun tcp-read (connection callback) (tcp-read/libev connection callback))
  (defun tcp-write (connection data &key on-error on-write)
    (tcp-write/libev connection data on-error on-write))
  (defun tcp-connect (address port &key read-cb on-connect on-error)
    (tcp-connect/libev address port :read-cb read-cb
                       :on-connect on-connect :on-error on-error))
  (defun unix-connect (path &key read-cb on-connect on-error)
    (unix-connect/libev path :read-cb read-cb
                        :on-connect on-connect :on-error on-error))
  (defun tcp-close (connection) (tcp-close/libev connection))
  (defun tcp-listen-close (listener) (tcp-listen-close/libev listener))
  (defun udp-listen (address port &key reuseport)
    (udp-listen/libev address port :reuseport reuseport))
  (defun udp-client (address port) (udp-client/libev address port))
  (defun udp-recv (socket callback &optional shared batch batch-size buffer-size)
    (udp-recv/libev socket callback shared batch batch-size buffer-size))
  (defun udp-send (socket data address &key on-error)
    (udp-send/libev socket data address on-error))
  (defun udp-send-batch (socket items on-error)
    (udp-send-batch/libev socket items on-error))
  (defun udp-close (socket) (udp-close/libev socket))
  (defun timer-start (timeout repeat callback)
    (timer-start/libev timeout repeat callback))
  (defun timer-stop (handle) (timer-stop/libev handle))
  (defun signal-start (signal callback)
    (signal-start/libev signal callback))
  (defun signal-stop (handle) (signal-stop/libev handle))
  (defun %loop-fire (thunk)
    "Run THUNK on the loop's thread at its next iteration. T when queued, NIL
when no loop runs to take it. Order is not kept here: CALL-ON-LOOP keeps it."
    (%loop-fire/libev thunk))
  (defun current-loop ()
    "A handle for the loop this thread runs: each thread's key in per-thread
mode, :SHARED otherwise. Handles are opaque; pass one back to CALL-ON-LOOP."
    (%current-loop/libev))
  (defun %loop-fire-on (loop thunk)
    "Run THUNK on LOOP's thread at its next iteration, where LOOP is a handle
from CURRENT-LOOP. T when queued, NIL when that loop is not running."
    (%loop-fire-on/libev loop thunk))
  (defun fd-watch (fd &key on-readable on-writable)
    "Watch FD, which the loop does not own and never closes: ON-READABLE and
ON-WRITABLE are called with the watcher on the loop's thread, again and again
while FD stays ready (level-triggered). Either may be NIL. Safe from any
thread; from another thread than the loop's the watcher is armed on the loop.
Call FD-UNWATCH before closing FD. Returns the FD-WATCHER."
    (fd-watch/libev fd on-readable on-writable))
  (defun fd-unwatch (watcher)
    "Stop WATCHER. No callback of it runs after this returns on the loop's
thread; from another thread, none runs after the loop's current iteration.
Idempotent; never closes the fd."
    (fd-unwatch/libev watcher))
  (defun drain-close-callbacks (&optional max-iterations)
    ;; A close from a thread which is not the loop's is queued and delivered by
    ;; the loop, because libev's stop and free are only safe there - so there is
    ;; something to deliver after all. A close from the loop's own thread, or
    ;; with no loop running, is already done by the time it returns.
    ;;
    ;; MAX-ITERATIONS is forwarded only when it was given. Passing on a NIL would
    ;; not forward "no argument", it would forward the *value* NIL, and the two
    ;; backends treat that differently for a reason nobody chose: LOOP's TO bound
    ;; of NIL means "no bound" on the libuv side, while comparing against NIL here
    ;; is a type error. One call site, two meanings, and the suite found it.
    (if max-iterations
        (drain-close-callbacks/libev max-iterations)
        (drain-close-callbacks/libev)))
  (defun listener-bound-address (listener)
    (tcp-bound-endpoint/libev (listener-handle listener)))
  (defun listener-bound-port (listener)
    (nth-value 1 (tcp-bound-endpoint/libev (listener-handle listener))))
  (defun socket-bound-address (socket)
    (udp-bound-endpoint/libev (connection-handle socket)))
  (defun socket-bound-port (socket)
    (nth-value 1 (udp-bound-endpoint/libev (connection-handle socket))))
  ;; Declared, not defined, for the same reason as the libuv section: this file
  ;; is compiled before the backend that defines them, and a defvar here would
  ;; bind them to NIL and stop the backend's own initialisation.
  (declaim (special *fd->entry* *fd->listeners*))
  (defun fd-loop-owned-p (fd)
    (or (not (null (cht-gethash fd *fd->entry*)))
        (not (null (cht-gethash fd *fd->listeners*)))))
  (defun connection-fileno (connection)
    (connection-fileno/libev connection))
  (defun connection-local-port (connection)
    (connection-local-port/libev connection)))
