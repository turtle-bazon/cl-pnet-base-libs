(in-package #:cl-pnet)

(defvar *per-thread-loops-p* nil
  "When T, each thread gets its own event loop, and every loop's state is
keyed by that thread. When NIL the process has one shared loop, keyed by
:SHARED, and a second concurrent run is refused - the historical contract.")

;;; ---- per-loop state keys ----
;;;
;;; One pattern, the same as the puma backend: every piece of loop state lives
;;; in a table keyed by EV-CURRENT-KEY, which is the calling thread in
;;; per-thread mode and :SHARED otherwise. Looking state up by the thread that
;;; asks is what makes a callback - which always runs on its own loop's thread
;;; - see its own loop's flags, queues and wakeup watcher rather than a
;;; neighbour's.

(defvar *ev-target-key* nil
  "When bound, the loop key that state lookups should use instead of the
calling thread. A close or an arm requested from a foreign thread targets the
loop that owns the watcher, not the loop the caller happens to run; binding
this around the work makes every per-loop table - the loop pointer itself, the
close queue, the creation pump - resolve to the owner.")

(defun ev-current-key ()
  "The key this thread's loop state lives under, or the bound target key."
  (or *ev-target-key*
      (if *per-thread-loops-p* (bt:current-thread) :shared)))

(defmacro with-ev-key ((key) &body body)
  "Run BODY with loop-state lookups resolving to KEY. NIL means \"this thread\"."
  `(let ((*ev-target-key* ,key)) ,@body))

(defun ev-key-is-this-thread-p (key)
  "Whether KEY is this thread's own loop key."
  (if *per-thread-loops-p* (eq key (bt:current-thread)) (eq key :shared)))

(defvar *ev-loops* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Event loops by key: one per thread in per-thread mode, one :SHARED loop
otherwise.")

(defun ev-loop-for-thread ()
  "Get the event loop for the current key."
  (cht-gethash (ev-current-key) *ev-loops*))

(defun (setf ev-loop-for-thread) (loop)
  (setf (cht-gethash (ev-current-key) *ev-loops*) loop))

(defvar *ev-loop-created-p-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Created-p flags by key.")

(defun ev-loop-created-p-for-thread ()
  (cht-gethash (ev-current-key) *ev-loop-created-p-table*))

(defun (setf ev-loop-created-p-for-thread) (val)
  (setf (cht-gethash (ev-current-key) *ev-loop-created-p-table*) val))

(defun ensure-ev-loop ()
  "Ensure the event loop is initialized for this thread's key."
  (if *per-thread-loops-p*
      (if (ev-loop-created-p-for-thread)
          (ev-loop-for-thread)
          (let ((loop (cl-plibev:ev-loop-new 0)))
            (setf (ev-loop-for-thread) loop)
            (setf (ev-loop-created-p-for-thread) t)
            loop))
      (or (ev-loop-for-thread)
          (setf (ev-loop-for-thread) (cl-plibev:ev-default-loop)))))


;;; libev backend — thin wrapper around raw libev + libc.
;;;
;;; Design:
;;;   One CFFI callback dispatches all IO events via fd lookup.
;;;   One hash table (*fd->entry*) maps fd -> an FD-ENTRY holding the
;;;   connection, its watcher handle and its send scratch buffer.
;;;   Write buffer lives on the connection struct.
;;;   Every registry table is #+sbcl :synchronized #+sbcl t: registrations happen on
;;;   whichever thread asks while the loop thread reads and removes from the
;;;   same tables, and plain tables corrupted exactly there on libuv (caught
;;;   live by SBCL during a concurrent insert-while-growing). Same rule both
;;;   backends; do not simplify away.

;;; ---- state ----

;;; One per-fd record holding the connection, its watcher handle, and the
;;; send scratch buffer. One table and one lookup per event instead of three
;;; tables and three lookups.
(defstruct (fd-entry (:constructor %make-fd-entry))
  (conn nil)
  (handle nil)
  (scratch nil))

(defvar *fd->entry* (cl-cht:make-cht :test 'eql :size 65536 :mode :auto))

(declaim (inline fd-entry-of fd-conn-of fd-handle-of))
(defun fd-entry-of (fd)
  (cht-gethash fd *fd->entry*))

(defun fd-conn-of (fd)
  (let ((entry (fd-entry-of fd)))
    (and entry (fd-entry-conn entry))))

(defun fd-handle-of (fd)
  (let ((entry (fd-entry-of fd)))
    (and entry (fd-entry-handle entry))))

;;; Callback registry: watcher-address -> callback. Used for server accept
;;; callbacks and connect completion callbacks.
(defvar *io-callbacks* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))

;;; Buffer sizes
(defconstant +ev-scratch-size+ 262144)

(defconstant +udp-max-datagram+ 65507
  "The largest UDP payload that fits an IPv4 datagram. Sizes the per-socket
send buffer; anything larger takes the allocating path.")

;;; Cancellation report for a connect closed before completion. Same value
;;; the libuv backend reports (UV_ECANCELED): errno ECANCELED is 125 here
;;; too, and one contract means one code for "asked, then withdrawn".
(defconstant +ev-connect-cancelled+ -125)
(defconstant +ev-write-cancelled+ -125
  "Cancellation code for a UDP send on a socket that is gone - the same
value the libuv and puma backends report, so a caller that switches
backends sees one number for \"nothing to send on\".")

;;; ---- libev handle struct ----
;;; Replaces plist for direct slot access. Connection-only (listeners stay as plists).

(defstruct (ev-handle (:constructor %make-ev-handle))
  fd                          ; socket fd
  io                          ; watcher pointer
  buf                         ; recv buffer (static vector: the kernel fills it)
  (read-cb nil)               ; read callback
  (write-queue nil)           ; head of write queue: list of (vec offset total on-error on-write)
  (write-queue-tail nil)      ; tail cons cell for O(1) append
  (read-stopped nil)          ; t when read side is shut down
  (read-array nil)            ; pre-allocated fill-pointer Lisp array for read octets
  (udp-batch nil)            ; recvmmsg batch, made on the first datagram
  (udp-batch-size nil)       ; receive batch depth override
  (udp-batch-buffer-size nil) ; receive slot size override
  (udp-callback nil)         ; cached receive callback
  (udp-batch-mode nil)       ; deliver a list of datagrams per recvmmsg
  (udp-shared nil)           ; cached shared-peer mode
  (udp-send-buf nil)         ; staging buffer of the small-datagram send
  (loop-key nil))            ; loop key that owns this watcher, for foreign closes

(declaim (inline %copy-ub8-to-foreign ensure-scratch))

(defun ensure-scratch (fd needed)
  "A foreign scratch buffer for FD, at least NEEDED octets.

NIL on a build that can send straight from the vector: the bytes go
down the socket from the storage the caller already owns, so there is
nothing to stage.  That is 256 KiB of foreign memory per socket not
allocated, and one copy of every message not made."
  #+sbcl
  (declare (ignore fd needed))
  #+sbcl nil
  #-sbcl
  (let* ((entry (fd-entry-of fd))
         (scratch (and entry (fd-entry-scratch entry))))
    (cond ((and scratch (>= (cdr scratch) needed))
           (car scratch))
          (t
           (when scratch (cffi:foreign-free (car scratch)))
           (let* ((size (max needed 262144))
                  (buf (cffi:foreign-alloc :char :count size)))
             (unless entry
               (setf entry (%make-fd-entry)
                     (cht-gethash fd *fd->entry*) entry))
             (setf (fd-entry-scratch entry) (cons buf size))
             buf)))))

;;; ---- fast bulk copy ----

(defun %copy-ub8-to-foreign (vec ptr len &optional (start 0))
  (declare (type (vector (unsigned-byte 8)) vec)
           (type cffi:foreign-pointer ptr)
           (type fixnum len))
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index vec 0)
    (declare (type (simple-array (unsigned-byte 8) (*)) data)
             (type fixnum index))
    (sb-kernel:copy-ub8-to-system-area
     data (+ index start)
     (sb-sys:int-sap (cffi:pointer-address ptr))
     0 len))
  #-sbcl
  (loop for i of-type fixnum from 0 below len
        do (setf (cffi:mem-aref ptr :unsigned-char i)
                 (aref vec (+ start i)))))

;;; ---- write queue (simple list of chunks) ----
;;; Each chunk: (vec offset total on-error on-write)

(defun %drop-read-watch (fd handle w)
  "Stop watching FD for reads, keeping the write watch if anything is queued.

libev has one watcher per fd carrying both directions, so EV_STOP stops writes
too. Stopping it here meant that after a peer half-closed, a write re-armed the
watcher, the read fired again immediately with EOF, and the watcher was stopped
again - the write was never flushed and a pending close never completed. libuv's
UV_READ_STOP affects reads only, which is why writing after a half-close worked
there and not here."
  (if (ev-handle-write-queue handle)
      (progn (cl-plibev:ev-io-set w fd cl-plibev:+ev-write+)
             (%start-io w))
      (cl-plibev:ev-io-stop (ensure-ev-loop) w)))

(defun ev-read-interest-only (fd watcher)
  "Watch FD for reading only, now that nothing is queued to write.

A writable watcher with an empty queue makes libev return from every wait
at once, spending the loop thread on a socket that only waits for a reply."
  (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
  (cl-plibev:ev-io-set watcher fd cl-plibev:+ev-read+)
  (%start-io watcher))

(defun try-flush-write-queue (fd watcher &optional entry)
  "Drain CONNECTION's queued writes as far as the socket will take them.

ENTRY is the fd-entry the caller already looked up, when it has one: it is
the same object FD-CONN-OF would find, so passing it is not a shortcut over
a re-read, it is the read. Callers that have it save a locked table lookup
per writable event."
  (declare (optimize (speed 3) (safety 0) (debug 0))
           (type fixnum fd))
  (let ((conn (if entry (fd-entry-conn entry) (fd-conn-of fd))))
    (unless conn (return-from try-flush-write-queue))
    (let* ((handle (connection-handle conn))
           (wq (ev-handle-write-queue handle)))
      (unless wq
        (ev-read-interest-only fd watcher)
        (return-from try-flush-write-queue))
      ;; Drain loop: try to send as many chunks as possible.
      (loop
        (let* ((chunk (car wq))
               (vec (car chunk))
               (offset (cadr chunk))
               (total (caddr chunk))
               (on-write (car (cddddr chunk)))
               (remaining (- total offset))
               (scratch (ensure-scratch fd remaining)))
          (multiple-value-bind (n err)
              (%send-from-vector fd vec offset remaining scratch)
            (cond
              ((>= n remaining)
               ;; Chunk fully sent — advance to next.
               (let ((rest (cdr wq)))
                 (setf (ev-handle-write-queue handle) rest)
                 (unless rest (setf (ev-handle-write-queue-tail handle) nil))
                 (when on-write (funcall on-write total))
                 ;; ON-WRITE is the application's, and it may close the
                 ;; connection. An immediate close, which is what a callback
                 ;; closing with nothing left queued gets, frees WATCHER and
                 ;; clears the descriptor's registration before returning.
                 ;; Every touch below would then use freed memory - the
                 ;; re-arm that follows is what turns that into a watcher
                 ;; libev still invokes after it has been freed.
                 ;;
                 ;; FD-ENTRY-HANDLE is the registration. FORGET-EV-CONNECTION
                 ;; clears it before an immediate close is delivered, and a
                 ;; close with data still queued (the pending branch) leaves
                 ;; it in place, so this asks exactly whether the watcher is
                 ;; still ours to re-arm. ENTRY is NIL only for a caller that
                 ;; did not have one, which then has no registration to ask.
                 (when (and entry (null (fd-entry-handle entry)))
                   (return))
                 ;; Re-read the queue rather than trusting REST: ON-WRITE is
                 ;; the application's, and sending again from it is ordinary -
                 ;; answer-then-close does exactly that. Going back to
                 ;; read-only on the strength of the pre-callback value would
                 ;; arm the watcher for read only with data still queued, and
                 ;; nothing would come along to flush it: the data would not
                 ;; be sent and a pending close would never complete.
                 (unless (ev-handle-write-queue handle)
                   ;; Queue empty — finish a pending close, or go read-only.
                   ;; DO-CLOSE stops and frees WATCHER itself, so it comes
                   ;; first: re-arming and then closing would touch a watcher
                   ;; the close just freed.
                   (if (connection-close-pending conn)
                       (progn
                         (setf (connection-close-pending conn) nil)
                         (do-close fd watcher conn))
                       (ev-read-interest-only fd watcher))
                   (return))
                 ;; More chunks — continue loop. Re-read the queue, since
                 ;; ON-WRITE may have queued more; REST alone misses those.
                 (setf wq (or (ev-handle-write-queue handle) rest))
                 (unless wq (return))))
              ((> n 0)
               ;; Partial send — advance offset, stop draining.
               (setf (cadr (car wq)) (+ offset n))
               (return))
(t
                 ;; EAGAIN or error — check which.
                 (if (= err cl-pnet-sockets:+eagain+)
                     ;; EAGAIN — stop draining, will retry on next EV_WRITE.
                     (return)
                     ;; Real error — clear queue, call on-error, close.
                     (progn
                       (let ((on-error (car (cdddr chunk))))
                         (setf (ev-handle-write-queue handle) nil
                               (ev-handle-write-queue-tail handle) nil)
                         (ev-read-interest-only fd watcher)
                         (when on-error (funcall on-error (- err))))
                       (return)))))))))))

;;; ---- callback ----

(defvar *ev-loop-callback-thread* nil
  "The thread currently inside an event-loop callback, or NIL.

Set by call-in-loop-callback - the places a stop can usefully be asked for - and
cleared by unwind-protect. It is what tells a stop called from a callback (the
loop's own thread, where ev_break works) from one called by somebody else (where
it must be delivered as a wakeup). A thread variable rather than a global because
two threads may both be inside callbacks, and the answer has to be about the
caller.")

(defun call-in-loop-callback (thunk)
  "Call THUNK with *ev-loop-callback-thread* naming this thread.

event-loop-stop asks which thread it was called from, and the answer decides
whether ev_break is enough or the request has to go as a wakeup.

A function, not a macro: the callbacks that use it are reached through a C
trampoline that resolves symbols at run time, so a macro expands here at compile
time and leaves the callback calling a function that does not exist."
  (let ((*ev-loop-callback-thread* (bt:current-thread)))
    (unwind-protect (funcall thunk)
      (setf *ev-loop-callback-thread* nil))))

(defvar *ev-loop-running-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Which threads have a loop inside ev_run, in per-thread mode.

Tracked for the same reason the libuv backend tracks it, and it is what makes
the two answer the same question the same way: is there a loop to leave
something for? Cleared by unwind-protect so a loop that exits through an error
does not go on claiming to run. Keyed per loop, so one worker's run says
nothing about another's.")

(defvar *ev-loop-running* nil
  "Whether the shared loop is inside ev_run. The singular case's flag, kept as
a plain variable because that is what it always was - per-thread mode uses the
table above.")

(defun ev-loop-running-for-key-p (key)
  (if *per-thread-loops-p*
      (cht-gethash key *ev-loop-running-table*)
      *ev-loop-running*))

(defun ev-loop-running-p ()
  (ev-loop-running-for-key-p (ev-current-key)))

(defun (setf ev-loop-running-p) (val)
  (if *per-thread-loops-p*
      (if val
          (setf (cht-gethash (ev-current-key) *ev-loop-running-table*) val)
          (cht-remhash (ev-current-key) *ev-loop-running-table*))
      (setf *ev-loop-running* val)))

;;; ---- waking the loop when something changes from another thread ----
;;;
;;; ev_break only works from inside the loop: it sets a flag the loop reads on its
;;; next iteration, and from another thread the loop may never take one. Measured
;;; on this libev, a stop from another thread left a loop running with a timer
;;; waking it every 50ms, and the join never returned.
;;;
;;; The same is true of every other watcher, and for a second reason. A loop
;;; blocked in epoll_wait computed its timeout from the watchers it already had,
;;; and libev does not wake the loop when a watcher is added from elsewhere: a
;;; 50ms timer armed from another thread never fired while a 5s timer was
;;; registered, and neither did one armed to repeat every 50ms over three seconds.
;;; A 200ms one did. So a connection, a listener or a timer registered off the
;;; loop's thread is not merely late - it can be ignored until the loop wakes for
;;; some unrelated reason, which for an idle loop with nothing else registered is
;;; never.
;;;
;;; ev_async_send is libev's supported wakeup and its callback runs on the loop's
;;; own thread, which is where ev_break works and where the deadline is recomputed.

;;; One wakeup watcher per loop, created on that loop's thread on first use and
;;; kept for the process.
;;;
;;; Started once, on the loop's own thread, at the start of every run - and never
;;; stopped while the process stands. Starting it from any other thread is what
;;; aborted the process: ev_async_start is an ev_io_start, and this libev asserts
;;; on a start that races the loop's own use of the watcher. Sending, by
;;; contrast, is what the primitive is for and has never been implicated in any
;;; abort across hundreds of measured runs. So the rule is: the loop thread
;;; starts, any thread sends, nobody stops.
;;;
;;; A started watcher is an active one, so a loop with nothing registered waits
;;; rather than returning. That is a deliberate contract change - see
;;; EVENT-LOOP-RUN - and the price of a wakeup no thread can break.
(defvar *ev-stop-async-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "The wakeup watcher per thread, in per-thread mode.")

(defvar *ev-stop-async* nil
  "The shared loop's wakeup watcher. Per-thread mode uses the table.")

(defun ev-stop-async ()
  (if *per-thread-loops-p*
      (cht-gethash (ev-current-key) *ev-stop-async-table*)
      *ev-stop-async*))

(defun (setf ev-stop-async) (watcher)
  (if *per-thread-loops-p*
      (if watcher
          (setf (cht-gethash (ev-current-key) *ev-stop-async-table*) watcher)
          (cht-remhash (ev-current-key) *ev-stop-async-table*))
      (setf *ev-stop-async* watcher)))

(defvar *ev-stop-requested-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Whether the wakeup now outstanding is a stop rather than a change of
watchers, per thread in per-thread mode.")

(defvar *ev-stop-requested* nil
  "The shared loop's outstanding-stop flag. Per-thread mode uses the table.")

(defun ev-stop-requested-p ()
  (if *per-thread-loops-p*
      (cht-gethash (ev-current-key) *ev-stop-requested-table*)
      *ev-stop-requested*))

(defun (setf ev-stop-requested-p) (val)
  (if *per-thread-loops-p*
      (if val
          (setf (cht-gethash (ev-current-key) *ev-stop-requested-table*) val)
          (cht-remhash (ev-current-key) *ev-stop-requested-table*))
      (setf *ev-stop-requested* val)))

#+sbcl
(progn
  (defun reset-ev-foreign-state-for-save ()
    "Forget the loop's wakeup watcher before a core is written.

Same reason as the libuv twin: the watcher lives in C malloc, which does
not survive save/restore, and the entry reuses whatever it finds. NILing
it here makes the next entry create it fresh."
    (cht-clrhash *ev-stop-async-table*)
    (setf *ev-stop-async* nil)
    (values))
  (pushnew 'reset-ev-foreign-state-for-save sb-ext:*save-hooks*))

(cffi:defcallback ev-stop-async-cb :void
    ((loop :pointer) (w :pointer) (revents :int))
  (declare (ignore w revents))
  ;; Nothing here starts or stops the watcher, on purpose. It was started once,
  ;; on this thread, before the run began, and it stays started: stopping it and
  ;; starting it again per wakeup is the churn that aborted the process, and a
  ;; send that arrives while this callback runs simply sets `sent` again, which
  ;; libev delivers as another turn. There is no lost wakeup to guard against.
  ;;
  ;; Closes before a stop. A stop that breaks the loop with closes still queued
  ;; leaves those descriptors to a later run, or to a caller that assumed a close
  ;; had happened - and the caller is exactly what a stop is usually for.
  ;; Creations before closes: their watchers feed every other queue, same order
  ;; as the libuv pump.
  (pump-run-ev-creations)
  (deliver-ev-closes)
  (when (ev-stop-requested-p)
    (setf (ev-stop-requested-p) nil)
    ;; Measured: a break taken here, from inside the loop's own callback, takes
    ;; effect even with the async still started - the loop returns. What did not
    ;; work, back in r417, was breaking from anywhere else.
    (cl-plibev:ev-break loop 1)))

(defun ensure-stop-async ()
  "The wakeup watcher, creating it on first use.

Call only on the loop's own thread - in practice, only from event-loop-run at
entry. Creating it from wherever a wakeup happens to be needed lets two threads
meet inside the init on the default loop, which is undefined behaviour and
aborts the process far from the cause; every foreign path in this file sends
only if the watcher already exists."
  (or (ev-stop-async)
      (let ((w (cffi:foreign-alloc :char :count cl-plibev:+ev-async-size+)))
        (cl-plibev:ev-async-init w (cffi:callback ev-stop-async-cb))
        (setf (ev-stop-async) w))))

(defun wake-loop ()
  "Make the loop notice a change made from another thread.

Send only, never start: the watcher was started once, on the loop's own thread,
before the run began, and starting it from here is the call that aborted the
process. Nothing when there is no loop running or no watcher yet: a change made
before either exists is picked up when the loop starts."
  ;; In per-thread mode a call from a loop's own thread - every watcher start
  ;; and every callback close - wakes only that loop: the common case must not
  ;; pay a send per worker. A call from a thread that runs no loop is a close
  ;; or a stop left for somebody else, and there is no way to tell which
  ;; worker owns the descriptor, so every running loop is woken. One async
  ;; send each is cheap next to guessing wrong.
  (if *per-thread-loops-p*
      (let ((key (ev-current-key)))
        (if (cht-gethash key *ev-loop-running-table*)
            (let ((watcher (cht-gethash key *ev-stop-async-table*))
                  (loop (cht-gethash key *ev-loops*)))
              (when (and watcher loop)
                (cl-plibev:ev-async-send loop watcher)))
            (let ((pending nil))
              (cht-maphash (lambda (k watcher)
                         (when (and watcher
                                    (cht-gethash k *ev-loop-running-table*))
                           (let ((loop (cht-gethash k *ev-loops*)))
                             (when loop (push (cons loop watcher) pending)))))
                       *ev-stop-async-table*)
              (dolist (pair pending)
                (ignore-errors (cl-plibev:ev-async-send (car pair) (cdr pair)))))))
      (when (and (ev-loop-running-p) (ev-stop-async))
        (cl-plibev:ev-async-send (ensure-ev-loop) (ev-stop-async)))))


(defun wake-loop-for-key (key)
  "Wake KEY's loop, if it is running. Used when work was queued for a loop
that is not the caller's: sending to the caller's own loop would leave the
owner asleep with its queue unread."
  (if *per-thread-loops-p*
      (let ((watcher (cht-gethash key *ev-stop-async-table*))
            (loop (cht-gethash key *ev-loops*)))
        (when (and watcher loop
                   (cht-gethash key *ev-loop-running-table*))
          ;; As in wake-loop: send only, never start. A failure here means the
          ;; owner is going away, and the queued work is then nobody's.
          (ignore-errors (cl-plibev:ev-async-send loop watcher))))
      (wake-loop)))


(defvar *ev-loop-thread-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "The thread inside event-loop-run, per thread in per-thread mode.

What decides whether a close may touch libev directly. libev's stop, start and
free are only safe on the thread its loop runs on, and the price of getting that
wrong is measured: a close from another thread reaches epoll_ctl for a
descriptor that has already gone, and this libev answers by aborting the process.
Fixing the order of the two lines does not fix it - freeing the watcher straight
afterwards trips a second assertion instead.

Keyed, because in per-thread mode each loop has its own runner, and asking
\"is the loop running on somebody else\" must never answer for the neighbour's.")

(defvar *ev-close-queues* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Closes waiting for a loop's own thread, per key. Newest first.")

(defvar *ev-close-lock* (bt:make-lock)
  "Held while a close queue is pushed to or popped from, and while the
outstanding count is read or changed. One lock for every queue: the critical
sections are a push and a pop, and a close that woke the wrong loop is far
more expensive than the contention.")

(defvar *ev-close-outstanding-table* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Closes asked for and not yet finished, per key: queued, or being run now.

A count rather than the queue's length, and the difference is a race that costs
an afternoon if it is got wrong. DELIVER-EV-CLOSES pops a thunk before running
it, so a queue that is empty does not mean the closes are done - it means one is
mid-flight. A caller that trusted the empty queue returned from
DRAIN-CLOSE-CALLBACKS while a close was still running, allocated its next handle
on the memory that close was about to free, and handed libev a watcher whose
memory had gone: no accepts served, and an ev_io_start assertion sooner or later.
Measured as tests/test-tls-server.lisp hanging on its second case, with the drain
reporting everything delivered.")

(defun ev-close-queue ()
  (cht-gethash (ev-current-key) *ev-close-queues*))

(defun (setf ev-close-queue) (q)
  (if q
      (setf (cht-gethash (ev-current-key) *ev-close-queues*) q)
      (cht-remhash (ev-current-key) *ev-close-queues*)))

(defun ev-close-outstanding ()
  (or (cht-gethash (ev-current-key) *ev-close-outstanding-table*) 0))

(defun (setf ev-close-outstanding) (n)
  (if (plusp n)
      (setf (cht-gethash (ev-current-key) *ev-close-outstanding-table*) n)
      (cht-remhash (ev-current-key) *ev-close-outstanding-table*)))

(defvar *ev-loop-thread* nil
  "The thread inside event-loop-run on the shared loop, or NIL. Per-thread mode
uses the table.")

(defun ev-loop-thread ()
  (if *per-thread-loops-p*
      (cht-gethash (ev-current-key) *ev-loop-thread-table*)
      *ev-loop-thread*))

(defun (setf ev-loop-thread) (th)
  (if *per-thread-loops-p*
      (if th
          (setf (cht-gethash (ev-current-key) *ev-loop-thread-table*) th)
          (cht-remhash (ev-current-key) *ev-loop-thread-table*))
      (setf *ev-loop-thread* th)))

(defun ev-loop-thread-for-key (key)
  (if *per-thread-loops-p*
      (cht-gethash key *ev-loop-thread-table*)
      *ev-loop-thread*))

(defun ev-loop-owned-elsewhere-for-key-p (key)
  (let ((th (ev-loop-thread-for-key key)))
    (and th (not (eq th (bt:current-thread))))))

(defun on-ev-loop-thread-p ()
  "Whether this thread is the one event-loop-run is running on."
  (let ((th (ev-loop-thread)))
    (and th (eq th (bt:current-thread)))))

(defun ev-loop-owned-elsewhere-p ()
  "Whether another thread owns the loop: running it, or entering it now.

The thread pointer settles it, not the running flag - same rule as the
libuv backend. The entry sets the pointer before starting its wakeup
watcher and clears it in an unwind-protect, so non-nil-and-not-me covers
the running loop AND the entry window. Every decision to start a watcher
oneself, or to defer it to the pump, asks this."
  (ev-loop-owned-elsewhere-for-key-p (ev-current-key)))

(defun ev-loop-owner-alive-p ()
  "Whether the thread that owns the loop is still running - see the libuv
twin. A wait that only watches the pointer parks behind a corpse."
  (let ((th (ev-loop-thread)))
    (and th (bt:thread-alive-p th))))

(defun await-ev-handles (&optional (tries 500))
  "Wait until the loop entry has created its wakeup watcher, or gone.

A foreign request that must defer needs the watcher to send on, and the
watcher is created at the entry - so between a loop thread being spawned
and its entry reaching that creation there is nothing to send on. The
window is microseconds: the entry creates the watcher before it marks the
loop running. Ends early if the thread gives up, so a failed entry cannot
park a caller here."
  (loop repeat tries
        while (and (ev-loop-owned-elsewhere-p)
                   (null (ev-stop-async))
                   (ev-loop-owner-alive-p))
        do (sleep 0.001))
  (ev-stop-async))

(defvar *ev-pump-creations-tables* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Per-loop creation-thunk tables, by loop key. Each loop only ever drains its
own: a thunk queued for one loop must run on that loop's thread, and a shared
table would let whichever loop woke first run a neighbour's watcher creation -
an off-loop ev_io_start, which is what aborts this libev.")

;;; Creation thunks waiting for the pump, keyed by fresh owner object in the
;;; per-loop table above.
;;;
;;; Every libev call that joins loop state - ev_io_start into the poll set,
;;; ev_timer_start into the timer heap, and the same for signals - must run on
;;; the loop's thread while it runs: from anywhere else they race the loop's
;;; own walks, and the timer heap answers with an abort. Off-loop starts
;;; therefore queue a zero-argument thunk instead of calling anything; the
;;; async callback runs them on the loop, creations before closes. Each entry
;;; is (thunk on-error live), the same claim protocol as the libuv twin: a
;;; waiter that gives up clears live and remhashes under the lock, and dispatch
;;; checks-and-claims under the same lock, so a dead entry never runs and a
;;; live one runs exactly once.

(defvar *ev-pump-creations-lock* (bt:make-lock)
  "Serialises abandoning a creation against dispatching it - see the libuv
twin. Critical sections are one flag and one hash op each, never held
across C calls.")

(defun ev-pump-creations-table ()
  (or (cht-gethash (ev-current-key) *ev-pump-creations-tables*)
      (setf (cht-gethash (ev-current-key) *ev-pump-creations-tables*)
            (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))))

(defun pump-run-ev-creations ()
  "Run queued foreign-thread creations for this loop."
  (let ((pump-creations (ev-pump-creations-table))
        (batch nil))
    ;; Two phases, never mutating inside the iteration: cht-remhash during
    ;; cht-maphash is undefined behaviour. Snapshot first, claim after.
    (cht-maphash (lambda (key entry)
               (push (cons key entry) batch))
             pump-creations)
    (dolist (pair batch)
      (destructuring-bind (key . (thunk on-error live)) pair
        (declare (ignore on-error))
        ;; Claim under the abandon lock, contained like every dispatch here:
        ;; a thunk that signals must neither unwind through C nor wedge the
        ;; entries behind it.
        (bt:with-lock-held (*ev-pump-creations-lock*)
          (when (and (car live)
                     (eq (cht-gethash key pump-creations) (cdr pair)))
            (cht-remhash key pump-creations)
            (handler-case (funcall (the function thunk))
              (serious-condition (c)
                (format *error-output*
                        "~&cl-pnet libev pump: creation thunk signalled ~A; dropped.~%" c)
                (force-output *error-output*)))))))))

(defun ev-create-sync (key make-thunk &optional (tries 2000))
  "Queue MAKE-THUNK for the pump and wait, bounded, for its result cell.

MAKE-THUNK takes the cell and, run on the loop's thread, fills it result
first, flag last - the waiter spins on the flag and reads the result
unwatched. Returns the result, or NIL when the wait times out; the entry
is cht-remhash'd first and the pump drops cleared entries, so a late run finds
nothing for a caller that gave up. Only for handle-returning creations.
When the owner is gone there is nobody left to dispatch, so this returns
NIL at once instead of waiting out the bound - same fail-fast as the
libuv twin."
  (await-ev-handles)
  ;; Provably dead: no pump will ever fire for this entry. Queue nothing,
  ;; wait for nothing.
  (unless (and (ev-stop-async) (ev-loop-owner-alive-p))
    (return-from ev-create-sync nil))
  (let ((cell (list :pending nil))
        (live (list t))
        (pump-creations (ev-pump-creations-table)))
    (setf (cht-gethash key pump-creations)
          (list (lambda () (funcall make-thunk cell)) nil live))
    (when (ev-stop-async)
      (cl-plibev:ev-async-send (ensure-ev-loop) (ev-stop-async)))
    ;; The owner dying mid-wait ends the wait: checked every tenth spin.
    (loop for i from 1 to tries
          until (eq (car cell) :done)
          when (and (zerop (mod i 10)) (not (ev-loop-owner-alive-p)))
            do (return nil)
          do (sleep 0.001))
    (unless (eq (car cell) :done)
      (bt:with-lock-held (*ev-pump-creations-lock*)
        (setf (car live) nil)
        (cht-remhash key pump-creations)))
    (when (eq (car cell) :done)
      (cadr cell))))

(defun ev-queue-fire (thunk &optional (key (ev-current-key)))
  "Queue THUNK for KEY's pump and return at once - see *ev-pump-creations-tables*.

KEY defaults to this thread's loop; a foreign arm passes the handle's owner so
the thunk runs on the loop that owns the watcher.

For requests that report through callbacks or need no answer. Staleness
guards stay in the thunk, which knows what a dead request looks like for
its own kind, and drops it instead of acting. A dead owner drops here too:
queueing onto a pump nobody will ever fire strands the entry until some
unrelated future run."
  (with-ev-key (key)
    (await-ev-handles)
    (unless (and (ev-stop-async) (ev-loop-owner-alive-p))
      (return-from ev-queue-fire nil))
    (let ((live (list t))
          (pump-creations (ev-pump-creations-table)))
      (setf (cht-gethash (list :fire) pump-creations)
            (list (lambda ()
                    (when (car live)
                      (funcall (the function thunk))))
                  nil live))
      (when (ev-stop-async)
        (cl-plibev:ev-async-send (ensure-ev-loop) (ev-stop-async)))
      t)))

(defun ev-closes-queued-p ()
  "Whether any close for this key is queued or still running."
  (bt:with-lock-held (*ev-close-lock*) (plusp (ev-close-outstanding))))

(defun deliver-ev-closes ()
  "Run every queued close. Only safe on the loop's thread, which is the entire
reason there is a queue. A close that fails is reported and the rest still run: one
handle that cannot be closed must not strand every close behind it.

Returns the number of closes run."
  (loop for thunk = (bt:with-lock-held (*ev-close-lock*)
                      (let ((q (ev-close-queue)))
                        (when q
                          (setf (ev-close-queue) (cdr q))
                          (car q))))
        while thunk
        count t
        do (handler-case (funcall thunk)
               (error (c)
                 (format *error-output* "~&cl-pnet: a queued close failed: ~A~%" c)
                 (finish-output *error-output*)))
           (bt:with-lock-held (*ev-close-lock*)
             (setf (ev-close-outstanding) (1- (ev-close-outstanding))))))

(defvar *udp-recv-callbacks* (cl-cht:make-cht :test 'eql :size 65536 :mode :auto)
  "Map fd -> callback for UDP receive handlers.")

(defun fd-still-ours-p (fd watcher)
  "Whether FD is still the descriptor WATCHER was registered against.

A deferred close holds its descriptor open until the loop runs it, and another
thread can open a socket that takes the number in the meantime. Closing FD then
would close somebody else's socket, which is the worst kind of bug to have in a
teardown path: it shows up as an unrelated connection failing. So the owner is
asked, and a descriptor that has moved on is left alone - its new owner will close
it."
  (let ((owner (or (fd-handle-of fd)
                  (cht-gethash fd *fd->listeners*)
                  (cht-gethash fd *udp-recv-callbacks*))))
    (cond ((null owner) t)                       ; ours: nobody has taken it
          ((ev-handle-p owner) (eq (ev-handle-io owner) watcher))
          ((listp owner) (eq (getf owner :io) watcher))
          (t t))))

(defun close-ev-fd (fd watcher)
  "Close FD, if it is still the descriptor WATCHER belongs to."
  (when (and fd (fd-still-ours-p fd watcher))
    (cl-pnet-sockets:c-close fd)))

(defun enqueue-ev-close (thunk &optional (key (ev-current-key)))
  "Close a watcher owned by KEY's loop: here when that is safe, otherwise there.

KEY defaults to this thread's own loop, which is every close from inside a
callback and every backend without per-thread loops. A handle records the loop
key that created it, and a close from another thread passes that: the watcher
belongs to that loop, and stopping or freeing it on a thread that is not its
own is what aborts this libev.

Two cases run THUNK here rather than queueing it. On the owning loop's own
thread, which is every close from inside a callback. And with the owning loop
not running, where nothing is walking that loop's watcher lists - the same
reasoning the libuv backend gives in %deliver-closes-if-idle. That second case
still binds the owner key, so the stop reaches the right loop rather than one
created for the caller.

Otherwise it is queued on the owner's queue and that loop is woken, so it is
delivered by the same wakeup that r419 added for a watcher registered from
another thread."
  (let ((key (or key (ev-current-key))))
    (cond
      ((and (ev-key-is-this-thread-p key) (on-ev-loop-thread-p))
       (funcall thunk))
      ((not (ev-loop-running-for-key-p key))
       (with-ev-key (key) (funcall thunk)))
      (t
       (with-ev-key (key)
         (bt:with-lock-held (*ev-close-lock*)
           (push thunk (ev-close-queue))
           (setf (ev-close-outstanding) (1+ (ev-close-outstanding))))
         (wake-loop-for-key key))))))

(defun drain-close-callbacks/libev (&optional (max-waits 200))
  "Deliver the closes another thread asked for. Returns the number of closes
delivered by this call: everything queued when on the loop's thread, the
leftovers run here after the wait otherwise. Closes the loop itself delivered
while this waited are not counted - they were not this call's work, and an
empty queue is what the zero means.

With the loop running on another thread, its own wakeup callback delivers the
queue and this waits for it to, 20ms apart: a close that had to go through the
loop has already made the caller wait for something. If the loop stops before the
queue empties, the rest is run here - a loop that has returned will never deliver
anything, and not having to track whether the loop is up is the point.

MAX-WAITS bounds the wait rather than the work. It is there for a loop that is
running but not dispatching, and tripping it is reported: a drain that delivered
nothing and said so quietly is the failure this whole mechanism exists to remove.
On a timeout nothing is run here - the loop is still up, and its closes are its
own thread's work, not this one's."
  (if (on-ev-loop-thread-p)
      (deliver-ev-closes)
      (let ((waits 0)
            (timed-out nil))
        (loop while (and (ev-closes-queued-p) (ev-loop-running-p))
              do (incf waits)
                 (when (> waits max-waits)
                   (format *error-output*
                           "~&cl-pnet: closes are still queued after ~D waits; the loop is running but not delivering them~%"
                           waits)
                   (finish-output *error-output*)
                   (setf timed-out t)
                   (return))
                 (sleep 0.02))
        ;; A stopped loop delivers nothing more, so leftovers are run here where
        ;; nothing else walks the watcher lists. A merely silent one keeps its
        ;; queue: running its closes from this thread would stop and free live
        ;; watchers off-loop, which is what the queue exists to prevent.
        (if timed-out 0 (deliver-ev-closes)))))

(defun request-stop-from-elsewhere ()
  "Ask the loop to stop by waking it. The loop's own callback does the break.

In per-thread mode every running loop is asked: a stop normally means the
server is going away, and a caller with no loop of its own has no business
choosing which worker survives. The keys are snapshotted first: CHT-MAPHASH
holds the shard lock while it calls back, and looking a key up in the same
table from inside that callback asks for the same lock twice - a deadlock, not
a slow stop."
  (if *per-thread-loops-p*
      (dolist (key (cl-cht:cht-keys *ev-loop-running-table*))
        (when (cht-gethash key *ev-loop-running-table*)
          (setf (cht-gethash key *ev-stop-requested-table*) t)))
      (setf (ev-stop-requested-p) t))
  (wake-loop))


(defun %start-io (watcher)
  "Start an I/O watcher, and let a running loop know it has one more thing to wait
for. Every I/O start goes through here: a start that does not wake the loop is
the fault this whole section exists to prevent, and one call site out of ten
remembering is not a thing to rely on."
  (cl-plibev:ev-io-start (ensure-ev-loop) watcher)
  (wake-loop))

(defun %start-timer (watcher)
  "Start a timer watcher, waking a running loop so that its new deadline, which
may be the earliest one it has, is seen. The loop clock is refreshed first:
ev_timer_start counts TIMEOUT from the cached mn_now, which ev_run only
updates on entry, so a timer armed after a long off-loop pause (an external
ssh-keygen, say) would otherwise be born already expired."
  (let ((loop (ensure-ev-loop)))
    (cl-plibev:ev-now-update loop)
    (cl-plibev:ev-timer-start loop watcher))
  (wake-loop))

(defun %start-signal (watcher)
  "Start a signal watcher, waking a running loop so it is registered in time."
  (cl-plibev:ev-signal-start (ensure-ev-loop) watcher)
  (wake-loop))

(cffi:defcallback ev-io-callback :void
    ((loop :pointer) (w :pointer) (revents :int))
  (declare (ignore loop))
  (let ((*ev-loop-callback-thread* (bt:current-thread)))
    (unwind-protect (%ev-io-callback-body w revents)
      (setf *ev-loop-callback-thread* nil))))

(defun %ev-io-callback-body (w revents)
  (declare (optimize (speed 3) (safety 1) (debug 0)))
  ;; Check if this watcher has a registered callback (server accept, connect, etc.)
  (let ((cb (cht-gethash (cffi:pointer-address w) *io-callbacks*)))
    (when cb
      (funcall cb w revents)
      (return-from %ev-io-callback-body)))
  ;; Direct fd -> handle lookup (skip connection struct).
  (let* ((fd (cffi:mem-ref w :int 40))
         (entry (fd-entry-of fd))
         (handle (and entry (fd-entry-handle entry))))
    (unless handle (return-from %ev-io-callback-body))
    ;; writable?
    (let ((writable (logbitp 1 revents)))
      (when writable
        (try-flush-write-queue fd w entry)
        ;; A write callback may have closed the connection, which stops and
        ;; frees W and clears the descriptor's registration. Reading from, or
        ;; re-arming, that watcher afterwards is a use of freed memory; the
        ;; registration is the only thing that still knows whether it lives.
        (unless (fd-entry-handle entry)
          (return-from %ev-io-callback-body))))
    ;; readable?
    (when (logbitp 0 revents)
      (let ((cb (ev-handle-read-cb handle))
            (read-stopped (ev-handle-read-stopped handle)))
        (unless read-stopped
          ;; The connection comes off the entry fetched above. FD-CONN-OF
          ;; would hash the same fd to the same entry and read the same
          ;; slot, and a close in the write flush clears that slot in place
          ;; rather than leaving a stale object behind - so this is the same
          ;; answer, arrived at with one less locked lookup. (A close that
          ;; removed the fd altogether reads NIL here, which is also what
          ;; FD-CONN-OF returns then.)
          (let* ((conn (and entry (fd-entry-conn entry)))
                 (buf (ev-handle-buf handle))
                 (arr (or (ev-handle-read-array handle)
                          (setf (ev-handle-read-array handle)
                                (make-array +read-array-initial-size+
                                            :element-type '(unsigned-byte 8)
                                            :fill-pointer t :adjustable t))))
                 ;; Arm the quick ACK BEFORE the read, not after.  The
                 ;; segment this read picks up is acknowledged by the
                 ;; kernel's receive path, so a flag set once the callback
                 ;; has run is one segment too late - and the sender, whose
                 ;; window that segment's ACK would have opened, waits out
                 ;; the delayed-ACK timer.
                 (n (progn
                      (ensure-read-array-capacity arr *read-buffer-size*)
                      (%recv-into-array arr fd *read-buffer-size* buf))))
            (unless conn
              ;; The connection was closed while its watcher was still
              ;; armed.  The read is on a socket nobody owns any more, and
              ;; the callback would be handed NIL for the connection - and
              ;; a callback that closes what it is given would be handed
              ;; NIL to close.  The connection is already closed; there is
              ;; nobody left to tell.
              (setf (ev-handle-read-stopped handle) t)
              (%drop-read-watch fd handle w)
              (return-from %ev-io-callback-body))
            (cond
              ((> n 0)
               (setf (fill-pointer arr) n)
               (when cb (funcall cb conn arr)))
              ((= n 0)
               (setf (ev-handle-read-stopped handle) t)
               (%drop-read-watch fd handle w)
               (when cb (funcall cb conn nil)))
              (t
               (setf (ev-handle-read-stopped handle) t)
               (%drop-read-watch fd handle w)
               (when cb (funcall cb conn nil))))))))))
(defvar *fd->listeners* (cl-cht:make-cht :test 'eql :size 65536 :mode :auto)
  "Map fd -> listener handle plist for listening sockets.

Accepted and connected sockets live in *fd->entry* as FD-ENTRYs whose handle is
an ev-handle, but a listener's handle is a plist and must never meet the struct
accessors the dispatch path applies to that table. A separate table keeps the
ownership answer truthful without mixing the types: fd-loop-owned-p consults
both.")

;;; ---- close ----

(defun forget-fd-ownership (fd)
  "Drop every table's claim on FD.

Called when a socket goes away without going through do-close, which is the one
path that does its own removals: a client connect that fails. A table entry left
behind would answer yes to fd-loop-owned-p for a descriptor this process no
longer has, and hand the next allocation a stale owner."
  (cht-remhash fd *fd->entry*)
  (cht-remhash fd *fd->listeners*))

(defun forget-ev-connection (fd watcher)
  "Drop CONNECTION's records. Safe from any thread: hash tables only.

Forgetting here rather than at delivery is what makes a second close a no-op
instead of a double free, and it stops a read or a timer firing between the
request and the delivery from finding a handle that is on its way out. The
libuv backend does the same thing in forget-uv-fd, for the same reason."
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  ;; Clear the owners but keep the entry: the deferred close still needs the
  ;; scratch buffer out of it before it drops the record.
  (let ((entry (fd-entry-of fd)))
    (when entry
      (setf (fd-entry-conn entry) nil
            (fd-entry-handle entry) nil)))
  (cht-remhash (cffi:pointer-address watcher) *io-callbacks*))

(defun finish-ev-close (fd watcher conn)
  "Stop WATCHER, free what belongs to it, and close FD. Loop thread only.

The socket itself: without this the fd is leaked and, worse, a peer waiting for
the end of a conversation is never told there is one, so it sits in a read until
the far end goes away."
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
  (let ((handle (connection-handle conn)))
    (cffi:foreign-free watcher)
    (free-recv-buffer (ev-handle-buf handle)))
  ;; Epoch check: the fd may have been recycled by a new socket since this
  ;; close was requested - the kernel reuses the lowest free descriptor, so
  ;; rapid open/close cycles collide fast - and the scratch entry is shared
  ;; per fd, reused by the new owner without realloc. Freeing it here would
  ;; corrupt the new owner's writes and double-free at its own close; leaving
  ;; it leaks one buffer in the same rare race. Leak beats corruption, and the
  ;; new owner's own delivery frees what is live then. The fd close is guarded
  ;; the same way (see fd-still-ours-p and close-ev-fd).
  (when (fd-still-ours-p fd watcher)
    (let* ((entry (fd-entry-of fd))
           (scratch (and entry (fd-entry-scratch entry))))
      (when scratch (cffi:foreign-free (car scratch)))
      (cht-remhash fd *fd->entry*))
    (close-ev-fd fd watcher)))

(defun do-close (fd watcher conn)
  (forget-ev-connection fd watcher)
  (finish-ev-close fd watcher conn))

(defvar *connect-check-timers* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Connecting connection -> its outcome check timer, while the outcome is unknown.

Guarded by *ev-close-lock*: the timer is armed by whoever connects, and stopped
by the completion callback, by a close, or by the check itself, on whichever
thread gets there first.")

(defun tcp-close/libev (connection)
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (when (connection-closed connection)
    (return-from tcp-close/libev nil))
  ;; Marking, grabbing the check timer and deciding the cancellation report
  ;; happen atomically under the close lock: a completion or failure racing
  ;; this close must see exactly one outcome, and a bare flag read cannot
  ;; give them that. The timer stops and the report fires outside the lock -
  ;; neither may nest inside it. See *connect-check-timers*.
  (let (timer report)
    (bt:with-lock-held (*ev-close-lock*)
      (when (connection-closed connection)
        (return-from tcp-close/libev nil))
      (setf (connection-closed connection) t)
      (setf timer (cht-gethash connection *connect-check-timers*))
      (cht-remhash connection *connect-check-timers*)
      ;; A connect still in flight has a check timer asking after it; without
      ;; the report a close beating completion is silence, and the contract
      ;; is exactly one report per request on both backends. Established
      ;; closes never arrive with a timer still armed - completion stops it -
      ;; and closes without on-error report nothing.
      (when (and timer (connection-on-error connection))
        (setf report (connection-on-error connection))))
    (when timer (cl-pnet:timer-stop timer))
    (when report (funcall report +ev-connect-cancelled+)))
  (let ((handle (connection-handle connection)))
    ;; Creation still queued (foreign request, pump has not created it): there
    ;; is nothing to close yet. The queued thunk checks the closed flag when
    ;; dispatched and reports cancellation instead of creating - same split
    ;; as the libuv twin, where the timer-based report above covers only the
    ;; dispatched-but-incomplete case.
    (unless handle
      (return-from tcp-close/libev t))
    (let* ((fd (ev-handle-fd handle))
           (watcher (ev-handle-io handle))
           (wq (ev-handle-write-queue handle)))
    (cond
      ((null wq)
       ;; Forget now, finish on the loop's thread: libev's stop and free are only
       ;; safe there, which is the whole of the fault. See enqueue-ev-close.
       (forget-ev-connection fd watcher)
       (enqueue-ev-close (lambda () (finish-ev-close fd watcher connection))
                         (ev-handle-loop-key handle)))
      (t
       ;; Something is still queued for the socket. That queue is flushed by the
       ;; loop, so it finishes the close there by itself - which is why this branch
       ;; needs no queue of its own.
       (setf (connection-close-pending connection) t))))))

;;; ---- bound endpoint ----

(defun sockname-endpoint/libev (fd)
  "The local (ADDRESS PORT) FD is actually bound to, via getsockname.

A listener asked for port 0 gets an ephemeral port from the kernel, and the
requested port is not the answer to anything afterwards. Reading it back here
means constructors can store what is true rather than what was asked."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :unsigned-int))
    (setf (cffi:mem-ref len :unsigned-int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (cl-pnet-sockets:c-getsockname fd addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (values ip port))))))

(defun tcp-bound-endpoint/libev (handle)
  (sockname-endpoint/libev (getf handle :fd)))

(defun connection-local-port/libev (connection)
  "The local TCP port CONNECTION was accepted on, or NIL."
  (let ((handle (connection-handle connection)))
    (when (ev-handle-p handle)
      (nth-value 1 (sockname-endpoint/libev (ev-handle-fd handle))))))

(defun udp-bound-endpoint/libev (handle)
  (sockname-endpoint/libev (getf handle :fd)))

;;; ---- listen ----

(defun make-listen-accept-callback (fd read-cb on-accept)
  "The accept callback for a listening FD: drain every waiting connection."
  (lambda (w revents)
    (declare (ignore w revents))
    (loop
      for client-fd = (cl-pnet-sockets:c-accept fd (cffi:null-pointer) (cffi:null-pointer))
      while (> client-fd 0)
      do (setup-client client-fd read-cb on-accept))))

(defun perform-listen-creation (address port backlog read-cb on-accept on-error
                                reuseport v6only family)
  "Open, bind and listen a server socket, then watch it. Returns the handle
plist, or NIL. The syscalls are safe on any thread; the watcher start at
the end joins the poll set, so the whole creation runs on the loop's thread
or with no loop running - one rule, no split halves to drift apart.
REUSEPORT is set before bind because that is where the kernel forms the
group; a kernel that refuses it (no Linux 3.9) closes the descriptor and
reports through ON-ERROR like any other failure here. A non-literal ADDRESS
is resolved first, restricted to FAMILY, so a listener can bind the family
its configuration names rather than whichever answer came first. V6ONLY is
set before bind on an IPv6 socket, where the kernel reads it."
  (multiple-value-bind (bind-address bind-family)
      (cl-pnet-sockets:resolve-bind-address address :family family)
    (unless bind-address
      (when on-error (funcall on-error -22))
      (return-from perform-listen-creation nil))
    (let* ((fd (cl-pnet-sockets:c-socket
                (if (eq bind-family :inet6)
                    cl-pnet-sockets:+af-inet6+
                    cl-pnet-sockets:+af-inet+)
                cl-pnet-sockets:+sock-stream+ 0)))
      (when (< fd 0)
        (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
        (return-from perform-listen-creation nil))
      (cl-pnet-sockets:set-tcp-keepalive fd)
      (cl-pnet-sockets:set-listener-reuseaddr fd)
      (when (and v6only (eq bind-family :inet6))
        (cl-pnet-sockets:set-socket-option fd cl-pnet-sockets:+ipproto-ipv6+
                                           cl-pnet-sockets:+ipv6-v6only+ 1))
      (when (and reuseport
                 (not (cl-pnet-sockets:set-reuseport fd)))
        (let ((err (cl-pnet-sockets:c-errno)))
          (cl-pnet-sockets:c-close fd)
          (when on-error (funcall on-error (- err)))
          (return-from perform-listen-creation nil)))
      (multiple-value-bind (addr addrlen)
          (cl-pnet-sockets:make-sockaddr bind-address port)
        (unless addr
          (cl-pnet-sockets:c-close fd)
          (when on-error (funcall on-error -22))
          (return-from perform-listen-creation nil))
        (when (< (cl-pnet-sockets:c-bind fd addr addrlen) 0)
          (let ((err (cl-pnet-sockets:c-errno)))
            (cffi:foreign-free addr)
            (cl-pnet-sockets:c-close fd)
            (when on-error (funcall on-error (- err)))
            (return-from perform-listen-creation nil)))
        (cffi:foreign-free addr))
      (when (< (cl-pnet-sockets:c-listen fd backlog) 0)
        (let ((err (cl-pnet-sockets:c-errno)))
          (cl-pnet-sockets:c-close fd)
          (when on-error (funcall on-error (- err)))
          (return-from perform-listen-creation nil)))
      (cl-pnet-sockets:set-nonblocking fd)
      (let* ((io-watcher (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size)))
             (handle (list :fd fd :io io-watcher :type :listener
                           :loop-key (ev-current-key))))
        (setf (cht-gethash fd *fd->listeners*) handle)
        (cl-plibev:ev-io-init io-watcher (cffi:callback ev-io-callback) fd cl-plibev:+ev-read+)
        ;; Store accept logic in *io-callbacks* keyed by watcher address.
        (setf (cht-gethash (cffi:pointer-address io-watcher) *io-callbacks*)
              (make-listen-accept-callback fd read-cb on-accept))
        (%start-io io-watcher)
        handle))))

(defun tcp-listen/libev (address port &key (backlog 128) read-cb on-accept
                                        on-error reuseport v6only family)
  (if (ev-loop-owned-elsewhere-p)
      ;; Foreign thread: the pump creates, this thread waits for the handle.
      ;; NIL covers every failure the direct path reports, plus a dead loop.
      (ev-create-sync (list :listen)
                      (lambda (cell)
                        (setf (cadr cell)
                              (perform-listen-creation
                               address port backlog read-cb on-accept on-error
                               reuseport v6only family)
                              (car cell) :done)))
      (perform-listen-creation
       address port backlog read-cb on-accept on-error reuseport v6only family)))

;;; ---- client setup ----

(defun %connection-read-cb (read-cb)
  "READ-CB as EV-IO-CALLBACK wants it: called with the connection and the data.

EV-IO-CALLBACK serves both roles a socket can have and hands both the same two
arguments, because a listener's READ-CB is documented as taking the connection
and the octets. A *connection's* READ-CB is documented as the data callback and
takes the octets alone - and that is what the libuv backend passes, and what
every existing caller writes. So the two-argument form is wrapped into the
one-argument form here rather than left to the caller, which is the difference
between a callback that works on one backend and one that works on both."
  (if read-cb
      (lambda (connection data)
        ;; The connection is not forwarded: a connection read-cb takes
        ;; the octets alone, on every backend, by contract.
        (declare (ignore connection))
        (funcall read-cb data))
      nil))

(defun peer-plist/libev (fd)
  "The peer address of FD as (list :address ip :port port), or NIL when the
kernel has none for it (already closed, or never connected). Sized for either
family: the first field says which one came back."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :unsigned-int))
    (setf (cffi:mem-ref len :unsigned-int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (cl-pnet-sockets:c-getpeername fd addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (list :address ip :port port))))))

(defun setup-client (client-fd read-cb on-accept)
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (cl-pnet-sockets:set-nonblocking client-fd)
  (cl-pnet-sockets:set-tcp-keepalive client-fd)
  (cl-pnet-sockets:set-tcp-nodelay client-fd)
  (cl-pnet-sockets:set-tcp-quickack client-fd)
  (let* ((watcher (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size)))
         (buf (make-recv-buffer *read-buffer-size*))
         (read-array (make-array +read-array-initial-size+
                                  :element-type '(unsigned-byte 8)
                                 :fill-pointer 0 :adjustable t))
         (handle (%make-ev-handle :fd client-fd :io watcher :buf buf
                                  :read-cb read-cb :read-array read-array
                                  :loop-key (ev-current-key)))
         (conn (%make-connection :backend :libev :handle handle
                                               :peer-address (peer-plist/libev client-fd))))
    (setf (cht-gethash client-fd *fd->entry*)
          (%make-fd-entry :conn conn :handle handle))
    (cl-plibev:ev-io-init watcher (cffi:callback ev-io-callback)
                          client-fd cl-plibev:+ev-read+)
    (%start-io watcher)
    (when on-accept (funcall on-accept conn))
    conn))

;;; ---- tcp-read ----

(defun await-connection-handle (connection &optional (tries 2000))
  "CONNECTION's handle, waiting bounded for a queued creation to deliver it.

Same contract as the libuv twin: a foreign connect returns its object
before the pump creates the handle, and users of the object in between
find NIL. Dropping a read loses data with no report and refusing a send
fails a count, so both wait out the microseconds; NIL after the wait means
nothing is coming, and the caller handles that like any missing handle."
  (let ((handle (connection-handle connection)))
    (unless handle
      (loop repeat tries
            while (null (setf handle (connection-handle connection)))
            do (sleep 0.001)))
    handle))

(defun tcp-read/libev (connection callback)
  (let ((handle (await-connection-handle connection)))
    (when handle
      (setf (ev-handle-read-cb handle)
            (%connection-read-cb callback)))))

(defun queue-write-rearm (connection handle fd watcher)
  "Switch HANDLE's watcher to read+write so queued bytes flush. Loop thread
only - the stop, set and start join and leave the poll set, so from anywhere
else they race the loop's own walks.

Guards: a close requested first means the flush must never resume, checked
through the connection flag; and the handle must still be the descriptor's
registered owner, checked by identity. Descriptors recycle fast and watcher
pointers come from malloc, so neither number alone proves anything - but
handles are fresh per connection and never aliased, so the pair is exact.
fd-still-ours-p agrees and stays as the descriptor-level guard."
  (let ((key (ev-handle-loop-key handle)))
    (flet ((rearm ()
             (when (and (not (connection-closed connection))
                        (eq (fd-handle-of fd) handle)
                        (fd-still-ours-p fd watcher))
               (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
               (cl-plibev:ev-io-set watcher fd (logior cl-plibev:+ev-read+
                                                       cl-plibev:+ev-write+))
               (%start-io watcher))))
      (if (ev-loop-owned-elsewhere-for-key-p key)
          (ev-queue-fire #'rearm key)
          (with-ev-key (key) (rearm))))))

;;; ---- tcp-write ----

(defun tcp-write/libev (connection data on-error on-write)
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (when (connection-closed connection)
    ;; A send after close-request would write through state the close may
    ;; already have freed. Report through on-error like any failed
    ;; submission, never through. Same rule as the libuv twin.
    (when on-error (funcall on-error +ev-connect-cancelled+))
    (return-from tcp-write/libev nil))
  (let ((handle (await-connection-handle connection)))
    ;; Still none after the wait: refused, abandoned, or the loop dead.
    ;; Refuse like every other failed send, with the same cancellation the
    ;; contract reports for withdrawn requests on both backends.
    (unless handle
      (when on-error (funcall on-error +ev-connect-cancelled+))
      (return-from tcp-write/libev nil))
    (let* ((fd (ev-handle-fd handle))
           (watcher (ev-handle-io handle))
           (len (length data))
           (wq (ev-handle-write-queue handle)))
    ;; If there's already a write queue, just append O(1).
    (when wq
      (multiple-value-bind (qvec qoff qend)
          (%own-write-tail data 0 len)
        (let ((new-cell (cons (list qvec qoff qend on-error on-write) nil)))
          (if (ev-handle-write-queue-tail handle)
              (setf (cdr (ev-handle-write-queue-tail handle)) new-cell)
              (setf (ev-handle-write-queue handle) new-cell))
          (setf (ev-handle-write-queue-tail handle) new-cell)))
      (return-from tcp-write/libev t))
    ;; Try immediate send.
    (let* ((scratch (ensure-scratch fd len)))
      (multiple-value-bind (n err)
          (%send-from-vector fd data 0 len scratch)
        (cond
          ((>= n len)
           ;; Fully sent.
           (when on-write (funcall on-write len))
           t)
          ((>= n 0)
           ;; Partial send — queue the unsent tail, in a form the queue owns.
           (multiple-value-bind (qvec qoff qend)
               (%own-write-tail data n len)
             (let ((cell (list (list qvec qoff qend on-error on-write))))
               (setf (ev-handle-write-queue handle) cell
                     (ev-handle-write-queue-tail handle) cell)))
           (queue-write-rearm connection handle fd watcher)
           t)
          (t
           (if (= err cl-pnet-sockets:+eagain+)
                ;; EAGAIN — queue all of DATA, in a form the queue owns.
                (progn
                  (multiple-value-bind (qvec qoff qend)
                      (%own-write-tail data 0 len)
                    (let ((cell (list (list qvec qoff qend on-error on-write))))
                      (setf (ev-handle-write-queue handle) cell
                            (ev-handle-write-queue-tail handle) cell)))
                  (queue-write-rearm connection handle fd watcher)
                  t)
                 ;; Real error.
                 (progn
                   (when on-error (funcall on-error (- err)))
                    nil)))))))))

;;; ---- tcp-connect ----

(defun ev-connect-sockerr (fd)
  "FD's pending socket error, or 0 while its connect is still in flight."
  (cffi:with-foreign-object (errval :int)
    (cffi:with-foreign-object (errlen :unsigned-int)
      (setf (cffi:mem-ref errval :int) 0)
      (setf (cffi:mem-ref errlen :unsigned-int)
            (cffi:foreign-type-size :int))
      ;; SOL_SOCKET, SO_ERROR: the same numbers the completion callback below
      ;; has always used, factored out so the immediate check asks identically.
      (cl-pnet-sockets:c-getsockopt fd cl-pnet-sockets:+sol-socket+ cl-pnet-sockets:+so-error+ errval errlen)
      (cffi:mem-ref errval :int))))

(defun fail-ev-connect (connection fd watcher buf on-error sockerr)
  "Report CONNECTION's connect as failed with SOCKERR, exactly once.

The mark and the timer grab happen atomically under the close lock,
together with tcp-close and the completion callback: whichever gets there
first owns the single report, and the others find closed doors. The timer
stops outside the lock. Safe from any thread: the libev half goes through
the queue like every other close."
  (let (timer won)
    (bt:with-lock-held (*ev-close-lock*)
      (unless (connection-closed connection)
        (setf (connection-closed connection) t)
        (setf won t)
        (setf timer (cht-gethash connection *connect-check-timers*))
        (cht-remhash connection *connect-check-timers*))
    (unless won
      (return-from fail-ev-connect nil)))
  (when timer (cl-pnet:timer-stop timer))
  (forget-fd-ownership fd)
  (cht-remhash (cffi:pointer-address watcher) *io-callbacks*)
  (let ((h (connection-handle connection)))
    (enqueue-ev-close
     (lambda ()
       (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
       (cffi:foreign-free watcher)
       (free-recv-buffer buf)
       (close-ev-fd fd watcher))
     (and h (ev-handle-loop-key h))))
  (when on-error (funcall on-error sockerr))
  t))

(defun make-ev-connect-callback (conn fd watcher buf on-connect on-error)
  "The writable-watch callback reporting CONN's connect outcome, one-shot.

A close asked for while the connect was in flight has already marked this
closed and queued its teardown; the event arriving now must not touch the
watcher again. Same shape as the libuv twin: reads the handle back rather
than trusting captured state."
  (lambda (w revents)
    (declare (ignore revents))
    ;; Decided under the close lock together with tcp-close and fail: grab
    ;; the check timer here, and exactly one of the three reports. A close
    ;; that got there first marked closed and took the timer; this skips.
    ;; Otherwise this takes it, and the close finds nothing to report.
    (let (timer proceed)
      (bt:with-lock-held (*ev-close-lock*)
        (unless (connection-closed conn)
          (setf proceed t)
          (setf timer (cht-gethash conn *connect-check-timers*))
          (cht-remhash conn *connect-check-timers*)))
      (when proceed
        ;; Remove connect callback — one-shot.
        (cht-remhash (cffi:pointer-address w) *io-callbacks*)
        ;; Stop watching writable, switch to read.
        (cl-plibev:ev-io-stop (ensure-ev-loop) w)
        (when timer (cl-pnet:timer-stop timer))
        (let ((sock-err (ev-connect-sockerr fd)))
          (if (plusp sock-err)
              (fail-ev-connect conn fd watcher buf on-error sock-err)
              (progn
                (cl-plibev:ev-io-init watcher (cffi:callback ev-io-callback)
                                      fd cl-plibev:+ev-read+)
                (%start-io watcher)
                (when on-connect (funcall on-connect conn)))))))))

(defun perform-ev-connect-setup (conn fd read-cb on-connect on-error)
  "Install CONN's watcher and connect-completion state for FD.
FD already has a non-blocking connect in flight (or finished).  Returns CONN.
The caller owns FD until this function records it in the loop."
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (let* ((watcher (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size)))
         (buf (make-recv-buffer *read-buffer-size*))
         (read-array (make-array +read-array-initial-size+
                                 :element-type '(unsigned-byte 8)
                                 :fill-pointer 0 :adjustable t))
         (handle (%make-ev-handle :fd fd :io watcher :buf buf
                                  :read-array read-array
                                  :loop-key (ev-current-key))))
      ;; The single decision, under the close lock with the three reporters:
      ;; either this creation owns the outcome from here on - handle set,
      ;; records made, completion registered, check armed - or a close
      ;; already marked, in which case everything just allocated is freed
      ;; and cancellation reports through on-error. A bare flag read cannot
      ;; do this: a close landing between a check outside and the arm inside
      ;; finds no timer and reports nothing, and the completion later skips
      ;; the marked connection - silence, one round in ten under a hammer.
      ;; Either side of this block the outcome is exactly one report.
      (let (report-cancel)
        (bt:with-lock-held (*ev-close-lock*)
          (if (connection-closed conn)
              (progn
                (cffi:foreign-free watcher)
                (free-recv-buffer buf)
                (cl-pnet-sockets:c-close fd)
                (when on-error
                  (setf report-cancel on-error)))
              (progn
                (setf (connection-handle conn) handle)
                ;; The read callback goes on the handle here, before the
                ;; connect is finished, and not in the connect callback
                ;; below. EV-IO-CALLBACK finds what to call by looking the
                ;; handle up in *FD->HANDLE* and reading its read-cb; a
                ;; client connection whose handle had none was therefore
                ;; connected, answered nothing, and reported nothing.
                (setf (ev-handle-read-cb handle) (%connection-read-cb read-cb))
                ;; Recorded here, when the socket exists: the descriptor is
                ;; the loop's from this point, which is what makes
                ;; fd-loop-owned-p answer the same on both backends.
                (setf (cht-gethash fd *fd->entry*)
                      (%make-fd-entry :conn conn :handle handle))
                ;; Watch for writable to detect connect completion.
                (setf (cht-gethash (cffi:pointer-address watcher) *io-callbacks*)
                      (make-ev-connect-callback
                       conn fd watcher buf on-connect on-error))
                ;; Armed here, with the records: a refusal that arrives
                ;; later is invisible (libev never reports a refused socket
                ;; under any event mask), so this asks again until the
                ;; outcome is known. The timer goes with the connection:
                ;; the completion callback, the failure report and a close
                ;; each stop it.
                (setf (cht-gethash conn *connect-check-timers*)
                      (cl-pnet:timer-start 0.1 0.1
                        (lambda ()
                          (let ((late (ev-connect-sockerr fd)))
                            (unless (zerop late)
                              (fail-ev-connect conn fd watcher buf
                                               on-error late)))))))))
        (when report-cancel
          (funcall report-cancel +ev-connect-cancelled+))
        ;; Only when still open: a close that marked inside the block above
        ;; already owns the report, and everything allocated was freed there.
        ;; A close landing from here on finds the armed timer and reports;
        ;; the completion and the failure paths skip marked connections.
        (unless (connection-closed conn)
          (cl-plibev:ev-io-init watcher (cffi:callback ev-io-callback)
                                fd cl-plibev:+ev-write+)
          (%start-io watcher)
          ;; The refusal may already be there: on loopback it usually is, and
          ;; libev never reports a refused socket under any event mask, so the
          ;; completion callback above may never run. Ask SO_ERROR now rather
          ;; than waiting for an event that does not come.
          (let ((early (ev-connect-sockerr fd)))
            (unless (zerop early)
              (fail-ev-connect conn fd watcher buf on-error early)))
        conn))))

(defun perform-connect-creation (conn address port read-cb on-connect on-error)
  "Open, connect and watch a TCP client socket for CONN. Returns CONN."
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (let* ((addr (if (cl-pnet-sockets:ipv6-address-p address)
                   (or (cl-pnet-sockets:make-sockaddr-in6 address port)
                       (progn
                         (when on-error (funcall on-error -22))
                         (return-from perform-connect-creation conn)))
                   (cl-pnet-sockets:make-sockaddr-in address port)))
         (addrlen (if (cl-pnet-sockets:ipv6-address-p address)
                      cl-pnet-sockets:+sockaddr-in6-size+
                      cl-pnet-sockets:+sockaddr-size+))
         (fd (cl-pnet-sockets:c-socket
              (if (cl-pnet-sockets:ipv6-address-p address)
                  cl-pnet-sockets:+af-inet6+
                  cl-pnet-sockets:+af-inet+)
              cl-pnet-sockets:+sock-stream+
              cl-pnet-sockets:+ipproto-tcp+)))
    (unless (cl-pnet-sockets:socket-valid-p fd)
      (cffi:foreign-free addr)
      (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
      (return-from perform-connect-creation conn))
    (cl-pnet-sockets:set-nonblocking fd)
    (cl-pnet-sockets:set-tcp-keepalive fd)
    (cl-pnet-sockets:set-tcp-nodelay fd)
    (cl-pnet-sockets:set-tcp-quickack fd)
    (let ((result (cl-pnet-sockets:c-connect fd addr addrlen))
          (errno 0))
      (when (minusp result)
        (setf errno (cl-pnet-sockets:c-errno)))
      (cffi:foreign-free addr)
      ;; A non-blocking connect can fail synchronously (for example
      ;; ENETUNREACH for a broadcast address) before there is any SO_ERROR to
      ;; query. Treat in-progress and EINTR as pending, as CONNECT-TCP does;
      ;; anything else has to be reported here instead of installing a socket
      ;; that will never connect.
      (if (and (minusp result)
               (not (member errno '(4 36 37 114 115 10035 10036))))
          (progn
            (setf (connection-closed conn) t)
            (cl-pnet-sockets:c-close fd)
            (when on-error (funcall on-error (abs errno)))
            conn)
          (perform-ev-connect-setup conn fd read-cb on-connect on-error)))))

(defun perform-unix-connect-creation (conn path read-cb on-connect on-error)
  "Connect CONN to the Unix-domain socket at PATH and watch it."
  (multiple-value-bind (fd status)
      (cl-pnet-sockets:connect-unix path)
    (if fd
        (perform-ev-connect-setup conn fd read-cb on-connect on-error)
        (progn
          (setf (connection-closed conn) t)
          (when on-error (funcall on-error (or status -22)))
          conn))))

(defun tcp-connect/libev (address port &key read-cb on-connect on-error)
  (let ((conn (%make-connection :backend :libev :handle nil
                                ;; The peer is the address dialled: recorded,
                                ;; not resolved, so a client connection answers
                                ;; connection-peer-address the same way on both
                                ;; backends without a syscall that could
                                ;; disagree.
                                :peer-address (list :address address
                                                    :port port)
                                :on-error on-error)))
    (if (ev-loop-owned-elsewhere-p)
        ;; Foreign thread: the pump creates, the object returns at once and
        ;; everything else reports through the callbacks. A close beating
        ;; dispatch marks closed and returns - the thunk reports
        ;; cancellation instead of creating, so nothing is allocated for a
        ;; dead request. Same split as the libuv twin.
        (progn
          (ev-queue-fire
           (lambda ()
             (if (connection-closed conn)
                 (when on-error
                   (funcall on-error +ev-connect-cancelled+))
                 (perform-connect-creation
                  conn address port read-cb on-connect on-error))))
          conn)
        (perform-connect-creation
         conn address port read-cb on-connect on-error))))

(defun unix-connect/libev (path &key read-cb on-connect on-error)
  "Connect to the Unix-domain socket at PATH, asynchronously."
  (let ((conn (%make-connection :backend :libev :handle nil
                                :peer-address (list :address path :port nil)
                                :on-error on-error)))
    (if (ev-loop-owned-elsewhere-p)
        (progn
          (ev-queue-fire
           (lambda ()
             (if (connection-closed conn)
                 (when on-error
                   (funcall on-error +ev-connect-cancelled+))
                 (perform-unix-connect-creation
                  conn path read-cb on-connect on-error))))
          conn)
        (perform-unix-connect-creation
         conn path read-cb on-connect on-error))))

;;; ---- event loop ----


(defun connection-fileno/libev (connection)
  "The descriptor behind CONNECTION, or NIL when there is none.

libev holds sockets as plain descriptors, so this is a field read rather than a
call into the event library - but not quite one field: this backend has two
handle shapes. A connection is an ev-handle struct, and a socket handed out by
make-udp-socket carries its descriptor in a plist, because that is the shape
udp-bound-endpoint reads it out of. Both have to answer, or the accessor works
for TCP and not for UDP on the same build.

A connection that has been closed has no descriptor: do-close frees it, so the
closed flag is what has to be asked rather than the field."
  (when (and connection (not (connection-closed connection)))
    (let ((handle (connection-handle connection)))
      (cond ((null handle) nil)
            ((ev-handle-p handle) (ev-handle-fd handle))
            ((listp handle) (getf handle :fd))
            (t nil)))))

(defun event-loop-run/libev ()
  ;; A second run while one is active is refused outright when using a
  ;; singular default loop (non-per-thread mode): two threads inside ev_run
  ;; on the one default loop trip the recursion assertion - SIGABRT, no
  ;; condition. A loud error at the misuse site replaces a dead process with
  ;; no stack. Per-thread mode allows each thread its own loop.
  (when (and (not *per-thread-loops-p*) (ev-loop-running-p))
    (error "CL-PNET:EVENT-LOOP-RUN entered while the event loop is already running (held by ~A). The loop is singular per process: serve every listener from the single run instead of starting another."
           (ev-loop-thread)))
  ;; Per-thread loop: create a new loop for this thread if needed.
  (when *per-thread-loops-p*
    (unless (ev-loop-created-p-for-thread)
      (setf (ev-loop-for-thread) (cl-plibev:ev-loop-new 0)
            (ev-loop-created-p-for-thread) t)))
  (let ((was (ev-loop-running-p))
        (was-thread (ev-loop-thread)))
    ;; The pointer first: a stop asked for from elsewhere tells "a loop is
    ;; starting" from "no loop exists" by this being non-nil while the flag
    ;; below is still false, and arms the check further down instead of sending
    ;; into the void. See event-loop-stop.
    (setf (ev-loop-thread) (bt:current-thread))
    ;; Started here, on this thread, every run: the one libev call in the whole
    ;; wakeup mechanism that is not safe from elsewhere. Starting an already
    ;; started watcher is a harmless no-op on the loop's own thread, so there is
    ;; no state to track and no first-run special case. Never stopped: see the
    ;; defvar above, and EVENT-LOOP-RUN for what that costs.
    (cl-plibev:ev-async-start (ensure-ev-loop) (ensure-stop-async))
    (setf (ev-loop-running-p) t)
    ;; A stop asked for while this thread was still starting: return at once
    ;; rather than blocking forever on a stop that already happened. Checked
    ;; after the async is started, so a stop landing in between is still
    ;; delivered - its send reaches a started watcher. Without this, a thread
    ;; slow to start turns start-then-stop-then-join into a hang, which the old
    ;; code avoided only because an empty loop returned.
    (if (ev-stop-requested-p)
        (setf (ev-stop-requested-p) nil
              (ev-loop-running-p) was
              (ev-loop-thread) was-thread)
        (unwind-protect
             (progn
               (%run-loop-start-hooks)
               (cl-plibev:ev-run (ensure-ev-loop) 0))
      ;; The wakeup is deliberately left started: stopping it here, or in its
      ;; own callback, reintroduces per-wakeup start/stop churn from whichever
      ;; thread happens to ask, and that churn is what aborted the process.
      ;; What is cleared is the request flag and the running claim, so a loop
      ;; that leaves through an error does not go on claiming to run it.
      (setf (ev-stop-requested-p) nil)
      (setf (ev-loop-running-p) was)
      (setf (ev-loop-thread) was-thread)))))

(defun event-loop-run-once/libev ()
  "Run the event loop once (non-blocking)."
  (cl-plibev:ev-run (ensure-ev-loop) 1))  ; EVRUN_NOWAIT = 1

(defun event-loop-stop/libev ()
  ;; Three cases, and telling the last two apart is the whole fix. A stop that
  ;; cannot reach any loop must not change what the next run does - a caller that
  ;; stops in a cleanup path before starting gets a loop that binds and dispatches,
  ;; which stop-before-any-loop-is-harmless checks. But a stop that arrives while
  ;; a loop thread exists and has not entered yet must arm the run's own entry
  ;; check, or the thread starts late, blocks on the permanent wakeup, and the
  ;; join that follows hangs forever. The thread pointer being non-nil while the
  ;; running flag is still false is exactly that window; it is observable because
  ;; the run sets the pointer before the flag, in that order, on its own thread.
  (cond
    ;; Inside the loop's own thread this is the flag the loop reads next
    ;; iteration, which is enough. (A callback running implies the loop is
    ;; running, so no separate check is needed here.)
    ((eq *ev-loop-callback-thread* (bt:current-thread))
     (cl-plibev:ev-break (ensure-ev-loop) 1))
    ;; Running elsewhere: the request goes as a wakeup, and the loop's own
    ;; callback does the break that only works from there. Measured: the loop kept
    ;; running with a timer waking it every 50ms and the join never returned
    ;; otherwise.
    ((ev-loop-running-p)
     (request-stop-from-elsewhere))
    ;; Starting elsewhere: arm the entry check. The entry checks the flag after
    ;; starting the async, so a stop landing in between is still delivered - its
    ;; send reaches a started watcher - and one landing before is seen by the
    ;; check. Either way the run returns at once instead of blocking on a stop
    ;; that already happened.
    ((ev-loop-thread)
     (setf (ev-stop-requested-p) t)
     (wake-loop))
    ;; A stop from a thread that runs no loop of its own: in per-thread mode
    ;; that is the application asking the workers to go, and there is nothing
    ;; in this thread's key to arm.
    (*per-thread-loops-p*
     (request-stop-from-elsewhere))))

;;; ---- tcp-listen-close ----

(defun tcp-listen-close/libev (listener)
  "Close LISTENER, from whichever thread asks.

The handle's record is forgotten here and the work is done on the loop's thread.
Both halves are the fix, and each answers a different half of what went wrong
before:

The order inside the deferred work - watcher stopped before the descriptor is
closed - is what keeps epoll out of a descriptor that has gone, which is the
assertion that aborted the process. The deferral is what keeps it from being
answered by the other assertion instead: doing that same pair of operations on a
thread that is not the loop's frees a watcher libev's lists still point at.

Forgetting the record immediately is what makes a second close a no-op rather than
a double close, and it is why the descriptor may outlive this call by a few
milliseconds: a caller that needs it gone asks DRAIN-CLOSE-CALLBACKS. That is the
same contract the libuv backend has always had, which is the point - a caller
should not have to know which backend it is holding."
  (let* ((handle (listener-handle listener))
         (fd (getf handle :fd))
         (watcher (getf handle :io)))
    (when fd
      (cht-remhash fd *fd->listeners*)
      (setf (getf handle :fd) nil))
    (when watcher
      (cht-remhash (cffi:pointer-address watcher) *io-callbacks*)
      (setf (getf handle :io) nil))
    (when (or fd watcher)
      (enqueue-ev-close
       (lambda ()
         (when watcher
           (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
           (cffi:foreign-free watcher))
         (close-ev-fd fd watcher))
       (getf handle :loop-key)))
    nil))

;;; ---- tcp-accept ----

(defun tcp-accept/libev (listener)
  (declare (ignore listener))
  (error "tcp-accept not used in libev backend"))

;;; ---- UDP ----
;;; libev has no native UDP support. Implement via raw UDP socket + ev_io read watcher.

(defun udp-listen/libev (address port &key reuseport)
  (let* ((fd (cl-pnet-sockets:c-socket (if (cl-pnet-sockets:ipv6-address-p address)
                                           cl-pnet-sockets:+af-inet6+
                                           cl-pnet-sockets:+af-inet+)
                                        cl-pnet-sockets:+sock-dgram+
                                        cl-pnet-sockets:+ipproto-udp+)))
    (when (< fd 0)
      (return-from udp-listen/libev nil))
    ;; No SO_REUSEADDR: a datagram socket has no TIME_WAIT to wait out, and
    ;; on Linux the option lets a second UDP socket bind a live port and
    ;; take half its datagrams, so a duplicate server would look healthy and
    ;; hear nothing.  Sharing a port is asked for with :REUSEPORT, and only
    ;; then.
    (when (and reuseport
               (not (cl-pnet-sockets:set-reuseport fd)))
      ;; The kernel has no SO_REUSEPORT for us (Linux before 3.9); a socket
      ;; that bound without it would be an outsider to any existing group,
      ;; failing later as somebody else's EADDRINUSE - so refuse the bind.
      (cl-pnet-sockets:c-close fd)
      (return-from udp-listen/libev nil))
    (multiple-value-bind (addr len) (cl-pnet-sockets:make-sockaddr address port)
      (unless addr
        (cl-pnet-sockets:c-close fd)
        (return-from udp-listen/libev nil))
      (when (< (cl-pnet-sockets:c-bind fd addr len) 0)
        (cffi:foreign-free addr)
        (cl-pnet-sockets:c-close fd)
        (return-from udp-listen/libev nil))
      (cffi:foreign-free addr))
    (cl-pnet-sockets:set-nonblocking fd)
    (let* ((io-watcher (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size)))
           ;; An ev-handle and a read array, like every other socket here, so
           ;; that EV-IO-CALLBACK can dispatch this one. It looks the handle up
           ;; by descriptor and returns without reading anything when there is
           ;; none, so a UDP socket that skipped this had its datagrams read by
           ;; libev and then thrown away in silence: no error, no callback, and
           ;; a peer that retransmits to a socket that will never answer.
           (read-array (make-array *read-buffer-size* :element-type '(unsigned-byte 8)
                                   :fill-pointer t))
           (handle (%make-ev-handle :fd fd :io io-watcher
                                    :read-array read-array
                                    :loop-key (ev-current-key))))
      (setf (cht-gethash fd *fd->entry*)
            (%make-fd-entry :conn (%make-connection :backend :libev :handle handle)
                            :handle handle))
      (cl-plibev:ev-io-init io-watcher (cffi:callback ev-io-callback) fd cl-plibev:+ev-read+)
      (list :fd fd :io io-watcher :handle handle :type :udp
            :loop-key (ev-current-key)))))

(cffi:defcallback udp-ev-io-callback :void
    ((loop :pointer) (w :pointer) (revents :int))
  (declare (ignore loop revents))
  (let* ((fd (cffi:mem-ref w :int 40))
         (handle (fd-handle-of fd))
         (cb (and handle (ev-handle-udp-callback handle))))
    (when (and cb handle)
      (let ((arr (or (ev-handle-read-array handle)
                     (setf (ev-handle-read-array handle)
                           (make-array *read-buffer-size* :element-type '(unsigned-byte 8)
                                       :fill-pointer t))))
            (batch (or (ev-handle-udp-batch handle)
                       (let ((b (make-udp-recv-batch (or (ev-handle-udp-batch-size handle) *udp-recv-batch-size*)
                                                      (or (ev-handle-udp-batch-buffer-size handle) *udp-recv-buffer-size*))))
                         (setf (ev-handle-udp-batch handle) b)
                         b))))
        (block drain
          (loop
            ;; One recvmmsg delivers up to COUNT datagrams, each with its own
            ;; peer address.  A full batch means more are waiting, so read
            ;; again before yielding; a short one means the socket is drained
            ;; and the next datagram will wake the watcher.
            (let ((n (udp-recv-batch-receive batch fd)))
              (when (<= n 0)
                (return-from drain))
              (let ((msgs (udp-recv-batch-msgs batch))
                    (buffers (udp-recv-batch-buffers batch))
                    (shared (and handle (ev-handle-udp-shared handle))))
                (if (and handle (ev-handle-udp-batch-mode handle))
                    ;; Batch mode: one callback per recvmmsg, with a list of
                    ;; (octets . peer) in wire order.  The octets are copies,
                    ;; because the socket's one read array cannot describe
                    ;; sixteen datagrams at once and this is the mode that
                    ;; exists to keep them.
                    (let ((group '()))
                      (dotimes (i n)
                        (push (list (recv-view
                                     (aref buffers i)
                                     (cl-pnet-sockets:mmsg-length (aref msgs i)))
                                    (deliver-peer-address-cached
                                     shared
                                     (cl-pnet-sockets:mmsg-peer (aref msgs i))))
                              group))
                      (funcall cb (nreverse group)))
                    (dotimes (i n)
                      (let ((len (cl-pnet-sockets:mmsg-length (aref msgs i))))
                        (ensure-read-array-capacity arr len)
                        (copy-recv-into arr (aref buffers i) len)
                        (funcall cb arr
                                 (deliver-peer-address
                                  shared
                                  (cl-pnet-sockets:mmsg-peer (aref msgs i)))))
                      ;; The callback may have closed the socket, which frees
                      ;; the batch we are holding.  Stop before touching it
                      ;; again; a descriptor reused by a new socket names a
                      ;; different handle, so identity is exact.
                      (unless (eq (fd-handle-of fd) handle)
                        (return-from drain)))))
              ;; A batch-mode callback closes the socket the same way.
              (unless (eq (fd-handle-of fd) handle)
                (return-from drain))
              (when (< n (udp-recv-batch-count batch))
                (return-from drain)))))))))

(defun perform-udp-recv-arm (fd watcher)
  "Stop, initialise and start a UDP read watcher. Loop thread only.

The stop rides with the arm: ev_io_init on an active watcher rewrites the
struct libev's lists still point at (see r528), so re-arming initialises
only what it stopped first. Stopping an idle watcher is a no-op."
  (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
  (cl-plibev:ev-io-init watcher (cffi:callback udp-ev-io-callback) fd cl-plibev:+ev-read+)
  (%start-io watcher))

(defun udp-recv/libev (socket callback &optional shared batch batch-size buffer-size)
  (let ((fd (getf socket :fd))
        (watcher (getf socket :io))
        (evh (getf socket :handle)))
    ;; Both entries together, so a re-registration rewrites the mode with
    ;; the callback and delivery can never pair a new callback with a stale
    ;; mode; the arm guards below only check the callback table.
    (setf (cht-gethash fd *udp-recv-callbacks*) callback
          (cht-gethash fd *udp-recv-shared*) shared)
    (when evh
      (setf (ev-handle-udp-callback evh) callback
            (ev-handle-udp-shared evh) shared
            (ev-handle-udp-batch-mode evh) batch)
      (when batch-size
        (setf (ev-handle-udp-batch-size evh) batch-size))
      (when buffer-size
        (setf (ev-handle-udp-batch-buffer-size evh) buffer-size))
      ;; A batch laid out at another dimension is discarded, so the new
      ;; dimensions reach the slots; same ones keep the memory it holds.
      (let ((old (ev-handle-udp-batch evh)))
        (when (and old
                   (or (/= (udp-recv-batch-count old)
                           (or batch-size *udp-recv-batch-size*))
                       (/= (udp-recv-batch-buffer-size old)
                           (or buffer-size *udp-recv-buffer-size*))))
          (free-udp-recv-batch old)
          (setf (ev-handle-udp-batch evh) nil))))
    (let ((key (or (getf socket :loop-key) (ev-current-key))))
      (if (ev-loop-owned-elsewhere-for-key-p key)
          ;; Foreign thread: arming joins the poll set, so the owning loop arms.
          ;; The entry is already in place - delivery only happens after the arm,
          ;; on the loop. Two guards, and both must pass, for different
          ;; failures: the entry check drops a close that beat the arm, and
          ;; the handle check drops an address reused since. The entry check
          ;; alone is not enough - SBCL may return the SAME object for two
          ;; closures with no environment, so a recycled descriptor armed with
          ;; an identical-looking callback would pass it and arm a freed
          ;; watcher. Handles are fresh per creation and never aliased, so
          ;; identity against the registered handle is exact.
          (progn
            (ev-queue-fire
             (lambda ()
               (when (and (eq (cht-gethash fd *udp-recv-callbacks*) callback)
                          (eq (fd-handle-of fd) evh))
                 (perform-udp-recv-arm fd watcher)))
             key)
            socket)
          (progn
            (with-ev-key (key)
              (perform-udp-recv-arm fd watcher))
            socket)))))

(defun %ev-udp-send-buffer (socket)
  "The staging buffer of SOCKET's small-datagram send, allocated on demand.

It lives on the socket's EV-HANDLE, not on the plist the callers pass
around: that plist is not stored anywhere, so a SETF of a fresh key there
reached the caller's variable only and every datagram allocated (and
leaked) a 64 KiB buffer.  NIL when SOCKET has no handle."
  (let ((handle (getf socket :handle)))
    (when (ev-handle-p handle)
      (or (ev-handle-udp-send-buf handle)
          (setf (ev-handle-udp-send-buf handle)
                (cffi:foreign-alloc :char :count +udp-max-datagram+))))))

(defun udp-send/libev (socket data address on-error)
  (when (null (getf socket :fd))
    ;; The socket is gone (closed).  Nothing to send on; report
    ;; cancellation rather than handing NIL to c-sendto, which is a type
    ;; error in the FFI call.  Matches the libuv and puma backends.
    (when on-error (funcall on-error +ev-write-cancelled+))
    (return-from udp-send/libev nil))
  ;; sendto is synchronous, so one buffer per socket is enough: the copy is
  ;; consumed by the kernel call before this returns, and nothing else can
  ;; touch it in between. Oversized payloads take the per-send path - a UDP
  ;; datagram never reaches 64 KiB in practice, and a fixed buffer would be
  ;; a second thing to get wrong for a case that should not happen.
  (let* ((fd (getf socket :fd))
         (len (length data))
         (padded (> len +udp-max-datagram+))
         (buf (if padded
                 (cffi:foreign-alloc :char :count len)
                 (%ev-udp-send-buffer socket))))
    (unless buf
      (when on-error (funcall on-error -12))
      (return-from udp-send/libev nil))
    (unwind-protect
         (progn
           (%copy-ub8-to-foreign data buf len)
           (let* ((dest-cell (acquire-sockaddr))
                  (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                           (getf address :address)
                                                           (getf address :port))))
             (when (zerop dest-len)
               (release-sockaddr dest-cell)
               (when on-error (funcall on-error -22))
               (return-from udp-send/libev nil))
             (unwind-protect
                  (let ((n (cl-pnet-sockets:c-sendto fd buf len 0
                                                     (car dest-cell) dest-len)))
                    (if (>= n 0)
                        t
                        (progn
                          (when on-error
                            (funcall on-error (- (cl-pnet-sockets:c-errno))))
                          nil)))
               (release-sockaddr dest-cell))))
      (when padded
        (cffi:foreign-free buf)))))

(defun udp-send-batch/libev (socket items on-error)
  "Answer ITEMS with one sendmmsg.  ITEMS are (VECTOR ADDRESS) pairs.

A batch of one is a single send, and the single send is pooled: it takes
the sockaddr and the payload buffer from the socket's pools and
allocates nothing.  The batch path would allocate four arrays for the
same one datagram, so a server that answers one query at a time - which
is what a quiet server mostly sees - goes through the pooled path
instead.  The count is the same either way: one datagram the kernel
took, or none."
  (when (null (getf socket :fd))
    (when on-error (funcall on-error +ev-write-cancelled+))
    (return-from udp-send-batch/libev nil))
  (if (= (length items) 1)
      (if (udp-send/libev socket (first (first items)) (second (first items)) on-error)
          1
          0)
      (udp-send-batch-now (getf socket :fd) items #'%copy-ub8-to-foreign on-error)))

(defun udp-close/libev (socket)
  (let ((fd (getf socket :fd))
        (watcher (getf socket :io))
        (handle (getf socket :handle)))
    ;; The registrations this socket got at creation have to go with it: a second
    ;; close must find nothing, not a freed watcher, and a later socket that
    ;; reuses the descriptor must not inherit its callbacks. All of that is
    ;; forgetting, which any thread may do; stopping the watcher and closing the
    ;; descriptor is libev's, and goes on the loop like every other close.
    (when fd
      (cht-remhash fd *udp-recv-callbacks*)
      (cht-remhash fd *udp-recv-shared*)
      (cht-remhash fd *fd->entry*)
      (setf (getf socket :fd) nil))
    (when watcher
      (cht-remhash (cffi:pointer-address watcher) *io-callbacks*)
      (setf (getf socket :io) nil))
    (when (or fd watcher)
      (enqueue-ev-close
       (lambda ()
         (when watcher
           (cl-plibev:ev-io-stop (ensure-ev-loop) watcher)
           (cffi:foreign-free watcher))
         (when handle
           (free-udp-recv-batch (ev-handle-udp-batch handle))
           (setf (ev-handle-udp-batch handle) nil)
           (free-recv-buffer (ev-handle-buf handle))
           (let ((sb (ev-handle-udp-send-buf handle)))
             (when sb
               (cffi:foreign-free sb)
               (setf (ev-handle-udp-send-buf handle) nil))))
         (close-ev-fd fd watcher))
       (getf socket :loop-key)))
    nil))

(defun udp-client/libev (address port)
  "An unbound UDP socket in ADDRESS's family, for sending. The address itself
is only read for its family - v4 stays exactly as it was, and a v6 literal
gets an AF_INET6 socket so send-to can reach v6 destinations."
  (declare (ignore port))
  (let* ((fd (cl-pnet-sockets:c-socket (if (cl-pnet-sockets:ipv6-address-p address)
                                           cl-pnet-sockets:+af-inet6+
                                           cl-pnet-sockets:+af-inet+)
                                        cl-pnet-sockets:+sock-dgram+
                                        cl-pnet-sockets:+ipproto-udp+)))
    (when (< fd 0)
      (return-from udp-client/libev nil))
    (cl-pnet-sockets:set-nonblocking fd)
    (let* ((io-watcher (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size)))
           ;; As in udp-listen: the shared callback dispatches by descriptor, so
           ;; a socket with no handle registered is a socket whose datagrams are
           ;; read and discarded in silence. A QUIC client that cannot read is a
           ;; client whose handshake never finishes and never says why.
           (buf (make-recv-buffer *read-buffer-size*))
           (read-array (make-array *read-buffer-size* :element-type '(unsigned-byte 8)
                                   :fill-pointer t))
           (handle (%make-ev-handle :fd fd :io io-watcher :buf buf
                                    :read-array read-array
                                    :loop-key (ev-current-key))))
      (setf (cht-gethash fd *fd->entry*)
            (%make-fd-entry :conn (%make-connection :backend :libev :handle handle)
                            :handle handle))
      (cl-plibev:ev-io-init io-watcher (cffi:callback ev-io-callback) fd cl-plibev:+ev-read+)
      (list :fd fd :io io-watcher :handle handle :type :udp
            :loop-key (ev-current-key)))))

;;; ---- timer ----
;;; libev has native ev_timer support.

(cffi:defcallback ev-timer-cb :void
    ((loop :pointer) (w :pointer) (revents :int))
  (declare (ignore loop revents))
  (let ((cb (cht-gethash (cffi:pointer-address w) *io-callbacks*)))
    (when cb
      (call-in-loop-callback cb))))

(defun perform-timer-creation (timeout repeat callback)
  "Allocate, initialise and start a timer. Returns the raw handle, or NIL.

Runs on the loop's thread or with no loop running - ev_timer_start joins
the timer heap, so never off-loop while it runs: a foreign start corrupts
the heap and the loop aborts in ev_timer_stop far from the cause. The
caller wraps it in the handle plist."
  (let ((timer (cffi:foreign-alloc :char :count (cl-plibev:ev-timer-size))))
    (cl-plibev:ev-timer-init timer (cffi:callback ev-timer-cb)
                             (coerce timeout 'double-float)
                             (coerce repeat 'double-float))
    (setf (cht-gethash (cffi:pointer-address timer) *io-callbacks*) callback)
    (%start-timer timer)
    timer))

(defun timer-start/libev (timeout repeat callback)
  (let ((timer (if (ev-loop-owned-elsewhere-p)
                   ;; Foreign thread: the pump creates, this thread waits for
                   ;; the handle. Stops need nothing queued: start waits, so
                   ;; by return the handle exists or is NIL, and a stop of
                   ;; NIL is already a no-op.
                   (ev-create-sync (list :timer)
                                   (lambda (cell)
                                     (setf (cadr cell)
                                           (perform-timer-creation
                                            timeout repeat callback)
                                           (car cell) :done)))
                   (perform-timer-creation timeout repeat callback))))
    (list :handle timer :type :timer :loop-key (ev-current-key))))

(defun timer-stop/libev (handle)
  (let ((timer (getf handle :handle)))
    ;; A creation the pump never answered leaves NIL here; remhashing the
    ;; address of nothing is not how a no-op spells itself.
    (when timer
      (cht-remhash (cffi:pointer-address timer) *io-callbacks*))
    (setf (getf handle :handle) nil)
    ;; No descriptor here, but the same rule: ev_timer_stop and the free belong to
    ;; the loop's thread. A stop asked for elsewhere is also a wakeup, which is
    ;; what makes a stop actually stop - a loop that was about to go back to
    ;; waiting has to be told to recompute its deadline.
    (when timer
      (enqueue-ev-close
       (lambda ()
         (cl-plibev:ev-timer-stop (ensure-ev-loop) timer)
         (cffi:foreign-free timer))
       (getf handle :loop-key)))))

;;; ---- signal ----
;;; libev has native ev_signal support.

(cffi:defcallback ev-signal-cb :void
    ((loop :pointer) (w :pointer) (revents :int))
  (declare (ignore loop revents))
  (let ((cb (cht-gethash (cffi:pointer-address w) *io-callbacks*)))
    (when cb
      (call-in-loop-callback cb))))

(defun perform-signal-creation (signum callback)
  "Allocate, initialise and start a signal watcher. Returns the raw handle.

Runs on the loop's thread or with no loop running - ev_signal_start joins
the loop's signal set, so never off-loop while it runs, same rule as the
timer twin. The caller wraps it in the handle plist."
  (let ((sig (cffi:foreign-alloc :char :count (cl-plibev:ev-signal-size))))
    (cl-plibev:ev-signal-init sig (cffi:callback ev-signal-cb) signum)
    (setf (cht-gethash (cffi:pointer-address sig) *io-callbacks*) callback)
    (%start-signal sig)
    sig))

(defun signal-start/libev (signum callback)
  (let ((sig (if (ev-loop-owned-elsewhere-p)
                 ;; As timer-start: foreign creation queues, start waits.
                 (ev-create-sync (list :signal)
                                 (lambda (cell)
                                   (setf (cadr cell)
                                         (perform-signal-creation
                                          signum callback)
                                         (car cell) :done)))
                 (perform-signal-creation signum callback))))
    (list :handle sig :type :signal :loop-key (ev-current-key))))

(defun signal-stop/libev (handle)
  (let ((sig (getf handle :handle)))
    ;; As timer-stop: a never-answered creation leaves NIL, and that is a
    ;; no-op rather than an address-of-nothing lookup.
    (when sig
      (cht-remhash (cffi:pointer-address sig) *io-callbacks*))
    (setf (getf handle :handle) nil)
    (when sig
      (enqueue-ev-close
       (lambda ()
         (cl-plibev:ev-signal-stop (ensure-ev-loop) sig)
         (cffi:foreign-free sig))
       (getf handle :loop-key)))))

;;; ---- loop tasks and watched fds ----

(defun %loop-fire/libev (thunk)
  "Queue THUNK on this key's loop pump; NIL when no loop runs to fire it."
  (when (and (ev-stop-async) (ev-loop-owner-alive-p))
    (ev-queue-fire thunk)
    t))

(defun %current-loop/libev ()
  "The loop key this thread uses: its thread in per-thread mode, :SHARED
otherwise."
  (ev-current-key))

(defun %loop-fire-on/libev (key thunk)
  "Queue THUNK on KEY's loop pump; NIL when no loop owns KEY."
  (ev-queue-fire thunk key))

(defun %fd-watcher-dispatch/libev (w revents)
  "Call W's callbacks for libev REVENTS (bit 0 read, bit 1 write)."
  (handler-case
      (progn
        (when (and (logbitp 0 revents) (fd-watcher-active w) (fd-watcher-on-readable w))
          (funcall (fd-watcher-on-readable w) w))
        (when (and (logbitp 1 revents) (fd-watcher-active w) (fd-watcher-on-writable w))
          (funcall (fd-watcher-on-writable w) w)))
    (error (e)
      (ignore-errors
       (format *error-output* "~&cl-pnet libev fd watcher error: ~A~%" e)
       (finish-output *error-output*)))))

(defun %fd-watch-stop-now/libev (io)
  "Stop and free IO. On the loop's thread, or with no loop running."
  (cht-remhash (cffi:pointer-address io) *io-callbacks*)
  (cl-plibev:ev-io-stop (ensure-ev-loop) io)
  (cffi:foreign-free io))

(defun %fd-watch-arm/libev (w)
  "Create and start W's ev_io. On the loop's thread, or with no loop running:
ev_io_start joins the loop's poll set, and off-loop that aborts libev."
  (when (fd-watcher-active w)
    (let ((events (logior (if (fd-watcher-on-readable w) cl-plibev:+ev-read+ 0)
                          (if (fd-watcher-on-writable w) cl-plibev:+ev-write+ 0))))
      (unless (zerop events)
        (let ((io (cffi:foreign-alloc :char :count (cl-plibev:ev-io-size))))
          (cl-plibev:ev-io-init io (cffi:callback ev-io-callback) (fd-watcher-fd w) events)
          (setf (cht-gethash (cffi:pointer-address io) *io-callbacks*)
                (lambda (iow revents)
                  (declare (ignore iow))
                  (%fd-watcher-dispatch/libev w revents)))
          (cl-plibev:ev-io-start (ensure-ev-loop) io)
          (setf (fd-watcher-handle w) io
                (fd-watcher-loop-key w) (ev-current-key))
          ;; unwatched by another thread while this was arming: it saw no
          ;; handle yet, so the stop is ours
          (unless (fd-watcher-active w)
            (setf (fd-watcher-handle w) nil)
            (%fd-watch-stop-now/libev io)))))))

(defun fd-watch/libev (fd on-readable on-writable)
  (let ((w (%make-fd-watcher :fd fd :on-readable on-readable
                             :on-writable on-writable)))
    (setf (fd-watcher-loop-key w) (ev-current-key))
    (if (ev-loop-owned-elsewhere-p)
        (unless (%loop-fire/libev (lambda () (%fd-watch-arm/libev w)))
          (error "cl-pnet: fd-watch: the loop that owns this thread's key is gone"))
        (%fd-watch-arm/libev w))
    w))

(defun fd-unwatch/libev (w)
  (when (fd-watcher-active w)
    (setf (fd-watcher-active w) nil)
    (let ((io (fd-watcher-handle w)))
      (when io
        (setf (fd-watcher-handle w) nil)
        (cht-remhash (cffi:pointer-address io) *io-callbacks*)
        (enqueue-ev-close
         (lambda ()
           (cl-plibev:ev-io-stop (ensure-ev-loop) io)
           (cffi:foreign-free io))
         (fd-watcher-loop-key w)))))
  nil)
