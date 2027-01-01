(in-package #:cl-pnet)

;;; libuv backend — thin wrapper around raw libuv.
;;;
;;; Uses bulk copy (sb-kernel:copy-ub8-to/from-system-area) for performance.
;;; uv_try_write is tried first; overflow goes through uv_write.

;;; ---- callback registry ----
;;;
;;; Every registry table in this file is #+sbcl :synchronized #+sbcl t, without exception.
;;; Registrations happen on whichever thread asks - including threads that are
;;; not the loop's - while the loop thread reads and removes from the same
;;; tables in dispatch and close callbacks. Plain tables corrupted here: SBCL
;;; itself caught a concurrent insert-while-growing against loop-thread access
;;; (NOTE-UV-FD on main vs. dispatch on the loop), and the uncaught form of the
;;; same race is memory corruption that aborts far from the cause. A lock per
;;; table is cheap; debugging the alternative is not. Do not "simplify" these
;;; away.

(defvar *uv-callbacks* (cl-cht:make-cht :test 'eq :mode :sharded))
(defvar *uv-connections* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Strong references to live CONNECTION objects keyed by handle address,
so the GC cannot collect a connection while its underlying libuv handle
is still live (use-after-free). Entries are removed in uv-close-cb.")

;;; ---- sizes ----


;;; ---- per-connection read buffer ----
;;; Pre-allocated read buffer per connection — avoids malloc/free per read event.

;;; One record per handle for everything the read side of a socket owns: the
;;; foreign receive buffer, the Lisp array it is copied into, the descriptor
;;; the quick ACK needs, and the user's callback. These were three tables and
;;; a fourth probe - five locked lookups on every read event, two of them
;;; fetching the very buffer the alloc callback had just fetched - so one
;;; record is one lookup on each side of the read.
;;;
;;; The fd and the callback are recorded when the socket is wired, before the
;;; first read, so the first lookup finds both.

(defstruct (uv-read (:constructor %make-uv-read (fd callback)))
  (fd -1 :type fixnum)
  (callback nil)
  (buffer nil)
  (array nil))

(defvar *uv-reads* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Handle address -> UV-READ, the read side of one socket.")

(defun ensure-uv-read (handle)
  "HANDLE's UV-READ, made on first use."
  (let ((addr (cffi:pointer-address handle)))
    (or (cht-gethash addr *uv-reads*)
        (setf (cht-gethash addr *uv-reads*) (%make-uv-read -1 nil)))))

(defun %uv-make-read-state (record)
  "Fill RECORD's foreign buffer and the view the callback is handed, made
together - the view is only ever correct as a view OF that buffer, so one
without the other is a callback reading bytes nobody wrote."
  (let ((buffer (make-recv-buffer *read-buffer-size*)))
    (setf (uv-read-buffer record) buffer
          ;; RECV-VIEW's idea, kept once per socket instead of built per
          ;; read: it shares the buffer's storage, so a read copies nothing,
          ;; and the fill pointer carries the length. Valid until this
          ;; socket's next read - the same promise the reusable read array
          ;; already made, and the one the batch UDP path makes with
          ;; RECV-VIEW.
          (uv-read-array record)
          (make-array *read-buffer-size*
                      :element-type '(unsigned-byte 8)
                      :displaced-to (recv-buffer-vec buffer)
                      :displaced-index-offset 0
                      :fill-pointer 0
                      :adjustable t))
    buffer))

(defun uv-ensure-read-buffer (handle)
  "HANDLE's foreign receive buffer, made on first use."
  (let ((record (ensure-uv-read handle)))
    (or (uv-read-buffer record)
        (%uv-make-read-state record))))

(defun %uv-adopt-read (record buffer nread)
  "RECORD's view set to BUFFER's first NREAD octets, and returned.

On SBCL the view IS the buffer's own storage, so this is a fill-pointer store
- the memcpy the read path did on every event is gone. Off SBCL the view owns
its bytes and is filled the way it was."
  (declare (ignorable buffer))
  (let ((arr (or (uv-read-array record)
                 (setf (uv-read-array record)
                       (make-array *read-buffer-size*
                                   :element-type '(unsigned-byte 8)
                                   :fill-pointer 0
                                   :adjustable t)))))
    #+sbcl (setf (fill-pointer arr) nread)
    #-sbcl (progn (ensure-read-array-capacity arr nread)
                  (copy-recv-into arr buffer nread))
    arr))

(defun uv-free-read-state (handle)
  "Release everything the read side of HANDLE holds, and forget it: one
remhash where there were two tables, and the read array now goes with the
socket it belonged to - nothing used to call its free, so every connection
ever opened left its array behind."
  (let* ((addr (cffi:pointer-address handle))
         (record (cht-gethash addr *uv-reads*)))
    (when record
      (cht-remhash addr *uv-reads*)
      (when (uv-read-buffer record)
        (free-recv-buffer (uv-read-buffer record))))))

(defvar *uv-udp-recv-info* (cl-cht:make-cht :test 'eq :mode :sharded))
(defvar *uv-udp-batch-sizes* (cl-cht:make-cht :test 'eq :mode :sharded))
(defvar *uv-udp-buffer-sizes* (cl-cht:make-cht :test 'eq :mode :sharded))
(defvar *uv-udp-batches* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Map udp handle address -> the recvmmsg batch for that socket.

libuv reads a UDP socket one datagram per callback, so the batch is
made here on the first read and freed with the socket.")

;;; ---- per-connection read array ----
;;; Pre-allocated Lisp read array per connection — avoids make-array per read event.

(defconstant +uv-write-buf-size+ 262144
  "Octets per foreign write scratch: the largest chunk handed to uv_write.")

;;; ---- per-socket UDP read array ----

(defvar *uv-udp-read-arrays* (cl-cht:make-cht :test 'eq :mode :sharded))

(declaim (ftype (function (t) (and vector (not simple-array))) %uv-udp-read-array-for-handle))
(declaim (notinline %uv-udp-read-array-for-handle))
(defun %uv-udp-read-array-for-handle (handle)
  (let ((addr (cffi:pointer-address handle)))
    (or (cht-gethash addr *uv-udp-read-arrays*)
        (let ((arr (make-array +read-array-initial-size+
                                 :element-type '(unsigned-byte 8)
                                :fill-pointer t :adjustable t)))
          (setf (cht-gethash addr *uv-udp-read-arrays*) arr)
          arr))))

(defun uv-free-udp-read-array (handle)
  (let ((addr (cffi:pointer-address handle)))
    (cht-remhash addr *uv-udp-read-arrays*)))

;;; ---- per-connection write state ----

;;; Per-connection state: (req . scratch . uvbuf). All allocated once, reused.
;;; req needs (+ req-size 16) bytes for the uv_write_t struct + stored data-buf pointer.
;;; scratch is the persistent write buffer for uv_try_write and uv_write.
;;; uvbuf is a pre-allocated 16-byte uv_buf_t for write operations.
;;; Per-socket write record: the (req . scratch . uvbuf) state, the in-flight
;;; flag, the queue of chunks waiting to go out, and the live handle pointer
;;; the pump submits with. These were four tables - two of them read twice per
;;; send, one of them written on every send with a value that cannot change.
;;; One record is one lookup. The queue itself and IN-USE are shared between
;;; the owning loop thread (completion/close) and foreign sender threads, so
;;; every read-modify-write of them holds *UV-WRITE-LOCK*. A foreign append
;;; used to copy the queue while the loop's completion replaced the slot with
;;; the old tail, dropping the new chunk and stranding its callbacks: a
;;; pooled HTTP/2 POST lost its DATA frame and the server waited forever.
;;;
;;; Per-connection state: (req . scratch . uvbuf), all allocated once, reused.
;;; req needs (+ req-size 16) bytes for the uv_write_t struct + stored
;;; data-buf pointer; scratch is the persistent write buffer for uv_try_write
;;; and uv_write; uvbuf is a pre-allocated 16-byte uv_buf_t.

(defstruct (uv-write (:constructor %make-uv-write (handle)))
  (handle nil)
  (state nil)
  (in-use nil)
  (pending #()))

(defvar *uv-writes* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Handle address -> UV-WRITE, the write side of one socket.

The pump flush submits queued chunks on the loop's thread and needs the
handle pointer while the queue is keyed by address; a foreign send records
the handle before any state exists, which is why HANDLE and STATE are
separate slots.")

(defvar *uv-write-lock* (bt:make-lock "cl-pnet libuv write queue")
  "Serialises each UV-WRITE record's chunk queue, IN-USE and STATE fields.

The owning loop's write completion consumes the queue while foreign senders
append to it; the read-modify-write of the queue and the completion's
replacement of it must not interleave. User callbacks run outside this lock,
so they may re-enter SEND-DATA, CLOSE or the event loop without deadlock.")

;;; Handles whose write state must not be freed yet because libuv still holds a
;;; pointer into it. Set by tcp-close while a write is in flight.
(defvar *uv-write-free-after* (cl-cht:make-cht :test 'eq :mode :sharded))
(defconstant +uv-udp-reuseaddr+ 4
  "UV_UDP_REUSEADDR: uv_udp_bind sets SO_REUSEADDR before the bind. On
Windows that is the only port-sharing option there is - libuv has no
SO_REUSEPORT for us to adopt a socket with there.")

(defconstant +uv-write-cancelled+ -125
  "Status reported to ON-ERROR for writes still queued when their connection is
closed. Matches UV_ECANCELED, which is what libuv reports for a request it
cancels on handle close; ours never reach libuv - one uv_write_t carries one
submission at a time - so the close reports it for them instead of leaving
their callbacks waiting for a write that will never be submitted.")

;; The queue holds one chunk per SEND-DATA call - (data offset on-error
;; on-write) - in send order, keeping each call's own callbacks: merging the
;; bytes kept only the oldest call's callbacks, so a second call's ON-WRITE
;; never fired.

(defun %ensure-uv-write-locked (handle)
  "HANDLE's UV-WRITE record, made on first use - no state in it yet.
Caller holds *UV-WRITE-LOCK*."
  (let ((addr (cffi:pointer-address handle)))
    (or (cht-gethash addr *uv-writes*)
        (setf (cht-gethash addr *uv-writes*) (%make-uv-write handle)))))

(defun %uv-pending-chunks (record)
  "RECORD's queue as a list of chunks, or NIL when nothing is queued. Tolerates
the #() empty marker and the old single-call shape from before the chunk
queue. Caller holds *UV-WRITE-LOCK*."
  (let ((pending (uv-write-pending record)))
    (cond ((null pending) nil)
          ((vectorp pending) nil)
          ((and (consp pending) (vectorp (first pending))) (list pending))
          ((consp pending) pending)
          (t nil))))

(defun %uv-append-write-chunk-locked (record data offset on-error on-write)
  "Queue one SEND-DATA call's bytes behind whatever is already queued, keeping
that call's own callbacks with it. Caller holds *UV-WRITE-LOCK*."
  (setf (uv-write-pending record)
        (append (%uv-pending-chunks record)
                (list (list data offset on-error on-write)))))

(defun %uv-take-pending-locked (record)
  "Remove and return RECORD's queued chunks. Caller holds *UV-WRITE-LOCK*."
  (let ((chunks (%uv-pending-chunks record)))
    (setf (uv-write-pending record) #())
    chunks))

(defun %uv-report-failed-chunks (chunks status)
  "Report STATUS to CHUNKS' ON-ERROR callbacks, with no lock held."
  (dolist (chunk chunks)
    (let ((on-error (third chunk)))
      (when on-error (safe-dispatch-callback on-error status)))))

(defun uv-fail-pending-writes (record status)
  "Report STATUS to every queued call's ON-ERROR and drop the queue. A failed
write poisons the rest: the connection is no good for them either, and leaving
them queued would strand their callbacks with no write coming."
  (let ((chunks nil))
    (bt:with-lock-held (*uv-write-lock*)
      (setf chunks (%uv-take-pending-locked record)))
    (%uv-report-failed-chunks chunks status)))

(defun %uv-ensure-write-state-locked (handle)
  "HANDLE's UV-WRITE record with its state made. Caller holds *UV-WRITE-LOCK*."
  (let ((record (%ensure-uv-write-locked handle)))
    (unless (uv-write-state record)
      ;; A foreign send may have queued chunks before any state existed (the
      ;; pump submits them right after ensuring it): only mark the queue empty
      ;; when nothing is there, never clobber a queue with the marker, or every
      ;; off-thread send is silently dropped. A fresh record already starts
      ;; empty, so this only matters for one a foreign send made.
      (let ((req-size (cl-plibuv:pnet-uv-write-size)))
        (setf (uv-write-handle record) handle
              (uv-write-state record)
              (cons (cffi:foreign-alloc :char :count (+ req-size 16))
                    (cons (cffi:foreign-alloc :char :count +uv-write-buf-size+)
                          (cffi:foreign-alloc :char :count 16)))
              (uv-write-in-use record) nil)
        (unless (uv-write-pending record)
          (setf (uv-write-pending record) #()))))
    record))

(defun uv-ensure-write-state (handle)
  "HANDLE's write record with its state made, created on first use."
  (bt:with-lock-held (*uv-write-lock*)
    (%uv-ensure-write-state-locked handle)))

(defun %uv-free-write-state-locked (handle)
  "Free HANDLE's foreign write memory and forget its record.
Caller holds *UV-WRITE-LOCK*."
  (let* ((addr (cffi:pointer-address handle))
         (record (cht-gethash addr *uv-writes*))
         (state (and record (uv-write-state record))))
    (when record
      (when state
        (cffi:foreign-free (car state))
        (cffi:foreign-free (cadr state))
        (cffi:foreign-free (cddr state)))
      (cht-remhash addr *uv-write-free-after*)
      (cht-remhash addr *uv-writes*))))

(defun uv-free-write-state (handle)
  "Free HANDLE's foreign write memory and forget its record."
  (bt:with-lock-held (*uv-write-lock*)
    (%uv-free-write-state-locked handle)))

;;; ---- close-pending registry ----

(defvar *uv-closed-handles* (cl-cht:make-cht :test 'eql :mode :sharded))

(defvar *uv-handle-epochs* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Handle address -> creation epoch, bumped at every creation and every
close request, never reset.

Address-keyed records cannot tell a live handle from a recycled address -
and neither can a callback-identity check, because SBCL may return the SAME
object for two closures with no environment, so a recycled descriptor
armed with an identical-looking callback passes it and the stale request
acts on freed memory. The epoch closes that hole: a queued request
captures the epoch with the address, and dispatch requires equality.
Entries accumulate per address ever seen, but addresses recycle through
malloc, so the table tracks the working set, not history.")

(defun uv-bump-epoch (addr)
  "Record a creation or close request for ADDR. Answers the new epoch."
  (incf (cht-gethash addr *uv-handle-epochs* 0)))

(defvar *uv-handle-owner* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Owning loop per handle address, as the loop's pointer address.

Every libuv call on a handle must run on the thread running that handle's
loop: uv_write submitted from another loop's thread is the heap corruption
the multi-worker bench tripped. A single global \"which thread owns the
loop\" cannot say which loop a handle belongs to once several run, so the
mapping lives per handle. Recorded wherever a handle is created - creation
always runs on the owning loop's thread, directly or through the pump - and
cleared in uv-close-cb with everything else named by address.")

(defvar *uv-close-pumps* (cl-cht:make-cht :test 'eql :mode :sharded)
  "One close pump per loop, by loop address.

The pump's async handle is bound to the loop it was init'd on, so one pump
cannot serve several loops: a foreign write queued for loop B must wake
loop B's pump, not loop A's. The run entry creates its loop's pump (see
ensure-close-pump); foreign paths send on the owner's pump only, never
creating one.")

(defvar *uv-write-flush-needed* (cl-cht:make-cht :test 'equal :mode :sharded)
  "Handles with foreign-queued writes awaiting submit, keyed (owner-loop
. handle-address).

The pump used to scan the whole write-state table every fire and
submit whatever it found - correct with one loop, cross-loop submission
with several. Now each loop's pump visits only its own loop's entries, and
a handle whose owner no longer matches the firing loop is skipped (its
entry is dropped: the address was reused by another loop's handle).")

(defun uv-current-loop-addr ()
  "This thread's loop address, or NIL when it has no loop yet.

Pure lookup: unlike ensure-uv-loop this never creates one, so asking from
a thread that needs none does not make one for it."
  (let ((loop (uv-loop-for-thread)))
    (when loop (cffi:pointer-address loop))))

(defun uv-record-owner (handle)
  "Record the current loop as HANDLE's owner. Returns HANDLE.

Call wherever a handle is created, on the creating thread: direct creation
runs on the caller's own loop, and pump dispatch runs on the firing loop,
so the current loop is the owning one in both cases."
  (setf (cht-gethash (cffi:pointer-address handle) *uv-handle-owner*)
        (cffi:pointer-address (ensure-uv-loop)))
  handle)

(defun uv-handle-foreign-p (addr)
  "T when the handle at ADDR must go through the pump, not direct C calls.

The shared loop keeps the old global rule verbatim: anything while another
thread owns the loop is foreign. Per-thread loops compare loops instead:
foreign exactly when the handle's loop is not this thread's loop. A thread
with no loop of its own is always foreign to a recorded handle - its
request is queued for the owner's pump - and an unrecorded address falls
back to the global rule, which is today's behaviour for every handle this
map misses."
  (if *per-thread-loops-p*
      (let ((owner (cht-gethash addr *uv-handle-owner*)))
        (if owner
            (let ((mine (uv-current-loop-addr)))
              (or (null mine) (/= mine owner)))
            (uv-loop-owned-elsewhere-p)))
      (uv-loop-owned-elsewhere-p)))

(defun uv-loop-creation-foreign-p ()
  "T when a creation must go through the pump.

Shared mode keeps the old global rule. Per-thread mode always creates
directly on the caller's own loop: no other thread can be inside it -
either it is not running, or the caller is running it - so the pump buys
nothing, and dispatching anywhere else would mis-own the handle."
  (and (not *per-thread-loops-p*) (uv-loop-owned-elsewhere-p)))

(defun uv-owner-pump (owner)
  "The close pump of the loop at OWNER address, or NIL when its entry has
not created one yet."
  (cht-gethash owner *uv-close-pumps*))

(defun await-owner-pump (owner &optional (tries 500))
  "Wait, bounded, for OWNER's pump to exist - the entry-window cover.

Returns the pump, or NIL when none arrives: the entry failed, or no thread
is left to run that loop. While the pump is missing the entry may still be
underway (the run entry creates the handles before marking itself running),
so the wait also ends early when no entry can be coming - nothing is
starting and no owner thread is alive."
  (let ((key (uv-loop-key owner)))
    (loop repeat tries
          while (and key
                     (null (uv-owner-pump owner))
                     (or (uv-loop-starting-p key) (uv-loop-owner-alive-p key)))
          do (sleep 0.001)))
  (uv-owner-pump owner))

(defvar *uv-closing-handles* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Handle pointer per address with a close requested but not yet delivered.

Close delivery runs a loop iteration after the request, and in between
malloc may hand the address to a new handle: the new handle registers
itself anew (callbacks, write state, read buffer, fd record), all keyed by
that same address. A delivery that then frees by address would free the NEW
handle's state - heap corruption surfacing as tcache complaints at teardown,
and a second free at the new handle's own close. So uv-close-cb only frees
address-keyed state when this table still names the handle being delivered;
otherwise it frees just the handle itself, which is always its own memory.
Set beside *uv-closed-handles*, cleared with it.")

(defvar *uv-close-pending* (cl-cht:make-cht :test 'equal :mode :sharded)
  "Queued closes, keyed (owner-loop . handle-address) to (handle . stop-kind).

Partitioned by owning loop so each loop's pump delivers only its own
loop's closes: delivering another loop's close from here is the same
cross-loop submission the write path corrupted on. The exactly-once
guarantee still lives in *uv-closed-handles*, which stays global.")

(defvar *uv-close-keepalives* (cl-cht:make-cht :test 'eql :mode :sharded)
  "A ref'd async handle per loop, held only while that loop has a close queued.

uv_close decrements the loop's active-handle count at once and delivers the
callback from the loop's closing-handles list, which uv_run only walks when the
loop is alive. So a close requested when nothing else keeps the loop running
leaves the loop looking dead, uv_run returns immediately without delivering,
and the handle is never freed: the close is queued for an iteration that never
comes. drain-close-callbacks would spin to its limit and leave it there.

Holding one ref'd handle across the whole window closes that gap, and only that
gap: the handle is unreffed the moment the last close is delivered, so a loop
with nothing pending is as idle as it was before. This is what makes close mean
on libuv what it already means on libev - the descriptor is really gone when
close returns - rather than being deferred to some later loop run.")

(defvar *uv-close-keepalive-refds* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Whether each loop's keepalive is currently holding a reference.

uv_ref and uv_unref are counters, so the ref has to be taken once and given
back once; a second ref would never be balanced and would keep the loop alive
for good.")

#+sbcl
(progn
  (defun reset-loop-foreign-state-for-save ()
    "Forget loop-owned foreign handles before a core is written.

The pump, the stop wakeup and the keepalive live in C malloc, and malloc
memory does not survive save/restore: after a restart the pointers dangle
into unmapped or reused memory, and the loop entry - which reuses whatever
it finds - would wake, stop and keep alive through garbage. NILing them
here makes the next entry recreate everything fresh; the ensure-* routines
already treat NIL as missing. No loop may be running at save time."
    (forget-uv-stop-asyncs)
    (cht-clrhash *uv-close-pumps*)
    (cht-clrhash *uv-close-keepalives*)
    (cht-clrhash *uv-close-keepalive-refds*)
    (cht-clrhash *uv-handle-owner*)
    (cht-clrhash *uv-write-flush-needed*)
    (values))
  (pushnew 'reset-loop-foreign-state-for-save sb-ext:*save-hooks*))

(defvar *uv-loop-entry-mutex* (bt:make-lock)
  "Serialises the loop's ownership state transitions.

Entry claims ownership under it, exit clears the ownership and stop request
under it, and stop readers arm the stop request under it. Keeping the claim
and the stop flag in one critical section prevents two races: two threads
entering at once both passing a check-then-set on *UV-LOOP-RUNNING*, and a
foreign stop re-arming *UV-STOP-REQUESTED* after the loop has cleared it.
The uv_run call itself is outside the lock, because loop callbacks (including
stop) run on this thread and must be able to inspect the same state.")

(defvar *uv-loop-starting* nil
  "Whether a thread has claimed the loop's entry and not yet left it.

Claimed at the top of the entry, cleared by its unwind-protect - including
when the entry fails. It refuses a second concurrent entry, and it keeps
uv-loop-free-p honest during the entry: a foreign thread must not run uv_run
while another thread is still building the one it is about to run.")

(defvar *uv-loop-thread* nil
  "The thread currently inside event-loop-run, or NIL when no loop is running.

Set by the loop thread itself, before it marks itself running: a stop asked for
from elsewhere tells 'a loop is starting' from 'no loop exists' by this being
non-nil while the running flag is still false. Same protocol as the libev
backend's *ev-loop-thread*, for the same race - a thread slow to start turns
start-then-stop-then-join into a hang when the stop cannot reach it.")

(defvar *uv-loops* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Thread-local event loops, keyed by thread object.")

(defun uv-loop-for-thread ()
  "Get the event loop for the current thread."
  (cht-gethash (bt:current-thread) *uv-loops*))

(defvar *uv-loop-keys* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Loop address -> the thread it was made for, the reverse of *UV-LOOPS*.")

(defun (setf uv-loop-for-thread) (loop)
  "Set the event loop for the current thread."
  (setf (cht-gethash (cffi:pointer-address loop) *uv-loop-keys*)
        (bt:current-thread))
  (setf (cht-gethash (bt:current-thread) *uv-loops*) loop))

(defun ensure-uv-loop ()
  "Ensure the event loop is initialized for this thread."
  (if *per-thread-loops-p*
      (let ((created (uv-loop-created-p-for-thread)))
        (if created
            (uv-loop-for-thread)
            (let ((loop (cl-plibuv:uv-loop-new)))
              (setf (uv-loop-for-thread) loop)
              (setf (uv-loop-created-p-for-thread) t)
              loop)))
      (or (uv-loop-for-thread)
          (setf (uv-loop-for-thread) (cl-plibuv:uv-loop-default)))))

(defvar *per-thread-loops-p* nil
  "When T, each thread gets its own event loop. When NIL, all threads
share the default loop (backward compatible).")

(defvar *uv-loop-created-p-table* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Thread-local created-p flags, keyed by thread object.")

(defun uv-loop-created-p-for-thread ()
  "Get the created-p flag for the current thread."
  (cht-gethash (bt:current-thread) *uv-loop-created-p-table*))

(defun (setf uv-loop-created-p-for-thread) (val)
  "Set the created-p flag for the current thread."
  (setf (cht-gethash (bt:current-thread) *uv-loop-created-p-table*) val))

(defvar *uv-loop-running* nil
  "Whether a thread is inside uv-run right now.

uv_close does not free a handle: it queues a callback that runs on the next
loop iteration. A close requested while no loop is running therefore leaves the
handle queued, unfreed, and still owned by libuv. In an image that starts the
loop again later - which is what a test suite does many times over - that stale
close is delivered then, freeing a handle whose address the loop may already
have handed to something else. That is the use-after-free the teardown report
describes, and the only way to know the risk is to know whether the loop is
running.

Set by event-loop-run/libuv and cleared by unwind-protect, so a loop that exits
through an error is not left claiming to run.")

;;; ---- per-loop run state ----
;;;
;;; Who runs a loop, whether it is running or being entered, its wakeup handle
;;; and its outstanding stop all belong to one loop. The plain variables are the
;;; shared loop's; per-thread mode keeps them in tables keyed by thread, like the
;;; libev backend. When every loop shared the variables, only the first loop had
;;; a wakeup handle, and one loop's exit cleared the claims of the others: stops
;;; went to the wrong loop and accepted tasks never ran.

(defun uv-current-key ()
  "The key this thread's loop state lives under."
  (if *per-thread-loops-p* (bt:current-thread) :shared))

(defun uv-loop-key (loop-addr)
  "The key of the loop at LOOP-ADDR, or NIL for a loop no thread made."
  (if *per-thread-loops-p*
      (cht-gethash loop-addr *uv-loop-keys*)
      :shared))

(defmacro define-uv-loop-state (accessor variable table documentation)
  "Define ACCESSOR, a setf-able per-loop value taking an optional loop key.
VARIABLE holds the shared loop's value, TABLE the per-thread ones."
  `(progn
     (defvar ,table (cl-cht:make-cht :test 'eq :mode :sharded) ,documentation)
     (defun ,accessor (&optional (key (uv-current-key)))
       ,documentation
       (if *per-thread-loops-p* (cht-gethash key ,table) ,variable))
     (defun (setf ,accessor) (value &optional (key (uv-current-key)))
       (cond ((not *per-thread-loops-p*) (setf ,variable value))
             (value (setf (cht-gethash key ,table) value))
             (t (cht-remhash key ,table)))
       value)))

(define-uv-loop-state uv-loop-thread *uv-loop-thread* *uv-loop-thread-table*
  "The thread inside or entering a loop's run; see *UV-LOOP-THREAD*.")
(define-uv-loop-state uv-loop-starting-p *uv-loop-starting* *uv-loop-starting-table*
  "Whether a loop's entry is claimed and not left; see *UV-LOOP-STARTING*.")
(define-uv-loop-state uv-loop-running-p *uv-loop-running* *uv-loop-running-table*
  "Whether a loop is inside uv_run; see *UV-LOOP-RUNNING*.")

(defun uv-owned-loop-keys ()
  "Keys of the loops some thread is running or entering, as a snapshot."
  (if *per-thread-loops-p*
      (cl-cht:cht-keys *uv-loop-thread-table*)
      (and *uv-loop-thread* (list :shared))))

;;; ---- loop-owned fd registry ----
;;;
;;; libuv hands out handle pointers, not fds, so unlike the libev backend there
;;; is no table of live descriptors to consult. That table is what lets
;;; make-fd-stream refuse a descriptor the loop already owns; without it, a
;;; caller that extracts an fd via uv_fileno and wraps it gets two readers on
;;; one socket and a stall nobody can attribute. Recording the fd at creation
;;; costs one syscall per socket and makes the guard real on both backends.

(defvar *uv-fd-handles* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Map live socket fd -> handle address for handles this backend created.")
(defvar *uv-handle-fds* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Map handle address -> live socket fd, the reverse index.")

(defun note-uv-fd (handle)
  "Record HANDLE's socket fd, when libuv will yield one.

uv_fileno can fail for a handle with no socket yet; then there is nothing to
record and nothing a caller could wrap, so NIL is fine either way."
  (cffi:with-foreign-object (fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)
    (when (>= (cffi:foreign-funcall "uv_fileno" :pointer handle :pointer fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int) 0)
      (let ((fd (cffi:mem-ref fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int))
            (addr (cffi:pointer-address handle)))
        (setf (cht-gethash fd *uv-fd-handles*) addr
              (cht-gethash addr *uv-handle-fds*) fd)
        (setf (uv-read-fd (ensure-uv-read handle)) fd)
        fd))))

(defun forget-uv-fd (handle addr)
  "Drop HANDLE's fd record. Called when a close is requested, not when it is
delivered: from the request on, the descriptor is dead to new readers even
though libuv has not run the close callback yet."
  (declare (ignore handle))
  (let ((fd (cht-gethash addr *uv-handle-fds*)))
    (when fd
      (cht-remhash fd *uv-fd-handles*)
      (cht-remhash addr *uv-handle-fds*))))

(defun uv-closing-p (handle)
  "True when libuv already has HANDLE queued for closing.

The *uv-closed-handles* table is the first line of defence against a second
uv_close on one handle, but it only knows what this process recorded. Asking
libuv itself closes the gap where the table was cleared, never set, or belongs
to a handle allocated over a freed one."
  (plusp (cl-plibuv:uv-is-closing handle)))

(cffi:defcallback uv-keepalive-cb :void ((handle :pointer))
  (declare (ignore handle)))

(defun ensure-close-keepalive ()
  "Create this loop's close-keepalive handle if missing. Call only on the
loop's own thread - in practice, only from event-loop-run at entry. Like the
stop async, its init is not safe from elsewhere, and request-uv-close can run
on any thread; creating it there lets two threads meet inside uv_async_init,
which is undefined behaviour and aborts the process far from the cause."
  (let ((loop-addr (cffi:pointer-address (ensure-uv-loop))))
    (unless (cht-gethash loop-addr *uv-close-keepalives*)
      (let ((async (cffi:foreign-alloc :char
                                       :count (cl-plibuv:pnet-uv-async-size))))
        (cl-plibuv:uv-async-init (ensure-uv-loop) async
                                 (cffi:callback uv-keepalive-cb))
        (setf (cht-gethash loop-addr *uv-close-keepalives*) async)))))

(defun hold-close-keepalive-for (loop-addr)
  "Keep LOOP-ADDR's loop alive while it has undelivered closes, idle otherwise."
  ;; No creation here: if the handle does not exist yet, no loop has run to
  ;; need keeping alive, and creating it from a closing thread is the race
  ;; above. The run entry creates it. Pending is counted per loop: a global
  ;; count would hold every loop for one loop's closes, and an unref'd pump
  ;; never holds its loop by itself.
  (when loop-addr
    (let ((keep (cht-gethash loop-addr *uv-close-keepalives*)))
      (when keep
        (let ((pending 0))
          (cht-maphash (lambda (addr present)
                     (declare (ignore present))
                     (when (eql (cht-gethash addr *uv-handle-owner*) loop-addr)
                       (incf pending)))
                   *uv-closed-handles*)
          (if (plusp pending)
              (unless (cht-gethash loop-addr *uv-close-keepalive-refds*)
                (cl-plibuv:uv-ref keep)
                (setf (cht-gethash loop-addr *uv-close-keepalive-refds*) t))
              (when (cht-gethash loop-addr *uv-close-keepalive-refds*)
                (cl-plibuv:uv-unref keep)
                (setf (cht-gethash loop-addr *uv-close-keepalive-refds*) nil))))))))

(defun perform-uv-close (handle kind)
  "The C half of a close, on the loop's thread: read/recv stop, then uv_close.
Both callers - the immediate path of request-uv-close and the pump - run
here, so neither can drift into stopping reads without closing or closing
without stopping first."
  (case kind
    (:tcp (cl-plibuv:uv-read-stop handle))
    (:udp (cl-plibuv:uv-udp-recv-stop handle)))
  (cl-plibuv:uv-close handle (cffi:callback uv-close-cb))
  (hold-close-keepalive-for (cht-gethash (cffi:pointer-address handle)
                                     *uv-handle-owner*)))

(defun request-uv-close (handle addr &optional stop-kind)
  "Queue HANDLE for closing exactly once, and stop dispatching to it now.

STOP-KIND is :TCP or :UDP when the handle streams reads that must be stopped
first, NIL for listeners, timers and signals. Answers T when this call queued
the close, NIL when already queued; Lisp callbacks detach at once. The C half
- read/recv stop and uv_close - runs on the loop's thread: from anywhere else
it races the loop's poll, and an already-reaped event dispatched on the
now-closing handle is the uv__stream_io assertion. With the loop running
elsewhere the close waits in *uv-close-pending* for the pump; otherwise it
happens right here. Delivery still needs the loop to run once more; see
drain-close-callbacks."
  (cht-remhash addr *uv-callbacks*)
  (cht-remhash addr *udp-recv-shared*)
  (cht-remhash addr *uv-udp-recv-info*)
  (cht-remhash addr *uv-udp-batch-sizes*)
  (cht-remhash addr *uv-udp-buffer-sizes*)
  (forget-uv-fd handle addr)
  (cond ((cht-gethash addr *uv-closed-handles*)
         ;; Already requested and not yet delivered.
         nil)
        ((uv-closing-p handle)
         ;; libuv says this handle is closing, but we have no record of asking:
         ;; its close callback has already run, which freed the handle. Queueing
         ;; anything now would hand freed memory back to libuv - the use-after-free
         ;; the teardown report sees in an aged image, reached by the ordinary
         ;; "close it twice" that every teardown does.
         nil)
        (t
         (setf (cht-gethash addr *uv-closed-handles*) t)
         (setf (cht-gethash addr *uv-closing-handles*) handle)
         ;; A generation newer than any queued request: stale arms and
         ;; submits captured an older epoch and drop instead of acting.
         (uv-bump-epoch addr)
         (if (uv-handle-foreign-p addr)
             ;; Foreign thread: queue for the owning loop's pump, wake it,
             ;; hold the loop. uv_async_send is the one call here that is
             ;; safe from anywhere.
             (let ((owner (cht-gethash addr *uv-handle-owner*)))
               (unless owner
                 (error "CL-PNET: close of unowned handle ~A from a foreign thread" addr))
               (await-owner-pump owner)
               (setf (cht-gethash (cons owner addr) *uv-close-pending*)
                     (cons handle stop-kind))
               (let ((pump (uv-owner-pump owner)))
                 (when pump
                   (cl-plibuv:uv-async-send pump)))
               (hold-close-keepalive-for owner)
               t)
             (progn
               (perform-uv-close handle stop-kind)
               t)))))

(defun on-uv-loop-thread-p ()
  "Whether this thread is the one event-loop-run is running on."
  (eq (uv-loop-thread) (bt:current-thread)))

(defun uv-drain-nowait (max-iterations)
  "Run the default loop without blocking until pending closes are delivered.
Call only when no other thread is inside uv_run on this loop: two threads must
never be in there at once, and the crash that taught this was measured, not
theorized - close callbacks double-delivered corrupt the very tables they
update, which SBCL catches live as concurrent hash access and libuv answers
with a fault far from the cause.

Returns the number of closes delivered: the drop in *uv-closed-handles*
across the run. Each delivery removes exactly one entry, and this thread is
the sole runner here, so the difference is the deliveries - clamped at zero
against a close queued concurrently from elsewhere."
  (let ((before (cht-hash-table-count *uv-closed-handles*)))
    (loop repeat max-iterations
          while (plusp (cht-hash-table-count *uv-closed-handles*))
          do (cl-plibuv:uv-run (ensure-uv-loop) 2))
    (max 0 (- before (cht-hash-table-count *uv-closed-handles*)))))

(defun drain-close-callbacks/libuv (&optional (max-iterations 100))
  "Deliver pending closes. Returns the number of closes delivered by this call:
what this thread's own NOWAIT iterations delivered, or zero when the loop on
another thread delivered them while this waited - they were not this call's
work, and an empty queue is what the zero means. Drain twice when the first
call may have raced the loop; the second finds nothing either way.

uv_close does not free anything itself; it queues a callback that runs on the
next loop iteration. A test that closes a listener, stops the loop, and exits
without another iteration leaves those callbacks undelivered, and the handles
they would have freed are freed by process exit instead - or, worse, by a later
loop run that finds a stale close for a reused address.

Three cases. On the loop's own thread, or with no loop anywhere, this thread
runs NOWAIT iterations itself: it is the sole runner, so delivery is safe.
With another thread owning the loop - running it, or entering it right now - it
waits, waking the loop each round so an idle-blocked loop notices, and never
runs it from here. A wait that times out is reported rather than delivered
around: running the loop underneath another thread's run is the fault above."
  (cond ((or (on-uv-loop-thread-p) (not (uv-loop-owned-elsewhere-p)))
         (uv-drain-nowait max-iterations))
        (t (let ((waits 0))
             (loop while (and (plusp (cht-hash-table-count *uv-closed-handles*))
                              (uv-loop-owned-elsewhere-p))
                   do (incf waits)
                      (when (> waits max-iterations)
                        (format *error-output*
                                "~&cl-pnet: closes are still queued after ~D waits; the loop is owned but not delivering them~%"
                                waits)
                        (finish-output *error-output*)
                        (return))
                      (wake-loop)
                      (sleep 0.02))
             ;; Nothing delivered here: the loop did it while this waited, or
             ;; there was nothing to do. Either way the queue is empty, barring
             ;; the timeout reported above.
             0))))

(defun uv-loop-owned-elsewhere-p ()
  "Whether another thread owns the loop: running it, or entering it now.

The thread pointer is what settles it, not the running flag. The entry sets the
pointer AFTER creating its handles and clears it in an unwind-protect, so
non-nil-and-not-me covers the running loop AND the entry window - and the entry
window is the one that kills: the flag is still NIL there, a foreign thread
reading it concludes the loop is free and runs uv_run itself, and two threads
inside uv_run on one default loop corrupt each other's poll state. That is the
sig11 with no Lisp backtrace. Every decision to run the loop oneself, or to
defer a C call to the pump, asks this.

In per-thread mode a thread inside its own loop is never foreign to it; a thread
with no loop running is, while any other thread runs one."
  (if *per-thread-loops-p*
      (and (null (uv-loop-thread)) (uv-owned-loop-keys) t)
      (and *uv-loop-thread*
           (not (eq *uv-loop-thread* (bt:current-thread))))))

(defun uv-loop-free-p ()
  "No thread owns the loop: nothing is running it and nothing is entering it.
The only state in which this thread may run uv_run itself from a close path -
see %deliver-closes-if-idle for why that is ever right."
  (and (not (uv-loop-running-p)) (null (uv-owned-loop-keys))))

;;; ---- fast bulk copy ----

(declaim (inline %copy-ub8-to-foreign uv-ensure-read-buffer
                   uv-free-read-state ensure-uv-read))

(defun %copy-ub8-to-foreign (vec ptr len &optional (offset 0))
  (declare (type (vector (unsigned-byte 8)) vec)
           (type cffi:foreign-pointer ptr)
           (type fixnum len offset))
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index vec 0)
    (declare (type (simple-array (unsigned-byte 8) (*)) data)
             (type fixnum index))
    (sb-kernel:copy-ub8-to-system-area
     data (+ index offset)
     (sb-sys:int-sap (cffi:pointer-address ptr))
     0 len))
  #-sbcl
  (loop for i of-type fixnum from 0 below len
        do (setf (cffi:mem-aref ptr :unsigned-char i)
                 (aref vec (+ offset i)))))

;;; ---- alloc callback ----
;;; Returns pre-allocated buffer for this handle — zero allocation per read.

(cffi:defcallback uv-alloc-cb :void
    ((handle :pointer) (suggested-size :size) (buf :pointer))
  ;; One lookup, and the buffer and its view are made together here rather
  ;; than the buffer alone: UV-READ-CB hands the callback that view, and a
  ;; callback given a view of nothing reads zeros.
  (let* ((record (ensure-uv-read handle))
         (buffer (or (uv-read-buffer record)
                     (%uv-make-read-state record)))
         (fd (uv-read-fd record)))
    (when (>= fd 0) (cl-pnet-sockets:set-tcp-quickack fd))
    (cl-plibuv:pnet-uv-buf-init buf (recv-buffer-ptr buffer) *read-buffer-size*)))

;;; ---- close callback ----

(cffi:defcallback uv-close-cb :void ((handle :pointer))
  (let ((addr (cffi:pointer-address handle)))
    (cht-remhash addr *uv-closed-handles*)
    ;; Ownership check - see *uv-closing-handles*: the address may have been
    ;; reused by a new handle since this close was requested, and everything
    ;; below but the handle itself would then be the new handle's. pointer-eq
    ;; compares addresses, not Lisp identity: the callback's pointer object is
    ;; never eql to the stored one even for the same handle. Freeing on a
    ;; mismatch corrupts the heap and double-frees at the new handle's own
    ;; close; skipping leaves the new handle's state for its own delivery,
    ;; which names it correctly.
    (when (and (cht-gethash addr *uv-closing-handles*)
               (cffi:pointer-eq (cht-gethash addr *uv-closing-handles*) handle))
      (cht-remhash addr *uv-closing-handles*)
      (cht-remhash addr *uv-callbacks*)
      (cht-remhash addr *uv-connections*)
      (cht-remhash addr *udp-recv-shared*)
      (cht-remhash addr *uv-udp-recv-info*)
      (cht-remhash addr *uv-udp-batch-sizes*)
      (cht-remhash addr *uv-udp-buffer-sizes*)
      ;; The epoch stays: pruning it here would let a later creation at this
      ;; address bump back to a value a stale request already captured.
      ;; Entries accumulate per address ever closed, but addresses recycle
      ;; through malloc, so the table tracks the working set, not history.
      (uv-free-write-state handle)
      (uv-free-read-state handle)
      (uv-free-udp-read-array handle)
      (uv-udp-free-pool handle)
      (let ((batch (cht-gethash addr *uv-udp-batches*)))
        (when batch
          (cht-remhash addr *uv-udp-batches*)
          (free-udp-recv-batch batch)))
      ;; The owner entry dies with the handle - but only when it still names
      ;; this loop: the address may already have been reused by another
      ;; loop's handle, whose owner must survive its predecessor's delivery.
      (when (eql (cht-gethash addr *uv-handle-owner*) (uv-current-loop-addr))
        (cht-remhash addr *uv-handle-owner*)))
    (cffi:foreign-free handle)
    ;; Last one out turns the lights off: while anything is still queued the
    ;; loop must stay alive, and the moment nothing is it must go idle again.
    (hold-close-keepalive-for (uv-current-loop-addr))))

;;; ---- read callback ----
;;; Reads data from pre-allocated buffer via bulk copy, calls stored callback
;;; with a byte vector (data) or nil (EOF / error). Buffer is reused — never freed here.

(defun safe-dispatch-callback (cb &rest args)
  (declare (optimize (safety 3)))
  (handler-case (apply cb args)
    (serious-condition (c)
      (format *error-output* "~&safe-dispatch-callback error: ~A~%" c)
      (force-output *error-output*))))

(cffi:defcallback uv-read-cb :void
    ((handle :pointer) (nread :ssize) (buf :pointer))
  (declare (optimize (speed 3) (safety 1) (debug 0)))
  (declare (ignore buf))
  ;; BUF is a view of this handle's cached receive buffer - UV-ALLOC-CB
  ;; hands libuv that pointer - so the bytes the callback reads and the
  ;; bytes libuv just wrote are the same memory, derived once per socket.
  (let* ((record (ensure-uv-read handle))
         (cb (or (uv-read-callback record)
                 (cht-gethash (cffi:pointer-address handle) *uv-callbacks*))))
    (when cb
      (cond ((> nread 0)
             ;; BUF is this handle's cached receive buffer - UV-ALLOC-CB
             ;; handed libuv its pointer - so the bytes are already in the
             ;; view we pass down: one fill-pointer store, no copy, no
             ;; capacity check, no allocation.
             (let ((buffer (uv-read-buffer record)))
               (when buffer
                 (safe-dispatch-callback cb (%uv-adopt-read record buffer nread)))))
            ((< nread 0)
             ;; EOF or error — stop reading, notify user.
             (cl-plibuv:uv-read-stop handle)
             (safe-dispatch-callback cb nil))
            (t
             nil)))))  ; nread=0: EAGAIN, ignore

;;; ---- write callback ----
;;; Fires when uv_write completes. Uses persistent scratch buffer — no free.

(cffi:defcallback uv-write-cb :void
    ((req :pointer) (status :int))
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (let* ((handle-ptr (cffi:mem-ref req :pointer 0))
         (h-addr (cffi:pointer-address handle-ptr))
         (mode nil)
         (failed-chunks nil)
         (failure-status nil)
         (on-write nil)
         (written 0))
    (bt:with-lock-held (*uv-write-lock*)
      (let ((record (cht-gethash h-addr *uv-writes*)))
        ;; Stale completion: the address has been reused by a new handle since
        ;; this request was submitted, so the queue and state below would be
        ;; the new handle's - driving its chunks on this (closing) handle and
        ;; freeing its state. The old handle's user callbacks were already
        ;; failed at its close; drop the completion.
        (when (and record
                   (uv-write-handle record)
                   (cffi:pointer-eq (uv-write-handle record) handle-ptr))
          (setf (uv-write-in-use record) nil)
          (if (< status 0)
              ;; The submission failed: nothing after it can go out on this
              ;; connection either, so every queued call hears about it.
              (progn
                (setf failed-chunks (%uv-take-pending-locked record)
                      failure-status status
                      mode :failed)
                ;; A close requested while this write was in flight was held
                ;; back for this moment; with no completion still outstanding
                ;; the state can go now (otherwise it would leak).
                (when (cht-gethash h-addr *uv-write-free-after*)
                  (%uv-free-write-state-locked handle-ptr)))
              ;; Write succeeded — the chunk offset was advanced in
              ;; UV-START-WRITE before it was handed to libuv.
              (let* ((chunks (%uv-pending-chunks record))
                     (entry (first chunks)))
                (cond
                  ((null entry)
                   ;; Nothing queued: a close dropped the queue while this was
                   ;; in flight. The state goes when the close says so.
                   (when (cht-gethash h-addr *uv-write-free-after*)
                     (%uv-free-write-state-locked handle-ptr)))
                  ((> (- (length (first entry)) (second entry)) 0)
                   ;; More of this call's chunk to submit.
                   (setf mode :start))
                  (t
                   ;; This call's chunk is fully consumed — report its own
                   ;; length, then continue with the next call's chunk if there
                   ;; is one.
                   (setf (uv-write-pending record) (rest chunks)
                         on-write (fourth entry)
                         written (length (first entry))
                         mode :after))))))))
    (cond
      ((eq mode :failed)
       (%uv-report-failed-chunks failed-chunks failure-status))
      ((eq mode :start)
       (uv-start-write handle-ptr))
      ((eq mode :after)
       (when on-write
         (safe-dispatch-callback on-write written))
       ;; Start the next chunk after ON-WRITE has run, so a callback that
       ;; queues more bytes or closes the connection sees the queue consistent.
       (uv-start-write handle-ptr)
       ;; A close that arrived mid-write was held back for this moment.
       (bt:with-lock-held (*uv-write-lock*)
         (let ((record (cht-gethash h-addr *uv-writes*)))
           (when (and record
                      (uv-write-handle record)
                      (cffi:pointer-eq (uv-write-handle record) handle-ptr)
                      (null (%uv-pending-chunks record))
                      (not (uv-write-in-use record))
                      (cht-gethash h-addr *uv-write-free-after*))
             (%uv-free-write-state-locked handle-ptr))))))))

(defun %uv-start-write-locked (handle)
  "Submit HANDLE's next queued chunk. Caller holds *UV-WRITE-LOCK*.
Returns (VALUES FAILED-CHUNKS STATUS) when the queue has to be failed."
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (let* ((h-addr (cffi:pointer-address handle))
         (record (cht-gethash h-addr *uv-writes*))
         (in-use (and record (uv-write-in-use record)))
         (entry (first (and record (%uv-pending-chunks record)))))
    (when (and record (not in-use) entry)
      (let* ((data (first entry))
             (offset (second entry))
             (data-len (- (length data) offset))
             (state (uv-write-state record))
             (req (and state (car state)))
             (scratch (and state (cadr state)))
             (uvbuf (and state (cddr state)))
             (to-write (min data-len +uv-write-buf-size+)))
        ;; The connection may have been closed between queueing and sending, in
        ;; which case tcp-close freed the write state. Sending through freed
        ;; scratch memory would be a use-after-free, so every queued call hears
        ;; about it instead.
        (unless state
          (return-from %uv-start-write-locked
            (values (%uv-take-pending-locked record) +uv-write-cancelled+)))
        ;; Advance this call's chunk BEFORE write — if write fails, the
        ;; callback fails the whole queue.
        (setf (second entry) (+ offset to-write))
        (%copy-ub8-to-foreign data scratch to-write offset)
        ;; Store handle pointer in req's data field (offset 0) for callback.
        (setf (cffi:mem-ref req :pointer 0) handle)
        (cl-plibuv:pnet-uv-buf-init uvbuf scratch to-write)
        (setf (uv-write-in-use record) t)
        (let ((r (cl-plibuv:uv-write req handle uvbuf 1
                                     (cffi:callback uv-write-cb))))
          (when (< r 0)
            (setf (uv-write-in-use record) nil)
            (return-from %uv-start-write-locked
              (values (%uv-take-pending-locked record) r)))))))
  (values nil nil))

(defun uv-start-write (handle)
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (multiple-value-bind (failed status)
      (bt:with-lock-held (*uv-write-lock*)
        (%uv-start-write-locked handle))
    (when failed
      (%uv-report-failed-chunks failed status))))

;;; ---- connection callback (for uv_listen) ----

(cffi:defcallback uv-connection-cb :void
    ((server :pointer) (status :int))
  (let ((cb (cht-gethash (cffi:pointer-address server) *uv-callbacks*)))
    (when cb (funcall cb status))))

;;; ---- connect callback ----

(cffi:defcallback uv-tcp-connect-cb :void
    ((req :pointer) (status :int))
  (let* ((addr (cffi:pointer-address req))
         (cb (cht-gethash addr *uv-callbacks*)))
    (cht-remhash addr *uv-callbacks*)
    (cffi:foreign-free req)
    (when cb (funcall cb status))))

;;; ---- timer / signal callbacks ----

(cffi:defcallback uv-timer-cb :void ((handle :pointer))
  (let ((cb (cht-gethash (cffi:pointer-address handle) *uv-callbacks*)))
    (when cb (funcall cb))))

(cffi:defcallback uv-signal-cb :void ((handle :pointer) (signum :int))
  (declare (ignore signum))
  (let ((cb (cht-gethash (cffi:pointer-address handle) *uv-callbacks*)))
    (when cb (funcall cb))))

;;; ---- setup read callback ----
;;; Stores user's read-cb directly in *uv-callbacks* keyed by handle address.
;;; EOF handling (read-stopped, uv-read-stop) is done in uv-read-cb.

(defun setup-read-cb (handle conn read-cb)
  (declare (ignore conn))
  (setf (cht-gethash (cffi:pointer-address handle) *uv-callbacks*) read-cb)
  ;; On the record too: UV-READ-CB reads it from there and only falls back to
  ;; the table, so a stream never pays that lookup at all.
  (setf (uv-read-callback (ensure-uv-read handle)) read-cb)
  (cl-plibuv:uv-read-start handle (cffi:callback uv-alloc-cb) (cffi:callback uv-read-cb)))

;;; ---- do accept ----

(defun peer-plist/libuv (handle)
  "The peer address of libuv HANDLE as (list :address ip :port port), or NIL
when libuv has none for it. Same shape and same NIL contract as the libev
twin, so callers cannot tell the backends apart."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :int))
    (setf (cffi:mem-ref len :int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (cl-plibuv:uv-tcp-getpeername handle addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (list :address ip :port port))))))

(defun wire-accepted/libuv (client read-cb on-accept)
  "Attach callbacks to an already-accepted CLIENT handle and report it.

Split out of DO-ACCEPT/LIBUV so the drain loop stays short enough to read:
uv-accept hands us a bare handle, and everything from keepalive to the
connection object is per-connection wiring, not accept policy."
  ;; Enable TCP keepalive on accepted connection
  (cffi:with-foreign-object (fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)
    (let ((result (cffi:foreign-funcall "uv_fileno" :pointer client :pointer fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
      (when (>= result 0)
        (let ((fd (cffi:mem-ref fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
          (cl-pnet-sockets:set-tcp-keepalive fd)
          (cl-pnet-sockets:set-tcp-nodelay fd)
          (cl-pnet-sockets:set-tcp-quickack fd)))))
  (let ((conn (%make-connection :backend :libuv :handle client
                                 :peer-address (peer-plist/libuv client))))
    (setf (cht-gethash (cffi:pointer-address client) *uv-connections*) conn)
    (when read-cb
      (let ((wrapped (lambda (data) (funcall read-cb conn data))))
        (setf (cht-gethash (cffi:pointer-address client) *uv-callbacks*) wrapped
              (uv-read-callback (ensure-uv-read client)) wrapped))
      (cl-plibuv:uv-read-start client (cffi:callback uv-alloc-cb) (cffi:callback uv-read-cb))
      )
    (uv-record-owner client)
    (note-uv-fd client)
    (uv-bump-epoch (cffi:pointer-address client))
    (when on-accept (funcall on-accept conn))
    conn))

(defun do-accept/libuv (server read-cb on-accept)
  "Accept every connection waiting on SERVER, not just the first.

libuv reports a listening handle readable while its backlog is nonempty, so
one accept per notification costs a loop iteration per connection under
bursts. libev drains with a c-accept loop; this is the same loop for
uv-accept, leaving on the first failure (UV_EAGAIN once the queue is empty).
Process safety against concurrent loop runs comes from elsewhere: a second
run while one is active is refused by EVENT-LOOP-RUN, because no accept
discipline survives two threads inside uv_run on one loop."
  (loop
    (let ((client (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-tcp-size))))

      (cl-plibuv:uv-tcp-init (ensure-uv-loop) client)
      (uv-record-owner client)
      (when (< (cl-plibuv:uv-accept server client) 0)
        ;; The handle is already initialised - it joined the loop's handle
        ;; queue at uv_tcp_init - so freeing it here leaves the loop walking
        ;; freed memory: the sig11 with no Lisp backtrace, surfacing whenever
        ;; malloc reuses the block for something the walk trips on. Close it
        ;; instead; the close callback frees it once delivered. This runs in
        ;; the connection callback, on the loop's thread, so closing here is
        ;; safe - and for a handle nothing registered, the callback's
        ;; bookkeeping is all no-ops around the free. Bump the epoch: this
        ;; close bypasses request-uv-close, and the generation must still
        ;; turn over, or a stale request captured before it matches after.
        (uv-bump-epoch (cffi:pointer-address client))
        (cl-plibuv:uv-close client (cffi:callback uv-close-cb))
        (return nil))
      (wire-accepted/libuv client read-cb on-accept))))

;;; ---- event loop ----

;; Stopping a loop that runs in another thread cannot be done with uv_stop
;; alone: uv_stop sets a flag but does not wake a loop blocked in the poller,
;; so a loop with nothing left to do sleeps in epoll forever and a join on its
;; thread never returns. The supported shape is an async handle - the one
;; libuv primitive that is safe to signal from any thread. Signalling it wakes
;; the poller, the callback runs on the loop thread, and the callback stops the
;; loop from inside, where stopping is always safe.
;;
;; The handle is created once, kept ref'd so it holds the loop for the whole
;; run, and never closed: it belongs to the process the way the default loop
;; does. A ref'd handle is an active one, so a loop with nothing else registered
;; waits rather than returning - the same contract the libev backend keeps, and
;; for the same reason: a wakeup whose lifecycle any thread could end is a wakeup
;; that cannot be relied on. Creating it twice (two threads racing the first
;; stop) only wastes one small allocation; both callbacks do the same idempotent
;; thing.

(defvar *uv-stop-async* nil
  "Async handle that wakes the default loop - and, when a stop was asked for,
stops it. NIL before first use. Ref'd for the life of the process once created,
so only ever started on the loop's thread: libuv's async start, like libev's,
is not something to call from wherever a wakeup happens to be needed.")

(defvar *uv-stop-requested* nil
  "Whether the wake now outstanding is a stop rather than a change of watchers.")

(define-uv-loop-state uv-stop-async *uv-stop-async* *uv-stop-async-table*
  "A loop's wakeup handle, bound to that loop; see *UV-STOP-ASYNC*.")
(define-uv-loop-state uv-stop-requested-p *uv-stop-requested* *uv-stop-requested-table*
  "Whether a loop's outstanding wake is a stop; see *UV-STOP-REQUESTED*.")

(defun forget-uv-stop-asyncs ()
  "Drop every loop's wakeup handle, for a core save."
  (setf *uv-stop-async* nil)
  (cht-clrhash *uv-stop-async-table*))

(cffi:defcallback uv-stop-async-cb :void ((handle :pointer))
  (declare (ignore handle))
  (when (uv-stop-requested-p)
    (setf (uv-stop-requested-p) nil)
    (cl-plibuv:uv-stop (ensure-uv-loop))))

(defun uv-loop-owner-alive-p (&optional (key (uv-current-key)))
  "Whether the thread that owns KEY's loop is still running.

Ownership outlives its thread when the entry dies before clearing it, and
a wait that only watches the pointer parks behind a corpse: 2.5 seconds
of nothing, measured, then a dud handle. Every bounded wait here also
watches this, and gives up the moment there is nobody left to answer."
  (let ((thread (and key (uv-loop-thread key))))
    (and thread (bt:thread-alive-p thread))))

(defun ensure-stop-async ()
  "The wakeup handle, creating it on first use.

Call only on the loop's own thread - in practice, only from event-loop-run at
entry. uv_async_init, like libev's start, is not safe from elsewhere: since r420
every handle start from any thread reaches it through wake-loop, so without this
rule two threads meet inside uv_async_init on the default loop - one entering
the run, one registering its first handles - which is undefined behaviour and
aborts the process far from the cause. Foreign paths below must send only if the
handle already exists; a change made before it exists is picked up when the loop
starts."
  (or (uv-stop-async)
      (let ((async (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-async-size))))
        (cl-plibuv:uv-async-init (ensure-uv-loop) async
                                 (cffi:callback uv-stop-async-cb))
        (cl-plibuv:uv-ref async)
        (setf (uv-stop-async) async))))

(defun issue-uv-connect (req client sockaddr req-int conn)
  "Call uv_tcp_connect; route a sync failure home.

On success the connection is live. On sync failure the stored callback runs
with the status, taking the same error branch an async refusal takes (mark
closed, uv_close, ON-ERROR) - so the request and sockaddr are freed here
while the client frees at delivery, and nothing frees twice."
  (let ((result (cl-plibuv:uv-tcp-connect req client sockaddr
                                          (cffi:callback uv-tcp-connect-cb))))
    (cffi:foreign-free sockaddr)
    (%started (and (>= result 0) client))
    (cond ((>= result 0)
           ;; After uv_tcp_connect, not after uv_tcp_init: a descriptor is the
           ;; loop's from the moment its socket exists, and before that there
           ;; is none to record. See udp-listen/libuv for the same rule.
           (note-uv-fd client)
           conn)
          (t (let ((cb (cht-gethash req-int *uv-callbacks*)))
               (cht-remhash req-int *uv-callbacks*)
               (cffi:foreign-free req)
               (when cb (funcall cb result))
               nil)))))

(cffi:defcallback uv-close-pump-cb :void ((handle :pointer))
  "Perform the queued foreign-thread requests where they are safe: here.

One fire can cover many requests - async sends coalesce - so drain every
queue each time: submission of queued sends first, then closes. Sends go
before closes so answer-then-close from another thread still delivers: the
flush submits what is queued, and the close after it finds an empty queue
with a write in flight, which completes and frees as usual. The reverse
order would drop every send that shares a fire with its close. Each close
was detached Lisp-side at request time; what remains is the read/recv stop
and uv_close, in that order, per handle. A handle found already closing is
not closed twice: its table entry is dropped instead, and its own close
callback still frees everything when delivered. Creations run first: their
handles feed every other queue.

Only this pump's loop is drained: the firing pump's own address names its
loop through *uv-handle-owner*, and every queue below is partitioned by
that loop. Draining another loop's entries from here is the cross-loop
submission the partitioning exists to prevent."
  (let ((target (cht-gethash (cffi:pointer-address handle) *uv-handle-owner*)))
    (when target
      (pump-run-creations target)
      (pump-flush-writes target)
      (pump-run-closes target))))

(defvar *uv-pump-creations* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Creation thunks waiting for the pump, keyed (target-loop . key).

Every libuv call that joins loop state - uv_tcp_init into the handle queue,
uv_tcp_connect into the poll set, and the same for listen, timers, UDP and
signals - must run on the loop's thread while it runs: from anywhere else
they race the loop's own walks. Off-loop work therefore queues a
zero-argument thunk here instead of calling anything; the target loop's pump
runs it on that loop. Each entry is (thunk on-error live): the thunk performs
the work; live is a (t) cell cleared by a waiter that gives up, so an
abandoned entry is dropped, never run - see *uv-pump-creations-lock*.
Callback-driven creations (connects) return at once and report later;
handle-returning creations wait on a result cell, bounded. Nothing is
allocated before the thunk runs, so cancelling is just a cht-remhash.")

(defvar *uv-pump-creations-lock* (bt:make-lock)
  "Serialises abandoning a creation against dispatching it.

A waiter that times out clears the entry's live flag and remhashes it; the
pump checks the flag before running the thunk. Without the mutex those are
two racy pairs - the pump can read 'live' an instant before the waiter
clears it, creating an orphan nobody owns. The critical sections are one
flag and one hash op each, never held across C calls, so this costs nothing
measurable and only ever triggers on the timeout path.")

(defun pump-run-creations (target)
  "Run TARGET loop's queued foreign-thread work - see *uv-pump-creations*."
  ;; Two phases, never mutating inside the iteration: cht-remhash during cht-maphash
  ;; is undefined behaviour, and on a synchronized table it corrupts the
  ;; traversal badly enough to crash the process far from the cause. Only
  ;; this loop's entries are visited: dispatching another loop's thunk here
  ;; would create its handle on this loop and mis-own it. The batch is a
  ;; local per fire, not shared scratch: two loops' pumps firing at once
  ;; shared one list and corrupted each other's walk.
  (let ((batch nil))
    (cht-maphash
     (lambda (key entry)
       (declare (ignore entry))
       (when (and (consp key) (eql (car key) target))
         (push key batch)))
     *uv-pump-creations*)
    (dolist (key batch)
      (bt:with-lock-held (*uv-pump-creations-lock*)
        (let ((entry (cht-gethash key *uv-pump-creations*)))
          (when entry
            (destructuring-bind (thunk on-error live) entry
              (declare (ignore on-error))
              (when (or (null live) (car live))
                (cht-remhash key *uv-pump-creations*)
                (handler-case (funcall (the function thunk))
                  (serious-condition (c)
                    (format *error-output*
                            "~&cl-pnet libuv pump: creation thunk signalled ~A; dropped.~%"
                            c)
                    (force-output *error-output*)))))))))))

(defun pump-create-sync (key make-thunk &optional (tries 2000))
  "Queue MAKE-THUNK for the pump and wait, bounded, for its result cell.

MAKE-THUNK takes the result cell and, run on the loop's thread, fills it with
\(list :done result-or-nil) - result first, flag last, because the waiter
spins on the flag and reads the result unwatched. Returns the result, or NIL
when the wait times
out - the entry is cht-remhash'd first, and the pump drops entries whose live
flag was cleared, so a late pump run finds nothing to create for a caller
that already gave up. Only for handle-returning creations, whose callers
cannot proceed without the handle; callback-driven creations return at once
and never wait. Bounded always: with a live loop the pump fires within an
iteration, so only a dead loop reaches the timeout, and there everything
fails anyway. The entry window - owned, pump not built yet - waits up front,
so queueing can never strand an entry with no wake to deliver it. And when
the owner is gone - entry failed, loop died mid-wait - there is nobody left
to dispatch, so this returns NIL at once instead of waiting out the bound:
a measured 2.75 seconds of nothing, then a dud handle, is what the wait
used to cost."
  ;; The entry belongs to the caller's loop: the thunk dispatching on
  ;; that loop creates the handle there, which is what makes the recorded
  ;; owner right. Per-thread creation never reaches here (it builds
  ;; directly); shared-mode callers land on the default loop as before.
  (let* ((target (cffi:pointer-address (ensure-uv-loop)))
         (ckey (cons target key)))
    (await-owner-pump target)
    ;; Provably dead: no pump will ever fire for this entry. Queue nothing,
    ;; wait for nothing.
    (unless (and (uv-owner-pump target)
               (uv-loop-owner-alive-p (uv-loop-key target)))
      (return-from pump-create-sync nil))
    (let ((cell (list :pending nil))
          (live (list t)))
      (setf (cht-gethash ckey *uv-pump-creations*)
            (list (lambda () (funcall make-thunk cell)) nil live))
      (let ((pump (uv-owner-pump target)))
        (when pump
          (cl-plibuv:uv-async-send pump)))
    ;; The owner dying mid-wait ends the wait: a live owner dispatches
    ;; within an iteration, so a wait that outlives its owner is already
    ;; over. Checked every tenth spin; the stall it saves is seconds.
    (loop for i from 1 to tries
          until (eq (car cell) :done)
          when (and (zerop (mod i 10)) (not (uv-loop-owner-alive-p)))
            do (return nil)
          do (sleep 0.001))
      (unless (eq (car cell) :done)
        (bt:with-lock-held (*uv-pump-creations-lock*)
          (setf (car live) nil)
          (cht-remhash ckey *uv-pump-creations*)))
      (when (eq (car cell) :done)
        (cadr cell)))))

(defun pump-queue-fire (thunk &optional (target (cffi:pointer-address (ensure-uv-loop))))
  "Queue THUNK for TARGET loop's pump and return at once - see *uv-pump-creations*.

For requests that report through callbacks or need no answer: connects,
arms, submits the pump already covers. The target loop's pump dispatches
the thunk on that loop's thread at the next fire; the entry window waits up
front and the pump wakes after queueing, so nothing strands. The key is
fresh per call, so entries never collide; staleness guards stay in the
thunk, which knows what a dead request looks like for its own kind -
closed flags, entry identity - and drops it instead of acting. A dead owner
drops here too: queueing onto a pump nobody will ever fire strands the
entry. TARGET defaults to the caller's own loop; read arms pass their
socket's owning loop explicitly.

T when queued, NIL when there is no pump to send on - no loop entered yet,
or no thread left to run it."
  (await-owner-pump target)
  (unless (and (uv-owner-pump target)
               (uv-loop-owner-alive-p (uv-loop-key target)))
    (return-from pump-queue-fire nil))
  ;; NIL in the live slot: no waiter stands behind a fire, so nothing can
  ;; ever abandon it and the pump dispatches it unconditionally. That slot
  ;; and the wrapper that re-checked it exist for pump-create-sync's timed
  ;; waiters, whose entries are the only ones an abandon path can reach; a
  ;; fire carried both anyway, at 48 bytes per datagram sent.
  (setf (cht-gethash (cons target (list :fire)) *uv-pump-creations*)
        (list thunk nil nil))
  (let ((pump (uv-owner-pump target)))
    (when pump
      (cl-plibuv:uv-async-send pump)))
  ;; Not the wake's value: uv-async-send is bound as :void, so it reads
  ;; NIL either way, and the queue is what delivers the work - the pump
  ;; reads it on its next fire regardless. "Queued" is the only answer
  ;; here that means anything, and udp-send needs it to tell a refused
  ;; send from an accepted one.
  t)

(defun pump-flush-writes (target)
  "Submit TARGET loop's queued foreign sends, on TARGET's thread - see
tcp-write/libuv. Skips anything already submitted, closing, or detached:
a close requested between the snapshot and a submit below (impossible on
this thread, yet cheap to exclude) must never submit. Skips handles this
loop no longer owns, too: the address may have been reused by another
loop's handle since the flush was queued, and submitting that handle here
is the cross-loop write this partitioning exists to prevent - the entry is
dropped with the flush mark.

Claiming the flush marks and reading the write records share the write
lock with foreign sends: a send that queues after this snapshot sets its
mark again, so clearing a mark can never swallow a concurrent wakeup and
strand its chunks."
  (let ((addrs nil))
    (bt:with-lock-held (*uv-write-lock*)
      (cht-maphash (lambda (key present)
                     (declare (ignore present))
                     (when (and (consp key) (eql (car key) target))
                       (push (cdr key) addrs)))
                   *uv-write-flush-needed*)
      (dolist (addr addrs)
        (cht-remhash (cons target addr) *uv-write-flush-needed*)))
    (dolist (addr addrs)
      (let ((failed nil)
            (status nil))
        (bt:with-lock-held (*uv-write-lock*)
          (let* ((record (cht-gethash addr *uv-writes*))
                 (handle (and record (uv-write-handle record))))
            (when (and record handle
                       (eql (cht-gethash addr *uv-handle-owner*) target)
                       (not (cht-gethash addr *uv-closed-handles*))
                       (not (uv-write-in-use record))
                       (not (uv-closing-p handle))
                       (consp (%uv-pending-chunks record)))
              (%uv-ensure-write-state-locked handle)
              (multiple-value-setq (failed status)
                (%uv-start-write-locked handle)))))
        (when failed
          (%uv-report-failed-chunks failed status))))))

(defun pump-run-closes (target)
  "Perform TARGET loop's queued foreign-thread closes - see request-uv-close."
  (let ((batch nil))
    ;; Two phases like pump-run-creations: cht-remhash during cht-maphash is undefined
    ;; behaviour, and this table is non-empty in exactly the foreign-close
    ;; tests. Snapshot first, claim after; the claim re-checks because a newer
    ;; epoch may have requeued the address since the snapshot - see below.
    ;; Only this loop's entries are visited, and only what it still owns is
    ;; closed: an address reused by another loop's handle since queueing
    ;; would otherwise close cross-loop.
    (cht-maphash (lambda (key entry)
               (when (and (consp key) (eql (car key) target))
                 (push (cons key entry) batch)))
             *uv-close-pending*)
    (dolist (item batch)
      (destructuring-bind (key . (h . kind)) item
        (let ((addr (cdr key)))
          (when (eq (cht-gethash key *uv-close-pending*) (cdr item))
            (cht-remhash key *uv-close-pending*))
          ;; Already closing without our record: not ours to close. Drop our
          ;; records only when they still name this handle - a newer epoch may
          ;; have reused the address since, and its records belong to it.
          (if (uv-closing-p h)
              (let ((owner (cht-gethash addr *uv-closing-handles*)))
                (when (and owner (cffi:pointer-eq owner h))
                  (cht-remhash addr *uv-closed-handles*)
                  (cht-remhash addr *uv-closing-handles*)))
              (when (eql (cht-gethash addr *uv-handle-owner*) target)
                (perform-uv-close h kind))))))))

(defun ensure-close-pump ()
  "Create this loop's close pump if missing.

Call only on the loop's own thread - in practice, only from event-loop-run
at entry - for the same reason as ensure-stop-async and
ensure-close-keepalive: uv_async_init from anywhere else is undefined
behaviour. Foreign closes send on the owner's pump, never create one; a
request made before it exists is impossible while that owner's run is up,
because the run entry creates it before marking itself running. The pump's
own address is recorded in *uv-handle-owner* so the callback knows which
loop's partitions to drain."
  (let* ((loop (ensure-uv-loop))
         (loop-addr (cffi:pointer-address loop)))
    (or (cht-gethash loop-addr *uv-close-pumps*)
        (let ((async (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-async-size))))
          (cl-plibuv:uv-async-init loop async
                                   (cffi:callback uv-close-pump-cb))
          (cl-plibuv:uv-unref async)
          (setf (cht-gethash loop-addr *uv-close-pumps*) async)
          (setf (cht-gethash (cffi:pointer-address async) *uv-handle-owner*)
                loop-addr)
          async))))

(defun wake-loop ()
  "Make the loop notice a change made from another thread.

Measured on this libuv: a 50ms timer armed from a thread that is not the loop's
did not fire while the loop had a 5s timer registered, and did not fire when set
to repeat every 50ms either, over three seconds. Whether it arrived at all
depended on what else happened to be keeping the loop awake, which is the worst
of both: the same program works under load and hangs when idle. uv_async_send is
the documented way to interrupt a blocked loop and it is what the stop path
already used; a wakeup after every handle start is what makes the loop notice a
registration from another thread. Notice, not safety: the wakeup gives the
loop visibility into the change, while concurrent handle init itself stays
outside what libuv supports - only uv_async_send is thread-safe, and init on
the wrong thread is undefined behaviour no wakeup can paper over.

Ref'd for the life of the process, so a loop with nothing else registered waits
rather than returning - the same contract the libev backend keeps, and for the
same reason. A wakeup whose lifecycle any thread could end is a wakeup that
cannot be relied on; uv_async_send from anywhere is what the primitive is for,
and starting or unreffing it from wherever is what is no longer done. So this
sends only if the handle already exists: creating it here, from whatever thread
happened to register first, is the race that aborted the process. A registration
made before the handle exists is picked up when the loop starts.

In per-thread mode this wakes the caller's own running loop, or every running
loop when the caller runs none."
  (dolist (key (if (or (not *per-thread-loops-p*) (uv-loop-running-p))
                   (list (uv-current-key))
                   (uv-owned-loop-keys)))
    (let ((async (uv-stop-async key)))
      (when (and async (uv-loop-running-p key))
        (cl-plibuv:uv-async-send async)))))

(defun %started (started)
  "The value of a handle-start call, after waking a running loop."
  (when started (wake-loop))
  started)

(defun event-loop-run/libuv ()
  ;; Created - and thereby started, async handles are active from init - here,
  ;; on this thread, every run: the one libuv call in the whole wakeup
  ;; mechanism that is not safe from elsewhere. Never unref'd and never closed:
  ;; a wakeup whose lifecycle any thread could end is a wakeup that cannot be
  ;; relied on, and a ref'd handle is what keeps the loop waiting rather than
  ;; returning when nothing else is registered. The close keepalive is created
  ;; here for the same reason; its ref accounting still lives in
  ;; hold-close-keepalive, which never creates.
  ;;
  ;; A second run while one is active is refused outright: two threads inside
  ;; uv_run on the one default loop interleave their accept polls, and the
  ;; loser finds accepted_fd already taken - the uv__server_io assertion,
  ;; SIGABRT, no condition. A loud error at the misuse site replaces a dead
  ;; process with no stack.
  ;; Checked BEFORE the mutex, so a second caller signals instead of waiting:
  ;; holding the mutex across the run is what orders one loop's exit against
  ;; the next one's entry, and reading the flags first is what keeps that
  ;; ordering from turning a loud refusal into a silent block. A caller that
  ;; races the entry itself still gets the mutex's own check, below.
  ;; Checked before the mutex, so a second caller signals instead of waiting:
  ;; holding the mutex across the run is what orders one loop's exit against the
  ;; next one's entry, and reading the flags first is what keeps that ordering
  ;; from turning a loud refusal into a silent block.
  ;;
  ;; Read as flags only, never as the thread object: a thread that has been
  ;; joined and torn down is a struct the GC may have reclaimed, and
  ;; interpolating one into an error is a read of freed memory. The owner is
  ;; described in words, so the only thing ever read of the pointer is whether
  ;; it is nil.
  ;;
  ;; The refusal itself. Two threads inside one loop interleave their accept
  ;; polls and the loser finds accepted_fd already taken - the uv__server_io
  ;; assertion, SIGABRT, no condition. A loud error at the misuse site
  ;; replaces a dead process with no stack. Only for the singular default
  ;; loop: a per-thread build gives every thread its own, and there is
  ;; nothing to refuse.
  ;; Per-thread loop: create a new loop for this thread if needed.
  (when *per-thread-loops-p*
    (unless (uv-loop-created-p-for-thread)
      (setf (uv-loop-for-thread) (cl-plibuv:uv-loop-new)
            (uv-loop-created-p-for-thread) t)))
  ;; Claim the loop as owned before touching any libuv state. Foreign threads
  ;; use the owner pointer to decide whether they may init handles directly or
  ;; must queue them for this loop's pump; with the pointer still NIL during
  ;; entry, both threads ran uv_*_init on the default loop at once. The flag
  ;; that exposes the loop to wait-for-loop-running is set only once uv_run is
  ;; about to start, but the owner claim must cover the whole entry window.
  ;;
  ;; The claim and the stop/exit bookkeeping share a lock. Without it, a stop
  ;; from another thread that races the loop leaving uv_run can re-arm
  ;; *uv-stop-requested* after the loop has cleared it: the next run then
  ;; consumes that stale flag and returns before dispatching anything.
  (let ((was (uv-loop-running-p))
        (was-thread (uv-loop-thread))
        (stop-now nil))
    (bt:with-lock-held (*uv-loop-entry-mutex*)
      (when (and (not *per-thread-loops-p*)
                 (or (uv-loop-running-p) (uv-loop-thread) (uv-loop-starting-p)))
        (error "CL-PNET:EVENT-LOOP-RUN entered while the event loop is already running on another thread. The loop is singular per process: serve every listener from the single run instead of starting another."))
      (setf (uv-loop-thread) (bt:current-thread)
            (uv-loop-starting-p) t))
    (unwind-protect
         (progn
           (ensure-stop-async)
           (ensure-close-keepalive)
           (ensure-close-pump)
           ;; The flag is set once the entry handles exist, so a stop landing
           ;; during the ensure calls has already armed *uv-stop-requested*
           ;; and is honored by the check below. The check and the transition
           ;; to running are atomic with respect to stop's arming.
           (bt:with-lock-held (*uv-loop-entry-mutex*)
             (if (uv-stop-requested-p)
                 (setf (uv-stop-requested-p) nil
                       stop-now t)
                 (setf (uv-loop-running-p) t)))
           (unless stop-now
             (%run-loop-start-hooks)
             (unwind-protect (cl-plibuv:uv-run (ensure-uv-loop) 0)
               (bt:with-lock-held (*uv-loop-entry-mutex*)
                 (setf (uv-loop-running-p) was
                       (uv-stop-requested-p) nil)))))
      ;; Clear every claim on the way out, including when a handle init
      ;; signals or an early stop consumes the request: otherwise the next run
      ;; finds the loop owned by a thread that no longer exists. Clearing the
      ;; stop flag under the lock prevents a concurrent stop from re-arming it
      ;; after this loop has gone.
      (bt:with-lock-held (*uv-loop-entry-mutex*)
        (setf (uv-loop-running-p) was
              (uv-loop-thread) was-thread
              (uv-stop-requested-p) nil
              (uv-loop-starting-p) nil)))))

(defun event-loop-run-once/libuv ()
  "Run the event loop once (non-blocking)."
  (cl-plibuv:uv-run (ensure-uv-loop) 2))  ; UV_RUN_NOWAIT = 2

(defun %uv-stop-loop (key)
  "Ask KEY's loop to stop."
  ;; Three cases, mirroring the libev backend. A stop that cannot reach any loop
  ;; must not change what the next run does - a caller that stops in a cleanup
  ;; path before starting gets a loop that binds and dispatches, which
  ;; stop-before-any-loop-is-harmless checks. But a stop that arrives while a
  ;; loop thread exists and has not entered yet must arm the run's own entry
  ;; check, or the thread starts late, blocks on the permanent wakeup, and the
  ;; join that follows hangs forever.
  (cond
    ;; Running: wake first, then flag, then stop. Only the async send reaches a
    ;; loop blocked in the poller; uv_stop alone is what hung joins used to be
    ;; made of. Note uv_stop sets a flag uv_run tests before doing any work, so
    ;; it must not run when no loop is - it would arm the next run to return at
    ;; once, and a server that binds and never dispatches reads like a watcher
    ;; bug and is not one.
    ((uv-loop-running-p key)
     ;; Only the loop's own thread may call UV-STOP: uv_stop sets a persistent
     ;; flag in the C loop, and a foreign call that lands just after uv_run has
     ;; returned leaves that flag armed for the NEXT run, which then returns
     ;; without dispatching anything. A foreign caller asks through the async
     ;; wakeup; uv-stop-async-cb calls uv_stop on the loop's thread.
     (let ((on-loop (eq (uv-loop-thread key) (bt:current-thread)))
           (armed (bt:with-lock-held (*uv-loop-entry-mutex*)
                    (when (uv-loop-running-p key)
                      (setf (uv-stop-requested-p key) t)
                      t))))
       (when armed
         (if on-loop
             (cl-plibuv:uv-stop (ensure-uv-loop))
             (progn
               ;; Send only if created: the run entry creates it before setting
               ;; the flag this branch tests, in that order on its own thread,
               ;; so a running loop implies it exists. Creating it here instead
               ;; would init from a foreign thread potentially concurrent with
               ;; the entry doing the same.
               (when (uv-stop-async key)
                 (cl-plibuv:uv-async-send (uv-stop-async key)))
               ;; Send until the loop exits: one send is a hint, not a
               ;; delivery. Re-arm the request under the lock the loop uses to
               ;; clear its state, so a stop can never be armed behind an
               ;; already-exited loop.
               (loop repeat 200
                     while (bt:with-lock-held (*uv-loop-entry-mutex*)
                             (when (and (uv-loop-running-p key) (uv-stop-async key))
                               (setf (uv-stop-requested-p key) t)
                               t))
                     do (cl-plibuv:uv-async-send (uv-stop-async key))
                        (sleep 0.01)))))))
    ;; Starting: arm the entry check, and attempt the send the same way. The
    ;; entry checks the flag under the same lock, so a stop landing in between
    ;; is still delivered; one landing before is seen by the check.
    ((uv-loop-thread key)
     (bt:with-lock-held (*uv-loop-entry-mutex*)
       (when (uv-loop-thread key)
         (setf (uv-stop-requested-p key) t)))
     (when (uv-stop-async key)
       (cl-plibuv:uv-async-send (uv-stop-async key))))))

(defun event-loop-stop/libuv ()
  "Stop this thread's loop. In per-thread mode a caller that runs none asks every
running loop to stop, as on libev: it is the application shutting down."
  (if (or (not *per-thread-loops-p*) (uv-loop-thread))
      (%uv-stop-loop (uv-current-key))
      (mapc #'%uv-stop-loop (uv-owned-loop-keys)))
  nil)

;;; ---- TCP listen ----

(defun %uv-adopt-reuseport-socket (handle address sock-type proto open-fn)
  "Create a SOCK-TYPE socket for ADDRESS with port sharing set, and hand it
to HANDLE unbound through OPEN-FN. Returns the descriptor on success, or
(NIL code) with CODE already negative for ON-ERROR.

libuv makes the descriptor inside uv_udp_bind/uv_tcp_bind, and the kernel
forms the sharing group at bind - so through the normal path the option
can never arrive in time, and this libuv (1.44.2) has no reuseport bind
flag either. The socket is therefore made here, the option set on it
(SO_REUSEPORT, or SO_REUSEADDR on Windows - see SET-REUSEPORT), and the
descriptor adopted with uv_*_open, which leaves it unbound for the bind
that follows. SO_REUSEADDR comes along too, so a group member is the same
socket on every backend; only a refused sharing option aborts - on a
kernel without one, a bind that quietly skipped the group would come back
later as somebody else's EADDRINUSE."
  (let ((fd (cl-pnet-sockets:c-socket
             (if (cl-pnet-sockets:ipv6-address-p address)
                 cl-pnet-sockets:+af-inet6+
                 cl-pnet-sockets:+af-inet+)
             sock-type proto)))
    (when (< fd 0)
      (return-from %uv-adopt-reuseport-socket
        (values nil (- (cl-pnet-sockets:c-errno)))))
    (cl-pnet-sockets:set-socket-option fd cl-pnet-sockets:+sol-socket+
                                       cl-pnet-sockets:+so-reuseaddr+ 1)
    (unless (cl-pnet-sockets:set-reuseport fd)
      (let ((err (cl-pnet-sockets:c-errno)))
        (cl-pnet-sockets:c-close fd)
        (return-from %uv-adopt-reuseport-socket (values nil (- err)))))
    ;; libuv marks its own descriptors non-blocking; an adopted one has to
    ;; arrive that way too, or the loop would block on the first read.
    (cl-pnet-sockets:set-nonblocking fd)
    (let ((rc (funcall open-fn handle fd)))
      (when (< rc 0)
        ;; A failed uv_*_open leaves the descriptor with us: the handle
        ;; only takes it on success.
        (cl-pnet-sockets:c-close fd)
        (return-from %uv-adopt-reuseport-socket (values nil rc))))
    fd))

(defun perform-listen-creation (address port backlog read-cb on-accept on-error
                                reuseport v6only family)
  "Allocate, bind and listen a server socket. Returns the handle, or NIL.

Runs on the loop's thread or with no loop running - uv_tcp_init joins the
loop's handle queue, bind and listen join its poll set, so never off-loop
while it runs. Failure frees what was allocated and reports through ON-ERROR,
like every refused creation before it; nothing is left half-registered.
REUSEPORT is reached before bind - the only moment the kernel forms the
group - by adopting an already-optioned socket; see
%UV-ADOPT-REUSEPORT-SOCKET. From a successful adoption the descriptor is
closed exactly once on any failure here, asked about first with F_GETFD
where libuv's own bind may have claimed it already. A non-literal ADDRESS is
resolved first, restricted to FAMILY; V6ONLY becomes libuv's
UV_TCP_IPV6ONLY bind flag, which sets IPV6_V6ONLY before bind for us."
  (multiple-value-bind (bind-address bind-family)
      (cl-pnet-sockets:resolve-bind-address address :family family)
    (unless bind-address
      (when on-error (funcall on-error -22))
      (return-from perform-listen-creation nil))
    (let ((server (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-tcp-size)))
          (adopted-fd nil))
      (cl-plibuv:uv-tcp-init (ensure-uv-loop) server)
      (when reuseport
        (multiple-value-bind (fd err)
            (%uv-adopt-reuseport-socket server bind-address
                                        cl-pnet-sockets:+sock-stream+
                                        0 #'cl-plibuv:uv-tcp-open)
          (unless fd
            (cffi:foreign-free server)
            (when on-error (funcall on-error err))
            (return-from perform-listen-creation nil))
          (setf adopted-fd fd)))
      ;; Enable TCP keepalive on listening socket
      (cffi:with-foreign-object (fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)
        (let ((result (cffi:foreign-funcall "uv_fileno" :pointer server :pointer fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
          (when (>= result 0)
            (let ((fd (cffi:mem-ref fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
              (cl-pnet-sockets:set-tcp-keepalive fd)))))
      (let ((addr (if (eq bind-family :inet6)
                      (cl-pnet-sockets:make-sockaddr-in6 bind-address port)
                      (cl-pnet-sockets:make-sockaddr-in bind-address port))))
        (unless addr
          (when adopted-fd (cl-pnet-sockets:close-open-fd adopted-fd))
          (cffi:foreign-free server)
          (when on-error (funcall on-error -22))
          (return-from perform-listen-creation nil))
        (let ((rc (cl-plibuv:uv-tcp-bind
                   server addr (if (and v6only (eq bind-family :inet6)) 1 0))))
          (cffi:foreign-free addr)
          (when (< rc 0)
            (when adopted-fd (cl-pnet-sockets:close-open-fd adopted-fd))
            (cffi:foreign-free server)
            (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
            (return-from perform-listen-creation nil))))
      (setf (cht-gethash (cffi:pointer-address server) *uv-callbacks*)
            (lambda (status)
              (when (>= status 0)
                (do-accept/libuv server read-cb on-accept))))
      (let ((rc (cl-plibuv:uv-listen server backlog (cffi:callback uv-connection-cb))))
        (when (< rc 0)
          (when adopted-fd (cl-pnet-sockets:close-open-fd adopted-fd))
          (cffi:foreign-free server)
          (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
          (return-from perform-listen-creation nil)))
      (note-uv-fd server)
      (uv-bump-epoch (cffi:pointer-address server))
      (uv-record-owner server)
      (%started server))))

(defun tcp-listen/libuv (address port &key (backlog 128) read-cb on-accept
                                        on-error reuseport v6only family)
  (if (uv-loop-creation-foreign-p)
      ;; Foreign thread: the pump creates, this thread waits - bounded - for
      ;; the handle. NIL covers every failure the direct path reports: bind
      ;; refused, listen refused, or a dead loop, all without a handle.
      (pump-create-sync (list :listen)
                        (lambda (cell)
                          ;; Data before flag: the waiter spins on the car and
                          ;; reads the cadr, so the result must be stored
                          ;; first - the reverse order hands it NIL.
                          (setf (cadr cell)
                                (perform-listen-creation
                                 address port backlog read-cb on-accept on-error
                                 reuseport v6only family)
                                (car cell) :done)))
      (perform-listen-creation
       address port backlog read-cb on-accept on-error reuseport v6only family)))

;;; ---- TCP accept (not used) ----

(defun tcp-accept/libuv (listener)
  (declare (ignore listener))
  (error "tcp-accept not used in libuv backend"))

;;; ---- TCP read ----

(defun await-connection-handle (connection &optional (tries 2000))
  "CONNECTION's handle, waiting bounded for a queued creation to deliver it.

A foreign connect request returns its object before the pump creates the
handle; anything using the object in the microseconds between request and
dispatch finds NIL. Spinning briefly is what keeps that window from becoming
a failure: dropping a read registration loses data with no report, refusing
a send fails a count without testing anything, and closing needs no handle
at all. NIL after the wait means no handle is coming - refused, abandoned,
or the loop dead - and the caller handles that like any missing handle."
  (let ((handle (connection-handle connection)))
    (unless handle
      (loop repeat tries
            while (null (setf handle (connection-handle connection)))
            do (sleep 0.001)))
    handle))

(defun queue-read-start (connection handle read-cb owner)
  "Arm reading on HANDLE on its owning loop's thread - see tcp-read/libuv.

The table entry is already in place (set wherever this is called from);
delivery only happens after the arm, on the loop. Three guards, all read
at dispatch: the entry check drops a close that beat the arm, the
connection check drops an address reused since, and the epoch catches
whatever slipped between them. The entry check alone is not enough - SBCL
may return the SAME object for two closures with no environment, so a
recycled address armed with an identical-looking callback passes it and
the stale arm acts on freed memory. The connection's handle slot is
written once, at creation, and the closed flag never clears, so that pair
is exact where the entry is approximate."
  (let ((addr (cffi:pointer-address handle))
        (epoch (cht-gethash (cffi:pointer-address handle) *uv-handle-epochs* 0)))
    (pump-queue-fire (lambda ()
                       (when (and (eq (cht-gethash addr *uv-callbacks*) read-cb)
                                  (not (connection-closed connection))
                                  (eq (connection-handle connection) handle)
                                  (= (cht-gethash addr *uv-handle-epochs* 0)
                                     epoch))
                         ;; UV-READ-CB prefers the per-handle record and only
                         ;; falls back to the table. A foreign re-arm that
                         ;; updated just the table therefore kept delivering
                         ;; to the previous callback until the next on-loop
                         ;; arm; update the record on its owning loop here.
                         (setf (uv-read-callback (ensure-uv-read handle)) read-cb)
                         (cl-plibuv:uv-read-start
                          handle (cffi:callback uv-alloc-cb)
                          (cffi:callback uv-read-cb)))
                       owner))))

(defun tcp-read/libuv (connection callback)
  (let ((handle (await-connection-handle connection)))
    (when handle
      ;; The entry is registered at once, on any thread; the C arm waits for
      ;; the owning loop when it must. setup-read-cb stays whole for owning
      ;; loop-thread callers - connect completions, accepted sockets - who
      ;; need no queue.
      (let ((addr (cffi:pointer-address handle)))
        (if (uv-handle-foreign-p addr)
            (let ((owner (cht-gethash addr *uv-handle-owner*)))
              (unless owner
                (error "CL-PNET: foreign read-arm of unowned handle ~A" addr))
              (setf (cht-gethash addr *uv-callbacks*) callback)
              (queue-read-start connection handle callback owner)
              callback)
            (setup-read-cb handle connection callback))))))

;;; ---- TCP write ----
;;; Try uv_try_write first (synchronous, no callback). If it can't send
;;; everything, queue remainder and use uv_write (async with callback).

(defun tcp-write-foreign (handle h-addr data on-error on-write connection)
  "Queue a send from off the owning loop's thread for that loop's pump.

uv_try_write and uv_write from here race the loop's dispatch - the
uv__write_callbacks assertion - so no C submission call happens here. State
is ensured at submit time, on the owning loop; the registry lets that loop's
pump find this handle. Completion and close report through the queued
callbacks exactly as for loop-thread sends."
  (let ((owner (cht-gethash h-addr *uv-handle-owner*)))
    (unless owner
      (error "CL-PNET: foreign write to unowned handle ~A" h-addr))
    (multiple-value-bind (qvec qoff)
        (%own-write-tail data 0 (length data))
      (let ((cancelled nil))
        (bt:with-lock-held (*uv-write-lock*)
          (if (connection-closed connection)
              (setf cancelled t)
              (let ((record (%ensure-uv-write-locked handle)))
                (%uv-append-write-chunk-locked record qvec qoff on-error on-write)
                (setf (cht-gethash (cons owner h-addr) *uv-write-flush-needed*) t))))
        (if cancelled
            (progn
              (when on-error (funcall on-error +uv-write-cancelled+))
              nil)
            (let ((pump (uv-owner-pump owner)))
              (when pump
                (cl-plibuv:uv-async-send pump))
              t))))))

(defun %uv-buf-on (uvbuf vec len)
  "Point UVBUF at VEC's own LEN octets. The caller pins VEC across the
uv_try_write call, and that call copies into the socket before it returns, so
nothing here has to outlive it - which is what the 256 KiB scratch and its
copy were for on this path.

The underlying simple vector is what gets addressed, not the wrapper: an
adjustable array keeps its octets in a separate vector, and taking the
wrapper would point at the header instead of the bytes."
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index vec 0)
    (declare (type (simple-array (unsigned-byte 8) (*)) data)
             (type fixnum index)
             (optimize (speed 3) (safety 1)))
    (cl-plibuv:pnet-uv-buf-init uvbuf
                                (cffi:make-pointer
                                 (+ (sb-sys:sap-int (sb-sys:vector-sap data))
                                    index))
                                len))
  #-sbcl
  (error "cl-pnet: %UV-BUF-ON needs SBCL's vector pinning"))

(defun tcp-write/libuv (connection data on-error on-write)
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (when (connection-closed connection)
    ;; A send after close-request would submit through write state the close
    ;; may already have freed - and with foreign closes queued for the pump,
    ;; the C close can still be pending while Lisp already calls this closed.
    ;; Report through on-error like any failed submission, never through.
    (when on-error (funcall on-error +uv-write-cancelled+))
    (return-from tcp-write/libuv nil))
  (let ((handle (await-connection-handle connection)))
    ;; Still none after the wait: refused, abandoned, or the loop dead.
    ;; Refuse like every other failed send.
    (unless handle
      (when on-error (funcall on-error +uv-write-cancelled+))
      (return-from tcp-write/libuv nil))
    (let ((h-addr (cffi:pointer-address handle))
          (len (length data)))
    ;; Nothing to send: report it as written and be done. Queueing it would
    ;; leave a pending entry that uv-start-write skips (it has no bytes to
    ;; submit), so no callback would ever fire for it - and the next send would
    ;; inherit its callbacks.
    (when (zerop len)
      (when on-write (funcall on-write 0))
      (return-from tcp-write/libuv t))
    ;; Off the owning loop's thread only queueing runs here; C submission
    ;; waits for that loop's pump. The synchronous fast path below runs only
    ;; on the owning loop's thread (or with no loop running), where no poll
    ;; can race it.
    (when (uv-handle-foreign-p h-addr)
      (return-from tcp-write/libuv
        (tcp-write-foreign handle h-addr data on-error on-write connection)))
    ;; The queue and the record's state are shared with foreign sends and
    ;; foreign closes, so every check and update below happens under the write
    ;; lock. User callbacks are reported after it is released.
    (let ((cancelled nil)
          (complete nil)
          (written 0)
          (failed nil)
          (failure-status nil))
      (bt:with-lock-held (*uv-write-lock*)
        (if (connection-closed connection)
            (setf cancelled t)
            (let* ((record (%uv-ensure-write-state-locked handle))
                   (state (uv-write-state record))
                   (in-use (uv-write-in-use record))
                   (has-pending (consp (%uv-pending-chunks record))))
              ;; Fast path: no pending data and no in-flight write — try
              ;; synchronous send.
              (if (and (not in-use) (not has-pending))
                  (let* ((uvbuf (cddr state))
                         ;; No copy, and no 256 KiB ceiling: UV_TRY_WRITE
                         ;; copies into the socket before it returns, so the
                         ;; caller's own bytes can back the uv_buf_t directly
                         ;; while the caller is pinned for the call. The scratch
                         ;; below stays for UV_WRITE, which outlives us and so
                         ;; cannot point at a vector that may move.
                         (n
                          #+sbcl
                          (sb-sys:with-pinned-objects (data)
                            (%uv-buf-on uvbuf data len)
                            (cl-plibuv:uv-try-write handle uvbuf 1))
                          #-sbcl
                          (let ((scratch (cadr state))
                                (to-write (min len +uv-write-buf-size+)))
                            (%copy-ub8-to-foreign data scratch to-write)
                            (cl-plibuv:pnet-uv-buf-init uvbuf scratch to-write)
                            (cl-plibuv:uv-try-write handle uvbuf 1))))
                    (cond
                      ((>= n len)
                       ;; Fully sent synchronously — no callback needed.
                       (setf complete t written len))
                      ((>= n 0)
                       ;; Partial send — queue the remainder for async write,
                       ;; keeping this call's own callbacks with it. The
                       ;; remainder is copied when DATA is not a simple vector,
                       ;; so a read array cannot be overwritten by the next
                       ;; read while the write is pending.
                       (multiple-value-bind (qvec qoff)
                           (%own-write-tail data n len)
                         (%uv-append-write-chunk-locked record qvec qoff
                                                        on-error on-write))
                       (multiple-value-setq (failed failure-status)
                         (%uv-start-write-locked handle)))
                      (t
                       ;; Negative = EAGAIN or error — queue this call behind
                       ;; whatever is already queued, keeping its own callbacks.
                       (multiple-value-bind (qvec qoff)
                           (%own-write-tail data 0 len)
                         (%uv-append-write-chunk-locked record qvec qoff
                                                        on-error on-write))
                       (multiple-value-setq (failed failure-status)
                         (%uv-start-write-locked handle)))))
                  ;; Slow path: queue this call behind whatever is already
                  ;; queued, keeping its own callbacks. Merging the bytes used
                  ;; to keep only the oldest call's callbacks, so the second
                  ;; and later ON-WRITEs never fired.
                  (progn
                    (multiple-value-bind (qvec qoff)
                        (%own-write-tail data 0 len)
                      (%uv-append-write-chunk-locked record qvec qoff
                                                     on-error on-write))
                    (multiple-value-setq (failed failure-status)
                      (%uv-start-write-locked handle)))))))
      (cond
        (cancelled
         (when on-error (funcall on-error +uv-write-cancelled+))
         nil)
        (failed
         (%uv-report-failed-chunks failed failure-status)
         t)
        (complete
         (when on-write (funcall on-write written))
         t)
        (t t))))))

;;; ---- TCP close ----

(defun %deliver-closes-if-idle ()
  "Deliver the closes that are queued, when no thread is running the loop.

A uv_close requested with no loop running is never delivered on its own: the
handle stays queued, and libuv still owns it. If this image ever starts the
loop again, that close is delivered then - freeing a handle whose address may
already belong to something else. Draining here is what makes close safe in
either order, so a caller does not have to track whether the loop is up.

Only when no loop is running, and only for this thread to run it: uv_run is not
re-entrant, so a close from inside a callback must leave its delivery to the
running loop."
  (when (uv-loop-free-p)
    (drain-close-callbacks/libuv)))

(defun connection-fileno/libuv (connection)
  "The descriptor behind CONNECTION, or NIL when there is none.

libuv owns the descriptor and hands out handle pointers, so this asks libuv with
uv_fileno rather than reading a field - which is why the accessor did not exist
before. uv_fileno fails on a handle with no socket bound yet, and on one already
closing, and both answer NIL here rather than a number that means nothing."
  (when (and connection (not (connection-closed connection)))
    (let ((handle (connection-handle connection)))
      ;; A queued-not-yet-created connection has no socket at all; answer NIL
      ;; rather than asking libuv about a null pointer.
      (when handle
        #+(or win32 windows) (when (not (zerop (cffi:foreign-funcall "uv_is_closing" :pointer handle :int)))
                  (return-from connection-fileno/libuv nil))
        (cffi:with-foreign-object (fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)
          (let ((result (cffi:foreign-funcall "uv_fileno" :pointer handle
                                             :pointer fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
            (when (>= result 0)
              (cffi:mem-ref fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int))))))))

(defun tcp-close/libuv (connection)
  (when (connection-closed connection)
    (return-from tcp-close/libuv nil))
  (setf (connection-closed connection) t)
  (let ((handle (await-connection-handle connection 1)))
    ;; Creation still queued (foreign request, pump has not created it): there
    ;; is nothing to close yet. No wait here, unlike read and write: closing
    ;; is marking, and the queued thunk checks the closed flag when dispatched
    ;; and reports cancellation instead of creating - so the entry cleans
    ;; itself up on dispatch. One try only: a handle that exists is returned
    ;; at once, and a queued one is still NIL a millisecond later.
    (unless handle
      (return-from tcp-close/libuv t))
    (let ((addr (cffi:pointer-address handle)))
    ;; No uv_read_stop here: the stop is half of the C close, and both run
    ;; wherever request-uv-close runs them - on the loop's thread, or right
    ;; here when no other thread runs it. Stopping reads from a foreign
    ;; thread races the loop's poll the same way closing from one does.
    ;; Freeing the write state now would free the uv_write_t and the scratch
    ;; buffer libuv still has queued requests pointing into. libuv walks that
    ;; queue when the handle is destroyed and calls each request's callback with
    ;; UV_ECANCELED, so the callback would run against freed memory - and the
    ;; handle address it reads from the request is very likely to have been
    ;; reused by then, so the callback would clear and report on some other
    ;; connection. Hold the free until the last write completes, and report the
    ;; cancellation to the calls that will never be submitted rather than
    ;; leaving their callbacks waiting for a write that will never come.
    (let ((failed nil))
      (bt:with-lock-held (*uv-write-lock*)
        (let ((record (cht-gethash addr *uv-writes*)))
          (when record
            (setf failed (%uv-take-pending-locked record))
            (if (uv-write-in-use record)
                (setf (cht-gethash addr *uv-write-free-after*) t)
                (%uv-free-write-state-locked handle)))))
      (when failed
        (%uv-report-failed-chunks failed +uv-write-cancelled+)))
    (request-uv-close handle addr :tcp)
    (%deliver-closes-if-idle)
    t)))

;;; ---- TCP listen close ----

(defun tcp-listen-close/libuv (listener)
  (let* ((handle (listener-handle listener))
         (addr (cffi:pointer-address handle)))
    (request-uv-close handle addr)
    (%deliver-closes-if-idle)
    nil))

;;; ---- TCP connect ----

(defun make-connect-callback (conn read-cb on-connect on-error)
  "The completion callback for CONN's connect request - see issue-uv-connect.

Reads the handle back from CONN rather than capturing the allocated pointer:
by delivery time a close may have replaced it, and closing through a stale
pointer would hand libuv a freed handle. On refusal the handle closes here,
owning its delivery like any other close; on success reads start and
ON-CONNECT fires."
  (lambda (status)
    (cond ((< status 0)
           (unless (connection-closed conn)
             (setf (connection-closed conn) t)
             (let ((client-now (connection-handle conn)))
               (when client-now
                 (let ((handle-addr (cffi:pointer-address client-now)))
                   (unless (cht-gethash handle-addr *uv-closed-handles*)
                     (setf (cht-gethash handle-addr *uv-closed-handles*) t)
                     ;; Own delivery like any other close: without the
                     ;; ownership entry uv-close-cb would skip this handle's
                     ;; state, leaking what the app queued before the refusal.
                     (setf (cht-gethash handle-addr *uv-closing-handles*)
                           client-now)
                     (cl-plibuv:uv-close client-now (cffi:callback uv-close-cb)))))))
           (when on-error (funcall on-error status)))
          (t
           (let ((client-now (connection-handle conn)))
             (when (and client-now read-cb)
               (setup-read-cb client-now conn read-cb))
             (when on-connect (funcall on-connect conn)))))))

(defun perform-connect-creation (conn address port read-cb on-connect on-error)
  "Allocate, initialise, register and issue a client connection for CONN.

Runs on the loop's thread or with no loop running - uv_tcp_init inserts into
the loop's handle queue, uv_tcp_connect into its poll set, so never off-loop
while it runs. Sets the connection's handle. Returns CONN, or NIL on sync
failure (like every refused connect before it)."
  (let ((addr (if (cl-pnet-sockets:ipv6-address-p address)
                  (cl-pnet-sockets:make-sockaddr-in6 address port)
                  (cl-pnet-sockets:make-sockaddr-in address port))))
    (unless addr
      (setf (connection-closed conn) t)
      (when on-error (funcall on-error -22))
      (return-from perform-connect-creation conn))
    (let* ((client (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-tcp-size)))
           (req (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-connect-size)))
           (req-int (cffi:pointer-address req)))
      (cl-plibuv:uv-tcp-init (ensure-uv-loop) client)
      ;; Enable TCP keepalive on client connection. Pre-connect there is no
      ;; socket yet, so uv_fileno fails and this stays a no-op - same as it
      ;; ever was; preserved, not repaired.
      (cffi:with-foreign-object (fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)
        (let ((result (cffi:foreign-funcall "uv_fileno" :pointer client :pointer fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
          (when (>= result 0)
            (let ((fd (cffi:mem-ref fd-ptr #+(or win32 windows) :ssize #-(or win32 windows) :int)))
              (cl-pnet-sockets:set-tcp-keepalive fd)
              (cl-pnet-sockets:set-tcp-nodelay fd)
              (cl-pnet-sockets:set-tcp-quickack fd)))))
      (setf (connection-handle conn) client)
      (setf (cht-gethash (cffi:pointer-address client) *uv-connections*) conn)
      (uv-bump-epoch (cffi:pointer-address client))
      (uv-record-owner client)
      (setf (cht-gethash req-int *uv-callbacks*)
            (make-connect-callback conn read-cb on-connect on-error))
      (issue-uv-connect req client addr req-int conn))))

(defun perform-unix-connect-creation (conn path read-cb on-connect on-error)
  "Initialise a uv_pipe_t for CONN and connect it to PATH."
  (let* ((client (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-pipe-size)))
         (req (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-connect-size)))
         (req-int (cffi:pointer-address req))
         (rc (cl-plibuv:uv-pipe-init (ensure-uv-loop) client 0)))
    (if (< rc 0)
        (progn
          (cffi:foreign-free client)
          (cffi:foreign-free req)
          (setf (connection-closed conn) t)
          (when on-error (funcall on-error rc))
          nil)
        (progn
          (setf (connection-handle conn) client)
          (setf (cht-gethash (cffi:pointer-address client) *uv-connections*) conn)
          (uv-bump-epoch (cffi:pointer-address client))
          (uv-record-owner client)
          (setf (cht-gethash req-int *uv-callbacks*)
                (make-connect-callback conn read-cb on-connect on-error))
          (cl-plibuv:uv-pipe-connect req client path
                                     (cffi:callback uv-tcp-connect-cb))
          (%started client)
          (note-uv-fd client)
          conn))))

(defun tcp-connect/libuv (address port &key read-cb on-connect on-error)
  (let ((conn (%make-connection :backend :libuv :handle nil
                                :peer-address (list :address address
                                                    :port port))))
    (if (uv-loop-creation-foreign-p)
        ;; Foreign thread: queue the whole creation; the target loop's pump
        ;; runs it on that loop (the caller's own, by default). The object
        ;; returns now; everything else reports through the
        ;; callbacks, exactly as before - only the thread performing the C
        ;; calls changes. The await covers the entry window - owned, pump not
        ;; built yet - where queueing without a wake strands the entry until
        ;; some unrelated later fire.
        (progn
          (pump-queue-fire
           (lambda ()
             (if (connection-closed conn)
                 ;; Closed while queued: nothing was ever allocated, so there
                 ;; is nothing to free. Report cancelled like any
                 ;; never-completing request; the close already owns it.
                 (when on-error
                   (funcall on-error +uv-write-cancelled+))
                 (perform-connect-creation
                  conn address port read-cb on-connect on-error))))
          (%started conn)
          conn)
        ;; Loop thread or no loop: create and issue at once, exactly as
        ;; before - no queueing when no other thread can race it.
        (perform-connect-creation conn address port read-cb on-connect on-error))))

(defun unix-connect/libuv (path &key read-cb on-connect on-error)
  "Connect to the Unix-domain socket at PATH, asynchronously."
  (let ((conn (%make-connection :backend :libuv :handle nil
                                :peer-address (list :address path :port nil))))
    (if (uv-loop-creation-foreign-p)
        (progn
          (pump-queue-fire
           (lambda ()
             (if (connection-closed conn)
                 (when on-error
                   (funcall on-error +uv-write-cancelled+))
                 (perform-unix-connect-creation
                  conn path read-cb on-connect on-error))))
          (%started conn)
          conn)
        (perform-unix-connect-creation
         conn path read-cb on-connect on-error))))

;;; ---- UDP send buffer pool ----
;;; libuv holds the payload pointer until the send callback fires, so a send
;;; buffer cannot simply be per-socket the way a synchronous sendto's can. It
;;; can be pooled per socket though: the callback hands the buffer back and
;;; the next submit on that socket reuses it. A bounded free list per socket -
;;; at most a handful of buffers, capped at a sane datagram size - keeps the
;;; steady state at zero allocations without turning a burst of concurrent
;;; sends into a leak or an unbounded cache.

(defvar *uv-udp-send-pool* (cl-cht:make-cht :test 'eq :mode :sharded))
(defconstant +uv-udp-pool-max-buf+ 65536)
(defconstant +uv-udp-pool-max-entries+ 8)

(defun uv-udp-acquire-buf (socket len)
  "A buffer of at least LEN bytes for SOCKET: reuse a pooled one that fits,
else allocate. Never returns NIL for LEN > 0."
  (let* ((key (cffi:pointer-address socket))
        (pool (cht-gethash key *uv-udp-send-pool*))
        (prev nil)
        (rest pool))
    ;; A plain scan, not FIND-IF: the closure that would take is
    ;; heap-allocated once per call, and this runs once per datagram sent.
    ;; The pool never outgrows its cap and its conses belong to this code
    ;; alone, so unlinking in place is safe - and is what avoids a fresh
    ;; list every acquire.
    (loop
      (when (null rest) (return nil))
      (let ((cell (car rest)))
        (when (>= (cdr cell) len)
          (if prev
              (setf (cdr prev) (cdr rest))
              (setf (cht-gethash key *uv-udp-send-pool*) (cdr rest)))
          (return (car cell))))
      (setf prev rest
            rest (cdr rest))))
  (cffi:foreign-alloc :char :count len))

(defun uv-udp-release-buf (socket buf len)
  "Return BUF (holding LEN bytes) to SOCKET's pool, or free it when too big,
or when the pool already holds its cap.

Freeing past the cap instead of cutting the list back down is what keeps
this off the allocation path: the completion callback runs on the loop
thread once per datagram, and the subseq that enforced the cap consed a
fresh list every time a burst had filled the pool - measured at 173
bytes, on the thread least able to spend them. Which buffer comes back is
not something a caller can observe; a socket sending at a steady rate
reuses the same few."
  (if (or (null buf) (cffi:null-pointer-p buf) (> len +uv-udp-pool-max-buf+))
      (when (and buf (not (cffi:null-pointer-p buf)))
        (cffi:foreign-free buf))
      (let* ((key (cffi:pointer-address socket))
            (pool (cht-gethash key *uv-udp-send-pool*)))
        (if (>= (length pool) +uv-udp-pool-max-entries+)
            (cffi:foreign-free buf)
            (setf (cht-gethash key *uv-udp-send-pool*)
                  (cons (cons buf (min len +uv-udp-pool-max-buf+)) pool))))))

(defun uv-udp-free-pool (socket)
  "Free every pooled send buffer for SOCKET. Called when its handle closes."
  (let* ((key (cffi:pointer-address socket))
        (pool (cht-gethash key *uv-udp-send-pool*)))
    (cht-remhash key *uv-udp-send-pool*)
    (dolist (cell pool)
      (cffi:foreign-free (car cell)))))

;;; ---- UDP recv callback ----

(defun %uv-udp-drain-rest (handle cb shared batch-mode)
  "Read whatever else the socket holds, with one recvmmsg, and deliver it.

LIBUV reads a UDP socket one datagram per callback - the per-datagram
syscall this change is about - and the rest of the queue is still there.
It is picked up here, in the same callback, with one recvmmsg: a burst
costs one syscall instead of one per datagram.

In the ordinary mode each datagram is delivered on its own, as the
contract says.  In batch mode the datagrams are collected and returned,
so the caller can hand over the whole read - libuv's own datagram
included - as one list."
  (let* ((h-addr (cffi:pointer-address handle))
         (fd (cht-gethash h-addr *uv-handle-fds*)))
    (when (and fd cb)
      (let* ((batch-size (cht-gethash h-addr *uv-udp-batch-sizes*))
             (buffer-size (cht-gethash h-addr *uv-udp-buffer-sizes*))
             (batch (or (cht-gethash h-addr *uv-udp-batches*)
                        (setf (cht-gethash h-addr *uv-udp-batches*)
                              (make-udp-recv-batch (or batch-size *udp-recv-batch-size*)
                                                   (or buffer-size *udp-recv-buffer-size*)))))
             (msgs (udp-recv-batch-msgs batch))
             (buffers (udp-recv-batch-buffers batch))
             (arr (%uv-udp-read-array-for-handle handle))
             (group '()))
        (block drain
          (loop
            (let ((n (udp-recv-batch-receive batch fd)))
              (when (<= n 0)
                (return-from drain))
              (dotimes (i n)
                (let* ((len (cl-pnet-sockets:mmsg-length (aref msgs i)))
                       (peer (cl-pnet-sockets:mmsg-peer (aref msgs i))))
                  (if batch-mode
                      (push (list (copy-recv-to-octets (aref buffers i) len)
                                  (deliver-peer-address-cached shared peer))
                            group)
                      (progn
                        (ensure-read-array-capacity arr len)
                        (copy-recv-into arr (aref buffers i) len)
                        (safe-dispatch-callback
                         cb arr (deliver-peer-address shared peer))))))
              ;; A full batch means more are waiting, so read again before
              ;; yielding; a short one means the socket is drained.
              (unless (= n (udp-recv-batch-count batch))
                (return-from drain)))))
        ;; The datagrams were pushed on, so they come back in reverse.
        (nreverse group)))))

(cffi:defcallback uv-udp-recv-cb :void
    ((handle :pointer) (nread :ssize) (buf :pointer) (addr :pointer) (flags :unsigned-int))
  ;; As in uv-read-cb: BUF only ever points at the handle's cached receive
  ;; buffer, so the copy reads that struct's views of the same memory.
  (declare (ignore flags buf))
  ;; Guard first, materializing nothing: libuv calls this callback a second
  ;; time per datagram to report the socket drained - nread 0, no address -
  ;; and the entry work done for that second call (the handle hash, the
  ;; lookup, a fresh uv_buf base pointer) was paid on every datagram
  ;; received. Nothing the guard rejects can be observed below it.
  (when (and (> nread 0) addr (not (cffi:null-pointer-p addr)))
    (let* ((h-addr (cffi:pointer-address handle))
           (info (cht-gethash h-addr *uv-udp-recv-info*)))
      (when info
        (destructuring-bind (cb shared batch) info
          (let* ((record (cht-gethash h-addr *uv-reads*))
                 (buffer (and record (uv-read-buffer record))))
            (when (and cb buffer)
              (if batch
                  ;; Batch mode: the whole read goes over as one list -
                  ;; libuv's own datagram first, then the rest of the queue.
                  ;; This one may stay a view: it lives in libuv's read
                  ;; buffer, not in the recvmmsg slots the drain refills.
                  (let ((group (list (list (recv-view buffer nread)
                                           (deliver-peer-address-cached shared addr)))))
                    (setf group (append group
                                        (%uv-udp-drain-rest handle cb shared t)))
                    (safe-dispatch-callback cb group))
                  (let ((arr (%uv-udp-read-array-for-handle handle)))
                    (ensure-read-array-capacity arr nread)
                    (copy-recv-into arr buffer nread)
                    (safe-dispatch-callback
                     cb arr (deliver-peer-address shared addr))
                    ;; The rest of the queue, in one syscall.
                    (%uv-udp-drain-rest handle cb shared nil))))))))))

;;; ---- UDP send callback ----

(cffi:defcallback uv-udp-send-cb :void
    ((req :pointer) (status :int))
  (let ((entry (cht-gethash (cffi:pointer-address req) *uv-callbacks*)))
    (cht-remhash (cffi:pointer-address req) *uv-callbacks*)
    (when entry
      (destructuring-bind (dest-cell data-buf uvbuf on-error sock len) entry
        (uv-udp-release-buf sock data-buf (or len 0))
        (when uvbuf (cffi:foreign-free uvbuf))
        (release-sockaddr dest-cell)
        (when (and on-error (< status 0))
          (safe-dispatch-callback on-error status))))
    (cffi:foreign-free req)))

;;; ---- bound endpoint ----

(defun sockname-endpoint/libuv (handle getsockname-fn)
  "The local (ADDRESS PORT) HANDLE is actually bound to, via GETSOCKNAME-FN.

Same contract as the libev twin: a caller that asked for port 0 learns the
ephemeral port the kernel assigned, so it can connect to it, print it, and hand
it to the next test instead of a hardcoded number."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :int))
    (setf (cffi:mem-ref len :int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (funcall getsockname-fn handle addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (values ip port))))))

(defun tcp-bound-endpoint/libuv (handle)
  (sockname-endpoint/libuv handle #'cl-plibuv:uv-tcp-getsockname))

(defun connection-local-port/libuv (connection)
  "The local TCP port CONNECTION was accepted on, or NIL."
  (let ((handle (connection-handle connection)))
    (when handle
      (nth-value 1 (sockname-endpoint/libuv
                    handle #'cl-plibuv:uv-tcp-getsockname)))))

(defun udp-bound-endpoint/libuv (handle)
  (sockname-endpoint/libuv handle #'cl-plibuv:uv-udp-getsockname))

;;; ---- UDP ----

(defun perform-udp-listen-creation (address port reuseport)
  "Allocate, initialise and bind a UDP socket. Returns the handle, or NIL.

Runs on the loop's thread or with no loop running - uv_udp_init joins the
loop's handle queue, bind opens the socket, so never off-loop while it
runs. The descriptor is recorded after the bind, not the init: there is no
descriptor to record until the socket exists - except under REUSEPORT,
where the socket exists before the bind that adopts it through
%UV-ADOPT-REUSEPORT-SOCKET, and is therefore this loop's from there. Same
rule as every other path here - a descriptor is the loop's from the moment
its socket exists - and the same rule the libev backend keeps, which is
what makes fd-loop-owned-p answer the same thing on both."
  (let ((handle (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-udp-size)))
        (adopted-fd nil))
    (cl-plibuv:uv-udp-init (ensure-uv-loop) handle)
    (when (and reuseport #+(or win32 windows) nil #-(or win32 windows) t)
      (multiple-value-bind (fd err)
          (%uv-adopt-reuseport-socket handle address cl-pnet-sockets:+sock-dgram+
                                      cl-pnet-sockets:+ipproto-udp+
                                      #'cl-plibuv:uv-udp-open)
        (declare (ignore err))
        (unless fd
          (cffi:foreign-free handle)
          (return-from perform-udp-listen-creation nil))
        (setf adopted-fd fd)))
    (multiple-value-bind (addr len) (cl-pnet-sockets:make-sockaddr address port)
      (declare (ignore len))
      (unless addr
        (when adopted-fd (cl-pnet-sockets:close-open-fd adopted-fd))
        (cffi:foreign-free handle)
        (return-from perform-udp-listen-creation nil))
      ;; On Windows libuv cannot adopt a UDP socket of ours (uv_udp_open
      ;; needs an overlapped socket) and has no SO_REUSEPORT;
      ;; UV_UDP_REUSEADDR is the sharing it does offer there, set before
      ;; bind. Elsewhere the adopted socket above already carries
      ;; SO_REUSEPORT, so the bind flags stay zero.
      (let ((r (cl-plibuv:uv-udp-bind
                handle addr
                #+(or win32 windows)
                (if reuseport +uv-udp-reuseaddr+ 0)
                #-(or win32 windows)
                0)))
        (cffi:foreign-free addr)
        (when (< r 0)
          ;; CLOSE-OPEN-FD asks with F_GETFD first: a refused bind may or
          ;; may not have closed the descriptor the handle held, and closing
          ;; a number that was already closed can take an unrelated one.
          (when adopted-fd (cl-pnet-sockets:close-open-fd adopted-fd))
          (cffi:foreign-free handle)
          (return-from perform-udp-listen-creation nil))))
    (note-uv-fd handle)
    (uv-bump-epoch (cffi:pointer-address handle))
    (uv-record-owner handle)
    handle))

(defun udp-listen/libuv (address port &key reuseport)
  (if (uv-loop-creation-foreign-p)
      ;; Foreign thread: the pump creates, this thread waits for the handle.
      ;; NIL covers every failure the direct path reports, plus a dead loop.
      (pump-create-sync (list :udp-listen)
                        (lambda (cell)
                          (setf (cadr cell)
                                (perform-udp-listen-creation address port reuseport)
                                (car cell) :done)))
      (perform-udp-listen-creation address port reuseport)))

(defun udp-recv/libuv (socket callback &optional shared batch batch-size buffer-size)
  (let ((addr (cffi:pointer-address socket)))
    ;; Both entries together: the arm guard below only compares the
    ;; callback, while delivery reads the mode from *udp-recv-shared* - a
    ;; re-registration (:fresh after :shared) rewrites the mode here too, so
    ;; delivery can never pair a new callback with a stale mode.
    ;; The buffer binding is kept because the body below is scoped to it:
    ;; dropping the opener alone moved every form after it outside the ADDR
    ;; binding, which is how twelve UDP tests came back UNBOUND-VARIABLE ADDR.
    (let ((buffer (uv-read-buffer (ensure-uv-read socket))))
      (declare (ignore buffer))
      (setf (cht-gethash addr *uv-callbacks*) callback
            (cht-gethash addr *udp-recv-shared*) shared
            (cht-gethash addr *uv-udp-recv-info*) (list callback shared batch))
      (if batch-size
          (setf (cht-gethash addr *uv-udp-batch-sizes*) batch-size)
          (cht-remhash addr *uv-udp-batch-sizes*))
      (if buffer-size
          (setf (cht-gethash addr *uv-udp-buffer-sizes*) buffer-size)
          (cht-remhash addr *uv-udp-buffer-sizes*))
      ;; A depth or slot size set after the socket has already received has
      ;; to reach the batch that exists: the slots were laid out at the old
      ;; dimensions, so a batch of another size is discarded and laid out
      ;; again on the next read. Same dimensions keep the batch and its memory.
      (let ((old (cht-gethash addr *uv-udp-batches*)))
        (when (and old
                   (or (/= (udp-recv-batch-count old)
                           (or batch-size *udp-recv-batch-size*))
                       (/= (udp-recv-batch-buffer-size old)
                           (or buffer-size *udp-recv-buffer-size*))))
          (cht-remhash addr *uv-udp-batches*)
          (free-udp-recv-batch old))))
    (if (uv-handle-foreign-p addr)
        ;; Foreign thread: arming joins the poll set, so the owning loop's
        ;; pump arms. The table entry above is already in place - delivery only happens
        ;; after the arm, on the loop. The guard below is the stale-arm rule:
        ;; a close requested first detaches the entry, and an address reused
        ;; since names someone else's callback, so neither arms this socket.
        ;; The await covers the entry window - owned, pump not built yet -
        ;; where queueing without a wake strands the arm until some unrelated
        ;; later fire. The epoch is captured with the address: a close
        ;; bumps it, a recycled address bumps it again at creation, so a
        ;; stale dispatch mismatches and drops - see *uv-handle-epochs* for
        ;; why entry identity alone cannot do this.
        (let ((owner (cht-gethash addr *uv-handle-owner*))
              (epoch (cht-gethash addr *uv-handle-epochs* 0)))
          (unless owner
            (error "CL-PNET: foreign UDP recv-arm of unowned handle ~A" addr))
          (pump-queue-fire
           (lambda ()
             (when (and (eq (cht-gethash addr *uv-callbacks*) callback)
                        (= (cht-gethash addr *uv-handle-epochs* 0) epoch))
               (cl-plibuv:uv-udp-recv-start
                socket (cffi:callback uv-alloc-cb)
                (cffi:callback uv-udp-recv-cb))))
           owner)
          (%started socket)
          socket)
        (progn
          (cl-plibuv:uv-udp-recv-start socket (cffi:callback uv-alloc-cb) (cffi:callback uv-udp-recv-cb))
          (%started socket)))))

(defun build-udp-send-request (socket data address on-error)
  "Allocate and fill a UDP send request for DATA. Returns the request
pointer, destination cell, payload and buffer as four values - or NIL,
reporting through ON-ERROR, when the destination will not parse. Pure
allocation and copy, safe on any thread; submission stays with the
caller, on the loop."
  (let* ((dest-cell (acquire-sockaddr))
         (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                  (getf address :address)
                                                  (getf address :port))))
    (when (zerop dest-len)
      (release-sockaddr dest-cell)
      (when on-error (funcall on-error -22))
      (return-from build-udp-send-request nil))
    (let* ((len (length data))
           (data-buf (uv-udp-acquire-buf socket len))
           (uvbuf (cffi:foreign-alloc :char :count 16))
           (req (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-udp-send-size))))
      (%copy-ub8-to-foreign data data-buf len)
      (cl-plibuv:pnet-uv-buf-init uvbuf data-buf len)
      (setf (cffi:mem-ref req :pointer 0) data-buf)
      (setf (cht-gethash (cffi:pointer-address req) *uv-callbacks*)
            (list dest-cell data-buf uvbuf on-error socket len))
      (values req dest-cell data-buf uvbuf))))

(defun udp-socket-refused-p (socket epoch)
  "Whether SOCKET closed or was recycled before EPOCH was captured.

The records are set at request time, synchronously, on any thread, and
cleared only at delivery - so a named address means closing-or-closed, and
skipping a send reports refusal exactly like a failed submit. EPOCH is the
generation captured with the address when the send was taken; delivery clears
the records, and an address reused since reads clean - but its epoch turned
over at the close and again at the creation, so a captured epoch mismatches
and drops."
  (let ((addr (cffi:pointer-address socket)))
    (or (cht-gethash addr *uv-closed-handles*)
        (cht-gethash addr *uv-closing-handles*)
        (/= (cht-gethash addr *uv-handle-epochs* 0) epoch))))

(defun submit-built-udp (socket req dest-cell data-buf uvbuf on-error epoch len)
  "Hand a request built by BUILD-UDP-SEND-REQUEST to libuv. Returns T on
submit, NIL on refusal - refusal freeing the whole request and reporting
through ON-ERROR like the completion callback reports a failed send.

Everything the request checked at build time is checked again here, because
the socket can change hands in between: a foreign send builds on the calling
thread and submits on the loop, and a close that lands in that window must
free the request rather than hand libuv a handle it no longer owns. The pump
runs creations before closes each fire, so a close queued alongside still
delivers after."
  (when (udp-socket-refused-p socket epoch)
    (fail-udp-submit req dest-cell data-buf uvbuf on-error socket len
                     +uv-write-cancelled+)
    (return-from submit-built-udp nil))
  (let ((r (cl-plibuv:uv-udp-send req socket uvbuf 1 (car dest-cell)
                                  (cffi:callback uv-udp-send-cb))))
    (when (< r 0)
      (fail-udp-submit req dest-cell data-buf uvbuf on-error socket len r)
      (return-from submit-built-udp nil))
    t))

(defun perform-udp-submit (socket data address on-error epoch)
  "Build a datagram request for SOCKET and submit it. Returns T on submit,
NIL on refusal - and refusal frees everything built, reporting through
ON-ERROR like the completion callback reports a failed send.

Runs on the loop's thread or with no loop running: uv_udp_send joins the
loop's send queue, so never off-loop while it runs. uv_udp_send reads the
family out of the sockaddr itself, so only the pointer is needed here; the
length sockaddr-fill also returns is for the raw syscalls on the libev side."
  ;; A close requested for SOCKET before this dispatches must not submit; see
  ;; UDP-SOCKET-REFUSED-P. Checked before building so a send to a dead socket
  ;; costs no allocation at all.
  (when (udp-socket-refused-p socket epoch)
    (when on-error (funcall on-error +uv-write-cancelled+))
    (return-from perform-udp-submit nil))
  (multiple-value-bind (req dest-cell data-buf uvbuf)
      (build-udp-send-request socket data address on-error)
    (unless req
      (return-from perform-udp-submit nil))
    (submit-built-udp socket req dest-cell data-buf uvbuf on-error epoch
                      (length data))))

(defun fail-udp-submit (req dest-cell data-buf uvbuf on-error socket len code)
  "Drop a refused UDP submit: table entry, all four blocks, report CODE.
The payload returns to SOCKET's send pool and the destination to the
address pool rather than being freed, so a refused datagram costs the
socket nothing but the reused buffer."
  (cht-remhash (cffi:pointer-address req) *uv-callbacks*)
  (uv-udp-release-buf socket data-buf len)
  (cffi:foreign-free uvbuf)
  (cffi:foreign-free req)
  (release-sockaddr dest-cell)
  (when on-error (funcall on-error code)))

(defun udp-send-queued/libuv (socket data address on-error)
  "Send DATA to ADDRESS on SOCKET through libuv's own send.

The fallback for a socket whose send buffer is full: libuv queues the
datagram and sends it when the socket becomes writable, so nothing is
lost.  The ordinary send does not come through here - it goes straight
down the descriptor (see UDP-SEND-DIRECT/LIBUV).

Runs on the owning loop's thread, or from another thread with only the
submission queued for that loop."
  (if (uv-handle-foreign-p (cffi:pointer-address socket))
      ;; Foreign thread: build the request here, queue only the submission,
      ;; and return at once. A datagram reports through its send callback and
      ;; ON-ERROR, never through this return, so waiting for the pump buys
      ;; nothing - and costs everything: send-to is called from inside
      ;; application locks (cl-pnet-quic takes a per-connection send lock around
      ;; it), and a caller parked on the loop while the loop is parked on
      ;; that lock stalls both until the bound expires and then drops the
      ;; datagram. That was the QUIC large-payload failure under this backend
      ;; alone: the maintenance tick blocked on the send lock, the send
      ;; blocked on the tick, and after two seconds the datagram carrying
      ;; stream data was discarded. libev and puma answer sendto in the
      ;; calling thread and never wait, and the pump's own rule is that only
      ;; handle-returning creations wait, because a caller cannot proceed
      ;; without a handle - this one can: SEND-TO promises T when queued.
      ;;
      ;; Building here is what keeps DATA out of the Lisp heap.
      ;; BUILD-UDP-SEND-REQUEST copies it straight into the socket's pooled
      ;; send buffer, which is the one copy every send pays; deferring the
      ;; whole submit to the loop meant snapshotting it first, so that a
      ;; caller reusing its buffer - the shared receive array a recv callback
      ;; is handed - could not have the next datagram sent in place of this
      ;; one. Same guarantee, half the copying, and no datagram-sized array
      ;; per send on the path cl-pnet-quic drives from its own thread. The build
      ;; is pure allocation, safe on any thread, as its docstring says, and
      ;; nothing about the socket is trusted until SUBMIT-BUILT-UDP looks,
      ;; on the loop, with an epoch captured here beside the address.
      (let ((epoch (cht-gethash (cffi:pointer-address socket) *uv-handle-epochs* 0))
            (owner (cht-gethash (cffi:pointer-address socket) *uv-handle-owner*)))
        (unless owner
          (error "CL-PNET: foreign UDP send on unowned socket ~A" socket))
        (multiple-value-bind (req dest-cell data-buf uvbuf)
            (build-udp-send-request socket data address on-error)
          (if (null req)
              nil
              (let ((len (length data)))
                (if (pump-queue-fire
                     (lambda ()
                       (submit-built-udp socket req dest-cell data-buf uvbuf
                                         on-error epoch len))
                     owner)
                    t
                    ;; No pump to queue onto - no loop entered yet, or no
                    ;; thread left to run it. Nothing was submitted, so the
                    ;; build is undone here and the answer is the immediate
                    ;; error SEND-TO documents: nil, with no callback for a
                    ;; send that never happened.
                    (progn
                      (fail-udp-submit req dest-cell data-buf uvbuf nil
                                       socket len +uv-write-cancelled+)
                      nil))))))
      (perform-udp-submit socket data address on-error
                          (cht-gethash (cffi:pointer-address socket)
                                   *uv-handle-epochs* 0))))

(defun %udp-send-direct (socket fd data dest dest-len)
  "Send DATA to the address at DEST down FD, the socket's own descriptor.

Returns the number of octets the kernel took, or -1 when it refused
them.  On SBCL the payload goes to the kernel straight from the vector,
so a send copies nothing on the way; elsewhere it is copied into the
socket's pooled send buffer first, the way the other backends do it.

MSG_DONTWAIT is passed so the call cannot block: the socket is
non-blocking, but a send that waited for room would stall the loop, and
a loop that stalls is the failure this whole path exists to remove."
  #+sbcl
  (sb-sys:with-pinned-objects (data)
    (cl-pnet-sockets:c-sendto fd (%ub8-data-pointer data) (length data)
                        cl-pnet-sockets:+msg-dontwait+ dest dest-len))
  #-sbcl
  (let ((buf (uv-udp-acquire-buf socket (length data))))
    (unwind-protect
         (progn
           (%copy-ub8-to-foreign data buf (length data))
           (cl-pnet-sockets:c-sendto fd buf (length data)
                               cl-pnet-sockets:+msg-dontwait+ dest dest-len))
      (uv-udp-release-buf socket buf (length data)))))

(defun udp-send-direct/libuv (socket data address on-error)
  "Send DATA to ADDRESS on SOCKET, straight down the socket's descriptor.

Returns T when the kernel took the datagram, NIL when it refused it (the
errno through ON-ERROR), and :AGAIN when the socket's send buffer was
full - the one case the caller has to hand to the queued path, which
retries the datagram when the socket becomes writable.

A socket is safe to write to from any thread, so this needs neither the
loop nor a request: the datagram is on the wire when this returns, which
is both cheaper than libuv's own send and a hop earlier than it.  The
descriptor is the one the udp handle owns, and libuv never registers it
for writing, because nothing here asks it to - writing to a descriptor
needs no epoll registration at all, so there is no second watcher on one
descriptor and nothing for libuv's epoll backend to refuse.  This is the
same descriptor the batch send already writes to.

The epoch records are checked first, the way the batch send checks them:
the descriptor must not be closed underneath the call."
  (let* ((addr (cffi:pointer-address socket))
         ;; The epoch is read before the descriptor, so a socket closed and
         ;; recycled at the same address between the two reads is caught:
         ;; the close bumps the epoch, and a new socket at that address
         ;; bumps it again, so the comparison below fails and the datagram
         ;; is refused rather than sent on someone else's socket.
         (epoch (cht-gethash addr *uv-handle-epochs* 0))
         (fd (cht-gethash addr *uv-handle-fds*)))
    (cond
      ((null fd)
       ;; No descriptor: the socket was never bound, or it is gone.  The
       ;; same answer a refused send gives.
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      ((udp-socket-refused-p socket epoch)
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      (t
       (let* ((dest-cell (acquire-sockaddr))
              (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                   (getf address :address)
                                                   (getf address :port))))
         (unwind-protect
              (if (zerop dest-len)
                  (progn
                    (when on-error (funcall on-error -22))
                    nil)
                  (let ((n (%udp-send-direct socket fd data (car dest-cell) dest-len)))
                    (if (>= n 0)
                        t
                        (let ((errno (cl-pnet-sockets:c-errno)))
                          (if (= errno cl-pnet-sockets:+eagain+)
                              ;; EAGAIN: the socket's send buffer is full.
                              ;; The queued path waits for the socket to
                              ;; become writable and sends it then, so
                              ;; nothing is lost.
                              :again
                              (progn
                                (when on-error (funcall on-error (- errno)))
                                nil))))))
           (release-sockaddr dest-cell)))))))

(defun udp-send/libuv (socket data address on-error)
  "Send DATA to ADDRESS on SOCKET.

The datagram goes straight down the socket's own descriptor when the
kernel will take it, and falls back to libuv's own send - which queues
the datagram and retries it when the socket becomes writable - only when
the socket's send buffer is full.  So the common case is one syscall on
the calling thread, with no request to build, no completion callback and
no trip through the loop, and the full-buffer case still loses nothing.

Returns T when the datagram was sent or queued, NIL when it was
refused.  A refusal is reported through ON-ERROR with a negative errno."
  (let ((result (udp-send-direct/libuv socket data address on-error)))
    (if (eq result :again)
        (udp-send-queued/libuv socket data address on-error)
        result)))

(defun udp-send-batch/libuv (socket items on-error)
  "Answer ITEMS with one sendmmsg on the socket's own descriptor.

libuv has no sendmmsg, and uv_udp_send is one sendmsg per datagram, so a
burst on this backend cost one system call per answer - the one place
where the batching did not reach the kernel.  The batch path makes the
call itself, the way the fd-driven backends do: the descriptor is the
socket's, the addresses are prepared the same way, and the payload is
copied into one buffer that lives until the call returns.

So the batch is synchronous here, as it is on the other two backends: it
returns how many datagrams the kernel took, and a socket whose send
buffer is full reports EAGAIN through ON-ERROR rather than queueing the
datagrams for a later attempt.  SEND-TO keeps its own contract - queued,
and reported through its callback."
  (if (= (length items) 1)
      ;; A batch of one is one datagram, and the structures for it are
      ;; small enough to live on the stack, with the payload in the
      ;; socket's pooled send buffer: a batch of one then allocates
      ;; nothing at all.  The single send cannot be used instead - it is
      ;; queued, and the batch's contract is that it reports how many
      ;; datagrams the kernel took.
      (udp-send-batch-one/libuv socket (first items) on-error)
      (udp-send-batch-many/libuv socket items on-error)))

(defun udp-send-batch-many/libuv (socket items on-error)
  "Answer ITEMS with one sendmmsg on the socket's own descriptor."
  (let* ((addr (cffi:pointer-address socket))
         (fd (cht-gethash addr *uv-handle-fds*)))
    (cond
      ((null fd)
       ;; No descriptor: the socket was never bound, or it is gone. The
       ;; same answer a refused send gives.
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      ((udp-socket-refused-p socket (cht-gethash addr *uv-handle-epochs* 0))
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      (t
       (udp-send-batch-now fd items #'%copy-ub8-to-foreign on-error)))))

(defun udp-send-batch-one/libuv (socket item on-error)
  "Answer one ITEM with one sendmmsg on the socket's descriptor.

The mmsghdr and the iovec are stack objects - they are 64 and 16 octets,
and a batch of one does not need an array of either - and the payload goes
into the socket's pooled send buffer.  Nothing is allocated.

Returns the number of datagrams the kernel took, or NIL when it refused
the call (reported through ON-ERROR as a negative errno)."
  (let* ((addr (cffi:pointer-address socket))
         (fd (cht-gethash addr *uv-handle-fds*)))
    (cond
      ((null fd)
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      ((udp-socket-refused-p socket (cht-gethash addr *uv-handle-epochs* 0))
       (when on-error (funcall on-error +uv-write-cancelled+))
       nil)
      (t
       (let* ((data (first item))
              (address (second item))
              (len (length data))
              (dest-cell (acquire-sockaddr))
              (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                   (getf address :address)
                                                   (getf address :port)))
              (buf (uv-udp-acquire-buf socket len)))
         (unwind-protect
              (if (zerop dest-len)
                  (progn
                    (when on-error (funcall on-error -22))
                    nil)
                  (cffi:with-foreign-objects
                      ((msg '(:struct cl-pnet-sockets:mmsghdr))
                       (iov '(:struct cl-pnet-sockets:iovec)))
                    (%copy-ub8-to-foreign data buf len)
                    (cl-pnet-sockets:mmsg-set-send msg iov (car dest-cell)
                                                  dest-len buf len)
                    (let ((sent (cl-pnet-sockets:c-sendmmsg fd msg 1 0)))
                      (if (>= sent 0)
                          sent
                          (progn
                            (when on-error
                              (funcall on-error (- (cl-pnet-sockets:c-errno))))
                            nil)))))
           (release-sockaddr dest-cell)
           (uv-udp-release-buf socket buf len)))))))

(defun udp-close/libuv (handle)
  (let ((addr (cffi:pointer-address handle)))
    ;; No recv-stop here, for the same reason tcp-close stops no reads here:
    ;; the stop rides the request to wherever the loop's thread performs it.
    (request-uv-close handle addr :udp)
    (%deliver-closes-if-idle)
    nil))

(defun perform-udp-client-creation (address)
  "Allocate, initialise and bind a sending UDP socket. Returns the handle.

ADDRESS is read for its family only: v4 binds exactly as before, and a v6
literal binds the wildcard in its own family so send-to can reach v6
destinations. Runs on the loop's thread or with no loop running, like every
creation here; handle, or NIL when the bind refuses."
  (let ((handle (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-udp-size))))
    (cl-plibuv:uv-udp-init (ensure-uv-loop) handle)
    (let ((addr (cl-pnet-sockets:make-sockaddr
                 (if (cl-pnet-sockets:ipv6-address-p address) "::" "0.0.0.0") 0)))
      (let ((r (cl-plibuv:uv-udp-bind handle addr 0)))
        (cffi:foreign-free addr)
        (when (< r 0)
          (cffi:foreign-free handle)
          (return-from perform-udp-client-creation nil))))
    ;; After the bind: no descriptor exists before it. See udp-listen/libuv.
    (note-uv-fd handle)
    (uv-bump-epoch (cffi:pointer-address handle))
    (uv-record-owner handle)
    handle))

(defun udp-client/libuv (address port)
  "A UDP socket for sending, in ADDRESS's family. The address itself is only
read for its family: v4 binds exactly as before, and a v6 literal binds the
wildcard in its own family so send-to can reach v6 destinations."
  (declare (ignore port))
  (if (uv-loop-creation-foreign-p)
      ;; As udp-listen: foreign creation queues, this thread waits.
      (pump-create-sync (list :udp-client)
                        (lambda (cell)
                          (setf (cadr cell)
                                (perform-udp-client-creation address)
                                (car cell) :done)))
      (perform-udp-client-creation address)))

;;; ---- timer ----

(defun perform-timer-creation (timeout repeat callback)
  "Allocate, initialise and start a timer. Returns the handle, or NIL.

Runs on the loop's thread or with no loop running - uv_timer_init joins the
loop's handle queue, start arms its due time, so never off-loop while it
runs. No failure mode today beyond allocation itself, but the contract is
handle-or-NIL like every creation here, so a dead loop answers the same way
a refused bind does."
  (let ((timer (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-timer-size))))
    (let ((loop (ensure-uv-loop)))
      ;; uv_timer_start counts TIMEOUT from loop->time, which uv_run only
      ;; refreshes on entry and each turn. After a long off-loop pause (an
      ;; external ssh-keygen, say) the cached time is stale and the timer
      ;; would be born already expired, so refresh it first.
      (cl-plibuv:uv-update-time loop)
      (cl-plibuv:uv-timer-init loop timer)
      (setf (cht-gethash (cffi:pointer-address timer) *uv-callbacks*) callback)
      (uv-record-owner timer)
      (cl-plibuv:uv-timer-start timer (cffi:callback uv-timer-cb)
                                 (truncate (* timeout 1000))
                                 (truncate (* repeat 1000))))
    (%started timer)
    timer))

(defun timer-start/libuv (timeout repeat callback)
  (let ((timer (if (uv-loop-creation-foreign-p)
                   ;; Foreign thread: the pump creates, this thread waits for
                   ;; the handle. Stops need nothing queued: start waits, so
                   ;; by return the handle exists or is NIL, and a stop of a
                   ;; NIL handle is already a no-op.
                   (pump-create-sync (list :timer)
                                     (lambda (cell)
                                       (setf (cadr cell)
                                             (perform-timer-creation
                                              timeout repeat callback)
                                             (car cell) :done)))
                   (perform-timer-creation timeout repeat callback))))
    (list :handle timer)))

(defun timer-stop/libuv (handle)
  (let ((timer (getf handle :handle)))
    (setf (getf handle :handle) nil)
    ;; Same rule as the libev twin: the stop and the free belong to the loop's
    ;; thread, and a second stop is a no-op rather than a second free. uv_close
    ;; is the whole teardown here - the close callback frees - so the handle
    ;; rides the same request-uv-close path as every other close, which is
    ;; exactly-once by address.
    (when timer
      (request-uv-close timer (cffi:pointer-address timer))
      ;; As tcp-close: with no loop running, deliver now rather than leaving
      ;; the close queued for a run that may never come. A no-op otherwise.
      (%deliver-closes-if-idle))))

;;; ---- signal ----

(defun perform-signal-creation (signum callback)
  "Allocate, initialise and start a signal watcher. Returns the handle.

Runs on the loop's thread or with no loop running - uv_signal_init joins
the loop's handle queue, start arms delivery, so never off-loop while it
runs. Same contract as the timer twin: handle, or NIL when nothing answers."
  (let ((sig (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-signal-size))))
    (cl-plibuv:uv-signal-init (ensure-uv-loop) sig)
    (setf (cht-gethash (cffi:pointer-address sig) *uv-callbacks*) callback)
    (uv-record-owner sig)
    (cl-plibuv:uv-signal-start sig (cffi:callback uv-signal-cb) signum)
    (%started sig)
    sig))

(defun signal-start/libuv (signum callback)
  (let ((sig (if (uv-loop-creation-foreign-p)
                 ;; As timer-start: foreign creation queues, start waits.
                 (pump-create-sync (list :signal)
                                   (lambda (cell)
                                     (setf (cadr cell)
                                           (perform-signal-creation
                                            signum callback)
                                           (car cell) :done)))
                 (perform-signal-creation signum callback))))
    (list :handle sig)))

(defun signal-stop/libuv (handle)
  (let ((sig (getf handle :handle)))
    (setf (getf handle :handle) nil)
    ;; As timer-stop: exactly-once by address through request-uv-close, freed
    ;; by the close callback on the loop's thread, never here.
    (when sig
      (request-uv-close sig (cffi:pointer-address sig))
      (%deliver-closes-if-idle))))

;;; ---- loop tasks and watched fds ----

(defun %loop-fire/libuv (thunk)
  "Queue THUNK on this thread's loop pump; NIL when no loop runs to fire it."
  (and (pump-queue-fire thunk) t))

(defun %current-loop/libuv ()
  "This thread's loop key in per-thread mode, :SHARED otherwise."
  (if *per-thread-loops-p* (bt:current-thread) :shared))

(defun %loop-fire-on/libuv (key thunk)
  "Queue THUNK on KEY's loop pump; NIL when no loop owns KEY."
  (let ((loop (if (eq key :shared)
                  (cl-plibuv:uv-loop-default)
                  (cht-gethash key *uv-loops*))))
    ;; The pump's answer, not T: a caller told "queued" for a dropped task
    ;; never retries it.
    (and loop
         (pump-queue-fire thunk (cffi:pointer-address loop)))))

(cffi:defcallback uv-poll-cb :void ((handle :pointer) (status :int) (events :int))
  (let ((cb (cht-gethash (cffi:pointer-address handle) *uv-callbacks*)))
    (when cb (funcall cb status events))))

(defun %fd-watcher-dispatch/libuv (w status events)
  "Call W's callbacks. A failed poll (STATUS < 0) or a disconnect goes to the
reader, which finds the error or the end, or to the writer without a reader."
  (handler-case
      (let* ((trouble (or (minusp status) (logtest events cl-plibuv:+uv-disconnect+)))
             (readable (or (logtest events cl-plibuv:+uv-readable+)
                           (and trouble (fd-watcher-on-readable w))))
             (writable (or (logtest events cl-plibuv:+uv-writable+)
                           (and trouble (not (fd-watcher-on-readable w))))))
        (when (and readable (fd-watcher-active w) (fd-watcher-on-readable w))
          (funcall (fd-watcher-on-readable w) w))
        (when (and writable (fd-watcher-active w) (fd-watcher-on-writable w))
          (funcall (fd-watcher-on-writable w) w)))
    (error (e)
      (ignore-errors
       (format *error-output* "~&cl-pnet libuv fd watcher error: ~A~%" e)
       (finish-output *error-output*)))))

(defun %fd-watch-close/libuv (h)
  "Close poll handle H exactly once; libuv frees it in the close callback."
  (request-uv-close h (cffi:pointer-address h))
  (%deliver-closes-if-idle))

(defun %uv-poll-init (loop h fd)
  "Join the poll handle H to LOOP for FD.

On Windows FD is a Winsock SOCKET handle, which only uv_poll_init_socket
takes; uv_poll_init treats its argument as a C-runtime fd and refuses it."
  #+(or win32 windows) (cl-plibuv:uv-poll-init-socket loop h fd)
  #-(or win32 windows) (cl-plibuv:uv-poll-init loop h fd))

(defun %fd-watch-arm/libuv (w)
  "Create and start W's uv_poll. On the loop's thread, or with no loop running:
uv_poll_init joins the loop's handle queue."
  (when (fd-watcher-active w)
    (let ((events (logior (if (fd-watcher-on-readable w) cl-plibuv:+uv-readable+ 0)
                          (if (fd-watcher-on-writable w) cl-plibuv:+uv-writable+ 0)))
          (h (cffi:foreign-alloc :char :count (cl-plibuv:pnet-uv-poll-size))))
      (let ((rc (%uv-poll-init (ensure-uv-loop) h (fd-watcher-fd w))))
        (unless (zerop rc)
          (cffi:foreign-free h)
          (setf (fd-watcher-active w) nil)
          (error "cl-pnet: fd-watch: uv_poll_init on fd ~A failed: ~A"
                 (fd-watcher-fd w) (strerror (- rc)))))
      (setf (cht-gethash (cffi:pointer-address h) *uv-callbacks*)
            (lambda (status ev) (%fd-watcher-dispatch/libuv w status ev)))
      (uv-record-owner h)
      (setf (fd-watcher-handle w) h)
      (unless (zerop events)
        (%started (zerop (cl-plibuv:uv-poll-start h events (cffi:callback uv-poll-cb)))))
      ;; unwatched by another thread while this was arming
      (unless (fd-watcher-active w)
        (setf (fd-watcher-handle w) nil)
        (%fd-watch-close/libuv h)))))

(defun fd-watch/libuv (fd on-readable on-writable)
  (let ((w (%make-fd-watcher :fd fd :on-readable on-readable
                             :on-writable on-writable)))
    (if (uv-loop-creation-foreign-p)
        (unless (%loop-fire/libuv (lambda () (%fd-watch-arm/libuv w)))
          (error "cl-pnet: fd-watch: no loop runs to arm the watcher"))
        (%fd-watch-arm/libuv w))
    w))

(defun fd-unwatch/libuv (w)
  (when (fd-watcher-active w)
    (setf (fd-watcher-active w) nil)
    (let ((h (fd-watcher-handle w)))
      (when h
        (setf (fd-watcher-handle w) nil)
        (%fd-watch-close/libuv h))))
  nil)
