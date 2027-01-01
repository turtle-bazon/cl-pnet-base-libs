(in-package #:cl-pnet)

;;; puma backend - a direct epoll event loop through cl-puma.
;;;
;;; This backend owns ordinary listening/connected UDP/TCP descriptors only.
;;; The kernel multiplexer, wake channel and reusable event array live in
;;; cl-puma; this file owns sockets, write queues, connect state and timers.

;;; ---- puma and cross-thread state ----

;; Defined with the fd watchers at the end of this file; the event dispatch
;; above that reads it is compiled first.
(declaim (special *puma-fd-watchers*))

(defvar *pumas* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Thread-local puma multiplexers, keyed by thread.")

(defun puma-current-key ()
  "Return the key for per-thread state lookup."
  (if *per-thread-loops-p*
      (bt:current-thread)
      :shared))

(defun puma-for-thread ()
  "Get the puma multiplexer for the current thread (or shared if not per-thread)."
  (cht-gethash (puma-current-key) *pumas*))

(defun (setf puma-for-thread) (puma)
  "Set the puma multiplexer for the current thread (or shared if not per-thread)."
  (setf (cht-gethash (puma-current-key) *pumas*) puma))

(defvar *puma-ensure-lock* (bt:make-lock)
  "Guards creation of *PUMA* so two threads cannot make two multiplexers.")

(defvar *puma-registry-lock* (bt:make-lock)
  "Guards fd tables. Each timer heap has its own lock.")

(defvar *puma-loop-state-lock* (bt:make-lock "puma-loop-state")
  "Serializes loop entry/exit state with cross-thread stop requests.

Without this, a stop from another thread that races a loop leaving can arm
*PUMA-STOP-REQUESTED* after the loop has cleared it.  The next run then sees
the stale flag at entry and returns without dispatching anything.")

;;; Foreign-thread work queue.
;;;
;;; kqueue/epoll registration is thread-safe, but the per-connection receive
;;; buffer is not: the loop may be inside %PUMA-NOTIFY-READ when another thread
;;; frees it, and a use-after-free there corrupts the allocator's heap (seen as
;;; a spin inside free() on FreeBSD).  Closes, and anything else that frees
;;; loop-owned memory, are therefore run on the loop's own thread.  This is the
;;; puma twin of libev's *EV-CLOSE-QUEUE*.
(defvar *puma-foreign-queue* nil)
(defvar *puma-foreign-lock* (bt:make-lock "puma-foreign"))

(defun %puma-on-loop-thread-p ()
  (let ((th (puma-loop-thread)))
    (and th (eq th (bt:current-thread)))))

(defun %puma-wake-loop-forward ()
  (ignore-errors (%puma-wake-loop)))

(defun puma-call-on-loop (thunk)
  "Run THUNK on the loop's thread: here when that is safe, otherwise queued.

On the loop's own thread, or with no loop running (nothing else can be
walking the connection state), THUNK runs immediately.  Otherwise it is
queued and the loop is woken; the loop drains the queue each iteration."
  (if (or (%puma-on-loop-thread-p) (not (puma-loop-running-p)))
      (funcall thunk)
      (progn
        (bt:with-lock-held (*puma-foreign-lock*)
          (push thunk *puma-foreign-queue*))
        (%puma-wake-loop-forward))))

(defun %puma-run-foreign-queue ()
  "Run queued foreign tasks.  Loop thread only."
  (loop
    for thunk = (bt:with-lock-held (*puma-foreign-lock*)
                  (pop *puma-foreign-queue*))
    while thunk
    do (handler-case (funcall thunk)
         (error (e)
           (format *error-output* "~&cl-pnet puma foreign task error: ~A~%" e)
           (finish-output *error-output*)))))

(defun %puma-foreign-queue-empty-p ()
  (bt:with-lock-held (*puma-foreign-lock*)
    (null *puma-foreign-queue*)))

(defvar *fd->conn* (cl-cht:make-cht :test 'eql :mode :sharded))
(defvar *fd->handle* (cl-cht:make-cht :test 'eql :mode :sharded))
(defvar *fd->listeners* (cl-cht:make-cht :test 'eql :mode :sharded))
(defvar *udp-recv-callbacks* (cl-cht:make-cht :test 'eql :mode :sharded))
(defvar *puma-scratch-registry* (cl-cht:make-cht :test 'eql :mode :sharded))

(defvar *per-thread-loops-p* nil
  "When T, each thread gets its own event loop.")

(defvar *puma-loop-running-table* (cl-cht:make-cht :test 'eq :mode :sharded))
(defun puma-loop-running-p () (cht-gethash (puma-current-key) *puma-loop-running-table*))
(defun (setf puma-loop-running-p) (val) (setf (cht-gethash (puma-current-key) *puma-loop-running-table*) val))
(defvar *puma-loop-thread-table* (cl-cht:make-cht :test 'eq :mode :sharded))
(defun puma-loop-thread () (cht-gethash (puma-current-key) *puma-loop-thread-table*))
(defun (setf puma-loop-thread) (val) (setf (cht-gethash (puma-current-key) *puma-loop-thread-table*) val))
(defvar *puma-loop-callback-thread* nil)
(defvar *puma-stop-requested-table* (cl-cht:make-cht :test 'eq :mode :sharded))
(defun puma-stop-requested-p () (cht-gethash (puma-current-key) *puma-stop-requested-table*))
(defun (setf puma-stop-requested-p) (val) (setf (cht-gethash (puma-current-key) *puma-stop-requested-table*) val))

(defconstant +puma-write-cancelled+ -125)

(defstruct puma-connection-handle
  (fd -1 :type fixnum)
  (buffer nil)
  (buffer-size 0 :type fixnum)
  (read-cb nil)
  (read-stopped nil)
  (write-queue nil)
  (write-queue-tail nil)
  (read-array nil))
(defstruct puma-udp-handle
  (fd -1 :type fixnum)
  ;; The staging buffer of the small-datagram send, on the handle because
  ;; the socket's plist is a fresh list at every call: a SETF of a new key
  ;; there assigns the caller's own variable and the buffer is lost.  Freed
  ;; with the handle.
  (send-buf nil)
  (batch nil)
  (batch-size nil)
  (batch-buffer-size nil)
  (batch-mode nil)
  (read-array nil)
  (shared nil))

(defstruct puma-timer
  (id 0 :type fixnum)
  (expiry 0 :type integer)
  (repeat 0)
  (callback nil)
  (cancelled nil)
  ;; The worker key of the loop that owns this timer, so a stop from any
  ;; thread removes it from the right heap and wakes the right loop.
  (owner nil)
  ;; Position in its owner's heap, -1 when not queued. Kept on the timer so
  ;; a stop is O(log n) instead of a scan, and so a timer that has been
  ;; popped for dispatch is not mistaken for a live one.
  (heap-index -1 :type fixnum))

(defvar *puma-timer-id* 0)

;;; Timers, one indexed binary min-heap per worker.
;;;
;;; *PUMA-ACTIVE-TIMERS* used to be a single global list. With per-thread
;;; loops every worker scanned it on every poll, and whichever loop happened
;;; to poll first ran the callback - so a timer started on worker A could run
;;; on worker B's thread, a cross-thread callback the per-worker design
;;; exists to prevent. Finding the next deadline was O(n) on every poll.
;;;
;;; Each worker now owns a heap keyed by the same key as its loop state. A
;;; timer records its owner, so a stop from elsewhere still removes it from
;;; that owner's heap. Each heap has its own lock: two workers registering
;;; timers no longer serialize on one registry lock.
;;;
;;; The heap is indexed - a timer knows its own slot - so STOP is O(log n)
;;; and leaves no tombstone. A repeating timer is re-inserted after its
;;; callback has run, outside the lock; one cancelled while its callback was
;;; running is not re-inserted.

(defstruct (puma-timer-heap (:constructor %make-puma-timer-heap))
  (items (make-array 32) :type simple-vector)
  (count 0 :type fixnum)
  (lock (bt:make-lock)))

(defvar *puma-timer-heaps*
  (cl-cht:make-cht :test 'eq :mode :sharded)
  "Worker key -> its timer heap. Entries made under *PUMA-ENSURE-LOCK*.")

(defun puma-timer-heap-for (key)
  "The timer heap owned by KEY, made on first use."
  (or (cht-gethash key *puma-timer-heaps*)
      (bt:with-lock-held (*puma-ensure-lock*)
        (or (cht-gethash key *puma-timer-heaps*)
            (setf (cht-gethash key *puma-timer-heaps*)
                  (%make-puma-timer-heap))))))

(declaim (inline %timer-before-p %timer-heap-swap))

(defun %timer-before-p (a b)
  (< (puma-timer-expiry a) (puma-timer-expiry b)))

(defun %timer-heap-swap (heap i j)
  (let* ((items (puma-timer-heap-items heap))
         (ti (aref items i))
         (tj (aref items j)))
    (setf (aref items i) tj
          (aref items j) ti
          (puma-timer-heap-index ti) j
          (puma-timer-heap-index tj) i)))

(defun %timer-heap-sift-up (heap index)
  (let ((items (puma-timer-heap-items heap)))
    (loop while (> index 0)
          for parent = (ash (1- index) -1)
          do (if (%timer-before-p (aref items index) (aref items parent))
                 (progn (%timer-heap-swap heap index parent)
                        (setf index parent))
                 (return)))))

(defun %timer-heap-sift-down (heap index)
  (let ((items (puma-timer-heap-items heap))
        (count (puma-timer-heap-count heap)))
    (loop
      (let* ((left (1+ (* 2 index)))
             (right (1+ left))
             (smallest index))
        (when (and (< left count)
                   (%timer-before-p (aref items left) (aref items smallest)))
          (setf smallest left))
        (when (and (< right count)
                   (%timer-before-p (aref items right) (aref items smallest)))
          (setf smallest right))
        (if (= smallest index)
            (return)
            (progn (%timer-heap-swap heap index smallest)
                   (setf index smallest)))))))

(defun %timer-heap-push (heap timer)
  (let* ((count (puma-timer-heap-count heap))
         (items (puma-timer-heap-items heap)))
    (when (>= count (length items))
      (let ((grown (make-array (* 2 (length items)))))
        (replace grown items :end2 count)
        (setf (puma-timer-heap-items heap) grown
              items grown)))
    (setf (aref items count) timer
          (puma-timer-heap-index timer) count
          (puma-timer-heap-count heap) (1+ count))
    (%timer-heap-sift-up heap count)
    timer))

(defun %timer-heap-remove (heap index)
  (let* ((items (puma-timer-heap-items heap))
         (count (puma-timer-heap-count heap))
         (last-index (1- count))
         (removed (aref items index))
         (last (aref items last-index)))
    (setf (puma-timer-heap-index removed) -1
          (aref items last-index) nil
          (puma-timer-heap-count heap) last-index)
    (unless (= index last-index)
      (setf (aref items index) last
            (puma-timer-heap-index last) index)
      (let ((parent (if (> index 0) (ash (1- index) -1) -1)))
        (if (and (>= parent 0)
                 (%timer-before-p last (aref items parent)))
            (%timer-heap-sift-up heap index)
            (%timer-heap-sift-down heap index))))
    removed))

(defun %timer-heap-pop (heap)
  (when (plusp (puma-timer-heap-count heap))
    (%timer-heap-remove heap 0)))

(defun %timer-heap-peek (heap)
  (when (plusp (puma-timer-heap-count heap))
    (aref (puma-timer-heap-items heap) 0)))
(defvar *puma-connecting* (cl-cht:make-cht :test 'eq :mode :sharded)
  "Connection -> a puma connect-state while its outcome is unknown.")

(defun ensure-puma ()
  "Return the puma multiplexer for this thread, making it on first use."
  (let ((p (puma-for-thread)))
    (when (and p (cl-puma:puma-kernel-handle p) (>= (cl-puma:puma-kernel-handle p) 0))
      (return-from ensure-puma p)))
  (bt:with-lock-held (*puma-ensure-lock*)
    (let ((p (puma-for-thread)))
      (unless (and p (cl-puma:puma-kernel-handle p) (>= (cl-puma:puma-kernel-handle p) 0))
        (setf (puma-for-thread) (cl-puma:make-puma)))
      (puma-for-thread))))

(defun puma-interest (read-p write-p)
  (logior (if read-p cl-puma:+puma-readable+ 0)
          (if write-p cl-puma:+puma-writable+ 0)))

(defun %puma-foreign-ub8-buffer (size)
  (cffi:foreign-alloc :char :count size))

(defun %puma-copy-octets-to-foreign (source ptr len &optional (start 0))
  (unless (zerop len)
    #+sbcl
    (multiple-value-bind (data index)
        (sb-kernel:%data-vector-and-index source 0)
      (declare (type (simple-array (unsigned-byte 8) (*)) data)
               (type fixnum index))
      (sb-kernel:copy-ub8-to-system-area
       data (+ index start) (sb-sys:int-sap (cffi:pointer-address ptr)) 0 len))
    #-sbcl
    (dotimes (i len)
      (setf (cffi:mem-aref ptr :unsigned-char i)
            (aref source (+ start i))))))

(defun %puma-copy-foreign-to-octets (buffer n)
  "BUFFER's first N octets as a fresh vector: the read array's fallback
for a connection that has none."
  (let ((out (make-array n :element-type '(unsigned-byte 8) :fill-pointer t)))
    (unless (zerop n)
      (copy-recv-into out buffer n))
    out))

(defun puma-sockname-endpoint (fd)
  "The local (ADDRESS PORT) FD is actually bound to."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :unsigned-int))
    (setf (cffi:mem-ref len :unsigned-int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (cl-pnet-sockets:c-getsockname fd addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (values ip port))))))

(defun tcp-bound-endpoint/puma (handle)
  (puma-sockname-endpoint (getf handle :fd)))

(defun connection-local-port/puma (connection)
  "The local TCP port CONNECTION was accepted on, or NIL."
  (let ((handle (connection-handle connection)))
    (when (puma-connection-handle-p handle)
      (nth-value 1 (puma-sockname-endpoint
                    (puma-connection-handle-fd handle))))))

(defun udp-bound-endpoint/puma (handle)
  (puma-sockname-endpoint (getf handle :fd)))

(defun puma-peer-endpoint (fd)
  "The peer address of FD, or NIL when the kernel has none."
  (cffi:with-foreign-objects ((addr '(:struct cl-pnet-sockets:sockaddr-in6))
                              (len :unsigned-int))
    (setf (cffi:mem-ref len :unsigned-int) cl-pnet-sockets:+sockaddr-in6-size+)
    (when (>= (cl-pnet-sockets:c-getpeername fd addr len) 0)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (when ip
          (list :address ip :port port))))))

;;; ---- registration / close ----

(defun %puma-register-fd (fd token interest)
  (let ((puma (ensure-puma)))
    (multiple-value-bind (ok errno)
        (cl-puma:puma-add-socket puma fd token interest)
      (unless ok
        (error "puma: could not add fd ~A: ~A (~A)" fd
               (cl-pnet:strerror (- errno)) errno))
      (values t errno))))

(defun %puma-close-fd (fd)
  (when (cl-pnet-sockets:socket-valid-p fd)
    (cl-pnet-sockets:c-close fd))
  nil)

(defun puma-forget-fd (fd)
  "Forget fd and remove its kernel registration. Safe from any thread."
  (when (cl-pnet-sockets:socket-valid-p fd)
    (ignore-errors (cl-puma:puma-remove-socket (ensure-puma) fd))
    (cht-remhash fd *fd->conn*)
    (cht-remhash fd *fd->handle*)
    (cht-remhash fd *fd->listeners*)
    (cht-remhash fd *udp-recv-callbacks*)
    (cht-remhash fd *udp-recv-shared*)
    (cht-remhash fd *puma-scratch-registry*))
  fd)

(defun puma-ensure-scratch (fd needed)
  "Return a per-fd foreign scratch buffer of at least NEEDED bytes.

NIL on a build that can send straight from the vector: the bytes go down
the socket from the storage the caller already owns, so there is nothing
to stage."
  #+sbcl
  (declare (ignore fd needed))
  #+sbcl nil
  #-sbcl
  (let ((entry (cht-gethash fd *puma-scratch-registry*)))
    (cond
      ((and entry (>= (cdr entry) needed)) (car entry))
      (t
       (when entry (cffi:foreign-free (car entry)))
       (let* ((size (max needed *read-buffer-size*))
              (buf (%puma-foreign-ub8-buffer size)))
         (setf (cht-gethash fd *puma-scratch-registry*) (cons buf size))
         buf)))))

(defun puma-free-scratch (fd)
  (let ((entry (cht-gethash fd *puma-scratch-registry*)))
    (when entry
      (cffi:foreign-free (car entry))
      (cht-remhash fd *puma-scratch-registry*))))

;;; ---- listener ----

(defun %puma-make-listener (fd read-cb on-accept)
  (let ((handle (list :puma t :fd fd :type :listener
                      :read-cb read-cb :on-accept on-accept)))
    handle))

(defun %puma-accept-one (listener-fd accept-cb)
  (let ((client-fd (cl-pnet-sockets:c-accept listener-fd
                                             (cffi:null-pointer)
                                             (cffi:null-pointer))))
    (when (cl-pnet-sockets:socket-valid-p client-fd)
      (funcall accept-cb client-fd))))

(defun %puma-dispatch-listener (fd)
  (let* ((listener (cht-gethash fd *fd->listeners*))
         (read-cb (getf listener :read-cb))
         (accept-cb (getf listener :on-accept)))
    ;; Accept when either callback is present: a listener may install its
    ;; per-connection reader inside on-accept (with :read-cb nil), so gating
    ;; on read-cb alone silently drops every connection.
    (when (or read-cb accept-cb)
      (%puma-accept-one
       fd
       (lambda (client-fd)
         (%puma-setup-client client-fd read-cb accept-cb))))))

(defun make-puma-connection (fd read-cb peer-address)
  "Create and register a connected/client puma connection."
  (cl-pnet-sockets:set-nonblocking fd)
  (cl-pnet-sockets:set-tcp-keepalive fd)
  (cl-pnet-sockets:set-tcp-nodelay fd)
  (cl-pnet-sockets:set-tcp-quickack fd)
  (let* ((buf (make-recv-buffer *read-buffer-size*))
         (read-array (make-array +read-array-initial-size+
                                  :element-type '(unsigned-byte 8)
                                 :fill-pointer 0 :adjustable t))
         (handle (make-puma-connection-handle
                  :fd fd :buffer buf :buffer-size *read-buffer-size*
                  :read-cb read-cb :read-array read-array))
         (conn (%make-connection :backend :puma :handle handle
                                 :peer-address peer-address)))
    (setf (cht-gethash fd *fd->conn*) conn
          (cht-gethash fd *fd->handle*) handle)
    (%puma-register-fd fd fd (puma-interest t nil))
    conn))

(defun %puma-setup-client (client-fd read-cb on-accept)
  (let ((conn (make-puma-connection
               client-fd
               (if read-cb
                   (lambda (connection data)
                     (funcall read-cb connection data))
                   nil)
               (puma-peer-endpoint client-fd))))
    (when on-accept (funcall on-accept conn))
    conn))

(defun %connection-read-cb (read-cb)
  "A connection's read callback as the per-descriptor callback wants it.
The public connection callback takes the octets alone; the per-descriptor
callback also takes the connection, because a listener's callback needs it."
  (if read-cb
      (lambda (connection data)
        (declare (ignore connection))
        (funcall read-cb data))
      nil))

(defun perform-puma-listen (address port backlog read-cb on-accept on-error
                            reuseport v6only family)
  "Open, bind and listen a server socket for the puma backend.

A non-literal ADDRESS is resolved first, restricted to FAMILY, and V6ONLY is
set on the descriptor before bind on an IPv6 socket - both options only count
in that window."
  (multiple-value-bind (bind-address bind-family)
      (cl-pnet-sockets:resolve-bind-address address :family family)
    (unless bind-address
      (when on-error (funcall on-error -22))
      (return-from perform-puma-listen nil))
    (let ((fd (cl-pnet-sockets:c-socket
               (if (eq bind-family :inet6)
                   cl-pnet-sockets:+af-inet6+
                   cl-pnet-sockets:+af-inet+)
               cl-pnet-sockets:+sock-stream+
               0)))
      (unless (cl-pnet-sockets:socket-valid-p fd)
        (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
        (return-from perform-puma-listen nil))
      (unwind-protect
           (progn
             (cl-pnet-sockets:set-tcp-keepalive fd)
             (cl-pnet-sockets:set-listener-reuseaddr fd)
             (when (and v6only (eq bind-family :inet6))
               (cl-pnet-sockets:set-socket-option
                fd cl-pnet-sockets:+ipproto-ipv6+
                cl-pnet-sockets:+ipv6-v6only+ 1))
             (when (and reuseport
                        (not (cl-pnet-sockets:set-reuseport fd)))
               ;; No port-sharing option on this kernel; a bind without it
               ;; could never join a group. The cleanup closes FD, still
               ;; unregistered.
               (let ((err (cl-pnet-sockets:c-errno)))
                 (when on-error (funcall on-error (- err)))
                 (return-from perform-puma-listen nil)))
             (multiple-value-bind (addr addrlen)
                 (cl-pnet-sockets:make-sockaddr bind-address port)
               (unless addr
                 (when on-error (funcall on-error -22))
                 (return-from perform-puma-listen nil))
               (unwind-protect
                    (cond
                      ((< (cl-pnet-sockets:c-bind fd addr addrlen) 0)
                       (let ((err (cl-pnet-sockets:c-errno)))
                         (when on-error (funcall on-error (- err)))
                         (return-from perform-puma-listen nil)))
                      ((< (cl-pnet-sockets:c-listen fd backlog) 0)
                       (let ((err (cl-pnet-sockets:c-errno)))
                         (when on-error (funcall on-error (- err)))
                         (return-from perform-puma-listen nil)))
                      (t
                       (cl-pnet-sockets:set-nonblocking fd)
                       (let ((handle (%puma-make-listener fd read-cb on-accept)))
                         (setf (cht-gethash fd *fd->listeners*) handle)
                         (%puma-register-fd fd fd cl-puma:+puma-readable+)
                         handle)))
                 (cffi:foreign-free addr))))
        (unless (and (cl-pnet-sockets:socket-valid-p fd)
                     (cht-gethash fd *fd->listeners*))
          (%puma-close-fd fd))))))

(defun tcp-listen/puma (address port &key (backlog 128) read-cb on-accept
                                       on-error reuseport v6only family)
  (perform-puma-listen address port backlog read-cb on-accept on-error
                       reuseport v6only family))

(defun tcp-listen-close/puma (listener)
  (let* ((handle (listener-handle listener))
         (fd (when handle (getf handle :fd))))
    (when fd
      (puma-forget-fd fd)
      (setf (getf handle :fd) nil)
      ;; Forgetting only drops the kernel registration and the tables; the
      ;; descriptor itself must be closed here, from whichever thread asks -
      ;; otherwise the port keeps accepting and the fd leaks.
      (%puma-close-fd fd)))
  nil)

(defun tcp-accept/puma (listener)
  (error "tcp-accept not used in puma backend"))

(defun connection-fileno/puma (connection)
  (when (and connection (not (connection-closed connection)))
    (let ((handle (connection-handle connection)))
      (cond
        ((null handle) nil)
        ((puma-connection-handle-p handle)
         (puma-connection-handle-fd handle))
        ((listp handle) (getf handle :fd))
        (t nil)))))

(defun connection-take-over/puma (connection)
  "Take over CONNECTION's fd from the event loop. Returns the fd, or NIL
if the connection is already closed or has no fd. After this, the caller
owns the fd and must close it; the loop will no longer dispatch events
for it."
  (let ((handle (connection-handle connection)))
    (when (and handle (puma-connection-handle-p handle)
               (not (connection-closed connection)))
      (let ((fd (puma-connection-handle-fd handle)))
        (puma-forget-fd fd)
        (setf (connection-closed connection) t)
        fd))))

(defun drain-close-callbacks/puma (&optional (max-iterations 200))
  "Deliver closes and other tasks queued by foreign threads.

With the loop running elsewhere this waits for it to drain the queue, then
returns how many tasks this call ran (zero when the loop did them).  With no
loop running, the queue is run here - nothing else can be walking the
connection state."
  (if (or (%puma-on-loop-thread-p) (not (puma-loop-running-p)))
      (let ((before (bt:with-lock-held (*puma-foreign-lock*)
                      (length *puma-foreign-queue*))))
        (%puma-run-foreign-queue)
        before)
      (let ((waits 0))
        (loop while (and (not (%puma-foreign-queue-empty-p))
                         (puma-loop-running-p))
              do (incf waits)
                 (when (> waits (or max-iterations 200))
                   (return))
                 (sleep 0.02))
        (unless (puma-loop-running-p)
          (%puma-run-foreign-queue))
        0)))

;;; ---- TCP read / write ----

(defvar *puma-current-connection* nil)

(defun %puma-fd-owner-p (fd conn handle)
  "True while FD still belongs to CONN and HANDLE.

A callback can close its connection and open another, leaving the kernel to
hand the freed descriptor number to the new socket before the callback
returns.  Work a dispatch still has queued for the old event must not touch
the descriptor's new owner."
  (and conn handle
       (eq (cht-gethash fd *fd->conn*) conn)
       (eq (cht-gethash fd *fd->handle*) handle)))

(defun %puma-fd-of-connection (connection)
  (let ((handle (connection-handle connection)))
    (when (puma-connection-handle-p handle)
      (puma-connection-handle-fd handle))))

(defun %puma-notify-read (connection handle)
  "Read once from HANDLE's fd, deliver the octets or EOF exactly once."
  (declare (type puma-connection-handle handle))
  (let* ((fd (puma-connection-handle-fd handle))
         (read-cb (puma-connection-handle-read-cb handle))
         (buffer (puma-connection-handle-buffer handle))
         (buffer-size (puma-connection-handle-buffer-size handle))
         (read-array (puma-connection-handle-read-array handle)))
    (declare (type fixnum fd buffer-size)
             (type (or null function) read-cb))
    (when read-cb
      ;; Arm the quick ACK BEFORE the read: the segment this read picks up
      ;; is acknowledged by the kernel's receive path, so a flag set once
      ;; the callback has run is one segment too late, and the sender waits
      ;; out the delayed-ACK timer.
      (cl-pnet-sockets:set-tcp-quickack fd)
      (let ((n (cl-pnet-sockets:c-recv fd (recv-buffer-ptr buffer) buffer-size 0)))
        (cond
          ((> n 0)
           (if read-array
               (progn
                 (ensure-read-array-capacity read-array n)
                 (copy-recv-into read-array buffer n)
                 (funcall read-cb connection read-array))
               (funcall read-cb connection (%puma-copy-foreign-to-octets buffer n))))
          (t
           (setf (puma-connection-handle-read-stopped handle) t)
           (ignore-errors
             (cl-puma:puma-modify-socket (ensure-puma) fd fd
                                         (puma-interest nil
                                                        (not (null (puma-connection-handle-write-queue handle))))))
           (funcall read-cb connection nil)))))))

(defun await-connection-handle (connection &optional (tries 2000))
  "Wait for CONNECTION's handle to be set (puma sets it synchronously
during perform-puma-connect, so this returns immediately)."
  (loop for i below tries
        for handle = (connection-handle connection)
        when (or handle (connection-closed connection)) return handle
        do (sleep 0.001)))

(defun tcp-read/puma (connection callback)
  (let ((handle (await-connection-handle connection)))
    (when (puma-connection-handle-p handle)
      ;; If connection is still being established, defer read registration
      (if (cht-gethash connection *puma-connecting*)
          (progn
            ;; Store raw callback to be registered on connect completion
            (let ((state (cht-gethash connection *puma-connecting*)))
              (when state
                (setf (puma-connect-state-read-cb state)
                      callback)))
            t)
          (progn
            (setf (puma-connection-handle-read-cb handle)
                  (%connection-read-cb callback))
            (unless (or (connection-closed connection)
                        (puma-connection-handle-read-stopped handle))
              (ignore-errors
                (cl-puma:puma-modify-socket (ensure-puma)
                                            (puma-connection-handle-fd handle)
                                            (puma-connection-handle-fd handle)
                                            (puma-interest t
                                                           (not (null (puma-connection-handle-write-queue handle)))))))
            t)))))

(defun %puma-queue-append (handle data offset len on-error on-write)
  ;; A cell is (ENTRY . NEXT-CELL), not a two-element list: TRY-FLUSH takes
  ;; (CDR CELL) as the next cell, and a trailing NIL element made the last
  ;; cell's successor the list (NIL) instead of NIL.  The flush then left that
  ;; phantom cell as the queue, so a piece appended from the write callback
  ;; was linked onto the detached old tail and never sent: the body pump
  ;; waited for that piece's callback until the connection was closed, which
  ;; is what stalled a large body once the socket filled up.
  (let ((cell (list (list data offset len on-error on-write))))
    (if (puma-connection-handle-write-queue-tail handle)
        (setf (cdr (puma-connection-handle-write-queue-tail handle)) cell)
        (setf (puma-connection-handle-write-queue handle) cell))
    (setf (puma-connection-handle-write-queue-tail handle) cell)))

(defun %puma-queue-clear (handle)
  (setf (puma-connection-handle-write-queue handle) nil
        (puma-connection-handle-write-queue-tail handle) nil))

(defun puma-read-interest-only (fd handle)
  "Turn FD's writable interest off now that its write queue is empty.

A writable registration with nothing queued would make every wait return
at once, pinning the event-loop thread at 100% CPU while the socket merely
waits for a reply."
  (ignore-errors
    (cl-puma:puma-modify-socket
     (ensure-puma) fd fd
     (puma-interest (not (puma-connection-handle-read-stopped handle)) nil))))

(defun %puma-finish-deferred-close (fd handle)
  "Finish a close that TCP-CLOSE/PUMA deferred until the write queue drained.

The queue can empty without the successful-drain path that finishes the
close: a failed send clears it and reports the error instead.  A second
CLOSE-CONNECTION cannot finish it either, because CONNECTION-CLOSED is
already true and TCP-CLOSE/PUMA returns early.  The handle then stays
registered with no interest, which is a leaked descriptor at best and a
spin on its hangup at worst.  Returns T when it closed the handle."
  (let ((conn (cht-gethash fd *fd->conn*)))
    (when (and conn
               (%puma-fd-owner-p fd conn handle)
               (connection-close-pending conn)
               (null (puma-connection-handle-write-queue handle)))
      (setf (connection-close-pending conn) nil)
      (%puma-close-handle handle)
      t)))

(defun tcp-write/puma (connection data on-error on-write)
  (declare (type (or null function) on-error on-write))
  (when (connection-closed connection)
    (when on-error (funcall on-error +puma-write-cancelled+))
    (return-from tcp-write/puma nil))
  (let ((handle (await-connection-handle connection)))
    (unless (puma-connection-handle-p handle)
      (when on-error (funcall on-error +puma-write-cancelled+))
      (return-from tcp-write/puma nil))
    (let* ((fd (puma-connection-handle-fd handle))
           (len (length data))
           (wq (puma-connection-handle-write-queue handle)))
      (when (cht-gethash connection *puma-connecting*)
        ;; A send on a socket whose connect is still in flight cannot be
        ;; attempted here.  Linux reports EAGAIN, but FreeBSD returns
        ;; ENOTCONN while the socket is not yet connected, and a relay that
        ;; forwards a client's first bytes to an upstream connection created
        ;; moments earlier hits exactly that window.  Queue the payload; the
        ;; connection is already registered writable, and connect completion
        ;; flushes the queue before ON-CONNECT can add to it.
        (multiple-value-bind (qvec qoff qend)
            (%own-write-tail data 0 len)
          (%puma-queue-append handle qvec qoff qend on-error on-write))
        (return-from tcp-write/puma t))
      (cond
        (wq
         (multiple-value-bind (qvec qoff qend)
             (%own-write-tail data 0 len)
           (%puma-queue-append handle qvec qoff qend on-error on-write))
         t)
        (t
         (let ((scratch (puma-ensure-scratch fd len)))
           (multiple-value-bind (n err)
               (%send-from-vector fd data 0 len scratch)
             (cond
               ((>= n len)
                (when on-write (funcall on-write len))
                t)
               ((>= n 0)
                (multiple-value-bind (qvec qoff qend)
                    (%own-write-tail data n len)
                  (%puma-queue-append handle qvec qoff qend on-error on-write))
                (ignore-errors
                  (cl-puma:puma-modify-socket (ensure-puma) fd fd
                                              (puma-interest t t)))
                t)
               (t
                (cond
                  ((= err cl-pnet-sockets:+eagain+)
                   (multiple-value-bind (qvec qoff qend)
                       (%own-write-tail data 0 len)
                     (%puma-queue-append handle qvec qoff qend on-error on-write))
                   (ignore-errors
                     (cl-puma:puma-modify-socket (ensure-puma) fd fd
                                                 (puma-interest t t)))
                   t)
                  (t
                   (when on-error (funcall on-error (- err)))
                   nil)))))))))))

(defun try-flush-puma-write-queue (fd)
  (declare (type fixnum fd))
  (let ((handle (cht-gethash fd *fd->handle*)))
    (unless handle
      (return-from try-flush-puma-write-queue))
    (unless (puma-connection-handle-p handle)
      (return-from try-flush-puma-write-queue))
    (let ((conn (cht-gethash fd *fd->conn*))
          (wq (puma-connection-handle-write-queue handle)))
      (unless wq
        (unless (%puma-finish-deferred-close fd handle)
          (puma-read-interest-only fd handle))
        (return-from try-flush-puma-write-queue))
      (loop
        (let* ((entry (car wq)))
          (unless (and (listp entry) (numberp (second entry)) (numberp (third entry)))
            (setf (puma-connection-handle-write-queue handle) nil
                  (puma-connection-handle-write-queue-tail handle) nil)
            (unless (%puma-finish-deferred-close fd handle)
              (puma-read-interest-only fd handle))
            (return-from try-flush-puma-write-queue))
          (let* ((data (first entry))
                 (offset (second entry))
                 (len (third entry))
                 (on-error (fourth entry))
                 (on-write (fifth entry))
                 (remaining (- len offset))
                 (scratch (puma-ensure-scratch fd remaining)))
            (multiple-value-bind (n err)
                (%send-from-vector fd data offset remaining scratch)
            (cond
              ((>= n remaining)
               (let ((rest (cdr wq)))
                 (setf (puma-connection-handle-write-queue handle) rest)
                 (unless rest
                   (setf (puma-connection-handle-write-queue-tail handle) nil))
                 (when on-write (funcall on-write len))
                 ;; ON-WRITE can close this connection or replace it on the
                 ;; same descriptor; the rest of the flush belongs to neither.
                 (unless (%puma-fd-owner-p fd conn handle)
                   (return-from try-flush-puma-write-queue))
                 (unless (puma-connection-handle-write-queue handle)
                   (puma-read-interest-only fd handle)
                   (when (and conn (connection-close-pending conn))
                     (setf (connection-close-pending conn) nil)
                     (%puma-close-handle handle)
                     (return-from try-flush-puma-write-queue)))
                 (setf wq (or (puma-connection-handle-write-queue handle) rest))
                 (unless wq (return-from try-flush-puma-write-queue))))
              ((>= n 0)
               (setf (second (car wq)) (+ offset n))
               (return))
              (t
               (cond
                 ((= err cl-pnet-sockets:+eagain+) (return))
                 (t
                  (%puma-queue-clear handle)
                  (puma-read-interest-only fd handle)
                  (when on-error (funcall on-error (- err)))
                  ;; The error may have been a deferred close's last
                  ;; write; finish it now that the queue is empty.
                  (%puma-finish-deferred-close fd handle)
                  (return))))))))))))

;;; ---- TCP connect ----

(defun puma-connect-sock-error (fd)
  (cffi:with-foreign-objects ((errval :int)
                              (errlen :unsigned-int))
    (setf (cffi:mem-ref errval :int) 0
          (cffi:mem-ref errlen :unsigned-int) (cffi:foreign-type-size :int))
    (cl-pnet-sockets:c-getsockopt fd cl-pnet-sockets:+sol-socket+ cl-pnet-sockets:+so-error+ errval errlen)
    (cffi:mem-ref errval :int)))

(defstruct puma-connect-state
  read-cb
  on-connect
  on-error)

(defun fail-puma-connect (connection fd sockerr)
  "Report a failed connect exactly once; succeeds only when it won the race."
  (let ((state (cht-gethash connection *puma-connecting*)))
    (unless state
      (return-from fail-puma-connect nil))
    (cht-remhash connection *puma-connecting*)
    (cond
      ((connection-closed connection)
       nil)
      (t
       (setf (connection-closed connection) t)
       (puma-forget-fd fd)
       (puma-free-scratch fd)
       (let ((h (connection-handle connection)))
         (when (puma-connection-handle-p h)
           (free-recv-buffer (puma-connection-handle-buffer h))))
       (%puma-close-fd fd)
       (let ((on-error (puma-connect-state-on-error state)))
         (when on-error
           (funcall on-error sockerr)))
       t))))

(defun puma-connect-complete (connection fd handle)
  (let ((state (cht-gethash connection *puma-connecting*)))
    (unless state
      (return-from puma-connect-complete nil))
    (cond
      ((connection-closed connection)
       (cht-remhash connection *puma-connecting*)
       nil)
      (t
       (let ((sockerr (puma-connect-sock-error fd)))
         (cond
           ((plusp sockerr)
            ;; FAIL-PUMA-CONNECT consumes the state and reports exactly once;
            ;; removing it here first made that report silently unreachable.
            (fail-puma-connect connection fd sockerr))
           (t
            (cht-remhash connection *puma-connecting*)
            (setf (puma-connection-handle-read-cb handle)
                  (%connection-read-cb (puma-connect-state-read-cb state)))
            (let ((has-writes
                    (not (null (puma-connection-handle-write-queue handle)))))
              (ignore-errors
                (cl-puma:puma-modify-socket
                 (ensure-puma) fd fd (puma-interest t has-writes))))
            ;; Flush data queued while the connect was in flight.  FreeBSD
            ;; reports ENOTCONN for a send on a connecting socket, so
            ;; TCP-WRITE/PUMA queues instead of sending until this point.
            ;; Sending the queue before ON-CONNECT keeps earlier writes ahead
            ;; of whatever that callback submits.
            (when (puma-connection-handle-write-queue handle)
              (try-flush-puma-write-queue fd))
            (when (and (not (connection-closed connection))
                       (%puma-fd-owner-p fd connection handle))
              (let ((on-connect (puma-connect-state-on-connect state)))
                (when on-connect
                  (funcall on-connect connection)))))))))))

(defun perform-puma-connect (conn address port read-cb on-connect on-error)
  (multiple-value-bind (addr addrlen)
      (cl-pnet-sockets:make-sockaddr address port)
    (unless addr
      (setf (connection-closed conn) t)
      (when on-error (funcall on-error -22))
      (return-from perform-puma-connect conn))
    (let ((fd (cl-pnet-sockets:c-socket
               (if (cl-pnet-sockets:ipv6-address-p address)
                   cl-pnet-sockets:+af-inet6+
                   cl-pnet-sockets:+af-inet+)
               cl-pnet-sockets:+sock-stream+
               cl-pnet-sockets:+ipproto-tcp+)))
      (unwind-protect
           (cond
             ((not (cl-pnet-sockets:socket-valid-p fd))
              (setf (connection-closed conn) t)
              (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
              conn)
             (t
              (cl-pnet-sockets:set-nonblocking fd)
              (cl-pnet-sockets:set-tcp-keepalive fd)
              (cl-pnet-sockets:set-tcp-nodelay fd)
              (cl-pnet-sockets:set-tcp-quickack fd)
              (let* ((buf (make-recv-buffer *read-buffer-size*))
                     (read-array (make-array +read-array-initial-size+
                                              :element-type '(unsigned-byte 8)
                                             :fill-pointer t :adjustable t))
                     (handle (make-puma-connection-handle
                              :fd fd :buffer buf :buffer-size *read-buffer-size*
                              :read-cb (%connection-read-cb read-cb)
                              :read-array read-array)))
                (setf (connection-handle conn) handle
                      (cht-gethash fd *fd->conn*) conn
                      (cht-gethash fd *fd->handle*) handle
                      (cht-gethash conn *puma-connecting*)
                      (make-puma-connect-state :read-cb read-cb
                                               :on-connect on-connect
                                               :on-error on-error))
                ;; Connect before registering: a synchronously refused
                ;; connect fails here, never registered, so no stale event can
                ;; outlive it into a reused descriptor.
                (let ((res (cl-pnet-sockets:c-connect fd addr addrlen)))
                  (let ((early (if (< res 0)
                                   (let ((e (cl-pnet-sockets:c-errno)))
                                     ;; EINPROGRESS is "in progress", not an error:
                                     ;; fall through to SO_ERROR (0 while pending).
                                     (if (or (= e 115)   ; Linux
                                             (= e 36)     ; FreeBSD/Darwin
                                             (= e 10035)  ; Windows WSAEWOULDBLOCK
                                             (= e 10036)) ; Windows WSAEINPROGRESS

                                         (puma-connect-sock-error fd)
                                         e))
                                   (puma-connect-sock-error fd))))
                    (declare (ignore res))
                    (cond
                      ((not (zerop early))
                       (fail-puma-connect conn fd (abs early)))
                      ((connection-closed conn)
                       nil)
                      (t
                       (%puma-register-fd fd fd cl-puma:+puma-writable+)))))
              conn))))
      ;; ADDR was allocated before the socket call; free it whether or not
      ;; the descriptor was valid.
      (cffi:foreign-free addr))))

(defun tcp-connect/puma (address port &key read-cb on-connect on-error)
  (let ((conn (%make-connection
               :backend :puma
               :handle nil
               :peer-address (list :address address :port port)
               :on-error on-error)))
    (perform-puma-connect conn address port read-cb on-connect on-error)
    conn))

(defun perform-puma-unix-connect (conn path read-cb on-connect on-error)
  "Connect CONN to the Unix-domain socket at PATH.

CONNECT-UNIX has already done the non-blocking connect; this only installs
the puma handle and lets the ordinary connect-completion path report the
result.  The descriptor is registered writable even when the connect
finished at once, so one code path handles both answers."
  (handler-case
      (multiple-value-bind (fd status)
          (cl-pnet-sockets:connect-unix path)
        (unless fd
          (setf (connection-closed conn) t)
          (when on-error (funcall on-error (or status -22)))
          (return-from perform-puma-unix-connect conn))
        (let* ((buf (make-recv-buffer *read-buffer-size*))
               (read-array (make-array +read-array-initial-size+
                                       :element-type '(unsigned-byte 8)
                                       :fill-pointer t :adjustable t))
               (handle (make-puma-connection-handle
                        :fd fd :buffer buf :buffer-size *read-buffer-size*
                        :read-cb (%connection-read-cb read-cb)
                        :read-array read-array)))
          (setf (connection-handle conn) handle
                (cht-gethash fd *fd->conn*) conn
                (cht-gethash fd *fd->handle*) handle
                (cht-gethash conn *puma-connecting*)
                (make-puma-connect-state :read-cb read-cb
                                         :on-connect on-connect
                                         :on-error on-error))
          (%puma-register-fd fd fd cl-puma:+puma-writable+)
          conn))
    (error ()
      (let ((handle (connection-handle conn)))
        (when (puma-connection-handle-p handle)
          (let ((fd (puma-connection-handle-fd handle)))
            (puma-forget-fd fd)
            (puma-free-scratch fd)
            (free-recv-buffer (puma-connection-handle-buffer handle))
            (%puma-close-fd fd))))
      (setf (connection-closed conn) t)
      (when on-error (funcall on-error -22))
      conn)))

(defun unix-connect/puma (path &key read-cb on-connect on-error)
  "Connect to the Unix-domain socket at PATH, asynchronously."
  (let ((conn (%make-connection
               :backend :puma
               :handle nil
               :peer-address (list :address path :port nil)
               :on-error on-error)))
    (perform-puma-unix-connect conn path read-cb on-connect on-error)
    conn))

(defun %puma-close-handle (handle)
  "Forget HANDLE's fd, free its scratch and receive buffer, close the fd.
Loop thread only; the caller has already decided the write queue is empty."
  (let ((fd (puma-connection-handle-fd handle)))
    (puma-forget-fd fd)
    (puma-free-scratch fd)
    (free-recv-buffer (puma-connection-handle-buffer handle))
    (%puma-close-fd fd)))

(defun %tcp-close/puma-direct (connection)
  (when (connection-closed connection)
    (return-from %tcp-close/puma-direct nil))
  ;; A connect still in flight reports cancellation: without it a close
  ;; beating completion is silence, and the contract is exactly one report
  ;; per request. Established closes never arrive with a state still
  ;; tabled - completion and failure both remove it - and closes without
  ;; on-error report nothing.
  (let ((state (cht-gethash connection *puma-connecting*)))
    (when state
      (cht-remhash connection *puma-connecting*)
      (setf (connection-closed connection) t)
      (let ((handle (connection-handle connection)))
        (when (puma-connection-handle-p handle)
          (%puma-close-handle handle)))
      (let ((on-error (or (puma-connect-state-on-error state)
                          (connection-on-error connection))))
        (when on-error
          (funcall on-error +puma-write-cancelled+)))
      (return-from %tcp-close/puma-direct t)))
  (let ((handle (connection-handle connection)))
    (unless (puma-connection-handle-p handle)
      (setf (connection-closed connection) t)
      (return-from %tcp-close/puma-direct t))
    (let* ((fd (puma-connection-handle-fd handle))
           (wq (puma-connection-handle-write-queue handle)))
      (setf (connection-closed connection) t)
      (cond
        ((null wq)
         (%puma-close-handle handle))
        (t
         (setf (connection-close-pending connection) t)))))
  nil)

(defun tcp-close/puma (connection)
  "Close CONNECTION, on its loop's thread when one is running elsewhere.

Freeing the receive buffer from a foreign thread while the loop is reading
into it is a use-after-free; the queue serializes the two."
  (if (%puma-on-loop-thread-p)
      (%tcp-close/puma-direct connection)
      (progn
        (puma-call-on-loop (lambda () (%tcp-close/puma-direct connection)))
        t)))


;;; ---- UDP ----

(defun %puma-register-udp (fd)
  (let ((handle (make-puma-udp-handle
                 :fd fd
                 :read-array (make-array +read-array-initial-size+
                                          :element-type '(unsigned-byte 8)
                                         :fill-pointer t :adjustable t))))
    (setf (cht-gethash fd *fd->conn*) (%make-connection :backend :puma :handle handle)
          (cht-gethash fd *fd->handle*) handle)
    (%puma-register-fd fd fd cl-puma:+puma-readable+)
    (list :puma t :fd fd :type :udp :handle handle)))

(defun udp-listen/puma (address port &key reuseport)
  ;; The descriptor belongs to this function until %puma-register-udp takes
  ;; it, and exactly one close happens on every path out. Ownership moves by
  ;; rebinding FD to NIL, which is what the cleanup tests: an unbound-name
  ;; check would not, since FD is never unbound, only rebound. The earlier
  ;; shape closed inside the failure branches AND again in the cleanup, so a
  ;; refused bind closed the descriptor twice - and the second close can land
  ;; on an unrelated descriptor the caller opened in between.
  (let ((fd (cl-pnet-sockets:c-socket
             (if (cl-pnet-sockets:ipv6-address-p address)
                 cl-pnet-sockets:+af-inet6+
                 cl-pnet-sockets:+af-inet+)
             cl-pnet-sockets:+sock-dgram+
             cl-pnet-sockets:+ipproto-udp+)))
    (unless (cl-pnet-sockets:socket-valid-p fd)
      (return-from udp-listen/puma nil))
    (unwind-protect
         (progn
           ;; No SO_REUSEADDR: a datagram socket has no TIME_WAIT to wait
           ;; out, and on Linux the option lets a second UDP socket bind a
           ;; live port and take half its datagrams, so a duplicate server
           ;; would look healthy and hear nothing.  Sharing a port is asked
           ;; for with :REUSEPORT, and only then.
           (when (and reuseport
                      (not (cl-pnet-sockets:set-reuseport fd)))
             ;; No sharing option here: bound alone this socket could never
             ;; join a group. The cleanup closes FD, still unregistered.
             (return-from udp-listen/puma nil))
           (multiple-value-bind (addr len)
               (cl-pnet-sockets:make-sockaddr address port)
             (unless addr
               (return-from udp-listen/puma nil))
             (unwind-protect
                  (cond
                    ((< (cl-pnet-sockets:c-bind fd addr len) 0)
                     (return-from udp-listen/puma nil))
                    (t
                     (cl-pnet-sockets:set-nonblocking fd)
                     (prog1
                         (%puma-register-udp fd)
                       ;; Registered: the handle owns the descriptor now and
                       ;; closes it through udp-close, so the cleanup must not.
                       (setf fd nil))))
                (cffi:foreign-free addr))))
      (when fd
        (cl-pnet-sockets:c-close fd)))))

(defun udp-client/puma (address port)
  (declare (ignore port))
  (let ((fd (cl-pnet-sockets:c-socket
             (if (cl-pnet-sockets:ipv6-address-p address)
                 cl-pnet-sockets:+af-inet6+
                 cl-pnet-sockets:+af-inet+)
             cl-pnet-sockets:+sock-dgram+
             cl-pnet-sockets:+ipproto-udp+)))
    (unless (cl-pnet-sockets:socket-valid-p fd)
      (return-from udp-client/puma nil))
    (cl-pnet-sockets:set-nonblocking fd)
    (%puma-register-udp fd)))

(defun puma-udp-recv-one (fd callback)
  (let* ((handle (cht-gethash fd *fd->handle*))
         (read-array (when (puma-udp-handle-p handle)
                       (puma-udp-handle-read-array handle))))
    (unless read-array
      (return-from puma-udp-recv-one nil))
    (let ((batch (or (puma-udp-handle-batch handle)
                     (let ((b (make-udp-recv-batch (or (puma-udp-handle-batch-size handle) *udp-recv-batch-size*)
                                                    (or (puma-udp-handle-batch-buffer-size handle) *udp-recv-buffer-size*))))
                       (setf (puma-udp-handle-batch handle) b)
                       b))))
      (block drain
        (loop
          ;; One recvmmsg delivers up to COUNT datagrams, each with its own
          ;; peer address; the callback still sees one datagram per call, in
          ;; the order the socket held them.
          (let ((n (udp-recv-batch-receive batch fd)))
            (when (<= n 0)
              (return-from drain))
            (let ((msgs (udp-recv-batch-msgs batch))
                  (buffers (udp-recv-batch-buffers batch)))
              (if (puma-udp-handle-batch-mode handle)
                  ;; Batch mode: one callback per recvmmsg, with a list of
                  ;; (OCTETS ADDRESS) pairs in wire order.
                  (let ((group '()))
                    (dotimes (i n)
                      (push (list (recv-view
                                   (aref buffers i)
                                   (cl-pnet-sockets:mmsg-length (aref msgs i)))
                                  (deliver-peer-address-cached
                                   (let ((h (cht-gethash fd *fd->handle*)))
                                     (if (puma-udp-handle-p h)
                                         (puma-udp-handle-shared h)
                                         nil))
                                   (cl-pnet-sockets:mmsg-peer (aref msgs i))))
                            group))
                    (funcall callback (nreverse group)))
                  (dotimes (i n)
                    (let ((len (cl-pnet-sockets:mmsg-length (aref msgs i))))
                      (ensure-read-array-capacity read-array len)
                      (copy-recv-into read-array (aref buffers i) len)
                      (funcall callback read-array
                               (deliver-peer-address
                                (let ((h (cht-gethash fd *fd->handle*)))
                                  (if (puma-udp-handle-p h)
                                      (puma-udp-handle-shared h)
                                      nil))
                                (cl-pnet-sockets:mmsg-peer (aref msgs i)))))
                    ;; The callback may have closed the socket, which frees the
                    ;; batch we hold.  Stop before touching it again; a
                    ;; descriptor reused by a new socket names a different
                    ;; handle.
                    (unless (eq (cht-gethash fd *fd->handle*) handle)
                      (return-from drain))))
              ;; A batch-mode callback closes the socket the same way.
              (unless (eq (cht-gethash fd *fd->handle*) handle)
                (return-from drain)))
            (when (< n (udp-recv-batch-count batch))
              (return-from drain))))))))

(defun udp-recv/puma (socket callback &optional shared batch batch-size buffer-size)
  (let ((fd (getf socket :fd)))
    (when fd
      ;; Both entries together, so a re-registration rewrites the mode with
      ;; the callback and delivery can never pair a new callback with a stale
      ;; mode.
      (setf (cht-gethash fd *udp-recv-callbacks*) callback
            (cht-gethash fd *udp-recv-shared*) shared)
      (let ((handle (cht-gethash fd *fd->handle*)))
        (when (puma-udp-handle-p handle)
          (setf (puma-udp-handle-shared handle) shared
                (puma-udp-handle-batch-mode handle) batch)
          (when batch-size
            (setf (puma-udp-handle-batch-size handle) batch-size))
          (when buffer-size
            (setf (puma-udp-handle-batch-buffer-size handle) buffer-size))
          (let ((old (puma-udp-handle-batch handle)))
            (when (and old
                       (or (/= (udp-recv-batch-count old)
                               (or batch-size *udp-recv-batch-size*))
                           (/= (udp-recv-batch-buffer-size old)
                               (or buffer-size *udp-recv-buffer-size*))))
              ;; The loop may be inside PUMA-UDP-RECV-ONE with this batch
              ;; in a local; free it on the loop's thread so it cannot be
              ;; pulled from under that read.
              (puma-call-on-loop (lambda () (free-udp-recv-batch old)))
              (setf (puma-udp-handle-batch handle) nil))))
      (ignore-errors
        (cl-puma:puma-modify-socket (ensure-puma) fd fd cl-puma:+puma-readable+)))))
  socket)

(defun %puma-udp-send-buffer (socket)
  "The staging buffer of SOCKET's small-datagram send, allocated on demand.

It lives on the socket's PUMA-UDP-HANDLE, not on the socket plist the
callers pass around: that plist is not stored anywhere, so a SETF of a
fresh key there reached the caller's variable only and every datagram
allocated (and leaked) a 64 KiB buffer.  NIL when SOCKET has no handle."
  (let ((handle (getf socket :handle)))
    (when (puma-udp-handle-p handle)
      (or (puma-udp-handle-send-buf handle)
          (setf (puma-udp-handle-send-buf handle)
                (cffi:foreign-alloc :char :count 65535))))))

(defun udp-send/puma (socket data address on-error)
  (when (null (getf socket :fd))
    (when on-error (funcall on-error +puma-write-cancelled+))
    (return-from udp-send/puma nil))
  (let* ((fd (getf socket :fd))
         (len (length data)))
    (if (> len 65535)
        (let ((buf (cffi:foreign-alloc :char :count len)))
          (unless buf
            (when on-error (funcall on-error -12))
            (return-from udp-send/puma nil))
          (unwind-protect
               (progn
                 (%puma-copy-octets-to-foreign data buf len)
                 (let* ((dest-cell (acquire-sockaddr))
                        (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                                 (getf address :address)
                                                                 (getf address :port))))
                   (when (zerop dest-len)
                     (release-sockaddr dest-cell)
                     (when on-error (funcall on-error -22))
                     (return-from udp-send/puma nil))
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
            (cffi:foreign-free buf)))
        (let ((buf (%puma-udp-send-buffer socket)))
          (unless buf
            (when on-error (funcall on-error -12))
            (return-from udp-send/puma nil))
          (unwind-protect
               (progn
                 (%puma-copy-octets-to-foreign data buf len)
                 (let* ((dest-cell (acquire-sockaddr))
                        (dest-len (cl-pnet-sockets:sockaddr-fill (car dest-cell)
                                                                 (getf address :address)
                                                                 (getf address :port))))
                   (when (zerop dest-len)
                     (release-sockaddr dest-cell)
                     (when on-error (funcall on-error -22))
                     (return-from udp-send/puma nil))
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
            ;; buf is reused, do not free
            nil)))))

(defun udp-send-batch/puma (socket items on-error)
  "Answer ITEMS with one sendmmsg.  ITEMS are (VECTOR ADDRESS) pairs.

A batch of one goes through the single send, which is pooled and
allocates nothing - the same reasoning as the libev twin."
  (when (null (getf socket :fd))
    (when on-error (funcall on-error +puma-write-cancelled+))
    (return-from udp-send-batch/puma nil))
  (if (= (length items) 1)
      (if (udp-send/puma socket (first (first items)) (second (first items)) on-error)
          1
          0)
      (udp-send-batch-now (getf socket :fd) items #'%puma-copy-octets-to-foreign on-error)))

(defun %udp-close/puma-direct (socket)
  (let ((fd (getf socket :fd))
        (handle (getf socket :handle)))
    (when (puma-udp-handle-p handle)
      (let ((hfd (puma-udp-handle-fd handle)))
        (when (puma-udp-handle-batch handle)
          (free-udp-recv-batch (puma-udp-handle-batch handle))
          (setf (puma-udp-handle-batch handle) nil))
        (let ((sb (puma-udp-handle-send-buf handle)))
          (when sb
            (cffi:foreign-free sb)
            (setf (puma-udp-handle-send-buf handle) nil)))
        (when fd
          (setf (getf socket :fd) nil))
        (when hfd
          (puma-forget-fd hfd)
          (%puma-close-fd hfd)))))
  nil)

(defun udp-close/puma (socket)
  "Close SOCKET; free its receive batch on the loop's thread when one runs.
The batch is read by PUMA-UDP-RECV-ONE on the loop thread, so freeing it from
a foreign thread is a use-after-free."
  (if (%puma-on-loop-thread-p)
      (%udp-close/puma-direct socket)
      (progn
        (puma-call-on-loop (lambda () (%udp-close/puma-direct socket)))
        nil)))

;;; ---- timers ----

(defun %puma-wake-loop ()
  (when (puma-for-thread)
    (cl-puma:puma-wake (puma-for-thread))))

(defun %puma-wake-loop-for (key)
  "Wake the loop that owns KEY, from any thread. A timer stop may come from
a thread that does not own the loop it is stopping."
  (let ((puma (cht-gethash key *pumas*)))
    (when puma (cl-puma:puma-wake puma))))

(defun %puma-active-timer-count ()
  (let ((heap (cht-gethash (puma-current-key) *puma-timer-heaps*)))
    (if heap (puma-timer-heap-count heap) 0)))

(declaim (inline puma-next-timeout-ms))
(defun puma-next-timeout-ms ()
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  #+sbcl (declare (values (integer 0 #.most-positive-fixnum)))
  (let ((heap (puma-timer-heap-for (puma-current-key))))
    (bt:with-lock-held ((puma-timer-heap-lock heap))
      (let ((timer (%timer-heap-peek heap)))
        (cond
          ((null timer) -1)
          (t
           (let ((delta (- (puma-timer-expiry timer)
                           (get-internal-real-time))))
             (if (plusp delta)
                 (max 0 (floor (* delta 1000)
                               internal-time-units-per-second))
                 0))))))))

(defun puma-run-due-timers ()
  "Run timers that are due. Callbacks are invoked on the loop thread, and
only the loop that owns a heap walks it."
  (let ((heap (puma-timer-heap-for (puma-current-key)))
        (due nil)
        (now (get-internal-real-time)))
    (bt:with-lock-held ((puma-timer-heap-lock heap))
      (loop
        (let ((timer (%timer-heap-peek heap)))
          (when (or (null timer)
                    (> (puma-timer-expiry timer) now))
            (return))
          (push (%timer-heap-pop heap) due))))
    (dolist (timer (nreverse due))
      (let ((cb (puma-timer-callback timer)))
        (when cb
          (handler-case
              (call-in-loop-callback cb)
            (error (e)
              (format *error-output* "~&cl-pnet puma timer error: ~A~%" e)
              (finish-output *error-output*)))))
      (when (plusp (or (puma-timer-repeat timer) 0))
        (setf (puma-timer-expiry timer)
              (+ (get-internal-real-time)
                 (floor (* (puma-timer-repeat timer)
                           internal-time-units-per-second))))
        (bt:with-lock-held ((puma-timer-heap-lock heap))
          (unless (puma-timer-cancelled timer)
            (%timer-heap-push heap timer)))))
    (values)))

(defun call-in-loop-callback (thunk)
  "Call THUNK as a loop callback, so stop from inside it is honored."
  (let ((*puma-loop-callback-thread* (bt:current-thread)))
    (unwind-protect (funcall thunk)
      (setf *puma-loop-callback-thread* nil))))

(defun timer-start/puma (timeout repeat callback)
  "Start a timer. Safe from any thread; the loop recomputes its deadline.
The timer belongs to the worker that starts it, and only that worker's loop
will run it."
  (let* ((owner (puma-current-key))
         (timer (make-puma-timer
                 :id (incf *puma-timer-id*)
                 :expiry (+ (get-internal-real-time)
                            (floor (* timeout internal-time-units-per-second)))
                 :repeat (or repeat 0)
                 :callback callback
                 :owner owner))
         (heap (puma-timer-heap-for owner)))
    (bt:with-lock-held ((puma-timer-heap-lock heap))
      (%timer-heap-push heap timer))
    (%puma-wake-loop-for owner)
    timer))

(defun timer-stop/puma (timer)
  "Stop TIMER if it is still live, from any thread."
  (when (puma-timer-p timer)
    (let* ((owner (puma-timer-owner timer))
           (heap (and owner (cht-gethash owner *puma-timer-heaps*))))
      (when heap
        (bt:with-lock-held ((puma-timer-heap-lock heap))
          ;; Set the flag even when the timer has already been popped for
          ;; dispatch: the loop checks it before re-inserting a repeating
          ;; timer, and a stop during the callback must win that check.
          (setf (puma-timer-cancelled timer) t)
          (let ((index (puma-timer-heap-index timer)))
            (when (>= index 0)
              (%timer-heap-remove heap index)))))
      (when owner
        (%puma-wake-loop-for owner))))
  nil)

;;; ---- signals ----
;;;
;;; Linux signalfd keeps signals in the same epoll as sockets. Other platforms
;;; are explicitly unsupported here rather than faking a signal watcher.

(defvar *puma-signal-callbacks* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Signal fd -> callback for Linux signalfd-backed signal registration.")

#+(or linux)
(cffi:defcfun ("signalfd" c-signalfd) :int
  (fd :int)
  (mask :pointer)
  (flags :int))

#+(or linux)
(cffi:defcfun ("sigemptyset" c-sigemptyset) :int
  (set :pointer))

#+(or linux)
(cffi:defcfun ("sigaddset" c-sigaddset) :int
  (set :pointer)
  (signal-number :int))

#+(or linux)
(cffi:defcfun ("sigprocmask" c-sigprocmask) :int
  (how :int)
  (set :pointer)
  (oldset :pointer))



(defvar *puma-wanted-signal-blocks* nil
  "Signums the loop thread must keep blocked, under *PUMA-REGISTRY-LOCK*.")
(defvar *puma-signal-unblocks* nil
  "Signums the loop thread must stop blocking, under *PUMA-REGISTRY-LOCK*.")
(defvar *puma-signal-mask-dirty* nil
  "T when the loop thread's mask no longer matches the wanted set.")
(defvar *puma-signal-numbers* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Signal fd -> signum, so stop knows which mask bit it owns.")

(defun %puma-signal-unsupported (signum)
  (declare (ignore signum))
  (error "cl-pnet puma backend: signal-start is Linux-only on this platform"))

#+(or linux)
(progn
  (defun %puma-sigset-add (ptr signum)
    "Set SIGNUM's bit in the 128-byte mask at PTR."
    (let ((bit (1- signum)))
      (setf (cffi:mem-ref ptr :uint8 (floor bit 8))
            (logior (cffi:mem-ref ptr :uint8 (floor bit 8))
                    (ash 1 (mod bit 8))))))

  (defun %puma-block-signal-now (signum)
    "Block SIGNUM on the calling thread, additively."
    (cffi:with-foreign-object (set :unsigned-long 16)
      (dotimes (i 16)
        (setf (cffi:mem-aref set :unsigned-long i) 0))
      (%puma-sigset-add set signum)
      (c-sigprocmask 0 set (cffi:null-pointer)))
    nil)

  (defun %puma-unblock-signal-now (signum)
    "Stop blocking SIGNUM on the calling thread, keeping other bits."
    (cffi:with-foreign-objects ((cur :unsigned-long 16)
                                (newset :unsigned-long 16))
      (c-sigprocmask 0 (cffi:null-pointer) cur)
      (dotimes (i 16)
        (setf (cffi:mem-aref newset :unsigned-long i)
              (cffi:mem-aref cur :unsigned-long i)))
      (let ((bit (1- signum))
            (byte (floor (1- signum) 8)))
        (setf (cffi:mem-ref newset :uint8 byte)
              (logandc2 (cffi:mem-ref newset :uint8 byte)
                        (ash 1 (mod bit 8)))))
      (c-sigprocmask 2 newset (cffi:null-pointer)))
    nil)

  (defun %puma-apply-signal-mask ()
    "Bring the loop thread's mask to the wanted set. Runs on the loop
thread when registrations changed it; the per-iteration cost is the
dirty check at the top of the loop."
    (let (wanted unblocks)
      (bt:with-lock-held (*puma-registry-lock*)
        (setf wanted *puma-wanted-signal-blocks*
              unblocks *puma-signal-unblocks*
              *puma-signal-unblocks* nil
              *puma-signal-mask-dirty* nil))
      (when wanted
        (cffi:with-foreign-object (set :unsigned-long 16)
          (dotimes (i 16)
            (setf (cffi:mem-aref set :unsigned-long i) 0))
          (dolist (s wanted)
            (%puma-sigset-add set s))
          (c-sigprocmask 0 set (cffi:null-pointer))))
      (dolist (s unblocks)
        (%puma-unblock-signal-now s)))
    nil)

  (cffi:defcfun ("read" c-signal-read) :int
    (fd :int)
    (buf :pointer)
    (count :unsigned-long))

  (defun %puma-drain-signal (fd)
    "Read one signalfd_siginfo off FD. A signalfd stays readable until
drained, so skipping this spins the loop invoking the callback for a
single signal."
    (cffi:with-foreign-object (info :unsigned-long 16)
      (c-signal-read fd info 128))
    nil))

(defun perform-puma-signal-start (signum callback)
  #+(or linux)
  (let ((set (cffi:foreign-alloc :unsigned-long :count 16)))
    (unwind-protect
         (progn
           (c-sigemptyset set)
           (c-sigaddset set signum)
           (let ((fd (c-signalfd -1 set
                                 (logior #x800 #x80000))))
             (when (>= fd 0)
               (setf (cht-gethash fd *puma-signal-callbacks*) callback
                     (cht-gethash fd *puma-signal-numbers*) signum)
               (%puma-register-fd fd fd cl-puma:+puma-readable+)
               ;; signalfd only reports what is blocked: without this the
               ;; kernel takes the disposition instead and nothing arrives.
               ;; The registering thread blocks now; the loop thread picks
               ;; the wanted set up on its next iteration.
               (bt:with-lock-held (*puma-registry-lock*)
                 (pushnew signum *puma-wanted-signal-blocks*)
                 (setf *puma-signal-mask-dirty* t))
               (%puma-block-signal-now signum)
               (%puma-wake-loop)
               (list :puma t :fd fd :type :signal))))
      (cffi:foreign-free set)))
  #-(or linux)
  (%puma-signal-unsupported signum))

(defun signal-start/puma (signum callback)
  (perform-puma-signal-start signum callback))

(defun signal-stop/puma (handle)
  (let ((fd (getf handle :fd)))
    (when fd
      (let ((signum (cht-gethash fd *puma-signal-numbers*)))
        (cht-remhash fd *puma-signal-callbacks*)
        (cht-remhash fd *puma-signal-numbers*)
        (puma-forget-fd fd)
        (%puma-close-fd fd)
        (when signum
          ;; Owned while another fd watches the same signum: the bit stays.
          (unless (let ((owned nil))
                    (cht-maphash (lambda (other-fd other)
                                   (declare (ignore other-fd))
                                   (when (eql other signum) (setf owned t)))
                                 *puma-signal-numbers*)
                    owned)
            (bt:with-lock-held (*puma-registry-lock*)
              (setf *puma-wanted-signal-blocks*
                    (remove signum *puma-wanted-signal-blocks*))
              (pushnew signum *puma-signal-unblocks*)
              (setf *puma-signal-mask-dirty* t))
            #+(or linux) (%puma-unblock-signal-now signum)
            (%puma-wake-loop)))))
  nil))

;;; ---- event loop ----

(declaim (inline %puma-event-process))
(defun %puma-event-process ()
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  (let ((puma (puma-for-thread)))
    (declare (type cl-puma:puma puma))
    (let ((count (cl-puma:event-count puma)))
      (declare (type fixnum count))
      (loop for index of-type fixnum from 0 below count
            for fd = (cl-puma:puma-event-token puma index)
            for revents = (cl-puma:puma-event-revents puma index)
            do (%puma-dispatch-event fd revents)))))

(defparameter *puma-error-max-lines* 25
  "Physical line budget for one puma dispatch error report, condition included.
A frame that prints a connection structure used to be thousands of lines long,
which buried every other message in the journal. The report keeps the lines
nearest the failure and nearest the event loop and elides the middle.")

(defparameter *puma-error-max-line-length* 240
  "Character budget for one reported line.
The backtrace printer writes a frame's arguments, and a connection argument
carries its whole receive buffer. Long lines are elided in the middle so the
function name and the shape of the argument stay readable.")

(defun %elide-middle (string limit)
  "Return STRING, shortened to at most LIMIT characters if it is longer.
The beginning and the end are kept and the middle becomes an ellipsis, so a
long vector still shows that it is a vector without printing all of it."
  (if (<= (length string) limit)
      string
      (let* ((marker "...")
             (keep (max 0 (- limit (length marker))))
             (head (ceiling keep 2))
             (tail (- keep head)))
        (concatenate 'string
                     (subseq string 0 head)
                     marker
                     (subseq string (- (length string) tail))))))

(defun %split-lines (text)
  "Split TEXT at newlines, dropping empty lines.
The backtrace printer pretty-prints frame arguments, so one frame is often
several physical lines; the report budget counts those, not frames."
  (let ((lines '())
        (start 0))
    (loop for i from 0 below (length text)
          when (char= (char text i) #\Newline)
            do (let ((line (subseq text start i)))
                 (unless (zerop (length line))
                   (push line lines)))
               (setf start (1+ i)))
    (let ((line (subseq text start)))
      (unless (zerop (length line))
        (push line lines)))
    (nreverse lines)))

(defun %cap-lines (lines limit)
  "Return LINES, cut to at most LIMIT entries if it is longer.
The first and last entries are kept and the omitted middle becomes one line
saying how many lines are missing. LIMIT counts that marker, so a report is
never wider than LIMIT physical lines."
  (let ((count (length lines)))
    (if (<= count limit)
        lines
        (let* ((keep (max 0 (1- limit)))
               (head (ceiling keep 2))
               (tail (- keep head)))
          (append (subseq lines 0 head)
                  (list (format nil "   ... ~D lines omitted ..."
                                (- count head tail)))
                  (subseq lines (- count tail)))))))

(defun %puma-error-report-lines (condition)
  "The lines a puma dispatch error writes: the condition and its backtrace.
The backtrace is requested wider than the report and then capped, so the
lines nearest the event loop can be kept as well as the ones nearest the
failure. Printing is bounded per line and in total: an error used to put the
whole connection, receive buffer included, into the journal."
  (let ((*print-length* 8)
        (*print-level* 4)
        (*print-circle* t)
        (lines nil))
    (flet ((add (line)
             (push (%elide-middle line *puma-error-max-line-length*) lines)))
      (add (format nil "cl-pnet puma socket error: ~A" condition))
      #+sbcl
      (dolist (frame (sb-debug:list-backtrace :count 60))
        (dolist (line (%split-lines (format nil "   ~A" frame)))
          (add line)))
      (%cap-lines (nreverse lines) *puma-error-max-lines*))))

(defun %report-puma-dispatch-error (condition)
  "Write a bounded report for CONDITION to *ERROR-OUTPUT*.
The caller wraps this in IGNORE-ERRORS: a broken error stream must not skip
the RETURN-FROM that keeps the condition from unwinding through the loop."
  (dolist (line (%puma-error-report-lines condition))
    (format *error-output* "~&~A~%" line))
  (finish-output *error-output*))

(defun %puma-close-hung-up (fd conn handle)
  "Close a connection whose socket reported EPOLLHUP.

EPOLLHUP means the peer is gone in both directions, and epoll reports it
whether or not any interest is registered.  Reading the end and clearing
the interest therefore does not retire the descriptor: the next wait
returns the same event, the loop reads EOF again, and one core per worker
is pinned on a socket that can never carry anything.  Flush once so bytes
still queued report their ON-ERROR, then close the handle."
  (when (%puma-fd-owner-p fd conn handle)
    (when (and (puma-connection-handle-p handle)
               (puma-connection-handle-write-queue handle))
      (try-flush-puma-write-queue fd))
    ;; Flushing runs write callbacks, which can close this connection and
    ;; let another take its descriptor before we get back here.
    (when (and (puma-connection-handle-p handle)
               (%puma-fd-owner-p fd conn handle))
      (setf (connection-closed conn) t
            (connection-close-pending conn) nil)
      (%puma-close-handle handle))))

(defun %puma-dispatch-event (fd revents)
  (declare (type fixnum fd revents))
  (let ((wake-fd (cl-puma:puma-wake-read-fd (puma-for-thread))))
    (cond
      ((eq fd wake-fd)
       (cl-puma:puma-drain-wake (puma-for-thread)))
      ((cht-gethash fd *fd->listeners*)
       (%puma-dispatch-listener fd))
      ((cht-gethash fd *udp-recv-callbacks*)
       (let ((cb (cht-gethash fd *udp-recv-callbacks*)))
         (when cb
           (handler-case (puma-udp-recv-one fd cb)
             (error (e)
               (format *error-output* "~&cl-pnet puma udp error: ~A~%" e)
               (finish-output *error-output*))))))
      ((cht-gethash fd *puma-signal-callbacks*)
       (let ((cb (cht-gethash fd *puma-signal-callbacks*)))
         (when cb
           #+(or linux) (%puma-drain-signal fd)
           (call-in-loop-callback (lambda () (funcall cb))))))
      ((cht-gethash fd *puma-fd-watchers*)
       (let ((w (cht-gethash fd *puma-fd-watchers*)))
         (when w (%puma-dispatch-fd-watcher w revents))))
      ((cht-gethash fd *fd->conn*)
       (let ((conn (cht-gethash fd *fd->conn*))
             (handle (cht-gethash fd *fd->handle*)))
         (when (cht-gethash conn *puma-connecting*) nil)
         (cond
           ((puma-connection-handle-p handle)
            (let ((*puma-current-connection* conn))
              ;; HANDLER-CASE unwinds before its handler runs, so a
              ;; LIST-BACKTRACE there shows the frames after the error has
              ;; already left the socket code and is useless. HANDLER-BIND
              ;; runs before the unwind, so the frames it prints are the ones
              ;; that failed. RETURN-FROM then leaves the dispatch instead of
              ;; letting the condition continue outward, which is what the
              ;; old HANDLER-CASE did.
              (block puma-dispatch-error
                (handler-bind ((error (lambda (c)
                                        ;; Logging must not be able to skip
                                        ;; the RETURN-FROM: a broken error
                                        ;; stream would otherwise let the
                                        ;; condition continue outward and
                                        ;; take the loop down.
                                        (ignore-errors
                                          (%report-puma-dispatch-error c))
                                        (return-from puma-dispatch-error nil))))
                  (if (cht-gethash conn *puma-connecting*)
                      ;; A connecting socket's outcome is known on any event:
                      ;; a refusal arrives as error/hangup, often with no
                      ;; writable bit, so waiting for writable loses it.
                      (when (or (logtest revents cl-puma:+puma-readable+)
                                (logtest revents cl-puma:+puma-writable+)
                                (logtest revents cl-puma:+puma-error+)
                                (logtest revents cl-puma:+puma-hangup+))
                        (puma-connect-complete conn fd handle))
                      (progn
                        (when (or (logtest revents cl-puma:+puma-readable+)
                                  (logtest revents cl-puma:+puma-error+)
                                  (logtest revents cl-puma:+puma-hangup+))
                          (%puma-notify-read conn handle))
                        (when (logtest revents cl-puma:+puma-writable+)
                          (when (%puma-fd-owner-p fd conn handle)
                            (try-flush-puma-write-queue fd)))
                        (when (logtest revents cl-puma:+puma-hangup+)
                          (when (%puma-fd-owner-p fd conn handle)
                            (%puma-close-hung-up fd conn handle)))))))))
           (t nil))))
      (t
       (ignore-errors (cl-puma:puma-remove-socket (ensure-puma) fd))))))

(defun event-loop-run/puma ()
  (declare (optimize (speed 3) (safety 0) (debug 0)))
  ;; Per-thread: allow multiple threads to run the loop simultaneously.
  (ensure-puma)
  nil
  (finish-output *error-output*)
  (let ((current (bt:current-thread))
        (was nil)
        (was-thread nil)
        (stop-already-requested nil))
    (bt:with-lock-held (*puma-loop-state-lock*)
      ;; Refuse a second concurrent run on the singular shared loop, like the
      ;; libev and libuv backends: two threads inside one multiplexer corrupt
      ;; its state. Per-thread builds give every thread its own loop and have
      ;; nothing to refuse.
      (when (and (not *per-thread-loops-p*)
                 (puma-loop-running-p)
                 (puma-loop-thread)
                 (not (eq (puma-loop-thread) current)))
        (error "CL-PNET:EVENT-LOOP-RUN entered while the puma event loop is already running on another thread. The loop is singular per process."))
      (when (and (puma-loop-running-p)
                 (puma-loop-thread)
                 (not (bt:thread-alive-p (puma-loop-thread))))
        (setf (puma-loop-running-p) nil
              (puma-loop-thread) nil
              (puma-stop-requested-p) nil))
      (setf was (puma-loop-running-p)
            was-thread (puma-loop-thread)
            stop-already-requested (puma-stop-requested-p)
            (puma-loop-thread) current
            (puma-loop-running-p) t
            (puma-stop-requested-p) nil))
    (if stop-already-requested
        (bt:with-lock-held (*puma-loop-state-lock*)
          (setf (puma-stop-requested-p) nil
                (puma-loop-running-p) was
                (puma-loop-thread) was-thread))
        (unwind-protect
             (progn
               (%run-loop-start-hooks)
               (loop
                 (when *puma-signal-mask-dirty*
                   (%puma-apply-signal-mask))
                 (let ((timeout (puma-next-timeout-ms)))
                   (declare (type (integer -1) timeout))
                   (let ((n (cl-puma:puma-poll (puma-for-thread) timeout)))
                     (declare (ignore n))
                     (%puma-event-process)
                     (puma-run-due-timers)
                     (%puma-run-foreign-queue)
                     (%puma-run-key-fires)
                     (when (puma-stop-requested-p)
                       (return))))))
          (bt:with-lock-held (*puma-loop-state-lock*)
            (setf (puma-stop-requested-p) nil
                  (puma-loop-running-p) was
                  (puma-loop-thread) was-thread))))))

(defun event-loop-run-once/puma ()
  "Run the puma event loop once (non-blocking)."
  (let ((n (cl-puma:puma-poll (ensure-puma) 0)))
    (declare (ignore n))
    (%puma-event-process)
    (puma-run-due-timers)
    (%puma-run-key-fires)))

(defun event-loop-stop/puma ()
  (let ((current (bt:current-thread)))
    (cond
      ((eq *puma-loop-callback-thread* current)
       (bt:with-lock-held (*puma-loop-state-lock*)
         (setf (puma-stop-requested-p) t)))
      ((eq (puma-loop-thread) current)
       (bt:with-lock-held (*puma-loop-state-lock*)
         (when (eq (puma-loop-thread) current)
           (setf (puma-stop-requested-p) t))))
      (t
       (let ((armed nil))
         ;; Arm the flag only while a loop still claims the state.  Checking
         ;; and setting under the same lock as event-loop-run's cleanup makes
         ;; it impossible for a late stop to leave a stale request for the
         ;; next run.
         (bt:with-lock-held (*puma-loop-state-lock*)
           (when (or (puma-loop-running-p) (puma-loop-thread))
             (setf (puma-stop-requested-p) t
                   armed t)))
         (when armed
           (ensure-puma)
           nil
           (finish-output *error-output*)
           (cl-puma:puma-wake (puma-for-thread))
           ;; One wake is a hint, not a delivery: repeat until the loop has
           ;; actually stopped, like the libuv backend does.
           (loop repeat 200
                 while (bt:with-lock-held (*puma-loop-state-lock*)
                         (and (or (puma-loop-running-p) (puma-loop-thread))
                              (puma-stop-requested-p)))
                 do (sleep 0.01)
                    (when (bt:with-lock-held (*puma-loop-state-lock*)
                            (and (or (puma-loop-running-p) (puma-loop-thread))
                                 (puma-stop-requested-p)))
                      (ensure-puma)
                      (cl-puma:puma-wake (puma-for-thread)))))))))
  (values))


;;; ---- loop tasks and watched fds ----

(defun %loop-fire/puma (thunk)
  "Queue THUNK for the running loop and wake it; NIL when no loop runs."
  (when (puma-loop-running-p)
    (bt:with-lock-held (*puma-foreign-lock*)
      (push thunk *puma-foreign-queue*))
    (%puma-wake-loop-forward)
    t))

;;; Per-key loop tasks.  The foreign queue above is global - any loop may
;;; drain it - which is fine for closes but not for a completion that must
;;; run on the loop that owns a connection.  These queues are keyed by the
;;; same value CURRENT-LOOP returns.

(defvar *puma-key-fire-queues* (cl-cht:make-cht :test 'eq :mode :sharded)
  "loop key -> (HEAD . TAIL) of thunks waiting for that loop.")
(defvar *puma-key-fire-lock* (bt:make-lock "puma-key-fires"))

(defun %current-loop/puma ()
  "The loop key this thread uses: its thread in per-thread mode, :SHARED
otherwise."
  (puma-current-key))

(defun %loop-fire-on/puma (key thunk)
  "Queue THUNK for KEY's loop and wake it; NIL when KEY has no running loop."
  (when (cht-gethash key *puma-loop-running-table*)
    (bt:with-lock-held (*puma-key-fire-lock*)
      (let ((queue (cht-gethash key *puma-key-fire-queues*))
            (cell (list thunk)))
        (if queue
            (progn
              (setf (cdr (cdr queue)) cell)
              (setf (cdr queue) cell))
            (setf (cht-gethash key *puma-key-fire-queues*)
                  (cons cell cell)))))
    (%puma-wake-loop-for key)
    t))

(defun %puma-run-key-fires ()
  "Run this loop's queued tasks.  Loop thread only."
  (let ((key (puma-current-key))
        (tasks nil))
    (bt:with-lock-held (*puma-key-fire-lock*)
      (let ((queue (cht-gethash key *puma-key-fire-queues*)))
        (when queue
          (setf tasks (car queue))
          (cht-remhash key *puma-key-fire-queues*))))
    (dolist (task tasks)
      (handler-case (funcall (the function task))
        (error (e)
          (ignore-errors
           (format *error-output* "~&cl-pnet puma loop task error: ~A~%" e)
           (finish-output *error-output*)))))))

(defvar *puma-fd-watchers* (cl-cht:make-cht :test 'eql :mode :sharded)
  "fd -> FD-WATCHER, for the fds FD-WATCH registered.")

(defun fd-watch/puma (fd on-readable on-writable)
  "epoll registration is thread-safe, so the fd is armed here at once."
  (let ((w (%make-fd-watcher :fd fd :on-readable on-readable
                             :on-writable on-writable)))
    (setf (fd-watcher-handle w) fd
          (fd-watcher-loop-key w) (puma-current-key)
          (cht-gethash fd *puma-fd-watchers*) w)
    (handler-case
        (%puma-register-fd fd fd (puma-interest on-readable on-writable))
      (error (e)
        (cht-remhash fd *puma-fd-watchers*)
        (setf (fd-watcher-active w) nil)
        (error e)))
    (%puma-wake-loop)
    w))

(defun fd-unwatch/puma (w)
  (when (fd-watcher-active w)
    (setf (fd-watcher-active w) nil)
    (let ((fd (fd-watcher-fd w)))
      (when (eq (cht-gethash fd *puma-fd-watchers*) w)
        (cht-remhash fd *puma-fd-watchers*)
        (ignore-errors (cl-puma:puma-remove-socket (ensure-puma) fd)))))
  nil)

(defun %puma-dispatch-fd-watcher (w revents)
  "Call W's callbacks for REVENTS. An error or hangup goes to the reader (it
reads the end or the error), or to the writer when there is no reader."
  (let* ((trouble (logtest revents (logior cl-puma:+puma-error+ cl-puma:+puma-hangup+)))
         (readable (or (logtest revents cl-puma:+puma-readable+)
                       (and trouble (fd-watcher-on-readable w))))
         (writable (or (logtest revents cl-puma:+puma-writable+)
                       (and trouble (not (fd-watcher-on-readable w))))))
    (call-in-loop-callback
     (lambda ()
       (block fd-watcher-dispatch
         (handler-bind ((error (lambda (c)
                                 (ignore-errors (%report-puma-dispatch-error c))
                                 (return-from fd-watcher-dispatch nil))))
           (when (and readable (fd-watcher-active w) (fd-watcher-on-readable w))
             (funcall (fd-watcher-on-readable w) w))
           (when (and writable (fd-watcher-active w) (fd-watcher-on-writable w))
             (funcall (fd-watcher-on-writable w) w))))))))
