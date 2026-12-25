;;;; buffers.lisp — per-socket receive buffers; send-side address buffers.

(in-package #:cl-pnet)

;;; A receive buffer is a static vector: recv, recvfrom and libuv's alloc
;;; callback write straight into its foreign storage through the pointer,
;;; and the read callbacks copy the received octets out of it into the
;;; socket's fill-pointer read array. Making the storage a Lisp vector is
;;; what lets that copy be a bulk move on every implementation - REPLACE
;;; reads from Lisp arrays - and making it static is what lets the
;;; syscalls keep writing straight into it with no second staging buffer.
;;;
;;; The three views of the same memory - the vector, the CFFI pointer the
;;; syscalls take, the SAP the copy VOP takes - are all derived once,
;;; when the socket is created. Deriving any of them per read costs a
;;; fresh boxed object (measured: ~16 octets consed per derivation), a
;;; worse price on a datagram path than the copy itself saves.
;;;
;;; The bulk copy replaces a per-octet foreign REF loop that measured
;;; ~23 µs per 1200-octet datagram; both branches below measured ~0.1 µs
;;; for the same copy, and neither conses measurably.

(declaim (inline copy-recv-into))

(defstruct (recv-buffer (:constructor %make-recv-buffer))
  "Octet vector a socket receives into, plus the syscall pointer and (on
SBCL) the copy VOP's SAP for the same storage."
  vec                                 ; the static vector
  ptr                                 ; its CFFI pointer
  #+sbcl sap)                         ; its SAP

(defun make-recv-buffer (size)
  "A SIZE-octet receive buffer whose three views are all derived here, once."
  (let* ((vec (static-vectors:make-static-vector size
                                                 :element-type '(unsigned-byte 8)))
         (ptr (static-vectors:static-vector-pointer vec)))
    (%make-recv-buffer :vec vec
                       :ptr ptr
                       #+sbcl :sap
                       #+sbcl (sb-sys:int-sap (cffi:pointer-address ptr)))))

(defun free-recv-buffer (buffer)
  "Release BUFFER's storage. NIL passes through: close paths free what a
creation may have failed to make."
  (when buffer
    (static-vectors:free-static-vector (recv-buffer-vec buffer))))

(defparameter *read-buffer-size* 65536
  "Octets in a TCP socket's receive buffer.

The kernel fills this buffer, and the read callback copies out of it, so
its size is the largest single read the socket can take.  64 KiB was
chosen over 256 KiB after measuring: on a fresh connection a 64 KiB message
reached the server 1.0 ms after the client pushed it with a 64 KiB
buffer, against 1.7 ms with a 256 KiB one - the larger buffer leaves the
kernel waiting for more before it hands the data over - and the steady
state is the same.  It is also 192 KiB less per socket, which is most of
what a connection costs once the read array stopped being 256 KiB.

A server that really does move megabytes at a time can raise it.")

(defconstant +read-array-initial-size+ 16384
  "Initial capacity of a socket's read array, in octets.

The read array is the socket's ONE buffer for received octets - the thing
the read callback is handed.  It used to be allocated at the full receive
buffer size (256 KiB) for every socket, so a server holding two thousand
idle connections held half a gigabyte of live read arrays: the GC had to
trace and copy all of it on every cycle, and the default 1 GiB SBCL heap
ran out at about two thousand connections.  The array now starts small and
grows to the largest read the socket has actually seen, which for a
request/response server is a few kilobytes, and only for a socket that
really does receive large messages does it reach the old size.")

(defun ensure-read-array-capacity (arr n)
  "Grow ARR so it can hold N octets.  Returns ARR.

ARR is a fill-pointer octet vector; its capacity is ARRAY-TOTAL-SIZE, and
ADJUST-ARRAY grows the capacity while leaving the fill pointer alone, so a
caller that grows before filling does not have to restore the fill
pointer.  Doubling keeps the number of reallocations logarithmic in the
largest read seen."
  (let ((capacity (array-total-size arr)))
    (when (> n capacity)
      (adjust-array arr (max n (* 2 capacity)))))
  arr)

(defun %ub8-data-pointer (vec &optional (offset 0))
  "A CFFI pointer to element OFFSET of the octet vector VEC.

Only valid while VEC is pinned - SBCL may move it.  The pointer is into
the vector's own storage, so the kernel can fill it and the Lisp side
read it with no copy in between.

Only an SBCL build can hand a Lisp vector to the kernel: the portable
path has no way to pin one, so it keeps the separate foreign buffer."
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index vec offset)
    (cffi:make-pointer (+ (sb-sys:sap-int (sb-sys:vector-sap data))
                           (if index index 0))))
  #-sbcl
  (cffi:make-pointer (+ (cffi:pointer-address
                         (static-vectors:static-vector-pointer vec))
                        offset)))

(defun %socket-recv-buffer (size)
  "The socket's own foreign receive buffer, where the build needs one.

SBCL can hand a pinned Lisp vector to the kernel, so the read array
takes the bytes itself and no separate buffer is needed - 256 KiB less
foreign memory per socket.  Elsewhere the vector cannot be pinned, so the
socket keeps a foreign buffer and the bytes are copied in."
  #+sbcl (declare (ignore size))
  #+sbcl nil
  #-sbcl (make-recv-buffer size))

(defun %recv-into-array (arr fd len buffer)
  "Read up to LEN octets from FD into the octet vector ARR.

BUFFER is the socket's own foreign buffer, where the build needs one.
Returns the number of octets read; ARR's fill pointer is set to it."
  ;; The pinned-vector read takes the bytes straight into ARR; BUFFER is
  ;; only for the copy-in path this build does not take.
  #+sbcl (declare (ignore buffer))
  #+sbcl
  (let ((n (sb-sys:with-pinned-objects (arr)
             (cl-pnet-sockets:c-recv fd (%ub8-data-pointer arr) len 0))))
    (when (plusp n) (setf (fill-pointer arr) n))
    n)
  #-sbcl
  (let ((n (cl-pnet-sockets:c-recv fd (recv-buffer-ptr buffer) len 0)))
    ;; On EAGAIN/error C-RECV returns -1 and nothing was read. Setting the
    ;; fill pointer to -1 would signal and take down the event loop; on SBCL
    ;; the fill pointer is set only after a positive read, so match that.
    (when (plusp n) (copy-recv-into arr buffer n))
    n))

(defun %send-from-vector (fd vec offset len buffer)
  "Send LEN octets from VEC at OFFSET down FD.

BUFFER is the socket's own foreign scratch, where the build needs one.
Returns the number of octets the kernel accepted.

VEC may be any octet vector, including the adjustable fill-pointer read
array a read callback is handed.  What is pinned is the underlying simple
data vector, not the wrapper: for an adjustable array SBCL stores the
octets in a separate vector, and pinning only the wrapper would leave the
bytes free to move under the syscall."
  ;; The pinned-vector send reads VEC directly; BUFFER stages bytes only
  ;; on the path this build does not take.
  #+sbcl (declare (ignore buffer))
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index vec 0)
    (declare (type (simple-array (unsigned-byte 8) (*)) data)
             (type fixnum index))
    (sb-sys:with-pinned-objects (data)
      (cl-pnet-sockets:send-with-errno
       fd
       (cffi:make-pointer (+ (sb-sys:sap-int (sb-sys:vector-sap data))
                             index offset))
       len
       cl-pnet-sockets:+msg-nosignal+)))
  #-sbcl
  (let ((ptr (if (recv-buffer-p buffer)
                 (recv-buffer-ptr buffer)
                 buffer)))
    (dotimes (i len)
      (setf (cffi:mem-aref ptr :unsigned-char i)
            (aref vec (+ offset i))))
    (cl-pnet-sockets:send-with-errno fd ptr len
                                     cl-pnet-sockets:+msg-nosignal+)))

(defun %own-write-tail (data start end)
  "Three values: an octet vector, an offset, and an end index, describing
the unsent tail from START to END in a form a write queue may retain.

A simple octet vector is its own owner: the tail stays where it is, and the
same vector is returned with START and END unchanged.  Anything else - the
adjustable fill-pointer read array a read callback is handed, above all -
may be overwritten by the next read, so the tail is copied into a simple
vector it owns.  Callers gain a send straight from the caller's storage
when the kernel takes the whole message, and pay the copy only when the
remainder has to outlive the call.

The copy keeps the original length and offset: only the octets from START
on are filled, and the queue still reports END as the call's length to its
ON-WRITE, exactly as it did when the caller's own vector was queued."
  (declare (type (vector (unsigned-byte 8)) data)
           (type fixnum start end))
  (if (typep data '(simple-array (unsigned-byte 8) (*)))
      (values data start end)
      (let ((out (make-array end :element-type '(unsigned-byte 8))))
        (replace out data :start1 start :start2 start :end2 end)
        (values out start end))))

(defun concat-octets (&rest parts)
  "PARTS - octet vectors - as one octet vector.

CONCATENATE would do, and it is the wrong tool: for a 100 KB result it
takes 973 microseconds where the copy it performs takes 27.  SBCL's
CONCATENATE walks the parts through the generic sequence machinery, one
element at a time, so the cost is ten times the size of the buffer - and
the generic result type it produces, a plain VECTOR, makes the socket
layer walk it again the same way.  For a 200 byte header block the
difference is 2.8 microseconds against 0.2.

MAKE-ARRAY and REPLACE are the same two memcpys, and the result is a
simple octet vector, which the socket layer takes as it is.

The parts may be any vector of octets.  One that is already an octet
vector is copied with a memcpy; a plain VECTOR of integers is copied
element by element, which is slower but no slower than the CONCATENATE
this replaces."
  (let ((total 0))
    (dolist (part parts total)
      (declare (type vector part))
      (incf total (length part)))
    (let ((out (make-array total :element-type '(unsigned-byte 8)))
          (at 0))
      (declare (type (simple-array (unsigned-byte 8) (*)) out))
      (dolist (part parts out)
        (declare (type vector part))
        (replace out part :start1 at)
        (incf at (length part))))))

(defun copy-recv-to-octets (buffer n)
  "A fresh simple octet vector holding BUFFER's first N octets.

A copy, for a caller that must own its datagram.  The batch receive mode
does not use this: it hands the datagram over as a view instead (see
RECV-VIEW), because a burst of sixteen copies is a burst of sixteen
allocations and sixteen memcpys on the path every query takes."
  (let ((out (make-array n :element-type '(unsigned-byte 8))))
    #+sbcl
    (sb-kernel:copy-ub8-from-system-area (recv-buffer-sap buffer) 0 out 0 n)
    #-sbcl
    (replace out (recv-buffer-vec buffer) :end2 n)
    out))

(defun recv-view (buffer n)
  "The first N octets of BUFFER as an array that shares its storage.

A view, not a copy: the batch receive path hands the datagram over this
way, so a read of sixteen datagrams copies nothing.  The array is valid
until the next read - the caller copies it if it wants to keep it,
exactly as it must do with the plain path's read array."
  #+sbcl
  (make-array n :element-type '(unsigned-byte 8)
              :displaced-to (recv-buffer-vec buffer) :displaced-index-offset 0)
  #-sbcl
  (let ((out (make-array n :element-type '(unsigned-byte 8))))
    (replace out (recv-buffer-vec buffer) :end2 n)
    out))

(defun copy-recv-into (dest buffer n)
  "Fill DEST - a fill-pointer octet vector - with BUFFER's first N octets,
leaving DEST's fill pointer at N."
  (setf (fill-pointer dest) n)
  #+sbcl
  (multiple-value-bind (data index)
      (sb-kernel:%data-vector-and-index dest 0)
    (sb-kernel:copy-ub8-from-system-area (recv-buffer-sap buffer) 0
                                         data index n))
  #-sbcl
  (replace dest (recv-buffer-vec buffer) :end2 n)
  dest)

;;; A send-side destination buffer.
;;;
;;; make-sockaddr costs a struct foreign-alloc and an inet_addr string
;;; conversion per call - 32 octets of consing plus a malloc/free pair,
;;; once per datagram sent on every backend - and a send needs those bytes
;;; only until the kernel has read them, or, for libuv, until the send
;;; completes. The bytes say nothing about any socket and are rewritten
;;; per send, so the buffers pool globally: no per-socket free list to
;;; look up on the send path, and nothing at the close to free.
;;;
;;; The pool is a lock-free stack, deliberately not the synchronized hash
;;; tables the per-socket payload pools use. Those were measured for
;;; small blocks and lost: ten lock operations per send cost more than
;;; the two malloc/free pairs they replace. The cons a cell is made of is
;;; created once, with its buffer, and re-pushed thereafter - a
;;; steady-state send conses nothing here at all.

(defconstant +sockaddr-pool-max+ 64)

(defvar *sockaddr-free* nil
  "Free stack of sockaddr cells: (buffer), a one-element cons whose car
holds at least a sockaddr-in6 of storage. Pushed and popped by CAS; the
cell travels with its buffer from ACQUIRE to RELEASE, which is what lets
both sides stay cons-free.")

#-sbcl
(defvar *sockaddr-pool-lock* (bordeaux-threads:make-lock))

(defvar *sockaddr-free-count*
    (make-array 1 :element-type '(unsigned-byte 64) :initial-element 0)
  "How many cells the free stack holds, for the cap. A one-slot vector
because SBCL's atomic-incf takes array slots, not special variables; the
count is approximate under concurrency, which the cap tolerates.")

#+sbcl
(defun acquire-sockaddr ()
  "A sockaddr cell for one send: from the free stack when one is free,
fresh otherwise. The cell is what comes back rather than the raw buffer,
because handing that same cell back to RELEASE-SOCKADDR is what lets the
pool run without consing."
  (loop
    (let ((head *sockaddr-free*))
      (cond ((null head)
             (return (list (cffi:foreign-alloc
                            '(:struct cl-pnet-sockets:sockaddr-in6)))))
            ((eq (sb-ext:compare-and-swap *sockaddr-free* head (cdr head)) head)
             (sb-ext:atomic-incf (aref *sockaddr-free-count* 0) -1)
             (setf (cdr head) nil)
             (return head))))))

#-sbcl
(defun acquire-sockaddr ()
  "Portable fallback for non-SBCL: same contract, a mutex instead of CAS."
  (bordeaux-threads:with-lock-held (*sockaddr-pool-lock*)
    (let ((head *sockaddr-free*))
      (cond ((null head)
             (list (cffi:foreign-alloc '(:struct cl-pnet-sockets:sockaddr-in6))))
            (t
             (setf *sockaddr-free* (cdr head))
             (decf (aref *sockaddr-free-count* 0))
             (setf (cdr head) nil)
             head)))))

#+sbcl
(defun release-sockaddr (cell)
  "Return CELL - exactly as ACQUIRE-SOCKADDR handed it out - to the free
stack. Past the cap the buffer is freed instead, so the stack sizes to
peak concurrency and no further. NIL passes through, like a failed
creation elsewhere."
  (when cell
    (if (> (1+ (sb-ext:atomic-incf (aref *sockaddr-free-count* 0) 1))
           +sockaddr-pool-max+)
        (progn
          (sb-ext:atomic-incf (aref *sockaddr-free-count* 0) -1)
          (cffi:foreign-free (car cell)))
        (loop
          (let ((head *sockaddr-free*))
            (setf (cdr cell) head)
            (when (eq (sb-ext:compare-and-swap *sockaddr-free* head cell) head)
              (return)))))))
#-sbcl
(defun release-sockaddr (cell)
  "Portable fallback for non-SBCL: same contract, a mutex instead of CAS."
  (when cell
    (bordeaux-threads:with-lock-held (*sockaddr-pool-lock*)
      (if (> (1+ (incf (aref *sockaddr-free-count* 0))) +sockaddr-pool-max+)
          (progn
            (decf (aref *sockaddr-free-count* 0))
            (cffi:foreign-free (car cell)))
          (progn
            (setf (cdr cell) *sockaddr-free*
                  *sockaddr-free* cell)
            (values))))))
;;; ---- batched datagram receive ----
;;;
;;; One recvmmsg per syscall fills several datagrams at once.  The API does
;;; not change: the batch is the receive path's own business, and each
;;; datagram still goes through the registered callback on its own, in the
;;; order it sat in the socket, so the existing contract - one shared read
;;; array, one address per call - holds exactly as before.
;;;
;;; Each entry owns a receive buffer, an iovec and a peer sockaddr, all
;;; laid out once when the socket first receives.  The buffers are the same
;;; size as the socket's single-datagram buffer, so a datagram that was not
;;; truncated before is not truncated now.  That is COUNT * buffer size of
;;; foreign memory per receiving UDP socket: 1 MiB for the default batch of
;;; sixteen 64 KiB slots, and nothing for a socket that never receives.

(defparameter *udp-recv-batch-size* 16
  "The default depth of a socket's receive batch: datagrams one recvmmsg
reads, and so the most one syscall can deliver.

Sixteen amortises the syscall to a sixteenth without asking the kernel to
walk a long iovec array on every wakeup; a full batch means the socket has
more waiting, and the receive path reads again immediately.  Read when the
socket's batch is first laid out, so it wants setting before the socket
receives anything.

It is only a default: RECV-DATA takes :BATCH-SIZE, which sets the depth for
one socket.  A server answering a burst - a DNS server, say - wants a deep
read so one recvmmsg covers the backlog and one sendmmsg answers it; a
client that sends one datagram and waits wants the shallow default and
should not pay the memory for the rest.")

(defparameter *udp-recv-buffer-size* *read-buffer-size*
  "The default size of one slot in a receive batch, in octets.

A slot holds one datagram; a datagram larger than the slot is truncated,
exactly as a datagram larger than *READ-BUFFER-SIZE* was before batches
existed.  The default is *READ-BUFFER-SIZE* (64 KiB), which loses nothing
a single-datagram receive did not already handle.

It is only a default: RECV-DATA takes :BUFFER-SIZE.  A deep batch of 64 KiB
slots costs 64 KiB times the depth; a DNS server whose datagrams are a few
hundred octets can ask for 4 KiB slots and pay a sixteenth of that, which
is what makes a depth of 128 cheap.  Must be at least as large as the
largest datagram the socket will receive.")

(defstruct (udp-recv-batch (:constructor %make-udp-recv-batch))
  count                                 ; entries in the batch
  (buffer-size *read-buffer-size*)      ; octets per slot
  msgs                                  ; vector of mmsghdr pointers
  buffers                               ; vector of recv-buffer, one per entry
  msgvec iovecs peers)                  ; the foreign arrays, freed together

(defun make-udp-recv-batch (&optional (count *udp-recv-batch-size*)
                                      (buffer-size *read-buffer-size*))
  "Lay out COUNT receive slots of BUFFER-SIZE octets each."
  (let* ((msgs (make-array count))
         (buffers (make-array count))
         (msgvec nil)
         (iovecs nil)
         (peers nil)
         (complete nil))
    ;; Until COMPLETE is set this function owns everything it has allocated,
    ;; so a failure part way through setup - a failed foreign allocation or a
    ;; pointer conversion - does not leak the entries made before it.
    (unwind-protect
         (progn
           (setf msgvec (cffi:foreign-alloc
                         :char :count (* count (cffi:foreign-type-size
                                                '(:struct cl-pnet-sockets:mmsghdr))))
                 iovecs (cffi:foreign-alloc
                         :char :count (* count (cffi:foreign-type-size
                                                '(:struct cl-pnet-sockets:iovec))))
                 peers (cffi:foreign-alloc
                        :char :count (* count cl-pnet-sockets:+sockaddr-in6-size+)))
           (dotimes (i count)
             (let ((buffer (make-recv-buffer buffer-size)))
               (setf (aref buffers i) buffer)
               (let ((msg (cffi:mem-aptr msgvec
                                         '(:struct cl-pnet-sockets:mmsghdr) i)))
                 (setf (aref msgs i) msg)
                 (cl-pnet-sockets:mmsg-set-recv
                  msg
                  (cffi:mem-aptr iovecs '(:struct cl-pnet-sockets:iovec) i)
                  (recv-buffer-ptr buffer) buffer-size
                  (cffi:mem-aptr peers
                                 '(:struct cl-pnet-sockets:sockaddr-in6) i)))))
           (prog1 (%make-udp-recv-batch :count count :buffer-size buffer-size
                                        :msgs msgs :buffers buffers
                                        :msgvec msgvec :iovecs iovecs :peers peers)
             (setf complete t)))
      (unless complete
        (dotimes (i count)
          (let ((buffer (aref buffers i)))
            (when buffer (free-recv-buffer buffer))))
        (when msgvec (cffi:foreign-free msgvec))
        (when iovecs (cffi:foreign-free iovecs))
        (when peers (cffi:foreign-free peers))))))

(defun free-udp-recv-batch (batch)
  "Release BATCH's storage. NIL passes through, like FREE-RECV-BUFFER."
  (when batch
    (dotimes (i (udp-recv-batch-count batch))
      (free-recv-buffer (aref (udp-recv-batch-buffers batch) i)))
    (cffi:foreign-free (udp-recv-batch-msgvec batch))
    (cffi:foreign-free (udp-recv-batch-iovecs batch))
    (cffi:foreign-free (udp-recv-batch-peers batch))))

(defun udp-recv-batch-receive (batch fd)
  "One recvmmsg from FD into BATCH. Returns the datagram count, or negative.

The kernel writes each entry's peer address length and received length, so
both are reset first; a negative return is the errno a single recvfrom
would have returned - EAGAIN when the socket is drained, the usual case."
  (let ((msgs (udp-recv-batch-msgs batch))
        (count (udp-recv-batch-count batch)))
    (dotimes (i count)
      (cl-pnet-sockets:mmsg-reset-recv (aref msgs i)))
    (cl-pnet-sockets:c-recvmmsg fd (udp-recv-batch-msgvec batch)
                                count 0 (cffi:null-pointer))))

;;; ---- batched datagram send ----
;;;
;;; SEND-TO-BATCH answers several datagrams with one sendmmsg.  The caller
;;; hands (DATA ADDRESS) pairs and gets back how many the kernel took; a
;;; short count means the rest must be retried, exactly like a partial write.
;;; The payloads share one foreign block, so a batch costs three small
;;; arrays plus the bytes themselves and no per-datagram allocation.

(defun udp-send-batch-now (fd items copy on-error)
  "Send ITEMS - (VECTOR ADDRESS) pairs - with one sendmmsg on FD.

COPY is the backend's octet copier, (lambda (vector pointer length)).  Returns
the number of datagrams the kernel accepted, or NIL when it refused the call
outright (reported through ON-ERROR as a negative errno).  Zero items send
nothing and return 0."
  (when (null fd)
    ;; The socket is gone.  Refuse rather than handing NIL to c-sendmmsg.
    (when on-error (funcall on-error -125))
    (return-from udp-send-batch-now nil))
  (when (null items)
    (return-from udp-send-batch-now 0))
  (let* ((count (length items))
         (msg-size (cffi:foreign-type-size '(:struct cl-pnet-sockets:mmsghdr)))
         (iov-size (cffi:foreign-type-size '(:struct cl-pnet-sockets:iovec)))
         (peer-size cl-pnet-sockets:+sockaddr-in6-size+)
         (total (loop for item in items sum (length (first item))))
         (msgvec (cffi:foreign-alloc :char :count (* count msg-size)))
         (iovecs (cffi:foreign-alloc :char :count (* count iov-size)))
         (peers (cffi:foreign-alloc :char :count (* count peer-size)))
         (buffers (cffi:foreign-alloc :char :count (max total 1))))
    (unwind-protect
         (let ((at 0))
           (loop for item in items
                 for i from 0
                 do (let* ((data (first item))
                           (address (second item))
                           (len (length data))
                           (peer (cffi:mem-aptr peers '(:struct cl-pnet-sockets:sockaddr-in6) i))
                           (dest-len (cl-pnet-sockets:sockaddr-fill
                                      peer (getf address :address) (getf address :port))))
                      (unless (plusp dest-len)
                        ;; One bad destination refuses the whole batch before
                        ;; anything is sent, so a caller never has to work out
                        ;; which half went out.
                        (when on-error (funcall on-error -22))
                        (return-from udp-send-batch-now nil))
                      (let ((buf (cffi:inc-pointer buffers at)))
                        (funcall copy data buf len)
                        (cl-pnet-sockets:mmsg-set-send
                         (cffi:mem-aptr msgvec '(:struct cl-pnet-sockets:mmsghdr) i)
                         (cffi:mem-aptr iovecs '(:struct cl-pnet-sockets:iovec) i)
                         peer dest-len buf len))
                      (incf at len)))
           (let ((sent (cl-pnet-sockets:c-sendmmsg fd msgvec count 0)))
             (if (>= sent 0)
                 sent
                 (progn
                   (when on-error
                     (funcall on-error (- (cl-pnet-sockets:c-errno))))
                   nil))))
      (cffi:foreign-free msgvec)
      (cffi:foreign-free iovecs)
      (cffi:foreign-free peers)
      (cffi:foreign-free buffers))))
