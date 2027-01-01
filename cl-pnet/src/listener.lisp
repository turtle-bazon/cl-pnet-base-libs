(in-package #:cl-pnet)

(defun connectionp (object)
  "True when OBJECT is a cl-pnet CONNECTION (TCP or UDP socket)."
  (typep object 'connection))

(defun make-tcp-listener (address port &key read-cb on-accept on-error reuseport
                                       v6only family (backlog 4096))
  "Open a listening TCP socket on ADDRESS:PORT. REUSEPORT asks for
SO_REUSEPORT (SO_REUSEADDR on Windows, which has none), which lets later
listeners bind the same address:port too - the kernel spreads incoming
connections across the group. It must be
requested by every member of the group and set before bind, which is why it
is a creation option: a listener that binds without it cannot join later.
V6ONLY, when true and ADDRESS is IPv6, sets IPV6_V6ONLY before bind, so an
AF_INET6 wildcard does not also accept IPv4-mapped connections. FAMILY,
when :INET or :INET6, restricts a non-literal ADDRESS when it is resolved,
so `localhost' can be bound as ::1 rather than wherever the resolver would
otherwise have put it."
  (let ((handle (tcp-listen address port :backlog backlog
                           :read-cb read-cb :on-accept on-accept
                           :on-error on-error :reuseport reuseport
                           :v6only v6only :family family)))
    (when handle
      (let ((listener (%make-listener :handle handle :address address :port port)))
        ;; Record what the kernel actually bound, not what was asked for. A
        ;; caller that passes port 0 gets an ephemeral port, and the struct
        ;; keeping the requested 0 would be a lie every reader repeats.
        ;; listener-bound-address/port read it back through the backend; the
        ;; slots are updated here so plain accessors stay truthful too.
        (multiple-value-bind (bound-address bound-port)
            (ignore-errors (values (listener-bound-address listener)
                                   (listener-bound-port listener)))
          (when bound-address (setf (listener-address listener) bound-address))
          (when bound-port (setf (listener-port listener) bound-port)))
        listener))))

(defun make-tcp-connection (address port &key read-cb on-connect on-error)
  "Connect to a remote TCP host:port, return a CONNECTION object.
READ-CB is the optional async data callback (like for accepted connections).
ON-CONNECT fires when the connection is established.
ON-ERROR fires on connection failure.
Returns NIL on connection failure."
  (tcp-connect address port :read-cb read-cb :on-connect on-connect :on-error on-error))

(defun on-data (connection callback)
  (tcp-read connection callback))

(defun as-ub8-vector (data)
  "DATA as a vector of (unsigned-byte 8), coerced only when it is not one.

Both backends hand outgoing bytes to the kernel straight out of a Lisp
vector's storage, which reads that storage as bytes. Given a string that is
not what the caller meant: a three-character body left as one byte and two
NULs, which is a response that looks plausible in a length check and is
corrupt to a client. Coercing here means no caller can reach the socket
layer with the wrong type.

An octet vector - simple, or adjustable with a fill pointer, which is
exactly what every read callback is handed - is returned as it is. It used
to be copied here, on the theory that the socket layer wanted a simple
array; it does not, only a stable one. The backends now copy the unsent
tail when, and only when, a send cannot take the whole message, so the
ordinary echo of a received buffer makes no second copy and conses
nothing. Anything that is not already octets keeps the generic walk below,
which is what turns a character into its code."
  (if (typep data '(vector (unsigned-byte 8)))
      data
      (let ((len (length data)))
        (cond
          ((typep data 'string)
           ;; A string: the wire wants its character codes.  CHAR on a string
           ;; is a character access, ELT is a generic sequence call - the
           ;; walk the generic branch took, at a generic call per character.
           ;; A text response is all strings, so this is the hot path.
           ;;
           ;; SBCL's own encoder does the whole string in one pass at C
           ;; speed: 8.5 times faster than the per-character loop for a
           ;; 100 KB body, and the same bytes - latin-1, one octet per
           ;; character code.
           #+sbcl
           (sb-ext:string-to-octets data :external-format :latin-1)
           #-sbcl
           (let ((out (make-array len :element-type '(unsigned-byte 8))))
             (declare (optimize (speed 3) (safety 0)))
             (dotimes (i len out)
               (setf (aref out i) (char-code (char data i))))))
          (t
           ;; Anything else: the generic walk, which turns a character into
           ;; its code and leaves everything else alone.
           (let ((out (make-array len :element-type '(unsigned-byte 8))))
             (dotimes (i len out)
               (let ((element (elt data i)))
                 (setf (aref out i) (if (characterp element)
                                        (char-code element)
                                        element))))))))))

(defun send-data (connection data &key on-error on-write)
  "Send DATA on TCP CONNECTION. Returns T if data was queued for sending,
or NIL if an immediate error occurred. Async errors (e.g., connection failure
during send) are reported via the ON-ERROR callback if provided.
ON-WRITE is called with the byte count after the data has been
delivered to the kernel (i.e., after the kernel has accepted the
bytes for transmission). Use this to know when it is safe to close
the connection after sending the final response."
  (tcp-write connection (as-ub8-vector data) :on-error on-error :on-write on-write))

(defun close-connection (connection)
  "Close a connection (server- or client- side).
Bytes still queued at close are reported through their ON-ERROR rather than
sent - the same for a loop-thread close of queued bytes. An answer-then-close
from another thread therefore wants the bytes acknowledged first; closing
first cancels them."
  (let ((handle (connection-handle connection)))
    (if (and (listp handle) (eq (getf handle :type) :udp))
        ;; UDP sockets carry plist handles, not ev-handles: tcp-close would
        ;; apply struct accessors to a list, which under (safety 0) reads
        ;; garbage instead of signalling. Route them to udp-close, which knows
        ;; the shape - this is the path quic-server-stop takes.
        (progn (setf (connection-closed connection) t)
               (udp-close handle))
        (tcp-close connection))))

(defun close-listener (listener)
  "Stop accepting connections and close the listener socket."
  (tcp-listen-close listener))

(defun close-udp-socket (socket)
  "Stop receiving and close a UDP socket."
  (udp-close (connection-handle socket)))

(defun make-udp-socket (address port &key reuseport)
  "Create a UDP socket bound to ADDRESS:PORT for receiving.
Returns a CONNECTION object, or NIL if the socket could not be bound.
REUSEPORT asks for SO_REUSEPORT (SO_REUSEADDR on Windows, which has none),
so further sockets may bind the same
address:port as well and the kernel spreads datagrams across them - every
socket of the group must request it, before bind, or the later binds fail
with EADDRINUSE."
  (let ((handle (udp-listen address port :reuseport reuseport)))
    (when handle (%make-connection :backend *backend* :handle handle))))

(defun make-udp-client (address port)
  "Create a UDP socket bound to local ADDRESS:PORT (or 0.0.0.0:0 for any)
for sending to a specific remote host. Returns a CONNECTION, or NIL on failure."
  (let ((handle (udp-client address port)))
    (when handle (%make-connection :backend *backend* :handle handle))))

(defun set-udp-receive-buffer (socket size)
  "Ask the kernel for a SIZE-octet receive buffer on UDP SOCKET.
Returns T when the kernel took the option.  The kernel caps the request at
net.core.rmem_max, so a larger SIZE is not an error and the read-back may
be twice SIZE - Linux counts the option's own bookkeeping.  A socket whose
reads come in bursts (a QUIC peer, a DNS server under load) drops
datagrams silently while the default 208 KiB buffer is full."
  (let ((fd (connection-fileno socket)))
    (and fd
         (cl-pnet-sockets:set-socket-recv-buffer fd size)
         t)))

(defun recv-data (socket callback &key (peer-info :fresh) batch batch-size buffer-size)
  "Register CALLBACK as (lambda (data address)) for datagrams on SOCKET.
PEER-INFO selects what ADDRESS is:
  :fresh (default) a new plist (:address ip :port port) per datagram,
    owned by the caller - keep it, stash it, as this API has always allowed.
  :shared the socket's ONE reused plist, borrowed for the duration of the
    callback: never mutate it, never keep it without copying it (e.g. via
    cl-pnet-quic's quic-peer-sockaddr), and do not re-enter the event loop while
    holding it. IPv4 peer strings are reused per peer behind it, so a steady
    peer set costs zero allocation per datagram. Written for per-packet hot
    paths (QUIC) that only read the address while handling the packet.

BATCH switches the callback's shape.  With BATCH nil (default) the callback
is called once per datagram, as it always has been, with the socket's one
shared read array as DATA - handed over for the duration of the callback,
so copy it if you need to keep it past the callback (a drain can deliver
several datagrams through the same array).  With BATCH t the callback is
called once per read, with a LIST of (OCTETS ADDRESS) pairs - the datagrams
that read produced, in the order the socket held them, each OCTETS a window
into the buffer the read filled (an owned copy on libuv, whose drain may
collect several reads) and each ADDRESS the socket's own plist for that
peer.  Both are BORROWED - valid for the duration of the callback, to be
copied if the caller wants to keep them.  The pairs are what SEND-TO-BATCH
takes, so a whole read can be answered in one call.  One read holds at most
BATCH-SIZE datagrams (libuv's drain may hand over several reads at once, so
its list can be longer), and one datagram is a list of one.

This is the mode for a server that answers a burst of queries: it can hand
the whole list to SEND-TO-BATCH and answer it in one syscall.  It cannot be
combined with :PEER-INFO :SHARED, whose one plist cannot describe sixteen
peers at once.

BATCH-SIZE sets the receive batch depth for this socket - the most one
recvmmsg reads, defaulting to *UDP-RECV-BATCH-SIZE*.  A slot costs
BUFFER-SIZE octets of foreign memory (64 KiB by default), so ask for the
depth the traffic justifies: 128 for a burst server, the default for a
client that sends one datagram and waits.  Set it before the socket's
first read; a later change lays the batch out again at the new depth.

BUFFER-SIZE sets the size of one slot, in octets, defaulting to
*UDP-RECV-BUFFER-SIZE* (*READ-BUFFER-SIZE*, 64 KiB).  A datagram larger
than the slot is truncated, as a single-datagram receive truncated one
larger than *READ-BUFFER-SIZE*.  Ask for what the traffic needs: a DNS
server whose datagrams are a few hundred octets can use 4096-octet slots
and pay a sixteenth of the memory for a deep batch.  Must be at least as
large as the largest datagram the socket will receive."
  (unless (member peer-info '(:fresh :shared))
    (error ":PEER-INFO must be :FRESH or :SHARED, not ~S" peer-info))
  (when (and batch (eq peer-info :shared))
    (error ":BATCH T cannot be combined with :PEER-INFO :SHARED: ~S"
           peer-info))
  (udp-recv (connection-handle socket) callback
            ;; The batch mode cannot share the plist - one plist cannot
            ;; describe sixteen peers - but it does not have to format the
            ;; address again for every datagram either, so it gets the
            ;; cache without the sharing.
            (if (or (eq peer-info :shared) batch)
                (%make-shared-peer)
                nil)
            batch
            batch-size
            buffer-size))

(defun send-to (socket data address &key on-error)
  "Send DATA to ADDRESS (list :address ip :port port) via UDP SOCKET.
Returns T if the datagram was sent, or NIL if it was refused.  A refusal
is reported through ON-ERROR callback if provided, with a negative errno.

The caller's buffer is not retained: the datagram is in the kernel's hands
before this returns, so the caller may reuse its buffer immediately.

One socket is one sender at a time.  The staging buffer a send copies DATA
into belongs to the socket, so two threads calling SEND-TO on the same SOCKET
at once can interleave their datagrams; give each thread its own SOCKET."
  (udp-send (connection-handle socket) (as-ub8-vector data) address :on-error on-error))

(defun send-to-batch (socket items &key on-error)
  "Send several datagrams to several peers, in one system call where possible.

ITEMS is a list of (DATA ADDRESS) pairs, each exactly what SEND-TO takes.
Returns the number of datagrams the kernel accepted; FEWER THAN (LENGTH ITEMS)
means the rest were not sent and should be retried, and NIL means the call
failed outright (reported through ON-ERROR as a negative errno).

On every backend the whole list goes down in one sendmmsg, on the
socket's own descriptor.  Every payload is copied before this returns,
so the caller may reuse its buffers immediately, as with SEND-TO."
  (udp-send-batch
   (connection-handle socket)
   (mapcar (lambda (item)
             (list (as-ub8-vector (first item)) (second item)))
           items)
   on-error))

(defun strerror (status)
  "Human-readable message for a status returned by a cl-pnet call. Status may
be a negative errno (libev bind/listen, or any libuv syscall code)."
  (let ((e (abs status)))
    (cl-pnet-sockets:c-strerror e)))

;;; ---- sendfile (Linux zero-copy) ----

(defun send-file (connection path &key (offset 0) (count nil) on-error on-complete)
  "Send the contents of file PATH to CONNECTION using sendfile (zero-copy, Linux).
COUNT limits bytes sent (NIL = entire file from OFFSET).
Returns T on success, NIL on failure (reported via ON-ERROR).
ON-COMPLETE is called when the transfer finishes."
  #+linux
  (let* ((fd (if (connectionp connection)
                 (connection-fileno connection)
                 connection))
         (file-fd (cl-pnet-sockets:c-open path cl-pnet-sockets:+o-rdonly+ 0)))
    (when (< file-fd 0)
      (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
      (return-from send-file nil))
    (unwind-protect
         (let* ((file-size (cl-pnet-sockets:c-lseek file-fd 0 cl-pnet-sockets:+seek-end+))
                (_ (cl-pnet-sockets:c-lseek file-fd offset cl-pnet-sockets:+seek-set+))
                (total (or count (- file-size offset)))
                (sent 0))
           (declare (ignore _))
           (cffi:with-foreign-object (off-ptr :long)
             (setf (cffi:mem-ref off-ptr :long) offset)
             (loop while (< sent total) do
               (let* ((remaining (- total sent))
                      (n (cl-pnet-sockets:c-sendfile fd file-fd off-ptr remaining)))
                 (cond
                   ((> n 0) (incf sent n))
                   ((= n 0) (return))  ; EOF
                   (t (when on-error (funcall on-error (- (cl-pnet-sockets:c-errno))))
                      (return-from send-file nil)))))
             (when on-complete (funcall on-complete))
             t))
      (cl-pnet-sockets:c-close file-fd)))
  #-linux
  (let ()
    (declare (ignore connection path offset count on-error on-complete))
    nil))
