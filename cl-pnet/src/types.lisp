(in-package #:cl-pnet)

;;; Minimal shared types.

(defstruct (listener (:constructor %make-listener
                       (&key handle address port)))
  handle
  address
  port)

(defstruct (connection (:constructor %make-connection
                           (&key backend handle peer-address on-error)))
  backend
  handle
  (closed nil)
  (read-stopped nil)
  (close-pending nil)
  ;; The connect's error reporter, kept so a close that beats completion can
  ;; report cancellation through the same channel a refusal uses - one
  ;; contract, both backends. NIL for accepted connections and whenever the
  ;; caller passed none; read once, at close, never written after creation.
  (on-error nil)
  ;; Peer address as (list :address ip :port port), the same shape the UDP
  ;; recv-data callbacks report, or NIL when unknown. Set at accept from the
  ;; peer's address (TCP server side) or from the dialled address (TCP client
  ;; side); kept afterwards, so connection-peer-address answers the same on
  ;; both backends, including after close.
  (peer-address nil))

;;; Shared peer address for recv-data's :PEER-INFO :SHARED - the opt-in
;;; alternative to the default fresh plist per datagram.

(defstruct (shared-peer (:constructor %make-shared-peer ()))
  "One UDP socket's borrowed-address state under :PEER-INFO :SHARED.
PLIST is the single (:address ip :port port) structure every receive
callback on the socket is handed, its values replaced in place per
datagram; CACHE maps an IPv4 peer's fixnum address key to its formatted
string so a steady peer set stops allocating altogether."
  (plist (list :address nil :port nil))
  (cache (make-hash-table :test 'eql))
  (plists (make-hash-table :test #'eql)))

(defconstant +shared-peer-cache-cap+ 4096
  "Entries before a shared-peer string cache is flushed wholesale.
The cache sees whoever can send to the socket, spoofed sources included,
so it is bounded rather than growing with the peer set; a flush costs one
reformat per active peer on their next packet.")

(defvar *udp-recv-shared* (cl-cht:make-cht :test 'eql :mode :sharded)
  "Shared-peer state for :PEER-INFO :SHARED registrations, keyed by the
same handle/fd key each backend's receive callback table uses. The value
is a SHARED-PEER struct for a shared registration and NIL for the default
fresh one, always written together with the callback at arm time so a
delivery can never see a stale mode; dropped with the callback on close.")

(defun deliver-peer-address (shared addr)
  "The address plist for a datagram received from the sockaddr at ADDR.
SHARED is the registration's shared-peer struct, or NIL for the default:
one fresh plist per datagram, exactly the contract recv-data has always
had. With SHARED the same plist object comes back every time - borrowed
for the duration of the callback - and IPv4 peer strings are reused from
the per-peer cache, so after a peer's first packet the whole delivery is
allocation-free. IPv6 has no fixnum key, so its strings are built fresh
each time; the plist sharing still applies. The key and the port are read
straight from the struct, so a cache hit formats nothing."
  (if (null shared)
      (multiple-value-bind (ip port)
          (cl-pnet-sockets:sockaddr-to-string addr)
        (list :address ip :port port))
      (multiple-value-bind (key port)
          (cl-pnet-sockets:sockaddr-peer-key addr)
        (let* ((cache (shared-peer-cache shared))
               (ip (and key (gethash key cache))))
          (unless ip
            (setf ip (cl-pnet-sockets:sockaddr-to-string addr))
            (when key
              (when (>= (hash-table-count cache) +shared-peer-cache-cap+)
                (clrhash cache))
              (setf (gethash key cache) ip)))
          (let ((plist (shared-peer-plist shared)))
            ;; In place: GETF of an indicator this structure always
            ;; carries rewrites the value cell, it never rebuilds the list.
            (setf (getf plist :address) ip
                  (getf plist :port) port)
            plist)))))

(defun deliver-peer-address-cached (shared addr)
  "The address plist for a datagram received from the sockaddr at ADDR.

The plist is the socket's own for that peer: it is borrowed, valid for
the duration of the callback, and must not be kept - the same contract
the shared mode has always had.  A burst from one peer therefore costs
one plist, not one per datagram.

The string behind it is formatted once per peer and kept, so a steady
peer set stops formatting altogether.  IPv6 has no fixnum key, so its
strings are built fresh each time, exactly as in the shared mode."
  (multiple-value-bind (key port)
      (cl-pnet-sockets:sockaddr-peer-key addr)
    (let* ((cache (shared-peer-cache shared))
           (plists (shared-peer-plists shared))
           (cached (and key (gethash key plists))))
      (if (and cached (= (getf cached :port) port))
          cached
          (let* ((ip (and key (gethash key cache)))
                 (plist (list :address (or ip (cl-pnet-sockets:sockaddr-to-string addr))
                              :port port)))
            (when key
              (unless ip
                (when (>= (hash-table-count cache) +shared-peer-cache-cap+)
                  (clrhash cache))
                (setf (gethash key cache) (getf plist :address)))
              (setf (gethash key plists) plist))
            plist)))))

;;; A watched file descriptor (FD-WATCH): readiness of an fd the loop does not
;;; own - a pipe, a pidfd, a terminal. HANDLE is the backend's watcher, set
;;; once it is armed on the loop's thread; LOOP-KEY names the loop that owns it.
(defstruct (fd-watcher (:constructor %make-fd-watcher
                           (&key fd on-readable on-writable)))
  fd
  on-readable
  on-writable
  (handle nil)
  (loop-key nil)
  (active t))
