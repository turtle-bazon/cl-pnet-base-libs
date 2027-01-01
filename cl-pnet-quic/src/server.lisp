(in-package #:cl-pnet-quic)

(declaim (optimize (safety 3)))

;;; QUIC server over cl-pnet UDP (pure CL, libuv backend)

(defvar *quic-server-socket* nil
  "Most recently started QUIC server socket. Compat for callers that only
ever start one; multi-socket code keeps its own handle.")

(defvar *quic-server-sockets* nil
  "Live QUIC server sockets, most recent first. An H3 socket and a DoQ
socket routinely serve side by side, and two of a kind may too.")

(defvar *quic-socket-protocols* (make-hash-table :test 'eq)
  "ALPN offer per server socket, in preference order. Absent means the
default h3-only offer: sockets started before per-socket protocols existed,
and every caller that never heard of :PROTOCOLS, get exactly what they
always got.")

(defvar *quic-preferred-address* nil
  "Alternate (host . port) the server tells clients to migrate to, or NIL for
no preferred address. Both have to be set for anything to be advertised: an
address the server cannot receive on would be a lie, not load balancing.")
(defvar *quic-preferred-socket* nil
  "The UDP socket bound to the preferred address, or NIL when none.")
(defvar *quic-connections* (make-hash-table :test 'equal))
(defvar *quic-connections-lock* (bt:make-lock "quic-connections")
  "Guards *QUIC-CONNECTIONS*.

psps runs several worker loops, and every one of them looks connections up
while the single maintenance timer - which lives on whichever loop started it
first - sweeps the same table. An unsynchronised MAPHASH racing an insert can
hand back a half-written slot, which arrived in production as \"The value 0 is
not of type QUIC-CONNECTION\". Every read, write and sweep goes through the
helpers below; the lock is never held across a callback or a send.")

(defun quic-connection-table-get (key)
  "The connection registered under KEY, or NIL."
  (bt:with-lock-held (*quic-connections-lock*)
    (gethash key *quic-connections*)))

(defun (setf quic-connection-table-get) (conn key)
  (bt:with-lock-held (*quic-connections-lock*)
    (setf (gethash key *quic-connections*) conn)))

(defun quic-connection-table-remhash (key)
  (bt:with-lock-held (*quic-connections-lock*)
    (remhash key *quic-connections*)))

(defun quic-connection-table-count ()
  (bt:with-lock-held (*quic-connections-lock*)
    (hash-table-count *quic-connections*)))

(defun quic-connection-table-find (dcid-key scid-key)
  "The connection registered for DCID-KEY, else for SCID-KEY."
  (bt:with-lock-held (*quic-connections-lock*)
    (or (gethash dcid-key *quic-connections*)
        (unless (string= scid-key "")
          (gethash scid-key *quic-connections*)))))

(defun quic-connection-table-add (dcid-key scid-key maker)
  "Find or create the connection for the handshake identified by DCID-KEY and
SCID-KEY. Returns (VALUES CONN CREATED-P).

MAKER runs under the table lock so two workers cannot each create a connection
for the same handshake and split its packets between them. It only allocates;
anything that calls back into application code happens after the lock drops."
  (bt:with-lock-held (*quic-connections-lock*)
    (let ((conn (or (gethash dcid-key *quic-connections*)
                    (unless (string= scid-key "")
                      (gethash scid-key *quic-connections*)))))
      (if conn
          (values conn nil)
          (let* ((new (funcall maker))
                 (server-key (ironclad-unsafe:byte-array-to-hex-string
                              (quic-cid->bytes (quic-connection-scid new)))))
            (setf (gethash dcid-key *quic-connections*) new
                  (gethash server-key *quic-connections*) new)
            (values new t))))))

(defun quic-connection-table-connections ()
  "A fresh list of the distinct connection objects in the table."
  (bt:with-lock-held (*quic-connections-lock*)
    (let ((seen (make-hash-table :test 'eq))
          (out '()))
      (maphash (lambda (key conn)
                 (declare (ignore key))
                 (unless (gethash conn seen)
                   (setf (gethash conn seen) t)
                   (push conn out)))
               *quic-connections*)
      out)))

(defun quic-connection-table-prune (predicate)
  "Remove every entry whose connection satisfies PREDICATE, returning the
distinct removed connections. PREDICATE runs under the lock, so it must only
read the connection's own slots."
  (bt:with-lock-held (*quic-connections-lock*)
    (let ((dead (make-hash-table :test 'eq))
          (keys '())
          (out '()))
      (maphash (lambda (key conn)
                 (when (funcall predicate conn)
                   (push key keys)
                   (unless (gethash conn dead)
                     (setf (gethash conn dead) t)
                     (push conn out))))
               *quic-connections*)
      (dolist (key keys)
        (remhash key *quic-connections*))
      out)))
(defvar *quic-completed-handshakes* 0
  "Count of server handshakes completed (first flight). Monotonic.")
(defvar *quic-server-sessions* (make-hash-table :test 'equal)
  "Resumption sessions by ticket-id hex: plist (:psk :issued-at).")
(defvar *quic-server-connection-open-callback* nil
  "Function (conn) called when a new server connection is created.")

(defvar *quic-maintenance-timer* nil
  "Repeating maintenance timer handle, or NIL when not running.")

(defvar *quic-server-registry-lock* (bt:make-lock "quic-server-registry")
  "Serializes changes to the process-wide QUIC server registry.

psps workers are threads in one image, and each one calls
QUIC-SERVER-START for every listener.  Two workers inserting their sockets
into *QUIC-SOCKET-PROTOCOLS* at the same time corrupt that hash table: SBCL
reports a failed AVER in GROW-HASH-TABLE, which killed the worker before it
ever served a packet.  The lock also keeps *QUIC-SERVER-SOCKETS* and the
protocol/provider tables from losing an entry to a concurrent writer.")

(defvar *quic-extra-maintenance-conns* nil
  "Client connections needing periodic maintenance (not in the table).")

(defun quic-maintenance-tick ()
  "Periodic maintenance for all connections: loss, keepalive, idle.
Runs on the event loop; never signals (errors are logged)."
  (let ((seen nil)
        (live-extra nil))
    (labels ((sweep (conn)
               (unless (member conn seen :test #'eq)
                 (push conn seen)
                 (handler-case (quic-connection-maintenance conn)
                   (error (c) (quic-log :warn "maintenance: ~A" c)))))
             (quiet-seconds (conn)
               (- (get-universal-time)
                  (quic-connection-last-received-time conn))))
      (dolist (conn (quic-connection-table-connections))
        (sweep conn))
      (dolist (conn *quic-extra-maintenance-conns*)
        (sweep conn)
        (unless (and (eq (quic-connection-state conn) :closing)
                     (> (quiet-seconds conn) 3))
          (push conn live-extra)))
      (setf *quic-extra-maintenance-conns* (nreverse live-extra))
      (quic-prune-closed-conns))))

(defvar *quic-max-connections* 4096
  "Ceiling on connections held at once. Every one costs two table entries, two
CID vectors and a lock, and an entry is created from the DCID in an Initial -
chosen by the peer, before anything is decrypted. The stale-handshake sweep is
what normally keeps the table small; this is the backstop for a flood faster
than that sweep.")

(defun %quic-stale-conn-p (conn now)
  "T when CONN has no reason to still be in the table at NOW: closed and quiet,
or never finished its handshake and has gone quiet. A handshake that has not
completed in that long was never going to, and the peer that made it may not
exist."
  (let ((quiet (- now (max (quic-connection-last-received-time conn) 0))))
    (or (and (eq (quic-connection-state conn) :closing) (> quiet 3))
        (and (member (quic-connection-state conn) '(:initial :handshake))
             (> quiet (max 10 (floor (quic-connection-idle-timeout conn)
                                     1000)))))))

(defun quic-prune-closed-conns ()
  "Drop connections with no reason to keep from the table: those :closing and
quiet for 3+ seconds (the draining period for peer retransmits), and those
still in :initial or :handshake that have gone quiet without finishing. Returns
how many were dropped."
  (let ((now (get-universal-time)))
    (length (quic-connection-table-prune
             (lambda (conn) (%quic-stale-conn-p conn now))))))

(defun quic-ensure-maintenance-timer ()
  "Start the repeating maintenance timer unless already running."
  (unless *quic-maintenance-timer*
    (setf *quic-maintenance-timer*
          (cl-pnet:timer-start 0.025 0.025 #'quic-maintenance-tick))))

(defun quic-socket-protocols (sock)
  "The ALPN offer for server socket SOCK: its own list, or the default."
  (or (gethash sock *quic-socket-protocols*)
      '("h3")))

(defun quic-conn-protocols (conn)
  "The ALPN offer of the socket CONN arrived on: what its handshake may
settle on. Connections remember no choice of their own until the handshake
makes one; the socket's offer is the constraint until then."
  (quic-socket-protocols (quic-connection-udp-socket conn)))
(defun quic-server-start (&key (address "0.0.0.0") (port 4433) cert-path key-path
                               certificate-provider
                               preferred-address preferred-port
                               (protocols '("h3"))
                               (max-streams nil)
                               (reuseport nil))
  "Start QUIC server on UDP ADDRESS:PORT with TLS CERT/KEY. Returns socket.

PROTOCOLS is the ALPN offer the server accepts, in preference order: h3
by default, doq for a DNS-over-QUIC server (RFC 9250). The handshake
fails clients offering none of them (RFC 9001 8.1), and the negotiated
protocol decides which engine answers the connection's streams.

CERT/KEY are this server's certificate, and they win over the two globals: a
caller that passes a certificate is asking for that certificate, and the globals
are only the default for a caller that does not. They were declared ignored, so
every server loaded whatever was in the globals and a deployment that asked for
its own key served somebody else's.

CERTIFICATE-PROVIDER is the hot-reload form: a function of SOCK and the
client's SNI name returning (VALUES cert-path key-path). The socket's
handshakes call it, so a certificate store that replaces its material renews
without restarting the socket, and one UDP port can serve several names."
  (when cert-path
    (setf *quic-server-cert-path* cert-path))
  (when key-path
    (setf *quic-server-key-path* key-path))
  (when certificate-provider
    ;; A provider owns this socket's material. Clearing the globals here is
    ;; not cosmetic: a socket asking for hot reload must not silently fall
    ;; back to whatever static keys the last listener left behind.
    (setf *quic-server-cert-path* nil)
    (setf *quic-server-key-path* nil))
  ;; A server that expects keep-alive load advertises a higher initial
  ;; MAX_STREAMS than the 100 the tests pin; setting the global before any
  ;; connection is created is enough, because the connection struct reads it
  ;; at handshake time. Keeping it here (rather than at the caller) means
  ;; every server, not just psps, can ask for it.
  (when max-streams
    (setf *quic-initial-max-streams-bidi* max-streams
          *quic-initial-max-streams-uni* max-streams))
  (quic-seed-random)
  (when (and preferred-address preferred-port)
    ;; A preferred address is only advertised when it can be served: the port
    ;; here is bound now, and every packet on it runs the same handlers, so
    ;; CID routing needs no second code path.
    (setf *quic-preferred-address* (cons preferred-address preferred-port)
          *quic-preferred-socket*
          (let ((psock (cl-pnet:make-udp-socket preferred-address preferred-port
                                                :reuseport reuseport)))
            (when psock
              (cl-pnet:recv-data psock
                                 (lambda (group)
                                   (quic-server-handle-preferred-burst psock group))
                                 :batch t))
            psock)))
  (let ((sock (cl-pnet:make-udp-socket address port :reuseport reuseport)))
    ;; A NIL socket means the bind failed (EADDRINUSE on a port another
    ;; worker already took, or no reuseport support). Returning NIL lets the
    ;; caller skip this listener instead of dereferencing NIL in RECV-DATA -
    ;; which is what crashed every worker but the first on an H3 listener.
    (unless sock
      (return-from quic-server-start (values nil nil)))
    (%quic-server-attach-socket sock protocols certificate-provider)
    (values sock (cl-pnet:socket-bound-port sock))))

(defun %quic-server-attach-socket (sock protocols certificate-provider)
  "Widen SOCK's receive buffer, register it and start its receive handler."
  ;; Bursts of Initials and of 1-RTT datagrams fill the default 208 KiB
  ;; buffer; the kernel drops what does not fit, and a dropped Initial
  ;; costs a whole round trip. Refusal just leaves the default.
  (cl-pnet:set-udp-receive-buffer sock *quic-receive-buffer-size*)
  (bt:with-lock-held (*quic-server-registry-lock*)
    (push sock *quic-server-sockets*)
    (setf (gethash sock *quic-socket-protocols*) protocols)
    (when certificate-provider
      (setf (gethash sock *quic-socket-cert-providers*) certificate-provider))
    (setf *quic-server-socket* sock))
  (cl-pnet:recv-data sock
                     (lambda (group)
                       (quic-server-handle-burst sock group))
                     :batch t)
  (bt:with-lock-held (*quic-server-registry-lock*)
    (quic-ensure-maintenance-timer)))

(defun quic-server-bound-port (&optional sock)
  "The UDP port QUIC server SOCK is bound to, or NIL when it is gone. With
no argument, the most recently started live socket's port - the answer for
a server started with :PORT 0."
  (let ((target (or sock *quic-server-socket*)))
    (when (and target (member target *quic-server-sockets* :test #'eq))
      (cl-pnet:socket-bound-port target))))

(defun quic-server-live-sockets ()
  "The live QUIC server sockets, most recent first."
  (copy-list *quic-server-sockets*))

(defun quic-server-stop (&optional sock)
  "Stop SOCK, or every QUIC server socket when NIL: close the socket, drop
its connections, and forget its protocols and application bindings. The
event loop keeps running for whatever else lives on it; only a full stop
halts that. The maintenance timer stops when nothing needs it anymore -
no sockets, no connections, no extra client connections waiting on it."
  (bt:with-lock-held (*quic-server-registry-lock*)
    (dolist (s (if sock (list sock) (quic-server-live-sockets)))
      (when (member s *quic-server-sockets* :test #'eq)
        (ignore-errors (cl-pnet:close-connection s))
        (setf *quic-server-sockets* (remove s *quic-server-sockets* :test #'eq))
        (remhash s *quic-socket-protocols*)
        (remhash s *quic-socket-cert-providers*)
        (quic-stream-protocol-stop s)))
    (setf *quic-server-socket* (first *quic-server-sockets*)))
  (let ((live (bt:with-lock-held (*quic-server-registry-lock*)
                (copy-list *quic-server-sockets*))))
    (quic-connection-table-prune
     (lambda (conn)
       (not (member (quic-connection-udp-socket conn) live :test #'eq)))))
  (bt:with-lock-held (*quic-server-registry-lock*)
    (when (and (null *quic-server-sockets*)
               (zerop (quic-connection-table-count))
               (null *quic-extra-maintenance-conns*))
      (when *quic-maintenance-timer*
        (cl-pnet:timer-stop *quic-maintenance-timer*)
        (setf *quic-maintenance-timer* nil))))
  (values))

(defun quic-server-send-version-negotiation (sock pkt addr)
  "Send a Version Negotiation packet in response to PKT."
  (let* ((dcid-bytes (quic-cid->bytes (quic-packet-dcid pkt)))
         (scid-bytes (quic-cid->bytes (quic-packet-scid pkt)))
         (vn-pkt (quic-build-version-negotiation-packet
                  scid-bytes dcid-bytes (list +quic-version-1+))))
    (quic-send-packet sock vn-pkt addr)))

(defun quic-server-handle-version-negotiation (sock bytes addr)
  "Handle a packet with version=0 from client. Parse CID from raw bytes, send VN."
  (declare (optimize (safety 3)))
  (let ((pos 5))
    (when (> (length bytes) pos)
      (let ((dcid-len (aref bytes pos)))
        (incf pos)
        (when (and (>= dcid-len 0) (<= dcid-len 20) (<= (+ pos dcid-len) (length bytes)))
          (let ((dcid-bytes (subseq bytes pos (+ pos dcid-len))))
            (incf pos dcid-len)
            (when (< pos (length bytes))
              (let ((scid-len (aref bytes pos)))
                (incf pos)
                (when (and (>= scid-len 0) (<= scid-len 20) (<= (+ pos scid-len) (length bytes)))
                   (let ((scid-bytes (subseq bytes pos (+ pos scid-len))))
                     (let ((vn-pkt (quic-build-version-negotiation-packet
                                    scid-bytes dcid-bytes (list +quic-version-1+))))
                       (quic-send-packet sock vn-pkt addr))))))))))))

(defun quic-hex-head (bytes n)
  "First N bytes of BYTES as a list for hex-dump logging."
  (coerce (subseq bytes 0 (min n (length bytes))) 'list))

(defun quic-header-aad (packet-bytes ct-start)
  "Copy header bytes [0, CT-START) as the AEAD additional data."
  (subseq packet-bytes 0 ct-start))

(defun quic-initial-keys (dcid-bytes)
  "Derive Initial client key/iv/hp from DCID with a single KDF call."
  (multiple-value-bind (ck civ chp sk siv shp) (derive-initial-keys dcid-bytes)
    (declare (ignore sk siv shp))
    (values ck civ chp)))

(defun quic-try-one-initial-pn (bytes ck civ client-hp header-len try-pn-len)
  "One Initial PN-length trial. Returns (try-pn-len pn trial) or NIL."
  (let* ((trial (copy-seq bytes))
         (trial-pn (quic-unmask-header trial client-hp header-len try-pn-len))
         (ct-start (+ header-len try-pn-len))
         (payload (subseq trial ct-start (length trial)))
         (result (quic-aead-decrypt ck civ trial-pn payload
                                    (quic-header-aad trial ct-start))))
    (quic-log :debug "  try pn-len=~A pn-bits=~A expect-bits=~A trial-pn=~A result=~A"
              try-pn-len (logand (aref trial 0) 3) (1- try-pn-len)
              trial-pn (if result (format nil "OK(~A)" (length result)) "NIL"))
    (when (and (= (logand (aref trial 0) 3) (1- try-pn-len)) result)
      (quic-log :info "  DECRYPT OK: pn-len=~A pn=~A" try-pn-len trial-pn)
      (list try-pn-len trial-pn trial))))

(defun quic-server-try-initial-decrypt (bytes dcid-bytes header-len)
  "Try to decrypt an Initial packet. Returns (values pn-len pn payload) or NIL.
Slices BYTES to the packet boundary via quic-long-header-bounds first, so
trailing datagram padding (RFC 9000 section 14.1) or coalesced packets do not
break AEAD verification."
  (quic-log :info "TRY-DECRYPT: pkt-len=~A header-len=~A dcid=~A"
            (length bytes) header-len
            (ironclad-unsafe:byte-array-to-hex-string dcid-bytes))
  (multiple-value-bind (pn-offset plen) (quic-long-header-bounds bytes)
    (unless (and pn-offset plen
                 (<= (+ pn-offset plen) (length bytes)))
      (quic-log :warn "TRY-DECRYPT: bad long-header bounds")
      (return-from quic-server-try-initial-decrypt nil))
    (let ((bytes (subseq bytes 0 (+ pn-offset plen)))
          (header-len pn-offset))
      (multiple-value-bind (ck civ chp) (quic-initial-keys dcid-bytes)
        (quic-log :debug "TRY-DECRYPT: client-key=~A client-iv=~A client-hp=~A"
                  (ironclad-unsafe:byte-array-to-hex-string ck)
                  (ironclad-unsafe:byte-array-to-hex-string civ)
                  (ironclad-unsafe:byte-array-to-hex-string chp))
        (loop for try-pn-len from 1 to 4
              for hit = (quic-try-one-initial-pn bytes ck civ chp
                                                  header-len try-pn-len)
              when hit return hit)))))

(defun quic-decrypt-initial-payload (key-dcid pkt-bytes ct-start real-pn)
  "AEAD-decrypt an Initial payload. Returns (values plain-text payload-len)."
  (let ((payload (subseq pkt-bytes ct-start (length pkt-bytes))))
    (values (multiple-value-bind (ck civ chp sk siv shp)
                (derive-initial-keys key-dcid)
              (declare (ignore chp sk siv shp))
              (quic-aead-decrypt ck civ real-pn payload
                                 (quic-header-aad pkt-bytes ct-start)))
            (length payload))))

(defun quic-handle-initial-crypto (conn addr plain dcid-bytes)
  "Feed decrypted Initial CRYPTO data; answer with server flight once.
DCID-BYTES is the packet DCID, used for Initial key derivation."
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-handle-initial-crypto nil))
  (let ((crypto-bytes (quic-recv-crypto-data conn plain)))
    (quic-log :info "HANDLE-INITIAL: recv-crypto-data returned ~A"
              (if crypto-bytes (format nil "~A bytes" (length crypto-bytes)) "NIL"))
    (when crypto-bytes
      (quic-log :debug "HANDLE-INITIAL: crypto-bytes first 60=~{~2,'0X~^ ~}"
                (quic-hex-head crypto-bytes 60)))
    ;; Parse only a whole message: CRYPTO frames carry pieces, and a piece on
    ;; its own is not a ClientHello. Waiting here is what lets a multi-frame
    ;; ClientHello assemble instead of crashing the parse on a suffix.
    ;; Check for a complete ClientHello even when CRYPTO-BYTES is NIL: a
    ;; duplicate Initial carries only already-received bytes, and that is
    ;; exactly when the client is asking us to retransmit a flight it missed.
    (let ((message (quic-buffered-handshake-message
                    (quic-connection-handshake-state conn)
                    (quic-connection-initial-crypto-ranges conn))))
      (when message
        (if (quic-connection-handshake-sent-p conn)
            (quic-server-resend-flight conn addr)
            (progn
              (setf (quic-connection-handshake-sent-p conn) t)
              (when (eq (quic-server-send-handshake conn addr message dcid-bytes)
                        :hrr)
                ;; After a HelloRetryRequest the client re-sends its
                ;; ClientHello from CRYPTO offset 0, and we answer with a
                ;; real flight instead of resending the HRR. The ranges go
                ;; with the buffer: they describe the old ClientHello, and
                ;; keeping them would vouch for bytes never received.
                (setf (quic-connection-handshake-sent-p conn) nil
                      (quic-connection-handshake-state conn) (quic-fresh-crypto-buffer)
                      (quic-connection-initial-crypto-ranges conn) nil))))))))

(defun quic-server-handle-initial (conn pkt bytes dcid-bytes addr &optional key-dcid-bytes)
  "Decrypt and process an Initial packet for CONN.
DCID-BYTES is the packet's DCID (header). KEY-DCID-BYTES (default DCID-BYTES)
is tried first; the connection's original DCID is tried as fallback, covering
both post-Retry Initials (server-selected DCID) and follow-ups keyed by the
original DCID (RFC 9001 section 5.2)."
  (quic-log :info "HANDLE-INITIAL: pkt first 32 bytes=~A"
            (ironclad-unsafe:byte-array-to-hex-string
             (subseq bytes 0 (min 32 (length bytes)))))
  (let* ((header-len (or (quic-packet-header-len pkt) 0))
         (key-dcid (or key-dcid-bytes dcid-bytes))
         (alt-dcid (quic-initial-fallback-dcid conn key-dcid))
         (result (quic-try-initial-both conn bytes key-dcid alt-dcid header-len)))
    (unless result
      (quic-log :warn "HANDLE-INITIAL: no decrypt with either DCID, dropping")
      (return-from quic-server-handle-initial nil))
    (destructuring-bind (pn-len real-pn pkt-bytes win-dcid) result
      (let ((ct-start (+ header-len pn-len)))
        (multiple-value-bind (plain payload-len)
            (quic-decrypt-initial-payload (or win-dcid key-dcid) pkt-bytes ct-start real-pn)
          (quic-log :info "HANDLE-INITIAL: pn-len=~A real-pn=~A payload-len=~A plain=~A"
                    pn-len real-pn payload-len
                    (if plain (format nil "OK(~A)" (length plain)) "NIL"))
          (if plain
              (progn
                ;; The packet is authentic. Its number joins the Initial ACK
                ;; range, and the ACK goes out on the spot - but only for
                ;; ack-eliciting packets: answering ACK-only Initials with
                ;; more ACKs is the ping-pong that never converges, and RFC
                ;; 9000 13.2 asks for no ACKs for them at all.
                (when (quic-payload-ack-eliciting-p plain)
                  (quic-record-initial-pn conn real-pn)
                  (quic-maybe-send-initial-ack
                   conn addr
                   (quic-cid->bytes (quic-connection-client-scid conn))
                   (quic-cid->bytes (quic-connection-scid conn))
                   (or win-dcid key-dcid)))
                (quic-handle-initial-crypto conn addr plain dcid-bytes))
              (quic-log :warn "HANDLE-INITIAL: FAILED to decrypt client Initial")))))))

(defun quic-initial-fallback-dcid (conn key-dcid)
  "Original DCID as fallback when it differs from KEY-DCID, else NIL."
  (let ((orig (quic-cid->bytes (quic-connection-dcid conn))))
    (unless (equalp orig key-dcid)
      orig)))

(defun quic-try-initial-both (conn bytes key-dcid alt-dcid header-len)
  "Try packet DCID then fallback DCID. Returns (pn-len pn trial win-dcid)."
  ;; CONN is for the caller's convenience of passing what it already holds;
  ;; the attempts here key off the DCIDs, and the caller does the lookup.
  (declare (ignore conn))
  (let ((r1 (quic-server-try-initial-decrypt bytes key-dcid header-len)))
    (if r1
        (append r1 (list key-dcid))
        (when alt-dcid
          (quic-log :info "HANDLE-INITIAL: retrying with original DCID")
          (let ((r2 (quic-server-try-initial-decrypt bytes alt-dcid header-len)))
            (when r2
              (append r2 (list alt-dcid))))))))

(defun quic-server-issued-cid-p (conn bytes)
  "True when DCID (BYTES, without length prefix) is an issued CID of CONN."
  (dolist (e (quic-connection-issued-cids conn) nil)
    (when (equalp (getf e :cid) bytes) (return t))))

(defun quic-server-next-cid-seq (conn)
  "The next connection-ID sequence to issue on CONN, advancing past it. The
preferred_address CID takes seq 1 when there is one (RFC 9000 18.2), so the
counter - not a constant - is what keeps NEW_CONNECTION_ID frames off it."
  (let ((seq (quic-connection-next-cid-seq conn)))
    (setf (quic-connection-next-cid-seq conn) (1+ seq))
    seq))

(defun quic-server-preferred-tp-bytes (conn)
  "The preferred_address transport parameter value for CONN, or NIL when the
server has no preferred address configured. Mints the alternative CID the RFC
puts at sequence 1 and records it as issued, so packets to it route."
  (when *quic-preferred-address*
    (let* ((entry (quic-server-issue-connection-id
                   conn (quic-server-next-cid-seq conn)))
           (host (car *quic-preferred-address*))
           (port (cdr *quic-preferred-address*)))
      (quic-encode-preferred-address
       host port (getf entry :cid) (getf entry :token)))))

(defun quic-server-issue-connection-id (conn seq-num)
  "Build + record one NEW_CONNECTION_ID entry (RFC 9000 section 5.1)."
  (let* ((cid (cl-ssl.crypto:generate-random-bytes 8))
         (token (cl-ssl.crypto:generate-random-bytes 16))
         (entry (list :seq seq-num :cid cid :token token)))
    (push entry (quic-connection-issued-cids conn))
    entry))

(defun quic-server-send-new-connection-id (conn entry)
  "Send one NEW_CONNECTION_ID frame (type 0x18) for ENTRY."
  (let* ((cid (getf entry :cid))
         (frame (quic-cat
                             (encode-varint #x18)
                             (encode-varint (getf entry :seq))
                             (encode-varint 0) ; retire_prior_to
                             (make-array 1 :element-type '(unsigned-byte 8)
                                         :initial-contents (list (length cid)))
                             cid
                             (getf entry :token))))
    (quic-send-1rtt-packet conn frame)))

(defun quic-server-spare-cid-count (conn)
  "Spare CIDs we may advertise. The peer's active_connection_id_limit counts
every CID it holds, including the one already in use, so we leave that one
slot alone; absent means 2 (RFC 9000 5.1.1). CIDs already issued - the
preferred_address CID at sequence 1 when one was minted, plus any spares
from an earlier call - hold slots too, so they come off the budget; without
that the preferred CID plus a full set of spares exceeds the limit and the
peer closes us with PROTOCOL_VIOLATION."
  (max 0 (- (quic-connection-peer-active-connection-id-limit conn)
            1 ; the CID already in use
            (length (quic-connection-issued-cids conn)))))

(defun quic-server-send-new-connection-ids (conn)
  "Advertise spare CIDs so clients can migrate/load-balance, never more than
the peer's active_connection_id_limit allows."
  (dotimes (i (quic-server-spare-cid-count conn))
    ;; IGNORABLE, not IGNORE: DOTIMES itself reads and sets I around the
    ;; body, so an IGNORE declaration here warns that I is being set and
    ;; read despite being ignored. The body genuinely does not use it.
    (declare (ignorable i))
    (quic-server-send-new-connection-id
     conn (quic-server-issue-connection-id conn (quic-server-next-cid-seq conn)))))

(defun quic-short-packet-match-p (conn bytes processed)
  "True when BYTES carries CONN's SCID (or an issued CID) as DCID and
CONN is not PROCESSED."
  (and (not (eq conn processed))
       (let* ((our-dcid (quic-cid->bytes (quic-connection-scid conn)))
              (dlen (length our-dcid)))
         (and (>= (length bytes) (1+ dlen))
              (let ((dcid (subseq bytes 1 (1+ dlen))))
                (or (equalp dcid our-dcid)
                    (quic-server-issued-cid-p conn dcid)))))))

(defun quic-decrypt-and-dispatch-1rtt (conn bytes addr)
  "Decrypt a 1-RTT packet and dispatch its frames. Caller decides whether
ADDR becomes the peer address. Nothing raised while handling one datagram
may escape into the event loop: a single bad packet would otherwise kill
the loop and every other connection with it, so anything unexpected is
logged and ends this connection instead."
  ;; ADDR is not used here: migration and peer-address updates belong to the
  ;; caller (QUIC-SHORT-PACKET-DISPATCH), which decides per packet whether
  ;; the source address may move.
  (declare (ignore addr))
  (handler-case
      (multiple-value-bind (plain real-pn key-phase)
          (quic-recv-short-header conn bytes)
        (when plain
          (quic-log :info "1RTT-PLAIN pn=~A len=~A ~{~2,'0X~^ ~}"
                    real-pn (length plain)
                    (quic-hex-head plain 120))
          (setf (quic-connection-recv-key-phase conn) key-phase)
          (let ((frames (quic-recv-stream-data conn plain)))
            (quic-record-received-pn conn real-pn
              (and frames (not (equal frames '(:ack)))))
            (quic-note-peer-close conn frames)
            (quic-maybe-send-ack conn))))
    (quic-frame-error (c)
      (quic-log :warn "1-RTT packet discarded: ~A" c))
    (error (c)
      ;; An internal error means this connection's state is suspect: end
      ;; it, but keep the loop and every other connection alive.
      (quic-log :error "Internal error handling 1-RTT packet (~A): ~A"
                (type-of c) c)
      (quic-close-connection conn +quic-internal-error+))))

(defvar *quic-drop-next-short-packets* 0
  "Test hook: drop this many incoming 1-RTT packets (before decrypt).")

(defun quic-short-packet-dispatch (conn bytes addr)
  "Decrypt BYTES for CONN and dispatch its frames; handle migration.
Packets from the pending (unvalidated) address are processed without
moving peer-addr, so the PATH_RESPONSE can complete validation.
A Stateless Reset is recognised before decryption: it never decrypts, so
without this the peer giving up on us looked like a stream of noise instead
of the end of the connection (RFC 9000 section 10.3)."
  (when (quic-stateless-reset-p conn bytes)
    (quic-note-stateless-reset conn)
    (return-from quic-short-packet-dispatch nil))
  ;; :third is a different address while one is already being validated, and
  ;; :refused is an address the peer told us not to follow. Neither is a packet
  ;; to decrypt: the first is an address we are not expecting, the second is one
  ;; the peer refused to move to.
  (unless (member (quic-note-peer-address conn addr) '(:third :refused))
    (quic-decrypt-and-dispatch-1rtt conn bytes addr))
  (quic-maybe-resend-handshake-done conn)
  ;; An ACK in this packet may have freed congestion window.  Without a pass
  ;; here the next flight waits for the 25 ms maintenance timer, which caps a
  ;; bulk stream at one window per tick: right after a peer's ACK is exactly
  ;; when there is room to send more.  The client path already does this.
  (quic-connection-maintenance conn))

(defparameter *quic-stateless-reset-secret*
  (cl-ssl.crypto:generate-random-bytes 32)
  "Key for deriving Stateless Reset tokens (RFC 9001 section 5.8.1).")

(defun quic-stateless-reset-token (cid-bytes)
  "Keyed reset token for CID: first 16 bytes of HMAC(secret, CID). Lets the
server answer unknown CIDs without connection state."
  (subseq (cl-ssl.crypto:hmac-sha256 *quic-stateless-reset-secret* cid-bytes) 0 16))

(defun quic-build-stateless-reset (cid-bytes)
  "Build a Stateless Reset packet: unpredictable short-header-looking bytes
with the token in the last 16 octets (RFC 9000 section 10.3). The first
byte keeps the short-header form (0x80 clear) so receivers accept it."
  (let* ((first (logand #x7F (random 128)))
         (body (cl-ssl.crypto:generate-random-bytes 4)))
    (quic-cat (vector (logior #x40 first)) body
              (quic-stateless-reset-token cid-bytes))))

(defun quic-server-handle-short-packet (bytes addr &optional sock)
  "Handle a 1-RTT short-header packet from ADDR. SOCK is the socket it
arrived on; this function only decrypts and dispatches, and the caller
(QUIC-SERVER-HANDLE-ONE-PACKET) is what notes a preferred-socket arrival
through quic-server-note-preferred-arrival.
Uses maphash with dedup to avoid processing the same connection twice
(connections are stored under both DCID and SCID keys in *quic-connections*).
Returns the processed connection (or NIL)."
  (declare (ignore sock))
  (declare (optimize (safety 3)))
  (quic-log :info "SHORT-PKT: ~A bytes head=~{~2,'0X~^ ~}"
            (length bytes)
            (quic-hex-head bytes 12))
  (quic-log :info "SHORT-PKT: ~A conns in table"
            (quic-connection-table-count))
  (let ((processed nil))
    ;; Inbound 1-RTT packets carry OUR SCID as DCID (RFC 9000 section 7.2).
    ;; A snapshot, not a sweep under the table lock: dispatching can send and
    ;; can prune, and neither may nest inside the table's lock.
    (dolist (conn (quic-connection-table-connections))
      (when (quic-short-packet-match-p conn bytes processed)
        (setf processed conn)
        (if (plusp *quic-drop-next-short-packets*)
            (progn (decf *quic-drop-next-short-packets*)
                   (quic-log :warn "TEST-HOOK dropped 1-RTT (~A bytes)"
                             (length bytes)))
            (quic-short-packet-dispatch conn bytes addr))))
    ;; Unknown short-header DCID: answer with a Stateless Reset
    ;; (RFC 9000 section 10.3.1) so the peer learns the connection is gone.
    (unless processed
      (let* ((dlen (aref bytes 1))
             (dcid (and (> dlen 0) (>= (length bytes) (+ 2 dlen))
                        (subseq bytes 2 (+ 2 dlen)))))
        (when (and dcid *quic-server-socket*)
          (quic-send-packet *quic-server-socket*
                           (quic-build-stateless-reset dcid) addr)
          (quic-log :info "Sent Stateless Reset for unknown CID (len ~A)" dlen))))
    processed))

(defun quic-server-table-has-room-p ()
  "T when another connection may be added. A connection is made per unseen
DCID, so a flood of spoofed Initials gets one each; sweep first, which is
normally enough, and only refuse the newcomer when the table is still full of
connections that have every reason to stay."
  (or (< (quic-connection-table-count) *quic-max-connections*)
      (progn (quic-prune-closed-conns)
             (let ((held (quic-connection-table-count)))
               (if (< held *quic-max-connections*)
                   t
                   (progn (quic-log :warn "refusing a connection: ~A already held"
                                    held)
                          nil))))))

(defun quic-server-find-or-create-conn (pkt sock)
  "Find or create connection for PKT. Returns connection.
Handles the QUIC CID model: Initial uses client's DCID, Handshake uses server's SCID as DCID."
  (let* ((dcid-key (ironclad-unsafe:byte-array-to-hex-string (quic-cid->bytes (quic-packet-dcid pkt))))
         (scid-key (ironclad-unsafe:byte-array-to-hex-string (quic-cid->bytes (quic-packet-scid pkt))))
         (conn (quic-connection-table-find dcid-key scid-key))
         (created nil))
    (unless conn
      (unless (quic-server-table-has-room-p)
        (return-from quic-server-find-or-create-conn nil))
      (multiple-value-setq (conn created)
        (quic-connection-table-add
         dcid-key scid-key
         (lambda ()
           (let ((new-scid (let ((arr (make-array 8 :element-type '(unsigned-byte 8))))
                             (dotimes (i 8 arr)
                               (setf (aref arr i) (random 256))))))
             (make-quic-connection :role :server
                                   :dcid (quic-packet-dcid pkt)
                                   :scid (make-quic-cid :bytes new-scid)
                                   :client-scid (quic-packet-scid pkt)
                                   :udp-socket sock))))))
    (when created
      ;; Stamp it as heard-from now. It is created from a DCID the peer
      ;; chose, before anything is decrypted, so without this a spoofed
      ;; Initial leaves a connection whose last-received-time is 0 - and the
      ;; idle check skips those, which would let one connection per spoofed
      ;; packet sit in the table for ever. The callback runs outside the
      ;; table lock: it is application code and may look at connections.
      (setf (quic-connection-last-received-time conn) (get-universal-time))
      (when *quic-server-connection-open-callback*
        (funcall *quic-server-connection-open-callback* conn)))
    conn))

(defvar *quic-0rtt-received* nil
  "Diagnostic: recent 0-RTT deliveries as (:bytes N :state S) plists, newest first (capped at 32).")

(defun quic-server-handle-0rtt-packet (conn pkt bytes addr)
  "Decrypt a 0-RTT packet with early RX keys and process its frames.
Drops packets without an accepted PSK; CRYPTO frames are skipped, not
buffered (forbidden in 0-RTT, RFC 9000 §17.2.3)."
  (declare (ignore pkt addr))
  (let ((key (quic-connection-early-rx-key conn))
        (iv (quic-connection-early-rx-iv conn))
        (hp (quic-connection-early-rx-hp conn)))
    (unless (and key iv hp (quic-connection-psk-accepted conn))
      (return-from quic-server-handle-0rtt-packet nil))
    (multiple-value-bind (plain real-pn)
        (quic-decrypt-long-payload bytes key iv hp)
      (when plain
        (let ((before (quic-connection-data-received conn))
              (state (quic-connection-state conn)))
          (quic-record-received-pn conn real-pn)
          (let ((*quic-0rtt-mode* t))
            (quic-process-frames conn plain))
          (let ((delta (- (quic-connection-data-received conn) before)))
            (when (> delta 0)
              (push (list :bytes delta :state state) *quic-0rtt-received*)
              (when (> (length *quic-0rtt-received*) 32)
                (setf (cdr (nthcdr 31 *quic-0rtt-received*)) nil)))
            (quic-log :info "0-RTT: delivered ~A stream bytes (state ~A)"
                      delta state)
            t))))))

(defun quic-server-find-conn (pkt)
  "Look up the connection for PKT by DCID (then SCID). Never creates one."
  (let* ((dcid-key (ironclad-unsafe:byte-array-to-hex-string (quic-cid->bytes (quic-packet-dcid pkt))))
         (scid-key (ironclad-unsafe:byte-array-to-hex-string (quic-cid->bytes (quic-packet-scid pkt)))))
    (quic-connection-table-find dcid-key scid-key)))

(defvar *quic-require-retry* nil
  "When T, tokenless client Initials get a Retry instead of a flight.")

(defun quic-server-send-retry (sock addr version client-dcid-bytes server-scid-bytes)
  "Send a Retry packet to client at ADDR, advertising SERVER-SCID-BYTES
as the DCID to use. Returns the generated token."
  (let* ((token (quic-make-retry-token (if (stringp addr) addr (format nil "~A" addr))
                                       (if (listp addr) (getf addr :port) 0)))
         (retry-pkt (quic-build-retry-packet version client-dcid-bytes
                                              server-scid-bytes token)))
    (quic-send-packet sock retry-pkt addr)
    token))

(defun quic-server-validate-initial-token (token addr)
  "Validate the token from a client's Initial. Returns T if valid or if token is empty."
  (or (= (length token) 0)
      (quic-validate-retry-token token
                                 (if (stringp addr) addr (format nil "~A" addr))
                                 (if (listp addr) (getf addr :port) 0))))

(defun quic-server-count-received (conn n)
  "Count N bytes of an incoming datagram for the anti-amplification limit."
  (quic-note-amplification-received conn n))

(defun quic-server-version-negotiation-p (bytes)
  "True for a Version Negotiation packet, which is the one long header with
every version field zero (RFC 9000 6.1)."
  (and (>= (length bytes) 7)
       (= (aref bytes 1) 0) (= (aref bytes 2) 0)
       (= (aref bytes 3) 0) (= (aref bytes 4) 0)))

(defun quic-server-touch-conn (conn addr)
  "Record that the peer is still there, and validate the address it came from.
Returns NIL when the packet is not one to act on: a third address while another
is being validated, or a new address from a peer that sent
disable_active_migration.
Anything on the 0-RTT or Handshake path has to pass the same check as 1-RTT.
Overwriting peer-addr here instead is what let a packet from anywhere move the
connection, and a 0-RTT packet is the easiest one to inject for it: it is
decrypted with keys the client published before the handshake finished, and it
carries the client's early data."
  (setf (quic-connection-last-received-time conn) (get-universal-time))
  (let ((verdict (quic-note-peer-address conn addr)))
    (not (member verdict '(:third :refused)))))

(defun quic-server-handle-0rtt-for (pkt bytes addr)
  "Handle a 0-RTT packet, but only on a connection we already have: a stray
or reordered 0-RTT packet must never bring one into being."
  (let ((conn (quic-server-find-conn pkt)))
    (when (and conn (quic-server-touch-conn conn addr))
      (quic-server-handle-0rtt-packet conn pkt bytes addr)
      (quic-connection-maintenance conn))))

(defun quic-server-handle-established-for (conn pkt bytes addr sock dgram-len)
  "Route a 0-RTT or Handshake packet on a connection we have, or create one
for an Initial, then run maintenance. CONN is NIL when the table is full and
the connection was refused, which is a dropped packet rather than an error."
  (unless conn
    (return-from quic-server-handle-established-for nil))
  (when (quic-server-touch-conn conn addr)
    (when (eq (quic-packet-type pkt) :initial)
      (quic-server-handle-initial-packet sock conn pkt bytes addr dgram-len))
    (when (eq (quic-packet-type pkt) :handshake)
      (quic-server-handle-handshake-packet conn pkt bytes addr))
    ;; Any packet can raise the anti-amplification budget; a Handshake packet
    ;; also validates the address. A flight withheld for the budget is sent
    ;; from here, once what arrived makes room for the next datagram.
    (when (quic-connection-server-flight-pending conn)
      (quic-server-flush-pending-flight conn))
    (quic-connection-maintenance conn)))

(defun quic-server-handle-long-header-packet (sock pkt bytes addr dgram-len)
  "Dispatch one decoded long-header packet to the handler for its type."
  (if (eq (quic-packet-type pkt) :0rtt)
      (quic-server-handle-0rtt-for pkt bytes addr)
      (quic-server-handle-established-for
       (quic-server-find-or-create-conn pkt sock)
       pkt bytes addr sock dgram-len)))

(defun quic-server-handle-preferred-packet (sock data addr)
  "Handle a datagram on the preferred socket exactly like the main one: CID
routing needs no second code path, so this only changes where the answer can
come from (see quic-server-note-preferred-arrival)."
  (quic-server-handle-packet sock data addr))

(defun quic-server-note-preferred-arrival (sock conn)
  "After a 1-RTT packet for CONN arrives on the preferred socket SOCK, answer
from there from now on. 1-RTT means post-handshake by construction, and a
packet arriving here means the client migrated to the preferred address
(RFC 9000 9.6.2) - handshake traffic never switches, because it predates any
migration. The switch converges rather than firing on one exact packet: a few
early answers from the original address are retransmissions the client
already handles, while never switching would strand the migration."
  (when (and (eq sock *quic-preferred-socket*)
             (member (quic-connection-state conn) '(:1rtt :confirmed))
             (not (eq (quic-connection-udp-socket conn) sock)))
    (setf (quic-connection-udp-socket conn) sock)
    (quic-log :info "Sending to peer from preferred address now")))

(defun quic-server-handle-long-header (sock bytes addr &optional dgram-len)
  "Handle a long-header packet from ADDR on SOCK. DGRAM-LEN is the size of the
datagram it arrived in, which is what the anti-amplification budget counts.
Nothing raised here may
escape into the event loop: an error unwinding out of a libev callback
trips libev's recursion assertion and kills every connection, so an
unexpected condition is logged and this packet dropped."
  (declare (optimize (safety 3)))
  (handler-case
      (let ((version (when (>= (length bytes) 5)
                      (logior (ash (aref bytes 1) 24) (ash (aref bytes 2) 16)
                              (ash (aref bytes 3) 8) (aref bytes 4)))))
        (cond
          ;; A Version Negotiation packet is the one with version 0.
          ((quic-server-version-negotiation-p bytes)
           (quic-server-handle-version-negotiation sock bytes addr))
          ;; An Initial with a version we do not support gets a Version
          ;; Negotiation packet listing what we do support (RFC 9000 6.1).
          ((and version (not (member version (list +quic-version-1+ +quic-version-2+)
                                    :test #'=)))
           (quic-server-handle-version-negotiation sock bytes addr))
          (t
           (let ((pkt (handler-case (decode-long-header bytes)
                        (error (c) (declare (ignore c)) nil))))
             (when pkt
               (quic-server-handle-long-header-packet
                sock pkt bytes addr dgram-len))))))
    (quic-frame-error (c)
      ;; Initial and Handshake keys are public, so anyone can craft a packet
      ;; whose frames do not parse; that is internet noise, not a server
      ;; fault. Discarded at :debug: nothing an operator can act on, and a
      ;; scanner can otherwise fill the log with [WARN] lines that look like
      ;; failures of ours.
      (quic-log :debug "server: long-header packet discarded: ~A" c))
    (error (c)
      (quic-log :error "server: error handling long-header packet (~A): ~A"
                (type-of c) c))))

(defun quic-server-handle-initial-packet (sock conn pkt bytes addr &optional datagram-len)
  "Validate token (possibly Retry) then decrypt an Initial packet.
DATAGRAM-LEN is the size of the datagram the packet arrived in, which is what
the anti-amplification budget counts: a client's Initial is padded to 1200
bytes (RFC 9000 section 14.1), and counting the unpadded packet instead would
charge it for a fraction of what it sent."
  (let ((token (quic-packet-token pkt)))
    ;; Everything the client sends counts towards what we may send back, token
    ;; or not: without this a tokenless connection would start with a budget
    ;; of zero and the handshake flight could never go out.
    (quic-server-count-received conn (or datagram-len (length bytes)))
    (when (and *quic-require-retry* (= (length token) 0))
      (quic-log :info "Retry required, challenging tokenless Initial")
      (quic-challenge-with-retry sock conn pkt addr)
      (return-from quic-server-handle-initial-packet))
    (unless (quic-server-validate-initial-token token addr)
      (quic-log :warn "Invalid retry token, sending new retry")
      (quic-challenge-with-retry sock conn pkt addr)
      (return-from quic-server-handle-initial-packet))
    ;; A token we issued proves the client has an address it can receive at,
    ;; so this connection does not start out limited to three times what we
    ;; have received (RFC 9000 section 8.1). This is what makes the
    ;; NEW_TOKEN we hand out after a handshake worth anything.
    (when (plusp (length token))
      (quic-mark-address-validated conn "Initial carried a valid token"))
    ;; Initial keys derive from the packet DCID: the original
    ;; DCID pre-Retry, the server-selected DCID post-Retry
    ;; (RFC 9001 section 5.2).
    (quic-server-handle-initial conn pkt bytes
                                (quic-cid->bytes (quic-packet-dcid pkt))
                                addr)))

(defun quic-challenge-with-retry (sock conn pkt addr)
  "Mark retry-used and send a Retry for PKT's DCID with our SCID."
  (setf (quic-connection-retry-used-p conn) t)
  (quic-server-send-retry sock addr
                          (quic-connection-version conn)
                          (quic-cid->bytes (quic-packet-dcid pkt))
                          (quic-cid->bytes (quic-connection-scid conn))))


(defun quic-server-send-handshake-done (conn addr)
  "Send HANDSHAKE_DONE frame (0x1e, RFC 9000 section 19.20)."
  (declare (ignore addr))
  (if *quic-skip-next-handshake-done*
      (progn (setf *quic-skip-next-handshake-done* nil)
             (quic-log :warn "TEST-HOOK skipped HANDSHAKE_DONE"))
      (let ((payload (make-array 1 :element-type '(unsigned-byte 8) :initial-contents '(#x1e))))
        (quic-send-1rtt-packet conn payload))))

(defun quic-maybe-resend-handshake-done (conn)
  "Re-send HANDSHAKE_DONE while unconfirmed (server :1rtt, pending flag).
Covers DONE-only loss that PTO may miss; rate-limited to 500ms."
  (when (and (eq (quic-connection-role conn) :server)
             (eq (quic-connection-state conn) :1rtt)
             (quic-connection-handshake-done-pending conn)
             (> (- (quic-current-time-us)
                   (quic-connection-handshake-done-last-sent conn))
                500000))
    (setf (quic-connection-handshake-done-last-sent conn) (quic-current-time-us))
    (quic-log :info "Re-sending HANDSHAKE_DONE (unconfirmed)")
    (quic-server-send-handshake-done conn nil)))

(defun quic-server-handle-handshake-packet (conn pkt bytes addr)
  "Handle client's Handshake packet: decrypt with client handshake keys, process Finished."
  ;; PKT (the packet header, for logging or lookup elsewhere) is not read:
  ;; BYTES carries everything this handler decrypts.
  (declare (ignore pkt))
  (let ((c-hs-key (quic-connection-recv-hs-key conn))
        (c-hs-iv (quic-connection-recv-hs-iv conn))
        (c-hs-hp (quic-connection-recv-hs-hp conn)))
    ;; Draining: never resurrect an aborted connection (a client that
    ;; lost our CONNECTION_CLOSE may still be retransmitting Finished).
    (when (eq (quic-connection-state conn) :closing)
      (return-from quic-server-handle-handshake-packet))
    (unless (and c-hs-key c-hs-iv c-hs-hp)
      (return-from quic-server-handle-handshake-packet))
    (multiple-value-bind (plain real-pn)
        (quic-decrypt-long-payload bytes c-hs-key c-hs-iv c-hs-hp)
      (when plain
        ;; A Handshake packet from the client validates its address and lifts
        ;; the anti-amplification limit (RFC 9000 section 8.1). Waiting for
        ;; Finished was too late: a flight larger than three times the
        ;; client's Initial could not be delivered to reach it.
        (quic-mark-address-validated conn "client Handshake packet seen")
        ;; ACK what is ack-eliciting before processing: the Finished below
        ;; may complete the handshake, and its ACK must not wait for that.
        (when (quic-payload-ack-eliciting-p plain)
          (quic-record-handshake-pn conn real-pn)
          (quic-maybe-send-handshake-ack conn addr))
        ;; Handshake-level CRYPTO is its own stream with its own offsets
        ;; (RFC 9001 4.1.3), so it must not be reassembled into the Initial
        ;; buffer: the client's Certificate, CertificateVerify and Finished
        ;; start again at offset zero and would overwrite our ClientHello.
        (let ((crypto-data (quic-recv-handshake-crypto conn plain)))
          (when crypto-data
            (quic-server-process-client-handshake conn crypto-data addr)))))))

(defun quic-verify-client-finished (state client-data)
  "Verify the client Finished against our transcript (RFC 8446 4.4)."
  (let ((ok (quic-verify-finished-message
             state client-data
             (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret state))))
    (quic-log :info "Server: client-Finished verify ~A" (if ok "OK" "MISMATCH"))
    ok))



(defun quic-make-resumption (conn)
  "Create a resumption session for CONN. Returns (ticket-id psk nonce age-add)
and stores the PSK server-side. Needs master secret + CH...client-Finished
transcript in the TLS state."
  (let* ((tls-state (quic-connection-tls13-state conn))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type tls-state))
         (master (cl-ssl.handshake::handshake-state-tls13-master-secret tls-state))
         (th (or (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin tls-state)
                 (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin tls-state)))
         (ticket-id (cl-ssl.crypto:generate-random-bytes 16))
         (nonce (cl-ssl.crypto:generate-random-bytes 8))
         (age-add (cl-ssl.crypto:generate-random-bytes 4)))
    (when (and master th (> (length th) 0))
      (let* ((rms (cl-ssl.crypto:tls13-resumption-master-secret master th hash-type))
             (psk (cl-ssl.crypto:tls13-resumption-psk rms nonce hash-type)))
        ;; Enforce the lifetime we are about to tell the peer about, before
        ;; this one is added rather than only on some later handshake.
        (quic-sweep-server-sessions)
        (setf (gethash (ironclad-unsafe:byte-array-to-hex-string ticket-id) *quic-server-sessions*)
              (list :psk psk :issued-at (get-universal-time) :age-add age-add))
        (values ticket-id psk nonce age-add)))))

(defvar *quic-ticket-lifetime* 3600
  "Seconds a session ticket we issue stays usable. The same number goes into
the NewSessionTicket we send, so it is what the peer is told and what we hold
the ticket for.")

(defvar *quic-max-server-sessions* 10000
  "Ceiling on stored resumption sessions. Each is a PSK plus its metadata, and
one is stored per completed handshake.")

(defun quic-sweep-server-sessions ()
  "Drop sessions past the lifetime we issued them for, and - if that was not
enough - the oldest until the table is back under its ceiling. The lifetime was
recorded and never enforced, so the table only ever grew. Returns how many were
dropped."
  (let ((now (get-universal-time))
        (dropped 0))
    (maphash (lambda (key entry)
               (declare (ignore key))
               (when (> (- now (or (getf entry :issued-at) now))
                        *quic-ticket-lifetime*)
                 (incf dropped)))
             *quic-server-sessions*)
    ;; Collect first, then remove: REMHASH during MAPHASH is the kind of thing
    ;; that depends on the implementation noticing the change underneath it.
    (maphash (lambda (key entry)
               (when (> (- now (or (getf entry :issued-at) now))
                        *quic-ticket-lifetime*)
                 (remhash key *quic-server-sessions*)))
             *quic-server-sessions*)
    ;; Still over the ceiling, which only happens when every session is fresh.
    ;; Then the oldest goes, whatever its age.
    (loop while (> (hash-table-count *quic-server-sessions*)
                    *quic-max-server-sessions*)
          do (let ((oldest (%quic-oldest-session-key)))
               (unless oldest
                 (return))
               (remhash oldest *quic-server-sessions*)
               (incf dropped)))
    dropped))

(defun %quic-oldest-session-key ()
  "The key of the session with the earliest :issued-at, or NIL when the table
is empty."
  (let ((best nil)
        (best-at nil))
    (maphash (lambda (key entry)
               (let ((at (or (getf entry :issued-at) 0)))
                 (when (or (null best-at) (< at best-at))
                   (setf best key best-at at))))
             *quic-server-sessions*)
    best))

(defun quic-ticket-age-ok-p (entry obf-age)
  "Check the obfuscated ticket age against issue time (30s tolerance)."
  (let* ((add-bytes (or (getf entry :age-add)
                        (make-array 4 :element-type '(unsigned-byte 8)
                                    :initial-element 0)))
         (add (logior (ash (aref add-bytes 0) 24) (ash (aref add-bytes 1) 16)
                      (ash (aref add-bytes 2) 8) (aref add-bytes 3)))
         (expected (ldb (byte 32 0)
                        (+ (* (- (get-universal-time) (getf entry :issued-at))
                              1000)
                           add))))
    (< (abs (- obf-age expected)) 30000)))

(defun quic-psk-offer-reason (entry client-payload binder ident)
  "Why this PSK offer cannot be accepted, or NIL when it can.
Checks the ticket age first, then the binder, and says which one failed so
the log line names the reason instead of a bare rejection."
  (cond
    ((not entry) :no-session)
    ((not (quic-ticket-age-ok-p entry (cdr ident))) :ticket-age)
    ((not (quic-verify-binder (getf entry :psk) client-payload binder)) :binder)))

(defun quic-install-early-rx-keys (conn psk client-payload)
  "Derive and install the 0-RTT receive keys for an accepted PSK."
  (multiple-value-bind (early ce key iv hp) (quic-derive-early-keys psk client-payload)
    (declare (ignore early ce))
    (setf (quic-connection-early-rx-key conn) key
          (quic-connection-early-rx-iv conn) iv
          (quic-connection-early-rx-hp conn) hp
          (quic-connection-psk-accepted conn) t)))

(defun quic-server-try-accept-psk (conn parsed client-payload tls-state)
  "Validate a PSK resumption offer. On success installs early RX keys,
binds the TLS handshake chain to the PSK, marks the conn accepted and
single-use deletes the ticket. Returns T on accept, NIL otherwise."
  (handler-case
      (let ((psk-bytes (getf parsed :pre-shared-key)))
        (when (and psk-bytes (getf parsed :early-data-offered))
          (let* ((offer (cl-ssl.handshake::parse-pre-shared-key-client
                         psk-bytes 0 (length psk-bytes)))
                 (ident (first (getf offer :identities)))
                 (binder (first (getf offer :binders))))
            (when (and ident binder (= (length binder) 32))
              (let* ((ticket-id (ironclad-unsafe:byte-array-to-hex-string (car ident)))
                     (entry (gethash ticket-id *quic-server-sessions*))
                     (reason (quic-psk-offer-reason entry client-payload
                                                   binder ident)))
                (when reason
                  (quic-log :info "PSK offer rejected: ~A" reason))
                (unless reason
                  ;; A ticket is single use, so drop it before we commit to
                  ;; accepting: a replay must not find it a second time.
                  (remhash ticket-id *quic-server-sessions*)
                  (let ((psk (getf entry :psk)))
                    (quic-install-early-rx-keys conn psk client-payload)
                    (setf (cl-ssl.handshake::handshake-state-tls13-psk
                           tls-state)
                          psk)
                    (quic-log :info "Accepted PSK resumption offer")
                    t)))))))
    (serious-condition (c)
      (quic-log :warn "PSK accept failed: ~A" c)
      nil)))

(defun quic-server-send-session-ticket (conn)
  "Issue a session ticket (with 0-RTT early_data marker) via 1-RTT CRYPTO."
  (multiple-value-bind (ticket-id psk nonce age-add)
      (quic-make-resumption conn)
    (declare (ignore psk))
    (when ticket-id
      (let* ((early-data-ext (cl-ssl.handshake::encode-extension
                              #x2A #(255 255 255 255)))
             (nst (cl-ssl.handshake::encode-new-session-ticket
                   ticket-id *quic-ticket-lifetime* age-add nonce
                   early-data-ext))
             (frame (quic-cat (encode-varint 6)
                              (encode-varint 0)
                              (encode-varint (length nst))
                              nst)))
        (if (quic-send-1rtt-packet conn frame)
            (quic-log :info "Sent session ticket (~A bytes)" (length ticket-id))
            (quic-log :warn "Session ticket send blocked"))))))

(defun quic-complete-server-handshake (conn addr &optional (first-flight t))
  "Mark 1-RTT and send HANDSHAKE_DONE (always a valid refresh).
Limits, token and H3 startup happen on the first flight only, so
retransmitted Finished messages cannot cause resend storms."
  (setf (quic-connection-state conn) :1rtt)
  ;; The handshake is complete from our side, so the Handshake keys go now
  ;; (RFC 9001 4.9.2). Anything Handshake-level after this cannot be decrypted
  ;; and is dropped, retransmits included - they replay stored bytes and only
  ;; run while unconfirmed.
  (quic-drop-handshake-keys conn)
  ;; The client has our Handshake flight (it sent Finished), so its Initial
  ;; ServerHello was received too. Drop our Initial tracking with the keys:
  ;; retransmitting Initial after completion only makes the client ACK it
  ;; forever, and RFC 9001 4.9.1 lets the server discard Initial keys here.
  (quic-clear-space-sent conn :initial)
  ;; We only get here after reading the client's Finished, which is a
  ;; Handshake packet: that is the point at which RFC 9000 section 8.1 says
  ;; the client's address is validated, and the send limit lifts with it.
  (quic-mark-address-validated conn "client Handshake packet seen")
  (setf (quic-connection-handshake-done-pending conn) t
        (quic-connection-handshake-done-last-sent conn) (quic-current-time-us))
  (quic-log :info "Server handshake complete, sending HANDSHAKE_DONE")
  (quic-server-send-handshake-done conn addr)
  (when first-flight
    (incf *quic-completed-handshakes*)
    (quic-server-send-new-connection-ids conn)
    (quic-server-send-session-ticket conn)
    (quic-send-max-data conn (quic-connection-max-data conn))
    (quic-send-max-streams conn :bidi (quic-connection-local-max-streams-bidi conn))
    (quic-send-max-streams conn :uni (quic-connection-local-max-streams-uni conn))
    ;; The token has to be one we can validate when it comes back: a NEW_TOKEN
    ;; is how a client proves its address on a later connection so we can skip
    ;; the Retry, and random bytes could never be checked. The construction is
    ;; the same HMAC token the Retry path issues and accepts, bound to this
    ;; client's address, so quic-server-validate-initial-token handles both.
    (quic-send-new-token
     conn (quic-make-retry-token (if (stringp addr) addr (format nil "~A" addr))
                                 (if (listp addr) (getf addr :port) 0)))))

(defun quic-flush-early-data (conn)
  "Send data buffered on streams during the handshake."
  (let ((queue (quic-connection-early-data-queue conn)))
    (when queue
      (quic-log :info "Server: flushing ~A buffered early data entries"
                (length queue))
      (setf (quic-connection-early-data-queue conn) nil)
      (dolist (entry (nreverse queue))
        (destructuring-bind (sid data fin) entry
          (quic-server-send-data conn sid data :fin fin))))))

(defun quic-server-transcript-add (conn bytes)
  "Add one client handshake message to our transcript and refresh the hash."
  (let ((state (quic-connection-tls13-state conn)))
    (cl-ssl.handshake:append-handshake-message state bytes)
    (cl-ssl::tls13-recompute-transcript state)))

(defun quic-server-next-client-message (conn)
  "The next complete Handshake-level message from the client, as (values type
bytes), or NIL when the buffer does not hold a whole message yet. Consuming it
is what marks it handled, so a retransmitted flight is not processed twice."
  (let* ((buf (quic-connection-handshake-crypto-buffer conn))
         (pos (quic-connection-hs-consumed conn)))
    (when (and buf
               (<= (+ pos 4) (fill-pointer buf))
               (quic-crypto-bytes-covered-p conn :handshake pos (+ pos 4)))
      (let* ((type (aref buf pos))
             (end (+ pos 4 (logior (ash (aref buf (+ pos 1)) 16)
                                  (ash (aref buf (+ pos 2)) 8)
                                  (aref buf (+ pos 3))))))
        (when (and (<= end (fill-pointer buf))
                   (quic-crypto-bytes-covered-p conn :handshake pos end))
          (setf (quic-connection-hs-consumed conn) end)
          (return-from quic-server-next-client-message
            (values type (subseq buf pos end))))))))

(defun quic-server-check-client-certificate (conn msg)
  "Check the client's Certificate message and remember the leaf.

The message joins the transcript either way, so the CertificateVerify that
follows lines up with what the client signed. An empty list is a client that
declined to authenticate, which we refuse when we asked (RFC 8446 4.4.2)."
  (let* ((state (quic-connection-tls13-state conn))
         (requested (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                     state))
         (ders (quic-parse-certificate-message msg)))
    (quic-server-transcript-add conn msg)
    (cond
      ((null ders)
       (quic-log :warn "Server: the client sent an empty certificate list")
       nil)
      ((null requested)
       ;; We never asked, so a client certificate is an unexpected message.
       (quic-log :warn "Server: the client sent a certificate we did not ask for")
       nil)
      (t
       (let ((leaf (quic-verify-client-certificate-chain ders)))
         (unless leaf
           (return-from quic-server-check-client-certificate nil))
         (setf (quic-connection-client-certificate conn) leaf)
         t)))))

(defun quic-server-check-client-certificate-verify (conn msg)
  "Check the client's CertificateVerify: it signs the transcript through its
Certificate with the client context string, which is what proves the client
holds the key for the certificate it sent (RFC 8446 4.4.3)."
  (let* ((state (quic-connection-tls13-state conn))
         (leaf (quic-connection-client-certificate conn))
         (body (quic-skip-handshake-header msg)))
    (unless (and leaf body (>= (length body) 4))
      (return-from quic-server-check-client-certificate-verify nil))
    ;; The hash is read before the message joins the transcript.
    (let* ((algorithm (logior (ash (aref body 0) 8) (aref body 1)))
           (sig-len (logior (ash (aref body 2) 8) (aref body 3)))
           (signature (subseq body 4 (+ 4 sig-len)))
           (hash (copy-seq
                  (cl-ssl.handshake::handshake-state-tls13-transcript-hash
                   state))))
      (quic-server-transcript-add conn msg)
      (quic-verify-client-certificate-verify leaf algorithm signature hash))))

(defun quic-server-reject-client-auth (conn alert reason)
  "Refuse the client's authentication, saying why in a TLS alert.

A server that quietly stops reading leaves the client waiting for a Finished
that will never come. RFC 8446 4.4.2/4.4.3 says to terminate with
bad_certificate (42) or decrypt_error (51), which a QUIC peer sees as
CONNECTION_CLOSE carrying a TLS alert code (0x0100 + ALERT)."
  (quic-log :warn "Server: rejecting client authentication: ~A" reason)
  (quic-note-connection-error conn
                              "QUIC client authentication rejected: ~A" reason)
  (quic-close-connection conn (quic-alert-code alert))
  (quic-abort-handshake conn :server reason)
  nil)

(defun quic-server-client-finished (conn addr msg)
  "Verify the client's Finished and answer the flight.
The first time round this also starts HTTP/3; a retransmitted Finished, whose
bytes are already in the transcript, only refreshes HANDSHAKE_DONE."
  (let* ((state (quic-connection-tls13-state conn))
         (first-flight (and state
                             (not (member (quic-connection-state conn)
                                          '(:1rtt :closing))))))
    (when first-flight
      (unless (quic-verify-client-finished state msg)
        (quic-abort-handshake conn :server "client Finished verification failed")
        (return-from quic-server-client-finished nil))
      (quic-server-transcript-add conn msg)
      ;; resumption_master_secret covers ClientHello...client Finished.
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin state)
            (copy-seq
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash state))))
    (quic-complete-server-handshake conn addr first-flight)
    (quic-flush-early-data conn)
    (when first-flight
      ;; The negotiated protocol owns the streams from here. Protocol modules
      ;; register themselves with quic-register-stream-protocol.
      (let ((engine (quic-stream-protocol-engine
                     (quic-connection-negotiated-alpn conn))))
        (when engine
          (funcall engine conn))
        (unless engine
          (quic-log :info "no stream engine registered for ALPN ~S"
                    (quic-connection-negotiated-alpn conn)))))
    t))

(defun quic-server-handle-client-auth-message (conn addr type msg)
  "Act on one handshake message from the client. Returns T to keep reading,
NIL to stop, which is what a rejection is."
  (case type
    ;; Certificate: check the chain and remember the leaf.
    (11 (or (quic-server-check-client-certificate conn msg)
            (quic-server-reject-client-auth conn 42 "no acceptable certificate")))
    ;; CertificateVerify: proves the client holds the key.
    (15 (or (quic-server-check-client-certificate-verify conn msg)
            (quic-server-reject-client-auth conn 51
                                            "CertificateVerify did not check out")))
    ;; Finished: verify against the transcript, which by now includes any
    ;; Certificate and CertificateVerify the client sent.
    (20 (quic-server-client-finished conn addr msg))
    (t (quic-log :warn "Server: unexpected handshake message type ~A from client"
                 type)
       nil)))

(defun quic-server-consume-client-auth (conn addr)
  "Consume the client's handshake messages, handling each in order. Returns
when the buffer holds no whole message, or when one of them is refused."
  (loop
    (multiple-value-bind (type msg) (quic-server-next-client-message conn)
      (unless type
        (return))
      (unless (quic-server-handle-client-auth-message conn addr type msg)
        (return)))))

(defun quic-server-process-client-handshake (conn crypto-data addr)
  "The client's Handshake CRYPTO is already in the reassembly buffer; act on
every message that has become complete."
  (declare (ignore crypto-data))
  (quic-server-consume-client-auth conn addr))
(defun quic-packet-total-length (bytes off)
  "Length in bytes of the QUIC packet starting at OFF in BUF (a UDP
datagram), or NIL if it extends to the end of the datagram. Long-header
Initial/Handshake/0-RTT packets are delimited by their Length field
(RFC 9000 sec 17.2); short-header packets (and VN/Retry, which are never
coalesced) extend to the datagram end. Returns NIL on unparsable input."
  (declare (optimize (safety 3)))
  (let ((remain (- (length bytes) off)))
    (when (< remain 6)
      (return-from quic-packet-total-length nil))
    (let ((first (aref bytes off)))
      (if (= (logand first #x80) #x80)
          (let ((version (logior (ash (aref bytes (+ off 1)) 24)
                                 (ash (aref bytes (+ off 2)) 16)
                                 (ash (aref bytes (+ off 3)) 8)
                                 (aref bytes (+ off 4)))))
            (if (or (= version 0)
                    (= (ash (logand first #x30) -4) 3))
                nil
                (multiple-value-bind (pn-offset plen)
                    (quic-long-header-bounds (subseq bytes off))
                  (if (and pn-offset plen (> plen 0)
                           (<= (+ pn-offset plen) remain))
                      (+ pn-offset plen)
                      nil))))
          nil))))

;;; ---- batched sends ----
;;;
;;; A read of a UDP socket hands over several datagrams at once, and the
;;; answers to them are several datagrams too.  Sending them one at a time
;;; is one system call each, which is the cost the batch API exists to
;;; remove.  So while a burst is being processed the sends on that socket
;;; are queued, and the queue goes out in one call at the end of it.
;;;
;;; The queue is PER SOCKET, not per thread, and that is the whole point:
;;; a client and a server can share one event-loop thread, and a send on
;;; the client's socket must not be captured by a burst on the server's.
;;; A thread-wide queue swallows it, and the client's packet goes to the
;;; server's peer.

(defvar *quic-send-queues* (cl-cht:make-cht :test 'eq :size 64 :mode :auto)
  "The send queue of each socket with a burst in progress, socket to the
queue cell.  A cell is (OWNER . ITEMS), OWNER being the thread running the
burst.

A concurrent table rather than a plain one under a global lock: every thread
that sends on a socket consults it, while only the burst owner ever inserts
or removes its own cell.  The table's per-shard locks cover exactly what is
shared - the bucket structure - and leave the owner's ITEMS list private.")

(defun quic-send-packet (socket packet address)
  "Send PACKET to ADDRESS on SOCKET, or queue it while a burst is in progress.

Only the thread that owns the burst may queue into it.  A packet from another
thread is not part of that burst: the owner removes the cell once its batch
has gone out, and an item pushed between that flush and the removal would be
thrown away with the cell.  Sending it directly forfeits the batching for one
datagram; it never forfeits the datagram."
  (let ((cell (cl-cht:cht-gethash socket *quic-send-queues*)))
    (if (and cell (eq (car cell) (bt:current-thread)))
        (push (list packet address) (cdr cell))
        (cl-pnet:send-to socket packet address))))

(defun quic-flush-sends (socket cell)
  "Send everything the burst on SOCKET queued, in one call.

The items are two-element lists, not dotted pairs: the batch API reads
the address with (second item), and on a dotted pair that is the car of
the plist - the :ADDRESS keyword - not the plist.

SEND-TO-BATCH reports how many datagrams the kernel accepted, and a short
count means the rest never left.  Dropping that tail loses a packet the
protocol may never send again - a CONNECTION_CLOSE goes out once - so send
the remainder one at a time, where a refusal at least reaches the caller."
  (let ((items (reverse (cdr cell))))
    (setf (cdr cell) nil)
    (when items
      (let ((sent (or (cl-pnet:send-to-batch socket items) 0)))
        (dolist (item (nthcdr sent items))
          (cl-pnet:send-to socket (first item) (second item)))))))

(defun quic-server-handle-burst (sock group)
  "Handle the datagrams of a read burst on SOCK.

GROUP is what the batch receive hands over: a list of (OCTETS PEER).
Each datagram is handled on its own, exactly as before; what changes is
that the answers wait for the end of the burst and then leave in one
system call."
  (let ((cell (cons (bt:current-thread) nil)))
    (setf (cl-cht:cht-gethash sock *quic-send-queues*) cell)
    (unwind-protect
         (progn
           (dolist (item group)
             (quic-server-handle-packet sock (first item) (second item)))
           (quic-flush-sends sock cell))
      ;; Remove only our own cell: a later burst on this socket must not be
      ;; unmapped by one that started earlier.  The owner is the only writer
      ;; for its key, so an ordinary get-then-remove is ordered by that
      ;; ownership, not by a separate table lock.
      (when (eq (cl-cht:cht-gethash sock *quic-send-queues*) cell)
        (cl-cht:cht-remhash sock *quic-send-queues*)))))

(defun quic-server-handle-preferred-burst (sock group)
  "Handle the datagrams of a read burst on the preferred socket.

The preferred socket is handled exactly like the main one, so the burst
goes the same way; the preferred socket only changes where the answer can
come from."
  (quic-server-handle-burst sock group))

(defun quic-server-handle-packet (sock data addr)
  "Handle incoming QUIC datagram DATA from ADDR on SOCK.
Processes all coalesced packets in the datagram (RFC 9000 sec 12.2).
Runs maintenance for all connections (needed for idle timeout, loss detection, etc.)."
  (declare (optimize (safety 3)))
  (let ((bytes (if (stringp data)
                   (map '(vector (unsigned-byte 8)) #'char-code data)
                   data))
        ;; The loop below rebinds BYTES to each packet in turn; the datagram
        ;; size is what the anti-amplification budget is measured against.
        (dgram-len 0))
    (setf dgram-len (length bytes))
    (when (= (length bytes) 0)
      (return-from quic-server-handle-packet nil))
    (loop with off = 0
          while (< off (length bytes))
          ;; Ignore trailing junk too small to be a packet.
          while (>= (- (length bytes) off) 6)
          do (let ((plen (quic-packet-total-length bytes off)))
               (if (null plen)
                   (progn
                     (quic-server-handle-one-packet sock (subseq bytes off) addr dgram-len)
                     (return))
                   (progn
                     (quic-server-handle-one-packet sock (subseq bytes off (+ off plen)) addr dgram-len)
                     (incf off plen)))))
    ;; Run maintenance for all connections (dedup by identity).
    ;; Needed for idle timeout, loss detection, and flushing queued frames.
    ;; Guarded for the same reason as the packet path: this runs from a
    ;; timer callback, where an escaping error kills the event loop.
    (dolist (conn (quic-connection-table-connections))
      (handler-case (quic-connection-maintenance conn)
        (error (c)
          (quic-log :error "server: error in maintenance (~A): ~A"
                    (type-of c) c))))))

(defun quic-server-handle-one-packet (sock bytes addr &optional dgram-len)
  "Dispatch a single packet (already sliced from its datagram).
This is the last point before libev's callback, so it is where the guard
belongs: an error unwinding out of a C callback trips libev's
recursion-during-release assertion and takes the event loop down with
every connection on it. A malformed packet must cost one packet, never
the process."
  (declare (optimize (safety 3)))
  (handler-case
      (cond
        ((= (logand (aref bytes 0) #x80) #x80)
         (quic-server-handle-long-header sock bytes addr dgram-len))
        (t
         (let ((conn (quic-server-handle-short-packet bytes addr sock)))
           (when conn
             (quic-server-note-preferred-arrival sock conn)))))
    (error (c)
      (quic-log :error "server: error handling packet (~A): ~A" (type-of c) c))))

(defun quic-build-initial-header (dcid scid payload-len &key (use-server-keys t) (token #()) key-dcid (pn 0))
  "Build Initial long header. Returns (values header header-len key iv hp).
   DCID is used for the packet header; KEY-DCID (if provided) is used for key derivation."
  (let* ((pn-len (quic-pn-len-for pn))
         (tag-len 16)
         (ct-len (+ payload-len tag-len))
         (len-val (+ pn-len ct-len))
         (len-bytes (encode-varint len-val))
         (token-len-bytes (encode-varint (length token)))
         (dlen (length dcid))
         (slen (length scid))
         (header-len (+ 1 4 1 dlen 1 slen
                        (length token-len-bytes) (length token)
                        (length len-bytes) pn-len))
         (header (make-array header-len :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref header 0) (logior #xC0 (1- pn-len))) (incf pos)
    (setf (aref header 1) #x00 (aref header 2) #x00
          (aref header 3) #x00 (aref header 4) #x01) (incf pos 4)
    (setf (aref header pos) dlen) (incf pos)
    (replace header dcid :start1 pos) (incf pos dlen)
    (setf (aref header pos) slen) (incf pos)
    (replace header scid :start1 pos) (incf pos slen)
    (replace header token-len-bytes :start1 pos) (incf pos (length token-len-bytes))
    (when (> (length token) 0)
      (replace header token :start1 pos) (incf pos (length token)))
    (replace header len-bytes :start1 pos) (incf pos (length len-bytes))
    (multiple-value-bind (ck civ chp sk-key sk-iv sk-hp)
        (derive-initial-keys (or key-dcid dcid))
      (if use-server-keys
          (values header header-len sk-key sk-iv sk-hp)
          (values header header-len ck civ chp)))))

(defun quic-protect-initial-packet (header header-len frame pn sk-key sk-iv sk-hp)
  "AEAD-encrypt FRAME and apply header protection. Returns packet bytes."
  (let* ((pn-len (quic-pn-len-for pn))
         (pn-offset (- header-len pn-len)))
    (dotimes (i pn-len)
      (setf (aref header (+ pn-offset (- pn-len 1 i)))
            (logand (ash pn (* -8 i)) #xFF)))
    (let* ((aad (let ((a (make-array header-len :element-type '(unsigned-byte 8))))
                  (replace a header)
                  a))
           (ciphertext (quic-aead-encrypt sk-key sk-iv pn frame aad))
           (pkt (let ((b (make-array (+ header-len (length ciphertext))
                                     :element-type '(unsigned-byte 8))))
                  (replace b header)
                  (replace b ciphertext :start1 header-len)
                  b))
           (sample-offset (+ pn-offset 4))
           (sample (make-array 16 :element-type '(unsigned-byte 8)))
           (mask (make-array 16 :element-type '(unsigned-byte 8))))
      (dotimes (i 16)
        (setf (aref sample i) (aref pkt (+ sample-offset i))))
      (let ((cipher (ironclad-unsafe:make-cipher :aes :key sk-hp :mode :ecb)))
        (ironclad-unsafe:encrypt cipher sample mask))
      (setf (aref pkt 0) (logxor (aref pkt 0) (logand (aref mask 0) #x0F)))
      (dotimes (i pn-len)
        (setf (aref pkt (+ pn-offset i))
              (logxor (aref pkt (+ pn-offset i)) (aref mask (1+ i)))))
      pkt)))

(defun quic-build-initial-crypto-bytes (dcid scid payload &key (use-server-keys t) (token #()) key-dcid (pn 0)
                                                              (min-len 0))
  "Build a protected QUIC Initial packet carrying a CRYPTO frame with PAYLOAD.
With MIN-LEN the packet is padded with PADDING frames to that size (RFC 9000
14.1); without it the packet goes out unpadded, which is only correct for
frames that are not ack-eliciting."
  (let* ((frame (quic-cat
                              (encode-varint 6)
                              (encode-varint 0)
                              (encode-varint (length payload))
                              payload)))
    (if (plusp min-len)
        (quic-build-initial-padded dcid scid frame :use-server-keys use-server-keys
                                   :token token :key-dcid key-dcid :pn pn :min-len min-len)
        (multiple-value-bind (header header-len key iv hp)
            (quic-build-initial-header dcid scid (length frame)
                                       :use-server-keys use-server-keys :token token
                                       :key-dcid key-dcid :pn pn)
          (quic-protect-initial-packet header header-len frame pn key iv hp)))))

(defun quic-build-initial-cc-bytes (dcid scid error-code &key (use-server-keys t) key-dcid (pn 0))
  "Build a protected QUIC Initial packet carrying a CONNECTION_CLOSE frame."
  (let* ((reason (make-array 0 :element-type '(unsigned-byte 8)))
         (frame (quic-cat
                              (encode-varint #x1c)
                              (encode-varint error-code)
                              (encode-varint (length reason))
                              reason)))
    (multiple-value-bind (header header-len key iv hp)
        (quic-build-initial-header dcid scid (length frame) :use-server-keys use-server-keys
                                   :key-dcid key-dcid :pn pn)
      (quic-protect-initial-packet header header-len frame pn key iv hp))))

(defun quic-record-initial-pn (conn pn)
  "Record an Initial packet number for Initial-space ACKs, flagging an ACK
owed. Packet numbers restart every space, so Initial PNs live apart from the
1-RTT ack-range: sharing one list would claim packets from the wrong epoch."
  (setf (quic-connection-initial-largest-recv-pn conn)
        (max (quic-connection-initial-largest-recv-pn conn) pn))
  (let ((ranges (quic-connection-initial-ack-range conn))
        (found nil))
    (dolist (r ranges)
      (when (and (<= pn (1+ (cdr r))) (>= pn (1- (car r))))
        (setf found t
              (car r) (min (car r) pn)
              (cdr r) (max (cdr r) pn))))
    (unless found
      (push (cons pn pn) ranges))
    (setf (quic-connection-initial-ack-range conn) ranges
          (quic-connection-initial-ack-pending conn) t)))

(defun quic-record-handshake-pn (conn pn)
  "Record a Handshake packet number for Handshake-space ACKs, flagging an ACK
owed. Same per-space separation as Initial PNs: one shared list would merge
epochs."
  (setf (quic-connection-handshake-largest-recv-pn conn)
        (max (quic-connection-handshake-largest-recv-pn conn) pn))
  (let ((ranges (quic-connection-handshake-ack-range conn))
        (found nil))
    (dolist (r ranges)
      (when (and (<= pn (1+ (cdr r))) (>= pn (1- (car r))))
        (setf found t
              (car r) (min (car r) pn)
              (cdr r) (max (cdr r) pn))))
    (unless found
      (push (cons pn pn) ranges))
    (setf (quic-connection-handshake-ack-range conn) ranges
          (quic-connection-handshake-ack-pending conn) t)))

(defun quic-build-initial-ack-bytes (conn ack-frame hdr-dcid server-scid key-dcid)
  "An ACK-only Initial packet on CONN carrying ACK-FRAME, under the server
Initial keys with the next Initial PN. ACK-only Initials are not
ack-eliciting, so no padding rule applies to them (RFC 9000 14.1 covers
ack-eliciting Initials only)."
  (let ((pn (quic-next-initial-pn conn)))
    (multiple-value-bind (header header-len key iv hp)
        (quic-build-initial-header hdr-dcid server-scid (length ack-frame)
                                   :use-server-keys t :key-dcid key-dcid :pn pn)
      (quic-protect-initial-packet header header-len ack-frame pn key iv hp))))

(defvar *quic-send-initial-acks* t
  "Send ACK-only Initials for the client's Initials as they arrive. Turning
this off leaves a multi-packet peer flight without feedback while it is still
sending; it exists to isolate ACK handling from everything else when a strict
peer stalls, and as a lever under receive pressure.")

(defun quic-build-handshake-ack-bytes (conn ack-frame)
  "An ACK-only Handshake packet on CONN carrying ACK-FRAME, under the server
handshake keys with the next Handshake PN. NIL when the handshake keys do
not exist yet - without our flight there is nothing the peer could have
answered, so there is nothing to acknowledge."
  (let ((state (quic-connection-tls13-state conn)))
    (when state
      (let ((s-hs (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret state)))
        (when s-hs
          (quic-build-hs-packet
           s-hs
           (quic-cid->bytes (quic-connection-client-scid conn))
           (quic-cid->bytes (quic-connection-scid conn))
           ack-frame
           (quic-next-handshake-pn conn)))))))

(defun quic-maybe-send-handshake-ack (conn addr)
  "ACK the client's Handshake packets when any arrived since the last ACK.
Without these a peer retransmits its Finished for as long as we take to
confirm, and each duplicate re-runs the whole Finished pipeline."
  (when (quic-connection-handshake-ack-pending conn)
    (setf (quic-connection-handshake-ack-pending conn) nil)
    (let ((frame (quic-build-ack-frame conn
                                       (quic-connection-handshake-ack-range conn)
                                       (quic-connection-handshake-largest-recv-pn conn))))
      (when frame
        (let ((pkt (quic-build-handshake-ack-bytes conn frame))
              (sock (quic-connection-udp-socket conn)))
          (when (and pkt sock (quic-may-send-amplification conn (length pkt)))
            (quic-send-packet sock pkt (quic-peer-sockaddr addr))
            (quic-note-amplification-sent conn (length pkt))
            (quic-log :info "Sent Handshake ACK for PNs ~A"
                      (quic-connection-handshake-ack-range conn))))))))
(defun quic-maybe-send-initial-ack (conn addr hdr-dcid server-scid key-dcid)
  "ACK the client's Initials when any arrived since the last ACK. Keeps a
multi-packet peer flight alive: without Initial ACKs a strict peer hears
nothing back, declares the path dead and stops retransmitting the very bytes
reassembly is still waiting for (chromium's give-up)."
  (when (and *quic-send-initial-acks*
             (quic-connection-initial-ack-pending conn))
    (setf (quic-connection-initial-ack-pending conn) nil)
    (let ((frame (quic-build-ack-frame conn
                                       (quic-connection-initial-ack-range conn)
                                       (quic-connection-initial-largest-recv-pn conn))))
      (when frame
        (let ((pkt (quic-build-initial-ack-bytes conn frame hdr-dcid server-scid key-dcid))
              (sock (quic-connection-udp-socket conn)))
          (when (and sock (quic-may-send-amplification conn (length pkt)))
            (quic-send-packet sock pkt (quic-peer-sockaddr addr))
            (quic-note-amplification-sent conn (length pkt))
            (quic-log :info "Sent Initial ACK for PNs ~A"
                      (quic-connection-initial-ack-range conn))))))))

(defun quic-derive-key-triple (secret)
  "Derive (values key iv hp) QUIC packet-protection triple from SECRET."
  (values (quic-hkdf-expand-label secret "quic key" #() 16)
          (quic-hkdf-expand-label secret "quic iv" #() 12)
          (quic-hkdf-expand-label secret "quic hp" #() 16)))

(defun quic-server-store-keys (conn piece3)
  "Store all TLS 1.3 keys (handshake + application) on CONN from PIECE3."
  (let ((state (getf piece3 :state)))
    (setf (quic-connection-tls13-state conn) state)
    ;; No hs-key/hs-iv/hs-hp here: sends derive packet keys fresh from the
    ;; secrets with "quic ..." labels (see quic-build-hs-packet), so storing
    ;; the TLS traffic key/iv - and an "hp" label that is not "quic hp" - would
    ;; leave wrong keys for any future reader to trip over.
    ;; Also store client handshake keys for decrypting client Handshake packets
    (multiple-value-bind (key iv hp) (quic-derive-key-triple (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret state))
      (setf (quic-connection-recv-hs-key conn) key (quic-connection-recv-hs-iv conn) iv
            (quic-connection-recv-hs-hp conn) hp))
    (cl-ssl::tls13-switch-to-app-keys state)
    (quic-log :info "APP-KEYS-DIAG c-ap=~{~2,'0X~}"
              (coerce (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret state)
                      'list))
    ;; Derive 1-RTT keys using QUIC labels ("quic key"/"quic iv"/"quic hp"),
    ;; NOT TLS labels which produce different keys.
    (multiple-value-bind (key iv hp) (quic-derive-key-triple (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret state))
      (setf (quic-connection-app-key conn) key (quic-connection-app-iv conn) iv
            (quic-connection-app-hp conn) hp (quic-connection-send-app-secret conn)
            (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret state)))
    (multiple-value-bind (key iv hp) (quic-derive-key-triple (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret state))
      (setf (quic-connection-recv-app-key conn) key (quic-connection-recv-app-iv conn) iv
            (quic-connection-recv-app-hp conn) hp (quic-connection-recv-app-secret conn)
            (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret state)))
    ;; 1-RTT data can now arrive; let the negotiated protocol initialize any
    ;; early connection state before the handshake finishes.
    (let ((hook (quic-stream-protocol-server-init
                 (quic-connection-negotiated-alpn conn))))
      (when hook
        (funcall hook conn)))))

(defconstant +quic-handshake-crypto-chunk+ 1024
  "Largest CRYPTO payload carried in one Handshake packet.

A protected QUIC packet is header + packet number + ciphertext + tag. Strict
peers cap what they will decrypt: aioquic's C AEAD refuses any payload over
1500 bytes (PACKET_LENGTH_MAX), and a 1200-byte path MTU is the safe common
denominator anyway. A certificate chain large enough to push one Handshake
packet past that limit (a Let's Encrypt leaf plus two intermediates does) makes
the whole flight undecryptable to such a peer, so the CRYPTO stream is split
across packets instead of being sent as one oversized one.")

(defun quic-build-handshake-packets (s-hs-traffic dcid scid payload first-pn)
  "Split PAYLOAD into Handshake packets of at most
+QUIC-HANDSHAKE-CRYPTO-CHUNK+ bytes, with consecutive packet numbers starting
at FIRST-PN. Each chunk is its own CRYPTO frame at its stream offset, so a
receiver reassembles the same byte stream from the packets in any order.
Returns (values packets meta), META being one (pn frames space size)
descriptor per packet for sent-packet/loss tracking."
  (let ((packets '())
        (meta '())
        (offset 0)
        (pn first-pn)
        (len (length payload)))
    (loop while (< offset len)
          do (let* ((end (min len (+ offset +quic-handshake-crypto-chunk+)))
                    (chunk (subseq payload offset end))
                    (frame (quic-cat (encode-varint 6)
                                     (encode-varint offset)
                                     (encode-varint (length chunk))
                                     chunk))
                    (pkt (quic-build-hs-packet s-hs-traffic dcid scid frame pn)))
               (push pkt packets)
               (push (list pn (list frame) :handshake (length pkt)) meta)
               (incf pn)
               (setf offset end)))
    (values (nreverse packets) (nreverse meta))))

(defun quic-server-build-flight (conn dcid scid piece3 piece4 &key key-dcid)
  "Build the server's Initial plus Handshake packets. Returns (values init-pkt
hs-pkts meta), HS-PKTS being a non-empty list of Handshake packets carrying the
CRYPTO stream and META one datagram descriptor per flight datagram. DCID is
the header DCID (client's SCID); KEY-DCID is the client's DCID for Initial key
derivation."
  (let* ((sh-payload (getf piece3 :sh-bytes))
         (hs-payload (quic-cat
                                   (getf piece3 :ee-bytes)
                                   (getf piece4 :cr-bytes)
                                   (getf piece4 :cert-bytes)
                                   (getf piece4 :cert-verify-bytes)
                                   (getf piece4 :finished-bytes)))
         (first-hs-pn (quic-next-handshake-pn conn))
         (init-pn (quic-next-initial-pn conn))
         (hs-pkts nil)
         (hs-meta nil))
    (multiple-value-setq (hs-pkts hs-meta)
      (quic-build-handshake-packets (getf piece3 :s-hs-traffic)
                                    dcid scid hs-payload first-hs-pn))
    (let* ((first-hs (first hs-pkts))
           (init-frame (quic-crypto-frame 0 sh-payload))
           (init-pkt (quic-build-initial-padded
                      dcid scid init-frame :key-dcid key-dcid
                      :pn init-pn
                      :min-len (max 0 (- 1200 (length first-hs)))))
           (init-meta (list init-pn (list init-frame)
                            :initial (length init-pkt)))
           (flight-meta
             (if hs-meta
                 (let* ((first-hs-entry (first hs-meta))
                        ;; The first two packets share one datagram: count its
                        ;; bytes once, on the Initial entry, so bytes-in-flight
                        ;; matches the wire and an ACK releases exactly those.
                        (coalesced (list (list init-pn (list init-frame)
                                               :initial
                                               (+ (length init-pkt) (length first-hs)))
                                         (list (first first-hs-entry)
                                               (second first-hs-entry)
                                               :handshake 0))))
                   (cons coalesced (mapcar #'list (rest hs-meta))))
                 (list (list init-meta)))))
      (values init-pkt hs-pkts flight-meta))))

(defun quic-parse-hello-params (conn client-payload)
  "Parse ClientHello; decode and validate QUIC TPs, then apply the
client's limits to our send path. Returns (values parsed cc-error)."
  (let* ((parsed (quic-parse-client-hello client-payload))
         (tp (getf parsed :quic-tp-bytes))
         (decoded-tp (if tp (quic-decode-transport-params tp) nil))
         (cc-error (when decoded-tp
                     (quic-validate-client-transport-params decoded-tp))))
    (when (and decoded-tp (null cc-error))
      (quic-apply-peer-transport-params conn decoded-tp :server))
    ;; Remember what the handshake settled on: the stream engines (H3, DoQ)
    ;; share the transport, so the protocol decision has to outlive this
    ;; function on the connection the callbacks run against.
    (setf (quic-connection-negotiated-alpn conn)
          (quic-select-alpn (getf parsed :alpn) (quic-conn-protocols conn)))
    ;; No ALPN overlap means no handshake: without overlap there is no
    ;; protocol both sides speak, and RFC 9001 8.1 fails the handshake with
    ;; no_application_protocol rather than proceeding with nothing negotiated.
    ;; The caller turns cc-error into a CONNECTION_CLOSE carrying
    ;; CRYPTO_ERROR, never a TLS alert record (RFC 9001 4.8).
    (when (and (null cc-error)
               (null (quic-select-alpn (getf parsed :alpn) (quic-conn-protocols conn))))
      (setf cc-error (quic-alert-code +tls-alert-no-application-protocol+)))
    (quic-log :info "SEND-HANDSHAKE: parsed keys=~A cc-error=~A"
              (loop for (k v) on parsed by #'cddr collect k)
              cc-error)
    (quic-log :info "SEND-HANDSHAKE: session-id=~A" (getf parsed :session-id))
    (values parsed cc-error)))

(defun quic-send-handshake-cc (conn sock hdr-dcid server-scid key-dcid addr cc-error)
  "Answer bad client transport parameters with CONNECTION_CLOSE."
  (quic-send-packet sock
                   (quic-build-initial-cc-bytes hdr-dcid server-scid cc-error
                                                :key-dcid key-dcid
                                                :pn (quic-next-initial-pn conn))
                   (quic-peer-sockaddr addr)))

(defun quic-build-server-flight (conn parsed client-payload key-dcid server-scid)
  "Run ECDH plus hello-ee plus cert-chain steps. Returns (values piece3 piece4)."
  ;; KEY-DCID is not read: orig_dcid below comes from the connection's own
  ;; stored DCID, which the server set from the client's first Initial
  ;; (QUIC-CONNECTION-DCID at accept time) and the client never changes.
  (declare (ignore key-dcid))
  (quic-log :info "SEND-HANDSHAKE: step 1 ecdh")
  (let* ((sock (quic-connection-udp-socket conn))
         (cert-ctx (ensure-quic-tls-context-for-socket
                    sock (getf parsed :server-name)))
         (ecdh (quic-server-ecdh parsed client-payload))
         (reset-token
           (or (quic-connection-stateless-reset-token conn)
               (setf (quic-connection-stateless-reset-token conn)
                     (cl-ssl.crypto:generate-random-bytes 16)))))
    (quic-log :info "SEND-HANDSHAKE: step 2 hello-ee")
    ;; TP orig_dcid is always the client's first DCID; retry_scid is our
    ;; SCID, present only when Retry was used (RFC 9000 section 7.2).
    ;; A valid PSK offer binds the handshake chain and signals acceptance.
    (let* ((psk-accepted (quic-server-try-accept-psk conn parsed client-payload
                                                      (getf ecdh :state)))
           (piece3 (quic-server-build-hello-ee parsed ecdh
                                              :preferred-address (quic-server-preferred-tp-bytes conn)
                                              :orig-dcid (quic-cid->bytes
                                                          (quic-connection-dcid conn))
                                              :reset-token reset-token
                                              :initial-source-cid server-scid
                                              :psk-accepted psk-accepted
                                              :server-protocols (quic-conn-protocols conn)
                                              :retry-scid (when (quic-connection-retry-used-p conn)
                                                            server-scid))))
      (setf (getf piece3 :tls-context) cert-ctx)
      (quic-log :info "SEND-HANDSHAKE: step 3 cert-cv-finished")
      (let ((piece4 (quic-server-build-cert-cv-finished piece3))
            (tls-state (getf piece3 :state)))
        ;; Snapshot CH...server-Finished transcript for the application keys.
        (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin tls-state)
              (copy-seq (cl-ssl.handshake::handshake-state-tls13-transcript-hash tls-state)))
        (values piece3 piece4)))))

(defun quic-build-initial-padded (dcid scid frame &key (use-server-keys t) (token #())
                                                        key-dcid (pn 0) (min-len 1200))
  "Protect FRAME as an Initial packet padded to MIN-LEN bytes. RFC 9000 14.1:
an ack-eliciting Initial rides in a datagram of at least 1200 bytes, and a
132-byte ServerHello Initial meets a strict peer as silence. The padding is
PADDING frames inside the packet, before protection - zeros after the tag
are not PADDING. The length field always needs two bytes at these sizes, so
the header length is exact, not tried."
  (let* ((pn-len (quic-pn-len-for pn))
         (tok-bytes (encode-varint (length token)))
         (header-len (+ 1 4 1 (length dcid) 1 (length scid)
                        (length tok-bytes) (length token) 2 pn-len))
         (need (max 0 (- min-len header-len 16 (length frame))))
         (frame* (if (zerop need)
                     frame
                     (quic-cat frame (make-array need :element-type '(unsigned-byte 8)
                                                     :initial-element 0)))))
    (multiple-value-bind (header header-len2 key iv hp)
        (quic-build-initial-header dcid scid (length frame*)
                                   :use-server-keys use-server-keys :token token
                                   :key-dcid key-dcid :pn pn)
      (assert (and (= header-len2 header-len)
                   (>= (+ header-len2 (length frame*) 16) min-len)))
      (quic-protect-initial-packet header header-len2 frame* pn key iv hp))))

(defun quic-flight-datagrams (init-pkt hs-pkts)
  "The server flight as the datagrams to send, in order. The Initial is
coalesced with the first Handshake packet so a strict peer sees a full-size
Initial datagram; later chunks are separate because coalescing all of them
would exceed the path MTU."
  (cons (concatenate '(vector (unsigned-byte 8)) init-pkt (first hs-pkts))
        (rest hs-pkts)))

(defun quic-send-flight-datagrams (sock init-pkt hs-pkts to)
  "Send every datagram of the flight. Returns the number of bytes handed to
the socket."
  (let ((total 0))
    (dolist (datagram (quic-flight-datagrams init-pkt hs-pkts) total)
      (quic-send-packet sock datagram to)
      (incf total (length datagram)))))

(defun quic-server-send-flight-prefix (conn sock to)
  "Send as much of the stored server flight as the anti-amplification budget
allows, keeping the rest in SERVER-FLIGHT-PENDING for a later flush. Returns
the bytes sent. Each datagram's packets are recorded in their packet-number
space so loss detection and PTO can retransmit their CRYPTO frames.

A Certificate message with intermediates can make the flight larger than
three times the client's Initial. Withholding all of it deadlocks: the client
has nothing to acknowledge, so it never sends the Handshake packet that
validates its address and lifts the limit (RFC 9000 section 8.1). Sending a
prefix gives the client something to ACK; the remainder follows once the
address is validated or the budget grows."
  (let* ((flight (quic-connection-server-flight conn))
         (pending (or (quic-connection-server-flight-pending conn)
                      (when flight
                        (destructuring-bind (init . hs) flight
                          (quic-flight-datagrams init hs)))))
         (pending-meta (or (quic-connection-server-flight-pending-meta conn)
                           (when flight
                             (quic-connection-server-flight-meta conn))))
         (sent 0))
    (loop while (and pending
                     (quic-may-send-amplification conn (length (first pending))))
          do (let ((datagram (pop pending))
                   (meta (and pending-meta (pop pending-meta))))
               (quic-send-packet sock datagram to)
               (quic-note-amplification-sent conn (length datagram))
               (dolist (entry meta)
                 (destructuring-bind (pn frames space size) entry
                   (quic-record-sent-packet conn pn size frames t space)))
               (incf sent (length datagram))))
    (setf (quic-connection-server-flight-pending conn) pending
          (quic-connection-server-flight-pending-meta conn) pending-meta)
    sent))

(defun quic-server-send-space-frames (conn space frames)
  "Send FRAMES in packet-number SPACE as a new packet with the next PN.
Used by server loss recovery and PTO for Initial and Handshake CRYPTO data.
The packet is queued in PENDING-CRYPTO-RESENDS when the anti-amplification
budget does not yet allow it; it is recorded only when actually sent."
  (let* ((frames (quic-normalized-frames frames))
         (payload (quic-concat-frames frames))
         (sock (quic-connection-udp-socket conn))
         (peer (quic-connection-peer-addr conn)))
    (when (and sock peer frames)
      (case space
        (:initial
         (let* ((hdr-dcid (or (quic-connection-initial-send-hdr-dcid conn)
                              (quic-cid->bytes
                               (or (quic-connection-client-scid conn)
                                   (quic-connection-dcid conn)))))
                (key-dcid (or (quic-connection-initial-send-key-dcid conn)
                              (quic-cid->bytes (quic-initial-key-dcid conn))))
                (scid (quic-cid->bytes (quic-connection-scid conn)))
                (pn (quic-next-initial-pn conn))
                (pkt (quic-build-initial-padded
                      hdr-dcid scid payload :use-server-keys t
                      :key-dcid key-dcid :pn pn :min-len 1200)))
           (if (quic-may-send-amplification conn (length pkt))
               (progn
                 (quic-send-packet sock pkt (quic-peer-sockaddr peer))
                 (quic-note-amplification-sent conn (length pkt))
                 (quic-record-sent-packet conn pn (length pkt) frames t :initial)
                 pkt)
               (progn
                 (push (list space pn pkt frames)
                       (quic-connection-pending-crypto-resends conn))
                 pkt))))
        (:handshake
         (let ((secret (or (quic-connection-hs-send-secret conn)
                           (let ((state (quic-connection-tls13-state conn)))
                             (and state
                                  (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret
                                   state))))))
           (when secret
             (let* ((dcid (or (quic-connection-initial-send-hdr-dcid conn)
                              (quic-cid->bytes
                               (or (quic-connection-client-scid conn)
                                   (quic-connection-dcid conn)))))
                    (scid (quic-cid->bytes (quic-connection-scid conn)))
                    (pn (quic-next-handshake-pn conn))
                    (pkt (quic-build-hs-packet secret dcid scid payload pn)))
               (if (quic-may-send-amplification conn (length pkt))
                   (progn
                     (quic-send-packet sock pkt (quic-peer-sockaddr peer))
                     (quic-note-amplification-sent conn (length pkt))
                     (quic-record-sent-packet conn pn (length pkt)
                                              frames t :handshake)
                     pkt)
                   (progn
                     (push (list space pn pkt frames)
                           (quic-connection-pending-crypto-resends conn))
                     pkt))))))
        (:1rtt
         (quic-retransmit-frames conn frames)
         t)))))

(defun quic-server-flush-pending-flight (conn)
  "Send the rest of CONN's flight if the budget now allows it."
  (let ((sock (quic-connection-udp-socket conn))
        (to (quic-connection-peer-addr conn)))
    (when (and sock to (quic-connection-server-flight-pending conn))
      (let ((sent (quic-server-send-flight-prefix conn sock to)))
        (when (plusp sent)
          (quic-log :info "SEND-HANDSHAKE: flushed ~A more bytes, ~A datagrams pending"
                    sent (length (quic-connection-server-flight-pending conn))))))))

(defun quic-send-server-flight (conn sock addr hdr-dcid server-scid key-dcid
                                 piece3 piece4)
  "Store keys, emit Initial plus Handshake packets."
  (let ((sh-bytes (getf piece3 :sh-bytes))
        (ee-bytes (getf piece3 :ee-bytes)))
    (quic-log :debug "SEND-HANDSHAKE: ServerHello (~A bytes) EE (~A bytes)"
              (length sh-bytes) (length ee-bytes)))
  (quic-server-store-keys conn piece3)
  ;; A real flight supersedes any earlier Initial (HelloRetryRequest) flight:
  ;; the client already proved it received the HRR by sending CH2, and
  ;; retransmitting the HRR later would look like a second one.
  (quic-clear-space-sent conn :initial)
  (setf (quic-connection-initial-send-hdr-dcid conn) (copy-seq hdr-dcid)
        (quic-connection-initial-send-key-dcid conn) (copy-seq key-dcid)
        (quic-connection-hs-send-secret conn)
        (copy-seq (getf piece3 :s-hs-traffic)))
  (multiple-value-bind (init-pkt hs-pkts flight-meta)
      (quic-server-build-flight conn hdr-dcid server-scid piece3 piece4
                                :key-dcid key-dcid)
    (quic-log :info "SEND-HANDSHAKE: init=~A hs=~{~A~^+~} sending-to ~A:~A init-first=~{~2,'0X~^ ~}"
              (length init-pkt) (mapcar #'length hs-pkts)

              (getf addr :address) (getf addr :port)
              (quic-hex-head init-pkt 20))
    (setf (quic-connection-server-flight conn) (cons init-pkt hs-pkts)
          (quic-connection-server-flight-meta conn) flight-meta
          (quic-connection-server-flight-pending conn) nil
          (quic-connection-server-flight-pending-meta conn) nil)
    ;; Send what the budget allows rather than withholding the whole flight.
    ;; A chain with intermediates can exceed three times the client's Initial,
    ;; and a withheld flight leaves the client with nothing to acknowledge.
    (let ((sent (quic-server-send-flight-prefix conn sock (quic-peer-sockaddr addr))))
      (if (plusp sent)
          (quic-log :info "SEND-HANDSHAKE: ~A bytes sent, ~A datagrams pending"
                    sent (length (quic-connection-server-flight-pending conn)))
          ;; Nothing fits: a client that sent us a short Initial gets no more
          ;; than three times that back until it proves it can receive. A
          ;; compliant client pads its Initial to 1200 bytes, where the first
          ;; datagram of a chunked flight fits the 3x budget; only a
          ;; non-compliant peer reaches this, and it is handled correctly.
          ;; Hence :debug: the log should not turn another host's protocol
          ;; violation into something an operator thinks they must fix.
          (quic-log :debug "SEND-HANDSHAKE: flight withheld, ~A received ~A sent"
                    (quic-connection-amplification-received conn)
                    (quic-connection-amplification-sent conn))))))


(defun quic-server-resend-flight (conn addr)
  "Re-send the outstanding CRYPTO frames of the stored Initial+Handshake
flight for a duplicate Initial. Each frame is rebuilt in its own packet-number
space with a fresh packet number through the normal amplification budget;
frames already acknowledged are not repeated."
  (let ((meta (quic-connection-server-flight-meta conn))
        (flight (quic-connection-server-flight conn))
        (sock (quic-connection-udp-socket conn)))
    (when (and sock (or meta flight))
      (if meta
          (progn
            (dolist (datagram-meta meta)
              (dolist (entry datagram-meta)
                (destructuring-bind (orig-pn frames space size) entry
                  (declare (ignore size))
                  (let ((sent (find-if
                               (lambda (e)
                                 (and (eql (car e) orig-pn)
                                      (eq (quic-entry-space e) space)))
                               (quic-connection-sent-packets conn))))
                    (when (and sent (not (fifth sent)))
                      (quic-server-send-space-frames conn space frames))))))
            (quic-log :info "Resent outstanding handshake flight frames"))
          ;; Legacy connection with stored datagrams but no descriptors.
          (destructuring-bind (init-pkt . hs-pkts) flight
            (setf (quic-connection-server-flight-pending conn)
                  (quic-flight-datagrams init-pkt hs-pkts)
                  (quic-connection-server-flight-pending-meta conn) nil)
            (let ((sent (quic-server-send-flight-prefix
                         conn sock (quic-peer-sockaddr addr))))
              (quic-log :info "Resent handshake flight (~A bytes)" sent)))))))


(defun quic-server-transcript-payload (conn ch2)
  "Bytes to feed the transcript for the current ClientHello CH2. After a
HelloRetryRequest that is message_hash(CH1), the HRR, then CH2
(RFC 8446 4.4.1); before one it is just the ClientHello."
  (let ((hrr (quic-connection-server-hrr conn)))
    (if (and hrr (quic-connection-client-hello-1 conn))
        (quic-hrr-transcript-payload (quic-connection-client-hello-1 conn) hrr ch2)
        ch2)))

(defun quic-server-send-hello-retry (conn sock hdr-dcid server-scid key-dcid addr parsed ch1)
  "Ask the client for an X25519 key share with a HelloRetryRequest
(RFC 8446 4.1.4). Sent as Initial CRYPTO at offset 0: the client treats
the HRR as the first handshake message, so the transcript stays
CH1, HRR, message_hash(CH1), CH2."
  (let* ((hrr (quic-build-hello-retry-request conn (getf parsed :client-random)))
         (pn (quic-next-initial-pn conn))
         (frame (quic-crypto-frame 0 hrr))
         (pkt (quic-build-initial-padded
               hdr-dcid server-scid frame :use-server-keys t
               :key-dcid key-dcid :pn pn :min-len 1200)))
    (setf (quic-connection-hello-retry-count conn) 1
          ;; CH1 goes into the transcript only as a hash from here on.
          (quic-connection-client-hello-1 conn) (copy-seq ch1)
          (quic-connection-server-hrr conn) hrr
          ;; Remember how to rebuild Initial packets (including a PTO resend
          ;; of this HRR) until the real flight replaces this context.
          (quic-connection-initial-send-hdr-dcid conn) (copy-seq hdr-dcid)
          (quic-connection-initial-send-key-dcid conn) (copy-seq key-dcid)
          (quic-connection-hs-send-secret conn) nil)
    (quic-log :info "SEND-HRR: client offered groups ~{~A~^, ~}, requesting X25519"
              (mapcar #'car (getf parsed :key-shares)))
    (quic-send-packet sock pkt (quic-peer-sockaddr addr))
    (quic-record-sent-packet conn pn (length pkt) (list frame) t :initial)))

(defun quic-server-send-hrr-or-close (conn parsed sock hdr-dcid server-scid key-dcid
                                     addr ch1)
  "Ask for an X25519 key share, or give up. Returns :HRR when a
HelloRetryRequest went out, :CLOSED when it did not. Only one
HelloRetryRequest is allowed (RFC 8446 4.1.4), and a second ClientHello
that still does not carry a usable group is a failed handshake."
  (cond ((quic-connection-hello-retry-count conn)
         (quic-log :warn "ClientHello after HelloRetryRequest still lacks X25519")
         (quic-send-handshake-cc conn sock hdr-dcid server-scid key-dcid addr
                                 +quic-crypto-error+)
         :closed)
        ((null (getf parsed :key-shares))
         (quic-log :warn "Client offered no key share at all")
         (quic-send-handshake-cc conn sock hdr-dcid server-scid key-dcid addr
                                 +quic-crypto-error+)
         :closed)
        (t
         (quic-server-send-hello-retry conn sock hdr-dcid server-scid
                                       key-dcid addr parsed ch1)
         :hrr)))

(defun quic-server-send-handshake (conn addr client-payload key-dcid)
  "Build the server's first response to the ClientHello.
KEY-DCID is the client DCID from the Initial packet, used for Initial
key derivation (original pre-Retry, server-selected post-Retry).
Returns :FLIGHT, :HRR or :CLOSED."
  (declare (optimize (safety 3)))
  (quic-log :info "SEND-HANDSHAKE: starting")
  (let* ((sock (quic-connection-udp-socket conn))
         (hdr-dcid (quic-cid->bytes (quic-connection-client-scid conn)))
         (server-scid (quic-cid->bytes (quic-connection-scid conn))))
    (multiple-value-bind (parsed cc-error)
        (quic-parse-hello-params conn client-payload)
      (cond (cc-error
             (quic-send-handshake-cc conn sock hdr-dcid server-scid key-dcid addr cc-error)
             :closed)
            ((not (quic-client-offered-curve-p parsed :x25519))
             (quic-server-send-hrr-or-close conn parsed sock hdr-dcid server-scid
                                            key-dcid addr client-payload))
            (t
             (handler-case
                 (multiple-value-bind (piece3 piece4)
                     (quic-build-server-flight conn parsed
                                               (quic-server-transcript-payload
                                                conn client-payload)
                                               key-dcid server-scid)
                   (quic-log :info "SEND-HANDSHAKE: flight built")
                   (quic-send-server-flight conn sock addr hdr-dcid server-scid
                                            key-dcid piece3 piece4)
                   :flight)
               (error (e)
                 (quic-log :error "SEND-HANDSHAKE: build error: ~A" e)
                 :closed)))))))

(defun quic-server-send-data (conn stream-id data &key fin)
  "Send DATA on STREAM-ID via QUIC (1-RTT short header, AEAD encrypted).
Splits data into multiple packets if it exceeds the MTU."
  (declare (optimize (safety 3)))
  ;; Buffer early data during handshake, send when complete
  (unless (eq (quic-connection-state conn) :1rtt)
    (quic-log :info "Server send-data before handshake (~A), buffering ~A bytes on stream ~A"
              (quic-connection-state conn) (length data) stream-id)
    (push (list stream-id (copy-seq data) fin)
          (quic-connection-early-data-queue conn))
    (return-from quic-server-send-data t))
  (when (quic-idle-timeout-p conn)
    (quic-close-connection conn)
    (return-from quic-server-send-data nil))
  (quic-send-blocked-data conn stream-id data fin))

