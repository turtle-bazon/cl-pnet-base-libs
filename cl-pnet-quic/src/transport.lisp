(in-package #:cl-pnet-quic)

;;; RFC 9000 transport + RFC 9002 loss recovery (minimal pure CL)

(defconstant +quic-default-urgency+ 3
  "The urgency RFC 9214 section 5.3 gives a stream that sent no
PRIORITY_UPDATE. It lives here rather than in h3.lisp because the send path
consults it, and transport does not depend on the HTTP/3 layer.")

;;; Structured logging
(defvar *quic-defer-ack* nil
  "When true, QUIC-MAYBE-SEND-ACK leaves the ACK for the caller to send.
A receive burst acknowledges every datagram it held with one packet: an ACK
per datagram doubled the packets on the wire, made the peer's congestion
window turn over one packet at a time, and cost a send syscall each.")

(defvar *quic-log-level* :warn
  "Log level for QUIC events. One of :debug :info :warn :error.")

(defmacro quic-log (level fmt &rest args)
  "Log a message at LEVEL (one of :debug :info :warn :error)."
  (let ((level-val (case level (:debug 0) (:info 1) (:warn 2) (:error 3)
                     ;; Unknown LEVEL maps to :warn, so a typo still logs (the
                     ;; expansion prints the level's own name) instead of
                     ;; silently dropping the line.
                     (t 2)))
        (configured (gensym "LOG-LEVEL")))
        ;; The level is read into a gensym, not a name of this macro's own: a
        ;; macro that binds a name shadows every variable of that name in the
        ;; caller, and CURRENT is a name a function may well have a parameter
        ;; of. It cost one log line its argument, and turned a GET query into
        ;; an error.
        `(let ((,configured
                 ;; The default clause matters here too: without one the CASE
                 ;; yields NIL for a level outside the four, and (>= level NIL)
                 ;; is then a constant NIL conflicting with the asserted type
                 ;; REAL - a style warning on every log site. An unrecognised
                 ;; threshold behaves like :warn, this variable's own default.
                 (case *quic-log-level* (:debug 0) (:info 1) (:warn 2) (:error 3)
                   (t 2))))
        (when (>= ,level-val ,configured)
         (format *error-output* "~&[~A] ~?~%"
                 (string-upcase (symbol-name ',level))
                 ,fmt (list ,@args))))))

(defstruct quic-connection-id
  (length 0)
  (bytes #()))

(defstruct quic-stream
  id
  (send-buffer (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (recv-buffer (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (send-window 1048576)
  (recv-window 1048576)
  (send-offset 0)
  (recv-offset 0)
  (recv-consumed 0) ; contiguous bytes handed to the application (flow-control credit)
  state ; :open :half-closed-local :half-closed-remote :closed :reset :reset-sent
  (receive-error nil)
  (recv-ranges nil) ; received (start . end) intervals for reassembly
  (fin-offset nil) ; final offset once FIN arrives, else NIL
  (send-limit nil)) ; per-stream send limit from peer's MAX_STREAM_DATA (nil = peer's initial TP)

(defparameter *quic-receive-buffer-size* (* 4 1024 1024)
  "The SO_RCVBUF asked for on a QUIC socket, in octets.

The kernel caps it at net.core.rmem_max and keeps the default when it
refuses, so a wrong value costs nothing.  The Linux default of 208 KiB is
small for QUIC: one bulk download had 18-45% of its datagrams dropped by
the kernel before the loop could read them.")

(defparameter *quic-active-connection-id-limit* 4
  "active_connection_id_limit we advertise (RFC 9000 5.1.1). A peer that
omits the parameter is treated as 2; we hand out spare connection IDs plus
the one already in use, so 4 leaves room to rotate without ever exceeding
what we are willing to track. Defined here because transport.lisp compiles
before handshake.lisp, which also needs it.")

;; Defined here, not with the other tunables further down: the QUIC-CONNECTION
;; slot defaults below read them, and a defstruct's initforms evaluate when the
;; structure is defined.
(defvar *quic-initial-max-streams-bidi* 100
  "MAX_STREAMS_BIDI the server advertises at handshake time, before the peer
has sent anything. 100 is the conservative default the tests pin; a server
that expects keep-alive load sets it higher via START-QUIC-SERVER, the same
way it sets its certificate.")

(defvar *quic-initial-max-streams-uni* 100
  "MAX_STREAMS_UNI the server advertises at handshake time.")

(defstruct (quic-connection (:constructor %make-quic-connection))
  version
  dcid
  scid
  (packet-number 0)
  (next-packet-number 0)
  (packet-number-initial 0)  ; Initial-space PN counter
  (packet-number-handshake 0) ; Handshake-space PN counter
  (streams (make-hash-table :test 'equal))
  (send-queue nil)
  (stream-priorities (make-hash-table :test 'eql)) ; stream-id -> urgency, RFC 9214
  (recv-queue nil)
  (udp-socket nil)
  (crypto-context nil)
  (handshake-state nil)
  (handshake-crypto-buffer nil) ; Handshake-level CRYPTO reassembly (separate offsets)
  (initial-crypto-ranges nil)   ; Initial-level CRYPTO (offset . end) received
  (handshake-crypto-ranges nil) ; Handshake-level CRYPTO (offset . end) received
  (initial-ack-range nil)       ; Initial-space packet numbers received
  (initial-largest-recv-pn -1)  ; largest Initial PN received
  (initial-ack-pending nil)     ; T when Initial PNs arrived since the last ACK
  (handshake-ack-range nil)     ; Handshake-space packet numbers received
  (handshake-largest-recv-pn -1); largest Handshake PN received
  (handshake-ack-pending nil)   ; T when Handshake PNs arrived since the last ACK
  ;; TLS 1.3 derived keys (set during handshake)
  (hs-key nil)      ; handshake traffic AES-128 key (16 bytes) — for sending
  (hs-iv nil)       ; handshake traffic IV (12 bytes) — for sending
  (hs-hp nil)       ; handshake traffic header protection key (16 bytes) — for sending
  (recv-hs-key nil) ; peer's handshake key (for receiving their handshake pkts)
  (recv-hs-iv nil)  ; peer's handshake IV
  (recv-hs-hp nil)  ; peer's handshake HP key
  (app-key nil)     ; application traffic AES-128 key (16 bytes)
  (app-iv nil)      ; application traffic IV (12 bytes)
  (app-hp nil)      ; application traffic header protection key (16 bytes)
  (recv-app-key nil) ; peer's 1-RTT key (for receiving)
  (recv-app-iv nil)  ; peer's 1-RTT IV (for receiving)
  (recv-app-hp nil)  ; peer's 1-RTT HP key (for receiving)
  (tls13-state nil) ; cl-ssl handshake-state for TLS 1.3 key derivation
  (client-priv nil) ; client X25519 private key (for ECDH)
  (client-pub nil)   ; client X25519 public key
  ;; Flow control (RFC 9000 sec 4 + 10)
  (max-data 1048576)           ; connection-level send limit
  (max-stream-data 1048576)    ; per-stream send limit
  (data-sent 0)                ; connection-level bytes sent
  (data-received 0)            ; connection-level highest-offset bytes received
  (data-consumed 0)            ; connection-level bytes consumed by the app
  (max-data-sent 1048576)      ; max-data value we sent to peer
  (max-data-received 1048576)  ; max-data value peer sent us
  ;; ACK state (RFC 9000 sec 19.3)
  (largest-recv-pn -1)         ; largest PN we've received
  (largest-1rtt-pn -1)         ; largest 1-RTT PN received (App A base)
  (ack-range nil)              ; list of (start . end) PN ranges received
  (ack-need-send nil)          ; T when we need to send an ACK
  (idle-timeout 30000)
  (last-received-time 0) ; internal-universal-time of last received packet
  (role :client)
  (state :initial)
  ;; Client certificate policy. :INHERIT means the global specials apply;
  ;; T/NIL and a trust-store list make the setting per connection, which is
  ;; what lets an unverified test connection and a verified one coexist.
  (allow-untrusted :inherit)
  (trust-store :inherit)
  (peer-addr nil) ; list (:address "..." :port N)
  ;; Loss detection (RFC 9002)
  (sent-packets nil)           ; list of (pn time-sent size frames acked space)
  (largest-acked-pn -1)        ; highest 1-RTT pn acked (packet loss threshold)
  (initial-largest-acked-pn -1) ; highest Initial-space pn acked
  (handshake-largest-acked-pn -1) ; highest Handshake-space pn acked
  (loss-detect-time nil)       ; when to fire 1-RTT loss detection timer
  (initial-loss-detect-time nil) ; Initial-space loss/PTO timer
  (handshake-loss-detect-time nil) ; Handshake-space loss/PTO timer
  (pto-time nil)               ; probe timeout
  (pto-count 0)                ; consecutive PTOs
  (loss-probe-outstanding 0)   ; number of probe packets in flight
  (smoothed-rtt 0)             ; smoothed RTT in microseconds
  (rtt-var 0)                  ; RTT variance
  (min-rtt nil)                ; minimum RTT observed
  (max-ack-delay 0)            ; peer's max_ack_delay in microseconds
  (peer-tp-applied nil)        ; T once peer transport parameters were applied
  (peer-stream-data-bidi 1048576) ; peer's limit for bidi streams WE initiate
  (peer-stream-data-uni 1048576)  ; peer's limit for uni streams WE initiate
  (peer-max-streams-bidi 100)     ; peer's concurrent bidi stream limit for us
  (peer-max-streams-uni 100)      ; peer's concurrent uni stream limit for us
  (peer-disable-migration nil)    ; peer's disable_active_migration
  (active-connection-id-limit *quic-active-connection-id-limit*)
                                    ; what we advertise: CIDs the peer may hold
  (peer-active-connection-id-limit 2)
                                    ; what the peer advertised (default 2)
  (peer-max-udp-payload 1350)     ; peer's max_udp_payload_size (send cap)
  (peer-max-datagram-frame-size 0) ; peer's max_datagram_frame_size (RFC 9220 3)
  (datagram-callback nil)          ; (fn payload) for received DATAGRAM frames
  (last-ack-eliciting-sent nil)  ; time last 1-RTT ack-eliciting packet was sent
  (initial-last-ack-eliciting-sent nil) ; Initial-space last ack-eliciting send time
  (handshake-last-ack-eliciting-sent nil) ; Handshake-space last ack-eliciting send time
  ;; Congestion control (RFC 9002 sec 7)
  (congestion-window 12000)    ; CWND in bytes (init = 10 * MTU)
  (bytes-in-flight 0)          ; bytes currently in flight
  (slow-start-threshold most-positive-fixnum) ; ssthresh (infinity = slow start)
  (congestion-recovery-start nil) ; time recovery period started
  (congestion-recovery-rtt nil)   ; sRTT at recovery start
  (max-packet-size 1200)       ; negotiated max_packet_size
  ;; Path MTU Discovery (RFC 9000 sec 14)
  (pmtud-probe-size nil)       ; current probe size (nil = not probing)
  (pmtud-probe-time nil)       ; time probe was sent
  (pmtud-probe-pn nil)         ; packet number of probe
  (black-hole-detected nil)    ; T if blackhole detected
  (mtu-increase-confirmed nil) ; T if larger MTU confirmed
  ;; Flow control enforcement
  (send-blocked nil)           ; T when blocked by flow control
  (send-blocked-stream nil)   ; stream-id that's blocked
  ;; Connection ID management (RFC 9000 sec 5.1)
  (connection-ids nil)        ; list of (list :seq :cid :token) from NEW_CONNECTION_ID
  (issued-cids nil)           ; server: list of (list :seq :cid :token) we advertised
  (next-cid-seq 1)          ; server: next connection-ID sequence to issue
  ;; Stream limits (RFC 9000 sec 4.6)
  (max-streams-bidi 100)      ; peer's max bidirectional streams
  (max-streams-uni 100)       ; peer's max unidirectional streams
  (streams-created-bidi 0)    ; bidirectional streams we've created
  (streams-created-uni 0)     ; unidirectional streams we've created
  ;; What we advertised, which is the ceiling on the streams the PEER may open.
  ;; Distinct from max-streams-bidi/uni above, which are the limits the peer
  ;; told us to stay under when we open. Enforcing the latter on receive would
  ;; check the wrong number; these are the ones a STREAM frame can exceed.
  (local-max-streams-bidi *quic-initial-max-streams-bidi*)
  (local-max-streams-uni *quic-initial-max-streams-uni*)
  (peer-streams-bidi 0)       ; peer-initiated bidirectional streams opened
  (peer-streams-uni 0)        ; peer-initiated unidirectional streams opened
  (retry-token nil)           ; retry token from server (for client retransmit)
  ;; Anti-amplification accounting (RFC 9000 section 8.1): before the peer's
  ;; address is validated an endpoint must not send more than three times what
  ;; it received. Retry and Version Negotiation packets are exempt.
  (amplification-received 0)
  (amplification-sent 0)
  (address-validated nil)
  (new-token nil)             ; NEW_TOKEN from the server, for a later connection
  ;; 0-RTT early data buffering
  (early-data-queue nil)       ; list of (stream-id data fin) queued during handshake
  (handshake-sent-p nil)       ; T after server sends its first handshake flight
  (client-scid nil)            ; client's SCID (from client Initial), used as DCID in server Initial/Handshake
  (client-hello-bytes nil)     ; raw ClientHello for Initial resend after Retry
  (hs-consumed 0)                ; handshake bytes consumed from reassembly buffer
  (hs-crypto-sent 0)           ; Handshake-level CRYPTO bytes we have sent
  (client-certificate nil)     ; the leaf the client authenticated with, once checked
  (resumption-ticket nil)        ; client resumption plist from NewSessionTicket
  (initial-dcid nil)             ; DCID Initial keys derive from (changes on Retry)
  (initial-peer-dcid nil)        ; client: header DCID for Initial packets to the server
  (original-dcid nil)            ; client's DCID from its very first Initial (never Retry's SCID)
  (retry-scid nil)               ; client: the SCID a Retry handed us, once answered
  (hello-retry-count 0)          ; HelloRetryRequests answered (RFC 8446: at most one)
  (remembered-limits nil)        ; peer's limits from the previous connection (0-RTT)
  (hrr-transport-params nil)     ; TPs from an HRR, to be matched in EncryptedExtensions
  (server-hrr nil)               ; server side: the HelloRetryRequest we sent
  (client-hello-1 nil)           ; server side: first ClientHello, for message_hash
  (dcid-rotated-p nil)          ; client: T once we adopted a server-issued CID
  (retired-dcid-p nil)           ; server: peer retired our original DCID
  (psk-offer nil)                ; client PSK offer state (:psk :ticket :early-secret)
  (psk-accepted nil)             ; T once the peer accepted our PSK (client) or we accepted theirs (server)
  (pending-0rtt-retry nil)       ; client 0-RTT (stream-id data fin) kept for 1-RTT retry on reject
  (handshake-done-pending nil)   ; server: HANDSHAKE_DONE unconfirmed, resend on client traffic
  (handshake-done-last-sent 0)   ; µs timestamp of last HANDSHAKE_DONE send
  (unconfirmed-cf-message nil)   ; client: Finished message copy for resend until confirmed
  (unconfirmed-cf-sent-at 0)     ; µs timestamp of last Finished send
  (early-rx-key nil)             ; server 0-RTT receive key
  (early-rx-iv nil)              ; server 0-RTT receive IV
  (early-rx-hp nil)              ; server 0-RTT header protection key
  (early-tx-key nil)             ; client 0-RTT send key
  (early-tx-iv nil)              ; client 0-RTT send IV
  (early-tx-hp nil)              ; client 0-RTT header protection key
  (stateless-reset-token nil)  ; our 16-byte stateless reset token advertised in TP (RFC 9000 §18.2 id 0x02)
  ;; Connection migration (RFC 9000 sec 9)
  (migration-pending nil)     ; address we're verifying (or nil)
  (preferred-address nil)   ; parsed preferred_address TP from the server
  (preferred-migrated nil)   ; T once we validated toward it, so we go once
  (migration-nonce nil)       ; 8-byte nonce for pending PATH_CHALLENGE
  (migration-time nil)        ; timestamp when migration was initiated
  ;; Key phase tracking (RFC 9000 sec 17.3.1)
  (send-key-phase nil)        ; current key_phase bit for outgoing 1-RTT
  (recv-key-phase nil)        ; last key_phase bit from incoming 1-RTT
  (next-send-key nil)         ; next send key (for key update)
  (next-send-iv nil)          ; next send IV
  (next-recv-key nil)         ; next recv key (for key update)
  (next-recv-iv nil)          ; next recv IV
  ;; Traffic secrets for key rotation (RFC 9001 sec 6.1)
  (send-app-secret nil)       ; current send traffic secret
  (recv-app-secret nil)       ; current recv traffic secret
  ;; ECN validation (RFC 9000 sec 19.3.2)
  (ecn-ect0-count 0)         ; total ECT(0) marks sent
  (ecn-ect1-count 0)         ; total ECT(1) marks sent
  (ecn-ce-count 0)           ; CE marks received (from ACK_ECN)
  (ecn-ect0-received 0)      ; ECT(0) count reported by peer in ACK_ECN
  (ecn-ect1-received 0)      ; ECT(1) count reported by peer in ACK_ECN
  (ecn-ce-received 0)        ; CE count reported by peer in ACK_ECN
  (ecn-validation-state :pending) ; :pending :validated :failed
  ;; Callbacks for application layer
  (stream-complete-callback nil) ; function (conn stream-id data) called when STREAM FIN received
  (negotiated-alpn nil) ; ALPN the handshake settled on ("h3", "doq", ...), or
                        ; NIL before the handshake chose one: H3 and DoQ share
                        ; the stream machinery, so the protocol decision has to
                        ; live on the connection the callbacks run against
  (alpn-protocols '("h3")) ; client: the ALPN offer built into the ClientHello
  (application-state nil) ; protocol-private state for the negotiated ALPN
  (error nil)             ; fatal QUIC error condition, for prompt delivery
  (peer-certificate nil) ; client: the server's verified X.509 certificate
  (server-name nil)       ; client: the name we asked for (SNI, and what the
                          ; server certificate has to be valid for)
  (server-flight nil) ; stored (init-pkt hs-pkt) for flight resend on dup Initial
  (server-flight-meta nil) ; per-datagram sent-packet descriptors for SERVER-FLIGHT
  (server-flight-pending nil) ; flight datagrams the amplification budget has not allowed yet
  (server-flight-pending-meta nil) ; descriptors matching SERVER-FLIGHT-PENDING
  (initial-send-hdr-dcid nil) ; server: header DCID for retransmitted Initial CRYPTO
  (initial-send-key-dcid nil) ; server: key DCID for retransmitted Initial CRYPTO
  (hs-send-secret nil) ; server: Handshake traffic secret for retransmission packets
  (pending-crypto-resends nil) ; server: queued (space pn pkt frames) awaiting amplification budget
  (retry-used-p nil)      ; T once we challenged this conn with Retry
  (blocked-sends nil) ; list of (stream-id data fin) stalled by flow/congestion
  ;; Called after a maintenance pass that had stalled sends, so a streamed
  ;; response can continue with its next piece once the previous one drained.
  ;; The owner of the connection (HTTP/3, in practice) installs it.
  (blocked-send-resume-hook nil)
  ;; Connection shutdown (GOAWAY)
  (goaway-sent nil)          ; T when we sent GOAWAY
  (goaway-received nil)      ; T when we received GOAWAY
  (goaway-stream-id nil)     ; last stream ID from GOAWAY
  (goaway-error 0)           ; error code from GOAWAY
  (drain-state nil)          ; nil, :draining, :drained
  ;; Thread safety: lock for send path (quic-send-1rtt-packet, send-queue)
  (send-lock (bt:make-lock "quic-send-lock")))

(defun quic-seed-random ()
  "Seed *RANDOM-STATE* from OS entropy. SBCL scripts start deterministic;
unseeded runs reuse CIDs/keys across processes (interop hazard)."
  (setf *random-state* (make-random-state t)))

(defun make-quic-connection (&key (version +quic-version-1+) dcid scid (role :client) udp-socket client-scid)
  (%make-quic-connection
   :version version
   :dcid (or dcid (make-quic-cid :bytes (make-array 8 :element-type '(unsigned-byte 8) :initial-contents (loop for i below 8 collect (random 256)))))
   :scid (or scid (make-quic-cid :bytes (make-array 8 :element-type '(unsigned-byte 8) :initial-contents (loop for i below 8 collect (random 256)))))
   :role role
   :udp-socket udp-socket
   :client-scid client-scid
   :state :initial))

(defun quic-get-stream (conn stream-id)
  (gethash stream-id (quic-connection-streams conn)))

(defun quic-peer-initiated-stream-p (conn stream-id)
  "T when STREAM-ID names a stream the PEER opened. RFC 9000 2.1: bit 1 of the
id is the initiator, so the other end opened it depending on our role."
  (if (eq (quic-connection-role conn) :server)
      (zerop (logand stream-id 2))
      (not (zerop (logand stream-id 2)))))

(defun quic-peer-stream-allowed-p (conn stream-id)
  "T unless the peer has already opened as many streams of this kind as we
advertised. RFC 9000 4.6: opening one more is a STREAM_LIMIT_ERROR, and every
STREAM frame names a stream id, so without this the limit is a number we tell
the peer and never hold them to.

A stream that already exists is always fine: the limit is on how many are
opened, and this frame is not opening one. Streams we opened ourselves are not
counted either - the peer's limit on those is the other field."
  (let ((bidi-p (zerop (logand stream-id 1))))
    (or (and (quic-get-stream conn stream-id) t)
        (not (quic-peer-initiated-stream-p conn stream-id))
        (< (if bidi-p
               (quic-connection-peer-streams-bidi conn)
               (quic-connection-peer-streams-uni conn))
           (if bidi-p
               (quic-connection-local-max-streams-bidi conn)
               (quic-connection-local-max-streams-uni conn))))))

(defun %quic-note-peer-stream (conn stream-id)
  "Count a stream the peer opened against the limit we advertised. Called from
quic-create-stream, so every path that opens one is counted, not just the frame
handler. Returns nothing."
  (when (quic-peer-initiated-stream-p conn stream-id)
    (if (zerop (logand stream-id 1))
        (incf (quic-connection-peer-streams-bidi conn))
        (incf (quic-connection-peer-streams-uni conn)))))

(defun quic-create-stream (conn stream-id)
  (let ((s (make-quic-stream :id stream-id :state :open)))
    (setf (gethash stream-id (quic-connection-streams conn)) s)
    (%quic-note-peer-stream conn stream-id)
    s))

;;; ACK tracking (RFC 9000 sec 19.3)

(defconstant +quic-max-ack-ranges+ 32
  "How many received-packet ranges a connection keeps, newest kept.
RFC 9000 13.2.3 asks a receiver to limit the ranges it tracks and to
drop the oldest: a packet lost for good leaves a gap that never fills, so
the range list grows with every loss and an ACK naming all of them
outgrows one datagram - then the peer hears no ACK at all and closes.")

(defconstant +quic-max-ack-frame-bytes+ 1000
  "The most an ACK frame may take of a packet, in octets.")

(defun %quic-limit-ack-ranges (ranges)
  "RANGES (ascending by start) trimmed to the newest +QUIC-MAX-ACK-RANGES+."
  (if (> (length ranges) +quic-max-ack-ranges+)
      (last ranges +quic-max-ack-ranges+)
      ranges))

(defun quic-record-received-pn (conn pn &optional (ack-eliciting t))
  "Record that we received packet number PN for ACK generation.
ACK-ELICITING (default T) means the packet contained ack-eliciting frames."
  (setf (quic-connection-last-received-time conn) (get-universal-time))
  (when (> pn (quic-connection-largest-recv-pn conn))
    (setf (quic-connection-largest-recv-pn conn) pn))
  (let ((ranges (quic-connection-ack-range conn)))
    (if ranges
        ;; Try to merge into existing range
        (let ((found nil))
          (dolist (range ranges)
            (when (and (<= pn (1+ (cdr range))) (>= pn (1- (car range))))
              (setf found t)
              (setf (car range) (min (car range) pn))
              (setf (cdr range) (max (cdr range) pn))))
          (unless found
            (push (cons pn pn) (quic-connection-ack-range conn)))
          ;; Coalesce overlapping/adjacent ranges (pn may have bridged two)
          (let ((sorted (sort (copy-list (quic-connection-ack-range conn))
                              #'< :key #'car))
                (result nil))
            (dolist (range sorted)
              (if (and result (<= (car range) (1+ (cdr (car result)))))
                  (setf (cdr (car result)) (max (cdr (car result)) (cdr range)))
                  (push range result)))
            (setf (quic-connection-ack-range conn)
                  ;; A range lost for good leaves a gap that is never
                  ;; filled; keeping them all made the ACK grow without
                  ;; bound (RFC 9000 13.2.3 allows dropping the oldest).
                  (%quic-limit-ack-ranges (nreverse result)))))
        (push (cons pn pn) (quic-connection-ack-range conn)))
    (when ack-eliciting
      (setf (quic-connection-ack-need-send conn) t))))

(defun %quic-ack-ranges-body (sorted-ranges budget)
  "Encode the gaps and lengths of SORTED-RANGES after the first.

SORTED-RANGES is newest first.  Bytes are appended only while they fit into
BUDGET: a frame longer than a datagram cannot be sent at all, so the older
ranges are left out rather than making the frame unsendable.  Returns the
bytes and, as a second value, how many ranges they describe."
  (let ((result (make-array 0 :element-type '(unsigned-byte 8)
                              :adjustable t :fill-pointer 0))
        (prev-start (car (first sorted-ranges)))
        (included 0))
    (dolist (range (cdr sorted-ranges))
      ;; Gap = skipped packets minus one (matches aioquic /
      ;; RFC 9000 decode: start = prev-end - gap - 1... in
      ;; our inclusive terms, prev-start - next-end - 2).
      (let* ((gap (max 0 (- prev-start (cdr range) 2)))
             (range-len (- (cdr range) (car range)))
             (gap-bytes (encode-varint gap))
             (len-bytes (encode-varint range-len))
             (old (fill-pointer result))
             (size (+ old (length gap-bytes) (length len-bytes))))
        (when (> size budget)
          (return))
        (adjust-array result size)
        (setf (fill-pointer result) size)
        (replace result gap-bytes :start1 old)
        (replace result len-bytes :start1 (+ old (length gap-bytes)))
        (incf included)
        (setf prev-start (car range))))
    (values result included)))

(defun quic-build-ack-frame (conn &optional ranges largest)
  "Build ACK frame (type 0x02) from received packet numbers. Returns frame bytes.
RANGES and LARGEST default to the 1-RTT tracking; pass the Initial-space pair
for Initial ACKs. Packet numbers restart every space, so the spaces must never
share one range list.

Only as many of the newest ranges go in as fit into
+QUIC-MAX-ACK-FRAME-BYTES+ (RFC 9000 13.2.3): an ACK too long for one packet
is an ACK the peer never receives."
  (let ((ranges (if (null ranges) (quic-connection-ack-range conn) ranges))
        (largest (if (null largest) (quic-connection-largest-recv-pn conn) largest)))
    (when (and ranges (>= largest 0))
      ;; Prune and sort ranges: discard empty, sort by start descending
      (let* ((clean (remove-if (lambda (r) (> (car r) (cdr r))) ranges))
             (sorted-ranges (sort (copy-list clean) #'> :key #'car))
             (first-range (car sorted-ranges)))
        (when first-range
          ;; The header holds five varints, each at most 8 octets.
          (multiple-value-bind (rest-frames included)
              (%quic-ack-ranges-body sorted-ranges
                                     (- +quic-max-ack-frame-bytes+ 40))
            (let* ((ack-range-count included)
                   (first-val (max 0 (- (cdr first-range) (car first-range))))
                   (header (quic-cat
                            (encode-varint #x02)
                            (encode-varint largest)
                            (encode-varint 0)
                            (encode-varint ack-range-count)
                            (encode-varint first-val))))
              (quic-cat header rest-frames))))))))

(defun quic-entry-space (entry)
  "The packet-number space of a sent-packet ENTRY. Five-element entries
from older callers have no tag and belong to 1-RTT."
  (or (and (consp entry) (sixth entry)) :1rtt))

(defun quic-space-largest-acked-pn (conn space)
  "Highest packet number acknowledged in SPACE."
  (ecase space
    (:initial (quic-connection-initial-largest-acked-pn conn))
    (:handshake (quic-connection-handshake-largest-acked-pn conn))
    (:1rtt (quic-connection-largest-acked-pn conn))))

(defun (setf quic-space-largest-acked-pn) (value conn space)
  (ecase space
    (:initial (setf (quic-connection-initial-largest-acked-pn conn) value))
    (:handshake (setf (quic-connection-handshake-largest-acked-pn conn) value))
    (:1rtt (setf (quic-connection-largest-acked-pn conn) value))))

(defun quic-space-loss-detect-time (conn space)
  "Time the loss/PTO timer for SPACE next fires, or NIL."
  (ecase space
    (:initial (quic-connection-initial-loss-detect-time conn))
    (:handshake (quic-connection-handshake-loss-detect-time conn))
    (:1rtt (quic-connection-loss-detect-time conn))))

(defun (setf quic-space-loss-detect-time) (value conn space)
  (ecase space
    (:initial (setf (quic-connection-initial-loss-detect-time conn) value))
    (:handshake (setf (quic-connection-handshake-loss-detect-time conn) value))
    (:1rtt (setf (quic-connection-loss-detect-time conn) value))))

(defun quic-space-last-ack-eliciting-sent (conn space)
  "Time the last ack-eliciting packet in SPACE was sent."
  (ecase space
    (:initial (quic-connection-initial-last-ack-eliciting-sent conn))
    (:handshake (quic-connection-handshake-last-ack-eliciting-sent conn))
    (:1rtt (quic-connection-last-ack-eliciting-sent conn))))

(defun (setf quic-space-last-ack-eliciting-sent) (value conn space)
  (ecase space
    (:initial (setf (quic-connection-initial-last-ack-eliciting-sent conn) value))
    (:handshake (setf (quic-connection-handshake-last-ack-eliciting-sent conn) value))
    (:1rtt (setf (quic-connection-last-ack-eliciting-sent conn) value))))

(defun quic-space-entries (conn &optional space)
  "Sent-packet entries of CONN, filtered to SPACE when non-NIL."
  (if space
      (remove-if-not (lambda (entry)
                       (eq (quic-entry-space entry) space))
                     (quic-connection-sent-packets conn))
      (copy-list (quic-connection-sent-packets conn))))

(defun quic-normalized-frames (frames)
  "FRAMES as a list of raw frame vectors. A single vector is one frame,
not a sequence of frame bytes to iterate."
  (cond ((null frames) nil)
        ((vectorp frames) (list frames))
        ((listp frames) frames)
        (t (list frames))))

(defun quic-payload-has-crypto-frame-p (data)
  "True when decrypted payload DATA contains a CRYPTO frame (type 0x06)."
  (let ((pos 0))
    (loop while (< pos (length data))
          do (multiple-value-bind (frame-type n) (decode-varint data pos)
               (incf pos n)
               (cond
                 ((= frame-type #x06) (return-from quic-payload-has-crypto-frame-p t))
                 ((or (= frame-type #x02) (= frame-type #x03))
                  (setf pos (quic-skip-ack-frame-data data pos)))
                 ((= frame-type #x00)
                  (setf pos (quic-skip-padding-data data pos)))
                 ((or (= frame-type #x1c) (= frame-type #x1d))
                  (setf pos (quic-skip-close-frame-data data pos frame-type)))
                 (t (return nil)))))
    nil))

(defun quic-crypto-frame (offset data)
  "Encode a CRYPTO frame with payload DATA at stream OFFSET."
  (quic-cat (encode-varint #x06)
            (encode-varint offset)
            (encode-varint (length data))
            data))

(defun quic-ping-frame ()
  "A raw PING frame (type 0x01)."
  (make-array 1 :element-type '(unsigned-byte 8) :initial-contents '(#x01)))

(defun quic-concat-frames (frames)
  "Concatenate the raw frame vectors in FRAMES into one payload vector."
  (let ((list (quic-normalized-frames frames)))
    (if list
        (reduce #'quic-cat list)
        (make-array 0 :element-type '(unsigned-byte 8)))))

(defun quic-crypto-frames-in (frames)
  "The raw CRYPTO frame vectors in FRAMES."
  (remove-if-not (lambda (frame)
                   (eql (quic-frame-type-of frame) #x06))
                 (quic-normalized-frames frames)))

(defun quic-space-unacked-entries (conn space)
  "Sent entries in SPACE not yet acknowledged."
  (remove-if #'fifth (quic-space-entries conn space)))

(defun quic-clear-space-sent (conn space)
  "Forget all sent-packet state for packet-number SPACE.
Unacknowledged bytes of the discarded packets leave flight too: they can
never be acknowledged now that their entries are gone, and leaving them
charged permanently shrank the congestion window until nothing could be sent."
  (let ((removed nil))
    (setf (quic-connection-sent-packets conn)
          (remove-if (lambda (entry)
                       (when (eq (quic-entry-space entry) space)
                         (push entry removed)
                         t))
                     (quic-connection-sent-packets conn)))
    (dolist (entry removed)
      (unless (fifth entry)
        (decf (quic-connection-bytes-in-flight conn) (or (third entry) 0))))
    (when (< (quic-connection-bytes-in-flight conn) 0)
      (setf (quic-connection-bytes-in-flight conn) 0)))
  (setf (quic-space-loss-detect-time conn space) nil)
  (when (member space '(:initial :handshake))
    (setf (quic-connection-pending-crypto-resends conn)
          (remove-if (lambda (item) (eq (first item) space))
                     (quic-connection-pending-crypto-resends conn)))))

(defun quic-highest-sent-pn (conn &optional space)
  "Largest packet number we have sent that is still tracked for loss
recovery, or -1 when nothing is outstanding. With SPACE, only packets in
that packet-number space count; without it, every space is scanned."
  (let ((highest -1))
    (dolist (entry (if space (quic-space-entries conn space)
                       (quic-connection-sent-packets conn)))
      (let ((pn (car entry)))
        (when (and (integerp pn) (> pn highest))
          (setf highest pn))))
    highest))

(defun quic-mark-acked (conn ceiling lo hi &optional space)
  "Mark packets LO..HI acknowledged, clipped to CEILING.
The sent-packet list is walked, not the range: a peer can claim a range of
2^62 in three bytes (RFC 9000 19.3.1), and even an ordinary ACK covers
hundreds of packet numbers once the peer acknowledges late.  Walking the
range called QUIC-ON-PACKET-ACKED for every number, which does a FIND over
the in-flight list, so acknowledging was O(range x in-flight) and took
almost all of the send path's time on a bulk transfer.  Only packets we
actually sent can be acknowledged, and there are at most a window's worth.
With SPACE, only that packet-number space's entries are eligible."
  (let ((top (min hi ceiling))
        (bottom (max 0 lo)))
    (when (<= bottom top)
      (dolist (entry (quic-connection-sent-packets conn))
        (let ((pn (car entry)))
          (when (and (integerp pn) (<= bottom pn top)
                     (or (null space)
                         (eq (quic-entry-space entry) space)))
            (quic-on-packet-acked conn pn (quic-entry-space entry))))))))

(defun quic-ack-range-lo (largest first-range)
  "Validate the first ACK range and return its low end. RFC 9000 19.3:
first_ack_range must not exceed largest_acked."
  (when (> first-range largest)
    (error 'quic-frame-error
           :reason (format nil "ACK first_ack_range ~A exceeds largest_acked ~A"
                           first-range largest)))
  (- largest first-range))

(defun quic-process-ack-ranges (conn data pos range-count ack-end ceiling &optional space)
  "Process RANGE-COUNT additional ACK ranges from DATA at POS. ACK-END is
the low end of the previous range. Returns the position after the ranges."
  (dotimes (i range-count pos)
    (multiple-value-bind (gap n5) (decode-varint data pos)
      (incf pos n5)
      (multiple-value-bind (range-len n6) (decode-varint data pos)
        (incf pos n6)
        ;; Gap counts skipped packets minus one, so the next range tops
        ;; out at ACK-END - GAP - 2; that must not underflow.
        (when (> gap (- ack-end 2))
          (error 'quic-frame-error
                 :reason (format nil "ACK gap ~A underflows below range end ~A"
                                 gap ack-end)))
        (let* ((range-top (- ack-end gap 2))
               (range-bottom (- range-top range-len)))
          (quic-mark-acked conn ceiling range-bottom range-top space)
          (setf ack-end range-bottom))))))

(defun quic-remembered-send-limits (conn)
  "The peer's send-side limits as they stand right now, for stashing with
a session ticket. A client resuming with 0-RTT has to stay inside what the
server allowed last time (RFC 9000 7.4.1), and these are the values that
decided that."
  (list :max-data (quic-connection-max-data-received conn)
        :stream-data-bidi (quic-connection-peer-stream-data-bidi conn)
        :stream-data-uni (quic-connection-peer-stream-data-uni conn)
        :max-streams-bidi (quic-connection-peer-max-streams-bidi conn)
        :max-streams-uni (quic-connection-peer-max-streams-uni conn)))

(defun quic-apply-remembered-limits (conn limits)
  "Apply LIMITS from quic-remembered-send-limits to CONN's send path, so
0-RTT data is bounded by the previous connection's grants. Absent entries
keep the defaults: a parameter the server did not send means 'no limit
beyond the protocol minimum', and the defaults already are that."
  (when limits
    (setf (quic-connection-max-data-received conn)
          (or (getf limits :max-data) 0)
          (quic-connection-peer-stream-data-bidi conn)
          (or (getf limits :stream-data-bidi) 0)
          (quic-connection-peer-stream-data-uni conn)
          (or (getf limits :stream-data-uni) 0)
          (quic-connection-peer-max-streams-bidi conn)
          (or (getf limits :max-streams-bidi) 0)
          (quic-connection-max-streams-bidi conn)
          (or (getf limits :max-streams-bidi) 0)
          (quic-connection-peer-max-streams-uni conn)
          (or (getf limits :max-streams-uni) 0)
          (quic-connection-max-streams-uni conn)
          (or (getf limits :max-streams-uni) 0)
          (quic-connection-remembered-limits conn) limits)))

(defun quic-stream-within-remembered-count-p (conn stream-id)
  "True when STREAM-ID is within the stream count the peer last allowed.
0-RTT may not open more streams than the remembered limit (RFC 9000 7.4.1),
so this is checked before the first early packet goes out."
  (let* ((index (ash stream-id -2))
         (bidi-p (= (logand stream-id 1) 0))
         (limit (if bidi-p (quic-connection-peer-max-streams-bidi conn)
                    (quic-connection-peer-max-streams-uni conn))))
    (< index limit)))

(defun quic-process-ack-frame (conn data pos &optional space)
  "Process ACK frame starting at POS. Returns new POS after frame.
SPACE selects which packet-number space's sent packets the ACK can
acknowledge, RTT sample and loss detection; default keeps the original
all-space/1-RTT behaviour."
  (multiple-value-bind (largest-ack n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (ack-delay n2) (decode-varint data pos)
      (incf pos n2)
      (multiple-value-bind (range-count n3) (decode-varint data pos)
        (incf pos n3)
        (multiple-value-bind (first-ack-range n4) (decode-varint data pos)
          (incf pos n4)
          (let* ((ceiling (quic-highest-sent-pn conn space))
                 (range-bottom (quic-ack-range-lo largest-ack first-ack-range)))
            (quic-mark-acked conn ceiling range-bottom largest-ack space)
            ;; RTT and congestion react to the new largest acked.
            (quic-update-rtt conn ack-delay space)
            (quic-on-congestion-event conn)
            (quic-on-congestion-space-available conn)
            (setf pos (quic-process-ack-ranges
                       conn data pos range-count range-bottom ceiling space)))
          ;; Loss detection runs on every ACK (RFC 9002 sec 6): react
          ;; here too, or losses found first by an ACK would vanish
          ;; silently when the timer later finds nothing to retransmit.
          (multiple-value-bind (lost eliciting)
              (quic-detect-lost-packets conn space)
            (when (and lost eliciting)
              (quic-react-to-loss conn lost (or space :1rtt)))
            (quic-rearm-loss-timer conn space))
          ;; An ACK is the moment the congestion window opens.  Waiting for
          ;; the 25 ms maintenance tick to use it capped a bulk body at one
          ;; piece per tick: the pump sees its piece still in the send queue
          ;; and will not read the next one until the queue drains.
          (quic-pump-sends conn)
          pos)))))

;;; DATAGRAM frames (RFC 9220)

(defun quic-process-datagram (conn data pos)
  "Handle a DATAGRAM frame (0x30). The payload runs to the end of the packet, so
the bytes are whatever is left of the decrypted payload. Returns
(values new-pos :datagram)."
  (let* ((len (- (length data) pos))
         (payload (if (plusp len) (subseq data pos) #())))
    (quic-log :debug "datagram: ~A bytes" len)
    (let ((cb (quic-connection-datagram-callback conn)))
      (when cb
        ;; A callback that throws is a bug in the callback, not a reason to
        ;; lose the connection: the frame is consumed either way.
        (handler-case (funcall cb payload)
          (error (e) (quic-log :warn "datagram callback: ~A" e)))))
    (values (length data) :datagram)))

(defun quic-datagram-max-payload (conn)
  "The largest DATAGRAM frame payload we may send, or NIL when the peer has not
agreed to receive datagrams at all."
  (let ((frame-cap (quic-connection-peer-max-datagram-frame-size conn)))
    (when (plusp frame-cap)
      ;; The cap is on the frame, type byte included, and the frame has to fit
      ;; the packet with its header, packet number and AEAD tag.
      (let ((room (- frame-cap 1 1 4 16)))
        (when (plusp room)
          (min room (- (quic-connection-max-packet-size conn) 1 1 4 16)))))))

(defun quic-send-datagram (conn payload)
  "Send PAYLOAD in a DATAGRAM frame, in a packet of its own.

Returns T when the frame was handed to the network, or NIL when the peer never
advertised max_datagram_frame_size, the payload is larger than what was
agreed, or the congestion window is shut. DATAGRAM frames are not retransmitted
(RFC 9220 section 4), so a refusal is the caller hearing that now, not later."
  (let ((max-payload (quic-datagram-max-payload conn)))
    (cond
      ((null max-payload)
       (quic-log :info "datagram refused: peer advertised no max_datagram_frame_size")
       nil)
      ((> (length payload) max-payload)
       (quic-log :info "datagram refused: ~A bytes over the ~A agreed"
                 (- (length payload) max-payload) max-payload)
       nil)
      (t
       ;; A DATAGRAM frame's payload runs to the end of the packet, so any
       ;; padding the packet builder appends would arrive as datagram content:
       ;; an empty datagram came back as three NUL bytes. PADDING (0x00) is a
       ;; frame in its own right and is skipped one byte at a time, so putting
       ;; the padding in front makes the datagram the last frame and gives it
       ;; exactly the bytes that were handed in. Three bytes is what the
       ;; builder's 20-byte minimum asks for at the smallest packet number
       ;; length, and it satisfies the minimum at any larger one.
       (let ((frame (quic-cat (make-array 3 :element-type '(unsigned-byte 8)
                                          :initial-contents '(#x00 #x00 #x00))
                              (encode-varint +quic-frame-datagram+)
                              payload)))
         ;; Not queued with the stream frames: a datagram that waited behind a
         ;; blocked stream would be late, and late is the whole cost of choosing
         ;; an unreliable path.
         (if (quic-send-1rtt-packet conn frame (list frame))
             t
             (progn (quic-log :info "datagram refused: send blocked")
                    nil)))))))

(defun quic-send-ping (conn)
  "Queue PING frame (type 0x01)."
  (let ((frame (make-array 1 :element-type '(unsigned-byte 8) :initial-contents '(#x01))))
    (quic-queue-frame conn frame)
    frame))

;;; CONNECTION_CLOSE (RFC 9000 sec 10.2)

(defun quic-send-connection-close (conn error-code &optional (error-frame-type 0) (reason ""))
  "Queue CONNECTION_CLOSE frame (type 0x1c) — transport error."
  (let* ((reason-bytes (if (stringp reason)
                           (map '(vector (unsigned-byte 8)) #'char-code reason)
                           #()))
         (header (quic-cat
                              (encode-varint #x1c)
                              (encode-varint error-code)
                              (encode-varint error-frame-type)
                              (encode-varint (length reason-bytes))))
         (frame (quic-cat header reason-bytes)))
    (quic-queue-frame conn frame)
    frame))

(defun quic-send-connection-close-app (conn error-code reason)
  "Queue CONNECTION_CLOSE frame (type 0x1d) — application error."
  (let* ((reason-bytes (if (stringp reason)
                           (map '(vector (unsigned-byte 8)) #'char-code reason)
                           #()))
         (header (quic-cat
                               (encode-varint #x1d)
                               (encode-varint error-code)
                               (encode-varint (length reason-bytes))))
         (frame (quic-cat header reason-bytes)))
    (quic-queue-frame conn frame)
    frame))

(defun quic-server-shutdown (conn &optional (error-code 0) (reason "server shutting down"))
  "Graceful server shutdown: send CONNECTION_CLOSE, close socket."
  (quic-send-connection-close-app conn error-code reason)
  (quic-flush-send-queue conn)
  (setf (quic-connection-drain-state conn) :drained)
  (when (quic-connection-udp-socket conn)
    (ignore-errors
        (cl-pnet:close-udp-socket (quic-connection-udp-socket conn)))))

;;; Loss detection (RFC 9002)

(defun quic-current-time-us ()
  "Return current monotonic time in microseconds.
(Was get-universal-time based: 1-second resolution, which broke all
sub-second loss/RTT timing.)"
  (floor (* (get-internal-real-time) 1000000)
         internal-time-units-per-second))

(defun quic-update-rtt (conn ack-delay &optional space)
  "Update RTT estimates from an ACK with ACK-DELAY (microseconds).
An RTT sample needs the send time of the packet the ACK newly acknowledges
(RFC 9002 sec 5.1). Before the first ack-eliciting send there is none, and
treating the missing timestamp as time zero produced a sample as large as
the current clock: that inflated srtt into the seconds, so the loss delay
(3 * srtt) and the PTO never expired and no packet was ever declared lost.
SPACE selects the packet-number space whose last send timestamp is the
sample; the default is the original 1-RTT slot."
  (let ((sent (quic-space-last-ack-eliciting-sent conn (or space :1rtt))))
    (when (numberp sent)
      (let* ((latest-rtt (- (quic-current-time-us) sent))
             (adj-rtt (max 0 (- latest-rtt ack-delay))))
        (when (or (not (quic-connection-min-rtt conn))
                  (< adj-rtt (quic-connection-min-rtt conn)))
          (setf (quic-connection-min-rtt conn) adj-rtt))
        (if (= (quic-connection-smoothed-rtt conn) 0)
            (progn
              (setf (quic-connection-smoothed-rtt conn) adj-rtt
                    (quic-connection-rtt-var conn) (/ adj-rtt 2)))
            (let ((rtt-sample adj-rtt)
                  (old-srtt (quic-connection-smoothed-rtt conn))
                  (old-var (quic-connection-rtt-var conn)))
              ;; Integer arithmetic, not 7/8 and 3/4 literals: the rational
              ;; form turns every estimate into a ratio whose denominator
              ;; grows as 8^n, so after a few thousand ACKs sRTT is a bignum
              ;; fraction of thousands of digits.  Loss timers computed from
              ;; it then hand a ratio to code that requires an integer, which
              ;; ends the connection mid-transfer.
              (setf (quic-connection-rtt-var conn)
                    (round (+ (* 3 old-var) (abs (- old-srtt rtt-sample))) 4))
              (setf (quic-connection-smoothed-rtt conn)
                    (round (+ (* 7 old-srtt) rtt-sample) 8))))))))

(defvar *quic-skip-next-handshake-done* nil
  "Test hook: skip the next HANDSHAKE_DONE send (once).")

(defun quic-stateless-reset-p (conn bytes)
  "True when BYTES looks like a Stateless Reset for CONN: a short-header
packet whose last 16 bytes match a reset token from NEW_CONNECTION_ID
(RFC 9000 section 10.3)."
  (when (and (>= (length bytes) 21)
             (= (logand (aref bytes 0) #x80) 0)) ; short header
    (let ((tail (subseq bytes (- (length bytes) 16)))
          ;; Both sides of the NEW_CONNECTION_ID exchange have to be checked:
          ;; a client knows the tokens the server issued, a server the ones
          ;; it issued itself. Missing the second is why a server treated a
          ;; reset from its peer as undecryptable noise.
          (entries (append (quic-connection-connection-ids conn)
                           (quic-connection-issued-cids conn))))
      (dolist (e entries nil)
        (when (and (getf e :token) (equalp (getf e :token) tail))
          (return t))))))

(defun quic-note-connection-error (conn format-control &rest args)
  "Record a fatal connection or handshake error on CONN and notify its protocol.
The first recorded condition wins so a later generic close does not hide the
real cause. Returns the condition."
  (let ((condition
          (or (quic-connection-error conn)
              (setf (quic-connection-error conn)
                    (make-condition 'simple-error
                                    :format-control format-control
                                    :format-arguments args)))))
    (let ((hook (quic-stream-protocol-connection-error
                 (quic-connection-negotiated-alpn conn))))
      (when hook
        (ignore-errors (funcall hook conn condition))))
    condition))

(defun quic-note-stateless-reset (conn)
  "Record that the peer sent a Stateless Reset and enter :closing."
  (quic-log :warn "Received Stateless Reset from peer")
  (setf (quic-connection-state conn) :closing)
  (quic-note-connection-error conn "QUIC Stateless Reset received from peer")
  t)

(defun quic-parse-close-frame-prefix (data)
  "Best-effort parse of a leading CONNECTION_CLOSE frame in DATA.
Returns (values error-code reason-string) or NIL when DATA does not begin
with a complete transport/application close frame header."
  (when (and (vectorp data) (plusp (length data)))
    (handler-case
        (let ((ftype (aref data 0))
              (pos 1))
          (cond
            ((= ftype #x1c)
             (multiple-value-bind (code n1) (decode-varint data pos)
               (incf pos n1)
               (multiple-value-bind (ftype2 n2) (decode-varint data pos)
                 (declare (ignore ftype2))
                 (incf pos n2)
                 (multiple-value-bind (rlen n3) (decode-varint data pos)
                   (incf pos n3)
                   (let ((reason (if (and (<= (+ pos rlen) (length data))
                                          (plusp rlen))
                                     (map 'string #'code-char
                                          (subseq data pos (+ pos rlen)))
                                     "")))
                     (values code reason))))))
            ((= ftype #x1d)
             (multiple-value-bind (code n1) (decode-varint data pos)
               (incf pos n1)
               (multiple-value-bind (rlen n2) (decode-varint data pos)
                 (incf pos n2)
                 (let ((reason (if (and (<= (+ pos rlen) (length data))
                                        (plusp rlen))
                                   (map 'string #'code-char
                                        (subseq data pos (+ pos rlen)))
                                   "")))
                   (values code reason)))))
            (t nil)))
      (error () nil))))

(defun quic-handle-stateless-reset (conn bytes)
  "Close the connection after a Stateless Reset from the peer."
  (when (quic-stateless-reset-p conn bytes)
    (quic-note-stateless-reset conn)
    t))

(defun quic-note-close-in-payload (conn data label)
  "Best-effort abort: a leading CONNECTION_CLOSE frame (0x1c/0x1d are
single-byte varints; our aborts send it standalone in Initial space)
moves CONN to :closing and records the peer's error. Returns T if found."
  (when (and (> (length data) 0) (member (aref data 0) '(#x1c #x1d)))
    (setf (quic-connection-state conn) :closing)
    (multiple-value-bind (code reason) (quic-parse-close-frame-prefix data)
      (quic-log :warn "~A: peer CONNECTION_CLOSE (code ~A~@[ ~S~]), closing"
                label code reason)
      (quic-note-connection-error
       conn "QUIC peer CONNECTION_CLOSE (error code ~A~@[: ~A~])" code reason))
    t))

(defun quic-on-packet-acked (conn pn &optional space)
  "Handle acknowledgment of packet PN. Sent entry:
\(pn time-sent size frames acked space). With SPACE only an entry from
that packet-number space matches; the default keeps the original lookup."
  (let ((sent (find-if (lambda (entry)
                         (and (eql (car entry) pn)
                              (or (null space)
                                  (eq (quic-entry-space entry) space))))
                       (quic-connection-sent-packets conn))))

    (when (and sent (not (fifth sent)))
      (setf (fifth sent) t)
      (let ((entry-space (quic-entry-space sent)))
        (setf (quic-space-largest-acked-pn conn entry-space)
              (max (quic-space-largest-acked-pn conn entry-space) pn)))
      (setf (quic-connection-pto-count conn) 0)
      ;; HANDSHAKE_DONE confirmed: clear the server resend flag.
      (when (and (eq (quic-connection-role conn) :server)
                 (quic-connection-handshake-done-pending conn)
                 (some (lambda (f) (eql (quic-frame-type-of f) #x1e))
                       (fourth sent)))
        (setf (quic-connection-handshake-done-pending conn) nil)
        (quic-log :info "HANDSHAKE_DONE acked"))
      (let ((size (or (third sent) 0)))
        (decf (quic-connection-bytes-in-flight conn) size)
        (when (< (quic-connection-bytes-in-flight conn) 0)
          (setf (quic-connection-bytes-in-flight conn) 0))
        ;; Check if this was a PMTUD probe
        (quic-pmtud-probe-acked conn pn)))))

(defun quic-detect-lost-packets (conn &optional space)
  "Detect lost packets and drop them from sent-packets.
Returns (values lost-packets eliciting-p): LOST-PACKETS is a list of
\(pn frames space) for lost (not merely acked) packets, ELICITING-P is
true when any of them was ack-eliciting (only those cut cwnd, RFC 9002).
With SPACE only entries in that space are examined. Loss thresholds and
largest-acked packet numbers are read per space: packet numbers restart
in every space (RFC 9000 12.3).

RFC 9002 6.1: a packet is only declared lost once some packet sent after
it has been acknowledged (or it is three packet numbers behind the largest
acknowledged one).  Declaring every old unacknowledged packet lost without
any ACK turned a single lost ACK into an endless retransmission loop: each
retransmission aged out and was sent again before its own ACK could arrive."
  (let* ((now (quic-current-time-us))
         (delay-ack (* 3 (quic-connection-smoothed-rtt conn)))
         (loss-delay (max (* 2 delay-ack) (* 1/8 1000000)))
         (lost nil)
         (removed nil)
         (eliciting nil))
    (setf (quic-connection-sent-packets conn)
          (remove-if
           (lambda (entry)
             (destructuring-bind (pn time-sent size frames acked
                                  &optional (entry-space :1rtt)) entry
               (if (and space (not (eq entry-space space)))
                   nil
                   (let* ((largest-acked
                            (quic-space-largest-acked-pn conn entry-space))
                          (lost-pn-threshold (- largest-acked 3)))
                     (when (or acked
                               (and (> largest-acked -1)
                                    (< pn largest-acked)
                                    (or (<= pn lost-pn-threshold)
                                        (and (> loss-delay 0)
                                             (> (- now time-sent) loss-delay)))))
                       (push pn removed)
                       (unless acked
                         ;; Lost bytes leave flight (retransmits re-add their own).
                         (decf (quic-connection-bytes-in-flight conn) (or size 0))
                         (when (< (quic-connection-bytes-in-flight conn) 0)
                           (setf (quic-connection-bytes-in-flight conn) 0))
                         (when (quic-frames-ack-eliciting-p frames)
                           (setf eliciting t))
                         (push (list pn frames entry-space) lost))
                       t)))))
           (quic-connection-sent-packets conn)))
    ;; Notify PMTUD of removed packets
    (dolist (pn removed)
      (quic-pmtud-probe-lost conn pn))
    (values (nreverse lost) eliciting)))

(defun quic-frames-ack-eliciting-p (frames)
  "True when FRAMES holds an ack-eliciting frame (anything but ACK/PADDING)."
  (dolist (frame (quic-normalized-frames frames) nil)
    (let ((ftype (quic-frame-type-of frame)))
      (when (and ftype (not (member ftype '(#x00 #x02 #x03))))
        (return t)))))

(defun quic-get-pto-timeout (conn)
  "Calculate PTO timeout in microseconds. RFC 9002 sec 6.2.1, with the
1ms kGranularity floor so the timer cannot hot-fire on fast links."
  (let ((grain (* 2 (quic-connection-smoothed-rtt conn)))
        (max-delay (quic-connection-max-ack-delay conn)))
    (when (<= grain 0) (setf grain 100000)) ; fallback 100ms
    (max (+ grain (max max-delay (* (quic-connection-pto-count conn) grain)))
         1000)))

(defun quic-frame-type-of (frame)
  "First varint of FRAME, or NIL when empty or truncated."
  (when (> (length frame) 0)
    (handler-case (nth-value 0 (decode-varint frame 0))
      (error (c) (declare (ignore c)) nil))))

(defun quic-frame-retransmittable-p (frame)
  "False for PADDING (#x00), PING (#x01), ACK (#x02), ACK_ECN (#x03),
CRYPTO (#x06) and DATAGRAM (#x30). PING carries no stream state to recover
(and a padded PMTUD probe must not be re-queued as a full-size control
frame when it is declared lost), CRYPTO is retransmitted in its own packet
number space, and DATAGRAM is unreliable (RFC 9220 section 4)."
  (let ((ftype (quic-frame-type-of frame)))
    (and ftype (not (member ftype '(#x00 #x01 #x02 #x03 #x06 #x30 #x31))))))

(defun quic-frames-include-close-p (frames)
  "True when FRAMES holds a CONNECTION_CLOSE of either type."
  (dolist (frame frames nil)
    (when (and (consp frame)
               (or (eq (car frame) :connection-close)
                   (eq (car frame) :connection-close-app)))
      (return t))))

(defun quic-note-peer-close (conn frames)
  "Enter closing state when the peer sent CONNECTION_CLOSE and record why."
  (let ((close (find-if (lambda (frame)
                          (and (consp frame)
                               (member (car frame)
                                       '(:connection-close
                                         :connection-close-app))))
                        frames)))
    (when close
      (quic-note-connection-error conn
                                  "QUIC peer CONNECTION_CLOSE (error code ~A)"
                                  (second close))
      (when (not (eq (quic-connection-state conn) :closing))
        (quic-log :info "Peer closed connection, draining")
        (setf (quic-connection-state conn) :closing)))))

(defun quic-retransmit-frames (conn frames)
  "Re-queue lost FRAMES (raw frame vectors) and flush once."
  (dolist (frame frames)
    (when (quic-frame-retransmittable-p frame)
      (quic-queue-frame conn frame)))
  (quic-flush-send-queue conn))

(defun quic-retransmit-space-frames (conn space frames)
  "Re-send FRAMES in packet-number SPACE as one new packet on CONN."
  (let* ((sender (if (eq (quic-connection-role conn) :client)
                     'quic-client-send-space-frames
                     'quic-server-send-space-frames)))
    (funcall (symbol-function sender) conn space frames)))

(defun quic-retransmit-lost (conn lost &optional space)
  "Retransmit frames of LOST ((pn frames [space]) ...) entries.
1-RTT frames go through the normal send queue; Initial and Handshake
packets are rebuilt in their own packet-number space with fresh packet
numbers, since their CRYPTO frames are not generic retransmittable frames."
  (let ((all nil))
    (dolist (entry lost)
      (let* ((frames (second entry))
             (entry-space (or (third entry) space :1rtt)))
        (if (eq entry-space :1rtt)
            (dolist (frame (quic-normalized-frames frames))
              (when (quic-frame-retransmittable-p frame)
                (push frame all)))
            (when frames
              (quic-retransmit-space-frames conn entry-space frames)))))
    (when all
      (quic-retransmit-frames conn (nreverse all)))))

(defun quic-rearm-loss-timer (conn &optional space)
  "Re-arm the loss timer while unacked packets remain, else clear it.
With SPACE only that space's timer is updated; without it all spaces
are updated."
  (if space
      (setf (quic-space-loss-detect-time conn space)
            (when (quic-space-unacked-entries conn space)
              (+ (quic-current-time-us) (quic-get-pto-timeout conn))))
      (dolist (sp '(:initial :handshake :1rtt))
        (quic-rearm-loss-timer conn sp))))

(defun quic-react-to-loss (conn lost &optional space)
  "React to detected loss: cut cwnd (RFC 9002) and retransmit frames."
  (setf (quic-connection-slow-start-threshold conn)
        (max (* 2 (quic-connection-max-packet-size conn))
             (floor (quic-connection-congestion-window conn) 2)))
  (setf (quic-connection-congestion-window conn)
        (* 2 (quic-connection-max-packet-size conn)))
  (setf (quic-connection-congestion-recovery-start conn) (quic-current-time-us))
  (setf (quic-connection-congestion-recovery-rtt conn)
        (quic-connection-smoothed-rtt conn))
  (quic-log :info "LOSS: retransmitting ~A pns=~A cwnd=~A inflight=~A"
            (length lost) (mapcar #'car lost)
            (quic-connection-congestion-window conn)
            (quic-connection-bytes-in-flight conn))
  (quic-retransmit-lost conn lost space))

(defun quic-take-probe-batch (conn)
  "Take at most one packet's worth of queued frames for a PTO probe.
Unlike QUIC-TAKE-SENDABLE-BATCH this ignores the congestion window: RFC 9002
section 6.2.4 requires a probe even when no congestion window is available.
Only frames that fit in one packet are taken; the rest stay queued."
  (let ((room (- (quic-connection-max-packet-size conn) 40))
        (batch nil))
    (loop for frame in (quic-frames-in-send-order
                        (quic-connection-send-queue conn))
          for size = (length frame)
          while (> room 0)
          when (<= size room)
            do (push frame batch)
               (decf room size))
    (nreverse batch)))

(defun quic-flush-pto-probe (conn)
  "Send one 1-RTT PTO probe packet, bypassing the congestion window.
Prefer untaken queued data, as RFC 9002 6.2.4 asks; when the queue is empty
or holds nothing that fits, retransmit the oldest unacknowledged packet's
retransmittable frames, or a PING. Returns the sent packet number or NIL."
  (bt:with-lock-held ((quic-connection-send-lock conn))
    (let ((batch (quic-take-probe-batch conn)))
      (if batch
          (let ((payload (reduce (lambda (a b) (quic-cat a b)) batch)))
            (if (%quic-send-1rtt-packet-unlocked conn payload batch nil t)
                (progn
                  (setf (quic-connection-send-queue conn)
                        (quic-drop-frames (quic-connection-send-queue conn)
                                          batch))
                  t)
                (progn
                  (setf (quic-connection-send-queue conn)
                        (append (reverse batch)
                                (quic-connection-send-queue conn)))
                  nil)))
          (let* ((entries (quic-space-unacked-entries conn :1rtt))
                 (newest (first entries))
                 (raw (and newest (fourth newest)))
                 (frames (remove-if-not #'quic-frame-retransmittable-p
                                        (quic-normalized-frames raw))))
            (if frames
                (let ((payload (reduce (lambda (a b) (quic-cat a b)) frames)))
                  (and (%quic-send-1rtt-packet-unlocked
                        conn payload frames nil t)
                       t))
                (and (%quic-send-1rtt-packet-unlocked
                      conn (quic-ping-frame) (list (quic-ping-frame))
                      nil t)
                     t)))))))

(defun quic-send-pto-probe (conn space)
  "Send one probe in SPACE for PTO recovery.
For 1-RTT this bypasses the congestion window (RFC 9002 6.2.4) and prefers
queued new data; Initial/Handshake rebuild their CRYPTO packet."
  (let* ((entries (quic-space-unacked-entries conn space))
         ;; Entries are newest-first. Probe the newest unacknowledged packet
         ;; (tail loss probe): the oldest one may already have reached the
         ;; peer with only its ACK lost, and resending it forever would leave
         ;; a newer lost packet (e.g. the tail of a handshake flight) behind.
         (newest (first entries))
         (frames (and newest (fourth newest))))
    (cond
      ((member space '(:initial :handshake))
       (quic-retransmit-space-frames conn space
                                    (or frames (list (quic-ping-frame)))))
      ((eq space :1rtt)
       (quic-flush-pto-probe conn)))))

(defun quic-on-loss-detection-timeout (conn &optional space)
  "Handle loss detection timer firing: retransmit lost frames.
Congestion control reacts only to ack-eliciting loss (RFC 9002).
With SPACE only that space's packets are processed; without it every
space with an expired timer is handled."
  (let ((spaces (if space (list space) '(:initial :handshake :1rtt))))
    (dolist (sp spaces)
      (let ((due (quic-space-loss-detect-time conn sp))
            (lost nil)
            (eliciting nil))
        (when (and due (> due (quic-current-time-us)))
          ;; Caller may be old-style with no explicit space; only fire due ones.
          (setf due nil))
        (when due
          (multiple-value-setq (lost eliciting)
            (quic-detect-lost-packets conn sp))
          (when lost
            (when eliciting
              (quic-check-blackhole conn (mapcar #'car lost)))
            (if eliciting
                (quic-react-to-loss conn lost sp)
                (quic-retransmit-lost conn lost sp)))
          ;; PTO fires when no packet was old enough to be declared lost yet.
          (unless lost
            (when (quic-space-unacked-entries conn sp)
              (incf (quic-connection-pto-count conn))
              (quic-send-pto-probe conn sp)))
          (quic-rearm-loss-timer conn sp))))))

(defun quic-on-congestion-space-available (conn)
  "Called when congestion window allows sending. RFC 9002 sec 7."
  (let* ((cwnd (quic-connection-congestion-window conn))
         (in-flight (quic-connection-bytes-in-flight conn))
         (available (- cwnd in-flight)))
    (when (>= available (quic-connection-max-packet-size conn))
      (setf (quic-connection-send-blocked conn) nil))))

(defun quic-may-send-packet (conn size)
  "Check if we can send SIZE bytes given congestion control. Returns T if allowed."
  (let* ((cwnd (quic-connection-congestion-window conn))
         (in-flight (quic-connection-bytes-in-flight conn)))
    (>= (- cwnd in-flight) size)))

(defun quic-on-congestion-event (conn)
  "Handle a congestion event (new ACK in recovery). RFC 9002 sec 7.3."
  (let ((recovery-start (quic-connection-congestion-recovery-start conn)))
    (unless (and recovery-start (< (- (quic-current-time-us) recovery-start)
                                   (* 2 (quic-connection-congestion-recovery-rtt conn))))
       ;; Not in recovery — slow start or congestion avoidance
       (if (< (quic-connection-congestion-window conn)
              (quic-connection-slow-start-threshold conn))
           ;; Slow start
           (incf (quic-connection-congestion-window conn)
                 (quic-connection-max-packet-size conn))
           ;; Congestion avoidance (additive increase)
           (let ((inc (max 1 (floor (* (quic-connection-max-packet-size conn)
                                       (quic-connection-max-packet-size conn))
                                    (quic-connection-congestion-window conn)))))
             (incf (quic-connection-congestion-window conn) inc)))
       ;; Cap the window: uncapped slow start overshoots socket buffers,
       ;; causing burst drops that look like network loss. 32KB fits
       ;; comfortably in default (~200KB) socket buffers with headroom
       ;; for duplex traffic and retransmit bursts.
       (setf (quic-connection-congestion-window conn)
             (min (quic-connection-congestion-window conn) 32768)))))

(defun quic-record-sent-packet (conn pn size frames &optional (ack-eliciting t)
                                                         (space :1rtt))
  "Record that we sent packet PN with SIZE bytes and FRAMES in SPACE.

ACK-ELICITING nil means the peer never acknowledges this packet, so it is
not in flight: recording it would leave bytes-in-flight that no ACK can
ever release, and one ACK-only packet per received datagram is enough to
spend a whole congestion window that way.
FRAMES is the list of raw frames the packet carried, or one frame vector.
SPACE is :initial, :handshake or :1rtt; packet numbers and loss timers are
tracked per space (RFC 9000 section 12.3, RFC 9002 section 6)."
  (when ack-eliciting
    (let ((now (quic-current-time-us)))
      (push (list pn now size frames nil space)
            (quic-connection-sent-packets conn))
      (incf (quic-connection-bytes-in-flight conn) size)
      ;; RTT samples use the last ack-eliciting send (RFC 9002 sec 5.1);
      ;; ACK-only sends must not move it (they collapsed srtt to ~0).
      (when (quic-frames-ack-eliciting-p frames)
        (setf (quic-space-last-ack-eliciting-sent conn space) now))
      (unless (quic-space-loss-detect-time conn space)
        (setf (quic-space-loss-detect-time conn space)
              (+ now (quic-get-pto-timeout conn))))))
  t)

;;; Flow control enforcement (RFC 9000 sec 4 + 10)

(defun quic-peer-stream-data-bidi-key (role)
  "Which initial_max_stream_data_bidi parameter governs the streams we open.
The peer's values are from its own perspective (RFC 9000 18.2), so a server
peer's local limit is our remote one and the other way round."
  (if (eq role :server) :initial-max-stream-data-bidi-local
      :initial-max-stream-data-bidi-remote))

(defun quic-peer-active-connection-id-limit (tp)
  "The peer's active_connection_id_limit, defaulting to 2 and refusing a
value below the RFC 9000 5.1.1 minimum of 2."
  (let ((limit (getf tp :active-connection-id-limit)))
    (if (and limit (< limit 2))
        (progn (quic-log :warn "Peer active_connection_id_limit ~A is below the minimum"
                         limit)
               2)
        (or limit 2))))

(defun quic-apply-peer-flow-limits (conn tp role)
  "Apply the peer's flow control and stream limits to our send path.
An omitted limit means zero, not \"keep our default\" (RFC 9000 18.2
defaults): a peer that says nothing about how much we may send has granted
nothing, and the only way to learn more is a MAX_DATA."
  (setf (quic-connection-max-data-received conn)
        (or (getf tp :initial-max-data) 0)
        (quic-connection-peer-stream-data-bidi conn)
        (or (getf tp (quic-peer-stream-data-bidi-key role)) 0)
        (quic-connection-peer-stream-data-uni conn)
        (or (getf tp :initial-max-stream-data-uni) 0)
        (quic-connection-peer-max-streams-bidi conn)
        (or (getf tp :initial-max-streams-bidi) 0)
        (quic-connection-max-streams-bidi conn)
        (or (getf tp :initial-max-streams-bidi) 0)
        (quic-connection-peer-max-streams-uni conn)
        (or (getf tp :initial-max-streams-uni) 0)
        (quic-connection-max-streams-uni conn)
        (or (getf tp :initial-max-streams-uni) 0)))

(defun quic-apply-peer-timers (conn tp)
  "Apply the peer's datagram size limit and idle timeout."
  (when (getf tp :max-udp-payload-size)
    (let ((peer-max (getf tp :max-udp-payload-size)))
      (setf (quic-connection-peer-max-udp-payload conn) peer-max
            ;; Never send datagrams larger than the peer accepts (RFC 9000 14).
            (quic-connection-max-packet-size conn)
            (min (quic-connection-max-packet-size conn) peer-max))))
  (when (getf tp :max-idle-timeout)
    ;; Effective idle timeout is the smaller of the two (RFC 9000 10.1).
    (setf (quic-connection-idle-timeout conn)
          (min (quic-connection-idle-timeout conn) (getf tp :max-idle-timeout))))
  ;; RFC 9220 section 3: a peer that did not advertise the parameter cannot
  ;; receive DATAGRAM frames at all, and advertising 0 says the same thing.
  (let ((peer-dg (getf tp :max-datagram-frame-size)))
    (setf (quic-connection-peer-max-datagram-frame-size conn)
          (if (and (integerp peer-dg) (plusp peer-dg)) peer-dg 0))))

(defun quic-apply-peer-transport-params (conn tp role)
  "Apply the peer's decoded transport parameters to our send path."
  (quic-apply-peer-flow-limits conn tp role)
  (quic-apply-peer-timers conn tp)
  (setf (quic-connection-peer-disable-migration conn)
        (getf tp :disable-active-migration)
        (quic-connection-peer-tp-applied conn) t
        (quic-connection-peer-active-connection-id-limit conn)
        (quic-peer-active-connection-id-limit tp))
  (quic-log :info "Peer TPs applied (role ~A): max_data=~A bidi=~A uni=~A idle=~A"
            role (quic-connection-max-data-received conn)
            (quic-connection-peer-stream-data-bidi conn)
            (quic-connection-peer-stream-data-uni conn)
            (quic-connection-idle-timeout conn)))

(defun quic-peer-stream-data-limit (conn stream-id)
  "Flow-control limit the peer set for a stream WE initiate on STREAM-ID."
  (if (= (logand stream-id 2) 0)
      (quic-connection-peer-stream-data-bidi conn)
      (quic-connection-peer-stream-data-uni conn)))

(defun quic-can-send-data (conn stream-id size)
  "Check if we can send SIZE bytes on STREAM-ID given flow control. Returns T if allowed."
  (let* ((stream (gethash stream-id (quic-connection-streams conn)))
         (send-limit (- (quic-connection-max-data-received conn)
                        (quic-connection-data-sent conn)))
         (limit (or (and stream (quic-stream-send-limit stream))
                    (quic-peer-stream-data-limit conn stream-id)))
         (stream-limit (- limit
                          (if stream (quic-stream-send-offset stream) 0))))
    (and (>= send-limit size) (>= stream-limit size))))

(defvar *quic-max-recv-data* 16777216
  "Ceiling on the receive window we will grow a connection's MAX_DATA to.
Without one the window grew 1 MiB every 2 KB consumed, for as long as the peer
kept a stream open, so a single stream that never sent FIN could have the
server buffer gigabytes. 16 MiB is far above any single request; past it the
window stops moving and the peer has to finish what it started.")

;; *QUIC-INITIAL-MAX-STREAMS-BIDI/UNI* live next to the QUIC-CONNECTION
;; defstruct above: its slot defaults read them.

(defvar *quic-max-recv-stream-data* 2097152
  "Ceiling on the receive window we will grow one stream's MAX_STREAM_DATA to.
2 MiB per stream is well past a request body we are willing to assemble, and
the connection-wide ceiling still applies on top of it.")

(defvar *quic-max-local-streams* 100000
  "Ceiling on the stream count we will raise our MAX_STREAMS to on the peer's
STREAMS_BLOCKED. Permitting is not allocating, but every permitted stream may
be opened and hold reassembly state, so the count stops here.

A thousand was the previous ceiling, and it was a client's number: a client
opens a handful of streams at once and closes them, so a thousand concurrent
streams is plenty. A server under load opens none itself - its streams are
all the peer's - but it still has to *permit* every request the peer makes
on a keep-alive connection, and a busy one makes tens of thousands. A thousand
meant GOAWAY after a thousand requests, which is what the H3 load generator
saw (completed=1000, failed=16 on every run). Ten thousand is still a
bounded table and well past a connection's useful life.")

(defun quic-check-flow-control (conn)
  "Check if we need to send MAX_DATA updates to peer.

The limit slides forward as the application consumes bytes, so a window
bounds the unconsumed bytes in memory instead of capping the total size of a
connection's streams.  The unconsumed span is itself bounded by
*QUIC-MAX-RECV-DATA*."
  (let* ((limit (quic-connection-max-data-sent conn))
         (consumed (quic-connection-data-consumed conn))
         ;; The trigger is the wire room actually left to the peer, not the
         ;; room calculated from what the application consumed: bytes sitting
         ;; in a partial HTTP/3 frame are received but not consumed yet, and
         ;; the peer can stall on a chunk larger than the wire room while
         ;; LIMIT - CONSUMED still looks comfortable.  The new limit is still
         ;; capped by what has been consumed plus the receive ceiling.
         ;; DATA_BLOCKED tells us the peer spent the window even if our own
         ;; received counter lags (e.g. synthetic frames or lost accounting),
         ;; so the used offset is the larger of received and consumed.
         (wire-room (- limit (max (quic-connection-data-received conn)
                                  consumed))))
    (when (and (< wire-room 2048)
               (< wire-room *quic-max-recv-data*))
      (let ((new-max (min (+ limit 1048576)
                          (+ consumed *quic-max-recv-data*))))
        (when (> new-max limit)
          (setf (quic-connection-max-data-sent conn) new-max)
          (quic-send-max-data conn new-max))))))

(defun quic-check-stream-flow-control (conn stream)
  "Check if we need to send MAX_STREAM_DATA update for STREAM.
Like MAX_DATA, the per-stream window moves with consumption and keeps at most
*QUIC-MAX-RECV-STREAM-DATA* bytes unconsumed."
  (let* ((stream-id (quic-stream-id stream))
         (consumed (quic-stream-recv-consumed stream))
         (recv-win (quic-stream-recv-window stream))
         (wire-room (- recv-win (max (quic-stream-recv-offset stream)
                                     consumed))))
    (when (and (< wire-room 2048)
               (< wire-room *quic-max-recv-stream-data*))
      (let ((new-max (min (+ recv-win 1048576)
                          (+ consumed *quic-max-recv-stream-data*))))
        (when (> new-max recv-win)
          (setf (quic-stream-recv-window stream) new-max)
          (quic-send-max-stream-data conn stream-id new-max))))))

(defun %quic-stream-advance-consumed (conn stream target)
  "Advance STREAM's consumed offset to TARGET, opening flow-control windows."
  (let ((old (quic-stream-recv-consumed stream)))
    (when (> target old)
      (incf (quic-connection-data-consumed conn) (- target old))
      (setf (quic-stream-recv-consumed stream) target)
      (quic-check-flow-control conn)
      (quic-check-stream-flow-control conn stream)
      t)))

(defun quic-consume-stream-data (conn stream-id consumed-offset)
  "Record that the application consumed STREAM-ID up to CONSUMED-OFFSET.
Clamped to the contiguous prefix received on the stream so a caller cannot
open credit for bytes that never arrived; advances the stream and connection
windows as space runs low."
  (let ((stream (quic-get-stream conn stream-id)))
    (when stream
      (let ((target (min consumed-offset
                         (quic-stream-contiguous stream))))
        (%quic-stream-advance-consumed conn stream target)))))

(defun quic-discard-stream-data (conn stream)
  "Return flow-control credit for every byte received on STREAM.
Called when a stream is reset or abandoned: bytes buffered for a response
nobody will read must not keep the connection window shut."
  (when stream
    (let ((target (max (quic-stream-recv-consumed stream)
                       (quic-stream-recv-offset stream))))
      (%quic-stream-advance-consumed conn stream target))))

(defun quic-send-max-data (conn max-data)
  "Queue MAX_DATA frame."
  (let ((frame (quic-cat
                            (encode-varint #x10)
                            (encode-varint max-data))))
    (quic-queue-frame conn frame)))

(defun quic-send-max-stream-data (conn stream-id max-data)
  "Queue MAX_STREAM_DATA frame."
  (let ((frame (quic-cat
                            (encode-varint #x11)
                            (encode-varint stream-id)
                            (encode-varint max-data))))
    (quic-queue-frame conn frame)))

(defun quic-send-max-streams (conn stream-type max-streams)
  "Queue MAX_STREAMS frame (0x12 for bidi, 0x13 for uni)."
  (let ((frame (quic-cat
                            (encode-varint (if (eq stream-type :bidi) #x12 #x13))
                            (encode-varint max-streams))))
    (quic-queue-frame conn frame)))

(defun quic-send-streams-blocked (conn stream-type count)
  "Queue STREAMS_BLOCKED (0x16 bidi, 0x17 uni) reporting that COUNT
streams of that class are open and the peer's limit stopped another one
(RFC 9000 section 19.14)."
  (let ((frame (quic-cat
                (encode-varint (if (eq stream-type :bidi) #x16 #x17))
                (encode-varint count))))
    (quic-queue-frame conn frame)))

;;; Path MTU Discovery (RFC 9000 sec 14)

(defun quic-pmtud-should-probe-p (conn)
  "True when we are in a state where a PMTUD probe is the right thing to try.
Not once a size is outstanding, an increase is confirmed, a black hole was
seen, the path is send-blocked, or we have no RTT sample to reason with.
Probes need established 1-RTT application keys: during the handshake the
control/data flight is still fragile and a probe competes with it (and its
loss looks like handshake loss to the blackhole detector)."
  (and (member (quic-connection-state conn) '(:1rtt :confirmed))
       (quic-connection-app-key conn)
       (quic-connection-udp-socket conn)
       (null (quic-connection-pmtud-probe-size conn))
       (not (quic-connection-mtu-increase-confirmed conn))
       (not (quic-connection-black-hole-detected conn))
       (not (quic-connection-send-blocked conn))
       (> (quic-connection-smoothed-rtt conn) 0)))

(defun quic-pmtud-probe-size-for (conn)
  "The next probe size to try, or NIL when there is nothing to gain.
PMTUD may grow our packet size, but never past what the peer said it can
receive (max_udp_payload_size, RFC 9000 section 14). The well-known sizes
come first, since a probe at 1200 or 1400 is worth more than one at an
arbitrary size."
  (let* ((ceiling (min 1500 (quic-connection-peer-max-udp-payload conn)))
         (current (quic-connection-max-packet-size conn)))
    (cond ((and (< current 1200) (>= ceiling 1200)) 1200)
          ((and (< current 1400) (>= ceiling 1400)) 1400)
          ((< current ceiling) ceiling))))

(defun quic-pmtud-ping-frame (conn probe-size)
  "A PING frame padded so the whole packet comes out at PROBE-SIZE bytes.
Overhead estimate: 1 header byte + DCID length + 4 for the length varint +
1 packet number byte + 16 AEAD tag."
  (let* ((dcid-len (length (quic-cid->bytes (quic-connection-dcid conn))))
         (overhead (+ 1 dcid-len 4 1 16))
         (payload-len (max 1 (- probe-size overhead)))
         (ping (make-array payload-len :element-type '(unsigned-byte 8)
                           :initial-element 0)))
    (setf (aref ping 0) #x01)          ; PING frame type
    ping))

(defun quic-send-pmtud-probe (conn probe-size)
  "Send the padded PING and record the packet number it went out with, so
its ACK confirms the size. Guessing the number from a counter that is never
incremented left the probe permanently unacked, and it was retransmitted
until the connection died."
  (setf (quic-connection-pmtud-probe-size conn) probe-size
        (quic-connection-pmtud-probe-time conn) (quic-current-time-us))
  (quic-log :debug "PMTUD probe: sending ~A-byte packet (~A payload)"
            probe-size (length (quic-pmtud-ping-frame conn probe-size)))
  (let ((pn (quic-send-1rtt-packet conn (quic-pmtud-ping-frame conn probe-size))))
    (if pn
        (setf (quic-connection-pmtud-probe-pn conn) pn)
        ;; Nothing went out (the send refused the padded packet), so there is
        ;; no probe to confirm or lose. Leaving the size set would wedge
        ;; PMTUD: no ACK can ever match a probe whose packet number was
        ;; never recorded.
        (setf (quic-connection-pmtud-probe-size conn) nil
              (quic-connection-pmtud-probe-time conn) nil))))

(defun quic-maybe-send-pmtud-probe (conn)
  "Send a PMTUD probe if we should be probing. Pads PING frame to probe size."
  (when (quic-pmtud-should-probe-p conn)
    (let ((probe-size (quic-pmtud-probe-size-for conn)))
      (when (and probe-size (quic-may-send-packet conn probe-size))
        (quic-send-pmtud-probe conn probe-size)))))

(defun quic-pmtud-probe-match-p (conn probe-pn)
  "True when PROBE-PN acknowledges the probe that is actually outstanding.
A probe with no recorded packet number can never be confirmed, so the
number is required rather than assumed."
  (let ((sent (quic-connection-pmtud-probe-pn conn)))
    (and (numberp sent) (numberp (quic-connection-pmtud-probe-size conn))
         (= sent probe-pn))))

(defun quic-pmtud-probe-acked (conn probe-pn)
  "Handle ACK of a PMTUD probe. Confirms larger MTU."
  (when (quic-pmtud-probe-match-p conn probe-pn)
    (let ((probe-size (quic-connection-pmtud-probe-size conn)))
      (quic-log :info "PMTUD probe ~A confirmed - MTU increased" probe-size)
      (setf (quic-connection-max-packet-size conn) probe-size
            (quic-connection-congestion-window conn) (max (quic-connection-congestion-window conn)
                                                         (* 10 probe-size))
            (quic-connection-mtu-increase-confirmed conn) t
            (quic-connection-pmtud-probe-size conn) nil
            (quic-connection-pmtud-probe-time conn) nil
            (quic-connection-pmtud-probe-pn conn) nil))))

(defun quic-pmtud-probe-lost (conn probe-pn)
  "Handle loss of a PMTUD probe. MTU not supported."
  (when (quic-pmtud-probe-match-p conn probe-pn)
    (quic-log :info "PMTUD probe lost — keeping MTU at ~A"
              (quic-connection-max-packet-size conn))
    (setf (quic-connection-pmtud-probe-size conn) nil
          (quic-connection-pmtud-probe-time conn) nil
          (quic-connection-pmtud-probe-pn conn) nil)))

;;; Blackhole detection (RFC 9000 sec 14.2.1)

(defun quic-check-blackhole (conn lost-pns)
  "Check for blackhole conditions after packet loss. Reduces MTU if sustained."
  (when lost-pns
    (let ((consecutive-losses (length lost-pns)))
      ;; If we lose 3+ consecutive packets, the path may be blackholed
      (when (>= consecutive-losses 3)
        (let ((current-mtu (quic-connection-max-packet-size conn)))
          (when (> current-mtu 1200)
            (quic-log :warn "Blackhole detected (~A losses), reducing MTU from ~A to 1200"
                      consecutive-losses current-mtu)
            (setf (quic-connection-max-packet-size conn) 1200
                  (quic-connection-congestion-window conn) 12000
                  (quic-connection-black-hole-detected conn) t)))))))

;;; MAX_STREAM_DATA (RFC 9000 sec 19.9)

(defun quic-process-max-stream-data (conn data pos)
  "Process MAX_STREAM_DATA frame (type 0x11). Updates per-stream send limit."
  (multiple-value-bind (stream-id n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (max-data n2) (decode-varint data pos)
      (incf pos n2)
      (let ((stream (or (gethash stream-id (quic-connection-streams conn))
                        (and (quic-peer-stream-allowed-p conn stream-id)
                             (quic-create-stream conn stream-id)))))
        (when stream
          ;; Same rule as MAX_DATA, against the effective floor: a NIL limit
          ;; means the peer's initial transport parameter, which a frame below
          ;; it must not shrink either.
          (setf (quic-stream-send-limit stream)
                (max (or (quic-stream-send-limit stream)
                         (quic-peer-stream-data-limit conn stream-id))
                     max-data)))
      (values pos :max-stream-data)))))

;;; MAX_STREAMS (RFC 9000 sec 19.11)

(defun quic-process-max-streams (conn data pos stream-type)
  "Process MAX_STREAMS frame (0x12 or 0x13). Updates peer's stream limit.
The limit is the cumulative number of streams the peer permits (RFC 9000
section 4.6); a frame never lowers it.  Both the legacy limit fields and the
effective send-side peer limits move so flow control and 0-RTT grants agree."
  (multiple-value-bind (max-streams n1) (decode-varint data pos)
    (incf pos n1)
    (if (eq stream-type :bidi)
        (let ((limit (max (quic-connection-peer-max-streams-bidi conn)
                          max-streams)))
          (setf (quic-connection-max-streams-bidi conn) limit
                (quic-connection-peer-max-streams-bidi conn) limit))
        (let ((limit (max (quic-connection-peer-max-streams-uni conn)
                          max-streams)))
          (setf (quic-connection-max-streams-uni conn) limit
                (quic-connection-peer-max-streams-uni conn) limit)))
    (values pos (if (eq stream-type :bidi) :max-streams :max-streams-uni))))

;;; RESET_STREAM (RFC 9000 sec 3.5)

(defun quic-send-reset-stream (conn stream-id &optional (error-code 0) final-size)
  "Send RESET_STREAM (type 0x04) for STREAM-ID, abandoning whatever we were
sending on it (RFC 9000 section 3.5).

This is how a request is cancelled: the peer is told to stop working on it and
we stop retransmitting its data. FINAL-SIZE is the number of bytes we sent, and
defaults to what we had sent, which is the correct value to declare - the point
of the field is that the peer never has to buffer more than that.

The local state becomes :reset-sent, so nothing queued for the stream goes out
again and its send buffer can be released."
  (let* ((stream (gethash stream-id (quic-connection-streams conn)))
         (size (or final-size
                   (and stream (quic-stream-send-offset stream))
                   0)))
    (when stream
      ;; Anything still queued for this stream belongs to a request we are
      ;; giving up on, and retransmitting it would be sending it twice.
      (setf (quic-stream-state stream) :reset-sent
            (quic-stream-send-buffer stream)
            (make-array 0 :element-type '(unsigned-byte 8)
                        :adjustable t :fill-pointer 0))
      (quic-discard-stream-data conn stream))
    (let ((frame (quic-cat (encode-varint #x04)
                           (encode-varint stream-id)
                           (encode-varint error-code)
                           (encode-varint size))))
      (quic-queue-frame conn frame)
      (quic-log :info "Sent RESET_STREAM sid=~A code=~A final=~A"
                stream-id error-code size)
      frame)))

(defun quic-send-stop-sending (conn stream-id &optional (error-code 0))
  "Send STOP_SENDING (type 0x05) for STREAM-ID, asking the peer to stop sending
on it (RFC 9000 section 3.5)."
  (let ((frame (quic-cat (encode-varint #x05)
                         (encode-varint stream-id)
                         (encode-varint error-code))))
    (quic-queue-frame conn frame)
    (quic-log :info "Sent STOP_SENDING sid=~A code=~A" stream-id error-code)
    frame))

(defun quic-stream-reset-p (conn stream-id)
  "True when the peer reset STREAM-ID, or we reset it ourselves."
  (let ((stream (gethash stream-id (quic-connection-streams conn))))
    (and stream (member (quic-stream-state stream) '(:reset :reset-sent)))))

(defun quic-process-reset-stream (conn data pos)
  "Process RESET_STREAM frame (type 0x04)."
  (multiple-value-bind (stream-id n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (error-code n2) (decode-varint data pos)
      (incf pos n2)
      (multiple-value-bind (final-size n3) (decode-varint data pos)
        ;; FINAL-SIZE is consumed only to move the frame cursor: this
        ;; receiver records the reset state and error code below, and later
        ;; STREAM data for the stream is dropped, so there is no receive-side
        ;; final-size accounting for it to feed. Storing it in FIN-OFFSET
        ;; would be wrong - that slot means "FIN arrived" to the H3 layer.
        (declare (ignore final-size))
        (incf pos n3)
        (let ((stream (gethash stream-id (quic-connection-streams conn))))
          (when stream
            (setf (quic-stream-state stream) :reset
                  (quic-stream-receive-error stream) error-code)
            (quic-discard-stream-data conn stream))
          (let ((condition
                  (make-condition 'simple-error
                                  :format-control "QUIC stream ~A reset by peer (error code ~A)"
                                  :format-arguments (list stream-id error-code)))
                (hook (quic-stream-protocol-stream-reset
                       (quic-connection-negotiated-alpn conn))))
            (when hook
              (ignore-errors
                (funcall hook conn stream-id error-code condition)))))
        (values pos :reset-stream)))))

;;; STOP_SENDING (RFC 9000 sec 3.5)

(defun quic-process-stop-sending (conn data pos)
  "Process STOP_SENDING frame (type 0x05).

STOP_SENDING asks us to stop sending on a stream: it closes our sending
direction only.  RESET_STREAM is the required answer while that direction is
still open, but the stream keeps receiving in the other direction - an HTTP/3
response arrives on the same bidirectional stream a stopped upload was sent on,
so marking the whole stream reset would throw the answer away."
  (multiple-value-bind (stream-id n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (error-code n2) (decode-varint data pos)
      (incf pos n2)
      (let ((stream (gethash stream-id (quic-connection-streams conn))))
        (when stream
          (let ((state (quic-stream-state stream)))
            (when (member state '(:open :half-closed-remote))
              (quic-send-reset-stream conn stream-id error-code)
              (setf (quic-stream-state stream)
                    (if (eq state :half-closed-remote)
                        :closed
                        :half-closed-local))))))
      (values pos :stop-sending))))

;;; PATH_CHALLENGE / PATH_RESPONSE (RFC 9000 sec 8)

(defun quic-process-path-challenge (conn data pos)
  "Process PATH_CHALLENGE frame (type 0x1a). Echo data back, flush now:
validation responses must not wait behind queued data. RFC 9000 19.21:
the data field is exactly 8 bytes, else FRAME_ENCODING_ERROR."
  (let ((challenge-data (subseq data pos (require-bytes data pos 8 "PATH_CHALLENGE"))))
    (incf pos 8)
    (quic-send-path-response conn challenge-data)
    (quic-flush-send-queue conn)
    (values pos :path-challenge)))

(defun quic-send-path-response (conn response-data)
  "Queue PATH_RESPONSE frame with 8-byte RESPONSE-DATA."
  (let ((frame (quic-cat
                            (encode-varint #x1b)
                            response-data)))
    (quic-queue-frame conn frame)))

(defun quic-process-path-response (conn data pos)
  "Process PATH_RESPONSE frame (type 0x1b). RFC 9000 19.20: exactly 8
bytes of response data, else FRAME_ENCODING_ERROR."
  (let ((response-data (subseq data pos (require-bytes data pos 8 "PATH_RESPONSE"))))
    (incf pos 8)
    (when (and (quic-connection-migration-pending conn)
               (equalp response-data (quic-connection-migration-nonce conn)))
      (quic-log :info "Migration verified, updating peer address")
      (setf (quic-connection-peer-addr conn)
            (quic-connection-migration-pending conn))
      (setf (quic-connection-migration-pending conn) nil
            (quic-connection-migration-nonce conn) nil))
    (values pos :path-response)))

(defun quic-addr-host (addr)
  (getf addr :address))

(defun quic-addr-port (addr)
  (getf addr :port))

(defun quic-same-host-p (a b)
  "True when A and B are addresses on the same host, whatever the port.
A peer that comes from a different port on the same address has been NAT
rebinding, which RFC 9000 section 9.1 is explicit is not migration."
  (equal (quic-addr-host a) (quic-addr-host b)))

(defun quic-migration-refused-p (conn current addr)
  "True when the peer said not to migrate and this address is not rebinding.
RFC 9000 section 9.1 lets an endpoint drop such a packet; a different port on
the same host is a NAT, and refusing that would break a working connection."
  (and (quic-connection-peer-disable-migration conn)
       (not (quic-same-host-p current addr))))

(defun quic-take-rebinding (conn current addr)
  "Note that the peer is now at ADDR on the same host, a different port.
No PATH_CHALLENGE is needed: nothing moved but the NAT, and section 9.1 is
explicit that rebinding is not migration."
  (quic-log :info "Rebinding from port ~A to ~A on ~A"
            (quic-addr-port current) (quic-addr-port addr) (quic-addr-host addr))
  ;; Copy: under recv-data's :shared peer info ADDR is lent only for the
  ;; callback, and peer-addr is kept across packets.
  (setf (quic-connection-peer-addr conn) (quic-peer-sockaddr addr)))

(defun quic-note-peer-address (conn addr)
  "Record that a packet for CONN arrived from ADDR. Returns what the caller
should do with it:

  :current     - ADDR is where we already send, carry on
  :validating  - ADDR is new and a PATH_CHALLENGE is now on its way to it
  :third       - a different address is already being validated; this one is
                 not ours to follow
  :refused     - the peer said not to migrate, and this is not rebinding

An endpoint must not start sending to a new address until it has validated
the path there (RFC 9000 section 9.2), so a new address starts a validation
rather than being adopted on the strength of one packet: a peer that
disappears and reappears elsewhere would otherwise be followed immediately,
with no PATH_CHALLENGE ever sent. Packets from the address under validation
still get processed - dropping them would only force PTO recovery - but they
do not move peer-addr."
  (let ((current (quic-connection-peer-addr conn))
        (pending (quic-connection-migration-pending conn)))
    (cond ((null current)
           ;; Copy: peer-addr outlives the callback, and under :shared the
           ;; address is lent for the callback only.
           (setf (quic-connection-peer-addr conn) (quic-peer-sockaddr addr))
           :current)
          ((equalp current addr)
           ;; Same content, so there is nothing to record - and the shared
           ;; structure is borrowed, so it must not be stored.
           :current)
          ((equalp pending addr)
           :validating)
          ((quic-migration-refused-p conn current addr)
           (quic-log :warn "Packet from ~A after disable_active_migration, dropped"
                     addr)
           :refused)
          ((quic-connection-peer-disable-migration conn)
           (quic-take-rebinding conn current addr)
           :current)
          ((null pending)
           (quic-log :info "Address changed to ~A, validating the new path" addr)
           (quic-initiate-migration conn addr)
           :validating)
          (t
           (quic-log :warn "Packet from ~A while ~A is being validated; ignored"
                     addr pending)
           :third))))

(defun quic-reset-path-state (conn)
  "Reset congestion/RTT state for a new path (RFC 9002, migration)."
  (setf (quic-connection-congestion-window conn) 12000
        (quic-connection-bytes-in-flight conn) 0
        (quic-connection-smoothed-rtt conn) 0
        (quic-connection-min-rtt conn) nil)
  (quic-log :info "Path state reset (cwnd=12000)"))

(defun quic-send-path-challenge-to (conn addr)
  "Send the pending PATH_CHALLENGE directly to ADDR (the new path).
Data keeps flowing on validated peer-addr until the response arrives.
Returns T on send."
  (let ((nonce (quic-connection-migration-nonce conn)))
    (when nonce
      (bt:with-lock-held ((quic-connection-send-lock conn))
        (if (%quic-send-1rtt-packet-unlocked
             conn (quic-cat (encode-varint #x1a) nonce) nil addr)
            (progn (quic-log :info "PATH_CHALLENGE sent to ~A" addr) t)
            (quic-log :warn "PATH_CHALLENGE to ~A blocked" addr))))))

(defun quic-initiate-migration (conn new-addr)
  "Validate NEW-ADDR with PATH_CHALLENGE on the new path (RFC 9000 §9).
Congestion state resets for the new path; peer-addr switches only when
the matching PATH_RESPONSE arrives (or the 10s maintenance timeout fires)."
  (let ((nonce (make-array 8 :element-type '(unsigned-byte 8)
                           :initial-contents (loop for i below 8 collect (random 256))))
        ;; Copy: migration-pending outlives the callback the address came
        ;; from, and under :shared it is lent for that callback only.
        (new-addr (quic-peer-sockaddr new-addr)))
    (setf (quic-connection-migration-pending conn) new-addr
          (quic-connection-migration-nonce conn) nonce
          (quic-connection-migration-time conn) (get-universal-time))
    (quic-reset-path-state conn)
    (quic-send-path-challenge-to conn new-addr)))

;;; NEW_CONNECTION_ID (RFC 9000 sec 5.1)

(defun quic-classify-new-connection-id (conn cid seq-num token)
  "Decide what to do with a NEW_CONNECTION_ID: :accept it, :ignore it, or
:reject it, which also closes the connection with PROTOCOL_VIOLATION.

RFC 9000 19.15: loss and retransmission can deliver the same frame more than
once, and receipt of the same frame MUST NOT be a connection error. Only a CID
that comes back with a different sequence or reset token, or a sequence reused
for a different CID, may be rejected; a sequence we have already moved past is
simply ignored. A sequence past the active_connection_id_limit we advertised is
a violation (RFC 9000 5.1.1)."
  (let* ((entries (quic-connection-connection-ids conn))
         (same-cid (find cid entries :key (lambda (e) (getf e :cid))
                         :test #'equalp))
         (same-seq (find seq-num entries :key (lambda (e) (getf e :seq))
                         :test #'=))
         (largest-seq (loop for e in entries maximize (getf e :seq))))
    (cond
      ;; An exact repeat is a retransmission, not a new CID (RFC 9000 19.15).
      ((and same-cid
            (= (getf same-cid :seq) seq-num)
            (equalp (getf same-cid :token) token))
       (quic-log :info "NEW_CONNECTION_ID seq=~A repeated; ignoring" seq-num)
       :ignore)
      ;; Any other reuse of a CID or sequence is a real violation.
      ((or same-cid same-seq)
       (quic-log :warn "NEW_CONNECTION_ID reuses a CID or sequence number")
       (quic-close-connection conn #x0a)   ; PROTOCOL_VIOLATION
       :reject)
      ((and largest-seq (> largest-seq seq-num))
       :ignore)
      ((>= seq-num (quic-connection-active-connection-id-limit conn))
       ;; The peer handed out more CIDs than we said it may keep.
       (quic-log :warn "NEW_CONNECTION_ID seq=~A exceeds our limit ~A"
                 seq-num (quic-connection-active-connection-id-limit conn))
       (quic-close-connection conn #x0a)   ; PROTOCOL_VIOLATION
       :reject)
      (t :accept))))

(defun quic-maybe-rotate-dcid (conn cid seq-num)
  "Switch our DCID to a CID the server issued us, once (RFC 9000 5.1).
We deliberately do NOT retire the old CID: the peer may still be using it as
its source CID, and retiring it is a PROTOCOL_VIOLATION for strict stacks
(aioquic rejects it outright)."
  (when (and (eq (quic-connection-role conn) :client)
             (not (quic-connection-dcid-rotated-p conn)))
    (setf (quic-connection-dcid conn) (bytes->quic-cid cid)
          (quic-connection-dcid-rotated-p conn) t)
    (quic-log :info "Rotated DCID to issued CID seq=~A" seq-num)))

(defun quic-retire-connection-ids (conn retire-before)
  "Drop every CID whose sequence is below Retire Prior To."
  (setf (quic-connection-connection-ids conn)
        (remove-if (lambda (e) (< (getf e :seq) retire-before))
                   (quic-connection-connection-ids conn))))

(defun quic-process-new-connection-id (conn data pos)
  "Process NEW_CONNECTION_ID frame (type 0x18, RFC 9000 section 19.15).
Sequence, Retire Prior To, Length, CID, 16-byte reset token. Enforces
monotonic sequence and retirement. An identical retransmission is ignored;
only a CID or sequence reused with different values is a violation."
  (multiple-value-bind (seq-num n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (retire-before n2) (decode-varint data pos)
      (incf pos n2)
    (let ((cid-len (aref data (1- (require-bytes data pos 1 "NEW_CONNECTION_ID length")))))
        (incf pos)
        ;; Lengths outside 1-20 are not CIDs at all (RFC 9000 19.15): not
        ;; something to skip, since the frame has no business being here.
        (when (or (< cid-len 1) (> cid-len 20))
          (error 'quic-frame-error
                 :reason (format nil "NEW_CONNECTION_ID length ~D outside 1-20"
                                 cid-len)))
        (if (> (+ pos cid-len 16) (length data))
              (return-from quic-process-new-connection-id (values pos :new-connection-id))
              (let ((cid (subseq data pos (+ pos cid-len)))
                    (token (subseq data (+ pos cid-len) (+ pos cid-len 16))))
                (setf pos (+ pos cid-len 16))
                ;; :ignore and :reject both fall through to the retirement
                ;; below, and neither adds the CID.
                (when (eq (quic-classify-new-connection-id conn cid seq-num token)
                          :accept)
                  (push (list :seq seq-num :cid cid :token token)
                        (quic-connection-connection-ids conn))
                  (quic-log :info "NEW_CONNECTION_ID seq=~A len=~A"
                            seq-num cid-len)
                  (quic-maybe-rotate-dcid conn cid seq-num))
                (quic-retire-connection-ids conn retire-before)
              (values pos :new-connection-id)))))))

;;; RETIRE_CONNECTION_ID (RFC 9000 sec 5.1)

(defun quic-process-retire-connection-id (conn data pos)
  "Process RETIRE_CONNECTION_ID frame (type 0x19). Sequence 0 is the DCID the
peer originally chose for us (our conn DCID); higher sequences are CIDs we
issued via NEW_CONNECTION_ID. Retired CIDs stop matching new packets."
  (multiple-value-bind (seq-num n1) (decode-varint data pos)
    (incf pos n1)
    (cond ((zerop seq-num)
           (setf (quic-connection-retired-dcid-p conn) t)
           (quic-log :info "Peer retired our original DCID (seq 0)"))
          (t (setf (quic-connection-issued-cids conn)
                   (remove-if (lambda (e) (= (getf e :seq) seq-num))
                              (quic-connection-issued-cids conn)))
             (quic-log :info "Peer retired issued CID seq=~A" seq-num)))
    (values pos :retire-connection-id)))

;;; STREAM data (RFC 9000 sec 7)

(defun quic-claim-send-window (conn stream-id data-len)
  "Check flow control and, on success, count DATA-LEN against the connection
window.  Marks CONN blocked and returns NIL when no window."
  (if (quic-can-send-data conn stream-id data-len)
      (progn
        (incf (quic-connection-data-sent conn) data-len)
        t)
      (progn
        (setf (quic-connection-send-blocked conn) t
              (quic-connection-send-blocked-stream conn) stream-id)
        nil)))

(defun quic-buffer-stream-data (stream data fin &key (store t))
  "Append DATA to STREAM's send buffer; apply FIN state transition.

STORE NIL skips the copy of DATA.  Retransmission works from the frames kept
with each sent packet, so a bulk sender that has just queued DATA it can build
a frame from has no use for a second copy - and a streamed response would
otherwise keep the whole body in memory until it is reset."
  (when store
    (let ((buf (quic-stream-send-buffer stream)))
      (let ((old-len (fill-pointer buf)))
        (adjust-array buf (+ old-len (length data)))
        (setf (fill-pointer buf) (+ old-len (length data)))
        (replace buf data :start1 old-len))))
  (when fin
    (if (eq (quic-stream-state stream) :half-closed-remote)
        (setf (quic-stream-state stream) :closed)
        (setf (quic-stream-state stream) :half-closed-local))))

(defun quic-build-stream-frame (stream stream-id data fin)
  "Build STREAM frame bytes with LEN and OFF bits set; bump send offset."
  (let* ((frame-type (logior #x08 #x04 #x02 (if fin #x01 0)))
         (frame-offset (quic-stream-send-offset stream))
         (header (quic-cat
                              (encode-varint frame-type)
                              (encode-varint stream-id)
                              (encode-varint frame-offset)
                              (encode-varint (length data)))))
    (incf (quic-stream-send-offset stream) (length data))
    (quic-cat header data)))

(defun quic-varint-size (n)
  "Encoded length of N as a QUIC varint, without allocating its bytes."
  (cond ((< n 64) 1)
        ((< n 16384) 2)
        ((< n 1073741824) 4)
        (t 8)))

(defun quic-stream-frame-size (stream-id offset data-len fin)
  "Wire size of the STREAM frame QUIC-BUILD-STREAM-FRAME would build."
  (let ((frame-type (logior #x08 #x04 #x02 (if fin #x01 0))))
    (+ (quic-varint-size frame-type)
       (quic-varint-size stream-id)
       (quic-varint-size offset)
       (quic-varint-size data-len)
       data-len)))

(defun quic-send-stream-data (conn stream-id data &key fin (store t))
  "Queue DATA for STREAM-ID with optional FIN. Enforces flow control.
Atomically pushes STREAM frame and flushes (sends) it under a single
lock acquisition, preventing the event loop from stealing the frame.
STORE NIL keeps DATA out of the stream's send buffer (see
QUIC-BUFFER-STREAM-DATA); the framed copy travels with the sent packet.

Signals QUIC-FRAME-ERROR for a frame that cannot fit in one packet even with
the largest congestion window.  Such a frame would sit at the queue head
forever, since the batching path only takes frames that fit a packet."
  (let* ((stream (quic-get-stream conn stream-id))
         (offset (if stream (quic-stream-send-offset stream) 0))
         (room (- (quic-connection-max-packet-size conn) 40))
         (frame-size (quic-stream-frame-size stream-id offset (length data) fin)))
    (when (> frame-size room)
      (error 'quic-frame-error
             :reason (format nil "STREAM frame of ~A bytes cannot fit in a ~A-byte packet (max payload ~A)"
                             frame-size
                             (quic-connection-max-packet-size conn)
                             room)))
    (unless stream
      (setf stream (quic-create-stream conn stream-id)))
    (unless (quic-claim-send-window conn stream-id (length data))
      (return-from quic-send-stream-data nil))
    (quic-buffer-stream-data stream data fin :store store)
    (let ((frame (quic-build-stream-frame stream stream-id data fin)))
      (quic-flush-send-queue conn frame)
      frame)))

(defun quic-send-handshake-crypto (conn data)
  "Queue DATA as Handshake-level CRYPTO, at the offset the stream has reached.

The Handshake CRYPTO stream is its own stream with its own offsets (RFC 9001
section 4.1.3), so a second and third message on it cannot also start at zero:
they would overwrite each other in the peer's reassembly buffer and only the
last would survive."
  (let ((offset (quic-connection-hs-crypto-sent conn)))
    (setf (quic-connection-hs-crypto-sent conn) (+ offset (length data)))
    (quic-send-crypto-data conn data offset)))

(defun quic-send-crypto-data (conn data &optional (offset 0))
  "Queue CRYPTO frame (type 0x06) with DATA at OFFSET."
  (let* ((header (quic-cat
                              (encode-varint #x06)
                              (encode-varint offset)
                              (encode-varint (length data))))
         (frame (quic-cat header data)))
    (quic-queue-frame conn frame)
    frame))

(defun quic-send-1rtt (conn frames-list)
  "Queue multiple 1-RTT frames for next short-header packet."
  (dolist (f frames-list)
    (quic-queue-frame conn f))
  t)

(defun quic-build-1rtt-aad (dcid pn pn-len payload &optional key-phase)
  "Build AAD for 1-RTT packet encryption: first byte + DCID + packet number
bytes. Per RFC 9000 §17.3.1 short-header packets have NO Length field (unlike
long headers); the AAD spans the header through the packet number
(RFC 9001 §5.4). KEY-PHASE is the key_phase bit. PAYLOAD is only used for
padding decisions by the caller, not included in the AAD."
  (declare (ignore payload))
  (let* ((dlen (length dcid))
         (aad-len (+ 1 dlen pn-len))
         (aad (make-array aad-len :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref aad 0) (logior #x40 (if key-phase #x04 0) (logand (1- pn-len) 3)))
    (incf pos)
    (replace aad dcid :start1 pos) (incf pos dlen)
    (dotimes (i pn-len)
      (setf (aref aad (+ pos i)) (logand (ash pn (- (* 8 (- pn-len 1 i)))) #xFF)))
    aad))

(defun quic-apply-header-protection (pkt pn-len app-hp dlen)
  "Apply header protection to a 1-RTT short-header packet in-place.
dlen=len of DCID. PN starts at 1+dlen (short headers have no Length field)."
  (let* ((pn-off (+ 1 dlen))
         (sample-offset (+ pn-off 4))
         (sample (make-array 16 :element-type '(unsigned-byte 8)))
         (mask (make-array 16 :element-type '(unsigned-byte 8))))
    (when (<= (+ sample-offset 16) (length pkt))
      (dotimes (i 16)
        (setf (aref sample i) (aref pkt (+ sample-offset i))))
      (let ((cipher (ironclad-unsafe:make-cipher :aes :key app-hp :mode :ecb)))
        (ironclad-unsafe:encrypt cipher sample mask))
      ;; Short header: mask 5 bits (reserved x2 + key_phase + pn_len x2, RFC 9001 sec 5.4.1)
      (setf (aref pkt 0) (logxor (aref pkt 0) (logand (aref mask 0) #x1F)))
      (dotimes (i pn-len)
        (setf (aref pkt (+ pn-off i))
              (logxor (aref pkt (+ pn-off i)) (aref mask (1+ i))))))))

(defun quic-maybe-send-ack (conn)
  "Send ACK if one is due. Called after processing a 1-RTT packet.
A receive burst binds *QUIC-DEFER-ACK* and sends one ACK for the whole
read, so this leaves the flag set until then."
  (when (and (quic-connection-ack-need-send conn)
             (not *quic-defer-ack*))
    (let ((ack-frame (quic-build-ack-frame conn)))
      ;; Clear the flag only when the ACK actually goes out; a
      ;; congestion-blocked ACK must be retried, not dropped.
      (when (and ack-frame (quic-send-1rtt-packet conn ack-frame))
        (setf (quic-connection-ack-need-send conn) nil)))))

;;; Frame processing

(defun quic-parse-stream-frame (data pos frame-type)
  "Parse STREAM header plus data. Returns (values end id offset bytes fin);
stream-id is NIL when data is truncated past the header."
  ;; RFC 9000 section 19.8: OFF is bit 0x04, LEN is bit 0x02, FIN is bit 0x01.
  (let ((has-off (= (logand frame-type #x04) #x04))
        (has-len (= (logand frame-type #x02) #x02))
        (fin (= (logand frame-type #x01) #x01)))
    (multiple-value-bind (stream-id n1) (decode-varint data pos)
      (incf pos n1)
      (let ((stream-offset 0))
        (when has-off
          (multiple-value-bind (off n2) (decode-varint data pos)
            (incf pos n2)
            (setf stream-offset off)))
        ;; Without LEN bit the Length field is absent and Stream Data
        ;; extends to the end of the packet (RFC 9000 section 19.8).
        (let ((data-len (if has-len
                            (multiple-value-bind (len n3) (decode-varint data pos)
                              (incf pos n3)
                              len)
                            (- (length data) pos))))
          (when (> (+ pos data-len) (length data))
            (return-from quic-parse-stream-frame
              (values pos nil nil nil nil)))
          (let ((bytes (subseq data pos (+ pos data-len))))
            (quic-log :info "STREAM-FRAME sid=~A off=~A len=~A fin=~A ftype=~2,'0X"
                      stream-id stream-offset data-len fin frame-type)
            (values (+ pos data-len) stream-id stream-offset bytes fin)))))))

(defun quic-stream-recv-open-p (stream)
  "True when STREAM may still receive data. Half-closed-local still
receives (we closed our send side); only reset/closed/remote-closed stop it."
  (not (member (quic-stream-state stream)
               '(:reset :closed :half-closed-remote))))

(defun quic-stream-append (stream stream-offset stream-data)
  "Append STREAM-DATA at STREAM-OFFSET into the reassembly buffer.

Grow the buffer geometrically: a large body arrives as hundreds of thousands
of STREAM frames, and adjusting to the exact end on every frame copied the
whole buffer each time - quadratic work that starved the receive path, delayed
ACKs and made the sender cut its congestion window. REPLACE moves a frame in
one call instead of byte by byte.

A frame that carries no data - the separate empty FIN a server may send after
the body - delivers nothing, so it leaves the buffer and its fill pointer
alone: moving the fill pointer to STREAM-OFFSET would fill the hole with
zeros the peer never sent, and the stream would look complete while the data
is still in flight. RECV-OFFSET still rises, because it is the highest offset
the peer has told us about and the final size counts toward flow control
(RFC 9000 4.5)."
  (let* ((data-len (length stream-data))
         (buf (quic-stream-recv-buffer stream))
         (needed (+ stream-offset data-len)))
    (when (plusp data-len)
      (when (> needed (array-total-size buf))
        (setf buf (adjust-array buf (max needed (* 2 (array-total-size buf)))))
        (setf (quic-stream-recv-buffer stream) buf))
      (when (> needed (fill-pointer buf))
        (setf (fill-pointer buf) needed))
      (replace buf stream-data :start1 stream-offset))
    (setf (quic-stream-recv-offset stream)
          (max (quic-stream-recv-offset stream) needed))
    (quic-stream-note-range stream stream-offset data-len)))

(defun quic-coalesce-ranges (ranges)
  "Sort and merge overlapping/adjacent (start . end) ranges."
  (let ((sorted (sort (copy-list ranges) #'< :key #'car))
        (out nil))
    (dolist (r sorted)
      (if (and out (<= (car r) (cdr (car out))))
          (setf (cdr (car out)) (max (cdr (car out)) (cdr r)))
          (push (cons (car r) (cdr r)) out)))
    (nreverse out)))

(defun quic-stream-note-range (stream stream-offset data-len)
  "Merge [STREAM-OFFSET, +DATA-LEN) into STREAM's received ranges."
  (when (plusp data-len)
    (setf (quic-stream-recv-ranges stream)
          (quic-coalesce-ranges
           (cons (cons stream-offset (+ stream-offset data-len))
                 (quic-stream-recv-ranges stream))))))

(defun quic-stream-contiguous (stream)
  "Length of the contiguous received prefix starting at offset 0.
With no recorded ranges the buffer is taken to be one run only while the
receive path has not touched the stream (RECV-OFFSET still 0): that is the
shape a caller that fills QUIC-STREAM-RECV-BUFFER itself produces. Once
RECV-OFFSET has moved with no range recorded, no byte is known to be
contiguous - an empty FIN at offset N moves RECV-OFFSET without delivering
data - and the answer is 0, not whatever the buffer holds."
  (let ((ranges (quic-stream-recv-ranges stream)))
    (cond ((and ranges (<= (caar ranges) 0)) (cdar ranges))
          (ranges 0)
          ((plusp (quic-stream-recv-offset stream)) 0)
          (t (let ((buf (quic-stream-recv-buffer stream)))
               (if (array-has-fill-pointer-p buf)
                   (fill-pointer buf)
                   (length buf)))))))

(defun quic-stream-handle-fin (conn stream stream-id stream-offset data-len fin)
  "Record FIN; complete the stream once bytes are contiguous to it. Returns T
when the frame ended the connection: a second FIN with a different final size
contradicts the first, and RFC 9000 4.5 refuses it rather than moving the goal.
Retransmitted FINs with the same size pass through untouched."
  (when fin
    (let ((at (+ stream-offset data-len))
          (established (quic-stream-fin-offset stream)))
      (when (and established (/= at established))
        (quic-log :warn "STREAM sid=~A second FIN changes final size ~A to ~A"
                  stream-id established at)
        (quic-send-connection-close conn +quic-flow-control-error+ 0
                                    "second FIN changes final size")
        (return-from quic-stream-handle-fin t))
    (quic-log :debug "STREAM-FIN stream=~A offset=~A recv-off=~A state=~A callback=~A"
              stream-id stream-offset
              (quic-stream-recv-offset stream)
              (quic-stream-state stream)
              (not (null (quic-connection-stream-complete-callback conn))))
    (setf (quic-stream-fin-offset stream)
          (max (or (quic-stream-fin-offset stream) 0)
               (+ stream-offset data-len)))
    (quic-stream-check-complete conn stream stream-id))
  nil))

(defun quic-stream-complete-p (stream)
  "True when FIN arrived and bytes [0, fin-offset) are contiguous."
  (let ((fin (quic-stream-fin-offset stream)))
    (and fin (>= (quic-stream-contiguous stream) fin))))

(defun quic-stream-check-complete (conn stream stream-id)
  "Fire the stream-complete callback when FIN arrived and bytes
[0, fin-offset) are contiguously received. Only open and half-closed-local
streams can complete (others already fired or reset)."
  (let ((fin (quic-stream-fin-offset stream)))
    (when (and fin
               (>= (quic-stream-contiguous stream) fin)
               (member (quic-stream-state stream) '(:open :half-closed-local)))
      (if (eq (quic-stream-state stream) :half-closed-local)
          (setf (quic-stream-state stream) :closed)
          (setf (quic-stream-state stream) :half-closed-remote))
      (let ((callback (quic-connection-stream-complete-callback conn)))
        (when callback
          (funcall callback conn stream-id (quic-stream-recv-buffer stream)))))))

(defun quic-note-stream-progress (conn stream stream-id)
  "Forward new stream bytes to the negotiated application protocol's progress hook."
  (let ((hook (quic-stream-protocol-progress
               (quic-connection-negotiated-alpn conn))))
    (when hook
      (funcall hook conn stream stream-id))))

(defun quic-stream-recv-within-limits-p (conn stream stream-offset data-len)
  "True when DATA-LEN bytes at STREAM-OFFSET stay inside the receive limits
we advertised. RFC 9000 section 4.5 requires the receiver to enforce the
flow control limit on the highest offset received, and it has to be
checked BEFORE buffering: the offset is peer-controlled, so honouring it
unvalidated would let one STREAM frame ask us to allocate a 2^62-byte
reassembly buffer."
  (let ((end (+ stream-offset data-len)))
    (and (<= end (quic-stream-recv-window stream))
         (<= end (quic-connection-max-data-sent conn)))))

(defun %quic-stream-past-final-size-p (conn stream stream-id stream-offset
                                            stream-data)
  "T after queueing a close when STREAM-DATA at STREAM-OFFSET runs past the
final size the first FIN fixed (RFC 9000 4.5). This sits ahead of the
half-closed drop, or an overrun on a stream that already got its FIN would
vanish silently instead of closing."
  (let ((final (quic-stream-fin-offset stream)))
    (when (and final (> (+ stream-offset (length stream-data)) final))
      (quic-log :warn "STREAM sid=~A data past final size ~A" stream-id final)
      (quic-send-connection-close conn +quic-flow-control-error+ 0
                                  "stream data past final size")
      t)))

(defun quic-process-stream-frame (conn data pos frame-type)
  "Handle STREAM frame (0x08-0x0f). Returns (values new-pos :stream)."
  (multiple-value-bind (p stream-id stream-offset stream-data fin)
      (quic-parse-stream-frame data pos frame-type)
    (unless stream-id
      (return-from quic-process-stream-frame (values p nil)))
    (unless (quic-peer-stream-allowed-p conn stream-id)
      (quic-log :warn "STREAM sid=~A is past the ~A streams we advertised"
                stream-id (if (zerop (logand stream-id 1)) "bidi" "uni"))
      (quic-send-connection-close conn +quic-stream-limit-error+ 0
                                  "peer opened more streams than allowed")
      (return-from quic-process-stream-frame (values p nil)))
    (let ((stream (or (quic-get-stream conn stream-id)
                      (quic-create-stream conn stream-id))))
      (when (%quic-stream-past-final-size-p conn stream stream-id
                                            stream-offset stream-data)
        (return-from quic-process-stream-frame (values p nil)))
      (unless (quic-stream-recv-open-p stream)
        (return-from quic-process-stream-frame (values p nil)))
      (unless (quic-stream-recv-within-limits-p
               conn stream stream-offset (length stream-data))
        (quic-log :warn "STREAM sid=~A offset=~A len=~A exceeds flow control limits"
                  stream-id stream-offset (length stream-data))
        (quic-send-connection-close conn +quic-flow-control-error+ 0
                                    "stream data exceeds flow control limit")
        (return-from quic-process-stream-frame (values p nil)))
      (let ((old-end (quic-stream-recv-offset stream)))
        (quic-stream-append stream stream-offset stream-data)
        ;; Connection flow control counts each stream's highest offset, not
        ;; every frame: a retransmitted or overlapping frame adds nothing.
        (let ((delta (- (quic-stream-recv-offset stream) old-end)))
          (when (plusp delta)
            (incf (quic-connection-data-received conn) delta))))
      (quic-note-stream-progress conn stream stream-id)
      (quic-check-flow-control conn)
      (quic-check-stream-flow-control conn stream)
      (unless (quic-stream-handle-fin conn stream stream-id stream-offset
                                      (length stream-data) fin)
        (quic-stream-check-complete conn stream stream-id))
      (values p :stream))))

(defvar *quic-0rtt-mode* nil
  "When T, CRYPTO frames are skipped rather than buffered (0-RTT payloads).")

(defun quic-process-crypto-frame (conn data pos)
  "Handle CRYPTO frame (0x06). Returns (values new-pos :crypto).
CRYPTO data counts against the connection flow control limit (RFC 9000
4.5), and the offset is peer-controlled, so it is checked before the
reassembly buffer is grown to it."
  (multiple-value-bind (offset n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (len n2) (decode-varint data pos)
      (incf pos n2)
      (when (> (+ pos len) (length data))
        (return-from quic-process-crypto-frame (values pos nil)))
      (when (> (+ offset len) (quic-connection-max-data-sent conn))
        (quic-log :warn "CRYPTO offset=~A len=~A exceeds flow control limit"
                  offset len)
        (quic-send-connection-close conn +quic-flow-control-error+ 0
                                    "crypto data exceeds flow control limit")
        (return-from quic-process-crypto-frame (values pos nil)))
      (let ((chunk (copy-seq (subseq data pos (+ pos len)))))
        (incf pos len)
        (if *quic-0rtt-mode*
            (values pos nil)
            (progn
              (let ((hs (quic-connection-handshake-state conn)))
              (unless hs
                (setf hs (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
                (setf (quic-connection-handshake-state conn) hs))
              ;; Ensure buffer is large enough for offset+len
              (let ((needed (+ offset len)))
                (when (> needed (array-total-size hs))
                  (adjust-array hs needed))
                (dotimes (i len)
                  (setf (aref hs (+ offset i)) (aref chunk i)))
                (when (> needed (fill-pointer hs))
                  (setf (fill-pointer hs) needed))))
              (quic-maybe-store-ticket conn)
              (values pos :crypto)))))))

(defun quic-derive-resumption-psk (tls-state ticket-nonce)
  "Derive the resumption PSK for TICKET-NONCE from TLS-STATE.
Needs the master secret and the CH...client-Finished transcript."
  (let ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type tls-state))
        (master (cl-ssl.handshake::handshake-state-tls13-master-secret tls-state))
        (th (or (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin tls-state)
                (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin tls-state))))
    (when (and master th (> (length th) 0))
      (let ((rms (cl-ssl.crypto:tls13-resumption-master-secret master th hash-type)))
        (cl-ssl.crypto:tls13-resumption-psk rms ticket-nonce hash-type)))))

(defun quic-maybe-store-ticket (conn)
  "Store a NewSessionTicket found at the handshake buffer start (client,
post-handshake). Derives the resumption PSK for the Phase-1 check."
  (when (and (eq (quic-connection-role conn) :client)
             (member (quic-connection-state conn) '(:1rtt :confirmed)))
    (let ((hs (quic-connection-handshake-state conn)))
      (when (and hs (> (fill-pointer hs) 4) (= (aref hs 0) 4))
        (let ((msg-len (+ (ash (aref hs 1) 16)
                          (ash (aref hs 2) 8)
                          (aref hs 3))))
          (when (and (> msg-len 0) (<= (+ 4 msg-len) (fill-pointer hs)))
            (let* ((nst (cl-ssl.handshake::decode-new-session-ticket
                         (subseq hs 4 (+ 4 msg-len))))
                   (psk (quic-derive-resumption-psk
                         (quic-connection-tls13-state conn)
                         (getf nst :nonce))))
              (when psk
                (setf (quic-connection-resumption-ticket conn)
                      (list :ticket (getf nst :ticket)
                            :lifetime (getf nst :lifetime)
                            :age-add (getf nst :age-add)
                            :nonce (getf nst :nonce)
                            :psk psk
                            :received-at (get-universal-time)
                            ;; RFC 9000 7.4.1: a resuming client must
                            ;; honour the limits the server granted last
                            ;; time when it sends 0-RTT.
                            :remembered (quic-remembered-send-limits conn)))
                (quic-log :info "Stored session ticket (~A bytes), PSK derived"
                          (length (getf nst :ticket)))))))))))

(defun quic-process-connection-close (data pos)
  "Handle CONNECTION_CLOSE transport frame (0x1c). Returns (values new-pos result)."
  (multiple-value-bind (error-code n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (ftype n2) (decode-varint data pos)
      (declare (ignore ftype))
      (incf pos n2))
    (multiple-value-bind (reason-len n3) (decode-varint data pos)
      (incf pos n3)
      (incf pos reason-len))
    (values pos (list :connection-close error-code))))

(defun quic-process-connection-close-app (data pos)
  "Handle CONNECTION_CLOSE app frame (0x1d). Returns (values new-pos result)."
  (multiple-value-bind (error-code n1) (decode-varint data pos)
    (incf pos n1)
    (multiple-value-bind (reason-len n2) (decode-varint data pos)
      (incf pos n2)
      (incf pos reason-len))
    (values pos (list :connection-close-app error-code))))

(defun quic-process-one-frame (conn data pos &optional space)
  "Decode and dispatch the frame at POS. Returns (values new-pos result).
The handler sees the position after the type varint, which is not always
one byte: skipping only the type byte desynchronises the rest of the
payload. SPACE is the packet-number space the containing packet belongs
to, used for ACKs."
  (multiple-value-bind (frame-type n) (decode-varint data pos)
    (multiple-value-bind (new-pos frame-result)
        (quic-dispatch-frame conn data (+ pos n) frame-type space)
      (values new-pos frame-result))))

(defun quic-process-frames (conn data &optional space)
  "Process all frames in decrypted payload DATA. Returns (values frame-types
end-pos). A frame that cannot be parsed is a connection error of type
FRAME_ENCODING_ERROR (RFC 9000 section 19): we close that connection and
stop, rather than let the error escape into the event loop and take the
whole process down. END-POS is the position parsing stopped at, so callers
and tests can assert that a well-formed payload is consumed exactly."
  (let ((pos 0) (result nil))
    (loop while (< pos (length data))
          do (handler-case
                 (multiple-value-bind (new-pos frame-result)
                     (quic-process-one-frame conn data pos space)
                   (setf pos new-pos)
                   (when frame-result (push frame-result result)))
               (quic-frame-error (c)
                 (quic-log :warn "Frame error at ~A/~A, payload ~{~2,'0X~^ ~}: ~A - closing FRAME_ENCODING_ERROR"
                           pos (length data)
                           (quic-hex-head data 32) c)
                 (setf (quic-connection-state conn) :closing)
                 (quic-note-connection-error
                  conn "QUIC FRAME_ENCODING_ERROR: ~A" c)
                 (ignore-errors
                   (quic-send-connection-close conn +quic-frame-encoding-error+ 0
                                               "frame encoding error"))
                 (return-from quic-process-frames (values (nreverse result) pos)))))
    (values (nreverse result) pos)))

(defun quic-process-multi-varint-frame (data pos n-fields)
  "Skip N-FIELDS varints in DATA at POS. Returns new POS."
  (dotimes (i n-fields pos)
    (multiple-value-bind (val n) (decode-varint data pos)
      (declare (ignore val))
      (incf pos n))))

(defun quic-validate-ecn (conn ect0 ect1 ce)
  "Validate ECN counters per RFC 9000 sec 19.3.2.
   CE count must not exceed total ECT marks sent. ECT(0)+ECT(1) counts
   must not exceed total packets sent."
  (let ((total-ect (+ (quic-connection-ecn-ect0-count conn)
                      (quic-connection-ecn-ect1-count conn))))
    ;; CE count must not increase beyond what we marked
    (when (> ce (quic-connection-ecn-ce-count conn))
      (quic-log :warn "ECN CE count increased to ~A (was ~A) — possible congestion"
                ce (quic-connection-ecn-ce-count conn))
      (setf (quic-connection-ecn-ce-count conn) ce))
    ;; ECT(0)+ECT(1) reported must not exceed what we sent
    (when (> (+ ect0 ect1) total-ect)
      (quic-log :warn "ECN ECT counts (~A+~A=~A) exceed sent (~A) — validation failed"
                ect0 ect1 (+ ect0 ect1) total-ect)
      (setf (quic-connection-ecn-validation-state conn) :failed))
    ;; CE must not exceed ECT(0)+ECT(1) reported
    (when (> ce (+ ect0 ect1))
      (quic-log :warn "ECN CE count (~A) exceeds ECT counts (~A) — validation failed"
                ce (+ ect0 ect1))
      (setf (quic-connection-ecn-validation-state conn) :failed))
    ;; If we get here without failure, mark validated
    (when (eq (quic-connection-ecn-validation-state conn) :pending)
      (setf (quic-connection-ecn-validation-state conn) :validated))))

(defun quic-process-ack-ecn (conn data pos)
  "Read ACK_ECN's three extra varints and validate. Returns new pos."
  (multiple-value-bind (ect0 n1) (decode-varint data pos)
    (multiple-value-bind (ect1 n2) (decode-varint data (+ pos n1))
      (multiple-value-bind (ce n3) (decode-varint data (+ pos n1 n2))
        (setf (quic-connection-ecn-ect0-received conn) ect0
              (quic-connection-ecn-ect1-received conn) ect1
              (quic-connection-ecn-ce-received conn) ce)
        (quic-validate-ecn conn ect0 ect1 ce)
        (+ pos n1 n2 n3)))))

(defun quic-control-ack (conn data pos &optional space)
  "Handle ACK (0x02). Returns (values new-pos :ack)."
  (values (quic-process-ack-frame conn data pos space) :ack))

(defun quic-control-ack-ecn (conn data pos &optional space)
  "Handle ACK_ECN (0x03). Returns (values new-pos :ack)."
  (values (quic-process-ack-ecn conn data
                                 (quic-process-ack-frame conn data pos space))
          :ack))

(defun quic-process-max-data (conn data pos)
  "Handle MAX_DATA (0x10). Returns (values new-pos :max-data). A value below
what was seen is ignored, never applied: RFC 9000 4.1 forbids the peer from
reducing the limit, so a decrease carries no meaning and applying it would
shrink a send window mid-connection."
  (multiple-value-bind (max-data n1) (decode-varint data pos)
    (setf (quic-connection-max-data-received conn)
          (max (quic-connection-max-data-received conn) max-data))
    (values (+ pos n1) :max-data)))

(defun quic-process-control-frame (conn data pos frame-type &optional space)
  "Process a non-STREAM/non-CRYPTO control frame. Returns (values new-pos result)."
  (cond
    ((= frame-type #x02) (quic-control-ack conn data pos space))
    ((= frame-type #x03) (quic-control-ack-ecn conn data pos space))
    ((= frame-type #x01) (values pos :ping))
    ((= frame-type #x1c) (quic-process-connection-close data pos))
    ((= frame-type #x1d) (quic-process-connection-close-app data pos))
    ((= frame-type #x10) (quic-process-max-data conn data pos))
    ((= frame-type #x11) (quic-process-max-stream-data conn data pos))
    ((= frame-type #x05) (quic-process-stop-sending conn data pos))
    ((= frame-type #x04) (quic-process-reset-stream conn data pos))
    ((= frame-type #x12) (quic-process-max-streams conn data pos :bidi))
    ((= frame-type #x13) (quic-process-max-streams conn data pos :uni))
    ((= frame-type #x1a) (quic-process-path-challenge conn data pos))
    ((= frame-type #x1b) (quic-process-path-response conn data pos))
    ((= frame-type #x18) (quic-process-new-connection-id conn data pos))
    ((= frame-type #x19) (quic-process-retire-connection-id conn data pos))
    ((= frame-type #x1e) (values pos :handshake-done))
    ((= frame-type #x07) (quic-process-new-token conn data pos))
    ((= frame-type #x14) (quic-process-data-blocked conn data pos))
    ((= frame-type #x15) (quic-process-stream-data-blocked conn data pos))
    ((or (= frame-type #x16) (= frame-type #x17))
     (quic-process-streams-blocked conn data pos frame-type))
    ((= frame-type +quic-frame-datagram+) (quic-process-datagram conn data pos))
    ;; PADDING is a single zero byte with no payload (RFC 9000 19.1): skipped,
    ;; never an error, never retransmitted, never ack-eliciting.
    ((= frame-type #x00) (values pos nil))
    ;; Anything else is a frame type this endpoint does not implement. RFC 9000
    ;; 19 says that is a connection error, not something to skip: the length is
    ;; unknown, so skipping would desynchronise the rest of the payload.
    (t (error 'quic-frame-error
              :reason (format nil "unknown frame type #x~X" frame-type)))))

(defun quic-dispatch-frame (conn data pos frame-type &optional space)
  "Dispatch a single frame to its handler. Returns (values new-pos result-or-nil)."
  (cond
    ((and (>= frame-type #x08) (<= frame-type #x0f))
     (quic-process-stream-frame conn data pos frame-type))
    ((= frame-type #x06)
     (quic-process-crypto-frame conn data pos))
    (t (quic-process-control-frame conn data pos frame-type space))))

(defun quic-recv-stream-data (conn data &optional (space :1rtt))
  "Process incoming frames in packet-number SPACE. Returns list of frame types."
  (quic-process-frames conn data space))

(defvar *quic-max-crypto-stream-length* 1048576
  "Ceiling on the bytes a peer may put on one CRYPTO stream, at any encryption
level. Matches the initial_max_data we advertise (RFC 9000 7.2): a ClientHello
carrying a full certificate chain fits well inside it, and a server's whole
flight is a few kilobytes. The offset in a CRYPTO frame is peer-chosen and can
claim 2^62-1, so it is checked before it reaches ADJUST-ARRAY - one 40-byte
Initial packet would otherwise ask for a terabyte.")

(defun %quic-crypto-stream-check (offset len)
  "Signal when a CRYPTO chunk at OFFSET of LEN bytes would push the stream past
*quic-max-crypto-stream-length*. RFC 9000 4.5: CRYPTO data is flow controlled,
and the offset is attacker-chosen rather than a position we advanced to."
  (when (> (+ offset len) *quic-max-crypto-stream-length*)
    (error 'quic-frame-error
           :reason (format nil "CRYPTO stream offset ~D + ~D past the ~D byte limit"
                           offset len *quic-max-crypto-stream-length*))))

(defun quic-merge-crypto-ranges (ranges)
  "RANGES sorted and coalesced: overlapping and adjacent entries become one.
Keeps the received-range lists from growing a cons per retransmission."
  (let ((merged '()))
    (dolist (r (sort (copy-list ranges) #'< :key #'car))
      (if (and merged (<= (car r) (cdr (first merged))))
          (setf (cdr (first merged)) (max (cdr (first merged)) (cdr r)))
          (push (cons (car r) (cdr r)) merged)))
    (nreverse merged)))

(defun quic-crypto-accumulate-frame (hs new-bytes offset chunk)
  "Place one CRYPTO chunk at its offset in the reassembly buffer, growing the
buffer if the chunk extends past the end, and append it to NEW-BYTES so the
caller can see what became readable."
  (let ((needed (progn (%quic-crypto-stream-check offset (length chunk))
                        (+ offset (length chunk)))))
    (when (> needed (fill-pointer hs))
      (adjust-array hs needed)
      (setf (fill-pointer hs) needed))
    (replace hs chunk :start1 offset)
    (let ((old-end (fill-pointer new-bytes)))
      (adjust-array new-bytes (+ old-end (length chunk)))
      (setf (fill-pointer new-bytes) (+ old-end (length chunk)))
      (replace new-bytes chunk :start1 old-end))))

(defun quic-crypto-uncovered-subranges (ranges start end)
  "Subranges of [START, END) not covered by RANGES, in ascending order."
  (let ((pos start)
        (result nil))
    (dolist (r (quic-merge-crypto-ranges ranges))
      (let ((rs (max (car r) start))
            (re (min (cdr r) end)))
        (when (< rs re)
          (when (< pos rs)
            (push (cons pos rs) result))
          (setf pos (max pos re)))))
    (when (< pos end)
      (push (cons pos end) result))
    (nreverse result)))

(defun quic-accumulate-crypto (conn hs data &optional level)
  "Accumulate CRYPTO chunks from DATA into HS reassembly buffer (by offset).
Skips ACK/PADDING/CLOSE frames. Returns only bytes in chunks that were not
already received at that LEVEL; a fully duplicated CRYPTO frame yields NIL
so a retransmitted ServerHello is not re-processed (and its transcript
re-appended) on the peer.
LEVEL (:initial or :handshake) records the received ranges for the
completeness gate; without it no ranges are tracked."
  (let ((pos 0)
        (new-bytes (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0)))
    (loop while (< pos (length data))
          do (multiple-value-bind (frame-type n) (decode-varint data pos)
               (incf pos n)
               (cond
                 ((= frame-type #x06)          ; CRYPTO
                  (multiple-value-bind (offset n1) (decode-varint data pos)
                    (incf pos n1)
                    (multiple-value-bind (len n2) (decode-varint data pos)
                      (incf pos n2)
                      (when (<= (+ pos len) (length data))
                        (let* ((chunk (subseq data pos (+ pos len)))
                               (pieces (if level
                                           (quic-crypto-uncovered-subranges
                                            (ecase level
                                              (:initial
                                               (quic-connection-initial-crypto-ranges conn))
                                              (:handshake
                                               (quic-connection-handshake-crypto-ranges conn)))
                                            offset (+ offset len))
                                           (if (plusp len)
                                               (list (cons offset (+ offset len)))
                                               nil))))
                          (when pieces
                            (dolist (piece pieces)
                              (let* ((s (car piece))
                                     (e (cdr piece)))
                                (quic-crypto-accumulate-frame
                                 hs new-bytes s
                                 (subseq chunk (- s offset) (- e offset)))))
                            (when level
                              (quic-note-crypto-range conn level offset len))))
                        (incf pos len)))))
                 ((or (= frame-type #x02) (= frame-type #x03))
                  ;; ACK: process for loss tracking in this encryption level's
                  ;; packet-number space, then continue.
                  (setf pos (quic-process-ack-frame conn data pos level)))
                 ((= frame-type #x00)
                  ;; PADDING: skip the zero run.
                  (loop while (and (< pos (length data))
                                   (= (aref data pos) 0))
                        do (incf pos)))
                 ((= frame-type #x01)
                  ;; PING: a single byte with no payload. Falling through to
                  ;; the unknown-frame stop here dropped every CRYPTO frame
                  ;; after a PING in the same payload - which is where
                  ;; chromium keeps the rest of its ClientHello.
                  nil)
                 ((or (= frame-type #x1c) (= frame-type #x1d))
                  ;; CONNECTION_CLOSE: parse past it; callers decide.
                  (setf pos (if (= frame-type #x1c)
                                (nth-value 0 (quic-process-connection-close data pos))
                                (nth-value 0 (quic-process-connection-close-app data pos)))))
                 (t (return)))))
    (when (> (fill-pointer new-bytes) 0) new-bytes)))

(defun quic-fresh-crypto-buffer ()
  "Empty adjustable octet vector for CRYPTO reassembly."
  (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))

(defun quic-skip-ack-frame-data (data pos)
  "POS just past an ACK frame's type varint. Returns the position past the
frame: largest, delay, range count, first range, then gap/length pairs."
  (multiple-value-bind (largest n1) (decode-varint data pos)
    (declare (ignore largest))
    (incf pos n1)
    (multiple-value-bind (delay n2) (decode-varint data pos)
      (declare (ignore delay))
      (incf pos n2)
      (multiple-value-bind (count n3) (decode-varint data pos)
        (incf pos n3)
        (multiple-value-bind (first n4) (decode-varint data pos)
          (declare (ignore first))
          (incf pos n4)
          (dotimes (i count pos)
            (multiple-value-bind (gap n5) (decode-varint data pos)
              (declare (ignore gap))
              (incf pos n5)
              (multiple-value-bind (len n6) (decode-varint data pos)
                (declare (ignore len))
                (incf pos n6)))))))))

(defun quic-skip-padding-data (data pos)
  "POS past the PADDING frames starting there. Returns the new position."
  (loop while (and (< pos (length data)) (= (aref data pos) 0))
        do (incf pos)
        finally (return pos)))

(defun quic-skip-close-frame-data (data pos frame-type)
  "POS just past a CONNECTION_CLOSE type varint. Returns the position past
the frame: error code, offending frame type unless application-closed, then
the reason bytes."
  (multiple-value-bind (code n1) (decode-varint data pos)
    (declare (ignore code))
    (incf pos n1)
    (unless (= frame-type #x1d)
      (multiple-value-bind (ftype n2) (decode-varint data pos)
        (declare (ignore ftype))
        (incf pos n2)))
    (multiple-value-bind (rlen n3) (decode-varint data pos)
      (incf pos (+ n3 rlen))))
  pos)

(defun quic-payload-ack-eliciting-p (data)
  "T when decrypted payload DATA holds an ack-eliciting frame: anything but
ACK, PADDING and CONNECTION_CLOSE (RFC 9000 13.2). An unknown frame counts
as eliciting - the alternative is starving a peer whose packet we partly
understand. A truncated walk signals, like every other wire parse; an
authentic packet is never truncated."
  (let ((pos 0))
    (loop while (< pos (length data))
          do (multiple-value-bind (frame-type n) (decode-varint data pos)
               (incf pos n)
               (cond ((or (= frame-type #x06) (= frame-type #x01))
                      (return-from quic-payload-ack-eliciting-p t))
                     ((or (= frame-type #x02) (= frame-type #x03))
                      (setf pos (quic-skip-ack-frame-data data pos)))
                     ((= frame-type #x00)
                      (setf pos (quic-skip-padding-data data pos)))
                     ((or (= frame-type #x1c) (= frame-type #x1d))
                      (setf pos (quic-skip-close-frame-data data pos frame-type)))
                     (t (return-from quic-payload-ack-eliciting-p t)))))
    nil))

(defun quic-note-crypto-range (conn level offset length)
  "Record that CRYPTO bytes OFFSET..OFFSET+LENGTH arrived at LEVEL (:initial
or :handshake). Ranges, not the buffer length, are what say a message is
whole: the buffer zero-fills gaps, so its length alone vouches for nothing."
  (let ((range (cons offset (+ offset length))))
    (if (eq level :initial)
        (progn (push range (quic-connection-initial-crypto-ranges conn))
               (when (> (length (quic-connection-initial-crypto-ranges conn)) 64)
                 (setf (quic-connection-initial-crypto-ranges conn)
                       (quic-merge-crypto-ranges
                        (quic-connection-initial-crypto-ranges conn)))))
        (progn (push range (quic-connection-handshake-crypto-ranges conn))
               (when (> (length (quic-connection-handshake-crypto-ranges conn)) 64)
                 (setf (quic-connection-handshake-crypto-ranges conn)
                       (quic-merge-crypto-ranges
                        (quic-connection-handshake-crypto-ranges conn))))))))

(defun quic-crypto-bytes-covered-p (conn level start end)
  "True when every byte in [START, END) has arrived at CRYPTO LEVEL.
The reassembly vector zero-fills holes, so its fill pointer alone cannot
say a message header or body is present; the recorded ranges can."
  (let ((ranges (ecase level
                  (:initial (quic-connection-initial-crypto-ranges conn))
                  (:handshake (quic-connection-handshake-crypto-ranges conn)))))
    (null (quic-crypto-uncovered-subranges ranges start end))))

(defun quic-contiguous-prefix (ranges)
  "Length of the contiguously-received prefix from offset 0 in RANGES, a list
of (start . end). Unsorted, overlapping and duplicate entries are fine."
  (let ((cur 0))
    (dolist (r (sort (copy-list ranges) #'< :key #'car) cur)
      (when (<= (car r) cur)
        (setf cur (max cur (cdr r)))))))

(defun quic-buffered-handshake-message (hs ranges)
  "The complete handshake message in reassembly buffer HS, or NIL while it is
still arriving. Contiguity from zero is required, not just length: bytes 1-3
carry the message length, and in a buffer with holes those positions may be
filler rather than the length (chromium's ClientHello arrives sparse and out
of order). A suffix must never parse as a whole message."
  (let ((prefix (quic-contiguous-prefix ranges)))
    (when (>= prefix 4)
      (let ((msg-len (+ (ash (aref hs 1) 16)
                        (ash (aref hs 2) 8)
                        (aref hs 3))))
        (when (>= prefix (+ 4 msg-len))
          (subseq hs 0 (+ 4 msg-len)))))))

(defun quic-recv-crypto-data (conn data)
  "Process CRYPTO frames in DATA (Initial level). Accumulates into
handshake-state, returns only NEW bytes or NIL."
  (let ((hs (quic-connection-handshake-state conn)))
    (unless hs
      (setf hs (quic-fresh-crypto-buffer))
      (setf (quic-connection-handshake-state conn) hs))
    (quic-accumulate-crypto conn hs data :initial)))

(defun quic-recv-handshake-crypto (conn data)
  "Process CRYPTO frames in DATA (Handshake level, separate offsets).
Accumulates into its own buffer, returns only NEW bytes or NIL."
  (let ((hs (quic-connection-handshake-crypto-buffer conn)))
    (unless hs
      (setf hs (quic-fresh-crypto-buffer))
      (setf (quic-connection-handshake-crypto-buffer conn) hs))
    (quic-accumulate-crypto conn hs data :handshake)))

(defun quic-update-packet-number (conn)
  (incf (quic-connection-packet-number conn))
  (quic-connection-packet-number conn))

(defun quic-next-initial-pn (conn)
  "Next Initial-space packet number."
  (incf (quic-connection-packet-number-initial conn)))

(defun quic-next-handshake-pn (conn)
  "Next Handshake-space packet number."
  (incf (quic-connection-packet-number-handshake conn)))

(defun quic-read-pn (trial pn-offset try-pn-len)
  "Read big-endian packet number of TRY-PN-LEN bytes at PN-OFFSET."
  (require-bytes trial pn-offset try-pn-len "packet number")
  (let ((real-pn 0))
    (dotimes (i try-pn-len)
      (setf real-pn (logior (ash real-pn 8) (aref trial (+ pn-offset i)))))
    real-pn))

(defun quic-pn-len-for (pn)
  "Minimal packet-number encoding length in bytes for PN."
  (cond ((< pn 256) 1)
        ((< pn 65536) 2)
        ((< pn 16777216) 3)
        (t 4)))

(defun quic-expand-pn (truncated pn-len expected)
  "Reconstruct a full packet number from TRUNCATED (PN-LEN bytes) given
EXPECTED (largest received plus one). RFC 9000 Appendix A."
  (let* ((pn-win (ash 1 (* 8 pn-len)))
         (pn-hwin (ash pn-win -1))
         (pn-mask (1- pn-win))
         (candidate (logior (logand expected (lognot pn-mask)) truncated)))
    (cond ((and (<= candidate (- expected pn-hwin))
                (< candidate (- (ash 1 62) pn-win)))
           (+ candidate pn-win))
          ((and (> candidate (+ expected pn-hwin))
                (>= candidate pn-win))
           (- candidate pn-win))
          (t candidate))))

(defun quic-try-short-pn (app-key app-iv payload aad expanded truncated)
  "AEAD-decrypt with EXPANDED pn, else raw TRUNCATED (old retransmits).
Returns (values plain pn) or NIL."
  (let ((plain (quic-aead-decrypt app-key app-iv expanded payload aad)))
    (if plain
        (values plain expanded)
        (unless (= expanded truncated)
          (let ((plain2 (quic-aead-decrypt app-key app-iv truncated payload aad)))
            (when plain2
              (values plain2 truncated)))))))

(defun quic-try-short-decrypt (conn bytes app-key app-iv app-hp dlen pn-offset try-pn-len)
  "One PN-length trial: unmask, validate, AEAD-decrypt.
Reconstructs the full packet number per RFC 9000 Appendix A, falling back
to the raw truncated number (retransmits of old packets).
Returns (values plain-text pn key-phase) or NIL."
  (let ((trial (copy-seq bytes)))
    (quic-unmask-header trial app-hp pn-offset try-pn-len #x1F)
    (let ((first-byte (aref trial 0)))
      (quic-log :debug "recv-short: try pn=~A fb=~2,'0X (c0=~A,pn=~A)"
                try-pn-len first-byte
                (= (logand first-byte #xC0) #x40)
                (= (logand first-byte #x03) (1- try-pn-len)))
      (unless (and (= (logand first-byte #xC0) #x40)
                   (= (logand first-byte #x03) (1- try-pn-len)))
        (return-from quic-try-short-decrypt nil))
      (let* ((truncated (quic-read-pn trial pn-offset try-pn-len))
             (aad (subseq trial 0 (+ 1 dlen try-pn-len)))
             (payload (subseq trial (+ pn-offset try-pn-len) (length trial)))
             (expected (1+ (quic-connection-largest-1rtt-pn conn))))
        (multiple-value-bind (plain real-pn)
            (quic-try-short-pn app-key app-iv payload aad
                               (quic-expand-pn truncated try-pn-len expected)
                               truncated)
          (when plain
            (quic-log :info "1RTT-TRY pnlen=~A bits=~A pn=~A res=~A"
                      try-pn-len (logand first-byte 3) real-pn (length plain))
            (values plain real-pn (= (logand first-byte #x04) #x04))))))))

(defun quic-recv-short-header (conn bytes)
  "Decrypt a 1-RTT short-header packet. Returns (values plain-text pn key-phase) or NIL."
  (declare (optimize (safety 3)))
  (let ((app-key (quic-connection-recv-app-key conn))
        (app-iv (quic-connection-recv-app-iv conn))
        (app-hp (quic-connection-recv-app-hp conn)))
    (unless (and app-key app-iv app-hp)
      (return-from quic-recv-short-header nil))
    ;; Inbound 1-RTT packets carry OUR SCID as DCID (RFC 9000 section 7.2).
    ;; Short headers have NO Length field (RFC 9000 section 17.3.1): the PN
    ;; follows the DCID directly and the packet runs to end of datagram.
    (let* ((dlen (length (quic-cid->bytes (quic-connection-scid conn))))
           (pn-offset (1+ dlen)))
      (when (> pn-offset (length bytes))
        (return-from quic-recv-short-header nil))
      (block decrypt
        (multiple-value-bind (plain real-pn kp)
            (quic-try-short-keyset conn bytes app-key app-iv app-hp
                                   dlen pn-offset)
          (when plain
            (quic-note-1rtt-pn conn real-pn)
            (return-from decrypt (values plain real-pn kp))))
        (multiple-value-bind (plain real-pn kp)
            (quic-try-short-next-keys conn bytes dlen pn-offset)
          (when plain
            (quic-note-1rtt-pn conn real-pn)
            (return-from decrypt (values plain real-pn kp))))
        nil))))

(defun quic-note-1rtt-pn (conn real-pn)
  "Record a received 1-RTT packet number for Appendix A reconstruction."
  (setf (quic-connection-largest-1rtt-pn conn)
        (max (quic-connection-largest-1rtt-pn conn) real-pn)))

(defun quic-try-short-keyset (conn bytes app-key app-iv app-hp dlen pn-offset)
  "Trial all PN lengths with one key set. Returns (values plain pn kp)."
  (block keyset
    (loop for try-pn-len from 1 to 4
          do (multiple-value-bind (plain real-pn kp)
                 (quic-try-short-decrypt conn bytes app-key app-iv app-hp
                                         dlen pn-offset try-pn-len)
               (when plain
                 (return-from keyset (values plain real-pn kp)))))
    nil))

(defun quic-try-short-next-keys (conn bytes dlen pn-offset)
  "Trial-decrypt with derived next keys (peer key update, RFC 9001 6).
Adopts them on success. Returns (values plain pn kp) or NIL."
  (let ((secret (quic-connection-recv-app-secret conn)))
    (when secret
      (multiple-value-bind (next-key next-iv next-hp next-secret)
          (quic-derive-next-traffic-keys secret)
        (multiple-value-bind (plain real-pn kp)
            (quic-try-short-keyset conn bytes next-key next-iv next-hp
                                   dlen pn-offset)
          (when plain
            (setf (quic-connection-recv-app-key conn) next-key
                  (quic-connection-recv-app-iv conn) next-iv
                  (quic-connection-recv-app-hp conn) next-hp
                  (quic-connection-recv-app-secret conn) next-secret
                  (quic-connection-recv-key-phase conn) kp)
            ;; RFC 9001 section 6.2: update our send keys to the peer's key
            ;; phase before sending the ACK for this packet.  When WE initiated
            ;; the update, our send phase already equals KP and nothing is due.
            (unless (eq (not (null (quic-connection-send-key-phase conn))) kp)
              (quic-send-key-update conn))
            (quic-log :info "KEY-UPDATE adopted from peer, key_phase=~A" kp)
            (values plain real-pn kp)))))))

(defun quic-idle-timeout-p (conn)
  "Return T if the connection has exceeded its idle timeout."
  (let ((last (quic-connection-last-received-time conn))
        (timeout (quic-connection-idle-timeout conn)))
    (and (> last 0)
         (> (- (get-universal-time) last) (floor timeout 1000)))))

(defun quic-maybe-send-keepalive (conn)
  "Send a PING if we've been idle long enough to risk timeout."
  (let* ((last (quic-connection-last-received-time conn))
         (timeout (quic-connection-idle-timeout conn))
         (ping-at (floor timeout 2000))) ; send ping at 1/20 of timeout
    (when (and (> last 0) (>= (- (get-universal-time) last) ping-at))
      (quic-send-ping conn))))

(defun quic-1rtt-dcid (conn)
  "Outbound 1-RTT DCID: server sends to the client SCID, else conn DCID."
  (if (and (eq (quic-connection-role conn) :server)
           (quic-connection-client-scid conn))
      (quic-cid->bytes (quic-connection-client-scid conn))
      (quic-cid->bytes (quic-connection-dcid conn))))

(defun quic-pad-1rtt-payload (payload pn-len)
  "Pad PAYLOAD so PN plus payload plus 16-byte tag reach 20 bytes,
ensuring enough ciphertext for the header-protection sample."
  (if (< (+ pn-len (length payload) 16) 20)
      (let* ((pad-len (- 20 pn-len 16))
             (padded (make-array (+ (length payload) pad-len)
                                 :element-type '(unsigned-byte 8)
                                 :initial-element 0)))
        (replace padded payload)
        padded)
      payload))

(defun quic-note-amplification-received (conn n)
  "Count N bytes received from the peer, for the anti-amplification limit."
  (incf (quic-connection-amplification-received conn) n))

(defun quic-note-amplification-sent (conn n)
  "Count N bytes sent to the peer, for the anti-amplification limit."
  (incf (quic-connection-amplification-sent conn) n))

(defun quic-amplification-budget (conn)
  "Bytes this endpoint may send to an unvalidated peer address: three times
what it has received, and no limit at all once the address is validated."
  (if (quic-connection-address-validated conn)
      most-positive-fixnum
      (* 3 (quic-connection-amplification-received conn))))

(defun quic-may-send-amplification (conn n)
  "True when sending N more bytes to the peer stays inside the
anti-amplification limit of RFC 9000 section 8.1."
  (declare (type (integer 0 *) n))
  (<= (+ (quic-connection-amplification-sent conn) n)
      (quic-amplification-budget conn)))

(defun quic-mark-address-validated (conn &optional (why "address validated"))
  "Record that the peer's address is validated, which lifts the
anti-amplification limit. A client address is validated when a server receives
a Handshake packet from it, or an Initial carrying a token it issued; a server
address is validated when a client's handshake completes."
  (unless (quic-connection-address-validated conn)
    (setf (quic-connection-address-validated conn) t)
    (quic-log :debug "Anti-amplification limit lifted: ~A" why)))

(defun quic-emit-1rtt-packet (conn pkt pn payload &optional frames dest-addr
                                                 (ack-eliciting t))
  "Send PKT datagram to the peer; record for loss recovery.
FRAMES is the list of raw frame vectors sent; it defaults to the
whole PAYLOAD as one frame (right for single-frame direct sends).
DEST-ADDR overrides peer-addr (path validation on a new path).
ACK-ELICITING says whether the packet has to be acknowledged and so counts
against the congestion window; an ACK-only packet does not (RFC 9002 2)."
  (let ((addr (or dest-addr (quic-connection-peer-addr conn))))
    ;; A path being validated is a path we have not heard from, so it gets the
    ;; same limit as any other unvalidated address: PATH_CHALLENGE to it is
    ;; tiny, but a data packet would be amplification.
    (when (and addr (quic-may-send-amplification conn (length pkt)))
      (quic-send-packet (quic-connection-udp-socket conn) pkt addr)
      (quic-note-amplification-sent conn (length pkt))
      (quic-log :debug "send-1rtt: ~A sent ~A bytes to ~A"
                (quic-connection-role conn) (length pkt) addr)
      (quic-record-sent-packet conn pn (length pkt)
                               (or frames (list payload))
                               ack-eliciting)
      pn)))

(defun %quic-send-1rtt-packet-unlocked (conn payload &optional frames dest-addr
                                                             force)
  "Core send without lock acquisition. Caller MUST hold send-lock.
FRAMES is the list of raw frame vectors making up PAYLOAD, used for
loss records; NIL records PAYLOAD as a single frame.
DEST-ADDR overrides peer-addr (path validation on a new path).
FORCE bypasses the congestion-window check for a PTO probe (RFC 9002 6.2.4).

A packet that is not ack-eliciting does not count against the congestion
window and is not refused when it is full (RFC 9002 section 7): ACK-only
packets are exactly that, and charging them stranded the send queue once the
window was spent, because no one ever acknowledges an ACK."
  (declare (optimize (safety 3)))
  (let* ((frame-list (or frames (list payload)))
         (ack-eliciting (quic-frames-ack-eliciting-p frame-list)))
    (unless (or force
                (not ack-eliciting)
                (quic-may-send-packet conn (length payload)))
      (quic-log :debug "send-1rtt: congestion blocked, ~A bytes" (length payload))
      (return-from %quic-send-1rtt-packet-unlocked nil))
    (let ((app-key (quic-connection-app-key conn))
          (app-iv (quic-connection-app-iv conn))
          (app-hp (quic-connection-app-hp conn)))
      (when (and app-key app-iv app-hp)
        ;; Short header: byte0 plus DCID plus PN (NO Length field).
        (let* ((pn (quic-update-packet-number conn))
               (dcid (quic-1rtt-dcid conn))
               (pn-len (quic-pn-len-for pn))
               (key-phase (quic-connection-send-key-phase conn))
               (padded (quic-pad-1rtt-payload payload pn-len))
               (aad (quic-build-1rtt-aad dcid pn pn-len padded key-phase))
               (ct (quic-aead-encrypt app-key app-iv pn padded aad))
               (pkt (quic-cat aad ct)))
          (quic-apply-header-protection pkt pn-len app-hp (length dcid))
          (quic-emit-1rtt-packet conn pkt pn payload frames dest-addr
                                 ack-eliciting))))))


(defun quic-send-1rtt-packet (conn payload &optional frames)
  "Encrypt PAYLOAD as a 1-RTT short-header packet and send to peer.
Serialized with send-lock to prevent PN/bytes-in-flight races.
FRAMES optionally lists the raw frame vectors for loss records."
  (declare (optimize (safety 3)))
  (bt:with-lock-held ((quic-connection-send-lock conn))
    (%quic-send-1rtt-packet-unlocked conn payload frames)))

(defun quic-queue-frame (conn frame)
  "Push FRAME to send-queue under the send-lock. Thread-safe."
  (bt:with-lock-held ((quic-connection-send-lock conn))
    (push frame (quic-connection-send-queue conn))))

(defun quic-take-send-queue (conn)
  "Atomically take all frames from send-queue. Returns payload bytes or NIL.
Thread-safe: acquires send-lock to prevent concurrent push/take races."
  (bt:with-lock-held ((quic-connection-send-lock conn))
    (let ((frames (quic-connection-send-queue conn)))
      (when frames
        (setf (quic-connection-send-queue conn) nil)
        (reduce (lambda (a b) (quic-cat a b))
                frames)))))



(defun quic-set-stream-priority (conn stream-id urgency)
  "Record how urgent STREAM-ID is, 0 for most urgent (RFC 9214 section 5.3).
The send path reads this when it picks the frames for a packet, so a stream
nobody has prioritised keeps the default and the queue stays in the order it
was written."
  (when (and conn stream-id (<= 0 urgency) (<= urgency 7))
    (setf (gethash stream-id (quic-connection-stream-priorities conn)) urgency)
    t))

(defun quic-frame-stream-id (frame)
  "The stream FRAME belongs to, or NIL when it is not a STREAM frame.
The frame is already encoded, so the stream id is the varint right after the
type byte: the low bit is OFF for STREAM and the type is one of 0x08-0x0f."
  (when (and (plusp (length frame))
             (<= 8 (aref frame 0) 15)
             (>= (length frame) 2))
    (multiple-value-bind (stream-id used) (decode-varint frame 1)
      (declare (ignore used))
      stream-id)))

(defun quic-stream-output-pending-p (conn stream-id)
  "True while STREAM-ID still has bytes waiting in the send queue.

The stream send path reports success once a frame is queued, but a frame
blocked by the congestion window is not on the wire yet.  A body pump uses
this as back-pressure: the piece it just wrote is not out until its frames
have left the queue, so at most one piece is in memory per stream."
  (loop for frame in (quic-connection-send-queue conn)
        thereis (eql (quic-frame-stream-id frame) stream-id)))

(defun quic-stream-urgency (conn stream-id)
  "How urgently STREAM-ID wants to be sent, 0 first. A stream nobody has given a
priority to gets the default RFC 9214 section 5.3 names, which is also what a
peer that sent no PRIORITY_UPDATE meant."
  (or (gethash stream-id (quic-connection-stream-priorities conn))
      +quic-default-urgency+))

(defun quic-next-frame (conn queue taken)
  "The next frame for a packet out of QUEUE, honouring stream priority.
Control frames come first, since a MAX_DATA or a PATH_CHALLENGE is worth more
than the body of a response already half sent. Among STREAM frames the most
urgent stream goes first, and within one stream the queue order, because a
stream's own frames have to stay in the order they were written.
TAKEN is the set of frames already chosen, by identity."
  (let ((best nil) (best-urgency nil) (best-index nil) (seen 0))
    (dolist (frame queue)
      (unless (gethash frame taken)
        (let* ((stream-id (quic-frame-stream-id frame))
               (urgency (if stream-id (quic-stream-urgency conn stream-id) -1)))
          (when (or (null best-urgency) (< urgency best-urgency))
            (setf best frame best-urgency urgency best-index seen))))
      (incf seen))
    (values best best-index)))

(defun quic-frames-in-send-order (queue)
  "QUEUE, newest first, as the order a no-priority send takes it: control
frames first, then STREAM frames, each oldest first.
With every stream at the default urgency that is exactly what QUIC-NEXT-FRAME
yields round after round, so the whole order can be built in one pass instead
of rescanning the queue for every frame a packet takes."
  (let ((control nil) (stream nil))
    (dolist (frame queue)
      (if (quic-frame-stream-id frame)
          (push frame stream)
          (push frame control)))
    ;; The queue is newest first and PUSH reverses what it walks, so each list
    ;; comes out oldest first, which is the order the frames were written in.
    (nconc control stream)))

(defun quic-take-sendable-batch (conn &optional order)
  "Pop queued frames fitting one packet under cwnd/MTU, most urgent first.
Returns the frame list, or NIL when nothing fits yet. Must hold send-lock.
With every stream at the same urgency, which is the state until a peer sends a
PRIORITY_UPDATE, this is the old first-in-first-out order exactly: the first
frame in the queue wins every round.
ORDER, when given, is QUIC-FRAMES-IN-SEND-ORDER of the queue as it stood; a
flush that holds the send lock builds it once and passes the remainder."
  (let* ((avail (- (quic-connection-congestion-window conn)
                   (quic-connection-bytes-in-flight conn)))
         (room (- (min (max avail 0) (quic-connection-max-packet-size conn)) 40)))
    (if (zerop (hash-table-count (quic-connection-stream-priorities conn)))
        ;; No stream has been given an urgency, so the winner of a priority
        ;; scan is always the first control frame and then the first STREAM
        ;; frame still queued: take that order directly.  Scanning the whole
        ;; queue once per frame was most of the server's send-side CPU.
        (let ((batch nil))
          (loop for frame in (or order (quic-frames-in-send-order
                                        (quic-connection-send-queue conn)))
                for size = (length frame)
                while (and (> room 0) (<= size room))
                do (push frame batch)
                   (decf room size))
          (nreverse batch))
        (let* ((queue (reverse (quic-connection-send-queue conn)))
               (taken (make-hash-table :test #'eq))
               (batch nil))
          (loop while (> room 0)
                do (multiple-value-bind (frame index)
                       (quic-next-frame conn queue taken)
                     (declare (ignore index))
                     (unless (and frame (<= (length frame) room))
                       (return))
                     (setf (gethash frame taken) t)
                     (decf room (length frame))
                     (push frame batch)))
          (nreverse batch)))))

(defun quic-drop-frames (queue frames)
  "QUEUE without the exact frame objects in FRAMES.
A batch is rarely a prefix of the queue once priorities or a control frame
move a later frame ahead of an earlier one, so it cannot be dropped by
counting.  It is a prefix in the common no-priority case, though, and then
the queue's own tail is the answer."
  (if (loop for frame in frames
            for cell on queue
            always (eq frame (car cell)))
      (nthcdr (length frames) queue)
      (let ((taken (make-hash-table :test #'eq)))
        (dolist (frame frames)
          (setf (gethash frame taken) t))
        (remove-if (lambda (frame) (gethash frame taken)) queue))))

(defun quic-flush-send-queue (conn &optional frame)
  "Push FRAME when given, then emit queued frames in MTU-sized packets.
Sends as many packets as the congestion window allows; the rest stays
queued instead of snowballing into one unsendable packet.
Uses one lock acquisition to prevent races between take and send."
  (bt:with-lock-held ((quic-connection-send-lock conn))
    (when frame
      (push frame (quic-connection-send-queue conn)))
    ;; The lock is held for the whole flush, so nothing else can add to the
    ;; queue: the send order can be built once here and consumed packet by
    ;; packet, instead of being rebuilt for every packet (which was most of
    ;; the send-side CPU on a bulk response).
    (let ((order (quic-frames-in-send-order (quic-connection-send-queue conn)))
          (ordered t))
      (loop
        (when (plusp (hash-table-count (quic-connection-stream-priorities conn)))
          ;; A PRIORITY_UPDATE landed mid-flush; priorities win from here on.
          (setf ordered nil))
        (let ((batch (quic-take-sendable-batch conn (and ordered order))))
          (unless batch
            (return))
          (let ((payload (reduce (lambda (a b) (quic-cat a b))
                                 batch)))
            (if (%quic-send-1rtt-packet-unlocked conn payload batch)
                (progn
                  (setf (quic-connection-send-queue conn)
                        (quic-drop-frames (quic-connection-send-queue conn)
                                          batch))
                  (when ordered
                    (setf order (nthcdr (length batch) order))))
                ;; Send refused (no 1-RTT keys yet, or congestion-blocked):
                ;; taking a batch does not remove it from the queue, so the
                ;; frames are still there in their original order.  Putting the
                ;; batch back again duplicated them on every flush.
                (return))))))))

(defun quic-stash-blocked-send (conn stream-id data fin)
  "Stash unsent DATA for later resume. Returns NIL (send incomplete)."
  (quic-log :info "STASH sid=~A len=~A" stream-id (length data))
  (push (list stream-id (copy-seq data) fin)
        (quic-connection-blocked-sends conn))
  nil)

(defun quic-send-blocked-data (conn stream-id data fin)
  "Send DATA in MTU-sized chunks; stash the remainder when blocked.
Returns T when fully sent, NIL when stashed for resume."
  (let ((mtu 1000)
        (offset 0)
        (data-len (length data)))
    (loop while (< offset data-len)
          do (let* ((chunk-end (min (+ offset mtu) data-len))
                    (chunk (subseq data offset chunk-end))
                    (is-fin (and fin (= chunk-end data-len))))
               (unless (quic-send-stream-data conn stream-id chunk
                                             :fin is-fin :store nil)
                 (quic-stash-blocked-send conn stream-id (subseq data offset) fin)
                 (return-from quic-send-blocked-data nil))
               (setf offset chunk-end)))
    t))

(defun quic-resume-blocked-sends (conn)
  "Flush data stalled by flow control or congestion."
  (let ((pending (quic-connection-blocked-sends conn)))
    (when pending
      (setf (quic-connection-blocked-sends conn) nil)
      (dolist (entry (nreverse pending))
        (destructuring-bind (sid data fin) entry
          (quic-send-blocked-data conn sid data fin))))))

(defun quic-pump-sends (conn)
  "Emit what the window allows now, then let stalled bulk senders continue.

Run both when an ACK opens the window and from maintenance.  A streamed body
whose piece is still in the send queue is not read again until that queue
drains, so leaving this to the 25 ms tick capped a bulk response at one piece
per tick."
  (quic-flush-send-queue conn)
  (quic-resume-blocked-sends conn)
  (let ((hook (quic-connection-blocked-send-resume-hook conn)))
    (when hook (funcall hook conn))))

(defun quic-flush-pending-crypto-resends (conn)
  "Send queued Initial/Handshake retransmissions once budget permits."
  (let ((queue (quic-connection-pending-crypto-resends conn))
        (sock (quic-connection-udp-socket conn))
        (to (quic-connection-peer-addr conn))
        (kept nil))
    (setf (quic-connection-pending-crypto-resends conn) nil)
    (when (and sock to queue)
      (dolist (item queue)
        (destructuring-bind (space pn pkt frames) item
          (if (quic-may-send-amplification conn (length pkt))
              (progn
                (quic-send-packet sock pkt (quic-peer-sockaddr to))
                (quic-note-amplification-sent conn (length pkt))
                (quic-record-sent-packet conn pn (length pkt) frames t space))
              (push item kept)))))
    (when kept
      (setf (quic-connection-pending-crypto-resends conn)
            (nreverse kept)))))

(defun quic-connection-maintenance (conn)
  "Run periodic maintenance: loss timer, keepalive, idle check. Returns NIL if connection is dead."
  (when (eq (quic-connection-state conn) :closing) (return-from quic-connection-maintenance nil))
  ;; Check idle timeout
  (when (quic-idle-timeout-p conn)
    (setf (quic-connection-state conn) :closing)
    (return-from quic-connection-maintenance nil))
  ;; Fire loss detection / PTO timers for every packet-number space
  (let ((now (quic-current-time-us)))
    (dolist (space '(:1rtt :initial :handshake))
      (let ((loss-time (quic-space-loss-detect-time conn space)))
        (when (and loss-time (>= now loss-time))
          (quic-on-loss-detection-timeout conn space)))))
  ;; Server retransmissions waiting for anti-amplification budget
  (when (quic-connection-pending-crypto-resends conn)
    (quic-flush-pending-crypto-resends conn))
  ;; Path validation timeout: cancel pending migration after 10 seconds
  (let ((mt (quic-connection-migration-time conn)))
    (when (and mt (> (- (get-universal-time) mt) 10))
      (quic-log :warn "Migration timeout, reverting to original address")
      (setf (quic-connection-migration-pending conn) nil
            (quic-connection-migration-nonce conn) nil
            (quic-connection-migration-time conn) nil)))
  ;; Send queued frames and resume stalled bulk sends
  (quic-pump-sends conn)
  ;; Client Finished loss has no other recovery: resend until confirmed.
  (quic-client-maybe-resend-finished conn)
  ;; Keepalive
  (quic-maybe-send-keepalive conn)
  ;; Path MTU Discovery
  (quic-maybe-send-pmtud-probe conn)
  t)

(defun quic-send-retire-connection-id (conn seq-num)
  "Send RETIRE_CONNECTION_ID (type 0x19) for sequence SEQ-NUM."
  (quic-send-1rtt-packet
   conn (quic-cat (encode-varint #x19) (encode-varint seq-num))))

;;; NEW_TOKEN (RFC 9000 sec 19.7, frame type 0x07)

(defun quic-process-data-blocked (conn data pos)
  "Handle DATA_BLOCKED (0x14): the peer hit our MAX_DATA. Returns (values
new-pos :data-blocked). The window usually opened already when the last STREAM
frame arrived, but that update can be lost - BLOCKED is the peer's plea to
hear it again, so the check runs from here too. It sends nothing unless the
window is actually spent, so a stale duplicate costs nothing."
  (multiple-value-bind (limit n) (decode-varint data pos)
    (declare (ignore limit))
    (quic-check-flow-control conn)
    (values (+ pos n) :data-blocked)))

(defun quic-process-stream-data-blocked (conn data pos)
  "Handle STREAM_DATA_BLOCKED (0x15): the peer hit a stream's MAX_STREAM_DATA.
Same treatment as DATA_BLOCKED, on that stream's window: parse, refresh, and
return. An unknown stream id is ignored rather than created - nothing may
allocate on the peer's word alone."
  (multiple-value-bind (stream-id n1) (decode-varint data pos)
    (multiple-value-bind (limit n2) (decode-varint data (+ pos n1))
      (declare (ignore limit))
      (let ((stream (quic-get-stream conn stream-id)))
        (when stream
          (quic-check-stream-flow-control conn stream)))
      (values (+ pos n1 n2) :stream-data-blocked))))

(defun quic-maybe-raise-max-streams (conn stream-type count)
  "Raise the MAX_STREAMS we advertise when the peer's STREAMS_BLOCKED COUNT
shows it at our limit. Returns T when a larger limit went out. A stale report
below the limit, and a limit already at the ceiling, send nothing: the former
is a duplicate, the latter is the DoS bound doing its job."
  (let* ((bidi-p (eq stream-type :bidi))
         (local-max (if bidi-p
                        (quic-connection-local-max-streams-bidi conn)
                        (quic-connection-local-max-streams-uni conn))))
    (when (and (>= count local-max)
               (< local-max *quic-max-local-streams*))
      (let ((new-max (min *quic-max-local-streams* (* 2 local-max))))
        (if bidi-p
            (setf (quic-connection-local-max-streams-bidi conn) new-max)
            (setf (quic-connection-local-max-streams-uni conn) new-max))
        (quic-send-max-streams conn stream-type new-max)
        t))))

(defun quic-process-streams-blocked (conn data pos frame-type)
  "Handle STREAMS_BLOCKED (0x16 bidi, 0x17 uni): the peer hit our MAX_STREAMS.
We never raised it after the handshake, so a peer past a hundred sequential
streams would stall on a limit we forgot: a report at the limit raises and
advertises more, up to the ceiling. Parsed and noted either way."
  (multiple-value-bind (count n) (decode-varint data pos)
    (quic-maybe-raise-max-streams
     conn (if (= frame-type #x16) :bidi :uni) count)
    (values (+ pos n)
            (if (= frame-type #x16) :streams-blocked :streams-blocked-uni))))

(defun quic-process-new-token (conn data pos)
  "Process NEW_TOKEN frame from server. Stores token for future retry/0-RTT.
A length running past the payload is malformed, not a token: reporting success
without storing would tell the caller a token was kept when nothing was."
  (multiple-value-bind (token-len n1) (decode-varint data pos)
    (incf pos n1)
    (unless (<= (+ pos token-len) (length data))
      (error 'quic-frame-error :reason "NEW_TOKEN runs past payload end"))
    (let ((token (subseq data pos (+ pos token-len))))
      (setf (quic-connection-new-token conn) token)
      (quic-log :info "NEW_TOKEN received (~A bytes)" token-len))
    (incf pos token-len)
    (values pos :new-token)))

(defun quic-send-new-token (conn token)
  "Send NEW_TOKEN frame to client. TOKEN is an opaque byte vector."
  (let ((token-len (length token)))
    (let ((frame (quic-cat
                              (encode-varint #x07)
                              (encode-varint token-len)
                              token)))
      (quic-queue-frame conn frame)
      (quic-flush-send-queue conn))))

;;; KEY_UPDATE (RFC 9000 sec 6.1, frame type 0x1e)

(defun quic-derive-next-traffic-keys (secret)
  "Derive next traffic key/iv/hp from a traffic secret using 'quic ku'.
Returns (values next-key next-iv next-hp next-secret)."
  (let ((next-secret (quic-hkdf-expand-label secret "quic ku" #() 32)))
    (values (quic-hkdf-expand-label next-secret "quic key" #() 16)
            (quic-hkdf-expand-label next-secret "quic iv" #() 12)
            (quic-hkdf-expand-label next-secret "quic hp" #() 16)
            next-secret)))

(defun %quic-handshake-confirmed-p (conn)
  "T when the handshake is confirmed from CONN's perspective (RFC 9001 4.1.2):
at the server once the handshake completes, at the client once HANDSHAKE_DONE
arrives. A key update before that point is forbidden (RFC 9001 6.1), so this is
what gates it - the mere presence of 1-RTT keys is not enough, since a client
installs those before it is confirmed."
  (if (eq (quic-connection-role conn) :server)
      (member (quic-connection-state conn) '(:1rtt :confirmed))
      (eq (quic-connection-state conn) :confirmed)))

(defun quic-send-key-update (conn)
  "Initiate a key update: derive next send keys, flip key_phase.
No frame is sent for this: RFC 9001 section 6 signals the update via
the key_phase bit of subsequent packets, which the peer trials.
Returns T when keys rotated, NIL when there was nothing to rotate with -
no secret yet, or the handshake not confirmed.

The derivation is pure and could run unlocked, but installing the result is
not: the send path reads APP-KEY, APP-IV, APP-HP and SEND-KEY-PHASE inside
the send lock and encrypts one packet from them. Assigning those slots one at
a time let a concurrent sender pair a new key with the old IV (or the old
header-protection key), which produced a packet the peer can never decrypt.
Rotate the whole keyset under the same lock the sender takes."
  (declare (optimize (safety 3)))
  (let ((new-phase
          (bt:with-lock-held ((quic-connection-send-lock conn))
            (let ((secret (quic-connection-send-app-secret conn)))
              (unless (and secret (%quic-handshake-confirmed-p conn))
                (return-from quic-send-key-update nil))
              (multiple-value-bind (next-key next-iv next-hp next-secret)
                  (quic-derive-next-traffic-keys secret)
                (setf (quic-connection-app-key conn) next-key
                      (quic-connection-app-iv conn) next-iv
                      (quic-connection-app-hp conn) next-hp
                      (quic-connection-send-app-secret conn) next-secret
                      (quic-connection-send-key-phase conn)
                      (not (quic-connection-send-key-phase conn)))
                (quic-connection-send-key-phase conn))))))
    (quic-log :info "KEY-UPDATE initiated, new key_phase=~A" new-phase)
    t))

(defun quic-drop-handshake-keys (conn)
  "Discard the Handshake packet-protection keys (RFC 9001 4.9.2): the six
hs/recv-hs key, IV and header-protection slots go back to NIL. Called when the
handshake is confirmed - server on completing it, client on HANDSHAKE_DONE.
Initial keys need no such call: they are derived on demand from the DCID and
never stored. Retransmits are unaffected: both resend paths replay stored
bytes and run only while unconfirmed. After this a Handshake packet cannot be
decrypted and is dropped, which is the point."
  (setf (quic-connection-hs-key conn) nil
        (quic-connection-hs-iv conn) nil
        (quic-connection-hs-hp conn) nil
        (quic-connection-hs-send-secret conn) nil
        (quic-connection-recv-hs-key conn) nil
        (quic-connection-recv-hs-iv conn) nil
        (quic-connection-recv-hs-hp conn) nil)
  (quic-clear-space-sent conn :handshake)
  nil)


(defvar *quic-corrupt-next-server-finished* nil
  "Test hook: corrupt the next server Finished on the wire (once).")
(defvar *quic-corrupt-next-client-finished* nil
  "Test hook: corrupt the next client Finished on the wire (once).")

(defun quic-maybe-corrupt-finished (msg role)
  "Test hook: flip a verify byte of a Finished copy once when flagged.
Callers must pass a copy; the transcript keeps the good bytes."
  (let ((flag (if (eq role :server)
                  *quic-corrupt-next-server-finished*
                  *quic-corrupt-next-client-finished*)))
    (when (and flag (> (length msg) 5))
      (if (eq role :server)
          (setf *quic-corrupt-next-server-finished* nil)
          (setf *quic-corrupt-next-client-finished* nil))
      (setf (aref msg 4) (logxor (aref msg 4) #xFF))
      (quic-log :warn "TEST-HOOK corrupted ~A Finished" role)))
  msg)

(defun quic-initial-key-dcid (conn)
  "DCID for Initial key derivation: the DCID owning the current Initial
keys. That is the client's first DCID until a Retry selects a server one, at
which point the secrets change to it (RFC 9001 section 5.2) - so this slot
tracks the Retry and HRR updates, not just the first packet."
  (or (quic-connection-initial-dcid conn) (quic-connection-dcid conn)))

(defun quic-abort-handshake (conn role &optional reason)
  "Abort a failing handshake: Initial-space CONNECTION_CLOSE (QUIC crypto
error 0x133 = TLS decrypt_error) plus :closing state. ROLE selects CID
orientation for the Initial. The close is re-sent a few times: a single
lost datagram would leave the peer waiting for confirmation forever."
  (let* ((sock (quic-connection-udp-socket conn))
         (peer (quic-connection-peer-addr conn))
         (scid (quic-cid->bytes (quic-connection-scid conn)))
         (dcid (if (eq role :server)
                   (quic-cid->bytes (or (quic-connection-client-scid conn)
                                        (quic-connection-scid conn)))
                   (quic-cid->bytes (quic-connection-dcid conn))))
         (pkt (if (eq role :server)
                  ;; Header DCID = client SCID (matches its flight); a
                  ;; server that changed its own SCID after a Retry must
                  ;; still be addressable, so fall back to the client's
                  ;; first DCID. Initial keys use that either way.
                  (quic-build-initial-cc-bytes
                   (if (equalp dcid scid) scid dcid) scid #x133
                   :key-dcid (quic-cid->bytes (quic-initial-key-dcid conn))
                   :pn (quic-next-initial-pn conn))
                  (quic-build-initial-cc-bytes
                   dcid scid #x133 :use-server-keys nil
                   :key-dcid (quic-cid->bytes (quic-initial-key-dcid conn))
                   :pn (quic-next-initial-pn conn)))))
    (when (and sock peer)
      (dotimes (i 3)
        (quic-send-packet sock pkt (quic-peer-sockaddr peer))
        (unless (= i 2)
          (sleep 0.15))))
    (setf (quic-connection-state conn) :closing)
    (quic-note-connection-error conn "QUIC ~A handshake aborted~@[: ~A~]"
                                role reason)
    (quic-log :warn "Aborted ~A handshake~@[: ~A~]" role reason)
    t))

(defun quic-close-connection (conn &optional error-code)
  "Gracefully close a QUIC connection. Sends CONNECTION_CLOSE and drains send
queue. A close can be raised before any keys exist (a transport parameter
violation during the handshake) or after the socket is gone, and failing to
tell the peer must not stop us from closing: the state change below is what
the rest of the stack acts on."
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-close-connection t))
  (handler-case
      (progn
        (quic-send-connection-close conn (or error-code 0) 0 "closing")
        (quic-flush-send-queue conn))
    (error (c)
      (quic-log :debug "CONNECTION_CLOSE not sent (~A): ~A" (type-of c) c)))
  (setf (quic-connection-state conn) :closing)
  (quic-note-connection-error conn "QUIC connection closed (error code ~A)"
                              (or error-code 0))
  t)
