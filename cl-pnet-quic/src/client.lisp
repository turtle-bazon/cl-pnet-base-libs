(in-package #:cl-pnet-quic)

(declaim (optimize (safety 3)))

;;; QUIC client over cl-pnet UDP (pure CL) — real TLS 1.3 handshake

(defun quic-client-send-0rtt (conn stream-id data &key fin)
  "Send DATA on STREAM-ID as a 0-RTT packet (needs early TX keys).
Stashes a copy for 1-RTT retry if the server rejects the PSK offer.
Returns T on send, NIL when keys are missing or the window is exhausted."
  (unless (quic-stream-within-remembered-count-p conn stream-id)
    (quic-log :warn "0-RTT stream ~A exceeds the remembered stream count"
              stream-id)
    (return-from quic-client-send-0rtt nil))
  (let ((stream (or (quic-get-stream conn stream-id)
                    (quic-create-stream conn stream-id))))
    (unless (quic-claim-send-window conn stream-id (length data))
      (return-from quic-client-send-0rtt nil))
    (let ((frame (quic-build-stream-frame stream stream-id data fin)))
      (bt:with-lock-held ((quic-connection-send-lock conn))
        (let ((pkt (quic-build-0rtt-packet conn frame)))
          (when pkt
            (push (list stream-id (copy-seq data) fin)
                  (quic-connection-pending-0rtt-retry conn))
            (cl-pnet:send-to (quic-connection-udp-socket conn) pkt
                             (quic-connection-peer-addr conn))
            (quic-log :info "Sent 0-RTT (~A bytes) on stream ~A" (length pkt)
                      stream-id)
            t))))))

(defun quic-client-retry-0rtt (conn)
  "Re-send rejected 0-RTT data as 1-RTT (rewinds stream offsets first)."
  (let ((pending (reverse (quic-connection-pending-0rtt-retry conn))))
    (setf (quic-connection-pending-0rtt-retry conn) nil)
    (dolist (item pending)
      (destructuring-bind (stream-id data fin) item
        (let ((stream (quic-get-stream conn stream-id)))
          (when stream
            (decf (quic-stream-send-offset stream) (length data)))
          ;; The rejected 0-RTT claim is being replaced by this 1-RTT send:
          ;; give the connection window back before QUIC-SEND-STREAM-DATA
          ;; claims it again, or the same bytes count twice.
          (decf (quic-connection-data-sent conn) (length data))
          (quic-send-stream-data conn stream-id data :fin fin)
          (quic-log :info "Retried ~A rejected 0-RTT bytes on stream ~A"
                    (length data) stream-id))))))

(defun quic-client-init-tls-state (conn dcid-bytes address port ch-bytes
                                  client-priv client-pub client-random)
  "Seed the TLS 1.3 state with our key share and put CH#1 in the transcript.
Returns the handshake state, which the caller needs for a resumption offer."
  (let ((hs-state (cl-ssl.handshake::init-handshake-state)))
    (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state) #x1301
          (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state) :sha256
          (cl-ssl.handshake::handshake-state-client-random hs-state) client-random
          (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state) client-priv
          (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state) client-pub)
    (cl-ssl.handshake:append-handshake-message hs-state ch-bytes)
    (cl-ssl::tls13-recompute-transcript hs-state)
    (setf (quic-connection-client-hello-bytes conn) ch-bytes
          (quic-connection-tls13-state conn) hs-state
          (quic-connection-client-priv conn) client-priv
          (quic-connection-client-pub conn) client-pub
          ;; Own the first DCID: Initial keys stay tied to it even
          ;; after we adopt the server SCID as our DCID.
          (quic-connection-initial-dcid conn) (bytes->quic-cid dcid-bytes)
          ;; The original DCID is what the server must echo in
          ;; original_destination_connection_id (RFC 9000 7.3). It is not
          ;; INITIAL-DCID: a Retry rekeys the Initial to the server's SCID,
          ;; which must not make a legitimate Retry look like a mismatch.
          (quic-connection-original-dcid conn) (bytes->quic-cid dcid-bytes)
          (quic-connection-peer-addr conn) (list :address address :port port))
    hs-state))

(defun quic-client-send-first-flight (conn sock dcid-bytes scid-bytes ch-bytes
                                      address port resume-ticket early-data)
  "Send the Initial, plus any 0-RTT we are resuming with."
  (quic-client-send-initial conn sock dcid-bytes scid-bytes ch-bytes address port)
  (when (and resume-ticket early-data (quic-connection-early-tx-key conn))
    (dolist (item early-data)
      (quic-client-send-0rtt conn (first item) (second item)))))
(defun quic-client-make-connection (address port version dcid-bytes server-name
                                    address-token)
  "Open the socket, build the connection, and record the name we ask for.
Returns (values connection socket)."
  ;; PORT is the destination: it rides along on every SEND-TO, while the
  ;; local socket binds an ephemeral port (0) here.
  (declare (ignore port))
  (let* ((sock (cl-pnet:make-udp-client address 0))
         (conn (make-quic-connection :version version :role :client :udp-socket sock
                                     :dcid (and dcid-bytes (bytes->quic-cid dcid-bytes)))))
    ;; QUIC's socket reads in bursts: the Linux default of 208 KiB overflowed
    ;; on a bulk download and the kernel dropped 18-45% of the datagrams.  A
    ;; larger buffer is what the kernel's rmem_max allows, and refusal is
    ;; harmless - the default stays.
    (when sock
      (cl-pnet:set-udp-receive-buffer sock *quic-receive-buffer-size*))
    ;; The token rides in the Initial, in the same field a Retry token uses.
    (when address-token
      (setf (quic-connection-retry-token conn) address-token))
    ;; The negotiated protocol's client-init hook is called once ALPN is
    ;; learned from EncryptedExtensions, before 1-RTT application data can
    ;; arrive.
    ;; The name we ask for, which is what the certificate has to be valid
    ;; for. It defaults to the address we dialled, so a hostname-based SNI
    ;; is only needed when the two differ (RFC 9000 section 8.1.2).
    (setf (quic-connection-server-name conn) (or server-name address))
    (values conn sock)))

(defun quic-client-handle-burst (conn group)
  "Handle one receive batch on the client, then answer it with one ACK.

GROUP is a list of (OCTETS ADDRESS) pairs, what the batch receive hands a
callback.  Processing the whole read before sending anything lets the ACK
cover every datagram in it: one ACK per datagram made the server's
congestion window turn over one packet at a time and cost a send syscall
per packet, which capped a bulk transfer at a few MiB/s.
The addresses are borrowed for the callback; QUIC copies the one it keeps."
  (let ((*quic-defer-ack* t))
    (dolist (item group)
      (let ((data (first item)))
        (quic-client-handle-response
         conn
         (if (stringp data)
             (flexi-streams:string-to-octets data :external-format :utf-8)
             data)
         (second item)))))
  (quic-maybe-send-ack conn)
  ;; Once per read, not once per datagram: maintenance flushes the frames
  ;; the read queued (MAX_DATA, QPACK acks) and checks the loss timer, and
  ;; running it for every datagram was pure repeated work.
  (quic-connection-maintenance conn))

(defun quic-client-await-first-flight (conn sock)
  "Block in the socket receive loop until the peer's first flight is handled."
  (cl-pnet:recv-data sock
                     (lambda (group)
                       (quic-client-handle-burst conn group))
                     :batch t))

(defun quic-client-connect (address port &key (version +quic-version-1+) resume-ticket early-data
                           offer-modes dcid-bytes server-name address-token
                           trust-store allow-untrusted
                           (alpn '("h3")))
  "Create QUIC client connection to ADDRESS:PORT, perform full TLS 1.3 handshake.
ALPN is the protocol offer built into the ClientHello: h3 by default, or
doq for a DNS-over-QUIC server (RFC 9250).
RESUME-TICKET is a client resumption plist (from a prior NewSessionTicket)
used to offer PSK resumption with 0-RTT. EARLY-DATA is a list of
\(stream-id bytes) sent as 0-RTT right after the Initial when resuming.
OFFER-MODES advertises psk_key_exchange_modes (lets servers issue tickets).
DCID-BYTES overrides the randomly generated destination CID (e.g. a CID the
server issued via NEW_CONNECTION_ID). ADDRESS-TOKEN is a NEW_TOKEN a server
gave us on an earlier connection, replayed so it can skip the Retry and allow
a larger anti-amplification limit on this one (RFC 9000 section 8.1.3).

TRUST-STORE and ALLOW-UNTRUSTED are recorded on the connection rather than
read from the dynamically bound globals when the certificate arrives. The
handshake is stepped by the event loop, usually in another thread, which
cannot see a caller's LET bindings; a caller with its own trust anchors must
attach them to the connection."
  (quic-seed-random)
  (multiple-value-bind (conn sock)
      (quic-client-make-connection address port version dcid-bytes server-name
                                   address-token)
    (when trust-store
      (setf (quic-connection-trust-store conn) trust-store))
    (when allow-untrusted
      (setf (quic-connection-allow-untrusted conn) allow-untrusted))
    (setf (quic-connection-alpn-protocols conn) alpn)
    (let ((dcid-bytes (quic-cid->bytes (quic-connection-dcid conn)))
          (scid-bytes (quic-cid->bytes (quic-connection-scid conn))))
      (multiple-value-bind (ch-bytes client-priv client-pub client-random early-secret)
          (quic-build-client-hello conn nil :psk-offer resume-ticket
                                   :offer-modes offer-modes)
        (let ((hs-state (quic-client-init-tls-state conn dcid-bytes address port
                                                    ch-bytes client-priv client-pub
                                                    client-random)))
          (when resume-ticket
            ;; Bound 0-RTT by the limits the server granted last time
            ;; (RFC 9000 7.4.1) before any early packet is built.
            (quic-apply-remembered-limits conn (getf resume-ticket :remembered))
            (quic-client-install-offer conn hs-state resume-ticket ch-bytes
                                       early-secret))
          (quic-client-send-first-flight conn sock dcid-bytes scid-bytes ch-bytes
                                        address port resume-ticket early-data)))
      (quic-client-await-first-flight conn sock))
    (push conn *quic-extra-maintenance-conns*)
    (quic-ensure-maintenance-timer)
    conn))

(defun quic-client-install-offer (conn hs-state ticket ch-bytes early-secret)
  "Install a PSK offer on CONN: bind the handshake chain, derive 0-RTT
send keys from the final ClientHello, stash offer state for accept/reject."
  (declare (ignore early-secret))
  (let ((psk (getf ticket :psk)))
    (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state) psk)
    (multiple-value-bind (early ce key iv hp)
        (quic-derive-early-keys psk ch-bytes)
      (declare (ignore early ce))
      (setf (quic-connection-early-tx-key conn) key
            (quic-connection-early-tx-iv conn) iv
            (quic-connection-early-tx-hp conn) hp
            (quic-connection-psk-offer conn)
            (list :psk psk :ticket (getf ticket :ticket))))))

(defun quic-client-send-initial (conn sock dcid-bytes scid-bytes ch-bytes address port)
  "Encrypt and send a QUIC Initial packet containing CRYPTO data.
Padded with PADDING frames to 1200 bytes (RFC 9000 section 14.1).
The Initial flight is tracked in the Initial packet-number space so a lost
ClientHello is retransmitted instead of stalling the handshake."
  ;; The connection's VERSION is deliberately not read: the Initial header
  ;; QUIC-BUILD-INITIAL-HEADER writes is fixed at version 1, which is what
  ;; DERIVE-INITIAL-KEYS' salt corresponds to - speaking a negotiated
  ;; version would need that version's own salt (RFC 9369 for v2), so
  ;; version negotiation can only ever confirm v1 for this stack.
  (quic-clear-space-sent conn :initial)
  ;; Remember the server DCID for Initial-space packets separately from the
  ;; connection DCID, which later rotates to a server-issued CID. Initial
  ;; packets must keep addressing the server by the CID it chose for us.
  (setf (quic-connection-initial-peer-dcid conn) (bytes->quic-cid dcid-bytes))
  (let* ((token (or (quic-connection-retry-token conn) #()))
         (pn (quic-next-initial-pn conn))
         (frame (quic-crypto-frame 0 ch-bytes))
         (pkt (quic-build-initial-crypto-bytes dcid-bytes scid-bytes ch-bytes
                                                :use-server-keys nil :token token
                                                :key-dcid (quic-cid->bytes
                                                           (quic-initial-key-dcid conn))
                                                :pn pn
                                                :min-len 1200)))
    (cl-pnet:send-to sock pkt (list :address address :port port))
    (quic-record-sent-packet conn pn (length pkt) (list frame) t :initial)
    pkt))

(defun quic-client-build-initial-ack-bytes (conn ack-frame)
  "Build an ACK-only Initial packet from the client to the server.
The server DCID comes from the handshake peer, not the rotating connection
DCID, and a Retry token travels in every Initial the client sends after
Retry (RFC 9000 section 17.2.2)."
  (let* ((dcid (quic-cid->bytes (or (quic-connection-initial-peer-dcid conn)
                                    (quic-connection-dcid conn))))
         (scid (quic-cid->bytes (quic-connection-scid conn)))
         (key-dcid (quic-cid->bytes (quic-initial-key-dcid conn)))
         (token (or (quic-connection-retry-token conn) #()))
         (pn (quic-next-initial-pn conn)))
    (multiple-value-bind (header header-len key iv hp)
        (quic-build-initial-header dcid scid (length ack-frame)
                                   :use-server-keys nil :token token
                                   :key-dcid key-dcid :pn pn)
      (quic-protect-initial-packet header header-len ack-frame pn key iv hp))))

(defun quic-client-maybe-send-initial-ack (conn addr)
  "ACK the server's Initial packets when any arrived since the last ACK.
The server keeps its Initial crypto packet outstanding until the client
acknowledges it; without this it retransmits its flight forever."
  (when (and *quic-send-initial-acks*
             (quic-connection-initial-ack-pending conn)
             (not (member (quic-connection-state conn) '(:1rtt :confirmed)))
             (quic-connection-udp-socket conn))
    (let ((frame (quic-build-ack-frame
                  conn
                  (quic-connection-initial-ack-range conn)
                  (quic-connection-initial-largest-recv-pn conn))))
      (when frame
        (let ((pkt (quic-client-build-initial-ack-bytes conn frame))
              (sock (quic-connection-udp-socket conn)))
          (when (and pkt sock)
            (setf (quic-connection-initial-ack-pending conn) nil)
            (quic-send-packet sock pkt (quic-peer-sockaddr addr))
            (quic-log :info "Client: sent Initial ACK for PNs ~A"
                      (quic-connection-initial-ack-range conn))))))))

(defun quic-client-send-space-frames (conn space frames)
  "Send FRAMES in packet-number SPACE as a new packet with the next PN.
Used by loss recovery and PTO for Initial and Handshake CRYPTO data."
  (let* ((frames (quic-normalized-frames frames))
         (payload (quic-concat-frames frames))
         (sock (quic-connection-udp-socket conn))
         (peer (quic-connection-peer-addr conn)))
    (when (and sock peer frames)
      (case space
        (:initial
         (let* ((dcid (quic-cid->bytes (or (quic-connection-initial-peer-dcid conn)
                                           (quic-connection-dcid conn))))
                (scid (quic-cid->bytes (quic-connection-scid conn)))
                (key-dcid (quic-cid->bytes (quic-initial-key-dcid conn)))
                (token (or (quic-connection-retry-token conn) #()))
                (pn (quic-next-initial-pn conn))
                (pkt (quic-build-initial-padded
                      dcid scid payload :use-server-keys nil :token token
                      :key-dcid key-dcid :pn pn :min-len 1200)))
           (quic-send-packet sock pkt (quic-peer-sockaddr peer))
           (quic-record-sent-packet conn pn (length pkt) frames t :initial)
           pkt))
        (:handshake
         (let ((secret (quic-connection-hs-key conn)))
           (when secret
             (let* ((dcid (quic-cid->bytes (quic-connection-dcid conn)))
                    (scid (quic-cid->bytes (quic-connection-scid conn)))
                    (pn (quic-next-handshake-pn conn))
                    (pkt (quic-build-hs-packet secret dcid scid payload pn)))
               (quic-send-packet sock pkt (quic-peer-sockaddr peer))
               (quic-record-sent-packet conn pn (length pkt) frames t :handshake)
               pkt))))
        (:1rtt
         (quic-retransmit-frames conn frames)
         t)))))

(defun quic-hrr-curve (group)
  "Curve for TLS NamedGroup GROUP, or NIL when we cannot do it."
  (cond ((= group #x001d) :x25519)
        ((= group #x0017) :secp256r1)
        ((= group #x0018) :secp384r1)
        (t nil)))

(defun quic-hrr-key-share-group (hrr)
  "NamedGroup from the HRR key_share extension (a bare group, RFC 8446 4.1.4)."
  (multiple-value-bind (data pos) (quic-client-find-server-hello-ext hrr #x33)
    (declare (ignore pos))
    (when (and data (= (length data) 2))
      (+ (ash (aref data 0) 8) (aref data 1)))))

(defun quic-client-abandon-0rtt (conn)
  "Drop the 0-RTT offer and its keys. A retried handshake has to abandon
early data: the server may already have accepted it under the first key
share, and that share is not the one the retry negotiated."
  (setf (quic-connection-psk-offer conn) nil
        (quic-connection-early-tx-key conn) nil
        (quic-connection-early-tx-iv conn) nil
        (quic-connection-early-tx-hp conn) nil))

(defun quic-client-retry-transcript (conn hs-state hrr ch2 priv2 pub2 random2)
  "Put the retried ClientHello in place: the transcript becomes
message_hash(CH1), HRR, CH2, and our key share and random are CH2's."
  ;; RFC 8446 4.4.1: CH1 becomes message_hash, then HRR, then CH2.
  (cl-ssl.handshake::append-handshake-message hs-state hrr)
  (cl-ssl.handshake::tls13-apply-hrr-transcript hs-state hrr :sha256)
  (cl-ssl.handshake::append-handshake-message hs-state ch2)
  (cl-ssl::tls13-recompute-transcript hs-state)
  (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state) priv2
        (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state) pub2
        (cl-ssl.handshake::handshake-state-client-random hs-state) random2
        (quic-connection-client-priv conn) priv2
        (quic-connection-client-pub conn) pub2
        (quic-connection-client-hello-bytes conn) ch2)
  (quic-client-abandon-0rtt conn))

(defun quic-client-handle-hrr (conn hrr server-scid-bytes addr)
  "Handle a HelloRetryRequest: validate it, then send a second ClientHello
with a key share for the group the server asked for (RFC 8446 4.1.4,
RFC 9000 7.2). The first ClientHello is replaced in the transcript by
message_hash, 0-RTT is abandoned, and the DCID moves to the server's new
SCID so the second flight's Initial keys come from it."
  (declare (optimize (safety 3)))
  (when (quic-connection-hello-retry-count conn)
    (quic-log :error "Second HelloRetryRequest; giving up")
    (quic-abort-handshake conn :client "second HelloRetryRequest")
    (return-from quic-client-handle-hrr nil))
  (let* ((group (quic-hrr-key-share-group hrr))
         (curve (and group (quic-hrr-curve group)))
         (cookie (nth-value 0 (quic-client-find-server-hello-ext hrr #x2c)))
         ;; RFC 9000 7.3.1: the server must send the same transport
         ;; parameters here as in EncryptedExtensions. Remember them and
         ;; compare when the EncryptedExtensions arrive.
         (tp-bytes (nth-value 0 (quic-client-find-server-hello-ext hrr #x39))))
    (unless (and group curve)
      (quic-log :error "HelloRetryRequest asks for unsupported group ~A" group)
      (quic-abort-handshake conn :client "unsupported HelloRetryRequest group")
      (return-from quic-client-handle-hrr nil))
    (when tp-bytes
      (setf (quic-connection-hrr-transport-params conn) (quic-decode-transport-params tp-bytes)))
    (setf (quic-connection-hello-retry-count conn) 1)
    (quic-log :info "HelloRetryRequest: retrying with group ~A" group)
    (multiple-value-bind (ch2 priv2 pub2 random2)
        (quic-build-client-hello conn nil :curve curve :cookie cookie)
      (quic-client-retry-transcript conn (quic-connection-tls13-state conn)
                                   hrr ch2 priv2 pub2 random2)
      ;; The second flight's Initial keys derive from the server's new
      ;; SCID, which becomes our DCID (RFC 9001 5.2).
      (when (and server-scid-bytes (plusp (length server-scid-bytes)))
        (setf (quic-connection-dcid conn) (bytes->quic-cid server-scid-bytes)
              (quic-connection-initial-dcid conn) (bytes->quic-cid server-scid-bytes)
              (quic-connection-initial-peer-dcid conn) (bytes->quic-cid server-scid-bytes)))
      (quic-client-send-initial
       conn (quic-connection-udp-socket conn)
       (quic-cid->bytes (quic-connection-dcid conn))
       (quic-cid->bytes (quic-connection-scid conn))
       ch2 (getf addr :address) (getf addr :port)))))

(defun quic-client-handle-long-packet (conn bytes addr)
  "Dispatch one server long-header datagram during handshake.
Post-completion duplicates are dropped, but a CONNECTION_CLOSE abort
from the peer is still honored so a corrupted handshake cannot be
resurrected by our own Finished resend."
  (cond ((quic-is-version-negotiation-p bytes)
         (quic-client-handle-version-negotiation conn bytes addr))
        ((quic-is-retry-packet-p (aref bytes 0))
         (quic-client-handle-retry conn bytes addr))
        (t (let ((pkt (handler-case (decode-long-header bytes)
                         (error (c) (declare (ignore c)) nil))))
             (when pkt
               (case (quic-packet-type pkt)
                 (:initial (quic-client-handle-initial conn bytes pkt addr))
                 (:handshake (quic-client-handle-handshake conn bytes pkt addr))))))))

(defun quic-client-maybe-resend-finished (conn)
  "Re-send the Finished while unconfirmed (client :1rtt, no HANDSHAKE_DONE).
Rate-limited to 1s; cleared on confirm. Returns T on resend."
  (when (and (eq (quic-connection-role conn) :client)
             (eq (quic-connection-state conn) :1rtt)
             (quic-connection-unconfirmed-cf-message conn)
             (> (- (quic-current-time-us)
                   (quic-connection-unconfirmed-cf-sent-at conn))
                1000000))
    (let* ((sock (quic-connection-udp-socket conn))
           (peer (quic-connection-peer-addr conn))
           (msg (quic-connection-unconfirmed-cf-message conn))
           (frame (quic-cat (encode-varint 6)
                            (encode-varint 0)
                            (encode-varint (length msg))
                            msg))
           (pn (quic-next-handshake-pn conn))
           (pkt (quic-build-hs-packet
                 (quic-connection-hs-key conn)
                 (quic-cid->bytes (quic-connection-dcid conn))
                 (quic-cid->bytes (quic-connection-scid conn))
                 frame pn)))
      (when (and sock peer)
        (setf (quic-connection-unconfirmed-cf-sent-at conn) (quic-current-time-us))
        (cl-pnet:send-to sock pkt (quic-peer-sockaddr peer))
        (quic-record-sent-packet conn pn (length pkt) (list frame) t :handshake)
        (quic-log :info "Re-sent client Finished (unconfirmed)")
        t))))

(defun quic-note-preferred-address (conn tp)
  "Remember the server's preferred address from its transport parameters, or
abort the handshake when it is unusable. A zero-length connection ID is a
connection error (RFC 9000 18.2: servers must not send one); anything
malformed is one too. The addresses are only valid for this connection, so
they live on it and go nowhere else."
  (let ((raw (getf tp :preferred-address)))
    (when raw
      (let ((parsed (quic-parse-preferred-address raw)))
        (cond ((null parsed)
               (quic-log :warn "preferred_address malformed; aborting handshake")
               (quic-abort-handshake conn :client "malformed preferred_address")
               nil)
              ((eq parsed :zero-cid)
               (quic-log :warn "preferred_address with zero-length CID; aborting")
               (quic-abort-handshake conn :client "zero-length preferred_address CID")
               nil)
              (t (setf (quic-connection-preferred-address conn) parsed)
                 t))))))

(defun %quic-maybe-migrate-preferred (conn)
  "Validate toward the server's preferred address once the handshake is
confirmed (RFC 9000 9.6.1). Runs at most once per connection; the ordinary
migration machinery takes it from there, and a failed validation leaves the
connection where it was."
  (let ((parsed (quic-connection-preferred-address conn)))
    (when (and parsed
               (not (quic-connection-preferred-migrated conn))
               (not (quic-connection-migration-pending conn)))
      (setf (quic-connection-preferred-migrated conn) t)
      (let ((addr (quic-preferred-address-sockaddr parsed)))
        (when addr
          ;; Packets to the new address carry the CID the TP issued for it:
          ;; an unused one, as 9.6.1 asks, and one the server routes because it
          ;; recorded it as issued when it minted the parameter.
          (setf (quic-connection-dcid conn)
                (bytes->quic-cid (getf parsed :cid)))
          (quic-log :info "Migrating toward preferred address ~A" addr)
          (quic-initiate-migration conn addr))))))

(defun quic-client-note-handshake-done (conn frames)
  "Confirm handshake on HANDSHAKE_DONE; advertise our limits.
A connection that is already closing stays closing: a retransmitted
HANDSHAKE_DONE can arrive after the peer's CONNECTION_CLOSE, and letting it
set :confirmed resurrects a connection the peer has torn down."
  (when (and (member :handshake-done frames)
             (not (eq (quic-connection-state conn) :closing)))
    (setf (quic-connection-state conn) :confirmed)
    ;; Confirmed, so the Handshake keys go (RFC 9001 4.9.2), same as the server
    ;; drops its own on completing. The Finished resend below only runs while
    ;; unconfirmed, so nothing still needs them.
    (quic-drop-handshake-keys conn)
    (setf (quic-connection-unconfirmed-cf-message conn) nil)
    (quic-log :info "Client: HANDSHAKE_DONE received, handshake confirmed")
    ;; The server's preferred address, if it gave one, is validated now that
    ;; the handshake is confirmed (RFC 9000 9.6.1) - not before, when the
    ;; addresses in it are still unauthenticated.
    (%quic-maybe-migrate-preferred conn)
    (quic-send-max-data conn (quic-connection-max-data conn))
    (quic-send-max-streams conn :bidi (quic-connection-local-max-streams-bidi conn))
    (quic-send-max-streams conn :uni (quic-connection-local-max-streams-uni conn))
    ;; Rejected PSK offer: the server dropped our 0-RTT, retry as 1-RTT.
    (when (and (null (quic-connection-psk-accepted conn))
               (quic-connection-pending-0rtt-retry conn))
      (quic-client-retry-0rtt conn))))

(defun quic-client-handle-1rtt (conn bytes addr)
  "Decrypt one server 1-RTT datagram during handshake. Nothing raised while
handling one datagram may escape into the event loop: an unexpected error
ends this connection rather than killing the loop.
Closing is terminal: once the connection is shutting down, a late packet
must not change its state."
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-client-handle-1rtt nil))
  (handler-case
      (progn
        (quic-log :debug "client-recv: ~A-byte short pkt from ~A" (length bytes) addr)
        (multiple-value-bind (plain real-pn key-phase)
            (quic-recv-short-header conn bytes)
          (if plain
              (progn
                ;; A server that has moved is validated before we follow it,
                ;; the same as a client that moves is for us. Adopting the
                ;; address on the strength of a single packet is what RFC 9000
                ;; section 9.2 forbids, and it means a peer that reappears
                ;; somewhere else is followed with no PATH_CHALLENGE sent. A
                ;; server that said not to be followed is not followed at all.
                (when (member (quic-note-peer-address conn addr)
                              '(:third :refused))
                  (return-from quic-client-handle-1rtt nil))
                (setf (quic-connection-recv-key-phase conn) key-phase)
                (let ((frames (quic-recv-stream-data conn plain)))
                  (quic-record-received-pn conn real-pn
                    (and frames (not (equal frames '(:ack)))))
                  (quic-note-peer-close conn frames)
                  (quic-client-note-handshake-done conn frames)
                  (quic-maybe-send-ack conn)))
              (cond ((quic-handle-stateless-reset conn bytes))
                    (t (quic-log :debug "client-recv: DECRYPT FAILED for ~A-byte pkt"
                                (length bytes)))))))
    (quic-frame-error (c)
      (quic-log :warn "client: 1-RTT packet discarded: ~A" c))
    (error (c)
      (quic-log :error "client: internal error handling 1-RTT packet (~A): ~A"
                (type-of c) c)
      (quic-close-connection conn +quic-internal-error+))))

(defun quic-client-handle-response (conn bytes addr)
  "Handle a UDP datagram from the server, iterating coalesced packets.
Nothing raised here may escape into the event loop: an error unwinding out
of a libev callback trips libev's recursion assertion and kills the loop,
so an unexpected condition is logged and the datagram dropped."
  (declare (optimize (safety 3)))
  (handler-case
      (quic-client-handle-response-1 conn bytes addr)
    (error (c)
      (quic-log :error "client: error handling datagram (~A): ~A" (type-of c) c))))

(defun quic-client-handle-response-1 (conn bytes addr)
  "Iterate the coalesced packets in one datagram."
  (when (= (length bytes) 0)
    (return-from quic-client-handle-response-1 nil))
  (let ((off 0))
    (loop while (< off (length bytes))
          do (let ((plen (quic-packet-total-length bytes off)))
               (if (null plen)
                   (progn
                     (quic-client-handle-one-packet conn (subseq bytes off) addr)
                     (return))
                   (progn
                     (quic-client-handle-one-packet conn (subseq bytes off (+ off plen)) addr)
                     (incf off plen)))))))

(defun quic-client-handle-one-packet (conn bytes addr)
  "Handle a single packet from the server (no coalescing)."
  (if (= (logand (aref bytes 0) #x80) #x80)
      (quic-client-handle-long-packet conn bytes addr)
      (quic-client-handle-1rtt conn bytes addr)))

(defun quic-client-handle-version-negotiation (conn bytes addr)
  "Handle Version Negotiation packet from server. Returns :IGNORED when the
handshake is already past negotiation, T when it switches version, NIL when
there is no overlap. RFC 9000 6: once a version is in use a Version
Negotiation packet is not a new offer, it is a stale or forged one, so a
client past the handshake must not act on it."
  ;; ADDR is not needed: the only address this packet could have come from
  ;; is the server we are already talking to, and nothing here logs it.
  (declare (ignore addr))
  (declare (optimize (safety 3)))
  (when (member (quic-connection-state conn) '(:1rtt :confirmed))
    (quic-log :warn "Version Negotiation after handshake; ignoring")
    (return-from quic-client-handle-version-negotiation :ignored))

  (let ((versions (quic-parse-version-negotiation bytes)))
    (let ((chosen (find (quic-connection-version conn) versions)))
      (unless chosen
        (setf chosen (find +quic-version-1+ versions)))
      (if chosen
          (progn
            (setf (quic-connection-version conn) chosen)
            (quic-log :info "Version negotiation: retrying with version ~X" chosen)
            t)
          (progn
            (quic-log :warn "Version negotiation: server supports ~{~X~^, ~} — no common version" versions)
            nil)))))

(defun quic-verify-retry-tag (bytes odcid)
  "Verify Retry integrity tag (last 16 bytes) against ODCID (RFC 9001 5.8)."
  (and (> (length bytes) 16)
       (let ((tag (subseq bytes (- (length bytes) 16))))
         (equalp tag (quic-retry-integrity-tag
                      (quic-retry-pseudo-packet
                       odcid (subseq bytes 0 (- (length bytes) 16))))))))

(defun quic-retry-dcid (bytes pos)
  "Read Retry server DCID at POS. Returns (values dcid new-pos)."
  (require-bytes bytes pos 1 "Retry DCID length")
  (let* ((start (1+ pos))
         (end (require-bytes bytes start (aref bytes pos) "Retry DCID")))
    (values (subseq bytes start end) end)))

(defun quic-retry-token (bytes pos)
  "Retry token is everything from POS to the 16-byte integrity tag."
  (let ((token-end (- (length bytes) 16)))
    (if (> token-end pos)
        (subseq bytes pos token-end)
        #())))

(defun quic-parse-retry (bytes)
  "Parse Retry packet (skip first byte plus version).
Returns (values dcid scid token); SCID is the server DCID to use (RFC 9000 7.2).
Lengths come straight off the wire, so every read is bounds-checked: a
truncated or hostile Retry is a clean parse error, not a buffer overrun."
  (multiple-value-bind (dcid pos) (quic-retry-dcid bytes 5)
    (require-bytes bytes pos 1 "Retry SCID length")
    (let* ((scid-len (aref bytes pos))
           (scid-start (1+ pos))
           (scid-end (require-bytes bytes scid-start scid-len "Retry SCID"))
           (scid (subseq bytes scid-start scid-end)))
      (values dcid scid (quic-retry-token bytes scid-end)))))

(defun quic-client-resend-initial (conn new-dcid-bytes)
  "Re-send the Initial after Retry with the server DCID and token."
  (let ((ch-bytes (quic-connection-client-hello-bytes conn)))
    (when (and ch-bytes (> (length ch-bytes) 0))
      (let ((sock (quic-connection-udp-socket conn))
            (server-addr (getf (quic-connection-peer-addr conn) :address))
            (server-port (getf (quic-connection-peer-addr conn) :port)))
        (quic-client-send-initial conn sock new-dcid-bytes
                                  (quic-cid->bytes (quic-connection-scid conn))
                                  ch-bytes server-addr server-port)))))

(defun quic-client-handle-retry (conn bytes addr)
  "Handle Retry packet from server: verify tag, adopt server SCID as
DCID, store token, resend Initial (RFC 9000 section 7.2)."
  ;; ADDR, as above, is the server we sent to; nothing here acts on it.
  (declare (ignore addr))
  (declare (optimize (safety 3)))
  (when (< (length bytes) 7)
    (return-from quic-client-handle-retry nil))
  ;; Retry is only valid in response to the first Initial and at most once
  ;; (RFC 9000 section 17.2.5.2). A late or duplicate Retry must not reset
  ;; the DCID or inject another Initial into a connection that is already
  ;; past that point: the resulting Initial could key from the wrong CID
  ;; and create a second server connection.
  (when (or (quic-connection-retry-scid conn)
            (plusp (quic-connection-hello-retry-count conn))
            (not (eq (quic-connection-state conn) :initial)))
    (quic-log :warn "Ignoring Retry in state ~A (already retried=~A)"
              (quic-connection-state conn)
              (not (null (quic-connection-retry-scid conn))))
    (return-from quic-client-handle-retry nil))
  ;; The Retry integrity tag covers the DCID from our first Initial, which
  ;; is ORIGINAL-DCID even after the server's Initial changed our DCID.
  (unless (quic-verify-retry-tag bytes
                                (quic-cid->bytes
                                 (or (quic-connection-original-dcid conn)
                                     (quic-connection-dcid conn))))
    (quic-log :warn "Retry integrity check failed, ignoring")
    (return-from quic-client-handle-retry nil))
  (multiple-value-bind (retry-dcid server-scid token)
      (quic-parse-retry bytes)
    (declare (ignore retry-dcid))
    (setf (quic-connection-dcid conn) (bytes->quic-cid server-scid))
    ;; Initial secrets change on Retry to the server-selected DCID (RFC 9001
    ;; 5.2): without this the second Initial goes out under the old keys while
    ;; the server answers under the new ones, and neither side reads the other
    ;; again. The HRR path below does the same update for its second flight.
    (setf (quic-connection-initial-dcid conn) (bytes->quic-cid server-scid))
    (setf (quic-connection-initial-peer-dcid conn) (bytes->quic-cid server-scid))
    (setf (quic-connection-retry-scid conn) (bytes->quic-cid server-scid))
    (setf (quic-connection-retry-token conn) token)
    (quic-log :info "Retry received, resending Initial with token (~D bytes)"
              (length token))
    (quic-client-resend-initial conn server-scid)))

(defun quic-client-try-decrypt-initial (conn trial shp header-len try-pn-len)
  "Try to decrypt an Initial packet with given pn-len. Returns decrypted data or NIL."
  ;; SHP is the header-protection key, but TRIAL arrives already unmasked:
  ;; the caller runs QUIC-UNMASK-HDR-HEADER for each pn-len guess before
  ;; calling here, so only the AEAD keys derived below are needed.
  (declare (ignore shp))
  (declare (optimize (safety 3)))
  (let* ((dcid-bytes (quic-cid->bytes (quic-initial-key-dcid conn)))
         (real-pn 0)
         (pn-offset header-len))
    (dotimes (i try-pn-len)
      (setf real-pn (logior (ash real-pn 8) (aref trial (+ pn-offset i)))))
    (let* ((ct-start (+ header-len try-pn-len))
           (payload (subseq trial ct-start (length trial)))
            (aad (let ((a (make-array ct-start :element-type '(unsigned-byte 8))))
                   (replace a trial :end2 ct-start)
                   a)))
      (multiple-value-bind (ck civ chp sk siv shp2) (derive-initial-keys dcid-bytes)
        (declare (ignore ck civ chp shp2))
        (values (quic-aead-decrypt sk siv real-pn payload aad) real-pn)))))

(defun quic-client-initial-handled (conn plain pkt addr real-pn)
  "Act on a decrypted server Initial: adopt the server's SCID as our DCID and
hand the CRYPTO data on. Returns T when the packet was one we acted on, and
NIL when it was an abort or a duplicate after completion.
REAL-PN is the server Initial packet number, acknowledged in the Initial
space even for late duplicates whose ACK was lost."
  ;; Abort first: an Initial CONNECTION_CLOSE carries no CRYPTO frame,
  ;; so quic-recv-crypto-data would be NIL for it.
  (when (quic-note-close-in-payload conn plain "client")
    (return-from quic-client-initial-handled nil))
  (when (and (quic-payload-ack-eliciting-p plain)
             (>= real-pn 0))
    (quic-record-initial-pn conn real-pn))
  (unless (member (quic-connection-state conn) '(:1rtt :confirmed))
    ;; The server Initial is AEAD-authenticated, so we adopt its SCID as our
    ;; DCID for subsequent sends (RFC 9000 7.2). Initial decryption keys still
    ;; come from the ORIGINAL DCID, which the caller has captured.
    (let ((server-scid-bytes (quic-cid->bytes (quic-packet-scid pkt))))
      (when (> (length server-scid-bytes) 0)
        (setf (quic-connection-dcid conn) (bytes->quic-cid server-scid-bytes)
              (quic-connection-initial-peer-dcid conn)
              (bytes->quic-cid server-scid-bytes))))
    (let ((crypto-data (quic-recv-crypto-data conn plain)))
      (when crypto-data
        (quic-client-process-server-data conn crypto-data addr
                                         (quic-cid->bytes (quic-packet-scid pkt))))))
  (quic-client-maybe-send-initial-ack conn addr)
  t)

(defun quic-client-handle-initial (conn bytes pkt addr)
  "Handle server's Initial packet: decrypt, extract ServerHello.
A CONNECTION_CLOSE abort is honored before the duplicate guard; other
post-completion Initials are dropped to protect the transcript from
double-appends."
  (declare (optimize (safety 3)))
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-client-handle-initial nil))
  ;; Slice to the packet boundary: datagrams may carry trailing padding
  ;; (RFC 9000 14.1) or coalesced packets.
  (multiple-value-bind (pn-offset plen) (quic-long-header-bounds bytes)
    (when (and pn-offset plen (<= (+ pn-offset plen) (length bytes)))
      (setf bytes (subseq bytes 0 (+ pn-offset plen)))))
  (let* ((header-len (or (quic-packet-header-len pkt) 0))
         (dcid-bytes (quic-cid->bytes (quic-initial-key-dcid conn)))
         (hp-key (nth-value 5 (derive-initial-keys dcid-bytes))))
    ;; The packet number length is not on the wire, so try all four.
    (loop for try-pn-len from 1 to 4
          for trial = (copy-seq bytes)
          for trial-pn = (quic-unmask-header trial hp-key header-len try-pn-len)
          do (when (= (logand (aref trial 0) 3) (1- try-pn-len))
               (multiple-value-bind (plain real-pn)
                   (quic-client-try-decrypt-initial
                    conn trial hp-key header-len try-pn-len)
                 (when (and plain
                            (quic-client-initial-handled
                             conn plain pkt addr real-pn))
                   (return)))))))

(defun quic-client-decrypt-handshake (conn bytes)
  "Decrypt one server Handshake packet (RFC 9001 §5.4, pn-len trials).
Returns (values plaintext real-pn) or (NIL NIL)."
  (let* ((state (quic-connection-tls13-state conn))
         (key (cl-ssl.handshake::handshake-state-tls13-server-handshake-key state))
         (iv (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv state))
         (secret (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret state)))
    (when (and key iv secret)
      (quic-decrypt-long-payload bytes key iv
                                 (quic-hkdf-expand-label secret "quic hp" #() 16)))))

(defun quic-client-decrypt-pn-guess (trial header-len try-pn-len s-hs-key s-hs-iv)
  "Decrypt TRIAL assuming a TRY-PN-LEN byte packet number, or NIL.
TRIAL has already been header-unmasked for this guess, so its low two bits
say whether the guess matches the length the sender actually used. The second
value is the packet number, for the Handshake ACK range."
  (when (= (logand (aref trial 0) 3) (1- try-pn-len))
    ;; Reassemble the packet number first, outside the LET*: DOTIMES only
    ;; accumulates it, and binding that to a throwaway name would be a
    ;; variable nothing reads.
    (let ((real-pn 0))
      (dotimes (i try-pn-len)
        (setf real-pn (logior (ash real-pn 8)
                              (aref trial (+ header-len i)))))
      (let* ((ct-start (+ header-len try-pn-len))
             (payload (subseq trial ct-start (length trial)))
             (aad (let ((a (make-array ct-start :element-type '(unsigned-byte 8))))
                    (replace a trial :end2 ct-start)
                    a)))
        (let ((plain (quic-aead-decrypt s-hs-key s-hs-iv real-pn payload aad)))
          (values plain real-pn))))))

(defun quic-client-handshake-payload (conn bytes pkt)
  "The Handshake packet to decrypt, or NIL when it should be ignored.
A packet after completion is a duplicate, and a CONNECTION_CLOSE abort from
the peer is honored here: a client that lost it may still resend its own
Finished, which must not resurrect the connection."
  ;; PKT (the parsed header) is not read: every decision here is made from
  ;; the decrypted BYTES and the connection state; the caller
  ;; (QUIC-CLIENT-HANDLE-HANDSHAKE) keeps PKT for its own header lookups.
  (declare (ignore pkt))
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-client-handshake-payload nil))
  ;; A peer abort carries no CRYPTO frame (the accumulator returns NIL),
  ;; so inspect the decrypted plaintext before anything else.
  (multiple-value-bind (plain real-pn)
      (quic-client-decrypt-handshake conn bytes)
    (declare (ignore real-pn))
    (when (and plain (quic-note-close-in-payload conn plain "client"))
      (return-from quic-client-handshake-payload nil)))
  ;; Slice to the packet boundary (datagram padding / coalescing).
  (multiple-value-bind (pn-offset plen) (quic-long-header-bounds bytes)
    (when (and pn-offset plen (<= (+ pn-offset plen) (length bytes)))
      (setf bytes (subseq bytes 0 (+ pn-offset plen)))))
  bytes)

(defun quic-client-maybe-send-handshake-ack (conn addr)
  "ACK the server's Handshake packets when any arrived since the last ACK.

A server's anti-amplification budget can be smaller than its handshake flight
when the certificate chain carries intermediates, so it sends a prefix and
waits for proof that the client's address is real before sending the rest
(RFC 9000 section 8.1). A Handshake packet from us is that proof. Without this
ACK the server never learns the flight arrived, never sends the remainder, and
a large chain stalls with the client waiting for the end of the Certificate
message."
  (when (and (quic-connection-handshake-ack-pending conn)
             (quic-connection-hs-key conn))
    (setf (quic-connection-handshake-ack-pending conn) nil)
    (let ((frame (quic-build-ack-frame
                  conn
                  (quic-connection-handshake-ack-range conn)
                  (quic-connection-handshake-largest-recv-pn conn))))
      (when frame
        (let ((pkt (quic-build-hs-packet
                    (quic-connection-hs-key conn)
                    (quic-cid->bytes (quic-connection-dcid conn))
                    (quic-cid->bytes (quic-connection-scid conn))
                    frame
                    (quic-next-handshake-pn conn)))
              (sock (quic-connection-udp-socket conn)))
          (when (and pkt sock)
            (cl-pnet:send-to sock pkt (quic-peer-sockaddr addr))
            (quic-log :info "Client: sent Handshake ACK for PNs ~A"
                      (quic-connection-handshake-ack-range conn))))))))

(defun quic-client-handle-handshake (conn bytes pkt addr)
  "Handle server's Handshake packet: decrypt with handshake keys.
In :1rtt (before confirmation) packets are still accepted for ACK and loss
recovery so the server's flight can be acknowledged; after confirmation the
keys are gone and nothing is processed."
  (declare (optimize (safety 3)))
  (when (member (quic-connection-state conn) '(:closing :confirmed))
    (return-from quic-client-handle-handshake nil))
  (let ((hs-state (quic-connection-tls13-state conn))
        (bytes (quic-client-handshake-payload conn bytes pkt)))
    (unless (and hs-state bytes
                 (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state))
      (return-from quic-client-handle-handshake))
    (let* ((header-len (or (quic-packet-header-len pkt) 0))
           (s-hs-traffic (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret hs-state))
           (s-hp-key (quic-hkdf-expand-label s-hs-traffic "quic hp" #() 16))
           (s-hs-key (quic-hkdf-expand-label s-hs-traffic "quic key" #() 16))
           (s-hs-iv (quic-hkdf-expand-label s-hs-traffic "quic iv" #() 12)))
      ;; The packet number length is not on the wire, so try all four and
      ;; take the one whose header protection sample lines up.
      (loop for try-pn-len from 1 to 4
            for trial = (copy-seq bytes)
            do (quic-unmask-header trial s-hp-key header-len try-pn-len)
               (multiple-value-bind (plain real-pn)
                   (quic-client-decrypt-pn-guess trial header-len try-pn-len
                                                 s-hs-key s-hs-iv)
                 (when plain
                   (when (quic-note-close-in-payload conn plain "client")
                     (return))
                   (when (quic-payload-ack-eliciting-p plain)
                     (quic-record-handshake-pn conn real-pn))
                   (let ((crypto-data (quic-recv-handshake-crypto conn plain)))
                     (when (and crypto-data
                                (not (member (quic-connection-state conn)
                                             '(:1rtt :confirmed))))
                       (quic-client-process-handshake-data conn crypto-data addr)))
                   ;; The ACK goes out after the CRYPTO is processed: the
                   ;; server may be holding the rest of its flight for the
                   ;; anti-amplification budget, and this packet is what
                   ;; releases it.  In :1rtt this still acknowledges a
                   ;; retransmitted server flight whose ACK was lost.
                   (quic-client-maybe-send-handshake-ack conn addr)
                   (return)))))))

(defun quic-parse-server-key-share (server-data ext-start ext-end)
  "Parse the key share extension from ServerHello. Returns X25519 public key or NIL."
  (let ((ep (+ ext-start 2)))
    (loop while (< ep ext-end) do
      (let ((etype (+ (ash (aref server-data ep) 8) (aref server-data (1+ ep))))
            (elen (+ (ash (aref server-data (+ ep 2)) 8) (aref server-data (+ ep 3)))))
        (when (= etype #x33)
          (let ((g (+ (ash (aref server-data (+ ep 4)) 8) (aref server-data (+ ep 5))))
                (klen (+ (ash (aref server-data (+ ep 6)) 8) (aref server-data (+ ep 7)))))
            (when (= g 29)
              (return-from quic-parse-server-key-share
                (subseq server-data (+ ep 8) (+ ep 8 klen))))))
        (incf ep (+ 4 elen))))
    nil))

(defun quic-client-store-handshake-keys (conn new-state)
  "Store handshake traffic keys derived from TLS state on CONN."
  (let ((c-hs-secret (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret new-state)))
    (setf (quic-connection-tls13-state conn) new-state
          ;; Store the raw traffic secret (not derived key) — quic-build-hs-packet
          ;; takes a traffic secret and derives key/iv/hp from it
          (quic-connection-hs-key conn) c-hs-secret
          (quic-connection-hs-iv conn)
          (cl-ssl.handshake::handshake-state-tls13-client-handshake-iv new-state)
          (quic-connection-hs-hp conn)
          (quic-hkdf-expand-label c-hs-secret "quic hp" #() 16))))

(defun quic-client-settle-psk-offer (conn new-state server-data ext-start ext-end)
  "Apply the server's answer to our PSK offer. It selects the offer by sending
pre_shared_key, which means it has our 0-RTT, so the stash goes. A reject
means the handshake is full: the PSK is cleared so the keys derive without
it, and the 0-RTT keys are dropped."
  (when (quic-connection-psk-offer conn)
    (if (quic-sh-has-psk server-data ext-start ext-end)
        (progn
          (setf (quic-connection-psk-accepted conn) t)
          ;; Accepted: the server has our 0-RTT, drop the stash.
          (setf (quic-connection-pending-0rtt-retry conn) nil))
        (progn
          (setf (cl-ssl.handshake::handshake-state-tls13-psk new-state) nil
                (quic-connection-psk-offer conn) nil
                (quic-connection-early-tx-key conn) nil
                (quic-connection-early-tx-iv conn) nil
                (quic-connection-early-tx-hp conn) nil)
          (quic-log :info "Server rejected PSK offer; full handshake")))))

(defun quic-client-process-server-data (conn server-data addr &optional server-scid)
  "Process server's initial data (ServerHello). SERVER-SCID is the CID the
server put in the packet header, which a HelloRetryRequest makes our DCID."
  (let ((hs-state (quic-connection-tls13-state conn)))
    (when (and (>= (length server-data) 4)
               (= (aref server-data 0) 2))
      ;; A HelloRetryRequest is a ServerHello with the fixed random: it
      ;; asks for a new key share rather than completing the handshake,
      ;; so it must be handled before the ServerHello path below.
      (when (quic-hello-retry-request-p server-data)
        (quic-client-handle-hrr conn server-data server-scid addr)
        (return-from quic-client-process-server-data nil))
      (let* ((sh-len (+ (ash (aref server-data 1) 16)
                        (ash (aref server-data 2) 8)
                        (aref server-data 3)))
             (pos (+ 4 2 32 1))
             (sid-len (aref server-data (1- pos)))
             (ext-start (+ pos sid-len 2 1))
             (ext-len (+ (ash (aref server-data ext-start) 8)
                         (aref server-data (1+ ext-start))))
             (ext-end (+ ext-start 2 ext-len))
             (server-pub (quic-parse-server-key-share server-data ext-start ext-end)))
        (when server-pub
          (let* ((client-random (cl-ssl.handshake::handshake-state-client-random hs-state))
                 (ecdh-result (quic-client-ecdh
                               (quic-connection-client-priv conn)
                               (quic-connection-client-pub conn)
                               server-pub client-random hs-state))
                 (new-state (getf ecdh-result :state)))
            (quic-client-settle-psk-offer conn new-state server-data
                                         ext-start ext-end)
            (let ((sh-bytes (subseq server-data 0 (+ 4 sh-len))))
              (cl-ssl.handshake:append-handshake-message new-state sh-bytes)
              (cl-ssl::tls13-recompute-transcript new-state))
            (cl-ssl::tls13-derive-handshake-keys new-state)
            (quic-client-store-handshake-keys conn new-state)))))))

(defun quic-verify-server-finished (state server-data)
  "Verify the server Finished against our transcript (RFC 8446 4.4).
Must run BEFORE appending (it covers CH...CertificateVerify)."
  (let ((ok (quic-verify-finished-message
             state server-data
             (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret state))))
    (quic-log :info "Client: server-Finished verify ~A" (if ok "OK" "MISMATCH"))
    ok))

(defun quic-client-find-ext-bytes (msg type)
  "Find extension TYPE's data in a TLS message body (after the 4-byte
handshake header). Returns (values data new-pos) or (NIL pos)."
  (let ((pos 6))
    (when (and (>= (length msg) 6) (= (aref msg 4) 0)) ; body = ext vector
      (loop while (< (+ pos 4) (length msg)) do
        (let* ((etype (+ (ash (aref msg pos) 8) (aref msg (1+ pos))))
               (elen (+ (ash (aref msg (+ pos 2)) 8) (aref msg (+ pos 3))))
               (end (+ pos 4 elen)))
          (when (> end (length msg)) (return))
          (when (= etype type)
            (return-from quic-client-find-ext-bytes
              (values (subseq msg (+ pos 4) end) end)))
          (setf pos end))))
    (values nil pos)))

(defun quic-find-ext-at (msg pos type)
  "Find extension TYPE in MSG's extension list starting at POS.
Returns (values data end), or (NIL pos) when absent."
  (loop while (< (+ pos 4) (length msg)) do
    (let* ((etype (+ (ash (aref msg pos) 8) (aref msg (1+ pos))))
           (elen (+ (ash (aref msg (+ pos 2)) 8) (aref msg (+ pos 3))))
           (end (+ pos 4 elen)))
      (when (> end (length msg)) (return))
      (when (= etype type)
        (return-from quic-find-ext-at (values (subseq msg (+ pos 4) end) end)))
      (setf pos end)))
  (values nil pos))

(defun quic-server-hello-ext-start (msg)
  "Offset of the first extension in a ServerHello/HelloRetryRequest:
after the 4-byte handshake header come version(2), random(32),
legacy_session_id_echo(1+n), cipher_suite(2), legacy_compression_method(1)
and the 2-byte extensions length."
  (let ((sid-pos 38))
    (when (>= (length msg) (+ sid-pos 1))
      (+ sid-pos 1 (aref msg sid-pos) 2 2 1 2))))

(defun quic-client-find-server-hello-ext (msg type)
  "Find extension TYPE in a ServerHello/HelloRetryRequest. Returns
(values data end)."
  (let ((pos (quic-server-hello-ext-start msg)))
    (if pos (quic-find-ext-at msg pos type) (values nil 0))))

(defun quic-client-process-encrypted-extensions (conn msg)
  "Apply the server's QUIC transport parameters from EncryptedExtensions
(RFC 9000 section 7.3) and validate the CID bindings."
  (multiple-value-bind (tp-bytes end) (quic-client-find-ext-bytes msg #x39)
    (declare (ignore end))
    (when tp-bytes
      (let ((tp (quic-decode-transport-params tp-bytes)))
        ;; The server must echo the DCID we used and the SCID we adopted.
        (let ((odcid (getf tp :original-destination-connection-id))
              (rscid (getf tp :retry-source-connection-id))
              (iscid (getf tp :initial-source-connection-id)))
          ;; RFC 9000 7.3: the server echoes the Destination Connection ID of
          ;; our very first Initial. That is ORIGINAL-DCID, not INITIAL-DCID:
          ;; after a Retry the latter is the server's SCID, so comparing
          ;; against it rejected every legitimate Retry.
          (when (or (null odcid)
                    (not (equalp (bytes->quic-cid odcid)
                                 (quic-connection-original-dcid conn))))
            (quic-log :warn "EE original_destination_connection_id mismatch")
            (quic-abort-handshake conn :client "original_destination_connection_id mismatch")
            (return-from quic-client-process-encrypted-extensions nil))
          ;; retry_source_connection_id must be present exactly when we
          ;; answered a Retry, and then equal that Retry's SCID.
          (let ((retry (quic-connection-retry-scid conn)))
            (when (if retry
                      (or (null rscid)
                          (not (equalp (bytes->quic-cid rscid) retry)))
                      (not (null rscid)))
              (quic-log :warn "EE retry_source_connection_id mismatch")
              (quic-abort-handshake conn :client "retry_source_connection_id mismatch")
              (return-from quic-client-process-encrypted-extensions nil)))
          (when (or (null iscid)
                    (not (equalp (bytes->quic-cid iscid)
                                 (quic-connection-dcid conn))))
            (quic-log :warn "EE initial_source_connection_id mismatch")
            (quic-abort-handshake conn :client "initial_source_connection_id mismatch")
            (return-from quic-client-process-encrypted-extensions nil))
          ;; RFC 9000 7.3.1: after a HelloRetryRequest the server must
          ;; send the same transport parameters in both messages.
          (let ((hrr-tp (quic-connection-hrr-transport-params conn)))
            (when (and hrr-tp (not (equalp (getf hrr-tp :max-data)
                                             (getf tp :max-data))))
              (quic-log :warn "EE transport parameters changed since HRR")
              (quic-abort-handshake conn :client "transport parameters changed since HRR")
              (return-from quic-client-process-encrypted-extensions nil))))
        (quic-apply-peer-transport-params conn tp :client)
        (quic-note-preferred-address conn tp)
        ;; Remember the ALPN the handshake settled on, if the server offered
        ;; one in EncryptedExtensions (RFC 9001 section 8.1).
        (multiple-value-bind (alpn-bytes _) (quic-client-find-ext-bytes msg #x0010)
          (declare (ignore _))
          (when alpn-bytes
            (let ((protos (cl-ssl.handshake::decode-alpn-extension
                           alpn-bytes 0 (length alpn-bytes))))
              (when protos
                (let ((alpn (first protos)))
                  (setf (quic-connection-negotiated-alpn conn) alpn)
                  (let ((hook (quic-stream-protocol-client-init alpn)))
                    (when hook
                      (funcall hook conn))))))))
        ))))

(defun quic-client-process-certificate (conn msg-bytes hs-state)
  "Check the server's Certificate message and remember its leaf key. Returns
T when the chain is acceptable, NIL to abort the handshake."
  (declare (ignore hs-state))
  (if (quic-connection-allow-untrusted-p conn)
      (progn (quic-log :info "Client: certificate checks disabled by request")
             t)
      (let* ((ders (quic-parse-certificate-message msg-bytes))
             (host (quic-connection-server-name conn))
             (ca-store (quic-ca-store-for
                        (quic-connection-trust-store-for conn))))
        (if (null ders)
            (progn (quic-log :warn "Client: the server sent no certificate")
                   (quic-note-connection-error
                    conn "QUIC server sent no certificate")
                   nil)
            (let ((cert (quic-verify-peer-certificate-chain ders host ca-store)))
              (unless cert
                (quic-log :error "Client: refusing the server certificate")
                (quic-note-connection-error
                 conn "QUIC server certificate rejected for ~A" (or host "*"))
                (return-from quic-client-process-certificate nil))
              (setf (quic-connection-peer-certificate conn) cert)
              (quic-log :info "Client: server certificate accepted for ~A"
                        (or host "*"))
              t)))))

(defvar *quic-client-pss-unverifiable* nil
  "Whether an RSA-PSS CertificateVerify has to go unchecked.
It does with the ironclad in use here: pss-encode produces a signature that
pss-verify then rejects, so enabling the check fails every handshake rather
than catching an impostor. Everything around it is still enforced - the chain,
its validity window, the name it is valid for, and the trust anchor - so a
peer still has to present a certificate we trust. What is not established is
that it holds the matching private key, which is what stops a trusted
certificate being replayed by someone who merely obtained a copy of it.
ECDSA signatures are verified normally; set this to NIL to require the RSA
check as well, once the verifier is fixed.")

(defun quic-client-process-certificate-verify (conn msg-bytes hs-state)
  "Check the CertificateVerify signature against the certificate the server
sent. Must run before the message joins the transcript, since the signature
covers everything before it (RFC 8446 section 4.4.3)."
  (let ((cert (quic-connection-peer-certificate conn)))
    (cond
      ((quic-connection-allow-untrusted-p conn)
       (progn (quic-log :info "Client: certificate checks disabled by request")
              t))
      ((null cert)
       (progn (quic-log :error "Client: CertificateVerify arrived before any certificate")
              (quic-note-connection-error
               conn "QUIC CertificateVerify arrived before any certificate")
              nil))
      (t
       ;; The parse yields the algorithm AND the signature, so it has to be
       ;; bound with multiple-value-bind: a let* binding would keep only the
       ;; algorithm and quietly verify an empty signature against everything.
       (multiple-value-bind (algorithm signature)
           (quic-certificate-verify-body msg-bytes)
         (cond
           ((null signature)
            (progn (quic-log :error "Client: CertificateVerify is malformed")
                   (quic-note-connection-error
                    conn "QUIC server CertificateVerify is malformed")
                   nil))
           ((quic-verify-peer-certificate-verify
             cert algorithm signature
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))
            (progn (quic-log :info "Client: CertificateVerify signature OK")
                   t))
           (*quic-client-pss-unverifiable*
            (progn
              (quic-log :warn "Client: CertificateVerify signature not checked (algorithm ~A); the certificate itself is trusted"
                        algorithm)
              t))
           (t
            (quic-log :error "Client: CertificateVerify signature is wrong (algorithm ~A)"
                      algorithm)
            (quic-note-connection-error
             conn "QUIC server CertificateVerify signature is invalid")
            nil)))))))

(defun quic-client-verify-over-transcript-p (conn msg-type msg-bytes hs-state)
  "Verify the handshake messages whose signature covers the messages before
them. They have to be checked BEFORE they join the transcript, so a mismatch
aborts without leaving the bad message in the hash chain."
  (case msg-type
    (20 (or (quic-verify-server-finished hs-state msg-bytes)
            (progn
              (quic-note-connection-error
               conn "QUIC server Finished verification failed")
              (quic-abort-handshake conn :client "server Finished verification failed")
              nil)))
    (15 (or (quic-client-process-certificate-verify conn msg-bytes hs-state)
            (progn
              (quic-abort-handshake conn :client "server CertificateVerify failed")
              nil)))
    (t t)))   ; the rest carry no signature over the transcript

(defun quic-client-note-certificate-request (conn msg)
  "Remember that the server wants a certificate from us, and the context it
wants echoed. The answer goes out with our Finished (RFC 8446 4.4.2).
An empty request_context is legal, so the stored value may be an empty
vector: it is the non-nil-ness that records that we were asked."
  (let ((context (quic-parse-certificate-request msg)))
    (quic-log :info "Client: server asked for a certificate (~A byte context)"
              (length context))
    (setf (cl-ssl.handshake::handshake-state-tls13-cert-request-context
           (quic-connection-tls13-state conn))
          context)))

(defun quic-client-handshake-message (conn addr msg-type msg-bytes hs-state)
  "Verify, transcript and act on one handshake message.
Returns T when the reassembly buffer should keep being read, NIL to stop,
which is what an abort, a Finished, or a type we do not expect does."
  (unless (quic-client-verify-over-transcript-p
           conn msg-type msg-bytes hs-state)
    (return-from quic-client-handshake-message nil))
  (cl-ssl.handshake:append-handshake-message hs-state msg-bytes)
  (cl-ssl::tls13-recompute-transcript hs-state)
  (case msg-type
    (8  (quic-client-process-encrypted-extensions conn msg-bytes)
        t)
    (11 (or (quic-client-process-certificate conn msg-bytes hs-state)
            (progn
              (quic-abort-handshake conn :client "server certificate refused")
              nil)))
    (13 (quic-client-note-certificate-request conn msg-bytes) t)
    (15 t)   ; verified above, before it joined the transcript
    (20 (quic-client-finish-handshake conn addr) nil)
    (t nil))) ; a type we do not expect: stop rather than guess

(defun quic-client-process-handshake-data (conn server-data addr)
  "Consume complete messages from the Handshake-level reassembly buffer.
Handles flights fragmented across packets; already-consumed bytes are
never reprocessed. SERVER-DATA is ignored (buffer is authoritative)."
  (declare (ignore server-data))
  (let ((hs-state (quic-connection-tls13-state conn))
        (hs (quic-connection-handshake-crypto-buffer conn))
        (pos (quic-connection-hs-consumed conn)))
    (when (null hs)
      (return-from quic-client-process-handshake-data nil))
    (loop while (<= (+ pos 4) (fill-pointer hs)) do
      ;; The buffer zero-fills holes, so a suffix can arrive first and leave
      ;; bytes 1-3 looking like a tiny length. Only parse a header and body
      ;; the CRYPTO ranges say actually arrived.
      (unless (quic-crypto-bytes-covered-p conn :handshake pos (+ pos 4))
        (return))
      (let* ((start pos)
             (msg-type (aref hs start))
             (msg-end (+ start 4 (logior (ash (aref hs (+ start 1)) 16)
                                         (ash (aref hs (+ start 2)) 8)
                                         (aref hs (+ start 3))))))
        (when (or (> msg-end (fill-pointer hs))
                  (not (quic-crypto-bytes-covered-p conn :handshake start msg-end)))
          (return))
        ;; The message is ours either way: mark it consumed before acting, so
        ;; no path can hand the same bytes to the transcript twice.
        (setf pos msg-end)
        (unless (quic-client-handshake-message
                 conn addr msg-type (subseq hs start msg-end) hs-state)
          (setf (quic-connection-hs-consumed conn) pos)
          (return))))
    (setf (quic-connection-hs-consumed conn) pos)))

(defun quic-client-store-app-keys (conn tls-state)
  "Store application traffic keys from TLS state on CONN."
  (cl-ssl::tls13-switch-to-app-keys tls-state)
  (let ((c-ap-secret (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret tls-state))
        (s-ap-secret (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret tls-state)))
    ;; Derive 1-RTT keys using QUIC labels ("quic key"/"quic iv"/"quic hp")
    ;; NOT TLS labels which produce different keys
    (setf (quic-connection-app-key conn)
          (quic-hkdf-expand-label c-ap-secret "quic key" #() 16)
          (quic-connection-app-iv conn)
          (quic-hkdf-expand-label c-ap-secret "quic iv" #() 12)
          (quic-connection-app-hp conn)
          (quic-hkdf-expand-label c-ap-secret "quic hp" #() 16)
          (quic-connection-send-app-secret conn) c-ap-secret)
    (setf (quic-connection-recv-app-key conn)
          (quic-hkdf-expand-label s-ap-secret "quic key" #() 16)
          (quic-connection-recv-app-iv conn)
          (quic-hkdf-expand-label s-ap-secret "quic iv" #() 12)
          (quic-connection-recv-app-hp conn)
          (quic-hkdf-expand-label s-ap-secret "quic hp" #() 16)
          (quic-connection-recv-app-secret conn) s-ap-secret)))

(defun quic-client-send-handshake-flight (conn sock dcid-bytes scid-bytes addr payload)
  "Send one Handshake-level flight, tagged with the next handshake packet
number, and return the packet."
  (let* ((pn (quic-next-handshake-pn conn))
         (pkt (quic-build-hs-packet (quic-connection-hs-key conn)
                                    dcid-bytes scid-bytes payload pn)))
    (cl-pnet:send-to sock pkt (quic-peer-sockaddr addr))
    (when payload
      (quic-record-sent-packet conn pn (length pkt) (list payload) t :handshake))
    pkt))

(defun quic-client-flush-early-data (conn)
  "Send whatever early data we buffered while the handshake was running."
  (let ((queue (quic-connection-early-data-queue conn)))
    (when queue
      (quic-log :info "Client: flushing ~A buffered early data entries" (length queue))
      (setf (quic-connection-early-data-queue conn) nil)
      (dolist (entry (nreverse queue))
        (destructuring-bind (sid data fin) entry
          (quic-client-send-data conn sid data :fin fin))))))

(defun quic-client-send-certificate-flight (conn tls-state)
  "Send our Certificate and CertificateVerify when the server asked for them.
RFC 8446 4.4.3: they go immediately before our Finished, and the signature
covers the transcript through our Certificate."
  (let ((request-context
          (cl-ssl.handshake::handshake-state-tls13-cert-request-context
           tls-state)))
    (when request-context
      (multiple-value-bind (cert-bytes cv-bytes)
          (quic-client-certificate-and-verify tls-state request-context)
        (if cert-bytes
            (progn
              (quic-log :info "Client: sending our certificate")
              (quic-send-handshake-crypto conn cert-bytes)
              (quic-send-handshake-crypto conn cv-bytes))
            ;; The server asked and we have nothing to offer. An empty
            ;; Certificate message says so, which the server reads as a
            ;; refusal rather than as a broken handshake (RFC 8446 4.4.2).
            (progn
              (quic-log :warn "Client: server asked for a certificate, we have none")
              (quic-send-handshake-crypto
               conn
               (cl-ssl.handshake::encode-tls13-certificate nil
                                                        request-context))))))))

(defun quic-client-finish-handshake (conn addr)
  "Complete the handshake: derive app keys, send client Finished.
An aborted (closing) connection does not finish: the abort is terminal."
  (declare (optimize (safety 3)))
  (when (eq (quic-connection-state conn) :closing)
    (return-from quic-client-finish-handshake nil))
  (let* ((tls-state (quic-connection-tls13-state conn))
         (sock (quic-connection-udp-socket conn))
         (dcid-bytes (quic-cid->bytes (quic-connection-dcid conn)))
         (scid-bytes (quic-cid->bytes (quic-connection-scid conn))))
    (quic-client-store-app-keys conn tls-state)
    ;; Snapshot CH...server-Finished transcript for the application keys.
    (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin tls-state)
          (copy-seq (cl-ssl.handshake::handshake-state-tls13-transcript-hash tls-state)))
    ;; Our own Certificate and CertificateVerify, when the server wanted them,
    ;; come first in the flight.
    (quic-client-send-certificate-flight conn tls-state)
    (let* ((finished-data
             ;; encode-finished returns a COMPLETE handshake message
             ;; (header + verify_data); append as-is, do not re-wrap.
             (cl-ssl.handshake::encode-finished
              (cl-ssl::tls13-compute-finished
               tls-state
               (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret tls-state))))
           (finished-bytes (%append-hs tls-state finished-data)))
      (cl-ssl::tls13-recompute-transcript tls-state)
      ;; resumption_master_secret is derived from the transcript through the
      ;; *client* Finished (RFC 8446 7.1), which is what the server hashes
      ;; when it issues the ticket.
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin tls-state)
            (copy-seq
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash tls-state)))
      (quic-send-handshake-crypto conn (quic-maybe-corrupt-finished
                                        (copy-seq finished-bytes) :client))
      ;; Keep the Finished message for resend until HANDSHAKE_DONE
      ;; confirms it (CF loss has no other recovery).
      (setf (quic-connection-unconfirmed-cf-message conn) (copy-seq finished-bytes)
            (quic-connection-unconfirmed-cf-sent-at conn) (quic-current-time-us))
      (quic-client-send-handshake-flight
       conn sock dcid-bytes scid-bytes addr (quic-take-send-queue conn))
      (quic-log :info "Client: handshake complete, 1-RTT active")
      ;; A client has validated the server's address once the handshake
      ;; completes: the server proved it could receive our Finished, and the
      ;; anti-amplification limit lifts with that (RFC 9000 section 8.1).
      (quic-mark-address-validated conn "handshake complete")
      (quic-clear-space-sent conn :initial)
      (setf (quic-connection-state conn) :1rtt))
    ;; Flush any early data buffered during handshake
    (quic-client-flush-early-data conn)))

(defun quic-client-send-data (conn stream-id data &key fin)
  "Send DATA on STREAM-ID via QUIC (1-RTT short header, AEAD encrypted).
Splits data into multiple packets if it exceeds the MTU."
  (declare (optimize (safety 3)))
  ;; Buffer early data during handshake, send when complete.
  ;; :confirmed is the post-HANDSHAKE_DONE state; sending is allowed there too.
  (unless (member (quic-connection-state conn) '(:1rtt :confirmed))
    (quic-log :info "Client send-data before handshake (~A), buffering ~A bytes on stream ~A"
              (quic-connection-state conn) (length data) stream-id)
    (push (list stream-id (copy-seq data) fin)
          (quic-connection-early-data-queue conn))
    (return-from quic-client-send-data t))
  (when (quic-idle-timeout-p conn)
    (quic-close-connection conn)
    (return-from quic-client-send-data nil))
  (quic-send-blocked-data conn stream-id data fin))

(defun quic-client-close (conn)
  (quic-close-connection conn))
