(in-package #:cl-pnet-quic)

;;; QUIC handshake via CRYPTO frames (RFC 9001) - pure CL, reuses cl-ssl TLS 1.3

(defstruct quic-transport-params
  max-idle-timeout
  max-udp-payload-size
  initial-max-data
  initial-max-stream-data-bidi-local
  initial-max-stream-data-bidi-remote
  initial-max-stream-data-uni
  initial-max-streams-bidi
  initial-max-streams-uni
  ack-delay-exponent
  max-ack-delay
  disable-active-migration
  active-connection-id-limit
  max-datagram-frame-size)   ; RFC 9220 section 3; NIL advertises no DATAGRAM

(defvar *quic-max-datagram-frame-size* 1350
  "max_datagram_frame_size we advertise (RFC 9220 section 3). This bounds the
DATAGRAM FRAME, type byte included, not the UDP datagram, so it is the packet
MTU we already use: anything larger could not leave in one packet anyway.")

(defvar *quic-max-udp-payload-size* 1350
  "max_udp_payload_size we advertise (RFC 9000 default is 65527; 1350 keeps
packets under common path MTUs).")


(defun default-transport-params ()
  (make-quic-transport-params
   :max-idle-timeout 30000
   :max-udp-payload-size *quic-max-udp-payload-size*
   :initial-max-data 1048576
   :initial-max-stream-data-bidi-local 1048576
   :initial-max-stream-data-bidi-remote 1048576
   :initial-max-stream-data-uni 1048576
   :initial-max-streams-bidi *quic-initial-max-streams-bidi*
   :initial-max-streams-uni *quic-initial-max-streams-uni*
   :ack-delay-exponent 8
   :max-ack-delay 25
   :disable-active-migration nil
   :active-connection-id-limit *quic-active-connection-id-limit*
   :max-datagram-frame-size *quic-max-datagram-frame-size*))

(defun quic-tp-emit-bytes (out bytes)
  "Push all BYTES onto OUT."
  (dotimes (i (length bytes))
    (vector-push-extend (aref bytes i) out)))

(defun quic-tp-put (out id value)
  "Append one transport parameter triple to OUT: varint id, varint length, value.
A value that is not already octets is a number and goes on the wire as a varint."
  (let ((val-bytes (if (typep value '(vector (unsigned-byte 8)))
                      value
                      (encode-varint value))))
    (quic-tp-emit-bytes out (encode-varint id))
    (quic-tp-emit-bytes out (encode-varint (length val-bytes)))
    (quic-tp-emit-bytes out val-bytes)))

(defun encode-transport-params (params &key orig-dcid reset-token initial-source-cid retry-scid preferred-address)
  "Encode QUIC transport parameters (RFC 9000 §18) as varint id + varint len + value.
IDs follow RFC 9000 §18.2 (0x01 max_idle_timeout, 0x03 max_udp_payload_size,
0x04 initial_max_data, 0x05/0x06/0x07 initial_max_stream_data_*,
0x08/0x09 initial_max_streams_*, 0x0a ack_delay_exponent, 0x0b max_ack_delay,
0x0c disable_active_migration, 0x0e active_connection_id_limit,
0x20 max_datagram_frame_size, RFC 9220 section 3).
Server-only parameters are emitted when provided: ORIG-DCID (0x00
original_destination_connection_id), RESET-TOKEN (0x02 stateless_reset_token,
16 bytes), INITIAL-SOURCE-CID (0x0f initial_source_connection_id),
RETRY-SCID (0x10 retry_source_connection_id, only after Retry)."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (flet ((put (id value)
             (quic-tp-put out id value)))
      (when orig-dcid (put #x00 orig-dcid))
      (put #x01 (quic-transport-params-max-idle-timeout params))
      (when reset-token (put #x02 reset-token))
      (put #x03 (quic-transport-params-max-udp-payload-size params))
      (put #x04 (quic-transport-params-initial-max-data params))
      (put #x05 (quic-transport-params-initial-max-stream-data-bidi-local params))
      (put #x06 (quic-transport-params-initial-max-stream-data-bidi-remote params))
      (put #x07 (quic-transport-params-initial-max-stream-data-uni params))
      (put #x08 (quic-transport-params-initial-max-streams-bidi params))
      (put #x09 (quic-transport-params-initial-max-streams-uni params))
      (put #x0a (quic-transport-params-ack-delay-exponent params))
      (put #x0b (quic-transport-params-max-ack-delay params))
      (when (quic-transport-params-disable-active-migration params)
        (put #x0c (make-array 0 :element-type '(unsigned-byte 8))))
      ;; NIL means "do not advertise"; the default parameters always set it.
      (let ((cid-limit (quic-transport-params-active-connection-id-limit params)))
        (when cid-limit (put #x0e cid-limit)))
      ;; RFC 9220 section 3: absent means the peer must not send DATAGRAM frames.
      (let ((dg (quic-transport-params-max-datagram-frame-size params)))
        (when (and dg (plusp dg)) (put #x20 dg)))
      (when initial-source-cid (put #x0f initial-source-cid))
      (when retry-scid (put #x10 retry-scid))
      ;; The preferred address is server-only and per-connection: the bytes are
      ;; built where the connection lives, not here.
      (when preferred-address (put #x0d preferred-address)))
    out))

(defparameter +quic-hrr-random+
  (make-array 32 :element-type '(unsigned-byte 8)
              :initial-contents
              '(#xCF #x21 #xAD #x74 #xE5 #x9A #x61 #x11 #xBE #x1D #x8C #x02 #x1E
                #x65 #xB8 #x91 #xC2 #xA2 #x11 #x16 #x7A #xBB #x8C #x5E #x07 #x9E
                #x09 #xE2 #xC8 #xA8 #x33 #x9C))
  "ServerHello.random that marks a HelloRetryRequest (RFC 8446 4.1.3).")

(defun quic-tls-group-id (curve)
  "TLS NamedGroup code for CURVE (RFC 8446 4.2.7)."
  (ecase curve
    (:x25519 #x001d)
    (:secp256r1 #x0017)
    (:secp384r1 #x0018)))

(defun quic-server-hello-random (msg)
  "ServerHello.random from handshake message MSG, or NIL if too short."
  (when (and (>= (length msg) 38) (= (aref msg 0) 2))
    (subseq msg 6 38)))

(defun quic-hello-retry-request-p (msg)
  "True when MSG is a HelloRetryRequest: a ServerHello whose random is the
RFC 8446 4.1.3 fixed value (RFC 9000 7.2)."
  (let ((random (quic-server-hello-random msg)))
    (and random (equalp random +quic-hrr-random+))))

(defun quic-build-key-share-ext (pub &optional (curve :x25519))
  "Build key_share extension for CURVE, offering one key share for it."
  (let* ((group (quic-tls-group-id curve))
         (key-ext (make-array (+ 2 2 2 (length pub)) :element-type '(unsigned-byte 8)))
         (pos 0)
         (entry-len (+ 2 2 (length pub))))
    (setf (aref key-ext 0) (ash entry-len -8)) (incf pos)
    (setf (aref key-ext pos) (logand entry-len #xFF)) (incf pos)
    (setf (aref key-ext pos) (ash group -8)
          (aref key-ext (1+ pos)) (logand group #xFF))
    (incf pos 2)
    (setf (aref key-ext pos) (ash (length pub) -8)) (incf pos)
    (setf (aref key-ext pos) (logand (length pub) #xFF)) (incf pos)
    (replace key-ext pub :start1 pos)
    ;; Exactly 4 header bytes plus the payload. Over-allocating here
    ;; appends stray zero bytes to the extension, and since pre_shared_key
    ;; must come last, those bytes desynchronise any parser walking the
    ;; extension list - which is why a PSK offer went unread.
    (let ((ext (make-array (+ 4 (length key-ext)) :element-type '(unsigned-byte 8))))
      (setf (aref ext 0) #x00 (aref ext 1) #x33)
      (setf (aref ext 2) (ash (length key-ext) -8))
      (setf (aref ext 3) (logand (length key-ext) #xFF))
      (replace ext key-ext :start1 4)
      ext)))

(defun quic-build-cookie-ext (cookie)
  "Build the TLS cookie extension (type 0x002c) carrying COOKIE."
  (let ((ext (make-array (+ 4 2 (length cookie)) :element-type '(unsigned-byte 8))))
    (setf (aref ext 0) #x00 (aref ext 1) #x2c
          (aref ext 2) (ash (+ 2 (length cookie)) -8)
          (aref ext 3) (logand (+ 2 (length cookie)) #xFF)
          (aref ext 4) (ash (length cookie) -8)
          (aref ext 5) (logand (length cookie) #xFF))
    (replace ext cookie :start1 6)
    ext))

(defun quic-build-supported-versions-ext ()
  "Build supported_versions extension (TLS 1.3) in ClientHello form:
1-byte versions length plus versions (02 03 04). RFC 8446 section 4.2.1."
  (let ((ext (make-array 7 :element-type '(unsigned-byte 8))))
    (setf (aref ext 0) #x00 (aref ext 1) #x2b
          (aref ext 2) #x00 (aref ext 3) #x03
          (aref ext 4) #x02 (aref ext 5) #x03 (aref ext 6) #x04)
    ext))

(defun quic-build-server-supported-versions-ext ()
  "Build supported_versions extension in ServerHello form (RFC 8446 §4.2.1):
bare selected_version (03 04) with NO length prefix. The ClientHello form
with a length prefix causes strict TLS stacks (e.g. GnuTLS) to abort with
decode_error."
  (let ((ext (make-array 6 :element-type '(unsigned-byte 8))))
    (setf (aref ext 0) #x00 (aref ext 1) #x2b
          (aref ext 2) #x00 (aref ext 3) #x02
          (aref ext 4) #x03 (aref ext 5) #x04)
    ext))

(defun quic-build-sig-algs-ext ()
  "Build signature_algorithms extension."
  (let ((ext (make-array 12 :element-type '(unsigned-byte 8))))
    (setf (aref ext 0) #x00 (aref ext 1) #x0d
          (aref ext 2) #x00 (aref ext 3) #x08
          (aref ext 4) #x00 (aref ext 5) #x06
          (aref ext 6) #x04 (aref ext 7) #x03
          (aref ext 8) #x08 (aref ext 9) #x04
          (aref ext 10) #x04 (aref ext 11) #x01)
    ext))

(defun quic-server-name-ext (name)
  "The TLS server_name extension (SNI) for NAME, or nothing when we have no
name to offer. RFC 9000 section 8.1.2 wants it sent, and it is what tells a
server which certificate to present when it hosts more than one.
The payload is a ServerNameList: a 2-byte length, then one entry of a
name_type byte (0 is host_name), a 2-byte length, and the name. Sending the
bare name instead is read as a name type, and the peer rejects it."
  (if (and name (plusp (length name)))
      (let* ((host (flexi-streams:string-to-octets name :external-format :ascii))
             (entry (quic-cat (vector 0)
                              (vector (ldb (byte 8 8) (length host))
                                      (ldb (byte 8 0) (length host)))
                              host))
             (data (quic-cat (vector (ldb (byte 8 8) (length entry))
                                  (ldb (byte 8 0) (length entry)))
                             entry)))
        (cl-ssl.handshake::encode-extension #x00 data))
      #()))

(defun quic-hello-extensions (pub tp-bytes &optional (alpn-protocols '("h3")) curve cookie)
  "Assemble ClientHello extensions: key-share, versions, sig-algs, ALPN, QUIC TP.
CURVE selects the key-share group (a HelloRetryRequest can ask for another)
and COOKIE, when given, is echoed from the HRR (RFC 8446 4.2.2). An empty
cookie is not sent at all: the extension is illegal without a value, and the
first ClientHello has nothing to echo."
  (quic-cat
               (quic-build-key-share-ext pub (or curve :x25519))
               (cl-ssl.handshake::encode-supported-groups-extension
                '(#x001d #x0017 #x0018))
               (quic-build-supported-versions-ext)
               (quic-build-sig-algs-ext)
               (cl-ssl.handshake::encode-alpn alpn-protocols)
               (if (and cookie (plusp (length cookie)))
                   (quic-build-cookie-ext cookie)
                   #())
               (cl-ssl.handshake::encode-extension #x39 tp-bytes)))

(defun quic-write-hello-body (random-bytes cipher-suite all-exts)
  "Emit ClientHello message (header plus body). Returns byte vector."
  (let* ((ext-len (length all-exts))
         (body-len (+ 2 32 1 2 2 1 1 2 ext-len))
         (out (make-array (+ 4 body-len) :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref out pos) 1)
    (setf pos (quic-emit-u24 out (1+ pos) body-len))
    (setf (aref out pos) #x03 (aref out (1+ pos)) #x03)
    (setf pos (+ pos 2))
    (replace out random-bytes :start1 pos)
    (setf pos (+ pos 32))
    (setf (aref out pos) 0)
    (setf pos (quic-emit-u16 out (1+ pos) 2))
    (setf pos (quic-emit-u16 out pos cipher-suite))
    (setf (aref out pos) 1 (aref out (1+ pos)) 0)
    (setf pos (quic-emit-u16 out (+ pos 2) ext-len))
    (replace out all-exts :start1 pos)
    out))

;;; --- 0-RTT: early secret, binder, early keys ---
;;; RFC 8446 §7.1 (early_secret, binder_key) and §4.2.11.2 (binder value).
;;; NOTE: binder_key = Derive-Secret(early_secret, "res binder", "") for
;;; ticket PSKs. cl-ssl's TCP client shortcut skips the "res binder" step;
;;; here we do the full derivation so binders verify against real peers.

(defun quic-early-secret (psk &optional (hash-type :sha256))
  "early_secret = HKDF-Extract(salt=0, psk)."
  (let ((hash-len (ecase hash-type (:sha256 32) (:sha384 48))))
    (cl-ssl.crypto:tls13-extract-secret
     (make-array hash-len :element-type '(unsigned-byte 8) :initial-element 0)
     psk hash-type)))

(defun quic-empty-hash (&optional (hash-type :sha256))
  "Transcript-Hash of the empty string."
  (let ((empty (make-array 0 :element-type '(unsigned-byte 8))))
    (ecase hash-type
      (:sha256 (cl-ssl.crypto:sha256 empty))
      (:sha384 (cl-ssl.crypto:sha384 empty)))))

(defun quic-binder-key (early-secret &optional (hash-type :sha256))
  "binder_key = Derive-Secret(early_secret, \"res binder\", \"\")."
  (cl-ssl.crypto:tls13-derive-traffic-secret
   early-secret "res binder" (quic-empty-hash hash-type) hash-type))

(defun quic-hash-bytes (data &optional (hash-type :sha256))
  "Hash DATA with the suite hash."
  (ecase hash-type
    (:sha256 (cl-ssl.crypto:sha256 data))
    (:sha384 (cl-ssl.crypto:sha384 data))))

(defun quic-hmac-bytes (key data &optional (hash-type :sha256))
  "HMAC DATA under KEY with the suite hash."
  (ecase hash-type
    (:sha256 (cl-ssl.crypto:hmac-sha256 key data))
    (:sha384 (cl-ssl.crypto:hmac-sha384 key data))))

(defun quic-binder-prefix-len (ch-len binder-len)
  "Length of the truncated ClientHello covered by the binder.
RFC 8446 §4.2.11.2: up to and including identities, excluding the
binders length (2) + binder length prefix (1) + binder value."
  (- ch-len 3 binder-len))

(defun quic-compute-binder (psk ch-prefix &optional (hash-type :sha256))
  "Compute the resumption binder over the truncated ClientHello."
  (let* ((early (quic-early-secret psk hash-type))
         (bkey (quic-binder-key early hash-type))
         (fkey (cl-ssl.crypto:tls13-compute-finished-key bkey hash-type)))
    (quic-hmac-bytes fkey (quic-hash-bytes ch-prefix hash-type) hash-type)))

(defun quic-verify-binder (psk ch-full binder &optional (hash-type :sha256))
  "Verify BINDER against CH-FULL (single-binder offer)."
  (let ((blen (length binder)))
    (when (> (length ch-full) (+ 3 blen))
      (let ((prefix (subseq ch-full 0 (quic-binder-prefix-len (length ch-full)
                                                             blen))))
        (cl-ssl.crypto::constant-time-equalp
         binder (quic-compute-binder psk prefix hash-type))))))

(defun quic-derive-early-keys (psk ch-bytes &optional (hash-type :sha256))
  "Derive 0-RTT keys from PSK and the full ClientHello.
Returns (values early-secret ce-secret key iv hp)."
  (let* ((early (quic-early-secret psk hash-type))
         (ce-secret (cl-ssl.crypto:tls13-derive-traffic-secret
                     early "c e traffic"
                     (quic-hash-bytes ch-bytes hash-type) hash-type)))
    (multiple-value-bind (key iv hp) (quic-derive-key-triple ce-secret)
      (values early ce-secret key iv hp))))

(defun quic-obfuscated-age (issue-time age-add)
  "Obfuscated ticket age in ms (RFC 8446 §4.2.11.1)."
  (let ((add (if (= (length age-add) 4)
                 (logior (ash (aref age-add 0) 24) (ash (aref age-add 1) 16)
                         (ash (aref age-add 2) 8) (aref age-add 3))
                 0)))
    (ldb (byte 32 0) (+ (* (- (get-universal-time) issue-time) 1000) add))))

(defun quic-hello-psk-exts (ticket obf-age hash-len)
  "Modes + early_data + placeholder pre_shared_key (must stay last)."
  (let ((zero-binder (make-array hash-len :element-type '(unsigned-byte 8)
                                 :initial-element 0))
        (empty (make-array 0 :element-type '(unsigned-byte 8))))
    (quic-cat
     (cl-ssl.handshake::encode-psk-key-exchange-modes-extension '(#x01))
     (cl-ssl.handshake::encode-extension #x2A empty)
     (cl-ssl.handshake::encode-pre-shared-key-extension-client
      (list (list ticket obf-age)) (list zero-binder)))))

(defun quic-patch-binder (ch-bytes binder)
  "Overwrite the trailing placeholder binder with the real value."
  (replace ch-bytes binder :start1 (- (length ch-bytes) (length binder)))
  ch-bytes)

(defun quic-psk-extension-set (conn psk-offer offer-modes curve cookie pub
                              tp-bytes hash-len)
  "The extension set for a ClientHello, including the PSK bits when this is an
offer. A retried ClientHello (COOKIE non-nil) never offers a PSK: the server
may already have used early data, so resumption cannot be assumed."
  (let ((base-exts (quic-cat (quic-server-name-ext
                              (quic-connection-server-name conn))
                            (quic-hello-extensions pub tp-bytes
                                                  (quic-connection-alpn-protocols conn)
                                                  curve
                                                  cookie))))
    (cond ((and psk-offer (not cookie))
           (quic-cat base-exts
                     (quic-hello-psk-exts
                      (getf psk-offer :ticket)
                      (quic-obfuscated-age
                       (or (getf psk-offer :received-at)
                           (getf psk-offer :issue-time)
                           (get-universal-time))
                       (getf psk-offer :age-add))
                      hash-len)))
          (offer-modes
           (quic-cat base-exts
                     (cl-ssl.handshake::encode-psk-key-exchange-modes-extension
                      '(#x01))))
          (t base-exts))))

(defun quic-build-client-hello (conn transport-params &key psk-offer offer-modes curve cookie)
  "Build ClientHello for QUIC (CRYPTO data).
PSK-OFFER is a plist (:ticket :psk :age-add :issue-time) for resumption.
OFFER-MODES advertises psk_key_exchange_modes without an offer (lets
servers issue tickets for future resumption).
CURVE and COOKIE serve the second ClientHello after a HelloRetryRequest:
the curve is the group the server asked for, and the cookie must be echoed
(RFC 8446 4.1.4). A retried ClientHello never offers a PSK: the server may
already have used early data, so resumption cannot be assumed.
Returns (values ch-bytes priv pub random early-secret-or-nil)."
  (multiple-value-bind (priv pub) (cl-ssl.crypto:ecdh-generate-key (or curve :x25519))
    (let* ((tp-bytes (encode-transport-params
                      (or transport-params (default-transport-params))
                      :initial-source-cid (quic-cid->bytes
                                           (quic-connection-scid conn))))
           (random-bytes (cl-ssl.crypto:generate-random-bytes 32))
           (hash-len 32)
           (all-exts (quic-psk-extension-set conn psk-offer offer-modes curve
                                              cookie pub tp-bytes hash-len))
           (ch (quic-write-hello-body random-bytes #x1301 all-exts)))
      (if (and psk-offer (not cookie))
          (let* ((psk (getf psk-offer :psk))
                 (binder (quic-compute-binder
                          psk (subseq ch 0 (quic-binder-prefix-len (length ch)
                                                                  hash-len)))))
            (quic-patch-binder ch binder)
            (values ch priv pub random-bytes (quic-early-secret psk)))
          (values ch priv pub random-bytes nil)))))

(defun quic-build-server-hello (conn client-hello transport-params)
  "Build ServerHello response for QUIC (stub)."
  (declare (ignore conn client-hello))
  (let* ((tp-bytes (encode-transport-params (or transport-params (default-transport-params))))
         (sh-state (cl-ssl.handshake::init-handshake-state))
         (random-bytes (make-array 32 :element-type '(unsigned-byte 8) :initial-contents
                                   (loop for i below 32 collect (random 256))))
         (cipher-suite #x1301))
    ;; TP-BYTES is encoded and dropped: transport parameters ride in
    ;; ENCRYPTED_EXTENSIONS on the real path (QUIC-SERVER-BUILD-HELLO-EE),
    ;; never in ServerHello, and this function is the echo stub. SH-STATE is
    ;; unused for the same reason - the body is written by hand below.
    (declare (ignore sh-state tp-bytes))
    ;; ServerHello: type=2, legacy_version=0x0303, random(32), session_id_len=0,
    ;; cipher_suite=0x1301, compression=0
    (let* ((body-len (+ 2 32 1 2 1))
           (out (make-array (+ 4 body-len) :element-type '(unsigned-byte 8)))
           (pos 0))
      (setf (aref out pos) 2) (incf pos)
      (setf (aref out pos) (logand (ash body-len -16) #xFF)) (incf pos)
      (setf (aref out pos) (logand (ash body-len -8) #xFF)) (incf pos)
      (setf (aref out pos) (logand body-len #xFF)) (incf pos)
      (setf (aref out pos) #x03) (incf pos)
      (setf (aref out pos) #x03) (incf pos)
      (dotimes (i 32) (setf (aref out (+ pos i)) (aref random-bytes i)))
      (incf pos 32)
      (setf (aref out pos) 0) (incf pos)
      (setf (aref out pos) (logand (ash cipher-suite -8) #xFF)) (incf pos)
      (setf (aref out pos) (logand cipher-suite #xFF)) (incf pos)
      (setf (aref out pos) 0) (incf pos)
      out)))

(defun quic-handle-client-hello (conn client-hello-bytes)
  "Process ClientHello from client CRYPTO, return ServerHello bytes or NIL."
  ;; For stub, just echo ServerHello
  (quic-build-server-hello conn client-hello-bytes nil))

(defun quic-handshake-complete-p (conn)
  "Check if QUIC handshake is complete (both sides have exchanged Finished)."
  (eq (quic-connection-state conn) :1rtt))

(defun quic-handshake-do (conn role)
  "Perform QUIC handshake for ROLE :client/:server. Returns t if completed."
  (case role
    (:client
     (multiple-value-bind (ch-bytes client-random)
         (quic-build-client-hello conn nil)
       ;; Store client-random on the connection for later use
       (setf (quic-connection-handshake-state conn) client-random)
       (quic-send-crypto-data conn ch-bytes)
       (setf (quic-connection-state conn) :handshake)
       t))
    (:server
     (setf (quic-connection-state conn) :handshake)
     t)))

;;; --- Real TLS 1.3 ClientHello parser (RFC 8446 + RFC 9001) ---
;;;
;;; Parses a raw TLS ClientHello handshake message (with the 4-byte TLS
;;; handshake header) carried in a QUIC CRYPTO frame. Returns a plist of
;;; fields needed to drive a real TLS 1.3 server handshake: :client-random,
;;; :cipher-suites, :key-shares, :sig-algs, :alpn, :quic-tp-bytes,
;;; :supported-versions. The current stub quic-handle-client-hello is unchanged;
;;; this parser is a building block for the future real server flight.

(defun quic-parse-ext-supported-versions (ch-bytes pos edata-end)
  "SupportedVersions in ClientHello form: a 1-byte versions length (RFC 8446
4.2.1) and then 2-byte versions - not the 2-byte length the other vector
extensions use. Skipping two read every version two bytes late and turned the
last entry into a length error, which is how our own ClientHello failed its
own parser once lengths were checked."
  (require-bytes ch-bytes pos 1 "supported versions length")
  (let* ((list-len (aref ch-bytes pos))
         (q (1+ pos))
         (list-end (+ q list-len))
         (result '()))
    (when (> list-end edata-end)
      (error 'quic-frame-error :reason "supported versions run past extension end"))
    (loop while (< q list-end) do
      (let ((end (require-bytes ch-bytes q 2 "supported version")))
        (when (> end list-end)
          (error 'quic-frame-error :reason "supported version runs past versions end"))
        (push (+ (ash (aref ch-bytes q) 8) (aref ch-bytes (1+ q))) result)
        (setf q end)))
    (nreverse result)))

(defun quic-parse-ext-key-share (ch-bytes pos edata-end)
  (let ((q (+ pos 2)) result)
    (loop while (< q edata-end) do
      (require-bytes ch-bytes q 4 "key share entry")
      (let* ((g (+ (ash (aref ch-bytes q) 8) (aref ch-bytes (1+ q))))
             (klen (+ (ash (aref ch-bytes (+ q 2)) 8) (aref ch-bytes (+ q 3))))
             (kstart (+ q 4))
             (kend (require-bytes ch-bytes kstart klen "key share key")))
        (when (> kend edata-end)
          (error 'quic-frame-error :reason "key share runs past extension end"))
        (push (cons g (subseq ch-bytes kstart kend)) result)
        (setf q kend)))
    (nreverse result)))

(defun quic-parse-ext-sig-algs (ch-bytes pos edata-end)
  (let ((q (+ pos 2)) result)
    (loop while (< q edata-end) do
      (let ((end (require-bytes ch-bytes q 2 "signature scheme")))
        (when (> end edata-end)
          (error 'quic-frame-error :reason "signature scheme runs past extension end"))
        (push (+ (ash (aref ch-bytes q) 8) (aref ch-bytes (1+ q))) result)
        (setf q end)))
    (nreverse result)))

(defun quic-parse-ext-alpn (ch-bytes pos edata-end)
  (let ((q (+ pos 2)) result)
    (loop while (< q edata-end) do
      (require-bytes ch-bytes q 1 "ALPN length")
      (let* ((plen (aref ch-bytes q))
             (start (1+ q))
             (end (require-bytes ch-bytes start plen "ALPN protocol")))
        (when (> end edata-end)
          (error 'quic-frame-error :reason "ALPN entry runs past extension end"))
        (push (subseq ch-bytes start end) result)
        (setf q end)))
    (nreverse result)))

(defun quic-parse-cipher-suites (ch-bytes from to)
  "Parse cipher suites from CH-BYTES between FROM and TO. Returns list of suite IDs."
  (let ((result '()))
    (loop for q from from below to by 2 do
      (let ((end (require-bytes ch-bytes q 2 "cipher suite")))
        (when (> end to)
          (error 'quic-frame-error :reason "cipher suite runs past cipher suites end"))
        (push (+ (ash (aref ch-bytes q) 8) (aref ch-bytes (1+ q))) result)))
    (nreverse result)))

(defun quic-parse-ext-server-name (ch-bytes pos end)
  "The host_name in a server_name extension body, or NIL.
The body is a 2-byte list length followed by entries of name_type, a 2-byte
length and the name.  RFC 6066 permits one name per type; the first
host_name is the one to use."
  (let ((p (+ pos 2))
        (name nil))
    (loop while (< (+ p 3) end)
          do (let ((type (aref ch-bytes p))
                   (len (+ (ash (aref ch-bytes (+ p 1)) 8)
                           (aref ch-bytes (+ p 2)))))
               (incf p 3)
               (when (> (+ p len) end)
                 (return))
               (when (and (= type 0) (null name))
                 (setf name (flexi-streams:octets-to-string
                             (subseq ch-bytes p (+ p len))
                             :external-format :utf-8)))
               (incf p len)))
    name))

(defun quic-parse-ch-extensions (ch-bytes ext-start ext-end)
  "Parse ClientHello extensions. Returns plist with :key-shares :sig-algs :alpn :quic-tp-bytes :supported-versions :pre-shared-key :early-data-offered :server-name."
  (let ((key-shares '()) (sig-algs '()) (alpn '())
        (quic-tp-bytes nil) (supported-versions '())
        (psk-bytes nil) (early-data-offered nil)
        (server-name nil)
        (supported-groups nil)
        (pos ext-start))
    (loop while (< pos ext-end) do
      (when (> (+ pos 3) (length ch-bytes)) (return))
      (let* ((etype (+ (ash (aref ch-bytes pos) 8) (aref ch-bytes (1+ pos))))
             (elen (+ (ash (aref ch-bytes (+ pos 2)) 8) (aref ch-bytes (+ pos 3))))
             (edata-end (+ pos 4 elen)))
        ;; The extension's own length is peer-controlled: without this an
        ;; entry near the end reads past the message into whatever follows,
        ;; and a mid-message suffix parsed as a whole ClientHello turns its
        ;; bytes into a forty-kilobyte length (index 39444, chromium).
        (when (> edata-end (length ch-bytes))
          (error 'quic-frame-error :reason "extension runs past ClientHello end"))
        (incf pos 4)
        (cond
          ((= etype #x2b) (setf supported-versions (quic-parse-ext-supported-versions ch-bytes pos edata-end)))
          ((= etype #x33) (setf key-shares (quic-parse-ext-key-share ch-bytes pos edata-end)))
          ((= etype #x400) (setf sig-algs (quic-parse-ext-sig-algs ch-bytes pos edata-end)))
          ((= etype #x10) (setf alpn (quic-parse-ext-alpn ch-bytes pos edata-end)))
          ((= etype #x39) (setf quic-tp-bytes (subseq ch-bytes pos edata-end)))
          ((= etype #x29) (setf psk-bytes (subseq ch-bytes pos edata-end)))
          ((= etype #x2a) (setf early-data-offered t))
          ((= etype #x0a)
           (when (< edata-end (+ pos 2))
             (error 'quic-frame-error :reason "supported_groups length is truncated"))
           (let* ((list-len (+ (ash (aref ch-bytes pos) 8)
                               (aref ch-bytes (1+ pos))))
                  (q (+ pos 2))
                  (list-end (+ q list-len)))
             (when (or (/= list-len (* 2 (floor list-len 2)))
                       (> list-end edata-end))
               (error 'quic-frame-error
                      :reason "supported_groups list runs past extension end"))
             (loop while (< q list-end) do
               (let ((end (require-bytes ch-bytes q 2 "supported group")))
                 (push (+ (ash (aref ch-bytes q) 8) (aref ch-bytes (1+ q)))
                       supported-groups)
                 (setf q end)))
             (setf supported-groups (nreverse supported-groups))))
          ((= etype #x00) (setf server-name
                               (quic-parse-ext-server-name ch-bytes pos edata-end))))
        (setf pos edata-end)))
    (list :key-shares key-shares :sig-algs sig-algs :alpn alpn
          :quic-tp-bytes quic-tp-bytes :supported-versions supported-versions
          :pre-shared-key psk-bytes :early-data-offered early-data-offered
          :server-name server-name :supported-groups supported-groups)))

(defun quic-ch-split (ch-bytes)
  "Split ClientHello into random, session-id, cipher and extension ranges.
Returns (values random-bytes session-id cs-start cs-end ext-start ext-end).
Every length is peer-controlled, so each step checks its bytes first: a
truncated or garbage message signals a clean frame error instead of reading
past the buffer."
  (require-bytes ch-bytes 0 39 "ClientHello prefix")
  (let* ((random-bytes (subseq ch-bytes 6 38))
         (sid-len (aref ch-bytes 38))
         (sid-end (require-bytes ch-bytes 39 sid-len "session id")))
    (require-bytes ch-bytes sid-end 2 "cipher suites length")
    (let* ((cs-len (+ (ash (aref ch-bytes sid-end) 8)
                      (aref ch-bytes (1+ sid-end))))
           (cs-end (require-bytes ch-bytes (+ sid-end 2) cs-len "cipher suites")))
      (require-bytes ch-bytes cs-end 1 "compression methods length")
      (let* ((comp-len (aref ch-bytes cs-end))
             (comp-end (require-bytes ch-bytes (1+ cs-end) comp-len "compression methods")))
        (require-bytes ch-bytes comp-end 2 "extensions length")
        (let* ((ext-len (+ (ash (aref ch-bytes comp-end) 8)
                           (aref ch-bytes (1+ comp-end))))
               (ext-start (+ comp-end 2))
               (ext-end (require-bytes ch-bytes ext-start ext-len "extensions")))
          (values random-bytes
                  (subseq ch-bytes 39 sid-end)
                  (+ sid-end 2) cs-end
                  ext-start ext-end))))))

(defun quic-parse-client-hello (ch-bytes)
  (multiple-value-bind (random-bytes sid cs-start cs-end ext-start ext-end)
      (quic-ch-split ch-bytes)
    (let ((exts (quic-parse-ch-extensions ch-bytes ext-start ext-end)))
      (list :client-random random-bytes
            :session-id sid
            :cipher-suites (nreverse (quic-parse-cipher-suites ch-bytes cs-start cs-end))
            :key-shares (getf exts :key-shares)
            :sig-algs (getf exts :sig-algs)
            :alpn (getf exts :alpn)
            :quic-tp-bytes (getf exts :quic-tp-bytes)
            :pre-shared-key (getf exts :pre-shared-key)
            :early-data-offered (getf exts :early-data-offered)
            :server-name (getf exts :server-name)
            :supported-groups (getf exts :supported-groups)
            :supported-versions (getf exts :supported-versions)))))

(defun quic-sh-has-psk (server-data ext-start ext-end)
  "T if ServerHello extensions select a PSK (pre_shared_key, type 0x29)."
  (let ((ep (+ ext-start 2))
        (found nil))
    (loop while (< ep ext-end) do
      (when (> (+ ep 3) (length server-data)) (return))
      (let ((etype (+ (ash (aref server-data ep) 8) (aref server-data (1+ ep))))
            (elen (+ (ash (aref server-data (+ ep 2)) 8)
                     (aref server-data (+ ep 3)))))
        (when (= etype #x29) (setf found t) (return))
        (incf ep (+ 4 elen))))
    found))

(defun quic-negotiate-cipher-suite (parsed)
  "Select a TLS 1.3 cipher suite from the client's offer."
  (cond ((member #x1301 (getf parsed :cipher-suites)) #x1301)
        ((member #x1302 (getf parsed :cipher-suites)) #x1302)
        ((member #x1303 (getf parsed :cipher-suites)) #x1303)
        (t (error "No supported TLS 1.3 cipher suite offered"))))

(defun quic-client-x25519-share (parsed)
  "Fetch the client's X25519 public share, or signal."
  (cdr (or (assoc 29 (getf parsed :key-shares) :test #'=)
           (error "Client did not offer an X25519 (group 29) key share"))))

(defun quic-init-ecdh-state (cipher-suite hash-type client-pub client-random
                             priv pub shared client-payload)
  "Build primed cl-ssl handshake-state for the server ECDH."
  (let ((state (cl-ssl.handshake::init-handshake-state)))
    (setf (cl-ssl.handshake::handshake-state-cipher-suite state) cipher-suite
          (cl-ssl.handshake::handshake-state-tls13-hash-type state) hash-type
          (cl-ssl.handshake::handshake-state-tls13-peer-key-share state) client-pub
          (cl-ssl.handshake::handshake-state-client-random state) client-random
          (cl-ssl.handshake::handshake-state-shared-secret state) shared
          (cl-ssl.handshake::handshake-state-tls13-key-share-private state) priv
          (cl-ssl.handshake::handshake-state-tls13-key-share-public state) pub)
    ;; Append ClientHello to transcript for key derivation.
    (cl-ssl.handshake:append-handshake-message state client-payload)
    (cl-ssl::tls13-recompute-transcript state)
    state))

(defun quic-client-offered-curve-p (parsed curve)
  "True when the client's ClientHello carries a key share for CURVE.
A client may offer several groups at once - aioquic offers P-256, P-384,
X25519 and X448 together - so this has to look for a group we support
rather than take the first entry in the list."
  (and (find (quic-tls-group-id curve) (getf parsed :key-shares)
             :key #'car :test #'=)
       t))

(defun quic-build-hello-retry-request (conn client-random &key cookie)
  "Build a HelloRetryRequest asking for an X25519 key share (RFC 8446
4.1.4). RANDOM-CHOICE is the client's; the ServerHello.random field is the
fixed HRR value. The QUIC transport parameters ride along so the client can
check they do not change later (RFC 9000 7.3.1)."
  ;; The HRR's ServerHello.random is the fixed +quic-hrr-random+ (RFC 8446
  ;; 4.1.4), so the client's own 32 bytes play no part here. Declared at the
  ;; function's scope: a declaration inside LET* cannot cover a lambda list
  ;; variable, and the compiler says so.
  (declare (ignore client-random))
  (let* ((group-ext (let ((e (make-array 6 :element-type '(unsigned-byte 8))))
                      (setf (aref e 0) #x00 (aref e 1) #x33
                            (aref e 2) #x00 (aref e 3) #x02
                            (aref e 4) #x00 (aref e 5) #x1d)
                      e))
         (sv-ext (quic-build-server-supported-versions-ext))
         (tp-ext (cl-ssl.handshake::encode-extension
                  #x39 (encode-transport-params
                        (default-transport-params)
                        :initial-source-cid (quic-cid->bytes
                                             (quic-connection-scid conn)))))
         (exts (if cookie
                   (quic-cat group-ext sv-ext (quic-build-cookie-ext cookie) tp-ext)
                   (quic-cat group-ext sv-ext tp-ext)))
         (ext-len (length exts))
         ;; ServerHello body: version(2) random(32) session_id(1+0)
         ;; cipher_suite(2) legacy_compression_method(1) extensions(2+len).
         ;; Note the compression method is a single byte here, unlike the
         ;; ClientHello's length-prefixed list.
         (body-len (+ 2 32 1 2 2 1 2 ext-len))
         (out (make-array (+ 4 body-len) :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref out pos) 2)
    (setf pos (quic-emit-u24 out (1+ pos) body-len))
    (setf (aref out pos) #x03 (aref out (1+ pos)) #x03)
    (setf pos (+ pos 2))
    (replace out +quic-hrr-random+ :start1 pos)
    (setf pos (+ pos 32))
    (setf (aref out pos) 0)
    ;; Empty legacy_session_id: the HRR is not the final ServerHello, so
    ;; there is no resumption session to echo (RFC 8446 4.1.4).
    (setf pos (quic-emit-u16 out (1+ pos) 0))
    (setf pos (quic-emit-u16 out pos #x1301))
    (setf (aref out pos) 0)
    (setf pos (quic-emit-u16 out (1+ pos) ext-len))
    (replace out exts :start1 pos)
    out))

(defun quic-hrr-transcript-payload (ch1 hrr ch2)
  "Transcript bytes for a retried handshake: message_hash(CH1), then the
HelloRetryRequest, then the second ClientHello (RFC 8446 4.4.1). CH1 and
HRR must already be the exact handshake messages that were sent/received."
  (let* ((ch1-hash (ironclad-unsafe:digest-sequence :sha256 ch1))
         (hash-len (length ch1-hash))
         (header (vector #xFE (ldb (byte 8 16) hash-len)
                         (ldb (byte 8 8) hash-len) (ldb (byte 8 0) hash-len))))
    (quic-cat header ch1-hash hrr ch2)))

(defun quic-server-ecdh (parsed client-payload)
  "Server-side ECDHE: agree with client share, prime handshake state.
Returns a plist with :state, :shared-secret, :hash-type, :client-random
and :client-pub."
  (let* ((cipher-suite (quic-negotiate-cipher-suite parsed))
         (hash-type (cl-ssl::tls13-suite-hash-type cipher-suite))
         (client-pub (quic-client-x25519-share parsed))
         (client-random (getf parsed :client-random)))
    (multiple-value-bind (priv pub)
        (cl-ssl.crypto:ecdh-generate-key :x25519)
      (let ((shared (cl-ssl.crypto:ecdh-agree priv client-pub :x25519)))
        (list :state (quic-init-ecdh-state cipher-suite hash-type client-pub
                                           client-random priv pub shared
                                           client-payload)
              :shared-secret shared
              :hash-type hash-type
              :client-random client-random
              :client-pub client-pub)))))

(defun quic-client-ecdh (client-priv client-pub server-pub client-random existing-state)
  "Set up client-side TLS 1.3 handshake state with ECDH shared secret.
   Uses EXISTING-STATE (which has the ClientHello transcript) as the base."
  ;; CLIENT-RANDOM is passed for signature symmetry with the other
  ;; handshake builders; the state already carries it (the caller read it
  ;; out of that very state). No local cipher-suite bookkeeping either:
  ;; the handshake keys are derived from EXISTING-STATE by
  ;; TLS13-DERIVE-HANDSHAKE-KEYS after this returns.
  (declare (ignore client-random))
  (let* ((shared (cl-ssl.crypto:ecdh-agree client-priv server-pub :x25519))
         (state existing-state))
    (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share state)
          server-pub
          (cl-ssl.handshake::handshake-state-shared-secret state) shared
          (cl-ssl.handshake::handshake-state-tls13-key-share-private state)
          client-priv
          (cl-ssl.handshake::handshake-state-tls13-key-share-public state)
          client-pub)
    (list :state state :shared-secret shared)))

(defun quic-build-server-hello-body (server-pub server-random &key session-id psk-accepted)
  "Build ServerHello handshake message bytes. SESSION-ID (octet vector) is echoed from the client's ClientHello per RFC 8446 §4.1.3. PSK-ACCEPTED adds the pre_shared_key extension."
  (let* ((sid (or session-id (make-array 0 :element-type '(unsigned-byte 8))))
          (sid-len (length sid))
          (sv-ext (quic-build-server-supported-versions-ext))
         (ks-ext (make-array 40 :element-type '(unsigned-byte 8))))
    (setf (aref ks-ext 0) #x00 (aref ks-ext 1) #x33
          (aref ks-ext 2) #x00 (aref ks-ext 3) #x24
          (aref ks-ext 4) #x00 (aref ks-ext 5) #x1d
          (aref ks-ext 6) #x00 (aref ks-ext 7) #x20)
    (replace ks-ext server-pub :start1 8)
    (let* ((psk-ext (when psk-accepted
                      (cl-ssl.handshake::encode-pre-shared-key-extension-server 0)))
           (all-exts (if psk-ext
                         (quic-cat sv-ext ks-ext psk-ext)
                         (quic-cat sv-ext ks-ext)))
           (ext-len (length all-exts))
           (body-len (+ 2 32 1 sid-len 2 1 2 ext-len))
           (sh-body (make-array body-len :element-type '(unsigned-byte 8)))
           (pos 0))
      (setf (aref sh-body pos) #x03 (aref sh-body (1+ pos)) #x03) (incf pos 2)
      (replace sh-body server-random :start1 pos) (incf pos 32)
      (setf (aref sh-body pos) sid-len) (incf pos)
      (replace sh-body sid :start1 pos) (incf pos sid-len)
      (setf (aref sh-body pos) #x13 (aref sh-body (1+ pos)) #x01) (incf pos 2)
      (setf (aref sh-body pos) 0) (incf pos)
      (setf (aref sh-body pos) (logand (ash ext-len -8) #xFF))
      (setf (aref sh-body (1+ pos)) (logand ext-len #xFF)) (incf pos 2)
      (replace sh-body all-exts :start1 pos)
      (let ((sh-msg (make-array (+ 4 body-len) :element-type '(unsigned-byte 8))))
        (setf (aref sh-msg 0) 2
              (aref sh-msg 1) (logand (ash body-len -16) #xFF)
              (aref sh-msg 2) (logand (ash body-len -8) #xFF)
              (aref sh-msg 3) (logand body-len #xFF))
        (replace sh-msg sh-body :start1 4)
        sh-msg))))

(defun quic-alert-code (alert-description)
  "A TLS alert description as the QUIC error code for CONNECTION_CLOSE frames
of type 0x1c: 0x100 plus the alert (RFC 9001 4.8). Alerts never travel as TLS
alert records on a QUIC connection - the mapping is the only way a peer learns
which alert fired, so every close-with-alert in this tree goes through here
rather than adding 0x100 inline."
  (+ #x100 alert-description))

(defconstant +tls-alert-no-application-protocol+ 120
  "TLS alert description for no_application_protocol (RFC 8446 6.2). On the
wire for QUIC it travels as CRYPTO_ERROR 0x100 above this, never as an alert
record (RFC 9001 4.8).")

(defvar *quic-server-protocols* '("h3")
  "ALPN protocols the server accepts, in preference order. QUIC-SERVER-START's
:PROTOCOLS replaces it for the server it starts; there is one server socket
per process, so one list is the whole configuration.")

(defun quic-select-alpn (client-alpn &optional (server-protocols *quic-server-protocols*))
  "The protocol to answer from the client's ALPN offer, or NIL on no overlap.
The offer arrives as octet vectors straight off the wire; strings would only
ever match if the caller decoded them first, so the decoding lives here where
it cannot be forgotten. Server preference decides: the first protocol we
speak that the client offered wins, and anything with no overlap fails the
handshake (RFC 9001 8.1) rather than proceeding with nothing negotiated."
  (let ((offered (mapcar (lambda (v)
                           (if (typep v '(vector (unsigned-byte 8)))
                               (map 'string #'code-char v)
                               v))
                         client-alpn)))
    (dolist (proto server-protocols)
      (when (member proto offered :test #'equal)
        (return proto)))))

(defun quic-encode-preferred-address (host port cid token)
  "A preferred_address transport parameter value (RFC 9000 18.2) for HOST:PORT
with connection ID CID and reset TOKEN: v4 pair, zeroed v6 pair, CID length,
CID, token. Callers pass one family zeroed; the parser tells them apart by
which port is set."
  (flet ((ip4 (s)
           ;; Dotted quad to 4 bytes with no split helper: digits-only, so a
           ;; malformed address fails here rather than on the wire.
           (let ((nums nil) (acc 0))
             (loop for ch across (concatenate 'string s ".") do
               (if (char= ch #\.)
                   (progn (push acc nums) (setf acc 0))
                   (progn (unless (digit-char-p ch)
                            (error "bad IPv4 address ~S" s))
                          (setf acc (+ (* acc 10) (digit-char-p ch))))))
             (let ((v (nreverse nums)))
               (unless (= (length v) 4)
                 (error "bad IPv4 address ~S" s))
               (map '(vector (unsigned-byte 8)) #'identity v)))))
    (let ((v4 (if host (ip4 host) #(0 0 0 0)))
          (out (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0)))
      (flet ((emit (b) (vector-push-extend (logand b #xFF) out)))
        (loop for b across v4 do (emit b))
        (emit (ash port -8)) (emit port)
        (dotimes (i 16) (emit 0))
        (emit 0) (emit 0)
        (emit (length cid))
        (loop for b across cid do (emit b))
        (loop for b across token do (emit b)))
      out)))

(defun quic-build-encrypted-extensions (parsed &key orig-dcid reset-token initial-source-cid retry-scid early-data-accepted preferred-address server-protocols)
  "Build EncryptedExtensions handshake message bytes.
ORIG-DCID, RESET-TOKEN, INITIAL-SOURCE-CID and RETRY-SCID are the server-only
transport parameters (RFC 9000 §18.2 ids 0x00/0x02/0x0f/0x10); omit them for
a client hello. EARLY-DATA-ACCEPTED adds the early_data extension."
  (let* ((chosen-alpn (quic-select-alpn (getf parsed :alpn)
                                          (or server-protocols *quic-server-protocols*)))
         (tp-bytes (encode-transport-params (default-transport-params)
                                                 :orig-dcid orig-dcid
                                                 :reset-token reset-token
                                                 :initial-source-cid initial-source-cid
                                                 :retry-scid retry-scid
                                                 :preferred-address preferred-address))
         (tp-ext (cl-ssl.handshake::encode-extension #x39 tp-bytes))
         (alpn-ext (if chosen-alpn
                     (cl-ssl.handshake::encode-alpn (list chosen-alpn))
                     (make-array 0 :element-type '(unsigned-byte 8))))
         (early-ext (if early-data-accepted
                        (cl-ssl.handshake::encode-extension
                         #x2A
                         (make-array 0 :element-type '(unsigned-byte 8)))
                        (make-array 0 :element-type '(unsigned-byte 8))))
          (ee-payload (cl-ssl.handshake::encode-encrypted-extensions
                       (quic-cat tp-ext alpn-ext early-ext))))
    (unless chosen-alpn
      ;; Unreachable through the server, which fails the handshake on no
      ;; overlap before building anything - but an empty ALPN extension must
      ;; never go out as if nothing were wrong, so this fails loudly rather
      ;; than emitting one.
      (error "no ALPN overlap: refusing to build EncryptedExtensions"))
    ;; NOTE: encode-encrypted-extensions already returns a COMPLETE handshake
    ;; message (4-byte header + body) via encode-handshake. Do NOT wrap it
    ;; again: a double header makes strict TLS stacks (e.g. GnuTLS) abort
    ;; with decode_error.
    ee-payload))

(defun quic-server-build-hello-ee (parsed ecdh &key orig-dcid reset-token initial-source-cid retry-scid psk-accepted preferred-address server-protocols)
  (let* ((state (getf ecdh :state))
         (server-pub (cl-ssl.handshake::handshake-state-tls13-key-share-public state))
         (server-random (cl-ssl.crypto:generate-random-bytes 32))
         (sh-msg (quic-build-server-hello-body server-pub server-random
                                                :session-id (getf parsed :session-id)
                                                :psk-accepted psk-accepted)))
    (cl-ssl.handshake:append-handshake-message state sh-msg)
    (cl-ssl::tls13-recompute-transcript state)
    (cl-ssl::tls13-derive-handshake-keys state)
    (let ((ee-msg (quic-build-encrypted-extensions parsed
                                                        :orig-dcid orig-dcid
                                                        :reset-token reset-token
                                                        :initial-source-cid initial-source-cid
                                                        :retry-scid retry-scid
                                                        :early-data-accepted psk-accepted
                                                        :preferred-address preferred-address
                                                        :server-protocols server-protocols)))
      (cl-ssl.handshake:append-handshake-message state ee-msg)
      (cl-ssl::tls13-recompute-transcript state)
      (list :state state
            :sh-bytes sh-msg
            :ee-bytes ee-msg
            :psk-accepted psk-accepted
            :s-hs-traffic (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret state)
            :c-hs-traffic (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret state)))))

;;; --- Helper: build a 4-byte-headered TLS handshake message and append
;;; it to the cl-ssl handshake-state transcript (recomputing the hash).

(defun %emit-hs (state type payload)
  (let* ((len (length payload))
         (msg (make-array (+ 4 len) :element-type '(unsigned-byte 8))))
    (setf (aref msg 0) type
          (aref msg 1) (logand (ash len -16) #xFF)
          (aref msg 2) (logand (ash len -8) #xFF)
          (aref msg 3) (logand len #xFF))
    (replace msg payload :start1 4)
    (cl-ssl.handshake:append-handshake-message state msg)
    (cl-ssl::tls13-recompute-transcript state)
    msg))

(defun %append-hs (state msg)
  "Append an already-complete handshake message MSG (with 4-byte header, as
returned by cl-ssl.handshake::encode-* via encode-handshake) to the
transcript. Using %emit-hs on such messages would add a SECOND header."
  (cl-ssl.handshake:append-handshake-message state msg)
  (cl-ssl::tls13-recompute-transcript state)
  msg)

;;; --- QUIC server TLS context (loaded once with the cert + key) ---

(defvar *quic-tls-context* nil
  "cl-ssl tls-context used for the QUIC server certificate and private key.
Loaded once from build/test-certs/server-{cert,key}.pem.")

(defvar *quic-server-cert-path* nil
  "Path to server certificate PEM. Falls back to build/test-certs/server-cert.pem.")
(defvar *quic-server-key-path* nil
  "Path to server private key PEM. Falls back to build/test-certs/server-key.pem.")

(defvar *quic-socket-cert-providers* (make-hash-table :test 'eq)
  "Certificate provider per server socket, or NIL for the configured global
certificate. A provider takes the socket and returns (VALUES cert-path
key-path); it exists so a hot-reloadable certificate store can serve a QUIC
socket without a global cert and without restarting the socket.")

(defun ensure-quic-tls-context ()
  "Load the QUIC server certificate and private key into a cl-ssl tls-context."
  (or *quic-tls-context*
      (let* ((cert (or *quic-server-cert-path*
                       (pathname "build/test-certs/server-cert.pem")))
             (key  (or *quic-server-key-path*
                       (pathname "build/test-certs/server-key.pem")))
             (ctx (cl-ssl:make-tls-context
                   :protocols '(:tls-1.3)
                   :cipher-suites (list #x1301)
                   :verify-mode :none)))
        (cl-ssl:tls-context-load-certificate ctx cert)
        (cl-ssl:tls-context-load-private-key ctx key)
        (setf *quic-tls-context* ctx))))

(defun load-quic-server-tls-context (cert key)
  "Load CERT and KEY into a fresh TLS 1.3 context. Used for each handshake
of a hot-reloadable certificate socket, because a cached context serves the
cert that was loaded when the cache was made, which is exactly what renewal
must replace."
  (let ((ctx (cl-ssl:make-tls-context
              :protocols '(:tls-1.3)
              :cipher-suites (list #x1301)
              :verify-mode :none)))
    (cl-ssl:tls-context-load-certificate ctx cert)
    (cl-ssl:tls-context-load-private-key ctx key)
    ctx))

(defun ensure-quic-tls-context-for-socket (sock &optional servername)
  "A TLS context for SOCK: the socket provider's current material when it has
one, otherwise the configured global context.  SERVERNAME is the client's SNI
name, which lets the provider answer with the certificate of the name it
asked for.  A provider that answers NIL before the first certificate arrives
is an error rather than a fallback to someone else's static keys."
  (let ((provider (gethash sock cl-pnet-quic:*quic-socket-cert-providers*)))
    (if provider
        (multiple-value-bind (cert key)
            (funcall provider sock servername)
          (if (and cert key)
              (load-quic-server-tls-context cert key)
              (error "QUIC certificate provider has no certificate for socket ~S"
                     sock)))
        (ensure-quic-tls-context))))

;;; --- Piece #4: build Certificate + CertificateVerify + Finished ---
;;;
;;; Takes the result of piece #3 (a plist with :state, :s-hs-traffic, ...)
;;; and produces the remaining three TLS 1.3 handshake messages, all
;;; appended to the cl-ssl handshake-state transcript. Uses the QUIC
;;; server's cl-ssl tls-context (loaded once by ensure-quic-tls-context,
;;; see quic-server-ecdh) to get the leaf certificate and the private-key
;;; plist needed for the CertificateVerify signature.
;;;
;;; Returns a plist:
;;;   :cert-bytes        Certificate (type 11) handshake message
;;;   :cert-verify-bytes CertificateVerify (type 15) handshake message
;;;   :finished-bytes    Finished (type 20) handshake message

(defun quic-server-maybe-certificate-request (state)
  "Build and append a CertificateRequest when this server authenticates its
clients, else NIL. RFC 8446 4.4.2 puts it after EncryptedExtensions and
before the server's own Certificate."
  (when (quic-server-require-client-cert-p)
    (let ((context (cl-ssl.crypto:generate-random-bytes 16)))
      (setf (cl-ssl.handshake::handshake-state-tls13-cert-request-context
             state)
            context)
      (%append-hs state (cl-ssl.handshake::encode-certificate-request
                                context)))))

(defun quic-client-certificate-and-verify (state request-context)
  "The Certificate and CertificateVerify messages we owe a server that asked
for client authentication, as (values cert-bytes verify-bytes), or NIL when
we hold no certificate. The signature covers the transcript through our
Certificate, with the client context string (RFC 8446 4.4.3)."
  (let* ((der (and *quic-client-cert-path*
                   (cl-ssl.x509:pem-decode
                    (or (quic-read-file-octets *quic-client-cert-path*) #()))))
         (key (and *quic-client-key-path*
                   (cl-ssl.x509:parse-private-key
                    (or (quic-read-file-octets *quic-client-key-path*) #())))))
    (when (and der key)
      (let ((cert-msg (%append-hs
                       state
                       (cl-ssl.handshake::encode-tls13-certificate
                        (list der) request-context))))
        (multiple-value-bind (algo sig)
            (cl-ssl.crypto:tls13-sign-certificate-verify
             key cl-ssl.crypto:+tls13-cert-verify-context-client+
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash state))
          (values cert-msg
                  (%append-hs state
                              (cl-ssl.handshake::encode-certificate-verify
                               algo sig))))))))

(defun quic-server-build-cert-cv-finished (piece3)
  (let* ((ctx (or (getf piece3 :tls-context)
                  (ensure-quic-tls-context)))
         (state (getf piece3 :state))
         (chain (cl-ssl:tls-context-certificate-chain-bytes ctx)))
    (if (getf piece3 :psk-accepted)
        ;; RFC 8446 4.2.11: on PSK resumption the server authenticates with
        ;; the PSK and omits Certificate and CertificateVerify.  A client that
        ;; did not ask for a Certificate treats it as unexpected_message.
        (let ((fin (%append-hs state
                               (cl-ssl.handshake::encode-finished
                                (cl-ssl::tls13-compute-finished
                                 state (getf piece3 :s-hs-traffic))))))
          (list :cr-bytes #()
                :cert-bytes #()
                :cert-verify-bytes #()
                :finished-bytes (quic-maybe-corrupt-finished
                                 (copy-seq fin) :server)))
        ;; A CertificateRequest goes between EncryptedExtensions and
        ;; Certificate, and is in the transcript before the client's answer is
        ;; checked against it, so it is built first.
        (let ((cr-bytes (quic-server-maybe-certificate-request state)))
          (let ((cert-msg (%append-hs state
                                      (cl-ssl.handshake::encode-tls13-certificate
                                       chain))))
            (multiple-value-bind (algo sig)
                (cl-ssl.crypto:tls13-sign-certificate-verify
                 (cl-ssl::tls-context-private-key-plist ctx)
                 cl-ssl.crypto:+tls13-cert-verify-context-server+
                 (cl-ssl.handshake::handshake-state-tls13-transcript-hash state))
              (let ((cv-msg (%append-hs state
                                        (cl-ssl.handshake::encode-certificate-verify
                                         algo sig)))
                    (fin (%append-hs state
                                     (cl-ssl.handshake::encode-finished
                                      (cl-ssl::tls13-compute-finished
                                       state (getf piece3 :s-hs-traffic))))))
                (list :cr-bytes cr-bytes
                      :cert-bytes cert-msg
                      :cert-verify-bytes cv-msg
                      :finished-bytes (quic-maybe-corrupt-finished
                                       (copy-seq fin) :server)))))))))

(defun quic-build-hs-header (dcid scid ciphertext-len &optional (pn 0))
  "Build Handshake long header. Returns (values header header-len pn-offset)."
  (let* ((pn-len (quic-pn-len-for pn))
         (len-val (+ pn-len ciphertext-len))
         (len-bytes (encode-varint len-val))
         (dlen (length dcid))
         (slen (length scid))
         (header-len (+ 1 4 1 dlen 1 slen (length len-bytes) pn-len))
         (header (make-array header-len :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref header 0) (logior #xE0 (1- pn-len))) (incf pos)
    (setf (aref header 1) #x00 (aref header 2) #x00
          (aref header 3) #x00 (aref header 4) #x01) (incf pos 4)
    (setf (aref header pos) dlen) (incf pos)
    (replace header dcid :start1 pos) (incf pos dlen)
    (setf (aref header pos) slen) (incf pos)
    (replace header scid :start1 pos) (incf pos slen)
    (replace header len-bytes :start1 pos) (incf pos (length len-bytes))
    (values header header-len pn-len)))

(defun quic-build-0rtt-header (dcid ciphertext-len pn)
  "Build 0-RTT long header (RFC 9000 §17.2.3: no SCID, no token).
Returns (values header header-len pn-len)."
  (let* ((pn-len (quic-pn-len-for pn))
         (len-val (+ pn-len ciphertext-len))
         (len-bytes (encode-varint len-val))
         (dlen (length dcid))
         (header-len (+ 1 4 1 dlen (length len-bytes) pn-len))
         (header (make-array header-len :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref header 0) (logior #xD0 (1- pn-len))) (incf pos)
    (setf (aref header 1) #x00 (aref header 2) #x00
          (aref header 3) #x00 (aref header 4) #x01) (incf pos 4)
    (setf (aref header pos) dlen) (incf pos)
    (replace header dcid :start1 pos) (incf pos dlen)
    (replace header len-bytes :start1 pos) (incf pos (length len-bytes))
    (values header header-len pn-len)))

(defun quic-build-0rtt-packet (conn payload)
  "Build a 0-RTT packet with the conn's early TX keys (app-data PN space).
PAYLOAD must hold at least 4 bytes (a STREAM frame qualifies) so the
HP sample lands in ciphertext. Returns bytes or NIL without keys."
  (let ((key (quic-connection-early-tx-key conn))
        (iv (quic-connection-early-tx-iv conn))
        (hp (quic-connection-early-tx-hp conn)))
    (when (and key iv hp)
      (let* ((pn (quic-update-packet-number conn))
             (dcid (quic-cid->bytes (quic-connection-dcid conn)))
             (ct-len (+ (length payload) 16)))
        (multiple-value-bind (header header-len pn-len)
            (quic-build-0rtt-header dcid ct-len pn)
          (let ((pn-offset (- header-len pn-len)))
            (dotimes (i pn-len)
              (setf (aref header (+ pn-offset (- pn-len 1 i)))
                    (logand (ash pn (* -8 i)) #xFF)))
            (let* ((aad (copy-seq header))
                   (ciphertext (quic-aead-encrypt key iv pn payload aad))
                   (pkt (quic-cat header ciphertext))
                   (sample (subseq pkt (+ pn-offset 4) (+ pn-offset 20)))
                   (mask (quic-hp-mask hp sample)))
              (setf (aref pkt 0)
                    (logxor (aref pkt 0) (logand (aref mask 0) #x0F)))
              (dotimes (i pn-len)
                (setf (aref pkt (+ pn-offset i))
                      (logxor (aref pkt (+ pn-offset i))
                              (aref mask (1+ i)))))
              pkt)))))))

(defun quic-build-hs-packet (s-hs-traffic dcid scid payload &optional (pn 0))
  "Build a QUIC Handshake packet carrying the AEAD-encrypted CRYPTO PAYLOAD."
  (let* ((hs-key (quic-hkdf-expand-label s-hs-traffic "quic key" #() 16))
         (hs-iv  (quic-hkdf-expand-label s-hs-traffic "quic iv"  #() 12))
         (hs-hp  (quic-hkdf-expand-label s-hs-traffic "quic hp"  #() 16))
         (tag-len 16)
         (ciphertext-len (+ (length payload) tag-len)))
    (multiple-value-bind (header header-len pn-len)
        (quic-build-hs-header dcid scid ciphertext-len pn)
      (let* ((pn-offset (- header-len pn-len)))
        ;; Set the actual PN value in the header
        (dotimes (i pn-len)
          (setf (aref header (+ pn-offset (- pn-len 1 i)))
                (logand (ash pn (* -8 i)) #xFF)))
        (let* ((aad (make-array header-len :element-type '(unsigned-byte 8))))
          (replace aad header)
          (let* ((ciphertext (quic-aead-encrypt hs-key hs-iv pn payload aad))
                 (pkt (let ((b (make-array (+ header-len (length ciphertext))
                                           :element-type '(unsigned-byte 8))))
                        (replace b header)
                        (replace b ciphertext :start1 header-len)
                        b))
                  (sample-offset (+ pn-offset 4))
                 (sample (make-array 16 :element-type '(unsigned-byte 8)))
                 (mask (make-array 16 :element-type '(unsigned-byte 8))))
            (dotimes (i 16) (setf (aref sample i) (aref pkt (+ sample-offset i))))
            (let ((cipher (ironclad-unsafe:make-cipher :aes :key hs-hp :mode :ecb)))
              (ironclad-unsafe:encrypt cipher sample mask))
            (setf (aref pkt 0) (logxor (aref pkt 0) (logand (aref mask 0) #x0F)))
            (dotimes (i pn-len)
              (setf (aref pkt (+ pn-offset i)) (logxor (aref pkt (+ pn-offset i)) (aref mask (1+ i)))))
            pkt))))))
