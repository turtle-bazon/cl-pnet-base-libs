(in-package #:cl-pnet-quic)

;;; RFC 9001 Initial keys + RFC 9000 packet protection (pure, via cl-ssl.crypto hkdf/aead)

(defparameter *quic-v1-initial-salt*
  (make-array 20 :element-type '(unsigned-byte 8)
               :initial-contents '(#x38 #x76 #x2c #xf7 #xf5 #x59 #x34 #xb3 #x4d #x17 #x9a #xe6 #xa4 #xc8 #x0c #xad #xcc #xbb #x7f #x0a)))

(defun quic-hkdf-extract (salt ikm)
  (cl-ssl.crypto:hkdf-extract salt (coerce ikm '(simple-array (unsigned-byte 8) (*))) :sha256))

(defun quic-hkdf-expand-label (secret label context length)
  "HKDF-Expand-Label(Secret, Label, Context, Length) per RFC 8446 7.1
as used by QUIC.  Label is prefixed with 'tls13 ' per RFC 9001.
Uses cl-ssl.crypto:hkdf-expand for correct iterative expansion."
  (let* ((prefixed-label (quic-cat
                                   (map '(vector (unsigned-byte 8)) #'char-code "tls13 ")
                                   (map '(vector (unsigned-byte 8)) #'char-code label)))
         (context-bytes (if (and (typep context '(vector (unsigned-byte 8)))
                                 (> (length context) 0))
                            context
                            (make-array 0 :element-type '(unsigned-byte 8))))
         (hkdf-label (make-array 0 :element-type '(unsigned-byte 8)
                                 :adjustable t :fill-pointer 0))
         (len-hi (ash length -8))
         (len-lo (logand length #xFF)))
    (vector-push-extend len-hi hkdf-label)
    (vector-push-extend len-lo hkdf-label)
    (vector-push-extend (length prefixed-label) hkdf-label)
    (dotimes (i (length prefixed-label)) (vector-push-extend (aref prefixed-label i) hkdf-label))
    (vector-push-extend (length context-bytes) hkdf-label)
    (dotimes (i (length context-bytes)) (vector-push-extend (aref context-bytes i) hkdf-label))
    (cl-ssl.crypto:hkdf-expand secret
                                (coerce hkdf-label '(simple-array (unsigned-byte 8) (*)))
                                length
                                :sha256)))

(defun derive-initial-secret (dcid-bytes)
  "Initial secret = HKDF-Extract(initial_salt, DCID) per RFC 9001 5.2"
  (quic-hkdf-extract *quic-v1-initial-salt* dcid-bytes))

(defun derive-initial-keys (dcid-bytes)
  "Returns (values client-key client-iv client-hp server-key server-iv server-hp) for QUIC v1 Initial."
  (let* ((initial-secret (derive-initial-secret dcid-bytes))
         (client-secret (quic-hkdf-expand-label initial-secret "client in" #() 32))
         (server-secret (quic-hkdf-expand-label initial-secret "server in" #() 32))
         (client-key (quic-hkdf-expand-label client-secret "quic key" #() 16))
         (client-iv (quic-hkdf-expand-label client-secret "quic iv" #() 12))
         (client-hp (quic-hkdf-expand-label client-secret "quic hp" #() 16))
         (server-key (quic-hkdf-expand-label server-secret "quic key" #() 16))
         (server-iv (quic-hkdf-expand-label server-secret "quic iv" #() 12))
         (server-hp (quic-hkdf-expand-label server-secret "quic hp" #() 16)))
    (values client-key client-iv client-hp server-key server-iv server-hp)))

(defun quic-build-nonce (iv packet-number)
  "XOR iv (12 bytes) with packet-number (big-endian 8 bytes padded) per RFC 9001 5.3"
  (let ((nonce (copy-seq iv))
        (pn-bytes (make-array 8 :element-type '(unsigned-byte 8) :initial-element 0)))
    (dotimes (i 8)
      (setf (aref pn-bytes (- 7 i)) (logand packet-number #xFF))
      (setf packet-number (ash packet-number -8)))
    ;; XOR last 8 bytes
    (dotimes (i 8)
      (setf (aref nonce (+ 4 i)) (logxor (aref nonce (+ 4 i)) (aref pn-bytes i))))
    nonce))

;;; --- Transport parameter decoder (RFC 9000 sec. 18.2) ---

(defun quic-tp-varint (val)
  "Decode VAL bytes as a varint, or NIL when empty."
  (when (> (length val) 0)
    (multiple-value-bind (n used) (decode-varint val 0)
      (declare (ignore used))
      n)))

(defparameter *quic-transport-param-table*
  '((#x0f :bytes :initial-source-connection-id)
    (#x03 :varint :max-udp-payload-size)
    (#x0a :varint :ack-delay-exponent)
    (#x0b :varint :max-ack-delay)
    (#x00 :bytes :original-destination-connection-id)
    (#x0d :bytes :preferred-address)
    (#x10 :bytes :retry-source-connection-id)
    (#x02 :flag :stateless-reset-token-p)
    (#x01 :varint :max-idle-timeout)
    (#x04 :varint :initial-max-data)
    (#x05 :varint :initial-max-stream-data-bidi-local)
    (#x06 :varint :initial-max-stream-data-bidi-remote)
    (#x07 :varint :initial-max-stream-data-uni)
    (#x08 :varint :initial-max-streams-bidi)
    (#x09 :varint :initial-max-streams-uni)
    (#x0c :flag :disable-active-migration)
    (#x0e :varint :active-connection-id-limit)
    (#x20 :varint :max-datagram-frame-size))    ; RFC 9220 section 3
  "Transport parameter decoders: id, value kind, result plist key.
IDs follow RFC 9000 section 18.2, plus RFC 9220 section 3.")

(defun quic-tp-decode-one (id val)
  "Decode one transport parameter triple. Returns (key . value) or NIL."
  (let ((spec (assoc id *quic-transport-param-table*)))
    (when spec
      (cons (third spec)
            (ecase (second spec)
              (:bytes val)
              (:varint (quic-tp-varint val))
              (:flag t))))))

(defun quic-parse-preferred-address (bytes)
  "Parse a preferred_address transport parameter value (RFC 9000 18.2): IPv4
address + port, IPv6 address + port, CID length, CID, 16-byte reset token.
Returns a plist (:ipv4-addr :ipv4-port :ipv6-addr :ipv6-port :cid :reset-token),
:zero-cid when the connection ID length is zero, or NIL when the value does
not hold together. A zero-length CID is its own answer because the RFC makes
it a connection error while a short value is merely malformed; the caller
treats both as TRANSPORT_PARAMETER_ERROR, but logs which one."
  (when (< (length bytes) 41)
    (return-from quic-parse-preferred-address nil))
  ;; Byte 24 is the CID length, so the CID itself starts at 25.
  (let* ((cid-len (aref bytes 24))
         (cid-end (+ 25 cid-len)))
    (when (zerop cid-len)
      (return-from quic-parse-preferred-address :zero-cid))
    (when (or (> cid-len 20) (/= (+ cid-end 16) (length bytes)))
      (return-from quic-parse-preferred-address nil))
    (list :ipv4-addr (subseq bytes 0 4)
          :ipv4-port (logior (ash (aref bytes 4) 8) (aref bytes 5))
          :ipv6-addr (subseq bytes 6 22)
          :ipv6-port (logior (ash (aref bytes 22) 8) (aref bytes 23))
          :cid (subseq bytes 25 cid-end)
          :reset-token (subseq bytes cid-end (+ cid-end 16)))))

(defun quic-preferred-address-sockaddr (parsed)
  "PARSED preferred_address as a peer address list (:address :port), preferring
IPv4 when its port is set, else IPv6. Either all-zero family means the server
sent only the other one (RFC 9000 18.2)."
  (when parsed
    (if (plusp (getf parsed :ipv4-port))
        (list :address (format nil "~A.~A.~A.~A"
                               (aref (getf parsed :ipv4-addr) 0)
                               (aref (getf parsed :ipv4-addr) 1)
                               (aref (getf parsed :ipv4-addr) 2)
                               (aref (getf parsed :ipv4-addr) 3))
              :port (getf parsed :ipv4-port))
        (list :address (format nil "~{~X~^:~}"
                               (loop for i from 0 below 16 by 2
                                     collect (logior (ash (aref (getf parsed :ipv6-addr) i) 8)
                                                     (aref (getf parsed :ipv6-addr) (1+ i)))))
              :port (getf parsed :ipv6-port)))))

(defun quic-tp-next (bytes pos)
  "Parse one transport parameter triple at POS.
Returns (values id value new-pos)."
  (multiple-value-bind (id id-len) (decode-varint bytes pos)
    (multiple-value-bind (len len-len) (decode-varint bytes (+ pos id-len))
      ;; LEN is peer-controlled and can claim 2^62, so the value slice is
      ;; bounds-checked before subseq rather than trusting it.
      (let* ((val-start (+ pos id-len len-len))
             (val-end (require-bytes bytes val-start len "transport parameter")))
        (values id (subseq bytes val-start val-end) val-end)))))

(defun quic-decode-transport-params (bytes)
  "Decode a QUIC transport parameters blob: varint id/length/value triples
per RFC 9000 section 18.2. Returns a plist of decoded parameters plus
:ids, the list of all id varints seen."
  (declare (optimize (safety 3)))
  (let ((result (list :initial-source-connection-id nil
                      :max-udp-payload-size nil
                      :ack-delay-exponent nil
                      :max-ack-delay nil
                      :original-destination-connection-id nil
                      :preferred-address nil
                      :retry-source-connection-id nil
                      :stateless-reset-token-p nil
                      :ids nil))
        (pos 0))
    (do () ((>= pos (length bytes)))
      (multiple-value-bind (id val new-pos) (quic-tp-next bytes pos)
        (let ((kv (quic-tp-decode-one id val)))
          (when kv
            (setf (getf result (car kv)) (cdr kv))))
        (push id (getf result :ids))
        (setf pos new-pos)))
    (setf (getf result :ids) (nreverse (getf result :ids)))
    result))

(defun quic-validate-client-transport-params (decoded)
  "Validate the decoded client transport parameters (plist from
quic-decode-transport-params). Returns the CONNECTION_CLOSE error code
to send, or nil if valid.  Per RFC 9000 sec 18.2, only value-range checks
are enforced; server-only or unknown params from clients are ignored."
  (cond ((and (getf decoded :ack-delay-exponent)
              (> (getf decoded :ack-delay-exponent) 20))
         +quic-transport-parameter-error+)
        ((and (getf decoded :max-ack-delay)
              (>= (getf decoded :max-ack-delay) 16384))
         +quic-transport-parameter-error+)
        (t nil)))

(defun quic-aead-encrypt (key iv packet-number plaintext aad)
  "AES-128-GCM encrypt for QUIC packet protection. Returns ciphertext||tag (16-byte tag appended)."
  (let ((nonce (quic-build-nonce iv packet-number)))
    (multiple-value-bind (ct tag) (cl-ssl.crypto:aes-128-gcm-encrypt key nonce plaintext aad)
      (quic-cat ct tag))))

(defun quic-aead-decrypt (key iv packet-number ciphertext-and-tag aad)
  "AES-128-GCM decrypt. CIPHERTEXT-AND-TAG is ct||tag (16-byte tag). Returns plaintext or NIL."
  (let* ((nonce (quic-build-nonce iv packet-number))
         (len (length ciphertext-and-tag))
         (ct-len (- len 16))
         (ct (subseq ciphertext-and-tag 0 ct-len))
         (tag (subseq ciphertext-and-tag ct-len)))
    (cl-ssl.crypto:aes-128-gcm-decrypt key nonce ct tag aad)))

;;; Header protection (AES-128-ECB) for packet number hiding - RFC 9001 5.4.3
(defun quic-verify-finished-message (state data secret)
  "Verify a Finished message (RFC 8446 section 4.4) against the current
transcript hash. Must run BEFORE appending the message (it covers all
prior messages only). Returns T on valid, NIL otherwise."
  (when (and (>= (length data) 36) (= (aref data 0) 20))
    (let ((expect (cl-ssl.crypto:tls13-compute-finished-verify-data
                   secret
                   (cl-ssl.handshake::handshake-state-tls13-transcript-hash state)
                   (cl-ssl.handshake::handshake-state-tls13-hash-type state))))
      (cl-ssl.crypto::constant-time-equalp (subseq data 4 36) expect))))

(defun quic-hp-mask (hp-key sample)
  "Generate 5-byte mask from hp-key and 16-byte sample via AES-128-ECB.
cl-ssl's ECB helper caches the key schedule per thread. This runs once per
packet, and expanding a fresh Ironclad cipher each time was the largest cost
left in the receive path once packet crypto moved to OpenSSL."
  (subseq (cl-ssl.crypto::compute-aes-ecb-block hp-key sample) 0 5))

(defun quic-unmask-header (pkt hp-key pn-offset pn-len &optional (first-byte-mask #x0F))
  "Apply RFC 9001 sec 5.4.3 header protection unmasking in-place.
PKT is the full packet bytes (header + ciphertext), mutable.  HP-KEY
is the 16-byte header protection key.  PN-OFFSET is the offset of
the first packet number byte in PKT.  PN-LEN is the packet number
length (1-4).  Unmasks pkt[0] lower bits and the PN bytes.
FIRST-BYTE-MASK is #x0F for long headers, #x1F for short (1-RTT)
headers (RFC 9001 sec 5.4.1: short headers protect 5 bits).
Returns the unmasked packet number."
   (let* ((sample (make-array 16 :element-type '(unsigned-byte 8)))
          (sample-offset (+ pn-offset 4)))
    (when (> (+ sample-offset 16) (length pkt))
      (return-from quic-unmask-header 0))
    (replace sample pkt :start2 sample-offset :end2 (+ sample-offset 16))
    (let* ((mask (quic-hp-mask hp-key sample)))
      (setf (aref pkt 0) (logxor (aref pkt 0) (logand (aref mask 0) first-byte-mask)))
      (dotimes (i pn-len)
        (setf (aref pkt (+ pn-offset i))
              (logxor (aref pkt (+ pn-offset i)) (aref mask (1+ i)))))
      (let ((pn 0))
        (dotimes (i pn-len)
          (setf pn (logior (ash pn 8) (aref pkt (+ pn-offset i)))))
        pn))))

(defun quic-decrypt-long-payload (bytes key iv hp)
  "Remove header protection and AEAD-decrypt a long-header packet.
Tries PN lengths 1-4; returns (values plaintext real-pn) or NIL NIL."
  (multiple-value-bind (pn-offset plen) (quic-long-header-bounds bytes)
    (unless (and pn-offset plen (<= (+ pn-offset plen) (length bytes)))
      (return-from quic-decrypt-long-payload (values nil nil)))
    (let ((bytes (subseq bytes 0 (+ pn-offset plen)))
          (header-len pn-offset))
      (loop for try-pn-len from 1 to 4
            for trial = (copy-seq bytes)
            do (quic-unmask-header trial hp header-len try-pn-len)
               (when (and (= (logand (aref trial 0) 3) (1- try-pn-len))
                          ;; A packet too short for this PN length plus the
                          ;; AEAD tag cannot be the one; without this guard a
                          ;; short 0-RTT packet made SUBSEQ's end run past the
                          ;; vector for a longer tried PN length.
                          (<= (+ header-len try-pn-len 16) (length trial)))
                 (let* ((real-pn 0))
                   (dotimes (i try-pn-len)
                     (setf real-pn (logior (ash real-pn 8)
                                           (aref trial (+ header-len i)))))
                   (let* ((ct-start (+ header-len try-pn-len))
                          (payload (subseq trial ct-start (length trial)))
                          (aad (subseq trial 0 ct-start)))
                     (let ((plain (quic-aead-decrypt key iv real-pn
                                                     payload aad)))
                       (when plain
                         (return-from quic-decrypt-long-payload
                           (values plain real-pn))))))))))
  (values nil nil))

;;; Retry token generation and validation (RFC 9000 sec 8.1.3)

(defparameter *quic-retry-token-secret*
  (make-array 32 :element-type '(unsigned-byte 8)
               :initial-contents (loop for i below 32 collect (random 256))))

(defun quic-make-retry-token (addr port)
  "Generate a retry token encoding ADDR:PORT + timestamp. Returns 16-byte vector."
  (let* ((ts (get-universal-time))
         (ts-bytes (make-array 4 :element-type '(unsigned-byte 8)))
         (addr-str (if (stringp addr) addr (format nil "~A" addr)))
         (msg (format nil "~A:~A:~A" addr-str port ts))
         (hmac (cl-ssl.crypto:hmac-sha256 *quic-retry-token-secret*
                                          (coerce (map '(vector (unsigned-byte 8)) #'char-code msg)
                                                  '(simple-array (unsigned-byte 8) (*))))))
    (setf (aref ts-bytes 0) (logand (ash ts -24) #xFF)
          (aref ts-bytes 1) (logand (ash ts -16) #xFF)
          (aref ts-bytes 2) (logand (ash ts -8) #xFF)
          (aref ts-bytes 3) (logand ts #xFF))
    (let ((token (make-array 16 :element-type '(unsigned-byte 8))))
      (replace token ts-bytes)
      (replace token (subseq hmac 0 12) :start1 4)
      token)))

(defun quic-validate-retry-token (token addr port &key (max-age 300))
  "Validate a retry token. Returns T if valid and not expired."
  (when (/= (length token) 16)
    (return-from quic-validate-retry-token nil))
  (let* ((ts-bytes (subseq token 0 4))
         (ts (logior (ash (aref ts-bytes 0) 24)
                     (ash (aref ts-bytes 1) 16)
                     (ash (aref ts-bytes 2) 8)
                     (aref ts-bytes 3)))
         (expected-ts ts)
         (now (get-universal-time))
         (addr-str (if (stringp addr) addr (format nil "~A" addr)))
         (msg (format nil "~A:~A:~A" addr-str port expected-ts))
         (expected-hmac (cl-ssl.crypto:hmac-sha256 *quic-retry-token-secret*
                                                    (coerce (map '(vector (unsigned-byte 8)) #'char-code msg)
                                                            '(simple-array (unsigned-byte 8) (*))))))
    (and (>= (+ ts max-age) now)
         (= (length token) 16)
         (equalp (subseq token 4 16) (subseq expected-hmac 0 12)))))
