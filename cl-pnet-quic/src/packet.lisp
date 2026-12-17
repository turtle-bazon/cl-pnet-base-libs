(in-package #:cl-pnet-quic)

;;; RFC 9000 long/short header + packet number
;;; Long header: 1b header-form=1, 1b fixed=1, 2b type, 2b type-specific, 32b version, 8b dcid-len, dcid, 8b scid-len, scid, varint token-len, token, varint length, packet-number, payload
;;; Short header: 1b header-form=0, 1b fixed=1, 1b spin, 2b reserved, 1b key-phase, 2b pn-len, dcid

(defconstant +quic-version-1+ #x00000001)
(defconstant +quic-version-2+ #x6b3343cf)
(defconstant +quic-version-negotiation+ #x00000000)

(defstruct quic-cid
  (bytes (make-array 0 :element-type '(unsigned-byte 8)) :type (vector (unsigned-byte 8))))

(defun quic-cid->bytes (cid) (quic-cid-bytes cid))
(defun bytes->quic-cid (bytes) (make-quic-cid :bytes (copy-seq bytes)))

(defstruct quic-packet
  version
  dcid
  scid
  packet-number
  packet-number-len
  type              ; :initial :0rtt :handshake :retry :short
  token             ; for Initial/Retry
  payload
  header-form       ; :long :short
  header-len)       ; bytes consumed by header (incl. PN) — set for long headers after unmasking

(defun quic-emit-u32 (out pos n)
  "Store N as 4 big-endian bytes at POS. Returns new pos."
  (setf (aref out pos) (logand (ash n -24) #xFF))
  (setf (aref out (+ pos 1)) (logand (ash n -16) #xFF))
  (setf (aref out (+ pos 2)) (logand (ash n -8) #xFF))
  (setf (aref out (+ pos 3)) (logand n #xFF))
  (+ pos 4))

(defun quic-cat (&rest parts)
  "Concatenate octet vectors into one simple (unsigned-byte 8) array.

Not CONCATENATE with the type (VECTOR (UNSIGNED-BYTE 8)): that returns a
hairy vector, so every byte SET goes through the generic bounds-checked
path, and assembling packets spent most of a bulk transfer there."
  (let* ((total (loop for p in parts sum (length p)))
         (out (make-array total :element-type '(unsigned-byte 8)))
         (pos 0))
    (dolist (p parts out)
      (replace out p :start1 pos)
      (incf pos (length p)))))



(defun quic-peer-sockaddr (addr)
  "Make a cl-pnet sockaddr plist from ADDR's address and port."
  (list :address (getf addr :address) :port (getf addr :port)))

(defun quic-emit-u16 (out pos n)
  "Store N as 2 big-endian bytes at POS. Returns new pos."
  (setf (aref out pos) (logand (ash n -8) #xFF))
  (setf (aref out (1+ pos)) (logand n #xFF))
  (+ pos 2))

(defun quic-emit-u24 (out pos n)
  "Store N as 3 big-endian bytes at POS. Returns new pos."
  (setf (aref out pos) (logand (ash n -16) #xFF))
  (setf (aref out (+ pos 1)) (logand (ash n -8) #xFF))
  (setf (aref out (+ pos 2)) (logand n #xFF))
  (+ pos 3))

(defun quic-emit-cid (out pos cid-bytes)
  "Store length-prefixed CID at POS. Returns new pos."
  (setf (aref out pos) (length cid-bytes))
  (replace out cid-bytes :start1 (1+ pos))
  (+ pos 1 (length cid-bytes)))

(defun quic-emit-varint-field (out pos n)
  "Store varint N at POS. Returns new pos."
  (let ((enc (encode-varint n)))
    (replace out enc :start1 pos)
    (+ pos (length enc))))

(defun quic-emit-pn (out pos pn pn-len)
  "Store PN big-endian in PN-LEN bytes at POS. Returns new pos."
  (dotimes (i pn-len)
    (setf (aref out (+ pos (- pn-len 1 i))) (logand pn #xFF))
    (setf pn (ash pn -8)))
  (+ pos pn-len))

(defun encode-long-header (pkt)
  "Encode long header for Initial/Handshake/0-RTT. Returns byte vector."
  (let* ((version (or (quic-packet-version pkt) +quic-version-1+))
         (dcid (quic-cid->bytes (or (quic-packet-dcid pkt) (make-quic-cid))))
         (scid (quic-cid->bytes (or (quic-packet-scid pkt) (make-quic-cid))))
         (pn (or (quic-packet-packet-number pkt) 0))
         (pn-len (or (quic-packet-packet-number-len pkt) 4))
         (type (case (quic-packet-type pkt)
                 (:initial 0) (:0rtt 1) (:handshake 2) (:retry 3) (t 0)))
         (token (or (quic-packet-token pkt) #()))
         (payload (or (quic-packet-payload pkt) #()))
         ;; Low two bits are the packet number length minus one (RFC 9000
         ;; 17.2), not reserved: without them a 2-byte packet number decodes
         ;; as 1 byte and the payload starts a byte early.
         (first-byte (logior #xC0 (ash type 4) (1- pn-len)))
         (header-len (+ 1 4 1 (length dcid) 1 (length scid)
                        (length (encode-varint (length token)))
                        (length token)
                        (length (encode-varint (+ pn-len (length payload))))
                        pn-len))
         (out (make-array (+ header-len (length payload))
                          :element-type '(unsigned-byte 8))))
    (let ((pos 1))
      (setf (aref out 0) first-byte)
      (setf pos (quic-emit-u32 out pos version))
      (setf pos (quic-emit-cid out pos dcid))
      (setf pos (quic-emit-cid out pos scid))
      (setf pos (quic-emit-varint-field out pos (length token)))
      (replace out token :start1 pos)
      (incf pos (length token))
      (setf pos (quic-emit-varint-field out pos (+ pn-len (length payload))))
      (setf pos (quic-emit-pn out pos pn pn-len))
      (replace out payload :start1 pos))
    out))

(defun quic-bounds-skip-cid (buf len-pos)
  "Skip length-prefixed CID whose length byte is at LEN-POS.
Returns end pos, or NIL when truncated or longer than 20 bytes."
  (when (>= len-pos (length buf))
    (return-from quic-bounds-skip-cid nil))
  (let ((cid-len (aref buf len-pos)))
    (when (> cid-len 20)
      (return-from quic-bounds-skip-cid nil))
    (let ((end (+ len-pos 1 cid-len)))
      (when (> end (length buf))
        (return-from quic-bounds-skip-cid nil))
      end)))

(defun quic-bounds-skip-token (buf pos)
  "Skip Initial Token varint plus bytes at POS. Returns new pos or NIL."
  (multiple-value-bind (tok-len tok-n) (decode-varint buf pos)
    (let ((end (+ pos tok-n tok-len)))
      (when (> end (length buf))
        (return-from quic-bounds-skip-token nil))
      end)))

(defun quic-long-header-bounds (buf)
  "Parse a long-header packet prefix in BUF (a full UDP datagram, possibly
with trailing datagram padding per RFC 9000 section 14.1, or coalesced packets).
Returns (values pn-offset packet-length): PN-OFFSET is the offset of the packet
number field and PACKET-LENGTH is the Length field value, so the packet occupies
BUF[0 .. pn-offset+packet-length]. Only reads HP-unprotected fields (type bits
are never masked), so PN-OFFSET does not depend on the protected PN length bits.
Returns NIL NIL if unparsable."
  (declare (optimize (safety 3)))
  (block bounds
    (handler-case
        (let ((pos 0))
          (when (< (length buf) 7)
            (return-from bounds (values nil nil)))
          (let ((first (aref buf 0)))
            (unless (= (logand first #x80) #x80)
              (return-from bounds (values nil nil)))
            (let ((ptype (ash (logand first #x30) -4)))
              (setf pos (quic-bounds-skip-cid buf 5))
              (when (or (null pos) (>= pos (length buf)))
                (return-from bounds (values nil nil)))
              ;; 0-RTT (type 1) carries no SCID; all others do.
              (unless (= ptype 1)
                (setf pos (quic-bounds-skip-cid buf pos))
                (when (null pos)
                  (return-from bounds (values nil nil))))
              (when (= ptype 0)
                (setf pos (quic-bounds-skip-token buf pos))
                (when (null pos)
                  (return-from bounds (values nil nil))))
              (multiple-value-bind (len len-n)
                  (decode-varint buf pos)
                (values (+ pos len-n) len)))))
      (error (c)
        (declare (ignore c))
        (values nil nil)))))

(defun decode-long-header-token (buf pos type)
  "Decode token field from long header. Returns (values token new-pos)."
  (if (= type 0)
      (multiple-value-bind (tok-len tok-n) (decode-varint buf pos)
        (incf pos tok-n)
        (when (> (+ pos tok-len) (length buf)) (error "token truncated"))
        (let ((tok (subseq buf pos (+ pos tok-len))))
          (incf pos tok-len)
          (values tok pos)))
      (values #() pos)))

(defun decode-long-header-cid (buf pos name)
  "Read length-prefixed CID at POS. Returns (values bytes new-pos)."
  (when (>= pos (length buf)) (error "~A len truncated" name))
  (let ((cid-len (aref buf pos))
        (start (1+ pos)))
    (when (> (+ start cid-len) (length buf)) (error "~A truncated" name))
    (values (subseq buf start (+ start cid-len)) (+ start cid-len))))

(defun decode-long-header-pn (buf pos first)
  "Read packet number at POS using FIRST's length bits.
Returns (values pn pn-len). A Length smaller than the packet number is a
truncated packet, not a short read."
  (let ((pn-len (1+ (logand first #x03)))
        (pn 0))
    (when (> (+ pos pn-len) (length buf)) (error "packet number truncated"))
    (dotimes (i pn-len)
      (setf pn (logior (ash pn 8) (aref buf (+ pos i)))))
    (values pn pn-len)))

(defun decode-0rtt-packet (buf pos version dcid first)
  "Decode a 0-RTT packet tail: Length, PN, payload (no SCID, no token).
Returns a quic-packet of type :0rtt."
  (multiple-value-bind (len len-n) (decode-varint buf pos)
    (incf pos len-n)
    (when (> (+ pos len) (length buf)) (error "payload truncated"))
    (multiple-value-bind (pn pn-len)
        (decode-long-header-pn buf pos first)
      (make-quic-packet :version version
                        :dcid (bytes->quic-cid dcid)
                        :scid (bytes->quic-cid (make-array 0 :element-type '(unsigned-byte 8)))
                        :packet-number pn
                        :packet-number-len pn-len
                        :type :0rtt
                        :token (make-array 0 :element-type '(unsigned-byte 8))
                        :payload (subseq buf (+ pos pn-len) (+ pos len))
                        :header-form :long
                        :header-len pos))))

(defun decode-long-header (buf)
  "Decode long header from BUF. Returns quic-packet."
  (when (< (length buf) 7) (error "packet too short"))
  (let ((first (aref buf 0)))
    (unless (= (logand first #x80) #x80) (error "not long header"))
    (let ((type (ash (logand first #x30) -4))
          (version (logior (ash (aref buf 1) 24) (ash (aref buf 2) 16)
                           (ash (aref buf 3) 8) (aref buf 4))))
      (multiple-value-bind (dcid pos) (decode-long-header-cid buf 5 "dcid")
        (if (= type 1)
            (decode-0rtt-packet buf pos version dcid first)
            (multiple-value-bind (scid pos) (decode-long-header-cid buf pos "scid")
          (multiple-value-bind (token pos)
              (decode-long-header-token buf pos type)
            (multiple-value-bind (len len-n) (decode-varint buf pos)
              (incf pos len-n)
              (when (> (+ pos len) (length buf)) (error "payload truncated"))
              (multiple-value-bind (pn pn-len)
                  (decode-long-header-pn buf pos first)
                (make-quic-packet :version version
                                  :dcid (bytes->quic-cid dcid)
                                  :scid (bytes->quic-cid scid)
                                  :packet-number pn
                                  :packet-number-len pn-len
                                  :type (case type (0 :initial) (1 :0rtt)
                                              (2 :handshake) (3 :retry))
                                  :token token
                                  :payload (subseq buf (+ pos pn-len) (+ pos len))
                                  :header-form :long
                                  :header-len pos))))))))))

(defun encode-short-header (pkt dcid-bytes)
  "Encode short header (1-RTT). DCID-BYTES is connection ID for header."
  (let* ((pn (or (quic-packet-packet-number pkt) 0))
         (pn-len (or (quic-packet-packet-number-len pkt) 4))
         (payload (or (quic-packet-payload pkt) #()))
         (first-byte (logior #x40 (logand (or (quic-packet-packet-number-len pkt) 0) #x03)))
         (out (make-array (+ 1 (length dcid-bytes) pn-len (length payload))
                          :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref out pos) first-byte) (incf pos)
    (replace out dcid-bytes :start1 pos) (incf pos (length dcid-bytes))
    (setf pos (quic-emit-pn out pos pn pn-len))
    (replace out payload :start1 pos)
    out))

;;; Version Negotiation (RFC 9000 sec 6)

(defun quic-build-version-negotiation-packet (dcid-bytes scid-bytes supported-versions)
  "Build a Version Negotiation packet. SUPPORTED-VERSIONS is a list of 32-bit version integers.
RFC 9000 17.2.1: one header byte, four version bytes (zero), then the length-
prefixed connection IDs. There is no second header byte - the pn-length byte
this used to emit shifted every field by one, so our own parser (which read
the DCID's first byte as its length) never agreed with our own builder."
  (let* ((num-versions (length supported-versions))
         (pkt-len (+ 1 4 1 (length dcid-bytes) 1 (length scid-bytes) (* 4 num-versions)))
         (pkt (make-array pkt-len :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; header-form=1, fixed=1, rest unused => 0xC0
    (setf (aref pkt 0) #xC0)
    (incf pos)
    (setf (aref pkt pos) #x00 (aref pkt (1+ pos)) #x00
          (aref pkt (+ pos 2)) #x00 (aref pkt (+ pos 3)) #x00)
    (incf pos 4)
    (setf (aref pkt pos) (length dcid-bytes))
    (incf pos)
    (replace pkt dcid-bytes :start1 pos)
    (incf pos (length dcid-bytes))
    (setf (aref pkt pos) (length scid-bytes))
    (incf pos)
    (replace pkt scid-bytes :start1 pos)
    (incf pos (length scid-bytes))
    (dolist (ver supported-versions)
      (setf (aref pkt pos) (logand (ash ver -24) #xFF))
      (setf (aref pkt (1+ pos)) (logand (ash ver -16) #xFF))
      (setf (aref pkt (+ pos 2)) (logand (ash ver -8) #xFF))
      (setf (aref pkt (+ pos 3)) (logand ver #xFF))
      (incf pos 4))
    pkt))

(defun quic-is-version-negotiation-p (pkt)
  "Return T if PKT (raw bytes) is a Version Negotiation packet."
  (and (>= (length pkt) 7)
       (= (logand (aref pkt 0) #x80) #x80)
       (= (logior (ash (aref pkt 1) 24) (ash (aref pkt 2) 16)
                  (ash (aref pkt 3) 8) (aref pkt 4))
          0)))

(defun quic-parse-version-negotiation (pkt)
  "Parse Version Negotiation packet. Returns list of supported versions.
The DCID length lives at offset 5 (RFC 9000 17.2.1); reading it from 7
took the DCID's own bytes as lengths. Each connection-ID length byte is
checked before it is trusted: a short packet claims nothing."
  (let ((pos 5)
        (len (length pkt))
        (versions '()))
    (unless (< pos len) (error "version negotiation truncated"))
    (let ((dcid-len (aref pkt pos)))
      (incf pos (1+ dcid-len))
      (unless (< pos len) (error "version negotiation truncated"))
      (let ((scid-len (aref pkt pos)))
        (incf pos (1+ scid-len))))
    (loop while (<= (+ pos 4) len)
          do (push (logior (ash (aref pkt pos) 24) (ash (aref pkt (1+ pos)) 16)
                           (ash (aref pkt (+ pos 2)) 8) (aref pkt (+ pos 3)))
                   versions)
             (incf pos 4))
    (nreverse versions)))

;;; Retry Packet (RFC 9000 sec 17.2.5)

(defparameter +retry-integrity-key+
  (make-array 16 :element-type '(unsigned-byte 8)
              :initial-contents '(#xBE #x0C #x69 #x0B #x9F #x66 #x57 #x5A
                                  #x1D #x76 #x6B #x54 #xE3 #x68 #xC8 #x4E)))

(defparameter +retry-integrity-nonce+
  (make-array 12 :element-type '(unsigned-byte 8)
              :initial-contents '(#x46 #x15 #x99 #xD3 #x5D #x63 #x2B #xF2
                                  #x23 #x98 #x25 #xBB)))

(defun quic-build-retry-packet (version dcid-bytes scid-bytes token)
  "Build a Retry packet. TOKEN is a variable-length opaque value."
  (let* ((pkt-len (+ 1 4 1 (length dcid-bytes) 1 (length scid-bytes)
                     (length token) 16))
         (pkt (make-array pkt-len :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; First byte: header-form=1, fixed=1, type=3 (retry), type-specific=0 => 0xF0
    (setf (aref pkt 0) #xF0)
    (incf pos)
    ;; Version (4 bytes, big-endian)
    (setf (aref pkt pos) (logand (ash version -24) #xFF))
    (setf (aref pkt (+ pos 1)) (logand (ash version -16) #xFF))
    (setf (aref pkt (+ pos 2)) (logand (ash version -8) #xFF))
    (setf (aref pkt (+ pos 3)) (logand version #xFF))
    (incf pos 4)
    ;; DCID
    (setf (aref pkt pos) (length dcid-bytes))
    (incf pos)
    (replace pkt dcid-bytes :start1 pos)
    (incf pos (length dcid-bytes))
    ;; SCID
    (setf (aref pkt pos) (length scid-bytes))
    (incf pos)
    (replace pkt scid-bytes :start1 pos)
    (incf pos (length scid-bytes))
    ;; Token
    (replace pkt token :start1 pos)
    (incf pos (length token))
    ;; Integrity tag over the pseudo-packet (ODCID prefix + packet).
    (let* ((aad (quic-retry-pseudo-packet dcid-bytes (subseq pkt 0 pos)))
           (tag (quic-retry-integrity-tag aad)))
      (replace pkt tag :start1 pos))
    pkt))

(defun quic-retry-pseudo-packet (odcid packet-without-tag)
  "Build the Retry pseudo-packet: ODCID length, ODCID, packet bytes."
  (let ((out (make-array (+ 1 (length odcid) (length packet-without-tag))
                         :element-type '(unsigned-byte 8))))
    (setf (aref out 0) (length odcid))
    (replace out odcid :start1 1)
    (replace out packet-without-tag :start1 (1+ (length odcid)))
    out))

(defun quic-retry-integrity-tag (aad)
  "Compute Retry integrity tag over AAD (a pseudo-packet) with the
RFC 9001 section 5.8 key and nonce."
  (multiple-value-bind (ct tag)
      (cl-ssl.crypto:aes-128-gcm-encrypt +retry-integrity-key+
                                          +retry-integrity-nonce+
                                          (make-array 0 :element-type '(unsigned-byte 8))
                                          aad)
    (declare (ignore ct))
    tag))

(defun quic-is-retry-packet-p (first-byte)
  "Return T if FIRST-BYTE indicates a Retry packet (long header, type=3)."
  (and (= (logand first-byte #x80) #x80) ; header form = long
       (= (ash (logand first-byte #x30) -4) 3))) ; type = 3
