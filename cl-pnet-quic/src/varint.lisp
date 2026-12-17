(in-package #:cl-pnet-quic)

;;; RFC 9000 varint (62-bit, network byte order)
;;; 2-bit prefix encodes length: 00=1, 01=2, 10=4, 11=8 bytes

(defconstant +quic-frame-datagram+ #x30
  "DATAGRAM frame type (RFC 9220 section 4).")

(defconstant +quic-frame-encoding-error+ #x07
  "CONNECTION_CLOSE code for a frame that cannot be parsed (RFC 9000 19).")

(defconstant +quic-crypto-error+ #x133
  "CRYPTO_ERROR base code (RFC 9000 20.1); 0x100 + the TLS alert, so
0x133 is TLS decrypt_error.")

(defconstant +quic-flow-control-error+ #x03
  "CONNECTION_CLOSE code for exceeding a flow control limit (RFC 9000 20.1).")

(defconstant +quic-stream-limit-error+ #x04
  "CONNECTION_CLOSE code for opening more streams than were allowed
(RFC 9000 4.6, 20.1).")

(defconstant +quic-internal-error+ #x0a
  "CONNECTION_CLOSE code for an implementation error (RFC 9000 21.1).")

(defconstant +quic-transport-parameter-error+ #x08
  "CONNECTION_CLOSE code for malformed, invalid, or missing transport
parameters (RFC 9000 section 20.1); crypto.lisp returns it from
QUIC-VALIDATE-CLIENT-TRANSPORT-PARAMS.")

(define-condition quic-frame-error (error)
  ((reason :initarg :reason :initform "malformed frame"))
  ;; SLOT-VALUE, not the generated accessor: the report lambda is compiled
  ;; as part of DEFINE-CONDITION, before the accessors exist.
  (:report (lambda (c s) (format s "~A" (slot-value c 'reason)))))

(defun require-bytes (buf pos n what &optional (end (length buf)))
  "Signal a QUIC-FRAME-ERROR unless BUF has N readable bytes at POS, up to
END (default: the whole vector). Returns the position just past them. Every
wire parser funnels peer-supplied lengths through this, so a truncated frame
becomes a clean FRAME_ENCODING_ERROR close instead of an array-index error
escaping the handler and taking the whole event loop down.

END is for a reassembly buffer whose fill pointer runs ahead of the
contiguous bytes: a header that straddles the hole must count as truncated,
not read the zeroes, which is what a bounded reader gets wrong if it only
checks the vector's length."
  ;; N comes straight from a decoded QUIC varint, which can be as large as
  ;; 2^62-1 and therefore not a fixnum on 64-bit implementations. Declaring
  ;; it FIXNUM lets the compiler drop the bignum representation check; CCL
  ;; then treats the value as a corrupt immediate. Compare generically.
  (declare (type (vector (unsigned-byte 8)) buf) (type fixnum pos)
           (type (integer 0) n) (type string what) (type fixnum end))
  (when (> (+ pos n) end)
    (error 'quic-frame-error
           :reason (format nil "~A needs ~A bytes at offset ~A, only ~A available"
                           what n pos (max 0 (- end pos)))))
  (+ pos n))

(defun decode-varint (buf pos &optional (end (length buf)))
  "Decode varint from BUF at POS, reading no further than END. Returns
(values N bytes-consumed). Truncation is a QUIC-FRAME-ERROR, so a short
packet produces a connection close rather than a generic error that callers
are liable to let escape. A caller with a reassembly buffer passes END, the
contiguous length, because its fill pointer may sit past a hole."
  (declare (type (vector (unsigned-byte 8)) buf) (type fixnum pos)
           (type fixnum end))
  (when (>= pos end)
    (error 'quic-frame-error :reason (format nil "varint truncated at ~A" pos)))
  (let ((b (aref buf pos)))
    (case (ash b -6)
      (0 (values (logand b #x3F) 1))
      (1 (require-bytes buf pos 2 "varint" end)
         (values (logior (ash (logand b #x3F) 8) (aref buf (1+ pos))) 2))
      (2 (require-bytes buf pos 4 "varint" end)
         (values (logior (ash (logand b #x3F) 24)
                         (ash (aref buf (1+ pos)) 16)
                         (ash (aref buf (+ pos 2)) 8)
                         (aref buf (+ pos 3))) 4))
      (3 (require-bytes buf pos 8 "varint" end)
         (values (logior (ash (logand b #x3F) 56)
                         (ash (aref buf (1+ pos)) 48)
                         (ash (aref buf (+ pos 2)) 40)
                         (ash (aref buf (+ pos 3)) 32)
                         (ash (aref buf (+ pos 4)) 24)
                         (ash (aref buf (+ pos 5)) 16)
                         (ash (aref buf (+ pos 6)) 8)
                         (aref buf (+ pos 7))) 8)))))

(defun encode-varint (n)
  "Encode integer N (0 <= N < 2^62) as QUIC varint bytes. Returns (vector (unsigned-byte 8))."
  (declare (type (integer 0 4611686018427387903) n))
  (cond ((< n 64)
         (make-array 1 :element-type '(unsigned-byte 8) :initial-contents (list n)))
        ((< n 16384)
         (let ((v (make-array 2 :element-type '(unsigned-byte 8))))
           (setf (aref v 0) (logior #x40 (ash n -8))
                 (aref v 1) (logand n #xFF))
           v))
        ((< n 1073741824)
         (let ((v (make-array 4 :element-type '(unsigned-byte 8))))
           (setf (aref v 0) (logior #x80 (ash n -24))
                 (aref v 1) (logand (ash n -16) #xFF)
                 (aref v 2) (logand (ash n -8) #xFF)
                 (aref v 3) (logand n #xFF))
           v))
        (t
         (let ((v (make-array 8 :element-type '(unsigned-byte 8))))
           (setf (aref v 0) (logior #xC0 (ash n -56))
                 (aref v 1) (logand (ash n -48) #xFF)
                 (aref v 2) (logand (ash n -40) #xFF)
                 (aref v 3) (logand (ash n -32) #xFF)
                 (aref v 4) (logand (ash n -24) #xFF)
                 (aref v 5) (logand (ash n -16) #xFF)
                 (aref v 6) (logand (ash n -8) #xFF)
                 (aref v 7) (logand n #xFF))
           v))))

