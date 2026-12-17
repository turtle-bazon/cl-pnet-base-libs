(in-package #:cl-pnet-quic)

;;; QPACK: Field Compression for HTTP/3 (RFC 9204)
;;; Full implementation with static table (99 entries) and dynamic table.

;;; ============================================================
;;; Static Table (RFC 9204 Appendix A, indices 0-98)
;;; ============================================================

(defstruct qpack-static-entry
  (name "" :type string)
  (value "" :type string))

(defvar *qpack-static-table*
  (vector
    ;; 0
    (make-qpack-static-entry :name ":authority" :value "")
    ;; 1
    (make-qpack-static-entry :name ":path" :value "/")
    ;; 2
    (make-qpack-static-entry :name "age" :value "0")
    ;; 3
    (make-qpack-static-entry :name "content-disposition" :value "")
    ;; 4
    (make-qpack-static-entry :name "content-length" :value "0")
    ;; 5
    (make-qpack-static-entry :name "cookie" :value "")
    ;; 6
    (make-qpack-static-entry :name "date" :value "")
    ;; 7
    (make-qpack-static-entry :name "etag" :value "")
    ;; 8
    (make-qpack-static-entry :name "if-modified-since" :value "")
    ;; 9
    (make-qpack-static-entry :name "if-none-match" :value "")
    ;; 10
    (make-qpack-static-entry :name "last-modified" :value "")
    ;; 11
    (make-qpack-static-entry :name "link" :value "")
    ;; 12
    (make-qpack-static-entry :name "location" :value "")
    ;; 13
    (make-qpack-static-entry :name "referer" :value "")
    ;; 14
    (make-qpack-static-entry :name "set-cookie" :value "")
    ;; 15
    (make-qpack-static-entry :name ":method" :value "CONNECT")
    ;; 16
    (make-qpack-static-entry :name ":method" :value "DELETE")
    ;; 17
    (make-qpack-static-entry :name ":method" :value "GET")
    ;; 18
    (make-qpack-static-entry :name ":method" :value "HEAD")
    ;; 19
    (make-qpack-static-entry :name ":method" :value "OPTIONS")
    ;; 20
    (make-qpack-static-entry :name ":method" :value "POST")
    ;; 21
    (make-qpack-static-entry :name ":method" :value "PUT")
    ;; 22
    (make-qpack-static-entry :name ":scheme" :value "http")
    ;; 23
    (make-qpack-static-entry :name ":scheme" :value "https")
    ;; 24
    (make-qpack-static-entry :name ":status" :value "103")
    ;; 25
    (make-qpack-static-entry :name ":status" :value "200")
    ;; 26
    (make-qpack-static-entry :name ":status" :value "304")
    ;; 27
    (make-qpack-static-entry :name ":status" :value "404")
    ;; 28
    (make-qpack-static-entry :name ":status" :value "503")
    ;; 29
    (make-qpack-static-entry :name "accept" :value "*/*")
    ;; 30
    (make-qpack-static-entry :name "accept" :value "application/dns-message")
    ;; 31
    (make-qpack-static-entry :name "accept-encoding" :value "gzip, deflate, br")
    ;; 32
    (make-qpack-static-entry :name "accept-ranges" :value "bytes")
    ;; 33
    (make-qpack-static-entry :name "access-control-allow-headers" :value "cache-control")
    ;; 34
    (make-qpack-static-entry :name "access-control-allow-headers" :value "content-type")
    ;; 35
    (make-qpack-static-entry :name "access-control-allow-origin" :value "*")
    ;; 36
    (make-qpack-static-entry :name "cache-control" :value "max-age=0")
    ;; 37
    (make-qpack-static-entry :name "cache-control" :value "max-age=2592000")
    ;; 38
    (make-qpack-static-entry :name "cache-control" :value "max-age=604800")
    ;; 39
    (make-qpack-static-entry :name "cache-control" :value "no-cache")
    ;; 40
    (make-qpack-static-entry :name "cache-control" :value "no-store")
    ;; 41
    (make-qpack-static-entry :name "cache-control" :value "public, max-age=31536000")
    ;; 42
    (make-qpack-static-entry :name "content-encoding" :value "br")
    ;; 43
    (make-qpack-static-entry :name "content-encoding" :value "gzip")
    ;; 44
    (make-qpack-static-entry :name "content-type" :value "application/dns-message")
    ;; 45
    (make-qpack-static-entry :name "content-type" :value "application/javascript")
    ;; 46
    (make-qpack-static-entry :name "content-type" :value "application/json")
    ;; 47
    (make-qpack-static-entry :name "content-type" :value "application/x-www-form-urlencoded")
    ;; 48
    (make-qpack-static-entry :name "content-type" :value "image/gif")
    ;; 49
    (make-qpack-static-entry :name "content-type" :value "image/jpeg")
    ;; 50
    (make-qpack-static-entry :name "content-type" :value "image/png")
    ;; 51
    (make-qpack-static-entry :name "content-type" :value "text/css")
    ;; 52
    (make-qpack-static-entry :name "content-type" :value "text/html; charset=utf-8")
    ;; 53
    (make-qpack-static-entry :name "content-type" :value "text/plain")
    ;; 54
    (make-qpack-static-entry :name "content-type" :value "text/plain;charset=utf-8")
    ;; 55
    (make-qpack-static-entry :name "range" :value "bytes=0-")
    ;; 56
    (make-qpack-static-entry :name "strict-transport-security" :value "max-age=31536000")
    ;; 57
    (make-qpack-static-entry :name "strict-transport-security" :value "max-age=31536000; includesubdomains")
    ;; 58
    (make-qpack-static-entry :name "strict-transport-security" :value "max-age=31536000; includesubdomains; preload")
    ;; 59
    (make-qpack-static-entry :name "vary" :value "accept-encoding")
    ;; 60
    (make-qpack-static-entry :name "vary" :value "origin")
    ;; 61
    (make-qpack-static-entry :name "x-content-type-options" :value "nosniff")
    ;; 62
    (make-qpack-static-entry :name "x-xss-protection" :value "1; mode=block")
    ;; 63
    (make-qpack-static-entry :name ":status" :value "100")
    ;; 64
    (make-qpack-static-entry :name ":status" :value "204")
    ;; 65
    (make-qpack-static-entry :name ":status" :value "206")
    ;; 66
    (make-qpack-static-entry :name ":status" :value "302")
    ;; 67
    (make-qpack-static-entry :name ":status" :value "400")
    ;; 68
    (make-qpack-static-entry :name ":status" :value "403")
    ;; 69
    (make-qpack-static-entry :name ":status" :value "421")
    ;; 70
    (make-qpack-static-entry :name ":status" :value "425")
    ;; 71
    (make-qpack-static-entry :name ":status" :value "500")
    ;; 72
    (make-qpack-static-entry :name "accept-language" :value "")
    ;; 73
    (make-qpack-static-entry :name "access-control-allow-credentials" :value "FALSE")
    ;; 74
    (make-qpack-static-entry :name "access-control-allow-credentials" :value "TRUE")
    ;; 75
    (make-qpack-static-entry :name "access-control-allow-headers" :value "*")
    ;; 76
    (make-qpack-static-entry :name "access-control-allow-methods" :value "get")
    ;; 77
    (make-qpack-static-entry :name "access-control-allow-methods" :value "get, post, options")
    ;; 78
    (make-qpack-static-entry :name "access-control-allow-methods" :value "options")
    ;; 79
    (make-qpack-static-entry :name "access-control-expose-headers" :value "content-length")
    ;; 80
    (make-qpack-static-entry :name "access-control-request-headers" :value "content-type")
    ;; 81
    (make-qpack-static-entry :name "access-control-request-method" :value "get")
    ;; 82
    (make-qpack-static-entry :name "access-control-request-method" :value "post")
    ;; 83
    (make-qpack-static-entry :name "alt-svc" :value "clear")
    ;; 84
    (make-qpack-static-entry :name "authorization" :value "")
    ;; 85
    (make-qpack-static-entry :name "content-security-policy" :value "script-src 'none'; object-src 'none'; base-uri 'none'")
    ;; 86
    (make-qpack-static-entry :name "early-data" :value "1")
    ;; 87
    (make-qpack-static-entry :name "expect-ct" :value "")
    ;; 88
    (make-qpack-static-entry :name "forwarded" :value "")
    ;; 89
    (make-qpack-static-entry :name "if-range" :value "")
    ;; 90
    (make-qpack-static-entry :name "origin" :value "")
    ;; 91
    (make-qpack-static-entry :name "purpose" :value "prefetch")
    ;; 92
    (make-qpack-static-entry :name "server" :value "")
    ;; 93
    (make-qpack-static-entry :name "timing-allow-origin" :value "*")
    ;; 94
    (make-qpack-static-entry :name "upgrade-insecure-requests" :value "1")
    ;; 95
    (make-qpack-static-entry :name "user-agent" :value "")
    ;; 96
    (make-qpack-static-entry :name "x-forwarded-for" :value "")
    ;; 97
    (make-qpack-static-entry :name "x-frame-options" :value "deny")
    ;; 98
    (make-qpack-static-entry :name "x-frame-options" :value "sameorigin")
  )
  "QPACK static table (RFC 9204 Appendix A). 99 entries, indexed from 0.")

(defun qpack-static-lookup (name value)
  "Find static table entry matching NAME and VALUE. Returns index or NIL."
  (dotimes (i (length *qpack-static-table*))
    (let ((entry (aref *qpack-static-table* i)))
      (when (and (string= (qpack-static-entry-name entry) name)
                 (string= (qpack-static-entry-value entry) value))
        (return i)))))

(defun qpack-static-lookup-name (name)
  "Find first static table entry matching NAME only. Returns (values index value) or NIL."
  (dotimes (i (length *qpack-static-table*))
    (let ((entry (aref *qpack-static-table* i)))
      (when (string= (qpack-static-entry-name entry) name)
        (return (values i (qpack-static-entry-value entry)))))))

;;; ============================================================
;;; Dynamic Table
;;; ============================================================

(defstruct qpack-dynamic-entry
  (name "" :type string)
  (value "" :type string)
  (size 0 :type fixnum))

(defstruct qpack-dynamic-table
  (entries (make-array 0 :adjustable t :fill-pointer 0))
  (size 0 :type fixnum)
  (capacity 0 :type fixnum)
  (insert-count 0 :type fixnum))

(define-condition qpack-decompression-error (error)
  ((reason :initarg :reason :initform "malformed field section"))
  ;; SLOT-VALUE: the report lambda is compiled before the accessors exist.
  (:report (lambda (c s) (format s "QPACK decompression failure: ~A"
                                 (slot-value c 'reason)))))

(defun qpack-calculate-entry-size (name value)
  "Calculate size of a dynamic table entry (RFC 9204 sec 3.2.1)."
  (+ (length name) (length value) 32))

(defun qpack-dynamic-insert (table name value &key strict)
  "Insert NAME/VALUE, evicting the oldest entries to make room. Returns the
absolute index of the new entry, or NIL when it does not even fit an empty
table. The encoder treats that as \"do not insert\"; the decoder passes
STRICT, because a peer that tells us to hold an entry larger than our
capacity is a decompression failure (RFC 9204 3.2.2), not a silent drop."
  (let* ((entry-size (qpack-calculate-entry-size name value))
         (capacity (qpack-dynamic-table-capacity table))
         (entries (qpack-dynamic-table-entries table)))
    (when (> entry-size capacity)
      (when strict
        (error 'qpack-decompression-error
               :reason (format nil "entry of size ~A exceeds the capacity ~A"
                               entry-size capacity)))
      (return-from qpack-dynamic-insert nil))
    (loop while (and (> (+ (qpack-dynamic-table-size table) entry-size) capacity)
                      (> (length entries) 0))
          do (let ((evicted (aref entries 0)))
               (decf (qpack-dynamic-table-size table)
                     (qpack-dynamic-entry-size evicted))
               (vector-pop entries)))
    (vector-push-extend (make-qpack-dynamic-entry
                         :name name :value value :size entry-size)
                        entries)
    (incf (qpack-dynamic-table-size table) entry-size)
    (incf (qpack-dynamic-table-insert-count table))
    (- (qpack-dynamic-table-insert-count table) 1)))

(defun qpack-decode-insert (table name value)
  "Insert an entry a peer asked us to keep, tolerating a table too small for
it. RFC 9204 section 3.2.2 calls a refused insert a decompression failure,
and that is what QPACK-DYNAMIC-INSERT does with :STRICT. We do not take the
connection down for it: the field line carries the name and value inline, so
the section still decodes correctly and only a later reference to the entry
would be unresolvable, which is an error in its own right. Real peers do send
N=0 lines without ever announcing a capacity (aioquic 1.3.0 does), and
failing the whole connection over an entry we can simply not keep is a far
worse outcome than keeping the request.

Silent on purpose: we advertise no dynamic table capacity, so a peer that
inserts is doing something we expect and cannot act on. Logging it put one
line per field on every request from such a peer, which is noise, not a
signal."
  (let ((size (qpack-calculate-entry-size name value))
        (capacity (qpack-dynamic-table-capacity table)))
    (when (> size capacity)
      (return-from qpack-decode-insert nil))
    (qpack-dynamic-insert table name value)))

(defun qpack-dynamic-lookup (table name value)
  "Find dynamic table entry matching NAME and VALUE.
Returns absolute index (0-based from oldest) or NIL."
  (let ((entries (qpack-dynamic-table-entries table))
        (base (- (qpack-dynamic-table-insert-count table)
                 (length (qpack-dynamic-table-entries table)))))
    (dotimes (i (length entries))
      (let ((entry (aref entries i)))
        (when (and (string= (qpack-dynamic-entry-name entry) name)
                   (string= (qpack-dynamic-entry-value entry) value))
          (return (+ base i)))))))

(defun qpack-dynamic-lookup-name-only (table name)
  "Find first dynamic table entry matching NAME only.
Returns (values absolute-index value) or NIL."
  (let ((entries (qpack-dynamic-table-entries table))
        (base (- (qpack-dynamic-table-insert-count table)
                 (length (qpack-dynamic-table-entries table)))))
    (dotimes (i (length entries))
      (let ((entry (aref entries i)))
        (when (string= (qpack-dynamic-entry-name entry) name)
          (return (values (+ base i) (qpack-dynamic-entry-value entry))))))))

(defun qpack-dynamic-get-entry (table abs-index)
  "Get dynamic table entry by absolute index."
  (let* ((entries (qpack-dynamic-table-entries table))
         (base (- (qpack-dynamic-table-insert-count table)
                  (length entries)))
         (rel (- abs-index base)))
    (when (and (>= rel 0) (< rel (length entries)))
      (aref entries rel))))

;;; ============================================================
;;; QPACK Context (encoder + decoder)
;;; ============================================================

(defstruct qpack-context
  (static-table *qpack-static-table*)
  (dynamic-table (make-qpack-dynamic-table))
  (max-table-capacity 4096)
  (insert-count 0 :type fixnum)
  (known-received-count 0 :type fixnum)
  (sections (make-array 4 :element-type 'fixnum :adjustable t :fill-pointer 0))
  (section-count 0 :type fixnum)
  (pending-ack (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0))
  (pending-encoder (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0))
  ;; Cached encoding of the last header list. Valid only when the dynamic
  ;; table's insert count has not moved since: the encoded bytes reference
  ;; that insert count, so a changed table invalidates them. A server whose
  ;; responses carry the same headers every request (the common case) then
  ;; skips QPACK-ENCODE-ONE on every field after the first few.
  (cached-headers nil)
  (cached-insert-count 0 :type fixnum)
  (cached-encoded nil))

(defun make-qpack-encoder (&optional (max-capacity 4096))
  "Create a QPACK encoder context. MAX-CAPACITY is the largest table the peer
could grant us (its SETTINGS_QPACK_MAX_TABLE_CAPACITY); our own table starts
empty, because a peer only lets us keep entries once we have told it how
much room we want (RFC 9204 3.2.3)."
  (let ((ctx (make-qpack-context :max-table-capacity max-capacity)))
    (setf (qpack-context-dynamic-table ctx)
          (make-qpack-dynamic-table :capacity 0))
    ctx))

(defun qpack-evict-to-fit (table)
  "Drop the oldest entries until the table fits its own capacity."
  (loop while (and (> (qpack-dynamic-table-size table) 0)
                   (> (qpack-dynamic-table-size table)
                      (qpack-dynamic-table-capacity table)))
        do (let ((oldest (aref (qpack-dynamic-table-entries table) 0)))
             (decf (qpack-dynamic-table-size table)
                   (qpack-dynamic-entry-size oldest))
             (setf (qpack-dynamic-table-entries table)
                   (subseq (qpack-dynamic-table-entries table) 1))))
  table)

(defun qpack-apply-peer-capacity (ctx capacity)
  "Cap the encoder at CAPACITY, the most the peer's
SETTINGS_QPACK_MAX_TABLE_CAPACITY says it can hold (RFC 9204 3.2.3).

We build our encoder with the ceiling we would like and only learn the real
limit when the peer's SETTINGS arrives, so without this the first thing we do
is insert entries the peer never agreed to keep - which it is entitled to treat
as a decoding failure. A limit that arrives below what we have already
inserted evicts the excess, which is the point of a capacity limit."
  (when (and ctx (integerp capacity) (not (minusp capacity)))
    (setf (qpack-context-max-table-capacity ctx) capacity)
    (let ((table (qpack-context-dynamic-table ctx)))
      ;; Both directions: the limit can arrive lower than what we assumed, and
      ;; only the lower one is a limit. Raising it is what lets us keep entries.
      (setf (qpack-dynamic-table-capacity table) capacity)
      (qpack-evict-to-fit table))))

(defun make-qpack-decoder (&optional (max-capacity 4096))
  "Create a QPACK decoder context. Our table starts empty and only grows when
the peer's encoder sends Set Dynamic Table Capacity."
  (let ((ctx (make-qpack-context :max-table-capacity max-capacity)))
    (setf (qpack-context-dynamic-table ctx)
          (make-qpack-dynamic-table :capacity 0))
    ctx))

;;; ============================================================
;;; Varint encoding (reuse from packet.lisp if available)
;;; ============================================================

(defun qpack-encode-varint (value prefix-bits)
  "Encode varint with given prefix bits. Returns byte vector."
  (let ((prefix-max (1- (ash 1 prefix-bits))))
    (if (< value prefix-max)
        (vector value)
        (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
          (vector-push-extend prefix-max out)
          (decf value prefix-max)
          (loop while (>= value 128)
                do (vector-push-extend (logior #x80 (logand value #x7f)) out)
                   (setf value (ash value -7)))
          (vector-push-extend value out)
          out))))

(defun qpack-decode-varint (bytes offset prefix-bits)
  "Decode varint from BYTES at OFFSET with PREFIX-BITS prefix.
Returns (values integer bytes-consumed). Truncated input yields a
partial result instead of signaling an error."
  (let ((prefix-max (1- (ash 1 prefix-bits)))
        (multiplier 1)
        (result 0)
        (pos offset))
    (when (>= pos (length bytes))
      (return-from qpack-decode-varint (values 0 0)))
    (let ((first-byte (aref bytes pos)))
      (setf result (logand first-byte prefix-max))
      (incf pos)
      (when (= result prefix-max)
        (loop while (< pos (length bytes)) do
          (let ((byte (aref bytes pos)))
            (incf result (* (logand byte #x7f) multiplier))
            (setf multiplier (* multiplier 128))
            (incf pos)
            (when (not (logbitp 7 byte))
              (return)))))
      (values result (- pos offset)))))

;;; ============================================================
;;; QPACK Encoder: encode headers to bytes
;;; ============================================================

(defun qpack-emit-varint (out encoded)
  "Push all bytes of ENCODED varint vector onto OUT."
  (dotimes (i (length encoded))
    (vector-push-extend (aref encoded i) out)))

(defun qpack-emit-bytes (out bytes)
  "Push all BYTES onto OUT."
  (dotimes (i (length bytes))
    (vector-push-extend (aref bytes i) out)))

(defun qpack-emit-first (out first-mask encoded)
  "Push FIRST-MASK or'd with ENCODED's first byte, then the rest."
  (vector-push-extend (logior first-mask (aref encoded 0)) out)
  (dotimes (i (1- (length encoded)))
    (vector-push-extend (aref encoded (1+ i)) out)))

(defun qpack-emit-string (out str-bytes)
  "Push 7-bit-prefixed string literal of STR-BYTES onto OUT."
  (qpack-emit-varint out (qpack-encode-varint (length str-bytes) 7))
  (qpack-emit-bytes out str-bytes))

(defun qpack-encode-static-indexed (out static-idx)
  "Indexed Field Line, Static Table."
  (qpack-emit-first out #xC0 (qpack-encode-varint static-idx 6)))

(defun qpack-ask-insert-p (ctx)
  "True when a literal we emit may ask the peer to insert the field line
into its dynamic table, which is only reasonable while we hold capacity of
our own: a peer whose table is empty may treat the request as a
decompression failure (RFC 9204 3.2.2), so with no room the honest encoding
is N=1."
  (plusp (qpack-dynamic-table-capacity (qpack-context-dynamic-table ctx))))

(defun qpack-encode-static-nameref (out ctx name-idx value)
  "Literal with Static Name Reference, plus literal value. The form is
01 N T NameIndex(4+), so N is bit 5 and T (static) is bit 4."
  (qpack-emit-first out (logior #x50 (if (qpack-ask-insert-p ctx) 0 #x20))
                    (qpack-encode-varint name-idx 4))
  (qpack-emit-string out (flexi-streams:string-to-octets value :external-format :utf-8)))

(defun qpack-encode-dynamic-indexed (out dyn-table dyn-idx)
  "Indexed Field Line, Dynamic Table. Returns DYN-IDX, the absolute index
the decoder will resolve, so the caller can set Required Insert Count."
  (let ((rel-index (- (qpack-dynamic-table-insert-count dyn-table) dyn-idx 1)))
    (qpack-emit-first out #x80 (qpack-encode-varint rel-index 6))
    dyn-idx))

(defun qpack-encode-dynamic-nameref (out ctx dyn-table dyn-name-idx value)
  "Literal with Dynamic Name Reference, plus literal value. Returns the
absolute index the decoder will resolve."
  (let ((rel-index (- (qpack-dynamic-table-insert-count dyn-table) dyn-name-idx 1)))
    ;; Same form with T=0: the name comes from the dynamic table.
    (qpack-emit-first out (logior #x40 (if (qpack-ask-insert-p ctx) 0 #x20))
                      (qpack-encode-varint rel-index 4))
    (qpack-emit-string out (flexi-streams:string-to-octets value :external-format :utf-8))
    dyn-name-idx))

(defun qpack-encode-literal (out ctx name value)
  "Literal with Literal Name. The entry is inserted locally as well, so the
N bit follows whether that insert actually happened."
  (let* ((dyn-table (qpack-context-dynamic-table ctx))
         (inserted (and (plusp (qpack-dynamic-table-capacity dyn-table))
                        (qpack-dynamic-insert dyn-table name value)))
         (name-bytes (flexi-streams:string-to-octets name :external-format :utf-8))
         (val-bytes (flexi-streams:string-to-octets value :external-format :utf-8)))
    ;; 001 N H NameLen(3+): N is bit 4 here, not bit 5 as in the name
    ;; reference form.
    (qpack-emit-first out (if inserted #x20 #x30)
                      (qpack-encode-varint (length name-bytes) 3))
    (qpack-emit-bytes out name-bytes)
    (qpack-emit-string out val-bytes)))

(defun qpack-encode-one (out ctx name value)
  "Encode single header onto OUT via static then dynamic table. Returns
the absolute dynamic-table index referenced, or NIL for a static-only
field line."
  (let ((static-idx (qpack-static-lookup name value)))
    (if static-idx
        (progn (qpack-encode-static-indexed out static-idx) nil)
        (multiple-value-bind (name-idx name-val)
            (qpack-static-lookup-name name)
          (declare (ignore name-val))
          (if name-idx
              (progn (qpack-encode-static-nameref out ctx name-idx value) nil)
              (qpack-encode-dynamic-one out ctx name value))))))

(defun qpack-encoder-known-received-p (ctx abs-index)
  "True when the peer has acknowledged ABS-INDEX, so a field section may
reference it. An entry the peer has not confirmed decoding is ours alone: a
reference it cannot resolve fails the whole field section, which would
truncate the request instead of returning it."
  (< abs-index (qpack-context-known-received-count ctx)))

(defun qpack-encode-dynamic-one (out ctx name value)
  "Encode NAME/VALUE through the dynamic table only for entries the peer
has acknowledged; otherwise emit a literal, which needs no shared state.
The entry is still inserted locally so later requests can reference it
once an acknowledgment arrives."
  (let* ((dyn-table (qpack-context-dynamic-table ctx))
         (dyn-idx (qpack-dynamic-lookup dyn-table name value)))
    (cond ((and dyn-idx (qpack-encoder-known-received-p ctx dyn-idx))
           (qpack-encode-dynamic-indexed out dyn-table dyn-idx))
          (t
           (multiple-value-bind (dyn-name-idx dyn-name-val)
               (qpack-dynamic-lookup-name-only dyn-table name)
             (declare (ignore dyn-name-val))
             (if (and dyn-name-idx
                      (qpack-encoder-known-received-p ctx dyn-name-idx))
                 (qpack-encode-dynamic-nameref out ctx dyn-table dyn-name-idx value)
                 (progn (qpack-encode-literal out ctx name value) nil)))))))

(defun qpack-encode-base (delta)
  "Encode the Base field: sign bit plus a 7-bit prefixed varint (RFC 9204
4.5.1.1). DELTA is insert-count minus required-insert-count."
  (let ((encoded (qpack-encode-varint (abs delta) 7)))
    (if (minusp delta)
        ;; Sign 1, then the magnitude; the decoder recomputes the -1.
        (let ((out (make-array (length encoded) :element-type '(unsigned-byte 8)))
              (sign-mask #x80))
          (setf (aref out 0) (logior (logand (aref encoded 0) #x7F) sign-mask))
          (replace out encoded :start1 1 :start2 1)
          out)
        encoded)))

(defun qpack-section-header (insert-count max-referenced)
  "Build the field-section prefix: Required Insert Count and Base.
REQUIRED is one past the highest absolute index this section references,
or zero when it references none. Claiming a higher count than the section
needs makes a peer with a smaller table reject the whole section, so this
has to follow the references actually emitted (RFC 9204 4.5.1)."
  (let ((required (if max-referenced (1+ max-referenced) 0))
        (header (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (qpack-emit-varint header (qpack-encode-varint required 8))
    (qpack-emit-bytes header (qpack-encode-base (- insert-count required)))
    header))

(defun qpack-encode (ctx headers)
  "Encode HEADERS list of name/value pairs to QPACK bytes.
Each encoded section is recorded with the insert count it references, so a
Section Acknowledgment from the peer later tells us exactly which entries
its decoder has (RFC 9204 2.1.1)."
  (let ((dyn (qpack-context-dynamic-table ctx))
        (insert-count (qpack-dynamic-table-insert-count
                       (qpack-context-dynamic-table ctx))))
    ;; Cache hit: identical headers, same insert count.
    (when (and (qpack-context-cached-headers ctx)
               (equal headers (qpack-context-cached-headers ctx))
               (= insert-count (qpack-context-cached-insert-count ctx)))
      (qpack-record-section ctx insert-count)
      (return-from qpack-encode (qpack-context-cached-encoded ctx)))
    ;; Normal encode.
    (let ((out (make-array 0 :element-type '(unsigned-byte 8)
                             :adjustable t :fill-pointer 0))
          (max-referenced nil))
      (dolist (h headers)
        (let ((ref (qpack-encode-one out ctx (car h) (cdr h))))
          (when (and ref (or (null max-referenced) (> ref max-referenced)))
            (setf max-referenced ref))))
      (let ((final-insert-count (qpack-dynamic-table-insert-count dyn)))
        (qpack-record-section ctx final-insert-count)
        (let* ((header (qpack-section-header final-insert-count max-referenced))
               (result (make-array (+ (length header) (length out))
                                   :element-type '(unsigned-byte 8))))
          (replace result header :start1 0)
          (replace result out :start1 (length header))
          ;; Cache only when the table did not move: otherwise the cached
          ;; bytes would reference stale inserts.
          (when (= final-insert-count insert-count)
            (setf (qpack-context-cached-headers ctx) headers
                  (qpack-context-cached-insert-count ctx) final-insert-count
                  (qpack-context-cached-encoded ctx) result))
          result)))))


;;; ============================================================
;;; Section tracking and the decoder stream (RFC 9204 section 4.4)
;;;
;;; The peer acknowledges a field section by its section number, not by an
;;; insert count, so the encoder has to remember the insert count each
;;; section was built against. Until such an acknowledgment arrives the
;;; entries that section inserted are unusable to us, and a field section
;;; may only reference entries below that line.

(defun qpack-record-section (ctx insert-count)
  "Remember INSERT-COUNT as the insert count of the section just encoded."
  (vector-push-extend insert-count (qpack-context-sections ctx))
  (setf (qpack-context-section-count ctx) (fill-pointer (qpack-context-sections ctx))))

(defun qpack-section-insert-count (ctx section-number)
  "Insert count recorded for SECTION-NUMBER, or NIL when unknown."
  (let ((sections (qpack-context-sections ctx)))
    (when (and (plusp section-number) (<= section-number (fill-pointer sections)))
      (aref sections (1- section-number)))))

(defun qpack-note-section-acknowledged (ctx section-number)
  "Advance the known-received count from a peer Section Acknowledgment.
Returns T when the acknowledgment moved the line forward. An unknown section
number acknowledges nothing: we cannot tell which entries it covers."
  (let ((count (qpack-section-insert-count ctx section-number)))
    (when (and count (> count (qpack-context-known-received-count ctx)))
      (setf (qpack-context-known-received-count ctx) count)
      t)))

(defun qpack-note-section-acknowledgment-value (ctx value)
  "Decode a Section Acknowledgment VALUE and apply it. Returns bytes consumed."
  (multiple-value-bind (section-number used) (qpack-decode-varint value 0 7)
    (qpack-note-section-acknowledged ctx section-number)
    used))

(defun qpack-note-field-section-decoded (ctx)
  "Queue a Section Acknowledgment for the section just decoded. The number
is the count of sections this decoder has processed, which is what the
peer's encoder matches against its own record (RFC 9204 4.4.1)."
  (setf (qpack-context-section-count ctx)
        (1+ (qpack-context-section-count ctx)))
  (qpack-emit-first (qpack-context-pending-ack ctx) #x80
                    (qpack-encode-varint (qpack-context-section-count ctx) 7)))

(defun qpack-take-pending-ack (ctx)
  "Return the queued decoder-stream bytes and clear the queue."
  (let ((bytes (qpack-context-pending-ack ctx)))
    (setf (qpack-context-pending-ack ctx)
          (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0))
    bytes))

(defun qpack-clear-dynamic-table (table)
  "Drop every entry, keeping the capacity. The insert count does not move:
  absolute indices keep counting from where they were, as RFC 9204 3.2.4
  requires when entries are evicted or the capacity changes."
  (setf (fill-pointer (qpack-dynamic-table-entries table)) 0
        (qpack-dynamic-table-size table) 0))

(defun qpack-set-capacity (ctx capacity)
  "Set our dynamic table to CAPACITY and tell the peer. The peer's decoder
may only hold entries once this instruction reaches it, and it must be the
first thing on the encoder stream (RFC 9204 3.2.3). Shrinking discards the
entries the peer may still be holding, so the encoder stops trusting that
the peer knows anything."
  (let ((cap (max 0 (min capacity (qpack-context-max-table-capacity ctx))))
        (table (qpack-context-dynamic-table ctx)))
    (when (< cap (qpack-dynamic-table-capacity table))
      (qpack-clear-dynamic-table table))
    (setf (qpack-dynamic-table-capacity table) cap)
    (qpack-emit-first (qpack-context-pending-encoder ctx) #x20
                      (qpack-encode-varint cap 5))
    (when (zerop cap)
      (setf (qpack-context-known-received-count ctx) 0))
    cap))

(defun qpack-take-pending-encoder (ctx)
  "Return the queued encoder-stream bytes and clear the queue."
  (let ((bytes (qpack-context-pending-encoder ctx)))
    (setf (qpack-context-pending-encoder ctx)
          (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0))
    bytes))

(defun qpack-decoder-process-decoder-stream (ctx bytes &optional (start 0))
  "Process QPACK decoder-stream instructions from START: Section
Acknowledgment (1xxxxxxx) and Stream Cancellation (01xxxxxx), RFC 9204
section 4.4. Returns the position it stopped at."
  (let ((pos start))
    (loop while (< pos (length bytes)) do
      (let ((b (aref bytes pos)))
        (cond
          ((logbitp 7 b)
           (multiple-value-bind (section-number used)
               (qpack-decode-varint bytes pos 7)
             (unless (qpack-note-section-acknowledged ctx section-number)
               (quic-log :debug "QPACK: Section Acknowledgment ~A is not one of ours"
                         section-number))
             (setf pos (+ pos used))))
          ((= (logand b #xC0) #x40)
           ;; Stream Cancellation: the peer abandoned a section whose entries
           ;; it will never decode, so those entries stay unusable to us.
           (multiple-value-bind (stream-id used) (qpack-decode-varint bytes pos 6)
             (quic-log :debug "QPACK: peer cancelled stream ~A" stream-id)
             (setf pos (+ pos used))))
          (t (return)))))
    pos))


;;; HPACK/QPACK Huffman decoding (RFC 7541 Appendix B; QPACK uses the
;;; same code table for string literals, RFC 9000 section 4.5.7).

(defvar *hpack-huffman-table*
  (let ((v (make-array 256)))
    (setf (aref v 0) (cons #x1ff8 13))
    (setf (aref v 1) (cons #x7fffd8 23))
    (setf (aref v 2) (cons #xfffffe2 28))
    (setf (aref v 3) (cons #xfffffe3 28))
    (setf (aref v 4) (cons #xfffffe4 28))
    (setf (aref v 5) (cons #xfffffe5 28))
    (setf (aref v 6) (cons #xfffffe6 28))
    (setf (aref v 7) (cons #xfffffe7 28))
    (setf (aref v 8) (cons #xfffffe8 28))
    (setf (aref v 9) (cons #xffffea 24))
    (setf (aref v 10) (cons #x3ffffffc 30))
    (setf (aref v 11) (cons #xfffffe9 28))
    (setf (aref v 12) (cons #xfffffea 28))
    (setf (aref v 13) (cons #x3ffffffd 30))
    (setf (aref v 14) (cons #xfffffeb 28))
    (setf (aref v 15) (cons #xfffffec 28))
    (setf (aref v 16) (cons #xfffffed 28))
    (setf (aref v 17) (cons #xfffffee 28))
    (setf (aref v 18) (cons #xfffffef 28))
    (setf (aref v 19) (cons #xffffff0 28))
    (setf (aref v 20) (cons #xffffff1 28))
    (setf (aref v 21) (cons #xffffff2 28))
    (setf (aref v 22) (cons #x3ffffffe 30))
    (setf (aref v 23) (cons #xffffff3 28))
    (setf (aref v 24) (cons #xffffff4 28))
    (setf (aref v 25) (cons #xffffff5 28))
    (setf (aref v 26) (cons #xffffff6 28))
    (setf (aref v 27) (cons #xffffff7 28))
    (setf (aref v 28) (cons #xffffff8 28))
    (setf (aref v 29) (cons #xffffff9 28))
    (setf (aref v 30) (cons #xffffffa 28))
    (setf (aref v 31) (cons #xffffffb 28))
    (setf (aref v 32) (cons #x14 6))
    (setf (aref v 33) (cons #x3f8 10))
    (setf (aref v 34) (cons #x3f9 10))
    (setf (aref v 35) (cons #xffa 12))
    (setf (aref v 36) (cons #x1ff9 13))
    (setf (aref v 37) (cons #x15 6))
    (setf (aref v 38) (cons #xf8 8))
    (setf (aref v 39) (cons #x7fa 11))
    (setf (aref v 40) (cons #x3fa 10))
    (setf (aref v 41) (cons #x3fb 10))
    (setf (aref v 42) (cons #xf9 8))
    (setf (aref v 43) (cons #x7fb 11))
    (setf (aref v 44) (cons #xfa 8))
    (setf (aref v 45) (cons #x16 6))
    (setf (aref v 46) (cons #x17 6))
    (setf (aref v 47) (cons #x18 6))
    (setf (aref v 48) (cons #x0 5))
    (setf (aref v 49) (cons #x1 5))
    (setf (aref v 50) (cons #x2 5))
    (setf (aref v 51) (cons #x19 6))
    (setf (aref v 52) (cons #x1a 6))
    (setf (aref v 53) (cons #x1b 6))
    (setf (aref v 54) (cons #x1c 6))
    (setf (aref v 55) (cons #x1d 6))
    (setf (aref v 56) (cons #x1e 6))
    (setf (aref v 57) (cons #x1f 6))
    (setf (aref v 58) (cons #x5c 7))
    (setf (aref v 59) (cons #xfb 8))
    (setf (aref v 60) (cons #x7ffc 15))
    (setf (aref v 61) (cons #x20 6))
    (setf (aref v 62) (cons #xffb 12))
    (setf (aref v 63) (cons #x3fc 10))
    (setf (aref v 64) (cons #x1ffa 13))
    (setf (aref v 65) (cons #x21 6))
    (setf (aref v 66) (cons #x5d 7))
    (setf (aref v 67) (cons #x5e 7))
    (setf (aref v 68) (cons #x5f 7))
    (setf (aref v 69) (cons #x60 7))
    (setf (aref v 70) (cons #x61 7))
    (setf (aref v 71) (cons #x62 7))
    (setf (aref v 72) (cons #x63 7))
    (setf (aref v 73) (cons #x64 7))
    (setf (aref v 74) (cons #x65 7))
    (setf (aref v 75) (cons #x66 7))
    (setf (aref v 76) (cons #x67 7))
    (setf (aref v 77) (cons #x68 7))
    (setf (aref v 78) (cons #x69 7))
    (setf (aref v 79) (cons #x6a 7))
    (setf (aref v 80) (cons #x6b 7))
    (setf (aref v 81) (cons #x6c 7))
    (setf (aref v 82) (cons #x6d 7))
    (setf (aref v 83) (cons #x6e 7))
    (setf (aref v 84) (cons #x6f 7))
    (setf (aref v 85) (cons #x70 7))
    (setf (aref v 86) (cons #x71 7))
    (setf (aref v 87) (cons #x72 7))
    (setf (aref v 88) (cons #xfc 8))
    (setf (aref v 89) (cons #x73 7))
    (setf (aref v 90) (cons #xfd 8))
    (setf (aref v 91) (cons #x1ffb 13))
    (setf (aref v 92) (cons #x7fff0 19))
    (setf (aref v 93) (cons #x1ffc 13))
    (setf (aref v 94) (cons #x3ffc 14))
    (setf (aref v 95) (cons #x22 6))
    (setf (aref v 96) (cons #x7ffd 15))
    (setf (aref v 97) (cons #x3 5))
    (setf (aref v 98) (cons #x23 6))
    (setf (aref v 99) (cons #x4 5))
    (setf (aref v 100) (cons #x24 6))
    (setf (aref v 101) (cons #x5 5))
    (setf (aref v 102) (cons #x25 6))
    (setf (aref v 103) (cons #x26 6))
    (setf (aref v 104) (cons #x27 6))
    (setf (aref v 105) (cons #x6 5))
    (setf (aref v 106) (cons #x74 7))
    (setf (aref v 107) (cons #x75 7))
    (setf (aref v 108) (cons #x28 6))
    (setf (aref v 109) (cons #x29 6))
    (setf (aref v 110) (cons #x2a 6))
    (setf (aref v 111) (cons #x7 5))
    (setf (aref v 112) (cons #x2b 6))
    (setf (aref v 113) (cons #x76 7))
    (setf (aref v 114) (cons #x2c 6))
    (setf (aref v 115) (cons #x8 5))
    (setf (aref v 116) (cons #x9 5))
    (setf (aref v 117) (cons #x2d 6))
    (setf (aref v 118) (cons #x77 7))
    (setf (aref v 119) (cons #x78 7))
    (setf (aref v 120) (cons #x79 7))
    (setf (aref v 121) (cons #x7a 7))
    (setf (aref v 122) (cons #x7b 7))
    (setf (aref v 123) (cons #x7ffe 15))
    (setf (aref v 124) (cons #x7fc 11))
    (setf (aref v 125) (cons #x3ffd 14))
    (setf (aref v 126) (cons #x1ffd 13))
    (setf (aref v 127) (cons #xffffffc 28))
    (setf (aref v 128) (cons #xfffe6 20))
    (setf (aref v 129) (cons #x3fffd2 22))
    (setf (aref v 130) (cons #xfffe7 20))
    (setf (aref v 131) (cons #xfffe8 20))
    (setf (aref v 132) (cons #x3fffd3 22))
    (setf (aref v 133) (cons #x3fffd4 22))
    (setf (aref v 134) (cons #x3fffd5 22))
    (setf (aref v 135) (cons #x7fffd9 23))
    (setf (aref v 136) (cons #x3fffd6 22))
    (setf (aref v 137) (cons #x7fffda 23))
    (setf (aref v 138) (cons #x7fffdb 23))
    (setf (aref v 139) (cons #x7fffdc 23))
    (setf (aref v 140) (cons #x7fffdd 23))
    (setf (aref v 141) (cons #x7fffde 23))
    (setf (aref v 142) (cons #xffffeb 24))
    (setf (aref v 143) (cons #x7fffdf 23))
    (setf (aref v 144) (cons #xffffec 24))
    (setf (aref v 145) (cons #xffffed 24))
    (setf (aref v 146) (cons #x3fffd7 22))
    (setf (aref v 147) (cons #x7fffe0 23))
    (setf (aref v 148) (cons #xffffee 24))
    (setf (aref v 149) (cons #x7fffe1 23))
    (setf (aref v 150) (cons #x7fffe2 23))
    (setf (aref v 151) (cons #x7fffe3 23))
    (setf (aref v 152) (cons #x7fffe4 23))
    (setf (aref v 153) (cons #x1fffdc 21))
    (setf (aref v 154) (cons #x3fffd8 22))
    (setf (aref v 155) (cons #x7fffe5 23))
    (setf (aref v 156) (cons #x3fffd9 22))
    (setf (aref v 157) (cons #x7fffe6 23))
    (setf (aref v 158) (cons #x7fffe7 23))
    (setf (aref v 159) (cons #xffffef 24))
    (setf (aref v 160) (cons #x3fffda 22))
    (setf (aref v 161) (cons #x1fffdd 21))
    (setf (aref v 162) (cons #xfffe9 20))
    (setf (aref v 163) (cons #x3fffdb 22))
    (setf (aref v 164) (cons #x3fffdc 22))
    (setf (aref v 165) (cons #x7fffe8 23))
    (setf (aref v 166) (cons #x7fffe9 23))
    (setf (aref v 167) (cons #x1fffde 21))
    (setf (aref v 168) (cons #x7fffea 23))
    (setf (aref v 169) (cons #x3fffdd 22))
    (setf (aref v 170) (cons #x3fffde 22))
    (setf (aref v 171) (cons #xfffff0 24))
    (setf (aref v 172) (cons #x1fffdf 21))
    (setf (aref v 173) (cons #x3fffdf 22))
    (setf (aref v 174) (cons #x7fffeb 23))
    (setf (aref v 175) (cons #x7fffec 23))
    (setf (aref v 176) (cons #x1fffe0 21))
    (setf (aref v 177) (cons #x1fffe1 21))
    (setf (aref v 178) (cons #x3fffe0 22))
    (setf (aref v 179) (cons #x1fffe2 21))
    (setf (aref v 180) (cons #x7fffed 23))
    (setf (aref v 181) (cons #x3fffe1 22))
    (setf (aref v 182) (cons #x7fffee 23))
    (setf (aref v 183) (cons #x7fffef 23))
    (setf (aref v 184) (cons #xfffea 20))
    (setf (aref v 185) (cons #x3fffe2 22))
    (setf (aref v 186) (cons #x3fffe3 22))
    (setf (aref v 187) (cons #x3fffe4 22))
    (setf (aref v 188) (cons #x7ffff0 23))
    (setf (aref v 189) (cons #x3fffe5 22))
    (setf (aref v 190) (cons #x3fffe6 22))
    (setf (aref v 191) (cons #x7ffff1 23))
    (setf (aref v 192) (cons #x3ffffe0 26))
    (setf (aref v 193) (cons #x3ffffe1 26))
    (setf (aref v 194) (cons #xfffeb 20))
    (setf (aref v 195) (cons #x7fff1 19))
    (setf (aref v 196) (cons #x3fffe7 22))
    (setf (aref v 197) (cons #x7ffff2 23))
    (setf (aref v 198) (cons #x3fffe8 22))
    (setf (aref v 199) (cons #x1ffffec 25))
    (setf (aref v 200) (cons #x3ffffe2 26))
    (setf (aref v 201) (cons #x3ffffe3 26))
    (setf (aref v 202) (cons #x3ffffe4 26))
    (setf (aref v 203) (cons #x7ffffde 27))
    (setf (aref v 204) (cons #x7ffffdf 27))
    (setf (aref v 205) (cons #x3ffffe5 26))
    (setf (aref v 206) (cons #xfffff1 24))
    (setf (aref v 207) (cons #x1ffffed 25))
    (setf (aref v 208) (cons #x7fff2 19))
    (setf (aref v 209) (cons #x1fffe3 21))
    (setf (aref v 210) (cons #x3ffffe6 26))
    (setf (aref v 211) (cons #x7ffffe0 27))
    (setf (aref v 212) (cons #x7ffffe1 27))
    (setf (aref v 213) (cons #x3ffffe7 26))
    (setf (aref v 214) (cons #x7ffffe2 27))
    (setf (aref v 215) (cons #xfffff2 24))
    (setf (aref v 216) (cons #x1fffe4 21))
    (setf (aref v 217) (cons #x1fffe5 21))
    (setf (aref v 218) (cons #x3ffffe8 26))
    (setf (aref v 219) (cons #x3ffffe9 26))
    (setf (aref v 220) (cons #xffffffd 28))
    (setf (aref v 221) (cons #x7ffffe3 27))
    (setf (aref v 222) (cons #x7ffffe4 27))
    (setf (aref v 223) (cons #x7ffffe5 27))
    (setf (aref v 224) (cons #xfffec 20))
    (setf (aref v 225) (cons #xfffff3 24))
    (setf (aref v 226) (cons #xfffed 20))
    (setf (aref v 227) (cons #x1fffe6 21))
    (setf (aref v 228) (cons #x3fffe9 22))
    (setf (aref v 229) (cons #x1fffe7 21))
    (setf (aref v 230) (cons #x1fffe8 21))
    (setf (aref v 231) (cons #x7ffff3 23))
    (setf (aref v 232) (cons #x3fffea 22))
    (setf (aref v 233) (cons #x3fffeb 22))
    (setf (aref v 234) (cons #x1ffffee 25))
    (setf (aref v 235) (cons #x1ffffef 25))
    (setf (aref v 236) (cons #xfffff4 24))
    (setf (aref v 237) (cons #xfffff5 24))
    (setf (aref v 238) (cons #x3ffffea 26))
    (setf (aref v 239) (cons #x7ffff4 23))
    (setf (aref v 240) (cons #x3ffffeb 26))
    (setf (aref v 241) (cons #x7ffffe6 27))
    (setf (aref v 242) (cons #x3ffffec 26))
    (setf (aref v 243) (cons #x3ffffed 26))
    (setf (aref v 244) (cons #x7ffffe7 27))
    (setf (aref v 245) (cons #x7ffffe8 27))
    (setf (aref v 246) (cons #x7ffffe9 27))
    (setf (aref v 247) (cons #x7ffffea 27))
    (setf (aref v 248) (cons #x7ffffeb 27))
    (setf (aref v 249) (cons #xffffffe 28))
    (setf (aref v 250) (cons #x7ffffec 27))
    (setf (aref v 251) (cons #x7ffffed 27))
    (setf (aref v 252) (cons #x7ffffee 27))
    (setf (aref v 253) (cons #x7ffffef 27))
    (setf (aref v 254) (cons #x7fffff0 27))
    (setf (aref v 255) (cons #x3ffffee 26))
    v))
  "HPACK/QPACK Huffman table (RFC 7541 Appendix B): vector[256] of (code . nbits).
Code is the LSB-aligned integer value of the nbits-bit code."


(defvar *hpack-huffman-trie*
  (let ((nodes (make-array 32768 :element-type '(unsigned-byte 32)
                                      :initial-element 0))
        (next 2))
    (declare (type fixnum next))
    (dotimes (sym 256 nodes)
      (let* ((entry (aref *hpack-huffman-table* sym))
             (code (car entry))
             (nbits (cdr entry))
             (node 1))
        (declare (type fixnum code nbits node))
        (loop for bit downfrom (1- nbits) to 0
              do (let ((idx (logior (ash node 1) (if (logbitp bit code) 1 0))))
                   (declare (type fixnum idx))
                   (if (zerop bit)
                       ;; The code ends here: this cell is the symbol, marked
                       ;; so a walk can tell a symbol from a node.
                       (setf (aref nodes idx) (logior #x80000000 sym))
                       (let ((child (aref nodes idx)))
                         (declare (type (unsigned-byte 32) child))
                         (when (zerop child)
                           (setf child next
                                 next (1+ next)))
                         (setf (aref nodes idx) child
                               node child))))))))
  "A trie over the RFC 7541 Appendix B codes, built once from
*HUFFMAN-TABLE*'s twin here, *HPACK-HUFFMAN-TABLE*.

Node 1 is the root; node i's two children live at 2i (bit 0) and 2i+1 (bit 1).
0 means no code has that prefix - the codes are prefix-free, so nothing under
it can ever decode. Bit 31 set marks a leaf and holds the symbol.

The same shape as PESEKEY.HPACK:*HUFFMAN-TRIE*, because the codes are the
same table (QPACK inherits HPACK's Huffman coding, RFC 9204 5.2): the peer
sends HTTP/3 header values Huffman-coded all the same, and decoding them one
bit at a time through an alist per length - what this replaced - is what made
a 97-character user-agent cost 129.6us.")

(defun hpack-huffman-decode (bytes)
  "Decode Huffman-coded BYTES to an octet vector (RFC 7541 section 5.2).
Stops at end of input, or where no code continues; trailing all-ones padding
(up to 7 bits) is accepted, as it was when decoding asked an alist per
accumulated length whether the bits seen so far named a symbol."
  ;; Simple-array, not just (vector (unsigned-byte 8)): every caller passes
  ;; a SUBSEQ result, which is always a simple array, and the aref in the
  ;; decode loop below then needs no fill-pointer/adjustability checks.
  (declare (type (simple-array (unsigned-byte 8) (*)) bytes)
           (optimize (speed 3) (safety 1) (debug 0)))
  (let ((nodes *hpack-huffman-trie*)
        (out (make-array (ceiling (* 8 (length bytes)) 5)
                         :element-type '(unsigned-byte 8)
                         :adjustable t :fill-pointer 0))
        (node 1))
    (declare (type (simple-array (unsigned-byte 32) (*)) nodes)
             (type fixnum node))
    (dotimes (byte-index (length bytes) out)
      (let ((byte (aref bytes byte-index)))
        (declare (type (unsigned-byte 8) byte))
        (dotimes (bit 8)
          (declare (type fixnum bit))
          (let ((child (aref nodes (logior (ash node 1)
                                           (if (logbitp (- 7 bit) byte) 1 0)))))
            (declare (type (unsigned-byte 32) child))
            (cond
              ((zerop child)
               ;; No code starts with these bits. The codes are prefix-free,
               ;; so nothing later in the stream can match either - the old
               ;; decoder kept shifting bits in until 30 and gave up there,
               ;; emitting nothing more. Stopping now gives the same output.
               (return out))
              ((logbitp 31 child)
               ;; A symbol: leaf, or the padding the peer is allowed to send.
               (let ((sym (logand child #x1FF)))
                 (declare (type (unsigned-byte 8) sym))
                 (vector-push-extend sym out))
               (setf node 1))
              (t (setf node child)))))))))

;;; ============================================================
;;; QPACK Decoder: decode bytes to headers
;;; ============================================================

(defun qpack-octets-to-string (octets)
  "OCTETS as a string, decoded as UTF-8.

A field section is bytes off the wire, and the ones we get are not always text.
flexi-streams signals a plain TYPE-ERROR, not a condition of its own, on a
malformed UTF-8 sequence, so that used to escape into the event loop and take
the connection down instead of rejecting the section. Bytes that are not valid
UTF-8 are read one character per byte, which is what a byte string is, and
leaves the caller to apply whatever rules its field needs."
  (handler-case (flexi-streams:octets-to-string octets :external-format :utf-8)
    (error () (flexi-streams:octets-to-string
               octets :external-format :latin-1))))

(defun qpack-decode-read-string (bytes pos prefix-bits)
  "Read a string literal from BYTES at POS with PREFIX-BITS prefix.
Handles Huffman-coded strings (H flag, RFC 9000 section 4.5.7).
Returns (values string new-pos). Truncated input yields a partial
string instead of signaling an error."
  (if (>= pos (length bytes))
      (values "" pos)
      (let ((huffman (logbitp prefix-bits (aref bytes pos))))
        (multiple-value-bind (len len-consumed)
            (qpack-decode-varint bytes pos prefix-bits)
          (let* ((start (+ pos len-consumed))
                 (avail (max 0 (- (length bytes) start)))
                 (take (min len avail))
                 (raw (subseq bytes start (+ start take))))
            (values (qpack-octets-to-string
                     (if huffman (hpack-huffman-decode raw) raw))
                    (+ start take)))))))

(defun qpack-decode-int-tail (bytes pos)
  "Read varint continuation bytes at POS (128-based, MSB-terminated).
Returns (values extra new-pos). Stops at buffer end instead of signaling."
  (let ((extra 0)
        (multiplier 1)
        (p pos))
    (loop while (< p (length bytes)) do
      (let ((byte (aref bytes p)))
        (incf extra (* (logand byte #x7f) multiplier))
        (setf multiplier (* multiplier 128))
        (incf p)
        (unless (logbitp 7 byte)
          (return))))
    (values extra p)))

(defun qpack-decode-indexed-line (first-byte bytes pos base dyn-table headers)
  "Indexed Field Line (1|T|Index(6+)). Returns (values headers new-pos).
An index the decoder cannot resolve is a decompression failure
(RFC 9204 4.1.2), not a header to skip: quietly dropping the field line
would hand the application a truncated request that still looks valid."
  (let ((t-bit (logbitp 6 first-byte))
        (index (logand first-byte #x3F)))
    (when (= index #x3F)
      (multiple-value-bind (extra new-pos)
          (qpack-decode-int-tail bytes pos)
        (incf index extra)
        (setf pos new-pos)))
    (if t-bit
        (progn
          (unless (< index (length *qpack-static-table*))
            (error 'qpack-decompression-error
                   :reason (format nil "static table index ~A out of range" index)))
          (let ((entry (aref *qpack-static-table* index)))
            (push (cons (qpack-static-entry-name entry)
                        (qpack-static-entry-value entry))
                  headers)))
        (let ((entry (qpack-dynamic-get-entry dyn-table (- base index 1))))
          (unless entry
            (error 'qpack-decompression-error
                   :reason (format nil "dynamic table reference ~A cannot be resolved"
                                   (- base index 1))))
          (push (cons (qpack-dynamic-entry-name entry)
                      (qpack-dynamic-entry-value entry))
                headers)))
    (values headers pos)))

(defun qpack-decode-postbase-indexed (first-byte bytes pos base dyn-table headers)
  "Indexed Field Line with Post-Base Index (0001). Returns (values headers new-pos).
An index that resolves to nothing is a decompression failure like any other
unresolvable reference: the required count was already satisfied, so the
entry is gone (evicted) rather than merely not yet sent."
  (let ((index (logand first-byte #x0F)))
    (when (= index #x0F)
      (multiple-value-bind (extra new-pos)
          (qpack-decode-int-tail bytes pos)
        (incf index extra)
        (setf pos new-pos)))
    (let ((entry (qpack-dynamic-get-entry dyn-table (+ base index))))
      (unless entry
        (error 'qpack-decompression-error
               :reason (format nil "post-base reference ~A cannot be resolved"
                               (+ base index))))
      (push (cons (qpack-dynamic-entry-name entry)
                  (qpack-dynamic-entry-value entry))
            headers))
    (values headers pos)))

(defun qpack-decode-postbase-named (first-byte bytes pos base dyn-table headers)
  "Literal Field Line with Post-Base Name Reference (0000|N|NameIdx(3+)).
An unresolvable name is a decompression failure, not a field to skip: same
rule as post-base indexed lines above."
  (let ((name-idx (logand first-byte #x07)))
    (when (= name-idx #x07)
      (multiple-value-bind (extra new-pos)
          (qpack-decode-int-tail bytes pos)
        (incf name-idx extra)
        (setf pos new-pos)))
    (multiple-value-bind (val-str final-pos)
        (qpack-decode-read-string bytes pos 7)
      (setf pos final-pos)
      (let ((entry (qpack-dynamic-get-entry dyn-table (+ base name-idx))))
        (unless entry
          (error 'qpack-decompression-error
                 :reason (format nil "post-base name ~A cannot be resolved"
                                 (+ base name-idx))))
        (push (cons (qpack-dynamic-entry-name entry) val-str)
              headers)))
    (values headers pos)))

(defun qpack-decode-named-literal (first-byte bytes pos base dyn-table headers)
  "Literal Field Line with Name Reference (01|N|T|NameIndex(4+)).
T=1 names the static table, T=0 the dynamic table (RFC 9204 4.5.4). A dynamic
name that does not resolve is a decompression failure, not a field to skip:
the section would otherwise lose a header and still look valid."
  (let ((n-bit (logbitp 5 first-byte))
        (t-bit (logbitp 4 first-byte))
        (name-idx (logand first-byte #x0F)))
    (when (= name-idx #x0F)
      (multiple-value-bind (extra new-pos)
          (qpack-decode-int-tail bytes pos)
        (incf name-idx extra)
        (setf pos new-pos)))
    (let ((field-name
            (if t-bit
                (when (< name-idx (length *qpack-static-table*))
                  (qpack-static-entry-name
                   (aref *qpack-static-table* name-idx)))
                (let ((entry (qpack-dynamic-get-entry dyn-table (- base name-idx 1))))
                  (unless entry
                    (error 'qpack-decompression-error
                           :reason (format nil "named reference ~A cannot be resolved"
                                           (- base name-idx 1))))
                  (qpack-dynamic-entry-name entry)))))
      (multiple-value-bind (val-str final-pos)
          (qpack-decode-read-string bytes pos 7)
        (setf pos final-pos)
        (when field-name
          (push (cons field-name val-str) headers)
          (unless n-bit
            (qpack-decode-insert dyn-table field-name val-str)))))
    (values headers pos)))

(defun qpack-decode-literal-name (first-byte bytes pos dyn-table headers)
  "Literal Field Line with Literal Name (001|N|H|NameLen(3+))."
  (let ((n-bit (logbitp 4 first-byte))
        (name-len (logand first-byte #x07)))
    (when (= name-len #x07)
      (multiple-value-bind (extra new-pos)
          (qpack-decode-int-tail bytes pos)
        (incf name-len extra)
        (setf pos new-pos)))
    (let* ((h-name (logbitp 3 first-byte))
           (name-end (min (length bytes) (+ pos name-len)))
           (name-raw (subseq bytes pos name-end))
           (name-str (qpack-octets-to-string
                      (if h-name (hpack-huffman-decode name-raw) name-raw))))
      (setf pos name-end)
      (multiple-value-bind (val-str final-pos)
          (qpack-decode-read-string bytes pos 7)
        (setf pos final-pos)
        (push (cons name-str val-str) headers)
        (unless n-bit
          (qpack-decode-insert dyn-table name-str val-str)))))
  (values headers pos))

(defun qpack-decode-field-lines (bytes pos base dyn-table headers)
  "Decode field lines from BYTES starting at POS. Returns (values headers final-pos)."
  (loop while (< pos (length bytes))
        do (let ((first-byte (aref bytes pos)))
             (incf pos)
             (cond
               ((logbitp 7 first-byte)
                (multiple-value-bind (h p)
                    (qpack-decode-indexed-line first-byte bytes pos base dyn-table headers)
                  (setf headers h pos p)))
               ((= (logand first-byte #xF0) #x10)
                (multiple-value-bind (h p)
                    (qpack-decode-postbase-indexed first-byte bytes pos base dyn-table headers)
                  (setf headers h pos p)))
               ((= (logand first-byte #xF0) #x00)
                (multiple-value-bind (h p)
                    (qpack-decode-postbase-named first-byte bytes pos base dyn-table headers)
                  (setf headers h pos p)))
               ((= (logand first-byte #xC0) #x40)
                (multiple-value-bind (h p)
                    (qpack-decode-named-literal first-byte bytes pos base dyn-table headers)
                  (setf headers h pos p)))
               ((= (logand first-byte #xE0) #x20)
                (multiple-value-bind (h p)
                    (qpack-decode-literal-name first-byte bytes pos dyn-table headers)
                  (setf headers h pos p)))
               (t (return)))))
  (values headers pos))

(defun qpack-decode-base (bytes pos req-insert-count)
  "Read Base field (sign plus 7-bit prefix) at POS.
Returns (values base new-pos)."
  (let ((base-byte (aref bytes pos))
        (delta 0))
    (let ((sign (logbitp 7 base-byte)))
      (setf delta (logand base-byte #x7F))
      (setf pos (1+ pos))
      (when (= delta #x7F)
        (multiple-value-bind (extra extra-len)
            (qpack-decode-varint bytes pos 7)
          (incf delta extra)
          (incf pos extra-len)))
      (values (if sign
                  (- req-insert-count delta 1)
                  (+ req-insert-count delta))
              pos))))

(defun qpack-decode-prefix (ctx bytes)
  "Read the field-section prefix of BYTES. Returns (values required base pos)
or NIL when the prefix is truncated. BASE is what relative indices resolve
against, and REQUIRED is the insert count the section needs (RFC 9204 4.5.1)."
  ;; CTX (the dynamic table) is not needed: the prefix is pure varints, and
  ;; the fields only become table references later, where CTX is passed in.
  (declare (ignore ctx))
  (multiple-value-bind (req-insert-count ric-len)
      (qpack-decode-varint bytes 0 8)
    (when (zerop ric-len)
      (return-from qpack-decode-prefix nil))
    (let ((pos ric-len))
      (when (>= pos (length bytes))
        (return-from qpack-decode-prefix nil))
      (multiple-value-bind (base new-pos)
          (qpack-decode-base bytes pos req-insert-count)
        (values req-insert-count base new-pos)))))

(defun qpack-required-insert-count-satisfied-p (ctx required)
  "True when our dynamic table already holds everything a section with
REQUIRED needs. A peer's field section can arrive before the encoder-stream
instructions that fill its table; that section is blocked, not broken
(RFC 9204 2.1.2), and the caller has to retry it later."
  (<= required (qpack-dynamic-table-insert-count
                (qpack-context-dynamic-table ctx))))

(defun qpack-decode-body (ctx bytes pos base)
  "Decode the field lines at POS with BASE. Returns the header list."
  (nreverse (qpack-decode-field-lines bytes pos base
                                     (qpack-context-dynamic-table ctx) nil)))

(defun qpack-decode (ctx bytes)
  "Decode QPACK bytes to headers. Returns list of name/value pairs, or
:BLOCKED when the section needs entries the encoder stream has not
delivered yet (the caller must retry once it has). A field section that
cannot be decoded raises QPACK-DECOMPRESSION-ERROR: the caller must treat
that as an HTTP/3 decompression failure (RFC 9204 4.1.2). Returning the
headers decoded so far would hand the application a truncated request that
still looks well formed, which is worse than an error."
  (when (and bytes (> (length bytes) 0))
    (multiple-value-bind (required base pos)
        (qpack-decode-prefix ctx bytes)
      (cond ((null required) nil)
            ((not (qpack-required-insert-count-satisfied-p ctx required))
             :blocked)
            (t
             (let* ((table (qpack-context-dynamic-table ctx))
                    (before (qpack-dynamic-table-insert-count table))
                    (headers (qpack-decode-body ctx bytes pos base)))
               ;; Acknowledge only a section that actually put entries in our
               ;; table. Claiming otherwise would tell the peer its entries
               ;; are usable when we dropped them, and it would then
               ;; reference something we can never resolve (RFC 9204 4.4.1).
               (when (> (qpack-dynamic-table-insert-count table) before)
                 (qpack-note-field-section-decoded ctx))
               headers))))))

;;; QPACK encoder-stream instructions received by the decoder (RFC 9204
;;; section 4.3). Feeds Insert instructions into the decoder dynamic table
;;; so later field-line references resolve. Unknown/truncated input stops
;;; processing (returns position) instead of signaling.

(defun qpack-enc-resolve-name (table idx t-static)
  "Resolve encoder-stream name reference to a name string or NIL."
  (if t-static
      (when (< idx (length *qpack-static-table*))
        (qpack-static-entry-name (aref *qpack-static-table* idx)))
      (let ((entry (qpack-dynamic-get-entry
                    table
                    (- (qpack-dynamic-table-insert-count table) idx 1))))
        (when entry
          (qpack-dynamic-entry-name entry)))))

(defun qpack-enc-apply-duplicate (table bytes pos)
  "Duplicate: re-insert referenced entry. Returns new position."
  (multiple-value-bind (rel-idx n)
      (qpack-decode-varint bytes pos 5)
    (let* ((abs-idx (- (qpack-dynamic-table-insert-count table) rel-idx 1))
           (entry (qpack-dynamic-get-entry table abs-idx)))
      (when entry
        (qpack-decode-insert table
                             (qpack-dynamic-entry-name entry)
                             (qpack-dynamic-entry-value entry))))
    (+ pos n)))

(defun qpack-enc-apply-capacity (decoder table bytes pos)
  "Set Dynamic Table Capacity. Returns new position."
  (multiple-value-bind (cap n)
      (qpack-decode-varint bytes pos 5)
    (setf (qpack-dynamic-table-capacity table)
          (min cap (qpack-context-max-table-capacity decoder)))
    (+ pos n)))

(defun qpack-enc-insert-literal (table bytes pos)
  "Insert With Literal Name plus value. Returns new position."
  (multiple-value-bind (nlen n)
      (qpack-decode-varint bytes pos 5)
    (let* ((h-name (logbitp 5 (aref bytes pos)))
           (p (+ pos n))
           (nend (min (length bytes) (+ p nlen)))
           (nstr (qpack-octets-to-string
                  (if h-name
                      (hpack-huffman-decode (subseq bytes p nend))
                      (subseq bytes p nend)))))
      (multiple-value-bind (vstr vpos)
          (qpack-decode-read-string bytes nend 7)
        (qpack-decode-insert table nstr vstr)
        vpos))))

(defun qpack-enc-insert-nameref (table bytes pos)
  "Insert With Name Reference plus value. Returns new position."
  (multiple-value-bind (idx n)
      (qpack-decode-varint bytes pos 6)
    (let ((t-static (logbitp 6 (aref bytes pos)))
          (p (+ pos n)))
      (let ((fname (qpack-enc-resolve-name table idx t-static)))
        (multiple-value-bind (vstr vpos)
            (qpack-decode-read-string bytes p 7)
          (when fname
            (qpack-dynamic-insert table fname vstr :strict t))
          vpos)))))

(defun qpack-decoder-process-encoder-stream (decoder bytes &optional (start 0))
  "Process QPACK encoder-stream BYTES from START into DECODER's dynamic
table. Handles Set-Capacity, Insert-Name-Ref, Insert-Literal, Duplicate.
Returns new position."
  (let ((table (qpack-context-dynamic-table decoder))
        (pos start))
    (loop while (< pos (length bytes)) do
      (let ((b (aref bytes pos)))
        (cond
          ((= (logand b #xE0) #x00)
           (setf pos (qpack-enc-apply-duplicate table bytes pos)))
          ((= (logand b #xE0) #x20)
           (setf pos (qpack-enc-apply-capacity decoder table bytes pos)))
          ((= (logand b #xC0) #x40)
           (setf pos (qpack-enc-insert-literal table bytes pos)))
          ((logbitp 7 b)
           (setf pos (qpack-enc-insert-nameref table bytes pos)))
          (t (return)))))
    pos))
