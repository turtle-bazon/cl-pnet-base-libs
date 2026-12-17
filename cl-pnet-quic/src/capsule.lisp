(in-package #:cl-pnet-quic)

;;; The Capsule Protocol (RFC 9297).
;;;
;;; A capsule is a length-delimited item in a message body:
;;;
;;;     Capsule Type (i), Capsule Length (i), Capsule Value (..)
;;;
;;; It exists because HTTP/3 needed a way to put something in a body that is not
;;; just bytes, and the field-section format of a body is not extensible the way
;;; a frame type is. The only capsule HTTP/3 itself defines is the DATAGRAM
;;; capsule (0x00), which carries an HTTP Datagram from a request body to a
;;; response body and back - the path RFC 9221 section 5 describes as the
;;; reliable-counterpart-free alternative to the QUIC datagram path, and the one
;;; WebTransport-style protocols actually use.
;;;
;;; Two rules from the specification shape the parser below, and both are about
;;; not trusting the length:
;;;
;;;   - A capsule of an unknown type MUST be skipped, not refused. A protocol
;;;     built on capsules has to survive the next one being defined.
;;;
;;;   - A length that runs past the end of the body is an error. There is no
;;;     length that means "to the end", so a capsule claiming more bytes than
;;;     exist is a message the sender got wrong, and quietly taking what is
;;;     there would turn that into a truncated message delivered as if it were
;;;     whole.

(defconstant +capsule-type-datagram+ #x00
  "DATAGRAM capsule type (RFC 9297 section 3.4).")

(defconstant +capsule-type-close-webtransport-session+ #x41
  "CLOSE_WEBTRANSPORT_SESSION (RFC 9297 section 3.5).")

(defparameter *capsule-max-length* 16777216
  "The largest capsule value this endpoint will buffer, in bytes.

A length is a varint, so a peer can claim 2^62 bytes and have the reader
allocate for it. 16 MiB is well past any capsule in practice and well short of
what a claim like that would need.")

(define-condition capsule-error (error)
  ((reason :initarg :reason :initform "malformed capsule"))
  (:report (lambda (c s) (format s "Capsule error: ~A" (slot-value c 'reason)))))

(define-condition capsule-length-error (capsule-error)
  ((reason :initarg :reason :initform "capsule length is not usable"))
  (:report (lambda (c s) (format s "Capsule length error: ~A" (slot-value c 'reason)))))

(defun capsule-encode (type value)
  "TYPE with VALUE as a capsule: type varint, length varint, value.

The length is the value's byte count, so a peer reading it knows where the
capsule ends without understanding the type."
  ;; A string is a vector, so testing VECTORP alone would hand the string to the
  ;; byte concatenator and put its characters where a byte was expected.
  (let ((bytes (cond ((stringp value) (h3-string-to-octets value))
                     ((vectorp value) value)
                     (t (h3-string-to-octets (princ-to-string value))))))
    (quic-cat (encode-varint type)
              (encode-varint (length bytes))
              bytes)))

(defun capsule-datagram-value (payload)
  "The value of a DATAGRAM capsule, which is the payload and nothing else.

RFC 9297 section 3.5 gives the format as Type = 0x00, Length, then the HTTP
Datagram Payload, and the association with a request is the stream the capsule
travels on rather than anything inside the capsule. An earlier version of this
put a Quarter Stream ID and a Context ID in the value, which is the shape
WebTransport used while it was a draft and is not what a conformant peer
parses: those two varints are read as the first two bytes of the message."
  (or payload #()))

(defun capsule-datagram (payload)
  "A whole DATAGRAM capsule carrying PAYLOAD.

The stream it goes on is what associates it with a request (RFC 9297 3.5); the
Quarter Stream ID in the QUIC DATAGRAM frame is a different mechanism and does
not appear here."
  (capsule-encode +capsule-type-datagram+ (capsule-datagram-value payload)))

(defun capsule-datagram-payload (value)
  "The message in a DATAGRAM capsule VALUE.

RFC 9297 section 3.5 leaves the contents to the application, so this is the
value with nothing removed: what goes in comes out, empty included."
  value)

;;; The streaming parser.
;;;
;;; Bodies arrive in pieces, and a capsule can straddle any number of them, so
;;; the parser keeps what it has and takes what it can. It is fed bytes and
;;; hands back the capsules that are complete; the remainder stays for next time.

(defstruct (capsule-parser (:constructor %make-capsule-parser))
  (buffer (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                      :fill-pointer 0))
  (started nil)     ; T once the first capsule's type has been read
  (seen-fin nil))   ; T after the body ends: nothing more may follow

(defun capsule-remainder (buf from)
  "BUF from FROM on, as an adjustable vector with a fill pointer.

SUBSEQ returns a simple vector, and the parser appends to this buffer for the
rest of the body, so the remainder has to keep the fill pointer the append
needs. Handing back a simple vector is how a parser that worked for one capsule
stopped working after the second."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                         :fill-pointer 0)))
    (loop for i from from below (length buf)
          do (vector-push-extend (aref buf i) out))
    out))

(defun make-capsule-parser ()
  "A parser for the body of a message that uses the capsule protocol."
  (%make-capsule-parser))

(defun capsule-parser-push (parser bytes)
  "Add BYTES to PARSER's buffer, extracting every complete capsule.

Returns the list of complete capsules as (type . value) pairs, in order. A
capsule whose length runs past the end of what has arrived is not an error
here - it is a capsule still arriving - but a length the parser refuses
outright is, and so is a capsule arriving after the body ended."
  (let ((buf (capsule-parser-buffer parser)))
    (when bytes
      ;; VECTOR-PUSH-EXTEND, not AREF across the fill pointer: a fresh #() has no
      ;; fill pointer to index by, and a body whose first read is empty is not
      ;; an error. BUF is that very buffer, read once above.
      (loop for b across bytes
            do (vector-push-extend b buf)))
    (when (capsule-parser-seen-fin parser)
      (error 'capsule-error :reason "capsule data after the body ended"))
    (let ((out '()))
      (loop
        (let ((next (capsule-take-one parser)))
          (when (null next) (return (nreverse out)))
          (push next out))))))

(defun capsule-parser-finish (parser)
  "Mark PARSER's body as finished. Returns the trailing error, or NIL.

Bytes left in the buffer at this point are a capsule that never finished, which
is a message the sender truncated rather than ended: an error, not a body."
  (setf (capsule-parser-seen-fin parser) t)
  (when (plusp (length (capsule-parser-buffer parser)))
    ;; ERROR, not a call to the condition type: signalling a condition means
    ;; naming it, and calling it as a function is an undefined function rather
    ;; than the error the caller is meant to see.
    (error 'capsule-length-error
           :reason (format nil "~A bytes of an unfinished capsule at the end of the body"
                           (length (capsule-parser-buffer parser))))))

(defun capsule-try-peek-varint (buf pos)
  "The varint at POS of BUF, or NIL when it is not all here yet.
Returns (values value length)."
  (handler-case
      (multiple-value-bind (value used) (decode-varint buf pos)
        (if (and (not (null value))
                 (plusp (or used 0))
                 (<= (+ pos used) (length buf)))
            (values value used)
            (values nil nil)))
    (error () (values nil nil))))

(defun capsule-take-one (parser)
  "Take the next complete capsule from PARSER, or NIL when there is not one yet.

Two varints have to be there before anything can be read: the type, then the
length. Both may straddle the end of what has arrived, in which case there is
no capsule to take and the bytes wait."
  (let* ((buf (capsule-parser-buffer parser))
         (start 0))
    (multiple-value-bind (type type-len) (capsule-try-peek-varint buf start)
      ;; NULL, not truth: capsule type 0 is the DATAGRAM capsule and a length of
      ;; zero is legal, so a truth test here drops every datagram and every
      ;; empty capsule - the two cases the protocol actually uses.
      (when (null type) (return-from capsule-take-one nil))
      ;; VALUE-LENGTH, not LENGTH: a local named after the function shadows it,
      ;; and then the bounds check below compares a capsule length against
      ;; itself and decides every capsule is still arriving.
      (multiple-value-bind (value-length len-len)
          (capsule-try-peek-varint buf (+ start type-len))
        (when (null value-length) (return-from capsule-take-one nil))
        (let ((value-start (+ start type-len len-len)))
          (when (> value-length *capsule-max-length*)
            (error 'capsule-length-error
                   :reason (format nil "capsule length ~A exceeds the ~A byte limit"
                                   value-length *capsule-max-length*)))
          (when (> (+ value-start value-length) (length buf))
            ;; Not here yet. A length is a promise about bytes that have not
            ;; arrived, not a request to wait forever: if the body ends first
            ;; this is a truncated capsule, which is what FINISH reports.
            (return-from capsule-take-one nil))
          (let ((value (subseq buf value-start (+ value-start value-length))))
            (setf (capsule-parser-buffer parser)
                  (capsule-remainder buf (+ value-start value-length)))
            (setf (capsule-parser-started parser) t)
            (cons type value)))))))

(defun capsule-known-p (type)
  "True when this implementation understands capsule TYPE."
  (member type (list +capsule-type-datagram+
                     +capsule-type-close-webtransport-session+)
          :test #'eql))

(defun capsule-dispatch (parser bytes finish unknown-fn datagram-fn)
  "Run PARSER over BYTES, calling the right function for each capsule.

UNKNOWN-FN is called with (type value) for a capsule whose type is not one we
know, which RFC 9297 section 3.1 says to skip rather than refuse - skipping is
the caller's to do, since only it knows whether a capsule it cannot read
matters. DATAGRAM-FN is called with the message and nothing else: a DATAGRAM
capsule names no request, the stream carries it (RFC 9297 section 3.5).

Returns the error from a body that ended mid-capsule, or NIL."
  (dolist (item (capsule-parser-push parser bytes))
    (destructuring-bind (type . value) item
      (if (= type +capsule-type-datagram+)
          (funcall datagram-fn (capsule-datagram-payload value))
          (funcall unknown-fn type value))))
  (when finish
    (capsule-parser-finish parser)))

;;; --- the Capsule-Protocol field ----------------------------------------
;;;
;;; RFC 9297 section 3.4: the Capsule-Protocol field is a Structured Field whose
;;; value is a Boolean, and a true value is what says the body is a capsule
;;; stream. A false value means the same as the field being absent, and a value
;;; of any other type is to be treated as absent - which is what happens to a
;;; field that appears more than once and becomes a list.

(defparameter +capsule-protocol-field+ "capsule-protocol")

(defun h3-structured-boolean (field-value)
  "FIELD-VALUE as a Structured Field boolean, or NIL when it is not one.
\"?1\" is true and \"?0\" is false; anything else is not a boolean, and RFC 9297
3.4 says a non-boolean value is to be handled as if the field were not there."
  (let ((text (string-downcase
               (cond ((stringp field-value) field-value)
                     ((vectorp field-value) (map 'string #'code-char field-value))
                     (t nil)))))
    (cond ((or (string= text "?1") (string= text "true")) t)
          ((or (string= text "?0") (string= text "false")) nil)
          (t nil))))

(defun h3-capsule-protocol-p (headers)
  "True when HEADERS announce the Capsule Protocol on this message.

HEADERS is an alist of (name . value) as the field section decodes to. A field
that appears more than once is a list, which is not a boolean, and RFC 9297 3.4
says a non-boolean value is handled as if the field were absent - so counting
the occurrences is the difference between reading the announcement and reading
one of two contradictory ones."
  (let ((values (mapcar #'cdr
                        (remove-if-not
                         (lambda (header)
                           (string-equal (car header) +capsule-protocol-field+))
                         headers))))
    (and (= 1 (length values))
         (h3-structured-boolean (first values)))))

(defun h3-capsule-protocol-header ()
  "The field announcing the Capsule Protocol on a message whose body is one.
\"?1\" is a Structured Field boolean with the value true, which is what RFC 9297
3.4 asks an endpoint to send."
  (cons +capsule-protocol-field+ "?1"))

;;; --- datagrams carried in a body --------------------------------------
;;;
;;; RFC 9221 section 5 offers a second way to carry an HTTP Datagram: as a
;;; DATAGRAM capsule in the request or response body, when QUIC datagrams are
;;; unavailable or undesirable. The body is a stream, so the datagram is reliably
;;; delivered and ordered against the message it belongs to - which is the
;;; trade for giving up the unreliable path.
;;;
;;; The association is the stream the capsule is on (RFC 9297 section 3.5), so
;;; nothing about the request is in the capsule and the receiver learns the
;;; stream from where it found it.

(defun h3-send-datagram-capsule (h3 stream-id payload)
  "Send PAYLOAD as a DATAGRAM capsule in the body of STREAM-ID.

Returns the bytes sent, or NIL when there is no connection to send them on. The
message has to have announced the Capsule Protocol for a receiver to read the
body as capsules at all, so h3-send-request adds that field when
H3-WANT-CAPSULES was asked for; sending a capsule into a body that was not
announced produces a body the peer will read as opaque bytes."
  (let ((conn (and h3 (h3-connection-quic-conn h3)))
        (capsule (capsule-datagram payload)))
    (when conn
      ;; Inside a DATA frame: the body is a sequence of frames, and a peer that
      ;; reads the capsule bytes as frames sees a DATA frame whose payload is
      ;; the message with its type and length already consumed - which decodes
      ;; cleanly and delivers the wrong thing.
      (quic-send-stream-data conn stream-id
                             (h3-encode-frame +h3-frame-data+ capsule))
      capsule)))

(defun h3-datagram-capsule-handler (h3 stream-id)
  "The DATAGRAM-FN for a body on STREAM-ID: hand the message to the application.

The stream the capsule was found on is the request it belongs to, which is why
this takes STREAM-ID rather than reading it from the capsule: a DATAGRAM capsule
carries no stream identifier of its own."
  (lambda (payload)
    (let ((cb (h3-connection-datagram-callback h3)))
      (when cb
        (funcall cb stream-id nil payload))
      t)))

(defun h3-unknown-capsule-handler ()
  "The UNKNOWN-FN for CAPSULE-DISPATCH: skip a capsule we do not know.

RFC 9297 section 3.1 says an endpoint that receives a capsule with an unknown
type MUST silently drop it and parse the next one. Refusing it would mean no
capsule could ever be added without breaking deployed peers."
  (lambda (type value)
    (quic-log :debug "H3: skipping unknown capsule type ~A (~A bytes)"
              type (length value))
    t))

(defun h3-capsule-parser-for (h3 stream-id)
  "The capsule parser for STREAM-ID, created on first use.

One per stream, because each has its own partial capsule: two streams'
capsules must not be spliced together, and a body that ends mid-capsule is
truncated on that stream alone."
  (or (gethash stream-id (h3-connection-capsule-parsers h3))
      (setf (gethash stream-id (h3-connection-capsule-parsers h3))
            (make-capsule-parser))))

(defun h3-absorb-capsules (h3 stream-id bytes finish)
  "Run BYTES from STREAM-ID's body through its capsule parser.

Returns the error a body that ended mid-capsule produced, or NIL. The app never
sees capsule bytes: they are either a datagram or something to skip, and a body
made of capsules is not a body of content."
  (handler-case
      (capsule-dispatch (h3-capsule-parser-for h3 stream-id)
                        bytes finish
                        (h3-unknown-capsule-handler)
                        (h3-datagram-capsule-handler h3 stream-id))
    (capsule-error (c) c)))
