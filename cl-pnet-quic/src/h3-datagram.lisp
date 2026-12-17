(in-package #:cl-pnet-quic)

;;; HTTP Datagrams - RFC 9221.
;;;
;;; An HTTP Datagram is a small unreliable message associated with a request
;;; stream, carried in a QUIC datagram rather than in a stream, so it is not
;;; retransmitted and is not ordered against the response. The association is
;;; carried in the frame itself as a Quarter Stream ID: the request stream's
;;; number divided by four. That is what lets a datagram arrive before the
;;; request it belongs to, or with the response already in flight, and still be
;;; routed to the right handler.
;;;
;;; Two settings have to be exchanged before any of this is usable, and both
;;; are checked here rather than assumed: H3_DATAGRAM (0x33) says the peer will
;;; send them at all, and MAX_DATAGRAM_FRAME_SIZE (0x20) bounds the frame. A
;;; DATAGRAM that arrives unnegotiated is a connection error, not something to
;;; hand to an application that never asked for it.

(defconstant +h3-frame-datagram+ #x00
  "DATAGRAM frame type (RFC 9221 section 4).

The same value as DATA (RFC 9114 section 7.2.1), and no ambiguity: DATA is
only a DATA frame on a request stream, while a DATAGRAM frame is only ever in a
QUIC datagram, where 0x00 can mean nothing else.")

(defconstant +h3-frame-datagram-with-context+ #x31
  "DATAGRAM frame with a Context ID (RFC 9221 section 4.1).")

(defconstant +h3-setting-max-datagram-frame-size+ #x20
  "SETTINGS_MAX_DATAGRAM_FRAME_SIZE (RFC 9221 section 3.1).")

(defconstant +h3-setting-h3-datagram+ #x33
  "SETTINGS_H3_DATAGRAM (RFC 9221 section 3.1).")

(defparameter *h3-max-datagram-frame-size* 1200
  "The MAX_DATAGRAM_FRAME_SIZE we advertise when datagrams are enabled.

1200 is the QUIC minimum datagram size (RFC 9000 section 14.1), so a payload
this size still leaves a packet that a path with a 1200-byte MTU can carry
whole.")

(defun h3-quarter-stream-id (stream-id)
  "STREAM-ID as the Quarter Stream ID that goes in a DATAGRAM frame."
  (floor stream-id 4))

(defun h3-datagram-frame-payload (quarter-stream-id &optional context-id payload)
  "The DATAGRAM frame payload: Quarter Stream ID, optional Context ID, then the
message (RFC 9221 section 4)."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                         :fill-pointer 0)))
    (qpack-emit-bytes out (encode-varint quarter-stream-id))
    ;; Context ID 0 is a context ID, not the absence of one: NIL is the only
    ;; value that means "this frame type has no context".
    (unless (null context-id)
      (qpack-emit-bytes out (encode-varint context-id)))
    (qpack-emit-bytes out (or payload #()))
    out))

(defun h3-datagram-frame (quarter-stream-id &optional context-id payload)
  "The whole DATAGRAM frame, type byte included.

No length field, unlike every frame on a stream: the QUIC datagram is the frame,
so its end is its length. Adding one here would put a varint where the peer
reads the Quarter Stream ID, which is how a datagram gets associated with the
wrong request and nothing looks wrong at all."
  (quic-cat (encode-varint (if (null context-id)
                              +h3-frame-datagram+
                              +h3-frame-datagram-with-context+))
            (h3-datagram-frame-payload quarter-stream-id context-id payload)))

(defun h3-parse-datagram-frame (data)
  "Split a DATAGRAM frame in DATA into its parts.

Returns (values quarter-stream-id context-id payload), with CONTEXT-ID NIL for
the frame type that has none. A frame whose Quarter Stream ID does not decode,
or that is too large to be a stream ID, is an error the caller turns into
H3_MESSAGE_ERROR: the recipient cannot tell which request was meant, and
guessing is worse than closing (RFC 9221 section 4.1.1)."
  ;; A DATAGRAM frame's type is 0x00, which decodes to the integer 0, and 0 is
  ;; false: testing the decoded value for truth rejects every datagram that has
  ;; no context ID, which is all of them by default.
  (multiple-value-bind (frame-type type-len) (decode-varint data 0)
    (unless (and (not (null frame-type))
                 (plusp (or type-len 0))
                 (or (= frame-type +h3-frame-datagram+)
                     (= frame-type +h3-frame-datagram-with-context+)))
      (error 'h3-message-error :reason "not a DATAGRAM frame"))
    (multiple-value-bind (qsid used) (decode-varint data type-len)
      (unless (and (not (null qsid)) (plusp (or used 0)))
        (error 'h3-message-error :reason "DATAGRAM frame has no Quarter Stream ID"))
      ;; A varint can carry up to 2^62-1, and the stream it names is four times
      ;; that, so anything above a quarter of the limit is not a stream ID.
      (when (> qsid (floor (1- (ash 1 62)) 4))
        (error 'h3-message-error :reason "Quarter Stream ID is out of range"))
      (let ((pos (+ type-len used))
            (context-id nil))
        (when (= frame-type +h3-frame-datagram-with-context+)
          (multiple-value-bind (ctx ctx-used) (decode-varint data pos)
            (unless (and (not (null ctx)) (plusp (or ctx-used 0)))
              (error 'h3-message-error :reason "DATAGRAM frame has no Context ID"))
            (setf context-id ctx
                  pos (+ pos ctx-used))))
        (values qsid context-id (subseq data pos))))))

;;; *H3-SEND-DATAGRAM-SETTINGS* moved to h3.lisp: H3-SETTINGS-PAYLOAD there
;;; reads it, and h3.lisp compiles before this file.

(defun h3-datagram-settings-payload (&key (max-frame-size *h3-max-datagram-frame-size*))
  "The SETTINGS entries that negotiate HTTP Datagrams (RFC 9221 section 3.1).

Both are sent. H3_DATAGRAM alone says datagrams are wanted; the frame size is
what keeps a peer from sending a datagram we would have to drop, and leaving it
out would let it assume any size."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                         :fill-pointer 0)))
    ;; One QPACK-EMIT-BYTES per entry: it appends a single buffer, and a
    ;; variadic call here is a type error three arguments deep.
    (qpack-emit-bytes out
                      (h3-setting-entry +h3-setting-h3-datagram+
                                        (encode-varint 1)))
    (qpack-emit-bytes out
                      (h3-setting-entry +h3-setting-max-datagram-frame-size+
                                        (encode-varint max-frame-size)))
    out))

(defun h3-setting-entry (id value-bytes)
  "One SETTINGS entry: varint id, varint value (RFC 9114 7.2.4). There is no
length field - entries are identifier/value pairs, and the length this used
to emit made every strict peer read the length as the next identifier
(chromium: our 0x20 length byte as setting 0x01, then our value as setting
0x02, then H3_SETTINGS_ERROR)."
  (quic-cat (encode-varint id) value-bytes))

;;; Negotiation and the send and receive paths.

(defun h3-peer-datagram-settings (h3)
  "What the peer said about HTTP Datagrams: (values supported max-frame-size).

A peer that sent no H3_DATAGRAM has not asked for them, and MAX_DATAGRAM_FRAME_SIZE
defaults to zero for the same reason (RFC 9221 section 3.1)."
  (let ((h3-datagram (h3-setting-integer h3 +h3-setting-h3-datagram+))
        (max-frame (h3-setting-integer h3 +h3-setting-max-datagram-frame-size+)))
    (values (and h3-datagram (plusp h3-datagram) t)
            (or max-frame 0))))

(defun h3-datagram-max-payload (h3 &optional context-id)
  "The largest HTTP Datagram payload we may send, or NIL when the peer has not
negotiated datagrams at all."
  (multiple-value-bind (supported max-frame) (h3-peer-datagram-settings h3)
    (when (and supported (plusp max-frame))
      ;; The setting bounds the frame, so subtract the type, the length varint,
      ;; the Quarter Stream ID and the Context ID before saying what fits.
      ;; The setting bounds the frame payload, so the type byte is not counted;
      ;; it is subtracted anyway, because a frame that is one byte too large is
      ;; dropped by the peer and this has to stay on the safe side of the line.
      (let* ((qsid-bytes (length (encode-varint (h3-quarter-stream-id
                                                 (h3-connection-next-bidi h3)))))
             (ctx-bytes (if (null context-id) 0
                            (length (encode-varint context-id))))
             (overhead (+ 1 qsid-bytes ctx-bytes)))
        (when (> max-frame overhead)
          (- max-frame overhead))))))

(defun h3-send-datagram (h3 &key stream-id quarter-stream-id context-id payload)
  "Send PAYLOAD as an HTTP Datagram associated with STREAM-ID.

STREAM-ID may be given directly, or QUARTER-STREAM-ID when the caller has it.
Returns T when the frame was handed to the QUIC layer, or NIL when the peer did
not negotiate datagrams, the payload is larger than the frame size it agreed to,
or the QUIC layer refused. Nothing is queued for later: a datagram sent after
the moment it was meant for is the same as not sending it (RFC 9221 section 5)."
  ;; Quarter Stream ID 0 is the first client stream, so NIL is the only way to
  ;; say "not given"; an OR here would silently re-associate it to STREAM-ID.
  (let* ((qsid (cond ((not (null quarter-stream-id)) quarter-stream-id)
                     ((not (null stream-id)) (h3-quarter-stream-id stream-id))))
         (data (and qsid (h3-datagram-frame qsid context-id payload)))
         (max-payload (h3-datagram-max-payload h3 context-id)))
    (cond
      ((null qsid)
       (quic-log :info "h3 datagram: no stream to associate it with") nil)
      ((null max-payload)
       (quic-log :info "h3 datagram: peer did not negotiate datagrams") nil)
      ((> (length payload) max-payload)
       (quic-log :info "h3 datagram: ~A bytes over the ~A agreed"
                 (- (length payload) max-payload) max-payload)
       nil)
      (t
       (quic-send-datagram (h3-connection-quic-conn h3) data)))))

(defun h3-datagram-dispatch (h3 data)
  "Route one received QUIC datagram to the application's callback.

The QUIC layer hands over the bytes of a DATAGRAM frame; the Quarter Stream ID
inside them names the request. An unnegotiated frame is a connection error
rather than a callback the application never registered for (RFC 9221 4.1)."
  (let ((cb (h3-connection-datagram-callback h3)))
    (multiple-value-bind (supported max-frame) (h3-peer-datagram-settings h3)
      (cond
        ((null cb) nil)
        ((or (not supported) (and (plusp max-frame) (> (length data) max-frame)))
         ;; We never told the peer we take these, so it should not have sent
         ;; one. Passing it on would mean trusting a setting that was not made.
         (error 'h3-message-error
                :reason "DATAGRAM frame without a negotiated H3_DATAGRAM setting"))
        (t
         (multiple-value-bind (qsid context-id payload)
             (h3-parse-datagram-frame data)
           (funcall cb (* qsid 4) context-id payload)
           t))))))

(defun h3-enable-datagrams (h3)
  "Install the receive path for HTTP Datagrams on H3's QUIC connection.

One datagram callback per QUIC connection, so this is where the QUIC layer and
HTTP/3 are joined: the QUIC layer knows about frames and the H3 layer knows
about requests, and neither of them can do this alone."
  (setf (quic-connection-datagram-callback (h3-connection-quic-conn h3))
        (lambda (data)
          (handler-case
              (h3-datagram-dispatch h3 data)
            (h3-message-error (c)
              (quic-log :warn "h3 datagram: ~A - closing" (slot-value c 'reason))
              (quic-send-connection-close
               (h3-connection-quic-conn h3) +h3-message-error+ 0
               "H3_MESSAGE_ERROR")
              nil))))
  h3)
