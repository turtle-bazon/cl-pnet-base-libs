(in-package #:cl-pnet-quic)

;;; RFC 9114 HTTP/3 over QUIC streams

(defconstant +h3-frame-data+ #x00)
(defconstant +h3-frame-headers+ #x01)
(defconstant +h3-frame-settings+ #x04)
(defconstant +h3-frame-goaway+ #x07)
(defconstant +h3-frame-cancel-push+ #x03)       ; RFC 9114 section 7.2.3
(defconstant +h3-frame-push-promise+ #x05)      ; RFC 9114 section 7.2.5
(defconstant +h3-frame-max-push-id+ #x0d)        ; RFC 9114 section 7.2.6
(defconstant +h3-frame-priority-update+ #xF0700) ; RFC 9218 section 7.2
(defconstant +h3-default-urgency+ 3)             ; RFC 9218 section 4.1
(defconstant +h3-setting-max-push-id+ #x02)      ; RFC 9114 section 7.2.4.2
(defconstant +h3-max-push-id-infinite+ #x1FFFFFFFFFFFFF)

(define-condition h3-settings-error (error)
  ((reason :initarg :reason :initform "invalid settings"))
  (:report (lambda (c s) (format s "HTTP/3 settings error: ~A" (slot-value c 'reason)))))

(define-condition h3-id-error (error)
  ((reason :initarg :reason :initform "identifier out of range"))
  (:report (lambda (c s) (format s "HTTP/3 ID error: ~A" (slot-value c 'reason)))))

(define-condition h3-message-error (error)
  ((reason :initarg :reason :initform "malformed HTTP/3 message"))
  (:report (lambda (c s) (format s "HTTP/3 message error: ~A" (slot-value c 'reason)))))

(define-condition h3-frame-unexpected (error)
  ((reason :initarg :reason :initform "frame not allowed on this stream"))
  (:report (lambda (c s) (format s "HTTP/3 frame unexpected: ~A" (slot-value c 'reason)))))

(defun h3-string-to-octets (text)
  "TEXT as octets. Used for the ASCII-only structured field values."
  (let ((out (make-array (length text) :element-type '(unsigned-byte 8))))
    (loop for i below (length text) do (setf (aref out i) (char-code (char text i))))
    out))

(defun h3-priority-octets-to-string (octets)
  "The priority field value as a string, or NIL if it is not ASCII text.
The field is a structured field, so anything outside ASCII cannot be one."
  (let ((out (make-string (length octets))))
    (loop for i below (length octets)
          for b = (aref octets i)
          do (unless (< b 128) (return-from h3-priority-octets-to-string nil))
             (setf (char out i) (code-char b)))
    out))

(defun h3-all-digits-p (s)
  "True when S is a non-empty run of ASCII digits."
  (and (plusp (length s))
       (loop for i below (length s)
             always (digit-char-p (char s i)))))

(defun h3-split-priority-members (text)
  "Split a priority field value on commas. The dictionary members this parser
cares about never contain a comma, so a plain split is enough."
  (let ((members '())
        (start 0))
    (loop for i below (length text)
          when (char= (char text i) #\,)
            do (push (subseq text start i) members)
               (setf start (1+ i)))
    (push (subseq text start) members)
    (nreverse members)))

(defun h3-parse-priority (payload)
  "Parse an RFC 9218 priority field value into (:urgency N :incremental BOOL).

The field value is a Structured Fields Dictionary (RFC 8941), and RFC 9218
section 4 says unknown priority parameters, parameters with out-of-range
values and values of unexpected types MUST be ignored. So this never fails:
it applies the members it understands and leaves the defaults for the rest.
An empty value is a valid empty dictionary and therefore means the default
priority, which is why a PRIORITY_UPDATE may carry an element ID with no
field value at all."
  (let ((text (h3-priority-octets-to-string payload))
        (urgency +h3-default-urgency+)
        (incremental nil)
        (ignored nil))
    (when text
      (dolist (raw (h3-split-priority-members text))
        (let* ((member (string-trim '(#\Space #\Tab) raw))
               (eq-pos (position #\= member :test #'char=))
               (handled nil))
          (cond
            ;; An empty member (an empty dictionary, or a trailing comma) is
            ;; valid and carries no signal, so it is not worth warning about.
            ((zerop (length member)) (setf handled t))
            ;; u=N: an integer outside 0..7 is ignored, keeping the default.
            ((and eq-pos (plusp eq-pos) (string-equal "u" member :end2 eq-pos))
             (let ((num (string-trim '(#\Space #\Tab)
                                     (subseq member (1+ eq-pos)))))
               (when (h3-all-digits-p num)
                 (let ((value (parse-integer num)))
                   (when (<= 0 value 7)
                     (setf urgency value
                           handled t))))))
            ;; i, i=?1 and i=?0: a boolean with an unexpected value is ignored.
            ((and eq-pos (plusp eq-pos) (string-equal "i" member :end2 eq-pos))
             (let ((value (string-trim '(#\Space #\Tab)
                                       (subseq member (1+ eq-pos)))))
               (cond ((string= value "?1") (setf incremental t handled t))
                     ((string= value "?0") (setf incremental nil handled t)))))
            ;; A bare dictionary key is the boolean true (RFC 8941 3.2).
            ((and (null eq-pos) (string-equal "i" member))
             (setf incremental t handled t)))
          (unless handled
            (setf ignored t))))
      (when ignored
        (quic-log :warn "H3: ignoring unrecognised priority member(s) in ~S"
                  text)))
    (quic-log :debug "H3: priority field value ~S -> u=~A i=~A"
              text urgency incremental)
    (list :urgency urgency :incremental incremental)))

(defun h3-encode-priority (urgency incremental)
  "Encode an RFC 9215 priority field value as octets."
  (h3-string-to-octets
   (if incremental (format nil "u=~A, i" urgency) (format nil "u=~A" urgency))))

(defstruct (h3-connection (:constructor %make-h3-connection))
  quic-conn
  (settings (make-hash-table :test 'equal))
  (control-stream-id 3)
  (qpack-encoder nil)
  (qpack-decoder nil)
  (draining nil)          ; T when GOAWAY received or sent
  (drain-stream-id nil)   ; last stream ID we'll process (local GOAWAY) or peer's (remote GOAWAY)
  (drain-error 0)        ; error code from GOAWAY
  (uni-state (make-hash-table :test 'eql))
  (started nil)
  (role :server)
  (next-bidi 0)            ; client: next client-initiated bidi stream ID
  (responded (make-hash-table :test 'eql))    ; server: streams already answered
  ;; server: stream-id -> a response body still being produced (a streamed
  ;; file or an application's writer).  Lives and dies with the connection.
  (body-streams (make-hash-table :test 'eql))
  (prev-complete-callback nil) ; client: user's stream-complete callback, if any
  (client-responses (make-hash-table :test 'eql)) ; client: stream-id -> response state
  (response-callback nil) ; client: (fn stream-id status headers body)
  ;; client: (fn stream-id status headers state) -> T to take the stream as a
  ;; tunnel (RFC 9220), NIL to treat it as an ordinary response. Installed by
  ;; h3-client-ws-request before the request goes out, cleared once the response
  ;; has been classified.
  (client-tunnel-handoff nil)
  ;; client: stream-id -> (data-callback close-callback state) deferred because
  ;; the response arrived in the same batch as the request's own bytes and the
  ;; tunnel could not be installed yet.
  (deferred-upgrades (make-hash-table :test 'eql))
  (blocked-sections (make-hash-table :test 'eql))
  ;; stream-id -> list of undecodable field sections waiting for the peer's
  ;; encoder stream (RFC 9204 2.1.2)
  (pending-requests (make-hash-table :test 'eql))
  ;; stream-id -> request bytes held while a field section was blocked
  (decoder-stream-id nil) ; the QPACK decoder stream we opened
  (priorities (make-hash-table :test 'eql)) ; stream-id -> (:urgency n :incremental b)
  (pushes (make-hash-table :test 'eql))     ; push-id -> (:path p :state s :stream id)
  (max-push-id-limit 0)   ; highest push ID the peer authorised (RFC 9114 7.2.6)
  (push-states (make-hash-table :test 'eql)) ; push stream-id -> response state
  (uni-pushes (make-hash-table :test 'eql))  ; push stream-id -> push ID
  (datagram-callback nil) ; (fn stream-id context-id payload) for HTTP datagrams
  (capsule-parsers (make-hash-table :test 'eql)) ; stream-id -> capsule parser
  (datagrams t)           ; advertise H3_DATAGRAM in our SETTINGS
  (push-callback nil)     ; client: (fn push-id request-stream-id status headers body)
  ;; RFC 9220: a stream upgraded with extended CONNECT stops being an HTTP
  ;; request and becomes a tunnel. The application owns it from there, so the
  ;; engine only remembers how to reach it: where DATA payloads go, what to do
  ;; when the stream ends, and how many octets of it have already been handed
  ;; over (frames may arrive split across QUIC STREAM frames).
  (ws-data-callbacks (make-hash-table :test 'eql))
  (ws-close-callbacks (make-hash-table :test 'eql))
  (ws-stream-pos (make-hash-table :test 'eql))
  (next-uni 2))          ; next local unidirectional stream id

;; QPACK tunables, defined before MAKE-H3-CONNECTION which passes them to the
;; encoder/decoder constructors (the defparameters sat below that use).
(defparameter *h3-qpack-max-table-capacity* 4096
  "Largest dynamic table our decoder will hold. We do not advertise it (see
h3-settings-payload), so this is the ceiling a peer's Set Dynamic Table
Capacity is clamped to, which is exactly the role RFC 9204 section 5 gives
SETTINGS_QPACK_MAX_TABLE_CAPACITY.")

(defparameter *h3-qpack-blocked-streams* 16
  "How many streams may hold a field section waiting for the peer's encoder
stream. We do not advertise this either, so it bounds what we will hold
rather than what a peer may: a peer that never told us it may block gets no
promises, and we still cope if it does (RFC 9204 section 2.1.2).")

(defun make-h3-connection (&key quic-conn (datagrams t))
  (let* ((qc (or quic-conn (make-quic-connection :role :server)))
         (role (quic-connection-role qc))
         (h3 (%make-h3-connection
              :quic-conn qc
              :role role
              :datagrams datagrams
              ;; A client opens its first unidirectional stream at 2, a server
              ;; at 3 (RFC 9000 section 2.1); every later one adds 4.
              :next-uni (if (eq role :client) 2 3)
              :qpack-encoder (make-qpack-encoder *h3-qpack-max-table-capacity*)
              ;; Our decoder never grows past the ceiling we are willing to
              ;; hold, whatever a peer's Set Dynamic Table Capacity asks for
              ;; (RFC 9204 section 3.2.3).
              :qpack-decoder (make-qpack-decoder *h3-qpack-max-table-capacity*))))
      (when (h3-connection-datagrams h3)
        (h3-enable-datagrams h3))
      h3))

(defun h3-encode-frame (type payload)
  "Encode HTTP/3 frame: varint type + varint length + payload."
  (let ((tbytes (encode-varint type))
        (lbytes (encode-varint (length payload))))
    (quic-cat tbytes lbytes payload)))

(defun h3-decode-frame (buf &optional (pos 0) (end (length buf)))
  "Decode one HTTP/3 frame from BUF between POS and END.
Returns (values frame-type payload bytes-consumed) or NIL if truncated.
END is the contiguous received length, which on a stream reassembly buffer
is not always its fill pointer: the fill pointer marks the highest byte
received, so after a lost packet it points past a hole whose bytes are all
zero. Reading a frame header across that hole took the zeroes for a length
and turned the stream into garbage."
  (when (>= pos end) (return-from h3-decode-frame nil))
  ;; A header straddling the contiguous end is truncated, not data: let the
  ;; bounded reader say so and hold the parse for the missing bytes.
  (handler-case
      (multiple-value-bind (ftype n1) (decode-varint buf pos end)
        (incf pos n1)
        (when (>= pos end) (return-from h3-decode-frame nil))
        (multiple-value-bind (flen n2) (decode-varint buf pos end)
          (incf pos n2)
          (when (> (+ pos flen) end) (return-from h3-decode-frame nil))
          (values ftype (subseq buf pos (+ pos flen)) (+ n1 n2 flen))))
    (quic-frame-error () nil)))

(defun h3-client-bidi-stream-p (stream-id)
  "True for a client-initiated bidirectional stream, the only kind a
PRIORITY_UPDATE is allowed to name (RFC 9214 section 4.3)."
  (and (integerp stream-id) (evenp stream-id) (zerop (mod stream-id 4))))

(defun h3-priority-of (h3 stream-id)
  "The priority recorded for STREAM-ID, or the default when none was sent."
  (or (gethash stream-id (h3-connection-priorities h3))
      (list :urgency +h3-default-urgency+ :incremental nil)))

(defun h3-apply-priority (h3 stream-id payload)
  "Record a priority field value PAYLOAD for STREAM-ID. RFC 9218 section 4
requires unknown or out-of-range parameters to be ignored, so a value we do
not understand is not an error: the defaults apply instead."
  (let ((priority (h3-parse-priority payload)))
    (setf (gethash stream-id (h3-connection-priorities h3)) priority)
    (h3-note-priority-for-send h3 stream-id (getf priority :urgency))
    priority))

(defun h3-note-priority-for-send (h3 stream-id urgency)
  "Tell the send path how urgent STREAM-ID is, so the frames it has queued go
out in that order (RFC 9214 section 5.3). Urgency is only a hint about the order
frames are picked, and the transport falls back to the default for every stream
that has none."
  (quic-set-stream-priority (h3-connection-quic-conn h3) stream-id urgency))

(defun h3-apply-priority-update-on-control (h3 payload)
  "Handle a PRIORITY_UPDATE on the control stream, where the payload names the
prioritized stream first (RFC 9214 section 4.2)."
  (when (zerop (length payload))
    (error 'h3-message-error :reason "empty PRIORITY_UPDATE"))
  (multiple-value-bind (element-id used) (decode-varint payload 0)
    (unless (h3-client-bidi-stream-p element-id)
      (error 'h3-message-error
             :reason "PRIORITY_UPDATE names a stream that is not client-initiated bidirectional"))
    (h3-apply-priority h3 element-id (subseq payload used))))

(defun h3-send-priority-update (h3 stream-id &optional (urgency +h3-default-urgency+)
                               incremental)
  "Send a PRIORITY_UPDATE for STREAM-ID on the control stream. A server may
only do this on the control stream (RFC 9214 section 4.1)."
  (let ((frame (h3-encode-frame
                +h3-frame-priority-update+
                (quic-cat (encode-varint stream-id)
                          (h3-encode-priority urgency incremental)))))
    (quic-send-stream-data (h3-connection-quic-conn h3)
                           (h3-connection-control-stream-id h3)
                           frame)
    ;; Remember what we asked for, so h3-priority-of reports the priority this
    ;; stream actually has rather than the default we never changed, and tell
    ;; the send path: prioritising a stream we are about to answer is the whole
    ;; point of the signal.
    (setf (gethash stream-id (h3-connection-priorities h3))
          (list :urgency urgency :incremental (if incremental t nil)))
    (h3-note-priority-for-send h3 stream-id urgency)
    frame))

(defun h3-send-request-priority (h3 stream-id urgency incremental)
  "Send a PRIORITY_UPDATE for our own request on its stream, which is how a
client signals a priority for a request it has not finished sending
(RFC 9214 section 4.1)."
  (let ((frame (h3-encode-frame +h3-frame-priority-update+
                                (h3-encode-priority urgency incremental))))
    (quic-send-stream-data (h3-connection-quic-conn h3) stream-id frame)
    (setf (gethash stream-id (h3-connection-priorities h3))
          (list :urgency urgency :incremental (if incremental t nil)))
    (h3-note-priority-for-send h3 stream-id urgency)
    frame))

(defun h3-max-push-id (h3)
  "The largest push ID the peer said it will accept. Zero means it will not
accept any (RFC 9114 section 6.2.2), which is the default."
  (let ((n (h3-setting-integer h3 +h3-setting-max-push-id+)))
    (if (and n (plusp n)) (min n +h3-max-push-id-infinite+) 0)))

(defun h3-varint-value (payload)
  "The varint at the start of PAYLOAD, or NIL when there is not one. Trailing
bytes are ignored: the frame length is what it is and the value is what the
frame is about."
  (when (plusp (length payload))
    (multiple-value-bind (value used) (decode-varint payload 0)
      (declare (ignore used))
      value)))

(defun h3-note-max-push-id (h3 push-id)
  "A client authorised pushes up to PUSH-ID. The limit only goes up: a frame
cannot take back what SETTINGS already allowed (RFC 9114 section 7.2.6)."
  (when (or (null push-id) (minusp push-id))
    (error 'h3-id-error :reason "MAX_PUSH_ID below zero"))
  (setf (h3-connection-max-push-id-limit h3)
        (max push-id (h3-connection-max-push-id-limit h3)))
  (h3-connection-max-push-id-limit h3))

(defun h3-push-allowed-p (h3 push-id)
  "True when PUSH-ID is within what the client said it would take. A limit of
zero means it will take no pushes at all (RFC 9114 section 7.2.4.2), so the
bound is exclusive even for the first push, which is numbered 0."
  (let ((limit (max (h3-max-push-id h3) (h3-connection-max-push-id-limit h3))))
    (and (plusp limit) (< push-id limit))))

(defun h3-client-apply-push-promise (h3 stream-id payload)
  "Client: take a PUSH_PROMISE on request stream STREAM-ID. A promised ID past
what we said we would accept is an ID error, and one we have already seen is
an ID error too (RFC 9114 sections 7.2.5 and 8.2.1)."
  (when (zerop (length payload))
    (error 'h3-message-error :reason "empty PUSH_PROMISE"))
  (multiple-value-bind (push-id used) (decode-varint payload 0)
    (declare (ignore used))
    (unless (h3-push-allowed-p h3 push-id)
      (error 'h3-id-error
             :reason "PUSH_PROMISE names a push ID above the limit we gave"))
    (when (gethash push-id (h3-connection-pushes h3))
      (error 'h3-id-error :reason "PUSH_PROMISE repeats a push ID"))
    (setf (gethash push-id (h3-connection-pushes h3))
          (list :request stream-id :state :promised :path nil))
    push-id))

(defun h3-apply-cancel-push (h3 payload)
  "Client: a push we were offered has been called off. The push stream itself
is reset by the peer; all we owe here is to forget it."
  (when (zerop (length payload))
    (error 'h3-message-error :reason "empty CANCEL_PUSH"))
  (multiple-value-bind (push-id used) (decode-varint payload 0)
    (declare (ignore used))
    (remhash push-id (h3-connection-pushes h3))
    push-id))

(defun h3-send-max-push-id (h3 max-push-id)
  "Client: tell the server the highest push ID we will accept, on the control
stream (RFC 9114 section 7.2.6)."
  (let ((frame (h3-encode-frame +h3-frame-max-push-id+
                                (encode-varint max-push-id))))
    (quic-send-stream-data (h3-connection-quic-conn h3)
                           (h3-connection-control-stream-id h3)
                           frame)
    (setf (gethash +h3-setting-max-push-id+ (h3-connection-settings h3))
          (princ-to-string max-push-id))
    frame))

(defun h3-send-push-promise (h3 stream-id push-id &optional path)
  "Server: promise PATH on a new push stream, as PUSH_PROMISE on the request
stream that asked for it. The frame goes out before the response, so a client
can tell which request the push belongs to (RFC 9114 section 8.2.2)."
  (let* ((block (qpack-encode (h3-connection-qpack-encoder h3)
                              (list (cons ":method" "GET")
                                    (cons ":path" (or path "/")))))
         (promise (h3-encode-frame +h3-frame-push-promise+
                                   (quic-cat (encode-varint push-id) block))))
    (quic-send-stream-data (h3-connection-quic-conn h3) stream-id promise)
    (setf (gethash push-id (h3-connection-pushes h3))
          (list :path (or path "/") :state :promised :request stream-id))
    promise))

(defun h3-server-push (h3 request-stream-id push-id status headers &optional body)
  "Offer PUSH-ID as a push of REQUEST-STREAM-ID: promise it on that stream,
then open a unidirectional stream and send the response on it
(RFC 9114 section 8.2)."
  (unless (h3-push-allowed-p h3 push-id)
    (error 'h3-id-error :reason "push ID above what the client allowed"))
  (h3-send-push-promise h3 request-stream-id push-id
                        (getf headers :path (format nil "/push/~A" push-id)))
  (let* ((conn (h3-connection-quic-conn h3))
         (stream-id (h3-next-uni-id h3))
         (response (acons ":status" (princ-to-string status) headers)))
    ;; Stream type 0x01, then the push ID this stream carries.
    (quic-send-stream-data conn stream-id
                           (quic-cat (vector #x01) (encode-varint push-id)))
    (setf (gethash stream-id (h3-connection-uni-pushes h3)) push-id)
    (h3-send-response h3 stream-id status response body)
    (setf (gethash push-id (h3-connection-pushes h3))
          (list :state :sent :request request-stream-id :stream stream-id))
    stream-id))

(defun h3-cancel-request (h3 stream-id &optional (error-code 0))
  "Cancel the request or response on STREAM-ID: send RESET_STREAM and drop the
state we were keeping for it (RFC 9114 section 5.1).

An HTTP/3 request that is abandoned has to be said so. Without the frame the
peer keeps the request alive and its buffers with it, and a client that
abandoned a request still has its response state growing. Anything we had
buffered for the stream is dropped here: it is a request we no longer want."
  (let ((conn (h3-connection-quic-conn h3)))
    (quic-send-reset-stream conn stream-id error-code)
    (remhash stream-id (h3-connection-client-responses h3))
    (remhash stream-id (h3-connection-pending-requests h3))
    (remhash stream-id (h3-connection-blocked-sections h3))
    (quic-log :info "H3: cancelled stream ~A (code ~A)" stream-id error-code)
    t))

(defun h3-stream-cancelled-p (h3 conn stream-id)
  "True when STREAM-ID was reset and its HTTP/3 state has been dropped. Called
when a stream ends, so a request the peer abandoned is not answered from
whatever had arrived before the reset."
  (when (quic-stream-reset-p conn stream-id)
    (remhash stream-id (h3-connection-client-responses h3))
    (remhash stream-id (h3-connection-pending-requests h3))
    (remhash stream-id (h3-connection-blocked-sections h3))
    t))

(defun h3-send-cancel-push (h3 push-id)
  "Client: withdraw a push we were offered but do not want."
  (let ((frame (h3-encode-frame +h3-frame-cancel-push+ (encode-varint push-id))))
    (quic-send-stream-data (h3-connection-quic-conn h3)
                           (h3-connection-control-stream-id h3)
                           frame)
    (remhash push-id (h3-connection-pushes h3))
    frame))

(defun h3-client-default-pseudo-headers (conn)
  "RFC 9114 section 4.3.1: requests need :scheme and :authority as well as
:method and :path. Authority defaults to the server address we connected to."
  (let* ((peer (quic-connection-peer-addr conn))
         (host (getf peer :address))
         (port (getf peer :port))
         (authority (if (and host port) (format nil "~A:~A" host port)
                        (and (stringp host) host))))
    (append (list (cons ":scheme" "https"))
            (when authority (list (cons ":authority" authority))))))


(defun h3-send-request (h3-conn stream-id method path headers
                        &optional body capsules tunnel)
  "Send HTTP/3 request on STREAM-ID via QUIC. HEADERS is list of (name . value).
The pseudo-header fields the method needs are added here: a request without
:scheme is malformed (RFC 9114 4.3.1), and the server is entitled to refuse it.

CAPULES says the body is a capsule stream, which is announced with the
Capsule-Protocol field (RFC 9297 3.4). Without that field a receiver reads the
body as opaque bytes, so a capsule sent into a body nobody announced comes back
to the application as content.

TUNNEL says the stream becomes a tunnel after the response (Extended CONNECT,
RFC 9220 section 3): the field section must not end the stream, because the
tunnelled protocol writes to it afterwards."
  (let* ((pseudo (h3-client-default-pseudo-headers
                  (h3-connection-quic-conn h3-conn)))
         (all-headers (append pseudo
                              (list (cons ":method" method) (cons ":path" path))
                              headers
                              ;; Announced once, by the request's own field
                              ;; section, and only when asked for.
                              (if capsules (list (h3-capsule-protocol-header)) '())))
         (qpack-bytes (qpack-encode (h3-connection-qpack-encoder h3-conn) all-headers))
         (headers-frame (h3-encode-frame +h3-frame-headers+ qpack-bytes)))
    (quic-send-stream-data (h3-connection-quic-conn h3-conn) stream-id headers-frame
                           ;; A capsule body is written after the field section, so
                           ;; the request cannot be finished at the head even
                           ;; though no body bytes have been queued yet. Ending it
                           ;; here is what made a capsule sent afterwards arrive on
                           ;; a stream the server had already answered and closed.
                           ;; A tunnel is the same: its stream stays open for the
                           ;; protocol that follows the handshake.
                           :fin (and (null body) (not capsules) (not tunnel)))
    (when body
      (let ((data-frame (h3-encode-frame +h3-frame-data+ (h3-body-octets body))))
        (h3-send-body-bytes h3-conn stream-id data-frame :fin t)))))

(defun h3-send-response (h3-conn stream-id status headers &optional body capsules)
  "Send HTTP/3 response via control stream (out-of-band) + request stream.
For streaming, use h3-send-headers + h3-send-body-chunk + h3-send-body-final.

CAPULES says the body is a capsule stream, announced with the Capsule-Protocol
field (RFC 9297 3.4) and left open for the capsules that follow, exactly as a
request does. A response that announces it may only be a 2xx or a 101."
  (let* ((announced (if capsules (list (h3-capsule-protocol-header)) '()))
         (all-headers (append (acons ":status" (princ-to-string status) headers)
                              announced))
         (qpack-bytes (qpack-encode (h3-connection-qpack-encoder h3-conn) all-headers))
         (headers-frame (h3-encode-frame +h3-frame-headers+ qpack-bytes)))
    (quic-send-stream-data (h3-connection-quic-conn h3-conn) stream-id headers-frame
                           :fin (and (null body) (not capsules)))
    (when body
      (let* ((body-bytes (h3-body-octets body))
             (data-frame (h3-encode-frame +h3-frame-data+ body-bytes)))
        (h3-send-body-bytes h3-conn stream-id data-frame :fin t)))))

(defun h3-body-octets (body)
  "BODY as the octets a DATA frame carries.

A string is the natural thing for a caller to hand a body, and the frame it ends
up in wants bytes: the frame length is a varint of the byte count and the frame
is concatenated with other octets, so a string either fails a type declaration or
lands with its characters where the count said bytes were. Coerced once, here."
  (cond ((null body) #())
        ((stringp body) (flexi-streams:string-to-octets body
                                                      :external-format :utf-8))
        ((vectorp body) body)
        (t (map '(vector (unsigned-byte 8)) #'char-code (princ-to-string body)))))

(defun h3-send-body-bytes (h3 stream-id bytes &key fin)
  "Queue BYTES on STREAM-ID, split into packet-sized STREAM frames.

The QUIC send path picks only frames that fit one packet out of the send
queue; a frame larger than the path MTU is never picked, so handing it the
whole body means the body is never sent at all.  Small test bodies hid this:
anything past roughly a kilobyte (an HTML page, an error document, a file)
silently vanished.  QUIC-SEND-BLOCKED-DATA is the chunking path the H1/H2
application writes already use, and it also stashes the remainder when the
peer's flow-control window is smaller than the body."
  (quic-send-blocked-data (h3-connection-quic-conn h3) stream-id bytes fin))

(defun h3-send-headers (h3-conn stream-id status headers)
  "Send HTTP/3 response headers only (no body, no FIN). Use with streaming."
  (let* ((all-headers (acons ":status" (princ-to-string status) headers))
         (qpack-bytes (qpack-encode (h3-connection-qpack-encoder h3-conn) all-headers))
         (headers-frame (h3-encode-frame +h3-frame-headers+ qpack-bytes)))
    (quic-send-stream-data (h3-connection-quic-conn h3-conn) stream-id headers-frame)))

(defun h3-send-body-chunk (h3-conn stream-id chunk)
  "Send a body chunk (DATA frame) without FIN. Use for streaming."
  (let* ((body-bytes (h3-body-octets chunk))
         (data-frame (h3-encode-frame +h3-frame-data+ body-bytes)))
    (h3-send-body-bytes h3-conn stream-id data-frame)))

(defun h3-end-body (h3-conn stream-id)
  "Finish a body that is written after its field section, with no further bytes.

A capsule body is the case this exists for: the request is announced, the
capsules follow, and something has to say the message ended. An empty DATA
frame carrying the FIN is what ends a stream without adding content, and the FIN
is what the peer's parser needs in order to finish the capsule it is holding."
  (quic-send-stream-data (h3-connection-quic-conn h3-conn) stream-id
                         (h3-encode-frame +h3-frame-data+ #())
                         :fin t))

(defun h3-send-body-final (h3-conn stream-id chunk)
  "Send final body chunk with FIN. Ends the response stream."
  (let* ((body-bytes (h3-body-octets chunk))
         (data-frame (h3-encode-frame +h3-frame-data+ body-bytes)))
    (h3-send-body-bytes h3-conn stream-id data-frame :fin t)))

;; Defined here rather than next to the other HTTP/3 constants below:
;; H3-CHECK-ONE-FIELD (which validates against it) comes first in the file.
(defparameter +h3-pseudo-headers+ '(":method" ":scheme" ":path" ":authority" ":protocol")
  "The pseudo-header fields HTTP/3 defines (RFC 9114 section 4.3). Anything
beginning with a colon that is not on this list is a malformed message.")

(defun h3-check-one-field (name value regular-seen trailers-p seen)
  "Check one field of a section, signalling h3-message-error when it is not
allowed. SEEN records the pseudo-headers already read, so a repeat is caught
however far apart the two copies are."
  (when (or (null name) (zerop (length name)))
    (h3-bad-field "empty field name"))
  (if (h3-pseudo-header-p name)
      (progn
        (when trailers-p
          (h3-bad-field (format nil "trailers carry the pseudo-header ~A" name)))
        (when regular-seen
          (h3-bad-field (format nil "~A follows a regular field" name)))
        (unless (member name +h3-pseudo-headers+ :test #'string=)
          (h3-bad-field (format nil "unknown pseudo-header ~A" name)))
        (when (gethash name seen)
          (h3-bad-field (format nil "~A appears twice" name)))
        (when (or (null value) (zerop (length value)))
          (h3-bad-field (format nil "empty ~A" name)))
        (setf (gethash name seen) t))
      (progn
        (unless (every #'h3-token-char-p name)
          (h3-bad-field
           (format nil "field name ~A is not a lowercase token" name)))
        (unless (h3-field-value-ok-p value)
          (h3-bad-field (format nil "field ~A has an invalid value" name))))))

(defun h3-check-request-shape (seen method)
  "Check that the request carries the pseudo-header fields its method needs
(RFC 9114 4.3.1 and 4.4, RFC 9220 section 3).

CONNECT in HTTP/3 is Extended CONNECT: it takes :authority and :protocol and,
because the request also carries the target URI, :scheme and :path. An
OPTIONS request may leave out :path, and then :authority has to go with it."
  (let ((want (cond ((null (gethash ":method" seen)) '(":method"))
                    ((string= method "CONNECT")
                     '(":authority" ":protocol" ":scheme" ":path"))
                    ((gethash ":path" seen) '(":scheme"))
                    (t '(":scheme" ":path")))))
    (dolist (name want)
      (unless (gethash name seen)
        (h3-bad-field (format nil "request is missing ~A" name))))
    (when (and (string= method "OPTIONS")
               (null (gethash ":path" seen))
               (gethash ":authority" seen))
      (h3-bad-field "OPTIONS without :path must not carry :authority"))
    ;; :protocol is the one pseudo-header that only one method may carry
    ;; (RFC 9114 section 4.4).
    (when (and (gethash ":protocol" seen) (not (string= method "CONNECT")))
      (h3-bad-field ":protocol outside a CONNECT request"))))

(defun h3-scan-fields (decoded trailers-p)
  "Check a decoded field section, returning (values method path headers
pseudos). The regular fields come back in the order they arrived; the
pseudo-header fields (:scheme, :authority, :protocol) come back separately,
because the request fields an application sees are the ordinary HTTP header
fields, while :protocol is what Extended CONNECT is recognised by
(RFC 9220 section 3). A blocked section is not decoded and so is not checked
here."
  (let ((seen (make-hash-table :test 'equal))
        (regular-seen nil)
        (method nil)
        (path nil)
        (headers nil)
        (pseudos nil))
    (dolist (field decoded)
      (let ((name (car field)))
        (h3-check-one-field name (cdr field) regular-seen trailers-p seen)
        (cond ((string= name ":method") (setf method (cdr field)))
              ((string= name ":path") (setf path (cdr field)))
              ((h3-pseudo-header-p name)
               ;; :scheme, :authority, :protocol. The request shape check
               ;; above has already seen them in SEEN.
               (push field pseudos))
              (t (setf regular-seen t)
                 (push field headers)))))
    (unless trailers-p
      (h3-check-request-shape seen method))
    (values method path (nreverse headers) (nreverse pseudos))))

(defconstant +h3-no-error+ #x100
  "RFC 9114 section 8.1. The rest of that table is only useful where an error
is raised, so the ones we raise are here.")

(defconstant +h3-general-protocol-error+ #x101)

(defconstant +h3-frame-unexpected+ #x105
  "A frame the stream type does not allow: a connection error (section 7.2).")

(defconstant +h3-id-error+ #x108
  "An identifier is wrong or not one we offered: a connection error.")

(defconstant +h3-message-error+ #x10E
  "A malformed request or response: a stream error (section 4.1.2).")

(defun h3-bad-field (reason)
  (error 'h3-message-error :reason reason))

(defun h3-pseudo-header-p (name)
  "True when NAME is a pseudo-header field, which is one that starts with a
colon. A regular field name may not contain one (RFC 9114 4.1.2)."
  (and name (plusp (length name)) (char= (char name 0) #\:)))

(defun h3-token-char-p (c)
  "True when C may appear in a regular field name: RFC 9110 tchar, minus the
uppercase letters, which HTTP/3 forbids in field names."
  (or (and (char>= c #\a) (char<= c #\z))
      (and (char>= c #\0) (char<= c #\9))
      (find c "-!#$%&'*+^_`|~")))

(defun h3-field-value-ok-p (value)
  "True when VALUE holds no NUL, CR or LF. Those cannot be sent in a field
value over HTTP/3, so a message carrying one is malformed (RFC 9114 4.1.2).
The set is built with LIST rather than written as a quoted list: quoting does
not evaluate its elements, so (CODE-CHAR 13) inside one stays a list of a
symbol and an integer, which matches no character at all."
  (let ((forbidden (list #\Nul (code-char 10) (code-char 13))))
    (and value (not (find-if (lambda (c) (member c forbidden)) value)))))

(defun h3-server-note-headers (h3-conn stream-id payload trailers-p)
  "Decode a HEADERS frame, acknowledge the QPACK entries, and check it.
Returns (values decoded-p method path headers). DECODED-P is NIL when the
section is still blocked on the peer's encoder stream, which the retry picks
up. TRAILERS-P asks for the looser check a trailer section gets: no
pseudo-header fields at all (RFC 9114 4.1.2).
A decoded trailer section has no :method, which is why the caller cannot read
\"did this decode\" off the method it gets back."
  (let ((decoded (qpack-decode (h3-connection-qpack-decoder h3-conn) payload)))
    (if (eq decoded :blocked)
        (progn
          (unless trailers-p
            (h3-hold-blocked-section h3-conn stream-id payload))
          (values nil nil nil nil nil))
        (progn
          (h3-send-qpack-ack h3-conn)
          (multiple-value-bind (m p hs pseudos)
              (h3-scan-fields decoded trailers-p)
            (values t m p hs pseudos))))))

(defun h3-server-check-frame (ftype h3-conn stream-id payload)
  "Handle the non-HEADERS, non-DATA frames a request stream may carry.
A PRIORITY_UPDATE applies the scheduling signal. The two push frames are
connection errors in this direction, and RFC 9114 7.2 says which one each is:
PUSH_PROMISE names an identifier this side never offered, while CANCEL_PUSH on
a request stream is a frame the stream type does not allow."
  (case ftype
    (#.+h3-frame-priority-update+ (h3-apply-priority h3-conn stream-id payload))
    (#.+h3-frame-push-promise+
     (error 'h3-id-error :reason "PUSH_PROMISE on a request stream"))
    (#.+h3-frame-cancel-push+
     (error 'h3-frame-unexpected :reason "CANCEL_PUSH on a request stream"))))

(defun h3-server-one-frame (ftype h3-conn stream-id payload seen)
  "Fold one request-stream frame into the plist SEEN, which holds :m :p :hs for
the request fields, :body for the DATA payloads, and :headers, :trailers and
:blocked as flags.
RFC 9114 4.1: a request stream carries HEADERS, then DATA, then possibly a
final HEADERS as trailers, in that order. DATA before HEADERS, DATA after
trailers and a third field section are malformed messages."
  (when (and (= ftype +h3-frame-headers+) (getf seen :trailers))
    (h3-bad-field "a third field section on one stream"))
  (case ftype
    (#.+h3-frame-headers+
     (multiple-value-bind (ok m p hs pseudos)
         (h3-server-note-headers h3-conn stream-id payload (getf seen :headers))
       (cond ((not ok) (setf (getf seen :blocked) t))
             ((getf seen :headers)
              (setf (getf seen :trailers) t
                    (getf seen :hs) (append (getf seen :hs) hs)))
             (t (setf (getf seen :m) m
                      (getf seen :p) p
                      (getf seen :headers) t
                      (getf seen :hs) hs
                      (getf seen :pseudos) pseudos)
                ;; Set once, on the request's own field section: a trailer saying
                ;; so must not turn a content body into capsules.
                (setf (getf seen :capsule) (h3-capsule-protocol-p hs))))))
    (#.+h3-frame-data+
     (unless (getf seen :headers)
       (h3-bad-field "DATA before HEADERS"))
     (when (getf seen :trailers)
       (h3-bad-field "DATA after trailers"))
     ;; A body that announced the Capsule Protocol is not a body of content: its
     ;; DATA frames are capsules, and the only thing to do with them is run them
     ;; through the parser (RFC 9297 3.4). The application gets no :body for
     ;; such a request, because there is no content in it to give.
     (if (getf seen :capsule)
         (h3-absorb-capsules h3-conn stream-id payload nil)
         (setf (getf seen :body) (append (getf seen :body) (list payload)))))
    (t (h3-server-check-frame ftype h3-conn stream-id payload)))
  t)

(defun h3-server-handle-stream (h3-conn stream-id data fin)
  "Server: process the HTTP/3 request on STREAM-ID. Returns
(values method path status headers body), or NIL when there is nothing to
answer yet."
  (declare (ignore fin))
  ;; A request the peer reset is not one to answer: whatever arrived before the
  ;; reset is not a request any more, and answering it would be work nobody
  ;; will read (RFC 9114 section 5.1).
  (when (h3-stream-cancelled-p h3-conn (h3-connection-quic-conn h3-conn) stream-id)
    (return-from h3-server-handle-stream nil))
  (let ((seen (list :m nil :p nil :hs nil :body nil :pseudos nil
                    :headers nil :trailers nil :blocked nil :capsule nil)))
    (dolist (f (h3-recv-response h3-conn data))
      (destructuring-bind (ftype payload) f
        (h3-server-one-frame ftype h3-conn stream-id payload seen)))
    ;; Nothing to answer yet: a field section is still waiting for the peer's
    ;; encoder stream. Remember the stream so the retry can rebuild the request
    ;; when the entries arrive.
    (when (and (null (getf seen :m)) (getf seen :blocked))
      (setf (gethash stream-id (h3-connection-pending-requests h3-conn)) data))
    (when (getf seen :m)
      (list (getf seen :m) (getf seen :p) 200 (getf seen :hs)
            (or (getf seen :body) #()) (getf seen :pseudos)))))

(defun h3-recv-response (h3-conn data)
  "Process incoming HTTP/3 bytes DATA (from QUIC stream). Returns list of frames."
  ;; H3-CONN is not needed: the bytes are frame-decoded on their own, and
  ;; the caller owns the connection state this feeds.
  (declare (ignore h3-conn))
  (let ((pos 0) (frames nil))
    (loop while (< pos (length data))
          do (multiple-value-bind (ftype payload consumed) (h3-decode-frame data pos)
               (unless ftype (return))
               (push (list ftype payload) frames)
               (incf pos consumed)))
    (nreverse frames)))

(defun h3-send-goaway (h3-conn stream-id &optional (error-code 0))
  "Send GOAWAY frame (type 0x07) on server's control stream.
STREAM-ID is the last stream ID the server will accept."
  (let* ((payload (quic-cat
                               (encode-varint stream-id)
                               (encode-varint error-code)))
         (frame (h3-encode-frame +h3-frame-goaway+ payload)))
    (quic-send-stream-data (h3-connection-quic-conn h3-conn)
                           (h3-connection-control-stream-id h3-conn)
                           frame)
    (setf (h3-connection-draining h3-conn) t
          (h3-connection-drain-stream-id h3-conn) stream-id
          (h3-connection-drain-error h3-conn) error-code)
    frame))

(defun h3-process-goaway (h3-conn payload)
  "Process incoming GOAWAY frame. Returns (values stream-id error-code)."
  (multiple-value-bind (stream-id n1) (decode-varint payload 0)
    (multiple-value-bind (error-code n2) (decode-varint payload n1)
      (declare (ignore n2))
      (setf (h3-connection-draining h3-conn) t
            (h3-connection-drain-stream-id h3-conn) stream-id
            (h3-connection-drain-error h3-conn) error-code)
      (values stream-id error-code))))

(defun h3-draining-p (h3-conn)
  "Check if connection is in draining state."
  (h3-connection-draining h3-conn))

(defun h3-client-stream-complete (conn stream-id data)
  "Stream-completion hook for the H3 client: a response is only complete
once the stream's FIN arrived, which is signalled here (not by
quic-note-stream-progress, which runs before FIN state is recorded)."
  (let ((h3 (quic-connection-h3 conn)))
    (when (and h3 (eq (h3-connection-role h3) :client))
      (let ((stream (quic-get-stream conn stream-id)))
        (when stream
          (h3-client-response-progress h3 stream stream-id))
        ;; A push stream carries a response of its own, not the request's.
        (when (gethash stream-id (h3-connection-uni-pushes h3))
          (h3-push-complete h3 stream-id))
        (let ((prev (h3-connection-prev-complete-callback h3)))
          (when prev (funcall prev conn stream-id data)))))))

(defun h3-client-ensure-conn (conn)
  "Get or create the client H3 state for QUIC CONN."
  (let ((h3 (quic-connection-h3 conn)))
    (if (and h3 (eq (h3-connection-role h3) :client))
        h3
        (let ((h3 (make-h3-connection :quic-conn conn)))
          (setf (h3-connection-prev-complete-callback h3)
                (quic-connection-stream-complete-callback conn))
          (setf (quic-connection-stream-complete-callback conn)
                #'h3-client-stream-complete)
          (setf (quic-connection-h3 conn) h3)
          h3))))

(defconstant +h3-setting-qpack-max-table-capacity+ #x01)
(defconstant +h3-setting-qpack-blocked-streams+ #x07)

;; H3-SETTINGS-PAYLOAD reads this to decide whether to announce HTTP Datagram
;; support; it lives here (not in h3-datagram.lisp) because h3.lisp compiles
;; first in the system's serial order.
(defvar *h3-send-datagram-settings* t
  "Whether to announce HTTP Datagram support in our SETTINGS.

On by default, and correct against the final RFC 9221 section 3.1: H3_DATAGRAM
is 0x33 with the value 1, MAX_DATAGRAM_FRAME_SIZE is 0x20.

Turn it off for a peer that predates the final identifiers. The draft that
nghttp3 as bundled with gnutls 3.8.x implements used 0xffd277 for
H3_DATAGRAM and 0x33 for MAX_DATAGRAM_FRAME_SIZE, so it reads our 0x33 with the
value 1 as a maximum datagram frame size of one byte - which is below the
minimum - and answers H3_SETTINGS_ERROR. The two readings of 0x33 cannot both
be satisfied by one value, and the final identifiers are the ones this
implementation follows; the switch exists so an interop test against such a peer
can be run at all. Sending either setting alone is accepted by that peer, so
the collision is specifically between the value 1 and the draft's meaning.")

(defun h3-settings-payload (&key (datagrams t))
  "Our SETTINGS payload.

Nothing is sent about the QPACK dynamic table on purpose: our decoder only
gains capacity when the peer's encoder says Set Dynamic Table Capacity, and
our encoder only uses the table once the peer has told us it can hold it, so
omitting the setting is both conformant and the only true answer.

HTTP Datagrams are announced when DATAGRAMS is true, which is what makes
them usable at all (RFC 9221 section 3.1). *H3-SEND-DATAGRAM-SETTINGS* turns the
announcement off for a peer that implements the pre-final identifiers."
  (if (and datagrams *h3-send-datagram-settings*)
      (h3-datagram-settings-payload)
      #()))

(defun h3-client-open-control (h3 conn)
  "Open the client control stream: type 0x00 plus our SETTINGS (RFC 9114 6.2.1).
The ID comes from the same counter every other unidirectional stream uses, so
the QPACK decoder stream cannot land on the control stream's ID and be read as
more control-stream data."
  (unless (h3-connection-started h3)
    (setf (h3-connection-started h3) t
          (h3-connection-control-stream-id h3) (h3-next-uni-id h3))
    (quic-send-stream-data
     conn (h3-connection-control-stream-id h3)
     (quic-cat (vector #x00)
               (h3-encode-frame +h3-frame-settings+
                                (h3-settings-payload
                                 :datagrams (h3-connection-datagrams h3)))))))

(defun h3-client-next-bidi (h3)
  "Allocate the next client bidi stream ID, honoring a received GOAWAY."
  (when (h3-connection-draining h3)
    (let ((limit (h3-connection-drain-stream-id h3)))
      (when (and limit (>= (h3-connection-next-bidi h3) limit))
        (return-from h3-client-next-bidi nil))))
  (prog1 (h3-connection-next-bidi h3)
    (incf (h3-connection-next-bidi h3) 4)))

(defun h3-client-request (conn method path &key headers body callback capsules
                                              tunnel)
  "Send an HTTP/3 request from a client. Returns the stream ID or NIL when
the connection is draining past our next stream. TUNNEL keeps the stream open
after the field section (Extended CONNECT, RFC 9220)."
  (let* ((h3 (h3-client-ensure-conn conn))
         (sid (h3-client-next-bidi h3)))
    (unless sid (return-from h3-client-request nil))
    (h3-client-open-control h3 conn)
    (when callback (setf (h3-connection-response-callback h3) callback))
    (setf (gethash sid (h3-connection-client-responses h3))
          (list :status nil :headers nil :pos 0
                :body (make-array 0 :element-type '(unsigned-byte 8)
                                  :adjustable t :fill-pointer 0)))
    ;; The caller's headers only: h3-send-request adds :scheme and :authority
    ;; itself. Passing the defaults in as well sent every request with two
    ;; :scheme fields, which a conformant server rejects as a malformed field
    ;; section - so this entry point, the one an application calls, could not
    ;; make a request that any server would answer.
    (h3-send-request h3 sid method path
                     headers
                     body
                     capsules
                     tunnel)
    sid))

(defun h3-client-ws-request (conn method path &key headers callback data-callback close-callback)
  "Client: send METHOD on a request stream and, when the peer upgrades it,
hand the stream to DATA-CALLBACK and CLOSE-CALLBACK instead of the ordinary
response callback. CALLBACK, when given, is called as (CALLBACK STREAM-ID
STATUS HEADERS) before the tunnel is installed; it returns T to accept the
upgrade and NIL to reject it. This is the Extended CONNECT client path
(RFC 9114 section 4.4, RFC 9220 section 3). Returns the stream ID or NIL."
  (let ((h3 (h3-client-ensure-conn conn)))
    (setf (h3-connection-client-tunnel-handoff h3)
          (lambda (stream-id status response-headers state)
            (declare (ignore state))
            (let ((accept (or (null callback)
                              (funcall callback stream-id status response-headers))))
              (when accept
                (setf (gethash stream-id (h3-connection-deferred-upgrades h3))
                      (list data-callback close-callback)))
              accept)))
    (h3-client-request conn method path
                       :headers headers
                       :body nil
                       :tunnel t
                       :callback callback)))

(defun h3-client-clear-tunnel-handoff (h3)
  "Forget the deferred client tunnel handoff."
  (setf (h3-connection-client-tunnel-handoff h3) nil))

(defun h3-client-install-deferred-upgrades (h3)
  "Install the tunnel callbacks for streams whose upgrade response arrived
before the handoff could be run. The handoff records them as deferred; this
runs them now that the response has been classified."
  (let ((deferred (h3-connection-deferred-upgrades h3)))
    (maphash (lambda (stream-id entry)
               (destructuring-bind (data-callback close-callback) entry
                 (when data-callback
                   (h3-set-stream-ws-callbacks h3 stream-id
                                              data-callback close-callback))))
             deferred)
    (clrhash deferred))
  (values))

(defun h3-client-allow-pushes (conn max-push-id &optional callback)
  "Say the client will take up to MAX-PUSH-ID pushes, with CALLBACK
(fn push-id request-stream-id status headers body) receiving each one. Until
this is called a client takes no pushes, which is its right (RFC 9114 section
6.2.2), and a server must not offer any."
  (unless (and (integerp max-push-id) (plusp max-push-id))
    (error 'h3-id-error :reason "a push limit has to be greater than zero"))
  (let ((h3 (h3-client-ensure-conn conn)))
    (h3-client-open-control h3 conn)
    (when callback (setf (h3-connection-push-callback h3) callback))
    (h3-send-max-push-id h3 max-push-id)))

(defun h3-client-set-priority (conn stream-id urgency &optional incremental)
  "Tell the server how urgent STREAM-ID is, which it may use to order its
sending (RFC 9214 section 5.3). Without this a stream is urgency 3."
  (let ((h3 (h3-client-ensure-conn conn)))
    (h3-client-open-control h3 conn)
    (h3-send-priority-update h3 stream-id urgency incremental)))

(defun h3-server-open-control (h3 conn)
  "Open the server control stream: stream type 0x00 plus our SETTINGS, on the
first local unidirectional stream (RFC 9114 6.2.1)."
  (setf (h3-connection-control-stream-id h3) (h3-next-uni-id h3))
  (quic-send-stream-data conn (h3-connection-control-stream-id h3)
                         (quic-cat (vector #x00)
                                   (h3-encode-frame +h3-frame-settings+
                                                    (h3-settings-payload
                                                     :datagrams
                                                     (h3-connection-datagrams h3))))))

(defun h3-server-ensure-conn (conn)
  "Get or create the H3 connection state for QUIC CONN. Created as soon as
the server can receive 1-RTT data, because a client may send its control
stream and QPACK streams before the handshake is complete on our side."
  (or (quic-connection-h3 conn)
      (setf (quic-connection-h3 conn) (make-h3-connection :quic-conn conn))))

(defun h3-server-start (conn)
  "Start HTTP/3 on a handshake-complete server CONN.
Opens our control stream, routes completed streams to the H3 engine,
and sweeps streams that completed before the handshake finished."
  (let ((h3 (h3-server-ensure-conn conn)))
    (unless (h3-connection-started h3)
      (setf (h3-connection-started h3) t)
      (h3-server-open-control h3 conn)
      (setf (quic-connection-stream-complete-callback conn)
            #'h3-server-stream-complete))
    (h3-server-sweep-streams conn h3)
    h3))

(defun h3-server-sweep-streams (conn h3)
  "Dispatch streams that completed before H3 started.
Bidi streams still missing bytes are left for the completion callback."
  (maphash (lambda (id stream)
             (declare (ignore id))
             (h3-server-sweep-one h3 conn stream))
           (quic-connection-streams conn)))

(defun h3-server-sweep-one (h3 conn stream)
  "Dispatch one swept stream by type (RFC 9000 section 2.1).
A client bidi stream that is already complete is answered from its bytes; one
that is still open is fed through the progress path, so a request whose HEADERS
arrived before the engine started is still answered instead of waiting for
bytes that have already been received."
  (case (logand (quic-stream-id stream) 3)
    (0 (if (quic-stream-complete-p stream)
           (h3-server-request h3 conn (quic-stream-id stream) stream)
           (h3-server-request-progress h3 stream (quic-stream-id stream))))
    (2 (h3-server-uni-progress h3 stream (quic-stream-id stream)))))

(defun h3-server-stream-complete (conn stream-id data)
  "Route FIN-completed streams to the H3 engine."
  (declare (ignore data))
  (let ((h3 (quic-connection-h3 conn)))
    (when h3
      (let ((stream (quic-get-stream conn stream-id)))
        (when stream
          (case (logand stream-id 3)
            ;; RFC 9000 section 2.1: 0 client-bidi, 2 client-uni.
            (0 (h3-server-request h3 conn stream-id stream))
            (2 (h3-server-uni-progress h3 stream stream-id))
            (t nil)))))))

(defun h3-stream-bytes (stream)
  "Contiguous received bytes of STREAM as a fresh vector.
The reassembly buffer's fill pointer marks the highest byte received, not
the highest one with no hole before it: after a lost packet it points past
a gap that is still all zeroes.  Only the contiguous prefix is a message."
  (let ((buf (quic-stream-recv-buffer stream)))
    (subseq buf 0 (quic-stream-contiguous stream))))

(defun h3-request-body-bytes (body)
  "Flatten H3 DATA payloads (list of vectors, or vector) to one vector."
  (cond ((null body) #())
        ((vectorp body) body)
        (t (apply #'quic-cat body))))

(defvar *h3-transaction-connection* nil
  "The H3 connection of the request the current handler call is answering.
Bound for the duration of H3-SERVER-ANSWER, so an application that answers
later (returns :ASYNC) can find the stream it must write to.")

(defvar *h3-transaction-stream-id* nil
  "The downstream stream of the request the current handler call is
answering. See *H3-TRANSACTION-CONNECTION*.")

(defun h3-current-connection ()
  "The H3 connection of the request the current handler is answering."
  *h3-transaction-connection*)

(defun h3-current-stream-id ()
  "The downstream stream of the request the current handler is answering."
  *h3-transaction-stream-id*)

(defun h3-current-peer-address ()
  "The peer address of the request the current handler is answering, as a plist
(:ADDRESS \"...\" :PORT N), or NIL when no transaction is bound. The HTTP/3
application uses this for :REMOTE-ADDR so an access log names the client."
  (let ((conn *h3-transaction-connection*))
    (and conn
         (quic-connection-peer-addr (h3-connection-quic-conn conn)))))

(defvar *h3-server-handler* nil
  "Application dispatch for server requests, or NIL for built-in routes.
A handler takes (METHOD PATH HEADERS BODY) and returns (VALUES STATUS HEADERS
BODY). BODY is a vector of octets, a list of them, or an empty vector; the
response body may be a string, a vector, or NIL. pesekey binds this so HTTP/3
serves its application rather than the engine's probe routes.")

(defvar *h3-server-handlers-by-socket* (make-hash-table :test 'eq)
  "Per-socket H3 application handlers, keyed by the UDP socket the request
arrived on. A socket started with no handler falls back to the global
*H3-SERVER-HANDLER*, which is what an engine that never heard of multi-socket
gets. A multi-socket process uses this so two H3 endpoints answer through
different applications.")

(defvar *h3-server-handlers-lock*
  (bordeaux-threads:make-lock "cl-pnet-quic h3 server handlers")
  "Several worker threads start H3 sockets at once; the handler table is
shared, so registration and lookup must be serialized.")

(defun h3-register-server-handler (sock handler)
  "Bind HANDLER (a (METHOD PATH HEADERS BODY) function) to SOCK, replacing
any prior handler. NIL unbinds SOCK and lets it fall back to the global."
  (bordeaux-threads:with-lock-held (*h3-server-handlers-lock*)
    (if handler
        (setf (gethash sock *h3-server-handlers-by-socket*) handler)
        (remhash sock *h3-server-handlers-by-socket*)))
  handler)

(defun h3-server-handler-for-socket (sock)
  "The handler bound to SOCK, or the global *H3-SERVER-HANDLER*."
  (bordeaux-threads:with-lock-held (*h3-server-handlers-lock*)
    (or (gethash sock *h3-server-handlers-by-socket*)
        *h3-server-handler*)))

;; HTTP/3 is one stream protocol among any that register themselves. Keeping
;; the call in this file makes the transport/application layering visible: the
;; QUIC server never learns a protocol name from here.
(quic-register-stream-protocol
 "h3"
 #'h3-server-start
 (lambda (sock)
   (h3-register-server-handler sock nil)))

(defun h3-server-dispatch (h3 method path headers body)
  "Route one request. Returns (values status headers body)."
  (quic-log :info "H3-DISPATCH ~A ~A" method path)
  (let ((handler (h3-server-handler-for-socket
                  (quic-connection-udp-socket
                   (h3-connection-quic-conn h3)))))
    (if handler
        (funcall handler method path headers body)
        (cond ((and (string= method "POST") (string= path "/echo"))
               (values 200 nil (h3-request-body-bytes body)))
              ((member path '("/" "/test") :test #'string=)
               (values 200 nil "hello from pesekey"))
              ;; Larger than one packet, so the interop client proves the
              ;; body is split into STREAM frames rather than queued whole
              ;; and never sent.
              ((string= path "/large")
               (values 200 nil (make-string 5000 :initial-element #\x)))
              (t (values 404 nil "not found"))))))

(defun h3-server-answer (h3 conn stream-id req)
  "Route one decoded request to the application and answer the stream."
  ;; CONN is not consulted: everything the answer needs hangs off H3, whose
  ;; QUIC connection is H3-CONNECTION-QUIC-CONN.
  (declare (ignore conn))

  (destructuring-bind (method path status headers body &optional pseudos) req
    (declare (ignore status))
    (quic-log :info "H3-REQUEST ~A ~A on stream ~A" method path stream-id)
    (let ((*h3-transaction-connection* h3)
          (*h3-transaction-stream-id* stream-id))
      (multiple-value-bind (rs rh rb)
          ;; The application sees the pseudo-header fields alongside the
          ;; ordinary ones: :protocol is how Extended CONNECT is served.
          (h3-server-dispatch h3 method path (append headers pseudos) body)
        ;; :ASYNC means the application owns the answer and will send it later
        ;; through H3-SEND-RESPONSE on the transaction connection. Sending
        ;; here would be a second answer on the same stream.
        (unless (eq rs :async)
          (h3-send-response h3 stream-id rs rh rb))))))

(defmacro h3-guard-protocol-errors ((h3 stream-id) &body body)
  "Run BODY with the HTTP/3 protocol errors it may raise handled the way the
specification asks for: a malformed request on STREAM-ID becomes a 400, and an
error the whole connection is at fault for becomes a CONNECTION_CLOSE carrying
the matching code from RFC 9114 section 8.1.

Both request paths need this, and the one that runs as bytes arrive needs it
most: without a handler here the condition reaches the packet dispatcher, which
logs it and drops the packet, so a peer that sent a malformed request keeps a
connection that is neither answered nor closed, and the frames in that packet
after the bad one are never processed."
  (let ((h3-sym (gensym "H3")) (sid (gensym "STREAM-ID")))
    `(let ((,h3-sym ,h3) (,sid ,stream-id))
       (handler-case
           (progn ,@body)
         (h3-message-error (c)
           ;; One answer per stream: the field line is read again when the
           ;; stream finishes, and it would fail the same way a second time.
           (unless (h3-server-headers-answered-p ,h3-sym ,sid)
             (setf (gethash ,sid (h3-connection-responded ,h3-sym)) t)
             (h3-server-reject-malformed ,h3-sym ,sid (slot-value c 'reason))))
         (h3-frame-unexpected (c)
           (h3-server-close-protocol (h3-connection-quic-conn ,h3-sym)
                                     +h3-frame-unexpected+
                                     (slot-value c 'reason)))
         (h3-id-error (c)
           (h3-server-close-protocol (h3-connection-quic-conn ,h3-sym)
                                     +h3-id-error+
                                     (slot-value c 'reason)))))))

(defun h3-server-reject-malformed (h3-conn stream-id reason)
  "Answer a malformed request with 400 and end the stream.
RFC 9114 4.1.2: a malformed request is a stream error, and a server that
receives one responds 400 rather than forwarding it."

  (quic-log :warn "H3-MALFORMED on stream ~A: ~A" stream-id reason)
  (h3-send-response h3-conn stream-id 400 nil))

(defun h3-server-close-protocol (conn code reason)
  "Close CONN with an HTTP/3 error code, which is what a connection-level
protocol error calls for (RFC 9114 7.2)."
  (quic-log :warn "H3 connection error 0x~X: ~A" code reason)
  (quic-close-connection conn code))

(defun h3-finish-capsule-body (h3 stream-id)
  "Close off STREAM-ID's capsule body now that the message has ended.
Returns the error from a body that stopped mid-capsule, or NIL."
  (when (gethash stream-id (h3-connection-capsule-parsers h3))
    (h3-absorb-capsules h3 stream-id nil t)))

(defun h3-server-serve-bytes (h3 conn stream-id bytes)
  "Answer the request in BYTES, or fail it the way HTTP/3 says to."
  (declare (ignore conn))
  (h3-guard-protocol-errors (h3 stream-id)
    (let ((req (h3-server-handle-stream h3 stream-id bytes t)))
      ;; A capsule body that ended in the middle of a capsule is a message the
      ;; peer truncated rather than ended, and the parser says so rather than
      ;; handing over a body that is missing its last capsule.
      (let ((truncated (h3-finish-capsule-body h3 stream-id)))
        (when truncated
          (error (make-condition 'h3-message-error
                                 :reason (slot-value truncated 'reason)))))
      (when req
        (h3-server-answer h3 (h3-connection-quic-conn h3) stream-id req)))))

(defun h3-server-serve (h3 conn stream-id stream)
  "Answer one request stream from its reassembled bytes."
  (h3-server-serve-bytes h3 conn stream-id (h3-stream-bytes stream)))

(defun h3-route-wants-body-p (method path)
  "True when the route METHOD PATH names needs the request body.
Anything but a GET or HEAD may carry one - notably a POST to a path the
built-in table never heard of, like a DoH endpoint - so only GET and HEAD
answer from the field line alone (RFC 9114 5.1). Everything else waits for
the stream to finish, which is when the whole body is in."
  (declare (ignore path))
  (not (member method '("GET" "HEAD") :test #'string=)))

(defun h3-stream-recv-open-p (h3 stream-id)
  "True when the client may still be sending on this request stream.
Once the FIN is in, or the stream has been reset, there is nothing left to
stop: sending STOP_SENDING then would only be a frame the peer has no use for."
  (let ((conn (h3-connection-quic-conn h3)))
    (let ((stream (quic-get-stream conn stream-id)))
      (and stream
           (null (quic-stream-fin-offset stream))
           (not (quic-stream-reset-p conn stream-id))
           (not (null (member (quic-stream-state stream)
                              '(:open :half-closed-local))))))))

(defun h3-server-stop-upload (h3 stream-id)
  "Tell the client to stop sending a request body we are not going to read.
Without this the client keeps a large upload going for a response it already
has, and the bytes cost the server connection and flow control it could have
spent on something else. H3_NO_ERROR says the request was not rejected, we
simply have no use for the rest of it (RFC 9114 5.1)."
  (quic-send-stop-sending (h3-connection-quic-conn h3) stream-id +h3-no-error+)
  (quic-log :info "H3: asked stream ~A to stop uploading" stream-id)
  t)

(defun h3-server-decode-request-headers (h3 stream-id stream)
  "The method, path, and fields of the request on STREAM, or NIL when its
field line has not arrived whole yet.
Only the first HEADERS frame is read: that is the request, and the rest of the
stream is body. A frame that has not arrived decodes to nothing rather than
raising, so this can be asked on every batch of bytes."
  (dolist (frame (h3-recv-response h3 (h3-stream-bytes stream)))
    (when (eq (first frame) +h3-frame-headers+)
      (multiple-value-bind (ok method path headers pseudos)
          (h3-server-note-headers h3 stream-id (second frame) nil)
        (when ok
          (return (values method path headers pseudos)))))))

(defun h3-server-headers-answered-p (h3 stream-id)
  "True when this stream's request has already been answered.
The progress path runs once per batch of bytes that arrives on a stream, and
the answer only wants to be sent once."
  (not (null (gethash stream-id (h3-connection-responded h3)))))

(defun h3-extended-connect-p (method pseudos)
  "True when METHOD is CONNECT and PSEUDOS carries :protocol.
That is Extended CONNECT (RFC 9114 section 4.4): the stream becomes a tunnel
for another protocol rather than a request/response exchange, and it stays
open after the response (RFC 9220 section 3)."
  (and (string= method "CONNECT")
       (assoc ":protocol" pseudos :test #'string=)))

(defun h3-set-stream-ws-callbacks (h3 stream-id data-callback close-callback)
  "Arrange for STREAM-ID to be handed to the application that upgraded it.
DATA-CALLBACK receives each complete DATA frame payload as it arrives, and
CLOSE-CALLBACK is called once when the stream ends. The engine keeps no
protocol state of its own beyond the delivery position, so any tunnel
protocol can use this (RFC 9220 WebSocket among them)."
  (setf (gethash stream-id (h3-connection-ws-data-callbacks h3)) data-callback
        (gethash stream-id (h3-connection-ws-close-callbacks h3)) close-callback
        (gethash stream-id (h3-connection-ws-stream-pos h3)) 0)
  (values))

(defun h3-remove-stream-ws-callbacks (h3 stream-id)
  "Forget the tunnel callbacks for STREAM-ID."
  (remhash stream-id (h3-connection-ws-data-callbacks h3))
  (remhash stream-id (h3-connection-ws-close-callbacks h3))
  (remhash stream-id (h3-connection-ws-stream-pos h3))
  (values))

(defun h3-ws-send-data (h3 stream-id bytes)
  "Send BYTES as an HTTP/3 DATA frame on STREAM-ID without ending the stream.
This is the write side of a tunnel: the bytes belong to the tunnelled
protocol, not to an HTTP response body."
  (h3-send-body-bytes h3 stream-id
                      (h3-encode-frame +h3-frame-data+ bytes)))

(defun h3-ws-close-stream (h3 stream-id)
  "End the server's send side of an upgraded STREAM-ID with a FIN.
RFC 9220 section 3: an orderly closure of the tunnel is a FIN on the stream."
  (quic-send-stream-data (h3-connection-quic-conn h3) stream-id #() :fin t)
  (values))

(defun h3-server-feed-ws-data (h3 stream stream-id)
  "Deliver DATA frames that have arrived on an upgraded STREAM to its
application callback. Only frames past the last one delivered are parsed, so
a frame split across QUIC STREAM frames is waited for rather than mistaken
for a short one; the position advances only over whole frames."
  (let ((callback (gethash stream-id (h3-connection-ws-data-callbacks h3))))
    (when (and callback stream)
      (let* ((bytes (h3-stream-bytes stream))
             (pos (gethash stream-id (h3-connection-ws-stream-pos h3) 0))
             (p pos))
        (loop
          (multiple-value-bind (ftype payload consumed)
              (h3-decode-frame bytes p)
            (unless ftype (return))
            (when (= ftype +h3-frame-data+)
              (funcall callback payload))
            (setf p (+ p consumed))))
        (setf (gethash stream-id (h3-connection-ws-stream-pos h3)) p)))))

(defun h3-server-answer-early (h3 stream-id)
  "Answer a request whose field line has arrived, if the route needs no body.
A request is normally answered when its stream finishes, which for an upload
means after every byte of it. A route that ignores the body has no reason to
wait: answering as soon as the fields are known is what a server does with a
GET, and it is what makes telling the client to stop worth anything.
An Extended CONNECT is answered the same way, and differently in one respect:
its stream stays open for the tunnelled protocol, so the client is not told
to stop sending (RFC 9220 section 3).
Returns T when this call answered the request."
  (unless (h3-server-headers-answered-p h3 stream-id)
    (let* ((conn (h3-connection-quic-conn h3))
           (stream (quic-get-stream conn stream-id))
           (fields (and stream
                        (multiple-value-list
                         (h3-server-decode-request-headers h3 stream-id stream)))))
      (when (and fields (= 4 (length fields)))
        (destructuring-bind (method path headers pseudos) fields
          (let ((extended (h3-extended-connect-p method pseudos)))
            (when (or extended (not (h3-route-wants-body-p method path)))
              (setf (gethash stream-id (h3-connection-responded h3)) t)
              (h3-server-answer h3 conn stream-id
                                (list method path 200 headers #() pseudos))
              (unless extended
                (when (h3-stream-recv-open-p h3 stream-id)
                  (h3-server-stop-upload h3 stream-id)))
              t)))))))

(defun h3-server-request-progress (h3 stream stream-id)
  "Server: a request stream has more bytes. Answer it when its fields are here
and the route does not want the body, and feed a tunnel's DATA to the
application that owns it."
  (h3-guard-protocol-errors (h3 stream-id)
    (h3-server-feed-ws-data h3 stream stream-id)
    (let ((answered (h3-server-answer-early h3 stream-id)))
      ;; The answer may have upgraded the stream, and the same batch of bytes
      ;; can carry the first frames of the tunnelled protocol.
      (h3-server-feed-ws-data h3 stream stream-id)
      answered)))

(defun h3-server-request (h3 conn stream-id stream)
  "Answer one bidi request stream via the route table.
Each stream is answered once; FIN retransmits are ignored. A request whose
field section is blocked is left unanswered until the encoder stream
delivers what it waits for (RFC 9204 2.1.2). A stream upgraded to another
protocol is not a request any more: its end goes to the application's close
callback (RFC 9220 section 3)."
  (let ((close-callback (gethash stream-id (h3-connection-ws-close-callbacks h3))))
    (when close-callback
      (h3-remove-stream-ws-callbacks h3 stream-id)
      (funcall close-callback)
      (return-from h3-server-request nil)))
  (unless (gethash stream-id (h3-connection-responded h3))
    (setf (gethash stream-id (h3-connection-responded h3)) t)
    (h3-server-serve h3 conn stream-id stream)))

(defun h3-server-retry-request (h3 conn stream-id)
  "Re-run a request that was held while its field section was blocked. The
held sections are dropped first so the re-parse either decodes them or holds
them again, which is the state it was in before.
An Extended CONNECT never reaches the FIN the ordinary path waits for, so it
is answered as soon as its fields decode, and any DATA that came with them is
fed to the tunnel the answer installs."
  (let ((bytes (gethash stream-id (h3-connection-pending-requests h3))))
    (when bytes
      (remhash stream-id (h3-connection-blocked-sections h3))
      (remhash stream-id (h3-connection-pending-requests h3))
      (let ((req (h3-server-handle-stream h3 stream-id bytes nil)))
        (when req
          (destructuring-bind (method path status headers body &optional pseudos) req
            (declare (ignore path status headers body))
            (when (h3-extended-connect-p method pseudos)
              (setf (gethash stream-id (h3-connection-responded h3)) t)
              (h3-server-answer h3 conn stream-id req)
              (h3-server-feed-ws-data h3 (quic-get-stream conn stream-id) stream-id)
              (return-from h3-server-retry-request nil)))))
      (h3-server-serve-bytes h3 conn stream-id bytes))))

(defun h3-uni-state (h3 stream-id)
  "Per-stream uni state: (type consumed third), three slots. Type is NIL until
parsed; the third holds the push ID on a push stream and whether SETTINGS has
been seen on a control stream."
  (or (gethash stream-id (h3-connection-uni-state h3))
      ;; Three slots, not two: SETTINGS-seen on a control stream and the push
      ;; ID on a push stream are both written back here, and setf on a third
      ;; element of a two-element list is a type error, not an extension.
      (setf (gethash stream-id (h3-connection-uni-state h3)) (list nil 0 nil))))

(defun h3-uni-read-type (buf state avail)
  "Parse the uni stream-type varint when unknown. Returns T when known."
  ;; AVAIL is not consulted: DECODE-VARINT signals when the bytes run out,
  ;; and the HANDLER-CASE below turns that into NIL. The declaration belongs
  ;; at the function's own scope, not inside the MVB.
  (declare (ignore avail))
  (if (first state)
      t
      (handler-case
          (multiple-value-bind (stype n) (decode-varint buf (second state))
            (setf (first state) stype)
            (incf (second state) n)
            t)
        (error (c)
          (declare (ignore c))
          nil))))

(defun h3-uni-push-data (h3 stream-id buf state avail)
  "Consume a push stream: the push ID first, then the pushed response
(RFC 9114 section 8.2.1). Returns the new consumed position."
  (let ((pos (second state)))
    ;; The stream carries the push ID it belongs to, and it has to be one we
    ;; were promised: a push nobody asked for is an ID error.
    (when (null (third state))
      (when (>= pos avail) (return-from h3-uni-push-data pos))
      (multiple-value-bind (push-id n) (decode-varint buf pos)
        (unless (h3-push-allowed-p h3 push-id)
          (error 'h3-id-error :reason "push stream names a push ID above the limit"))
        (unless (gethash push-id (h3-connection-pushes h3))
          (error 'h3-id-error :reason "push stream was never promised"))
        (setf (third state) push-id)
        (incf pos n)
        (setf (second state) pos)))
    (setf pos (h3-decode-response-frames h3 stream-id (h3-push-state h3 stream-id)
                                          buf pos avail :push t))
    (setf (second state) pos)
    pos))

(defun h3-uni-control-data (h3 buf state avail)
  "Consume SETTINGS/GOAWAY frames on a control stream. Returns new consumed pos."
  (let ((pos (second state)))
    (loop while (< pos avail)
          do (multiple-value-bind (ftype payload consumed)
                 (h3-decode-frame buf pos avail)
               (unless ftype (return))
               ;; NB: case keys are literals, so use the numeric values.
               (cond ((= ftype +h3-frame-settings+)
                     (when (third state)
                       (error 'h3-frame-unexpected
                              :reason "a second SETTINGS on one control stream"))
                     (setf (third state) t)
                     (h3-record-settings h3 payload))
                     ;; Anything before SETTINGS means this is not a control
                     ;; stream, whatever the peer opened it as (RFC 9114 6.2.1).
                     ((and (null (third state)) (/= ftype +h3-frame-settings+))
                     (error 'h3-frame-unexpected
                            :reason "a control stream did not start with SETTINGS"))
                     ((= ftype +h3-frame-goaway+) (h3-process-goaway h3 payload))
                     ((= ftype +h3-frame-priority-update+)
                      (h3-apply-priority-update-on-control h3 payload))
                     ;; MAX_PUSH_ID is the client's to send and PUSH_PROMISE
                     ;; the server's; either one arriving here is a frame we
                     ;; did not expect to see (RFC 9114 sections 7.2.5, 7.2.6).
                     ;; A client raises the limit it set in SETTINGS by
                     ;; sending this on the control stream, so seeing it here
                     ;; is normal on a server and not ours to accept as one.
                     ((= ftype +h3-frame-max-push-id+)
                      (if (eq (h3-connection-role h3) :server)
                          (h3-note-max-push-id h3 (h3-varint-value payload))
                          (error 'h3-frame-unexpected
                                 :reason "MAX_PUSH_ID from a server")))
                     ((= ftype +h3-frame-push-promise+)
                      (error 'h3-frame-unexpected
                             :reason "PUSH_PROMISE on the control stream"))
                     ((= ftype +h3-frame-cancel-push+)
                      (h3-apply-cancel-push h3 payload)))
               (setf pos (+ pos consumed))))
    pos))

(defun h3-setting-integer (h3 id)
  "The value of setting ID as a number, or NIL when it is absent or not one.
The scan stores integers straight from the wire; the string and octet cases
below are for values callers placed in the table by hand (a push limit held
as a decimal string, a captured payload), which still read as numbers."
  (let ((value (gethash id (h3-connection-settings h3))))
    (cond
      ((integerp value) value)
      ((not (and (vectorp value) (plusp (length value)))) nil)
      ;; A parameter with no length of its own is stored as the varint that
      ;; encodes it, so a number arrives that way; a caller that stored a
      ;; decimal string is read as one.
      ((stringp value) (ignore-errors (parse-integer value :junk-allowed t)))
      (t (ignore-errors
           (decode-varint (coerce value '(simple-array (unsigned-byte 8) (*))) 0))))))

(defun h3-apply-peer-settings (h3)
  "Honour the QPACK limits in the peer's SETTINGS.

SETTINGS_QPACK_MAX_TABLE_CAPACITY is the only one with teeth for us as an
encoder: we build our encoder with the ceiling we would like and only learn
the real limit here, so without this the first entries we insert are ones the
peer never agreed to hold (RFC 9204 section 3.2.3).

SETTINGS_QPACK_BLOCKED_STREAMS needs nothing: our encoder only ever references
entries the peer's encoder stream has already acknowledged, so it never blocks
a stream and cannot exceed any limit."
  (let ((n (h3-setting-integer h3 +h3-setting-qpack-max-table-capacity+)))
    (when (and n (>= n 0))
      (qpack-apply-peer-capacity (h3-connection-qpack-encoder h3) n)
      (quic-log :debug "Peer QPACK max table capacity ~A; encoder capped" n))))

(defun h3-settings-put (h3 id value)
  (setf (gethash id (h3-connection-settings h3)) value))

(defun h3-settings-scan (h3 payload)
  "Walk PAYLOAD storing each entry as an integer, or signal a settings error.
Entries are identifier/value pairs, both QUIC varints (RFC 9114 7.2.4) - there
is no length field, and the one this used to read turned every entry after the
first into the next entry's identifier for strict peers reading ours. A
truncated identifier or value (decode-varint signals), and a duplicate
identifier, are malformed."
  (let ((pos 0))
    (loop while (< pos (length payload)) do
      (multiple-value-bind (id n1) (decode-varint payload pos)
        (multiple-value-bind (value n2) (decode-varint payload (+ pos n1))
          (when (nth-value 1 (gethash id (h3-connection-settings h3)))
            (error 'h3-settings-error
                   :reason (format nil "duplicate setting id=~A" id)))
          (h3-settings-put h3 id value)
          (setf pos (+ pos n1 n2)))))))

(defun h3-record-settings (h3 payload)
  "Store the SETTINGS parameters in PAYLOAD, keyed by identifier, and apply the
QPACK limits among them (RFC 9114 section 7.2.4). A truncated identifier or
value surfaces as a settings error like any other malformed entry, so callers
meet one condition for the whole frame."
  (handler-case (h3-settings-scan h3 payload)
    (quic-frame-error (c)
      (error 'h3-settings-error
             :reason (format nil "truncated SETTINGS frame: ~A"
                             (slot-value c 'reason)))))
  (h3-apply-peer-settings h3)
  payload)

(defun h3-uni-encoder-data (h3 buf state avail)
  "Feed encoder-stream bytes into our QPACK dynamic table. New entries may
unblock field sections we were holding (RFC 9204 2.1.2)."
  (let ((end (qpack-decoder-process-encoder-stream
              (h3-connection-qpack-decoder h3) (subseq buf 0 avail)
              (second state))))
    (when (> end (second state))
      (h3-retry-all-blocked h3))
    end))

(defun h3-retry-blocked-section (h3 stream-id)
  "Try the field section held for STREAM-ID now that the encoder stream has
advanced. The client rebuilds its response state; the server re-runs the
request it could not read yet."
  (let ((conn (h3-connection-quic-conn h3)))
    (if (eq (h3-connection-role h3) :client)
        (let ((state (gethash stream-id (h3-connection-client-responses h3))))
          (when state
            (h3-client-retry-blocked h3 stream-id state)))
        (h3-server-retry-request h3 conn stream-id))))

(defun h3-uni-decoder-data (h3 buf state avail)
  "Feed decoder-stream bytes to our encoder: Section Acknowledgment unlocks
the entries we may reference, Stream Cancellation gives up on a section the
peer abandoned (RFC 9204 4.4)."
  (qpack-decoder-process-decoder-stream (h3-connection-qpack-decoder h3)
                                        (subseq buf 0 avail) (second state)))

(defun h3-next-uni-id (h3)
  "Allocate the next local unidirectional stream ID (RFC 9000 section 2.1)."
  (prog1 (h3-connection-next-uni h3)
    (incf (h3-connection-next-uni h3) 4)))

(defun h3-open-decoder-stream (h3 conn)
  "Open the QPACK decoder stream: stream type 0x03 (RFC 9204 section 4.2)."
  (let ((id (h3-next-uni-id h3)))
    (setf (h3-connection-decoder-stream-id h3) id)
    (quic-send-stream-data conn id (vector #x03))
    id))

(defun h3-send-qpack-ack (h3)
  "Send any queued Section Acknowledgment on our decoder stream. Without it
the peer never learns that its entries are usable and its encoder can only
send literals (RFC 9204 section 4.4.1)."
  (let ((ack (qpack-take-pending-ack (h3-connection-qpack-decoder h3))))
    (when (plusp (length ack))
      ;; let*: opening the stream needs the connection that the id is taken
      ;; against, so the two cannot be bound in parallel.
      (let* ((conn (h3-connection-quic-conn h3))
             (id (or (h3-connection-decoder-stream-id h3)
                     (h3-open-decoder-stream h3 conn))))
        (quic-send-stream-data conn id ack)))))

(defun h3-retry-all-blocked (h3)
  "Every held field section may now be decodable: try them all."
  (let ((table (h3-connection-blocked-sections h3))
        (ids nil))
    (maphash (lambda (k v) (declare (ignore v)) (push k ids)) table)
    (dolist (id ids) (h3-retry-blocked-section h3 id))
    (hash-table-count table)))

(defun h3-uni-dispatch (h3 stream-id buf state avail)
  "Consume available bytes per uni stream type. Returns new consumed pos."
  (let ((pos (second state)))
    (case (first state)
      (0 (setf pos (h3-uni-control-data h3 buf state avail)))
      (1 (setf pos (h3-uni-push-data h3 stream-id buf state avail)))
      (2 (setf pos (h3-uni-encoder-data h3 buf state avail)))
      (3 (setf pos (h3-uni-decoder-data h3 buf state avail)))
      (t (setf pos avail)))
    pos))

(defun h3-decode-response-frames (h3 stream-id state buf pos avail &key (push nil))
  "Consume HEADERS and DATA frames from BUF between POS and AVAIL into STATE.
PUSH says whether this is a push stream: a PUSH_PROMISE belongs on a request
stream and never on a push stream, and a PRIORITY_UPDATE on neither
(RFC 9114 section 8.2.1, RFC 9214 section 4.1). Returns the new position."
  (loop while (< pos avail) do
    (multiple-value-bind (ftype payload consumed)
        (h3-decode-frame buf pos avail)
      (unless ftype (return))
      (cond ((= ftype +h3-frame-headers+)
             (unless (h3-client-absorb-headers h3 state payload)
               (h3-hold-blocked-section h3 stream-id payload)))
            ((= ftype +h3-frame-data+)
             ;; A stream upgraded with extended CONNECT carries the tunnelled
             ;; protocol in DATA frames, not an HTTP body (RFC 9220 section 3).
             ;; The tunnel's data callback, when one is installed, takes the
             ;; payload; otherwise the ordinary response body rules apply.
             (let ((data-callback (gethash stream-id
                                           (h3-connection-ws-data-callbacks h3))))
               (cond
                 (data-callback
                  (funcall data-callback payload))
                 ((h3-response-body-is-capsules h3 state)
                  (h3-absorb-capsules h3 stream-id payload nil))
                 (t
                  (h3-client-absorb-data state payload)))))
            ((= ftype +h3-frame-priority-update+)
             (error 'h3-frame-unexpected
                    :reason "PRIORITY_UPDATE on a response stream"))
            ((= ftype +h3-frame-push-promise+)
             (if push
                 (error 'h3-frame-unexpected :reason "PUSH_PROMISE on a push stream")
                 (h3-client-apply-push-promise h3 stream-id payload))))
      (setf pos (+ pos consumed))))
  pos)

(defun h3-push-state (h3 stream-id)
  "The response state being built for push stream STREAM-ID."
  (or (gethash stream-id (h3-connection-push-states h3))
      (setf (gethash stream-id (h3-connection-push-states h3))
            (list :status nil :headers nil :pos 0 :capsule nil :capsule-p nil
                  :body (make-array 0 :element-type '(unsigned-byte 8)
                                    :adjustable t :fill-pointer 0)))))

(defun h3-push-complete (h3 stream-id)
  "A pushed response has finished arriving: hand it to the push callback."
  (let* ((push-id (gethash stream-id (h3-connection-uni-pushes h3)))
         (state (gethash stream-id (h3-connection-push-states h3)))
         (cb (h3-connection-push-callback h3)))
    (when (and push-id state cb)
      (let ((promise (gethash push-id (h3-connection-pushes h3))))
        (funcall cb push-id (getf promise :request) (getf state :status)
                 (copy-seq (getf state :headers))
                 (copy-seq (getf state :body)))))
    (when push-id
      (setf (gethash push-id (h3-connection-pushes h3))
            (list :state :complete :stream stream-id)))))

(defun h3-client-response-progress (h3 stream stream-id)
  "Client: decode frames arriving on a request stream (the server's
response). Each call consumes only the newly arrived bytes; the response
callback fires once, on FIN."
  (let* ((buf (quic-stream-recv-buffer stream))
         ;; The contiguous prefix, not the fill pointer: the fill pointer
         ;; jumps to the highest byte received and hides a hole left by a
         ;; lost packet.  Parsing across that hole read zeroes as frames,
         ;; which both corrupted the body and desynchronised the parse.
         (avail (quic-stream-contiguous stream))
         (state (or (gethash stream-id (h3-connection-client-responses h3))
                    (setf (gethash stream-id (h3-connection-client-responses h3))
                        (list :status nil :headers nil :pos 0
                              :capsule nil :capsule-p nil
                                :body (make-array 0 :element-type '(unsigned-byte 8)
                                                  :adjustable t :fill-pointer 0)))))
         (pos (getf state :pos)))
    ;; A field section that arrived before the peer's encoder stream filled
    ;; its table is held, not dropped (RFC 9204 2.1.2).
    (when (gethash stream-id (h3-connection-blocked-sections h3))
      (h3-client-retry-blocked h3 stream-id state))
    ;; Our request was cancelled, so the response will never be wanted.
    (when (h3-stream-cancelled-p h3 (h3-connection-quic-conn h3) stream-id)
      (return-from h3-client-response-progress nil))
    (setf (getf state :pos)
          (h3-decode-response-frames h3 stream-id state buf pos avail))
    ;; An Extended CONNECT response (RFC 9220) is a 101/2xx whose stream stays
    ;; open for the tunnelled protocol. When the client installed a handoff for
    ;; this stream, the handoff decides: T takes the stream as a tunnel (the
    ;; callbacks are installed and the ordinary response callback is not fired),
    ;; NIL leaves it as an ordinary response. Once the tunnel callbacks are
    ;; installed the stream is a tunnel for the rest of its life: DATA frames
    ;; go to the tunnel, and the stream's end is the tunnel's close.
    (cond
      ((gethash stream-id (h3-connection-ws-data-callbacks h3))
       (when (quic-stream-fin-offset stream)
         (let ((close-callback (gethash stream-id
                                        (h3-connection-ws-close-callbacks h3))))
           (h3-remove-stream-ws-callbacks h3 stream-id)
           (when close-callback (funcall close-callback)))))
      ((and (h3-connection-client-tunnel-handoff h3)
            (getf state :status))
       (let ((accepted (funcall (h3-connection-client-tunnel-handoff h3)
                                stream-id (getf state :status)
                                (getf state :headers) state)))
         (h3-client-clear-tunnel-handoff h3)
         (when accepted
           (h3-client-install-deferred-upgrades h3)
           (return-from h3-client-response-progress nil)))
       (when (quic-stream-fin-offset stream)
         (let ((truncated (h3-finish-capsule-body h3 stream-id)))
           (cond (truncated
                  (quic-log :warn "H3: capsule body on stream ~A: ~A"
                            stream-id (slot-value truncated 'reason)))
                 (t (h3-client-fire-response h3 stream-id state))))))
      (t
       (when (quic-stream-fin-offset stream)
         (let ((truncated (h3-finish-capsule-body h3 stream-id)))
           (cond (truncated
                  (quic-log :warn "H3: capsule body on stream ~A: ~A"
                            stream-id (slot-value truncated 'reason)))
                 (t (h3-client-fire-response h3 stream-id state)))))))))

(defun h3-client-absorb-headers (h3 state payload)
  "Decode a HEADERS frame's QPACK block into STATE (:status :headers).
Returns T when the section was understood, NIL when it is blocked waiting
for the peer's encoder stream."
  (let ((decoded (qpack-decode (h3-connection-qpack-decoder h3) payload)))
    (when (eq decoded :blocked) (return-from h3-client-absorb-headers nil))
    (h3-send-qpack-ack h3)
    (dolist (h decoded)
      (cond ((string= (car h) ":status")
             (setf (getf state :status) (parse-integer (cdr h) :junk-allowed t)))
            (t (push h (getf state :headers)))))
    (setf (getf state :headers) (nreverse (getf state :headers)))
    t))

(defun h3-absorb-decoded-headers (state decoded)
  "Fold decoded field lines into a client response STATE."
  (dolist (h decoded)
    (cond ((string= (car h) ":status")
           (setf (getf state :status) (parse-integer (cdr h) :junk-allowed t)))
          (t (push h (getf state :headers)))))
  (setf (getf state :headers) (nreverse (getf state :headers))))

(defun h3-client-retry-blocked (h3 stream-id state)
  "Re-decode any field section held for STREAM-ID, now that the encoder
stream has delivered the entries it was waiting for."
  (let ((pending (gethash stream-id (h3-connection-blocked-sections h3)))
        (decoder (h3-connection-qpack-decoder h3))
        (decoded-all nil))
    (when pending
      (dolist (payload pending)
        (let ((decoded (qpack-decode decoder payload)))
          (unless (eq decoded :blocked)
            (h3-absorb-decoded-headers state decoded)
            (setf decoded-all t))))
      (when decoded-all
        (remhash stream-id (h3-connection-blocked-sections h3))))
    decoded-all))

(defun h3-hold-blocked-section (h3 stream-id payload)
  "Remember a field section that arrived before the entries it references.
We advertise a nonzero SETTINGS_QPACK_BLOCKED_STREAMS precisely so a peer
may do this (RFC 9204 2.1.2). Returns NIL so the caller waits."
  ;; LET*, not LET: PENDING is initialised from TABLE, and a plain LET evaluates
  ;; every init form in the enclosing scope, where TABLE does not exist. This is
  ;; the path a peer takes when a field section references a dynamic-table entry
  ;; its encoder stream has not delivered yet (RFC 9204 2.1.2), so it is the
  ;; ordinary case for a peer with a table, not a corner - and it signalled an
  ;; undefined variable, which on the event loop takes the connection down.
  (let* ((table (h3-connection-blocked-sections h3))
         (pending (gethash stream-id table)))
    (when (null pending) (setf (gethash stream-id table) nil))
    (push (copy-seq payload) (gethash stream-id table))
    (quic-log :debug "H3 holding blocked field section on stream ~A (~A held)"
              stream-id (length (gethash stream-id table)))
    nil))

(defun h3-response-body-is-capsules (h3 state)
  "True when the response being built on this stream announced capsules.
Decided from the field section and remembered, because the DATA frames that
follow it carry capsules and the field section is not in hand for each one."
  ;; H3 is not read: the answer's own field section, in STATE, is what the
  ;; Capsule-Protocol field lives in.
  (declare (ignore h3))
  (let ((flag (getf state :capsule)))
    (if (eq flag :known)
        (not (null (getf state :capsule-p)))
        (setf (getf state :capsule) :known
              (getf state :capsule-p)
              (h3-capsule-protocol-p (getf state :headers))))))

(defun h3-client-absorb-data (state payload)
  "Append a DATA frame payload to STATE's body.

Grow the buffer geometrically, not by exactly the payload on every frame: a
300 MiB body arrives in hundreds of thousands of DATA frames, and
adjust-array to the exact new length reallocated and copied the whole body
once per frame - quadratic work that made a large response take minutes (or
never finish) in this client while the server had long since sent it."
  (let* ((body (getf state :body))
         (old (fill-pointer body))
         (n (length payload))
         (needed (+ old n)))
    (when (> needed (array-total-size body))
      (adjust-array body (max needed (* 2 (array-total-size body)))))
    (setf (fill-pointer body) needed)
    (replace body payload :start1 old)))

(defun h3-client-fire-response (h3 stream-id state)
  "Invoke the client response callback once for STREAM-ID."
  (let ((cb (h3-connection-response-callback h3)))
    (when cb
      (funcall cb stream-id (getf state :status) (getf state :headers)
               (copy-seq (getf state :body))))))

(defun h3-server-uni-progress (h3 stream stream-id)
  "Forward newly arrived bytes on a client uni stream to the H3 engine."
  (let* ((buf (quic-stream-recv-buffer stream))
         (avail (quic-stream-contiguous stream))
         (state (h3-uni-state h3 stream-id)))
    (when (h3-uni-read-type buf state avail)
      (setf (second state) (h3-uni-dispatch h3 stream-id buf state avail)))))
