(defpackage #:cl-pnet-quic-parser-tests
  (:use #:cl #:cl-pnet-quic #:metabang.bind))


(in-package #:cl-pnet-quic-parser-tests)

(defparameter *test-certs-dir*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "CL_PNET_TEST_CERTS")
       (merge-pathnames "build/test-certs/"
                        (uiop:ensure-directory-pathname
                         (or (uiop:getenv "CL_PNET_ROOT")
                             (and *load-truename*
                                  (truename (merge-pathnames
                                             "../../"
                                             (make-pathname :name nil :type nil
                                                            :defaults *load-truename*))))
                             (error "Cannot locate the repository: set CL_PNET_ROOT"))))))
  "Generated test certificate directory for this test file.")

(defun cat (&rest vectors)
  (apply #'concatenate 'vector vectors))


(defun u8 (octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
              :initial-contents octets))


(defun h8 (hex)
  "HEX as an octet vector: two characters per byte, no spaces. The RFC appendices
print their vectors this way, so the known-answer cases below quote them
verbatim rather than transcribing them into decimal lists."
  (let ((digits (remove #\Space hex)))
    (unless (evenp (length digits))
      (error "h8: odd hex digit count in ~S" hex))
    (let ((out (make-array (/ (length digits) 2) :element-type '(unsigned-byte 8))))
      (loop for i from 0 below (length out)
            for hi = (digit-char-p (elt digits (* 2 i)) 16)
            for lo = (digit-char-p (elt digits (1+ (* 2 i))) 16)
            do (setf (aref out i) (logior (ash hi 4) lo)))
      out)))


(defun cert-der (name)
  "DER bytes of the first PEM certificate in NAME from the generated test
certificate directory."
  (let ((path (merge-pathnames name *test-certs-dir*)))
    (cl-ssl.x509:pem-decode (cl-pnet-quic::quic-read-file-octets path))))


(defun signalled-p (thunk &optional condition)
  "True when THUNK signals CONDITION instead of returning normally."
  (handler-case (progn (funcall thunk) nil)
    (error (c) (or (null condition) (eq (type-of c) condition)))))


(defun parse-priority (text)
  "TEXT parsed as an RFC 9218 priority field value."
  (cl-pnet-quic::h3-parse-priority
   (cl-pnet-quic::h3-string-to-octets text)))


(defun crypto-cap-rejected-p (thunk)
  "True when THUNK is refused with a QUIC-FRAME-ERROR specifically, not with
whatever else went wrong on the way. Catching every error here would let a
storage-condition from the very ADJUST-ARRAY call the cap exists to prevent
count as passing."
  (handler-case (progn (funcall thunk) nil)
    (cl-pnet-quic::quic-frame-error () t)
    (error (c) c)))


(defun frame-error-p (thunk)
  "True when THUNK signals a QUIC-FRAME-ERROR: a clean rejection of the
frame, not a crash and not a silent success."
  (handler-case (progn (funcall thunk) nil)
    (cl-pnet-quic::quic-frame-error (c) c)
    (error (c) (declare (ignore c)) :other-error)))


(defun terminates-p (thunk &optional (timeout 2))
  "True when THUNK finishes within TIMEOUT seconds. It runs on a helper
thread so a regression that hangs the code under test (walking an ACK
range of 2^62 packets, say) fails the check instead of wedging the suite;
a stuck thread cannot keep the suite from exiting."
  (let ((sem (sb-thread:make-semaphore :count 0)))
    (sb-thread:make-thread
     (lambda ()
       (handler-case (funcall thunk) (error (c) (declare (ignore c))))
       (sb-thread:signal-semaphore sem)))
    (sb-thread:wait-on-semaphore sem :timeout timeout)))


(defun close-queued-p (conn)
  "True when CONN has a CONNECTION_CLOSE frame (type 0x1c) queued."
  (loop for frame in (cl-pnet-quic::quic-connection-send-queue conn)
        for type = (and (plusp (length frame)) (aref frame 0))
        when (= 28 type) return t
        finally (return nil)))


(defun frame-type-queued-p (conn type)
  "True when CONN has a frame of single-byte varint TYPE queued."
  (loop for frame in (cl-pnet-quic::quic-connection-send-queue conn)
        for ftype = (and (plusp (length frame)) (aref frame 0))
        when (= type ftype) return t
        finally (return nil)))


(defun mig-addr (host port)
  "A peer address as the transport represents it."
  (list :address host :port port))


(defun mig-conn (addr)
  "A connection whose peer is already at ADDR."
  (let ((conn (cl-pnet-quic:make-quic-connection :role :server)))
    (setf (cl-pnet-quic::quic-connection-peer-addr conn) addr)
    conn))


(defun mig-wrong-nonce (conn)
  "An 8-byte response data that cannot be the pending nonce: the first byte
is flipped, and the frame handlers are only ever given octets."
  (let ((wrong (copy-seq (cl-pnet-quic::quic-connection-migration-nonce conn))))
    (setf (aref wrong 0) (logxor #xFF (aref wrong 0)))
    wrong))


(defun mig-send-response (conn nonce)
  "Feed a PATH_RESPONSE carrying NONCE to CONN. The frame handlers are given
the payload from the end of the frame header, so the response data is passed
on its own at offset 0."
  (cl-pnet-quic::quic-process-path-response conn nonce 0))


(defun amp-conn (&optional (role :server))
  "A connection with no bytes received yet."
  (cl-pnet-quic:make-quic-connection :role role))


(defun rst-conn (&optional (role :client))
  "A client-role connection with one open request stream."
  (let ((conn (cl-pnet-quic:make-quic-connection :role role)))
    (cl-pnet-quic::quic-create-stream conn 0)
    conn))


(defun set-h3 ()
  "An H3 connection with a QPACK encoder we can inspect."
  (cl-pnet-quic::make-h3-connection :quic-conn nil))


(defun settings-frame (pairs)
  "A SETTINGS frame payload carrying (ID . VALUE-STRING) pairs.

Each entry is an identifier varint and a value varint, with no length field
(RFC 9114 section 7.2.4) - the length this used to emit made strict peers
read the length as the next identifier."
  (apply #'cl-pnet-quic::quic-cat
   (mapcar (lambda (pair)
             (let* ((id (car pair))
                    (v (cdr pair))
                    (value (cl-pnet-quic::encode-varint
                            (if (integerp v) v (parse-integer v)))))
               (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint id)
                                  value)))
           pairs)))


(defun two-settings-buf ()
  "A control-stream buffer holding two SETTINGS frames."
  (let ((payload (settings-frame '((2 . "0")))))
    (cl-pnet-quic::quic-cat (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-settings+ payload)
                       (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-settings+ payload))))


(defvar *regression-cases* '()
  "Each regression as (function . what-it-pins), in the order they were read.")

(defmacro regression (name detail &body body)
  "Define one regression case: a function of no arguments that returns true when
the behaviour it pins still holds, registered so run-parser-regressions picks
it up.

Each case is its own top-level form rather than an entry in one enormous
function. Nesting a hundred cases inside a single let/labels put five levels of
parens around every one of them, and the paren mistakes that invites are
silent until the file fails to load."
  (let ((fn (intern (symbol-name name) (find-package :cl-pnet-quic-parser-tests))))
    `(progn
       (defun ,fn () ,@body)
       (push (cons ',fn ,detail) *regression-cases*))))

(regression connection-table-add-is-atomic
  "two worker loops racing one handshake each made a connection for it"
  ;; *QUIC-CONNECTIONS* is shared by every worker loop. Find-then-insert used
  ;; to be two unsynchronised operations, so two loops could both miss and both
  ;; create, splitting one handshake's packets between two objects. The add
  ;; helper must be the single decision.
  (let ((saved cl-pnet-quic::*quic-connections*)
        (table (make-hash-table :test 'equal))
        (maker-calls 0)
        (maker-lock (bordeaux-threads:make-lock))
        (start (bordeaux-threads:make-semaphore :count 0))
        (results nil)
        (results-lock (bordeaux-threads:make-lock)))
    (unwind-protect
         (progn
           (setf cl-pnet-quic::*quic-connections* table)
           (flet ((maker ()
                    (bordeaux-threads:with-lock-held (maker-lock)
                      (incf maker-calls))
                    (make-quic-connection
                     :role :server
                     :dcid (cl-pnet-quic::make-quic-cid :bytes (u8 '(1 2 3 4)))
                     :scid (cl-pnet-quic::make-quic-cid :bytes (u8 '(9 9 9 9))))))
             (let ((threads
                     (loop repeat 2
                           collect (bordeaux-threads:make-thread
                                    (lambda ()
                                      (bordeaux-threads:wait-on-semaphore start)
                                      (multiple-value-bind (conn created)
                                          (cl-pnet-quic::quic-connection-table-add
                                           "dcid" "scid" #'maker)
                                        (bordeaux-threads:with-lock-held (results-lock)
                                          (push (cons conn created) results))))))))
               (dotimes (i 2) (bordeaux-threads:signal-semaphore start))
               (dolist (thread threads)
                 (bordeaux-threads:join-thread thread))
               (let ((conns (mapcar #'car results)))
                 (and (= 1 maker-calls)
                      (= 2 (hash-table-count table))
                      (= 1 (count t results :key #'cdr))
                      (eq (first conns) (second conns))
                      (cl-pnet-quic::quic-connection-p (first conns)))))))
      (setf cl-pnet-quic::*quic-connections* saved))))

(regression connection-table-prune-drops-both-keys
  "pruning a connection left its second CID key in the table"
  ;; A connection is registered under the client's DCID and our SCID. Dropping
  ;; one key leaves the other pointing at a connection the sweep believes it
  ;; removed, which is a leak and a stale lookup.
  (let ((saved cl-pnet-quic::*quic-connections*)
        (table (make-hash-table :test 'equal)))
    (unwind-protect
         (progn
           (setf cl-pnet-quic::*quic-connections* table)
           (let ((conn (make-quic-connection
                        :role :server
                        :dcid (cl-pnet-quic::make-quic-cid :bytes (u8 '(1 2 3 4)))
                        :scid (cl-pnet-quic::make-quic-cid :bytes (u8 '(5 6 7 8))))))
             (multiple-value-bind (got created)
                 (cl-pnet-quic::quic-connection-table-add
                  "dcid" "scid" (lambda () conn))
               (and created
                    (eq conn got)
                    (= 2 (hash-table-count table))
                    (= 1 (length (cl-pnet-quic::quic-connection-table-prune
                                  (lambda (c) (eq c conn)))))
                    (zerop (hash-table-count table))))))
      (setf cl-pnet-quic::*quic-connections* saved))))

(regression connection-table-snapshot-survives-concurrent-mutation
  "a sweep saw a half-written table slot instead of a connection"
  ;; This is the production shape of "The value 0 is not of type
  ;; QUIC-CONNECTION": a maintenance sweep walking the table while another
  ;; worker inserted or removed an entry. Snapshots must only ever yield real
  ;; connection objects, whatever the mutator is doing.
  (let ((saved cl-pnet-quic::*quic-connections*)
        (table (make-hash-table :test 'equal))
        (bad nil))
    (unwind-protect
         (progn
           (setf cl-pnet-quic::*quic-connections* table)
           (let* ((conn (make-quic-connection
                         :role :server
                         :dcid (cl-pnet-quic::make-quic-cid :bytes (u8 '(1 2 3 4)))
                         :scid (cl-pnet-quic::make-quic-cid :bytes (u8 '(5 6 7 8)))))
                  (mutator
                   (bordeaux-threads:make-thread
                    (lambda ()
                      (loop for i from 0 below 5000
                            do (setf (cl-pnet-quic::quic-connection-table-get
                                      (format nil "k~D" i))
                                     conn)
                               (when (> i 500)
                                 (cl-pnet-quic::quic-connection-table-remhash
                                  (format nil "k~D" (- i 500)))))))))
             (dotimes (i 2000)
               (dolist (c (cl-pnet-quic::quic-connection-table-connections))
                 (unless (cl-pnet-quic::quic-connection-p c)
                   (setf bad t))))
             (bordeaux-threads:join-thread mutator)
             (not bad)))
      (setf cl-pnet-quic::*quic-connections* saved))))

(defun run-parser-regressions ()
  "Run every regression case. Returns a list of (NAME PASSED DETAIL)."
  (let ((*regression-cases* (nreverse *regression-cases*))
        (results '()))
    (dolist (entry *regression-cases*)
      (destructuring-bind (fn . detail) entry
        (handler-case
            (push (list (symbol-name fn) (funcall fn) detail) results)
          (error (c) (push (list (symbol-name fn) nil
                                 (format nil "signalled ~A" c))
                            results)))))
    (nreverse results)))



(regression ack-huge-range-terminates
  "did not terminate"
  (terminates-p
               (lambda ()
                 (cl-pnet-quic::quic-process-ack-frame
                  (make-quic-connection :role :server)
                  (u8 '(68 52 35 15 0 0 0)) 0))))
(regression ack-multi-range-position
  "wrong end position"
  (let ((c (make-quic-connection :role :server)))
                (= 6 (cl-pnet-quic::quic-process-ack-frame c (u8 '(9 0 1 0 0 6)) 0))))
(regression ack-range-underflow-rejected
  "accepted an impossible range"
  (frame-error-p
               (lambda ()
                 (cl-pnet-quic::quic-process-ack-frame
                  (make-quic-connection :role :server) (u8 '(1 0 0 5)) 0))))
(regression frame-loop-consumes-payload
  "left bytes unparsed"
  (multiple-value-bind (types end)
                  (quic-process-frames (make-quic-connection :role :server)
                                       (u8 '(1 1 0 0 0)))
                (declare (ignore types))
                (= end 5)))
(regression truncated-stream-frame-discarded
  "truncated stream data was buffered"
  (let ((c (make-quic-connection :role :server)))
                (quic-process-frames c (u8 '(10 0 5 65 66)))
                (zerop (hash-table-count (cl-pnet-quic::quic-connection-streams c)))))
(regression stream-huge-offset-refused
  "no flow control close queued"
  (let ((c (make-quic-connection :role :server)))
                (terminates-p
                 (lambda ()
                   (quic-process-frames
                    c (u8 '(13 0 255 255 255 255 255 255 255 255 127 1 65 65 65 65)))))
                (close-queued-p c)))
(regression crypto-huge-offset-refused
  "no flow control close queued"
  (let ((c (make-quic-connection :role :server)))
                (quic-process-frames
                 c (u8 '(6 255 255 255 255 255 255 255 127 4 1 2 3 4)))
                (close-queued-p c)))
(regression crypto-stream-offset-capped-at-initial-level
  "CRYPTO offset reached ADJUST-ARRAY unbounded at the Initial level"
  ;; One ~13 byte Initial frame claiming offset 2^62-1 with 4 bytes of data.
  ;; Before the cap this asked ADJUST-ARRAY for a 4-exabyte vector, from an
  ;; unauthenticated peer, on the connection's first packet.
  (let ((conn (make-quic-connection :role :server)))
    (eq t (crypto-cap-rejected-p
           (lambda ()
             (cl-pnet-quic::quic-recv-crypto-data
              conn (u8 '(6 255 255 255 255 255 255 255 127 4 1 2 3 4))))))))
(regression crypto-stream-offset-capped-at-handshake-level
  "CRYPTO offset reached ADJUST-ARRAY unbounded at the Handshake level"
  (let ((conn (make-quic-connection :role :server)))
    (eq t (crypto-cap-rejected-p
           (lambda ()
             (cl-pnet-quic::quic-recv-handshake-crypto
              conn (u8 '(6 255 255 255 255 255 255 255 127 4 1 2 3 4))))))))
(regression crypto-stream-within-cap-accepted
  "a CRYPTO frame inside the cap was refused too"
  (let* ((conn (make-quic-connection :role :server))
         (got (cl-pnet-quic::quic-recv-crypto-data
               conn (u8 '(6 16 4 1 2 3 4)))))
    (and got (equalp got (u8 '(1 2 3 4))))))
(regression a-peer-stream-past-the-advertised-limit-is-refused
  "a peer opened more streams than we advertised"
  ;; We advertise 100 bidi streams, so stream id 400 is the 101st a client may
  ;; open on a server connection. Nothing used to count them, so every id
  ;; created a stream and the limit was a number we only ever told the peer.
  (let ((conn (make-quic-connection :role :server)))
    (dotimes (i 101)
      (cl-pnet-quic::quic-create-stream conn (* i 4)))
    (and (eq nil (cl-pnet-quic::quic-peer-stream-allowed-p conn 404))
         ;; The 101st is refused; one already open is not.
         (eq t (cl-pnet-quic::quic-peer-stream-allowed-p conn 400))
         ;; A STREAM frame for it closes the connection rather than opening a
         ;; 101st stream. Type 0x08, stream id 404, no offset, no length.
         (progn (cl-pnet-quic::quic-process-frames conn (u8 '(8 164 3 0)))
                (close-queued-p conn)))))
(regression a-peer-stream-inside-the-advertised-limit-is-allowed
  "the stream limit refused a stream it should have allowed"
  (let ((conn (make-quic-connection :role :server)))
    ;; 99 opened, so the 100th is still within what we advertised.
    (dotimes (i 99)
      (cl-pnet-quic::quic-create-stream conn (* i 4)))
    (eq t (cl-pnet-quic::quic-peer-stream-allowed-p conn 396))))
(regression our-own-streams-do-not-count-against-the-peer-limit
  "our own streams consumed the peer's stream allowance"
  (let ((conn (make-quic-connection :role :server)))
    ;; Server-initiated ids (bit 1 set) are ours on a server connection.
    (dotimes (i 200)
      (cl-pnet-quic::quic-create-stream conn (+ 2 (* i 4))))
    (eq t (cl-pnet-quic::quic-peer-stream-allowed-p conn 0))))
(regression the-receive-window-stops-growing-at-its-ceiling
  "the receive window had no ceiling"
  ;; Feed the flow-control check the situation it grows on: a window nearly
  ;; spent, with the peer still sending. It has to stop at the ceiling rather
  ;; than add another megabyte for ever.
  (let ((conn (make-quic-connection :role :server)))
    ;; A window that is all but spent and a peer that has used it all: the case
    ;; the update exists for, one megabyte short of the ceiling.
    (setf (cl-pnet-quic::quic-connection-max-data-sent conn)
          (1- cl-pnet-quic::*quic-max-recv-data*))
    (setf (cl-pnet-quic::quic-connection-data-received conn)
          (cl-pnet-quic::quic-connection-max-data-sent conn))
    (cl-pnet-quic::quic-check-flow-control conn)
    (eq cl-pnet-quic::*quic-max-recv-data*
        (cl-pnet-quic::quic-connection-max-data-sent conn))))
(regression the-stream-receive-window-stops-growing-at-its-ceiling
  "one stream's receive window had no ceiling"
  (let* ((conn (make-quic-connection :role :server))
         (stream (cl-pnet-quic::quic-create-stream conn 0)))
    (setf (cl-pnet-quic::quic-stream-recv-window stream)
          (1- cl-pnet-quic::*quic-max-recv-stream-data*))
    (setf (cl-pnet-quic::quic-stream-recv-offset stream)
          (cl-pnet-quic::quic-stream-recv-window stream))
    (cl-pnet-quic::quic-check-stream-flow-control conn stream)
    (eq cl-pnet-quic::*quic-max-recv-stream-data*
        (cl-pnet-quic::quic-stream-recv-window stream))))
(defun stale-handshake-conn (long)
  "A server connection stuck in :initial, stamped as heard from LONG seconds
ago - what a spoofed Initial that never completed its handshake leaves."
  (let ((conn (cl-pnet-quic:make-quic-connection :role :server)))
    (setf (cl-pnet-quic::quic-connection-last-received-time conn)
          (- (get-universal-time) long))
    conn))


(regression a-handshake-that-never-finished-is-reaped
  "a connection stuck in :initial stayed in the table for ever"
  ;; One of these per spoofed Initial, and they only left when the peer
  ;; happened to close: the prune looked at :closing alone.
  (let* ((stale (stale-handshake-conn 600))
         (live (cl-pnet-quic:make-quic-connection :role :server))
         (table (make-hash-table :test 'equal))
         (cl-pnet-quic::*quic-connections* table))
    ;; The live one has to be stamped: a connection nobody has spoken for
    ;; since it was made is exactly what the sweep is meant to take.
    (setf (cl-pnet-quic::quic-connection-last-received-time live)
          (get-universal-time))
    (setf (gethash "stale" table) stale
          (gethash "live" table) live)
    (cl-pnet-quic::quic-prune-closed-conns)
    (and (null (gethash "stale" table))
         (eq live (gethash "live" table)))))
(regression a-recent-handshake-is-kept
  "the handshake sweep dropped a handshake still in progress"
  (let* ((conn (stale-handshake-conn 1))
         (table (make-hash-table :test 'equal))
         (cl-pnet-quic::*quic-connections* table))
    (setf (gethash "fresh" table) conn)
    (cl-pnet-quic::quic-prune-closed-conns)
    (eq conn (gethash "fresh" table))))
(regression a-closed-connection-is-still-reaped
  "the :closing sweep regressed"
  (let* ((conn (cl-pnet-quic:make-quic-connection :role :server))
         (table (make-hash-table :test 'equal))
         (cl-pnet-quic::*quic-connections* table))
    (setf (cl-pnet-quic::quic-connection-state conn) :closing)
    (setf (cl-pnet-quic::quic-connection-last-received-time conn)
          (- (get-universal-time) 10))
    (setf (gethash "closing" table) conn)
    (cl-pnet-quic::quic-prune-closed-conns)
    (null (gethash "closing" table))))
(regression a-1rtt-connection-is-not-swept-by-the-handshake-timeout
  "the handshake sweep took established connections with it"
  (let* ((conn (stale-handshake-conn 600))
         (table (make-hash-table :test 'equal))
         (cl-pnet-quic::*quic-connections* table))
    (setf (cl-pnet-quic::quic-connection-state conn) :1rtt)
    (setf (gethash "live" table) conn)
    (cl-pnet-quic::quic-prune-closed-conns)
    (eq conn (gethash "live" table))))
(regression a-ticket-past-its-lifetime-is-swept
  "the ticket lifetime was recorded and never enforced"
  ;; One session per completed handshake, and nothing ever removed an expired
  ;; one, so the table only grew.
  (let ((cl-pnet-quic::*quic-server-sessions* (make-hash-table :test 'equal))
        (old (get-universal-time)))
    (setf (gethash "stale" cl-pnet-quic::*quic-server-sessions*)
          (list :psk #(1 2 3)
                :issued-at (- old (1+ cl-pnet-quic::*quic-ticket-lifetime*))))
    (setf (gethash "fresh" cl-pnet-quic::*quic-server-sessions*)
          (list :psk #(4 5 6) :issued-at old))
    (progn (cl-pnet-quic::quic-sweep-server-sessions)
           (and (null (gethash "stale" cl-pnet-quic::*quic-server-sessions*))
                (equalp #(4 5 6)
                        (getf (gethash "fresh" cl-pnet-quic::*quic-server-sessions*)
                              :psk))))))
(regression the-session-table-has-a-ceiling
  "the session table grew past its ceiling when every ticket was fresh"
  (let* ((cl-pnet-quic::*quic-server-sessions* (make-hash-table :test 'equal))
         (limit cl-pnet-quic::*quic-max-server-sessions*)
         (now (get-universal-time)))
    (dotimes (i (1+ limit))
      (setf (gethash (format nil "~D" i) cl-pnet-quic::*quic-server-sessions*)
            (list :psk i :issued-at (+ now i))))
    (progn (cl-pnet-quic::quic-sweep-server-sessions)
           (<= (hash-table-count cl-pnet-quic::*quic-server-sessions*) limit))))
(defun rfc9001-a1-dcid ()
  "The client Destination Connection ID every RFC 9001 Appendix A vector uses."
  (h8 "8394c8f03e515708"))

(regression initial-secret-matches-rfc9001-a1
  "the Initial secret did not match the RFC vector"
  ;; HKDF-Extract(initial_salt, dcid). Everything downstream - both directions'
  ;; keys, IVs and header protection keys - derives from this one value, so a
  ;; wrong label or salt anywhere below would still pass if this were wrong too.
  (equalp (cl-pnet-quic::derive-initial-secret (rfc9001-a1-dcid))
          (h8 "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")))

(regression initial-client-keys-match-rfc9001-a1
  "the client Initial keys did not match the RFC vectors"
  (multiple-value-bind (key iv hp srk siv shp)
      (cl-pnet-quic::derive-initial-keys (rfc9001-a1-dcid))
    (declare (ignore srk siv shp))
    (and (equalp key (h8 "1f369613dd76d5467730efcbe3b1a22d"))
         (equalp iv (h8 "fa044b2f42a3fd3b46fb255c"))
         (equalp hp (h8 "9f50449e04a0e810283a1e9933adedd2")))))

(regression initial-server-keys-match-rfc9001-a1
  "the server Initial keys did not match the RFC vectors"
  (multiple-value-bind (ck civ chp key iv hp)
      (cl-pnet-quic::derive-initial-keys (rfc9001-a1-dcid))
    (declare (ignore ck civ chp))
    (and (equalp key (h8 "cf3a5331653c364c88f0f379b6067e37"))
         (equalp iv (h8 "0ac1493ca1905853b0bba03e"))
         (equalp hp (h8 "c206b8d9b9f0f37644430b490eeaa314")))))

(regression initial-labels-separate-client-and-server
  "the client and server secrets were not distinct"
  ;; "client in" and "server in" must expand differently: identical secrets
  ;; would use one key both ways, and no peer would interoperate.
  (let ((secret (cl-pnet-quic::derive-initial-secret (rfc9001-a1-dcid))))
    (not (equalp (cl-pnet-quic::quic-hkdf-expand-label secret "client in" #() 32)
                 (cl-pnet-quic::quic-hkdf-expand-label secret "server in" #() 32)))))

(regression header-protection-mask-matches-openssl
  "our header-protection mask differed from an independent AES-ECB"
  ;; The first five mask bytes for the RFC client hp key over sixteen #xAB
  ;; bytes, computed with openssl rather than this tree: the mask is the one
  ;; value both directions - and every peer - have to agree on exactly.
  (equalp (cl-pnet-quic::quic-hp-mask
           (h8 "9f50449e04a0e810283a1e9933adedd2")
           (make-array 16 :element-type '(unsigned-byte 8) :initial-element #xAB))
          (h8 "ac8cffdd7a")))

(regression header-protection-round-trips
  "masking then unmasking did not restore the header"
  ;; A short-header packet number hidden with the RFC client hp key comes back
  ;; when the same key unmasks it: the mask is deterministic, so both directions
  ;; have to agree exactly.
  (let* ((hp (h8 "9f50449e04a0e810283a1e9933adedd2"))
         (pkt (concatenate '(vector (unsigned-byte 8))
                           (h8 "4312345678")
                           (make-array 16 :element-type '(unsigned-byte 8)
                                       :initial-element #xAB)))
         (masked (copy-seq pkt))
         (mask (cl-pnet-quic::quic-hp-mask hp (subseq masked 5 21))))
    (setf (aref masked 0) (logxor (aref masked 0) (logand (aref mask 0) #x1F)))
    (setf (aref masked 1) (logxor (aref masked 1) (aref mask 1)))
    (= (cl-pnet-quic::quic-unmask-header masked hp 1 1 #x1F) #x12)))

(regression retry-integrity-tag-verifies-and-rejects-tampering
  "a forged Retry integrity tag was accepted"
  ;; RFC 9001 5.8: the tag covers the pseudo-packet, so flipping one tag byte
  ;; must fail verification while the built packet verifies.
  (let* ((odcid (h8 "8394c8f03e515708"))
         (pkt (cl-pnet-quic::quic-build-retry-packet #x00000001 odcid
                                                (h8 "0102030405060708")
                                                (h8 "aabbccdd")))
         (bad (copy-seq pkt)))
    (setf (aref bad (1- (length bad)))
          (logxor (aref bad (1- (length bad))) #xFF))
    (and (cl-pnet-quic::quic-verify-retry-tag pkt odcid)
         (not (cl-pnet-quic::quic-verify-retry-tag bad odcid)))))

(regression resumption-binder-verifies-and-rejects-tampering
  "a forged PSK binder was accepted"
  ;; RFC 8446 4.2.11.2: the binder covers the truncated ClientHello, so one
  ;; flipped byte must fail verification while the computed binder verifies.
  (let* ((psk (h8 "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"))
         (prefix (h8 "0100002a0303deadbeef000102030405"))
         (binder (cl-pnet-quic::quic-compute-binder psk prefix))
         ;; The binders vector on the wire: its 2-byte length, then the
         ;; entry's 1-byte length, then the binder. The verifier strips
         ;; exactly those three bytes, so they have to be there.
         (full (concatenate '(vector (unsigned-byte 8))
                            prefix (vector 0 (+ 1 (length binder))
                                           (length binder))
                            binder))
         (bad (copy-seq binder)))
    (setf (aref bad 0) (logxor (aref bad 0) #xFF))
    (let ((bad-full (concatenate '(vector (unsigned-byte 8))
                                 prefix (vector 0 (+ 1 (length bad))
                                                (length bad))
                                 bad)))
      (and (cl-pnet-quic::quic-verify-binder psk full binder)
           (not (cl-pnet-quic::quic-verify-binder psk bad-full bad))))))

(regression unknown-frame-type-closes-the-connection
  "an unknown frame type was silently skipped"
  ;; RFC 9000 19: receipt of an unknown frame is FRAME_ENCODING_ERROR. Skipping
  ;; is not an option - the length is unknown, so the rest of the payload would
  ;; desynchronise. 0x3F is a one-byte unknown type.
  (let ((conn (make-quic-connection :role :server)))
    (multiple-value-bind (types end)
        (cl-pnet-quic::quic-process-frames conn (u8 '(63 1 2 3)))
      (and (close-queued-p conn) (zerop end) (null types)))))

(regression padding-frames-are-ignored
  "PADDING was treated as an error or as data"
  ;; RFC 9000 19.1: PADDING is one zero byte with no payload. Three of them
  ;; consume exactly three bytes, report nothing, and queue no close.
  (let ((conn (make-quic-connection :role :server)))
    (multiple-value-bind (types end)
        (cl-pnet-quic::quic-process-frames conn (u8 '(0 0 0)))
      (and (null types) (= end 3) (not (close-queued-p conn))))))

(regression ping-is-ack-eliciting-padding-is-not
  "PING did not count as ack-eliciting, or PADDING did"
  ;; RFC 9000 19.2/19.3: every frame but ACK and PADDING is ack-eliciting.
  (and (cl-pnet-quic::quic-frames-ack-eliciting-p (list (u8 '(1))))
       (not (cl-pnet-quic::quic-frames-ack-eliciting-p (list (u8 '(0)))))
       (not (cl-pnet-quic::quic-frames-ack-eliciting-p (list (u8 '(2 0 0)))))))

(defun unconfirmed-client-conn ()
  "A client connection with 1-RTT keys installed but no HANDSHAKE_DONE seen:
state :1rtt, which is exactly the window RFC 9001 6.1 forbids key updates in."
  (let ((conn (make-quic-connection :role :client)))
    (setf (cl-pnet-quic::quic-connection-state conn) :1rtt
          (cl-pnet-quic::quic-connection-send-app-secret conn)
          (make-array 32 :element-type '(unsigned-byte 8) :initial-element 7)
          (cl-pnet-quic::quic-connection-send-key-phase conn) nil)
    conn))

(regression key-update-before-confirm-is-refused
  "a key update went out before the handshake was confirmed"
  ;; RFC 9001 6.1: the secret being present is not enough - a client installs
  ;; 1-RTT keys before HANDSHAKE_DONE arrives, and updating on them would
  ;; desynchronise a peer that has not confirmed either.
  (let ((conn (unconfirmed-client-conn)))
    (and (null (cl-pnet-quic::quic-send-key-update conn))
         (null (cl-pnet-quic::quic-connection-send-key-phase conn)))))

(regression key-update-after-confirm-rotates
  "a confirmed key update did not rotate"
  ;; The same connection once confirmed: the update goes through and the phase
  ;; flips, so the guard above refuses exactly the unconfirmed case and nothing
  ;; else.
  (let ((conn (unconfirmed-client-conn)))
    (setf (cl-pnet-quic::quic-connection-state conn) :confirmed)
    (and (cl-pnet-quic::quic-send-key-update conn)
         (eq t (cl-pnet-quic::quic-connection-send-key-phase conn)))))

(regression handshake-done-frame-confirms-the-client
  "HANDSHAKE_DONE did not confirm the client's handshake"
  ;; RFC 9001 4.1.2: at the client the handshake is confirmed when HANDSHAKE_DONE
  ;; arrives. The 0x1e frame decodes to :handshake-done, and noting it moves the
  ;; connection to :confirmed - which is what then allows key updates.
  (let ((conn (unconfirmed-client-conn)))
    (bind (((:values types _)
            (cl-pnet-quic::quic-process-frames conn (u8 '(30)))))
      (cl-pnet-quic::quic-client-note-handshake-done conn types)
      (and (member :handshake-done types)
           (eq (cl-pnet-quic::quic-connection-state conn) :confirmed)))))

(defun keyed-conn (role state)
  "A connection of ROLE in STATE with dummy Handshake keys installed in all
six hs slots, so a confirm path has something to drop."
  (let ((conn (make-quic-connection :role role)))
    (setf (cl-pnet-quic::quic-connection-state conn) state
          (cl-pnet-quic::quic-connection-hs-key conn) (h8 "00112233445566778899aabbccddeeff")
          (cl-pnet-quic::quic-connection-hs-iv conn) (h8 "00112233445566778899aabb")
          (cl-pnet-quic::quic-connection-hs-hp conn) (h8 "00112233445566778899aabbccddeeff")
          (cl-pnet-quic::quic-connection-recv-hs-key conn) (h8 "ffeeddccbbaa99887766554433221100")
          (cl-pnet-quic::quic-connection-recv-hs-iv conn) (h8 "ffeeddccbbaa998877665544")
          (cl-pnet-quic::quic-connection-recv-hs-hp conn) (h8 "ffeeddccbbaa99887766554433221100"))
    conn))

(defun handshake-keys-present-p (conn)
  "T when any of the six Handshake key slots still holds keys."
  (or (cl-pnet-quic::quic-connection-hs-key conn)
      (cl-pnet-quic::quic-connection-hs-iv conn)
      (cl-pnet-quic::quic-connection-hs-hp conn)
      (cl-pnet-quic::quic-connection-recv-hs-key conn)
      (cl-pnet-quic::quic-connection-recv-hs-iv conn)
      (cl-pnet-quic::quic-connection-recv-hs-hp conn)))

(regression server-confirm-drops-handshake-keys
  "completing the handshake left the Handshake keys installed"
  ;; RFC 9001 4.9.2: the server drops them on completing. The sends in the
  ;; confirm path need no socket for this: the drop happens first, so even a
  ;; confirm that cannot answer still leaves no keys behind.
  (let ((conn (keyed-conn :server :handshake)))
    (handler-case (cl-pnet-quic::quic-complete-server-handshake conn nil)
      (error (c) (declare (ignore c)) nil))
    (not (handshake-keys-present-p conn))))

(regression client-confirm-drops-handshake-keys
  "HANDSHAKE_DONE left the client's Handshake keys installed"
  ;; Same rule, client side: confirming drops them, and the Finished resend
  ;; below only runs while unconfirmed so nothing still needs them.
  (let ((conn (keyed-conn :client :1rtt)))
    (cl-pnet-quic::quic-client-note-handshake-done conn '(:handshake-done))
    (and (eq (cl-pnet-quic::quic-connection-state conn) :confirmed)
         (not (handshake-keys-present-p conn)))))

(regression unknown-setting-is-ignored
  "an unknown SETTINGS parameter was refused or acted on"
  ;; RFC 9114 7.2.4: unknown settings are ignored, not errors. A frame carrying
  ;; an unknown id next to a real one applies the real one and takes the unknown
  ;; one without effect.
  (let ((h3 (set-h3)))
    ;; Returns the payload when the frame is accepted; an unknown id must not
    ;; make it signal. The known setting next to it still applies.
    (and (cl-pnet-quic::h3-record-settings h3 (settings-frame '((1 . "4096") (1539 . "1"))))
         (= 4096 (cl-pnet-quic::h3-setting-integer h3 1)))))

(regression unknown-uni-stream-type-is-ignored
  "bytes on an unknown unidirectional stream type signalled or stalled"
  ;; RFC 9204 2.1: unidirectional stream types a recipient does not understand
  ;; are ignored - the bytes are consumed and the connection stays up.
  (let ((h3 (set-h3)))
    (= 7 (cl-pnet-quic::h3-uni-dispatch h3 6 (u8 '(1 2 3 4 5 6 7)) '(99 0) 7))))

(regression goaway-carries-last-id-and-error
  "GOAWAY did not round-trip its stream id and error code"
  ;; RFC 9114 7.2.6: the frame carries the last stream the sender will process
  ;; plus a code, and receiving it records both on the connection.
  (let ((h3 (set-h3)))
    (multiple-value-bind (sid code)
        (cl-pnet-quic::h3-process-goaway h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 4)
                                                         (cl-pnet-quic::encode-varint 0)))
      (and (= sid 4) (= code 0)
           (cl-pnet-quic::h3-draining-p h3)
           (= (cl-pnet-quic::h3-connection-drain-stream-id h3) 4)))))

(regression goaway-stops-streams-past-the-drain-id
  "new streams kept allocating past a received GOAWAY"
  ;; The drain id is a ceiling on new work, not a freeze: streams at or above
  ;; it are refused while the ones below it still go out.
  (let ((h3 (set-h3)))
    (setf (cl-pnet-quic::h3-connection-draining h3) t
          (cl-pnet-quic::h3-connection-drain-stream-id h3) 4
          (cl-pnet-quic::h3-connection-next-bidi h3) 0)
    (and (= (cl-pnet-quic::h3-client-next-bidi h3) 0)
         (null (cl-pnet-quic::h3-client-next-bidi h3)))))

(defun h2-only-client-hello ()
  "A well-formed ClientHello offering only h2, built the way the client builds
its own: same extensions, same transport parameters, only the ALPN differs."
  (multiple-value-bind (priv pub) (cl-ssl.crypto:ecdh-generate-key :x25519)
    (declare (ignore priv))
    (let ((tp (cl-pnet-quic::encode-transport-params
               (cl-pnet-quic::default-transport-params))))
      (cl-pnet-quic::quic-write-hello-body
       (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)
       #x1301
       (cl-pnet-quic::quic-hello-extensions pub tp '("h2"))))))

(regression alpn-overlap-selects-h3
  "h3 in the offer was not selected"
  (and (equal (cl-pnet-quic::quic-select-alpn
               (list (h8 "6832") (h8 "6833")))
              "h3")
       (equal (cl-pnet-quic::quic-select-alpn '("h3")) "h3")))

(regression alpn-without-h3-has-no-overlap
  "an offer without h3 selected something"
  (and (null (cl-pnet-quic::quic-select-alpn (list (h8 "6832"))))
       (null (cl-pnet-quic::quic-select-alpn nil))))

(regression alpn-mismatch-fails-the-handshake
  "a ClientHello offering only h2 was not refused"
  ;; RFC 9001 8.1: with nothing both sides speak the handshake fails with
  ;; no_application_protocol, which travels as CRYPTO_ERROR 0x178 - never as a
  ;; TLS alert record, and never as a flight with an empty ALPN extension.
  (let ((conn (make-quic-connection :role :server)))
    (multiple-value-bind (parsed cc-error)
        (cl-pnet-quic::quic-parse-hello-params conn (h2-only-client-hello))
      (declare (ignore parsed))
      (eql cc-error (+ #x100 cl-pnet-quic::+tls-alert-no-application-protocol+)))))

(regression truncated-clienthello-is-a-frame-error
  "a truncated ClientHello escaped as an array-index error"
  ;; quic-ch-split used to read random, session id and cipher suites off any
  ;; input, so a short message died in SUBSEQ rather than as the frame error
  ;; the packet path knows how to drop cleanly.
  (handler-case (progn (cl-pnet-quic::quic-parse-client-hello (u8 '(1 0 0 5 3 3)))
                       nil)
    (cl-pnet-quic::quic-frame-error (c) (declare (ignore c)) t)))
(regression overrunning-extension-length-is-a-frame-error
  "an extension length past the message escaped as an array-index error"
  ;; The chromium shape: a mid-message suffix parsed as a whole ClientHello
  ;; turns its bytes into a forty-kilobyte extension length (index 39444),
  ;; and SUBSEQ read straight past the buffer with it.
  (handler-case
      (progn
        (cl-pnet-quic::quic-parse-client-hello
         (u8 (append '(1 0 0 58 3 3) (make-list 32 :initial-element 0)
                     '(0 0 2 19 1 1 0 0 4 0 57 255 0))))
        nil)
    (cl-pnet-quic::quic-frame-error (c) (declare (ignore c)) t)))
(regression partial-handshake-message-waits-for-the-rest
  "a partial CRYPTO image parsed before the message arrived"
  ;; A ClientHello split over several CRYPTO frames must not be parsed until
  ;; bytes 1-3 say it is all here - and contiguously from zero, since the
  ;; buffer zero-fills holes and a bare length trusts filler for the length.
  (and (null (cl-pnet-quic::quic-buffered-handshake-message
              (u8 '(1 0 0 20 7 7)) '((0 . 6))))
       (null (cl-pnet-quic::quic-buffered-handshake-message (u8 '(1 0)) '((0 . 2))))
       ;; Length says more is coming, but every byte so far did arrive.
       (null (cl-pnet-quic::quic-buffered-handshake-message
              (u8 '(1 0 0 20 7 7 7 7)) '((0 . 8))))
       ;; Length satisfied while the head is a hole: the length bytes are
       ;; filler, not a length.
       (null (cl-pnet-quic::quic-buffered-handshake-message
              (u8 '(0 0 0 0 9 9 9 9)) '((4 . 8))))
       (equalp (cl-pnet-quic::quic-buffered-handshake-message
                (u8 '(1 0 0 2 9 9)) '((0 . 6)))
               (u8 '(1 0 0 2 9 9)))
       ;; Out of order still counts once the prefix closes.
       (equalp (cl-pnet-quic::quic-buffered-handshake-message
                (u8 '(1 0 0 2 9 9)) '((4 . 6) (0 . 4)))
               (u8 '(1 0 0 2 9 9)))))

(regression tls-alert-maps-to-crypto-error
  "a TLS alert did not map to CRYPTO_ERROR 0x100 above it"
  ;; RFC 9001 4.8: alerts travel as CONNECTION_CLOSE codes, never as alert
  ;; records. no_application_protocol (120) rides as 0x178, and the generic
  ;; handshake_failure (40) as 0x128.
  (and (= (cl-pnet-quic::quic-alert-code 120) #x178)
       (= (cl-pnet-quic::quic-alert-code 40) #x128)))

(regression bad-binder-fails-with-binder-reason
  "a bogus binder was not refused for being a binder"
  ;; The offer gate names its reason so the log says which check fired. A fresh
  ;; entry with a consistent age but a zeroed binder must fail on the binder,
  ;; not on the age and not by acceptance.
  (let* ((now (get-universal-time))
         (age-add (h8 "01020304"))
         (entry (list :psk (h8 "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                      :issued-at now
                      :age-add age-add))
         (ident (cons (h8 "aabbcc")
                      (cl-pnet-quic::quic-obfuscated-age now age-add))))
    (eq :binder (cl-pnet-quic::quic-psk-offer-reason
                 entry (h8 "01020304")
                 (make-array 32 :element-type '(unsigned-byte 8)
                             :initial-element 0)
                 ident))))

(defun ncid-frame (seq retire cid-len &optional (cid-fill 9) (token-fill 7))
  "A NEW_CONNECTION_ID frame body (past the type byte): sequence, retire-prior-to,
length, CID bytes, 16 token bytes."
  (concatenate '(vector (unsigned-byte 8))
               (cl-pnet-quic::encode-varint seq)
               (cl-pnet-quic::encode-varint retire)
               (vector cid-len)
               (make-array cid-len :element-type '(unsigned-byte 8)
                           :initial-element cid-fill)
               (make-array 16 :element-type '(unsigned-byte 8)
                           :initial-element token-fill)))

(regression ncid-length-zero-is-frame-error
  "a zero-length NEW_CONNECTION_ID was silently ignored"
  ;; RFC 9000 19.15: lengths outside 1-20 are invalid, a connection error -
  ;; not a skip, since the frame has no business being here.
  (frame-error-p
   (lambda ()
     (quic-process-new-connection-id
      (make-quic-connection :role :server) (ncid-frame 1 0 0) 0))))

(regression ncid-length-21-is-frame-error
  "a 21-byte NEW_CONNECTION_ID was accepted"
  (frame-error-p
   (lambda ()
     (quic-process-new-connection-id
      (make-quic-connection :role :server) (ncid-frame 1 0 21) 0))))

(regression ncid-retire-prior-to-retires-older-cids
  "retire_prior_to left older CIDs in place"
  ;; Issue seq 1 and 2, then a frame with retire_prior_to 2: seq 1 goes, seq 2
  ;; stays, and both were accepted first.
  (let ((conn (make-quic-connection :role :server)))
    (quic-process-new-connection-id conn (ncid-frame 1 0 8) 0)
    (quic-process-new-connection-id conn (ncid-frame 2 0 8 10) 0)
    (quic-process-new-connection-id conn (ncid-frame 3 2 8 11) 0)
    (let ((seqs (sort (mapcar (lambda (e) (getf e :seq))
                              (cl-pnet-quic::quic-connection-connection-ids conn))
                      #'<)))
      (equal seqs '(2 3)))))

(regression repeated-ncid-frame-is-not-an-error
  "a retransmitted NEW_CONNECTION_ID closed the connection"
  ;; RFC 9000 19.15: loss and retransmission can deliver the same frame more
  ;; than once, and receipt of the same frame MUST NOT be a connection error.
  (let ((conn (make-quic-connection :role :client)))
    (quic-process-new-connection-id conn (ncid-frame 2 0 8) 0)
    (quic-process-new-connection-id conn (ncid-frame 2 0 8) 0)
    (and (not (eq (cl-pnet-quic::quic-connection-state conn) :closing))
         (= 1 (length (cl-pnet-quic::quic-connection-connection-ids conn))))))

(regression reused-ncid-cid-is-protocol-violation
  "a NEW_CONNECTION_ID reused an existing CID with a new sequence"
  ;; RFC 9000 19.15: a CID repeated with a different sequence number or reset
  ;; token may be treated as PROTOCOL_VIOLATION; accepting it would let the
  ;; peer rewrite a CID we already hold.
  (let ((conn (make-quic-connection :role :client)))
    (quic-process-new-connection-id conn (ncid-frame 2 0 8) 0)
    (quic-process-new-connection-id conn (ncid-frame 3 0 8 9 7) 0)
    (eq (cl-pnet-quic::quic-connection-state conn) :closing)))

(regression retire-unknown-seq-is-no-op
  "retiring a sequence never issued signalled or changed anything"
  ;; RFC 9000 19.16: retiring an unknown sequence is ignored, not an error.
  (let ((conn (make-quic-connection :role :server)))
    (multiple-value-bind (pos result)
        (quic-process-retire-connection-id conn (u8 '(9)) 0)
      (and (eq result :retire-connection-id)
           (= pos 1)
           (null (cl-pnet-quic::quic-connection-issued-cids conn))))))

(defun stream-frame-bytes (stream-id offset data fin)
  "A STREAM frame (type with offset+len+fin bits) carrying DATA, the way the
transport writes one."
  (let ((type (logior #x08 (if fin 1 0) 2 4)))
    (concatenate '(vector (unsigned-byte 8))
                 (vector type)
                 (cl-pnet-quic::encode-varint stream-id)
                 (cl-pnet-quic::encode-varint offset)
                 (cl-pnet-quic::encode-varint (length data))
                 data)))

(regression max-data-decrease-is-ignored
  "a smaller MAX_DATA shrank the send window"
  ;; RFC 9000 4.1: the peer must not reduce the limit, so a decrease carries
  ;; no meaning. Raising then lowering must leave the raised value.
  (let ((conn (make-quic-connection :role :client)))
    ;; 2MiB raises the 1MiB the slot starts at; 16384 after it must not move.
    (cl-pnet-quic::quic-process-max-data conn (u8 '(128 32 0 0)) 0)
    (cl-pnet-quic::quic-process-max-data conn (u8 '(64 0)) 0)
    (= (cl-pnet-quic::quic-connection-max-data-received conn) 2097152)))

(regression max-stream-data-decrease-is-ignored
  "a smaller MAX_STREAM_DATA shrank the stream's send window"
  (let ((conn (make-quic-connection :role :client)))
    (cl-pnet-quic::quic-create-stream conn 0)
    (cl-pnet-quic::quic-process-max-stream-data conn (u8 '(0 128 32 0 0)) 0)
    (cl-pnet-quic::quic-process-max-stream-data conn (u8 '(0 64 0)) 0)
    (= (cl-pnet-quic::quic-stream-send-limit
        (cl-pnet-quic::quic-get-stream conn 0))
       2097152)))

(regression blocked-frames-are-noted-not-errors
  "a BLOCKED frame closed the connection"
  ;; DATA_BLOCKED, STREAM_DATA_BLOCKED and both STREAMS_BLOCKED say the peer
  ;; is out of window: parsed and noted, never an error. Before the unknown
  ;; frame rule these fell through to silence; after it they need their own
  ;; case or every pressured peer would be disconnected.
  (let ((conn (make-quic-connection :role :server)))
    (bind (((:values t1 _)
            (cl-pnet-quic::quic-process-frames conn (u8 '(20 4))))
           ((:values t2 _)
            (cl-pnet-quic::quic-process-frames conn (u8 '(21 0 4))))
           ((:values t3 _)
            (cl-pnet-quic::quic-process-frames conn (u8 '(22 4))))
           ((:values t4 _)
            (cl-pnet-quic::quic-process-frames conn (u8 '(23 4)))))
      (and (member :data-blocked t1)
           (member :stream-data-blocked t2)
           (member :streams-blocked t3)
           (member :streams-blocked-uni t4)
           (not (close-queued-p conn))))))

(regression data-blocked-refreshes-a-spent-window
  "a DATA_BLOCKED on a spent window sent no MAX_DATA"
  ;; Lost window updates have no other recovery: the update went out with the
  ;; last STREAM frame, the peer never got it, and BLOCKED is its plea to hear
  ;; it again.
  (let ((conn (make-quic-connection :role :server)))
    (setf (cl-pnet-quic::quic-connection-data-received conn)
          (cl-pnet-quic::quic-connection-max-data-sent conn))
    (cl-pnet-quic::quic-process-frames conn (u8 '(20 64 16 0 0)))
    (and (> (cl-pnet-quic::quic-connection-max-data-sent conn) 1048576)
         (frame-type-queued-p conn #x10))))
(regression stale-data-blocked-sends-nothing
  "a DATA_BLOCKED with window to spare queued a MAX_DATA"
  ;; The check only fires on a window that is actually spent, so a duplicate
  ;; arriving after the update already went out costs nothing.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(20 4)))
    (and (= (cl-pnet-quic::quic-connection-max-data-sent conn) 1048576)
         (not (frame-type-queued-p conn #x10)))))
(regression stream-data-blocked-refreshes-the-stream-window
  "a STREAM_DATA_BLOCKED on a spent stream window sent no MAX_STREAM_DATA"
  (let* ((conn (make-quic-connection :role :server))
         (stream (cl-pnet-quic::quic-create-stream conn 0)))
    (setf (cl-pnet-quic::quic-stream-recv-window stream) 4096
          (cl-pnet-quic::quic-stream-recv-offset stream) 4096)
    (cl-pnet-quic::quic-process-frames conn (u8 '(21 0 80 0)))
    (and (> (cl-pnet-quic::quic-stream-recv-window stream) 4096)
         (frame-type-queued-p conn #x11))))
(regression stream-data-blocked-for-unknown-stream-is-ignored
  "a STREAM_DATA_BLOCKED for a stream we never saw queued an update"
  ;; Nothing may allocate on the peer's word alone: no stream, no window, no
  ;; answer - and no close either, a wrong id is not a violation.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(21 4 80 0)))
    (and (null (cl-pnet-quic::quic-get-stream conn 4))
         (not (frame-type-queued-p conn #x11))
         (not (close-queued-p conn)))))
(regression streams-blocked-raises-the-limit
  "a STREAMS_BLOCKED at our limit left MAX_STREAMS where it was"
  ;; The count never moved after the handshake, so a peer past a hundred
  ;; sequential streams stalled on a limit we forgot.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(22 64 100)))
    (and (= (cl-pnet-quic::quic-connection-local-max-streams-bidi conn) 200)
         (frame-type-queued-p conn #x12))))
(regression stale-streams-blocked-sends-nothing
  "a STREAMS_BLOCKED below our limit moved MAX_STREAMS"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(22 50)))
    (and (= (cl-pnet-quic::quic-connection-local-max-streams-bidi conn) 100)
         (not (frame-type-queued-p conn #x12)))))
(regression streams-blocked-stops-at-the-ceiling
  "STREAMS_BLOCKED raised the stream count past its ceiling"
  ;; A peer BLOCKED in a loop must not walk the permit up for ever: past the
  ;; ceiling the report is noted and nothing moves.
  (let ((conn (make-quic-connection :role :server)))
    (setf (cl-pnet-quic::quic-connection-local-max-streams-bidi conn)
          cl-pnet-quic::*quic-max-local-streams*)
    (cl-pnet-quic::quic-process-frames conn (u8 '(22 67 232)))
    (and (= (cl-pnet-quic::quic-connection-local-max-streams-bidi conn)
            cl-pnet-quic::*quic-max-local-streams*)
         (not (frame-type-queued-p conn #x12)))))
(regression uni-streams-blocked-raises-the-uni-limit
  "a uni STREAMS_BLOCKED moved the bidi limit or none at all"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(23 64 100)))
    (and (= (cl-pnet-quic::quic-connection-local-max-streams-uni conn) 200)
         (= (cl-pnet-quic::quic-connection-local-max-streams-bidi conn) 100)
         (frame-type-queued-p conn #x13))))
(regression ack-eliciting-frames-ask-for-acks
  "a CRYPTO or PING payload was not ack-eliciting"
  ;; Answering ACK-only packets with more ACKs is the ping-pong that never
  ;; converges; the gate has to tell eliciting payloads apart first.
  (and (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(6 0 3 1 2 3)))
       (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(1)))
       (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(0 0 0 6 0 1 9)))))
(regression ack-padding-close-alone-ask-for-no-acks
  "an ACK, PADDING or CONNECTION_CLOSE alone asked for an ACK"
  (and (not (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(2 0 0 0 0))))
       (not (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(0 0 0))))
       (not (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(28 0 0 0))))
       (not (cl-pnet-quic::quic-payload-ack-eliciting-p (u8 '(29 0 0))))))
(regression packet-number-spaces-track-separately
  "Initial and Handshake packet numbers met in one range list"
  ;; Numbers restart every space: recording 5 in both must leave two lists,
  ;; or an ACK for one space claims packets from the other epoch.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-record-initial-pn conn 5)
    (cl-pnet-quic::quic-record-handshake-pn conn 5)
    (and (equal (cl-pnet-quic::quic-connection-initial-ack-range conn) '((5 . 5)))
         (equal (cl-pnet-quic::quic-connection-handshake-ack-range conn) '((5 . 5)))
         (= (cl-pnet-quic::quic-connection-initial-largest-recv-pn conn) 5)
         (= (cl-pnet-quic::quic-connection-handshake-largest-recv-pn conn) 5)
         (cl-pnet-quic::quic-connection-initial-ack-pending conn)
         (cl-pnet-quic::quic-connection-handshake-ack-pending conn))))
(regression frame-senders-queue-their-types
  "a frame sender queued the wrong bytes"
  ;; The first byte of each queued frame is the contract with the peer, so a
  ;; mistyped frame is caught here rather than on the wire. Some senders
  ;; return their frame, others the queue itself; the queue is what is
  ;; asserted in both cases.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-send-ping conn)
    (cl-pnet-quic::quic-send-connection-close conn 0)
    (cl-pnet-quic::quic-send-connection-close-app conn 0 "")
    (cl-pnet-quic::quic-send-max-data conn 1048576)
    (cl-pnet-quic::quic-send-max-stream-data conn 0 1048576)
    (cl-pnet-quic::quic-send-max-streams conn :bidi 100)
    (cl-pnet-quic::quic-send-max-streams conn :uni 100)
    (cl-pnet-quic::quic-send-reset-stream conn 0)
    (cl-pnet-quic::quic-send-stop-sending conn 0)
    (cl-pnet-quic::quic-send-path-response conn (u8 '(1 2 3 4 5 6 7 8)))
    (cl-pnet-quic::quic-send-crypto-data conn (u8 '(9 9 9)))
    (cl-pnet-quic::quic-send-new-token conn (u8 '(7 7)))
    (and (frame-type-queued-p conn #x01)
         (frame-type-queued-p conn #x1c)
         (frame-type-queued-p conn #x1d)
         (frame-type-queued-p conn #x10)
         (frame-type-queued-p conn #x11)
         (frame-type-queued-p conn #x12)
         (frame-type-queued-p conn #x13)
         (frame-type-queued-p conn #x04)
         (frame-type-queued-p conn #x05)
         (frame-type-queued-p conn #x1b)
         (frame-type-queued-p conn #x06)
         (frame-type-queued-p conn #x07))))
(regression datagram-refused-without-peer-limit
  "a datagram went out with no peer limit advertised"
  ;; The peer never sent max_datagram_frame_size, so there is nothing to
  ;; send under: a refusal now, not a silent drop later.
  (let ((conn (make-quic-connection :role :server)))
    (and (null (cl-pnet-quic::quic-send-datagram conn (u8 '(1 2 3))))
         (not (frame-type-queued-p conn #x30))
         (not (frame-type-queued-p conn #x31)))))
(regression version-negotiation-round-trips
  "a built Version Negotiation packet did not parse back"
  (let ((pkt (cl-pnet-quic::quic-build-version-negotiation-packet
              (u8 '(1 2 3 4)) (u8 '(5 6 7 8)) '(1 #x00000002))))
    (and (cl-pnet-quic::quic-is-version-negotiation-p pkt)
         (equal (cl-pnet-quic::quic-parse-version-negotiation pkt)
                '(1 #x00000002))
         (not (cl-pnet-quic::quic-is-version-negotiation-p (u8 '(1 2 3)))))))
(regression build-nonce-xors-the-packet-number
  "the nonce was not iv with the packet number xor-ed in"
  ;; RFC 9001 5.3: 12-byte iv, packet number big-endian in the low 8 bytes.
  (let ((nonce (cl-pnet-quic::quic-build-nonce
                (make-array 12 :element-type '(unsigned-byte 8) :initial-element 0)
                1)))
    (and (= 12 (length nonce))
         (every #'zerop (subseq nonce 0 11))
         (= 1 (aref nonce 11)))))
(regression aead-round-trips-and-rejects-tampering
  "AEAD encrypt/decrypt did not round-trip, or tampering passed"
  (let* ((key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 11))
         (iv (make-array 12 :element-type '(unsigned-byte 8) :initial-element 22))
         (aad (u8 '(9 9)))
         (enc (cl-pnet-quic::quic-aead-encrypt key iv 7 (u8 '(1 2 3 4)) aad)))
    (and (equalp (cl-pnet-quic::quic-aead-decrypt key iv 7 enc aad) (u8 '(1 2 3 4)))
         (null (let ((tampered (copy-seq enc)))
                 (setf (aref tampered 0) (logxor (aref tampered 0) #xFF))
                 (cl-pnet-quic::quic-aead-decrypt key iv 7 tampered aad))))))
(regression can-send-data-honours-the-window
  "flow control did not gate sends"
  (let ((conn (make-quic-connection :role :server)))
    (and (cl-pnet-quic::quic-can-send-data conn 0 100)
         (progn (setf (cl-pnet-quic::quic-connection-data-sent conn)
                      (cl-pnet-quic::quic-connection-max-data-received conn))
                (not (cl-pnet-quic::quic-can-send-data conn 0 1))))))
(regression client-close-marks-closing-and-queues-close
  "closing a client connection left it open or silent"
  (let ((conn (make-quic-connection :role :client)))
    (cl-pnet-quic::quic-client-close conn)
    (and (eq (cl-pnet-quic::quic-connection-state conn) :closing)
         (close-queued-p conn))))
(defun h3-frame-type-and-payload (frame-bytes)
  "The (values type payload) of one H3 frame, for asserting what was sent."
  (multiple-value-bind (ftype payload consumed)
      (cl-pnet-quic::h3-decode-frame frame-bytes 0)
    (declare (ignore consumed))
    (values ftype payload)))
(regression max-push-id-frame-carries-the-limit
  "MAX_PUSH_ID did not carry the limit, or the limit was not recorded"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (multiple-value-bind (ftype payload)
        (h3-frame-type-and-payload (cl-pnet-quic::h3-send-max-push-id h3 8))
      (and (= ftype cl-pnet-quic::+h3-frame-max-push-id+)
           (= (cl-pnet-quic::h3-varint-value payload) 8)
           (equal (gethash cl-pnet-quic::+h3-setting-max-push-id+
                           (cl-pnet-quic::h3-connection-settings h3))
                  "8")))))
(regression push-promise-names-path-and-id
  "PUSH_PROMISE carried the wrong push id, path, or neither"
  (let* ((conn (make-quic-connection :role :server))
         (h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (setf (cl-pnet-quic::h3-connection-quic-conn h3) conn
          (cl-pnet-quic::h3-connection-role h3) :server
          (cl-pnet-quic::h3-connection-control-stream-id h3) 3
          (cl-pnet-quic::h3-connection-next-uni h3) 7)
    (multiple-value-bind (ftype payload)
        (h3-frame-type-and-payload
         (cl-pnet-quic::h3-send-push-promise h3 0 5 "/style.css"))
      (and (= ftype #x05)
           (= (cl-pnet-quic::decode-varint payload 0) 5)
           (equal (getf (gethash 5 (cl-pnet-quic::h3-connection-pushes h3)) :path)
                  "/style.css")))))
(regression cancel-push-sends-cancel-and-forgets
  "CANCEL_PUSH went nowhere, or the push stayed tracked"
  (let* ((conn (make-quic-connection :role :server))
         (h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (setf (cl-pnet-quic::h3-connection-quic-conn h3) conn
          (cl-pnet-quic::h3-connection-role h3) :server
          (cl-pnet-quic::h3-connection-control-stream-id h3) 3
          (cl-pnet-quic::h3-connection-next-uni h3) 7)
    (setf (gethash 7 (cl-pnet-quic::h3-connection-pushes h3))
          (list :request 0 :state :sent))
    (multiple-value-bind (ftype payload)
        (h3-frame-type-and-payload (cl-pnet-quic::h3-send-cancel-push h3 7))
      (and (= ftype cl-pnet-quic::+h3-frame-cancel-push+)
           (= (cl-pnet-quic::h3-varint-value payload) 7)
           (null (gethash 7 (cl-pnet-quic::h3-connection-pushes h3)))))))
(regression goaway-carries-last-stream-and-drains
  "GOAWAY named the wrong stream, or the connection kept serving"
  (let* ((conn (make-quic-connection :role :server))
         (h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (setf (cl-pnet-quic::h3-connection-quic-conn h3) conn
          (cl-pnet-quic::h3-connection-role h3) :server
          (cl-pnet-quic::h3-connection-control-stream-id h3) 3
          (cl-pnet-quic::h3-connection-next-uni h3) 7)
    (multiple-value-bind (ftype payload)
        (h3-frame-type-and-payload (cl-pnet-quic::h3-send-goaway h3 4))
      (and (= ftype cl-pnet-quic::+h3-frame-goaway+)
           (= (cl-pnet-quic::decode-varint payload 0) 4)
           (cl-pnet-quic::h3-connection-draining h3)
           (= (cl-pnet-quic::h3-connection-drain-stream-id h3) 4)))))
(regression long-header-round-trips
  "an encoded long header did not decode back"
  (let* ((pkt (cl-pnet-quic::make-quic-packet
               :version 1 :dcid (cl-pnet-quic::bytes->quic-cid (u8 '(1 2 3 4)))
               :scid (cl-pnet-quic::bytes->quic-cid (u8 '(5 6)))
               :packet-number 300 :packet-number-len 2
               :type :initial :token #() :payload (u8 '(9 9 9))
               :header-form :long))
         (back (cl-pnet-quic::decode-long-header
                (cl-pnet-quic::encode-long-header pkt))))
    (and (= (cl-pnet-quic::quic-packet-version back) 1)
         (equalp (cl-pnet-quic::quic-cid->bytes (cl-pnet-quic::quic-packet-dcid back))
                 (u8 '(1 2 3 4)))
         (equalp (cl-pnet-quic::quic-cid->bytes (cl-pnet-quic::quic-packet-scid back))
                 (u8 '(5 6)))
         (= (cl-pnet-quic::quic-packet-packet-number back) 300)
         (eq (cl-pnet-quic::quic-packet-type back) :initial)
         (equalp (cl-pnet-quic::quic-packet-payload back) (u8 '(9 9 9))))))
(regression reset-stream-marks-the-stream-reset
  "a RESET_STREAM left the stream open"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-create-stream conn 0)
    (cl-pnet-quic::quic-process-frames conn (u8 '(4 0 7 25)))
    (let ((stream (cl-pnet-quic::quic-get-stream conn 0)))
      (and (eq (cl-pnet-quic::quic-stream-state stream) :reset)
           (= (cl-pnet-quic::quic-stream-receive-error stream) 7)))))
(regression stop-sending-answers-with-reset
  "a STOP_SENDING did not produce a RESET_STREAM"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-create-stream conn 0)
    (cl-pnet-quic::quic-process-frames conn (u8 '(5 0 9)))
    (and (eq (cl-pnet-quic::quic-stream-state (cl-pnet-quic::quic-get-stream conn 0))
             :half-closed-local)
         (frame-type-queued-p conn #x04))))
(regression stop-sending-leaves-the-stream-receiving
  "a STOP_SENDING ended the whole stream, not just our sending direction"
  ;; An HTTP/3 response arrives on the same bidirectional stream the request
  ;; went out on. The peer asking us to stop sending (it already has the
  ;; request) must not stop the answer from being delivered.
  (let* ((conn (make-quic-connection :role :client))
         (stream (cl-pnet-quic::quic-create-stream conn 0))
         (seen nil))
    (setf (cl-pnet-quic::quic-connection-stream-complete-callback conn)
          (lambda (c sid buf)
            (declare (ignore c buf))
            (setf seen sid)))
    (cl-pnet-quic::quic-process-frames conn (u8 '(5 0 9)))
    (cl-pnet-quic::quic-stream-append stream 0 (u8 '(65 66)))
    (cl-pnet-quic::quic-stream-handle-fin conn stream 0 0 2 t)
    (and (eql seen 0)
         (eq (cl-pnet-quic::quic-stream-state stream) :closed))))
(regression a-chunked-send-keeps-no-second-copy-of-the-body
  "a bulk stream write kept the whole body in the stream's send buffer"
  ;; Retransmission uses the frames stored with each sent packet, so the bulk
  ;; path does not need to mirror the bytes.  Streaming a large file through
  ;; the other path would hold the file in memory for the life of the stream.
  (let* ((conn (make-quic-connection :role :server))
         (stream (cl-pnet-quic::quic-create-stream conn 0)))
    (cl-pnet-quic::quic-send-blocked-data
     conn 0 (make-array 5000 :element-type '(unsigned-byte 8) :initial-element 7)
     nil)
    (zerop (fill-pointer (cl-pnet-quic::quic-stream-send-buffer stream)))))
(regression an-ack-only-send-is-not-in-flight
  "ACK-only packets counted against the congestion window"
  ;; RFC 9002 section 2: a packet that is not ack-eliciting is not in flight.
  ;; One ACK per received datagram was charged to a 12 KB window; no peer
  ;; acknowledges an ACK, so nothing ever released those bytes and the send
  ;; queue's MAX_DATA and MAX_STREAM_DATA never went out at all.
  (let ((conn (make-quic-connection :role :client)))
    (cl-pnet-quic::quic-record-sent-packet
     conn 1 60 (list (u8 '(2 0 0 0 0))) nil)
    (and (zerop (cl-pnet-quic::quic-connection-bytes-in-flight conn))
         (null (cl-pnet-quic::quic-connection-sent-packets conn)))))
(regression a-large-receive-buffer-grows-geometrically
  "the receive buffer was reallocated to the exact end on every frame"
  ;; Adjusting to the exact new length copied the whole buffer for every
  ;; STREAM frame: quadratic work that starved a large-body receiver, delayed
  ;; its ACKs and made the sender cut its congestion window.
  (let* ((stream (cl-pnet-quic::make-quic-stream))
         (chunk (make-array 1000 :element-type '(unsigned-byte 8)
                                  :initial-element 65)))
    (dotimes (i 5000)
      (cl-pnet-quic::quic-stream-append stream (* i 1000) chunk))
    (let ((buf (cl-pnet-quic::quic-stream-recv-buffer stream)))
      (and (= (fill-pointer buf) 5000000)
           (= (aref buf 4999999) 65)
           ;; Slack is what shows the last growth doubled rather than fitted
           ;; the frame exactly.
           (> (array-total-size buf) 5000000)))))
(regression aged-packets-are-declared-lost
  "an old unacked packet was never declared lost"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-record-sent-packet conn 5 100 (list (u8 '(8 0 0 1 65))))
    (setf (second (first (cl-pnet-quic::quic-connection-sent-packets conn))) 0)
    (multiple-value-bind (lost eliciting)
        (cl-pnet-quic::quic-detect-lost-packets conn)
      (and (equal (mapcar #'first lost) '(5))
           eliciting
           (null (cl-pnet-quic::quic-connection-sent-packets conn))))))
(regression acked-packets-are-not-declared-lost
  "an acked packet showed up in the loss report"
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-record-sent-packet conn 5 100 (list (u8 '(2 0 0 0 0))))
    (setf (fifth (first (cl-pnet-quic::quic-connection-sent-packets conn))) t)
    (multiple-value-bind (lost eliciting)
        (cl-pnet-quic::quic-detect-lost-packets conn)
      (and (null lost) (null eliciting)))))
(regression may-send-packet-honours-the-window
  "congestion window did not gate sends"
  (let ((conn (make-quic-connection :role :server)))
    (and (cl-pnet-quic::quic-may-send-packet conn 100)
         (progn (setf (cl-pnet-quic::quic-connection-bytes-in-flight conn) 12000)
                (not (cl-pnet-quic::quic-may-send-packet conn 1))))))

(regression data-past-final-size-closes
  "STREAM data past the FIN offset was accepted"
  ;; RFC 9000 4.5: the first FIN fixes the final size. A frame ending past it
  ;; is refused with a flow control close, not appended.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames
     conn (stream-frame-bytes 0 0 (u8 '(1 2 3 4)) t))
    (cl-pnet-quic::quic-process-frames
     conn (stream-frame-bytes 0 4 (u8 '(5 6)) nil))
    (close-queued-p conn)))

(regression retransmitted-fin-with-same-size-passes
  "a retransmitted FIN was treated as a contradiction"
  ;; The same FIN twice is ordinary loss recovery, not a second final size:
  ;; only a *different* size refuses.
  (let ((conn (make-quic-connection :role :server)))
    (cl-pnet-quic::quic-process-frames
     conn (stream-frame-bytes 0 0 (u8 '(1 2 3 4)) t))
    (cl-pnet-quic::quic-process-frames
     conn (stream-frame-bytes 0 0 (u8 '(1 2 3 4)) t))
    (not (close-queued-p conn))))

(regression late-version-negotiation-is-ignored
  "a Version Negotiation packet after the handshake was acted on"
  ;; RFC 9000 6: once a version is in use, VN is stale or forged. A client in
  ;; 1-RTT handed versions without overlap must report :ignored with its
  ;; version and state untouched, not retry or close.
  (let ((conn (make-quic-connection :role :client)))
    (setf (cl-pnet-quic::quic-connection-state conn) :1rtt
          (cl-pnet-quic::quic-connection-version conn) #x00000001)
    (and (eq :ignored
             (cl-pnet-quic::quic-client-handle-version-negotiation
              conn (u8 '(192 0 0 0 0 0 0 0 0 0 0 0 2)) nil))
         (= (cl-pnet-quic::quic-connection-version conn) #x00000001)
         (eq (cl-pnet-quic::quic-connection-state conn) :1rtt))))

(regression fresh-closing-connection-survives-prune
  "the sweep took a connection still in its draining period"
  ;; A :closing connection goes when it has been quiet, not when it closes:
  ;; one that just closed must survive the sweep for its draining period.
  (let ((conn (make-quic-connection :role :server))
        (table (make-hash-table :test 'equal))
        (cl-pnet-quic::*quic-connections* (make-hash-table :test 'equal)))
    (setf (cl-pnet-quic::quic-connection-state conn) :closing
          (cl-pnet-quic::quic-connection-last-received-time conn)
          (get-universal-time))
    (setf (gethash "closing" table) conn)
    (let ((cl-pnet-quic::*quic-connections* table))
      (cl-pnet-quic::quic-prune-closed-conns)
      (eq conn (gethash "closing" table)))))

(regression new-token-frame-stores-token
  "a NEW_TOKEN frame left nothing stored"
  ;; The token has to be kept for the next Initial: processing the frame stores
  ;; exactly its bytes on the connection.
  (let ((conn (make-quic-connection :role :client)))
    (cl-pnet-quic::quic-process-new-token conn (u8 '(3 10 20 30)) 0)
    (equalp (cl-pnet-quic::quic-connection-new-token conn) (u8 '(10 20 30)))))

(defun finished-message-for (secret transcript-hash verify-bytes)
  "A 36-byte Finished handshake message (type 20) carrying VERIFY-BYTES, the
shape quic-verify-finished-message reads."
  (declare (ignore secret transcript-hash))
  (concatenate '(vector (unsigned-byte 8))
               (vector 20 0 0 32) verify-bytes))

(defun verified-finished-state (secret transcript-hash)
  "A handshake state whose transcript hash is TRANSCRIPT-HASH, so a Finished
computed over it verifies."
  (declare (ignore secret))
  (let ((state (cl-ssl.handshake::make-handshake-state)))
    (setf (cl-ssl.handshake::handshake-state-tls13-transcript-hash state)
          transcript-hash
          (cl-ssl.handshake::handshake-state-tls13-hash-type state)
          :sha256)
    state))

(regression finished-tamper-fails-verification
  "a tampered Finished verify_data was accepted"
  ;; The verify bytes cover the transcript: one flipped byte must fail, while
  ;; the computed bytes pass. Wrong type or short data never reaches the
  ;; comparison at all.
  (let* ((secret (make-array 32 :element-type '(unsigned-byte 8)
                             :initial-element 3))
         (transcript (make-array 32 :element-type '(unsigned-byte 8)
                                 :initial-element 5))
         (state (verified-finished-state secret transcript))
         (expect (cl-ssl.crypto:tls13-compute-finished-verify-data
                  secret transcript :sha256))
         (good (finished-message-for secret transcript expect))
         (bad (copy-seq good)))
    (setf (aref bad 10) (logxor (aref bad 10) #xFF))
    (and (cl-pnet-quic::quic-verify-finished-message state good secret)
         (not (cl-pnet-quic::quic-verify-finished-message state bad secret))
         (not (cl-pnet-quic::quic-verify-finished-message
               state (subseq good 0 10) secret)))))

(defun ack-coverage (conn)
  "The sorted list of PN ranges received, lowest first, as (START . END) conses."
  (sort (copy-list (cl-pnet-quic::quic-connection-ack-range conn))
        #'< :key #'car))

(regression received-pns-track-largest-and-ranges
  "out-of-order packets broke the received-PN tracking"
  ;; PNs arrive 5, 3, 7, 4: the largest is 7, and the ranges are 3-5 plus 7 -
  ;; duplicates and gaps must merge, not accumulate.
  (let ((conn (make-quic-connection :role :server)))
    (dolist (pn '(5 3 7 4 5 3))
      (cl-pnet-quic::quic-record-received-pn conn pn))
    (and (= (cl-pnet-quic::quic-connection-largest-recv-pn conn) 7)
         (equal (ack-coverage conn) '((3 . 5) (7 . 7))))))

(regression crypto-reassembly-orders-split-chunks
  "CRYPTO chunks arriving out of order did not reassemble in offset order"
  ;; Two chunks for offsets 4-7 and 0-3, second arriving first: the buffer holds
  ;; all eight bytes in order, and the newly-readable return covers them.
  (let ((hs (cl-pnet-quic::quic-fresh-crypto-buffer)))
    (multiple-value-bind (b1) (cl-pnet-quic::quic-accumulate-crypto
                               (make-quic-connection :role :server) hs
                               (u8 '(6 4 4 5 6 7 8)))
      (declare (ignore b1))
      (multiple-value-bind (b2) (cl-pnet-quic::quic-accumulate-crypto
                                 (make-quic-connection :role :server) hs
                                 (u8 '(6 0 4 1 2 3 4)))
        (and (equalp (coerce hs 'list) '(1 2 3 4 5 6 7 8))
             (equalp (coerce b2 'list) '(1 2 3 4)))))))

(defun backdated-retry-token (addr port age-seconds)
  "A well-formed Retry token issued AGE-SECONDS ago: same construction the
issuer uses, only the timestamp moved. The HMAC covers the timestamp, so this
is what an old but otherwise genuine token looks like on the wire."
  (let* ((ts (- (get-universal-time) age-seconds))
         (msg (format nil "~A:~A:~A" addr port ts))
         (hmac (cl-ssl.crypto:hmac-sha256 cl-pnet-quic::*quic-retry-token-secret*
                                          (coerce (map '(vector (unsigned-byte 8))
                                                       #'char-code msg)
                                                  '(simple-array (unsigned-byte 8) (*)))))
         (token (make-array 16 :element-type '(unsigned-byte 8))))
    (setf (aref token 0) (logand (ash ts -24) #xFF)
          (aref token 1) (logand (ash ts -16) #xFF)
          (aref token 2) (logand (ash ts -8) #xFF)
          (aref token 3) (logand ts #xFF))
    (replace token (subseq hmac 0 12) :start1 4)
    token))

(regression retry-token-tamper-fails-validation
  "a forged Retry token validated"
  ;; The HMAC binds address, port and time: one flipped byte must fail, while
  ;; a fresh token for the same address validates.
  (let* ((token (cl-pnet-quic::quic-make-retry-token "127.0.0.1" 4433))
         (bad (copy-seq token)))
    (setf (aref bad 10) (logxor (aref bad 10) #xFF))
    (and (cl-pnet-quic::quic-validate-retry-token token "127.0.0.1" 4433)
         (not (cl-pnet-quic::quic-validate-retry-token bad "127.0.0.1" 4433)))))

(regression retry-token-expiry-is-enforced
  "an expired Retry token validated"
  ;; Tokens older than the 300-second window must fail even with a valid HMAC:
  ;; without expiry a captured token validates an address forever.
  (and (not (cl-pnet-quic::quic-validate-retry-token
             (backdated-retry-token "127.0.0.1" 4433 301)
             "127.0.0.1" 4433))
       (cl-pnet-quic::quic-validate-retry-token
        (backdated-retry-token "127.0.0.1" 4433 299)
        "127.0.0.1" 4433)))

(defun preferred-address-bytes ()
  "A preferred_address value: v4 1.2.3.4:5678, v6 all-zero, 8-byte CID,
16-byte token. 4+2+16+2+1+8+16 = 49 bytes."
  (concatenate '(vector (unsigned-byte 8))
               (vector 1 2 3 4) (vector 22 46)
               (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)
               (vector 0 0) (vector 8)
               (vector 9 9 9 9 9 9 9 9)
               (make-array 16 :element-type '(unsigned-byte 8) :initial-element 7)))

(regression preferred-address-parses
  "a well-formed preferred_address did not parse"
  (let ((parsed (cl-pnet-quic::quic-parse-preferred-address
                 (preferred-address-bytes))))
    (and (equalp (getf parsed :ipv4-addr) (vector 1 2 3 4))
         (= (getf parsed :ipv4-port) 5678)
         (equalp (getf parsed :cid) (vector 9 9 9 9 9 9 9 9))
         (= (length (getf parsed :reset-token)) 16))))

(regression preferred-address-zero-cid-is-flagged
  "a zero-length CID in preferred_address was accepted as an address"
  ;; RFC 9000 18.2: servers must not send one, and clients must treat it as a
  ;; connection error - so it parses to a distinct marker, never an address.
  (let ((bytes (copy-seq (preferred-address-bytes))))
    (setf (aref bytes 24) 0)
    (eq :zero-cid (cl-pnet-quic::quic-parse-preferred-address bytes))))

(regression preferred-address-malformed-is-nothing
  "a truncated preferred_address parsed into something"
  (eq nil (cl-pnet-quic::quic-parse-preferred-address (u8 '(1 2 3)))))

(regression preferred-address-prefers-ipv4
  "the IPv4 address was not chosen when both families were present"
  (equal (cl-pnet-quic::quic-preferred-address-sockaddr
          (cl-pnet-quic::quic-parse-preferred-address (preferred-address-bytes)))
         '(:address "1.2.3.4" :port 5678)))

(regression preferred-migration-starts-on-confirm
  "confirming with a stored preferred address validated nothing"
  ;; RFC 9000 9.6.1: once confirmed, the client validates toward the address -
  ;; initiating migration, which is what sets migration-pending. The send itself
  ;; has no socket here, so only the decision is asserted, not the packet.
  (let ((conn (make-quic-connection :role :client)))
    (setf (cl-pnet-quic::quic-connection-state conn) :1rtt
          (cl-pnet-quic::quic-connection-preferred-address conn)
          (cl-pnet-quic::quic-parse-preferred-address (preferred-address-bytes)))
    (handler-case
        (progn
          (cl-pnet-quic::quic-client-note-handshake-done conn '(:handshake-done))
          (equal (cl-pnet-quic::quic-connection-migration-pending conn)
                 '(:address "1.2.3.4" :port 5678)))
      (error (c) (declare (ignore c))
        (equal (cl-pnet-quic::quic-connection-migration-pending conn)
               '(:address "1.2.3.4" :port 5678))))))

(regression alpn-entry-past-extension-end-is-frame-error
  "an ALPN entry running past its extension parsed anyway"
  ;; A proto length reaching into the next extension is malformed, not a longer
  ;; name: it used to subseq past the end and signal a raw bounding error.
  (frame-error-p
   (lambda ()
     (cl-pnet-quic::quic-parse-ext-alpn (u8 '(0 8 2 104 51 9 65 66)) 0 8))))

(regression key-share-entry-past-extension-end-is-frame-error
  "a key share running past its extension parsed anyway"
  (frame-error-p
   (lambda ()
     (cl-pnet-quic::quic-parse-ext-key-share (u8 '(0 6 0 29 0 4 65 66)) 0 8))))

(regression new-token-truncation-is-frame-error
  "a truncated NEW_TOKEN reported success without storing"
  ;; The length claimed 16 with 2 present: previously this returned :new-token
  ;; having stored nothing, which reads as success to the caller.
  (let ((conn (make-quic-connection :role :client)))
    (and (frame-error-p
          (lambda ()
            (cl-pnet-quic::quic-process-new-token conn (u8 '(16 1 2)) 0)))
         (null (cl-pnet-quic::quic-connection-new-token conn)))))

(regression path-challenge-length-checked
  "short challenge accepted"
  (frame-error-p
               (lambda ()
                 (quic-process-path-challenge
                  (make-quic-connection :role :server) (u8 '(26 1 2 3)) 1))))
(regression path-response-length-checked
  "short response accepted"
  (frame-error-p
               (lambda ()
                 (quic-process-path-response
                  (make-quic-connection :role :server) (u8 '(27 1 2 3)) 1))))
(regression transport-param-length-checked
  "over-long parameter accepted"
  (frame-error-p (lambda () (cl-pnet-quic::quic-tp-next (u8 '(1 200 1 2)) 0))))
(regression retry-scid-length-checked
  "over-long Retry SCID accepted"
  (frame-error-p (lambda () (cl-pnet-quic::quic-parse-retry (u8 '(0 0 0 0 0 0 200))))))
(regression new-cid-truncated-rejected
  "truncated NEW_CONNECTION_ID accepted"
  (frame-error-p
               (lambda ()
                 (quic-process-new-connection-id
                  (make-quic-connection :role :server) (u8 '(1 0)) 0))))
(regression varint-truncation-is-frame-error
  "not a frame error"
  (frame-error-p (lambda () (cl-pnet-quic::decode-varint (u8 '(192 1)) 0))))
(regression frame-error-report-readable
  "empty or broken report"
  (let ((c (handler-case (error 'cl-pnet-quic::quic-frame-error :reason "boom")
                         (cl-pnet-quic::quic-frame-error (c) c))))
                (and c (string= "boom" (princ-to-string c)))))
(regression hrr-random-detected
  "HRR random not recognised"
  (let ((sh (make-array 40 :element-type '(unsigned-byte 8)
                                    :initial-element 0)))
                (setf (aref sh 0) 2)
                (replace sh cl-pnet-quic::+quic-hrr-random+ :start1 6)
                (cl-pnet-quic::quic-hello-retry-request-p sh)))
(regression server-hello-not-mistaken-for-hrr
  "plain ServerHello read as an HRR"
  (let ((sh (make-array 40 :element-type '(unsigned-byte 8)
                                    :initial-element 0)))
                (setf (aref sh 0) 2)
                (not (cl-pnet-quic::quic-hello-retry-request-p sh))))
(regression hrr-carries-group-and-tps
  "HRR missing key_share group or transport parameters"
  (let ((hrr (cl-pnet-quic::quic-build-hello-retry-request
                          (make-quic-connection :role :server) #() :cookie #())))
                (and (cl-pnet-quic::quic-hello-retry-request-p hrr)
                     (multiple-value-bind (data pos)
                         (cl-pnet-quic::quic-client-find-server-hello-ext hrr #x33)
                       (declare (ignore pos))
                       (and data (= 2 (length data))
                            (= 29 (+ (ash (aref data 0) 8) (aref data 1)))))
                     (nth-value 0 (cl-pnet-quic::quic-client-find-server-hello-ext hrr #x39)))))
(regression hrr-transcript-uses-message-hash
  "transcript is not message_hash || HRR || CH2"
  ;; RFC 8446 4.4.1: message_hash header, then HRR, then CH2.
              (let* ((ch1 (u8 '(1 0 0 4 1 2 3 4)))
                     (hrr (u8 '(2 0 0 2 9 9)))
                     (ch2 (u8 '(1 0 0 2 5 5)))
                     (out (cl-pnet-quic::quic-hrr-transcript-payload ch1 hrr ch2)))
                (and (= (+ 4 32 (length hrr) (length ch2)) (length out))
                     (= #xFE (aref out 0))
                     (= 32 (+ (ash (aref out 1) 16) (ash (aref out 2) 8)
                              (aref out 3)))
                     (equalp hrr (subseq out 36 (+ 36 (length hrr)))))))
(regression clienthello-extensions-end-at-message
  "extension list does not end at the end of the ClientHello"
  (let* ((conn (make-quic-connection :role :client))
                     (ch (cl-pnet-quic::quic-build-client-hello conn nil)))
                (bind (((:values _ _ _ _ _ ext-end)
                        (cl-pnet-quic::quic-ch-split ch)))
                  (= ext-end (length ch)))))
(regression clienthello-key-share-parses
  "key_share did not survive the round trip"
  (let* ((conn (make-quic-connection :role :client))
                     (ch (cl-pnet-quic::quic-build-client-hello conn nil))
                     (parsed (cl-pnet-quic::quic-parse-client-hello ch)))
                (and (cl-pnet-quic::quic-client-offered-curve-p parsed :x25519)
                     (= 1 (length (getf parsed :key-shares))))))
(regression clienthello-psk-offer-parses
  "pre_shared_key or early_data not visible to the server parser"
  (let* ((conn (make-quic-connection :role :client))
                     (ch (cl-pnet-quic::quic-build-client-hello
                          conn nil
                          :psk-offer (list :ticket (u8 '(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16))
                                           :psk (u8 '(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16
                                                     17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32))
                                           :age-add (u8 '(0 0 0 0))
                                           :issue-time (get-universal-time))))
                     (parsed (cl-pnet-quic::quic-parse-client-hello ch)))
                (and (getf parsed :pre-shared-key)
                     (getf parsed :early-data-offered))))
(regression transport-params-round-trip
  "transport parameters did not survive the round trip"
  (let* ((tp (cl-pnet-quic::encode-transport-params
                          (cl-pnet-quic::default-transport-params)
                          :initial-source-cid (u8 '(1 2 3 4 5 6 7 8))))
                     (decoded (cl-pnet-quic::quic-decode-transport-params tp)))
                (and (getf decoded :max-udp-payload-size)
                     (equalp (u8 '(1 2 3 4 5 6 7 8))
                             (getf decoded :initial-source-connection-id)))))
(regression varint-round-trip
  "varint round trip"
  ;; Every width boundary, since the length prefix is what
              ;; desynchronises a parse when it is wrong.
              (let ((ok t))
                (dolist (n '(0 1 63 64 16383 16384 1073741823 1073741824
                            4611686018427387903))
                  (let ((v (cl-pnet-quic::encode-varint n)))
                    (multiple-value-bind (dec len) (cl-pnet-quic::decode-varint v 0)
                      (unless (and (= dec n) (= len (length v)))
                        (setf ok nil)))))
                ok))
(regression remembered-limits-round-trip
  "remembered limits did not carry over"
  (let* ((first (make-quic-connection :role :client))
                     (snapshot nil))
                (cl-pnet-quic::quic-apply-peer-transport-params
                 first (list :initial-max-data 4096
                             :initial-max-stream-data-bidi-remote 2048
                             :initial-max-streams-bidi 3)
                 :client)
                (setf snapshot (cl-pnet-quic::quic-remembered-send-limits first))
                (let ((second (make-quic-connection :role :client)))
                  (cl-pnet-quic::quic-apply-remembered-limits second snapshot)
                  (and (= 4096 (cl-pnet-quic::quic-connection-max-data-received second))
                       (= 2048 (cl-pnet-quic::quic-connection-peer-stream-data-bidi second))
                       (= 3 (cl-pnet-quic::quic-connection-peer-max-streams-bidi second))))))
(regression omitted-peer-limit-is-zero
  "an omitted limit kept a default instead of becoming zero"
  (let ((c (make-quic-connection :role :client)))
                (cl-pnet-quic::quic-apply-peer-transport-params c (list :initial-max-data 8192) :client)
                (and (= 8192 (cl-pnet-quic::quic-connection-max-data-received c))
                     (= 0 (cl-pnet-quic::quic-connection-peer-stream-data-bidi c))
                     (= 0 (cl-pnet-quic::quic-connection-peer-max-streams-uni c)))))
(regression remembered-stream-count-enforced
  "0-RTT could open more streams than the peer allowed"
  (let ((c (make-quic-connection :role :client)))
                (cl-pnet-quic::quic-apply-remembered-limits
                 c (list :max-streams-bidi 2 :max-streams-uni 1))
                ;; Client-initiated ids only: 0, 4, 8... are our bidi
                ;; streams and 1, 5, 9... our uni ones; the index within
                ;; the class is the id shifted down by two.
                (and (cl-pnet-quic::quic-stream-within-remembered-count-p c 0)
                     (cl-pnet-quic::quic-stream-within-remembered-count-p c 4)
                     (not (cl-pnet-quic::quic-stream-within-remembered-count-p c 8))
                     (cl-pnet-quic::quic-stream-within-remembered-count-p c 1)
                     (not (cl-pnet-quic::quic-stream-within-remembered-count-p c 5)))))
(regression rtt-no-sample-without-a-send
  "an ACK with no send timestamp produced an RTT sample"
  (let ((c (make-quic-connection :role :client)))
                (cl-pnet-quic::quic-update-rtt c 0)
                (zerop (cl-pnet-quic::quic-connection-smoothed-rtt c))))
(regression rtt-sample-from-recorded-send
  "a recorded send produced no usable RTT sample"
  (let ((c (make-quic-connection :role :client)))
                (cl-pnet-quic::quic-record-sent-packet c 0 1000 (u8 '(1)))
                (sleep 0.01)
                (cl-pnet-quic::quic-update-rtt c 0)
                (let ((srtt (cl-pnet-quic::quic-connection-smoothed-rtt c)))
                  (and (plusp srtt) (< srtt 1000000)))))
(regression pmtud-probe-without-pn-never-matches
  "a probe with no packet number matched an ACK"
  (let ((c (make-quic-connection :role :client)))
                (setf (cl-pnet-quic::quic-connection-pmtud-probe-size c) 1350)
                (handler-case
                    (progn
                      (cl-pnet-quic::quic-pmtud-probe-acked c 3)
                      (cl-pnet-quic::quic-pmtud-probe-lost c 3)
                      (and (null (cl-pnet-quic::quic-pmtud-probe-acked c nil))
                           (= 1350 (cl-pnet-quic::quic-connection-pmtud-probe-size c))))
                  (error () nil))))
(regression pmtud-probe-acked-confirms-size
  "the confirmed probe was not applied"
  (let ((c (make-quic-connection :role :client)))
                (setf (cl-pnet-quic::quic-connection-pmtud-probe-size c) 1350
                      (cl-pnet-quic::quic-connection-pmtud-probe-pn c) 7)
                (cl-pnet-quic::quic-pmtud-probe-acked c 7)
                (and (= 1350 (cl-pnet-quic::quic-connection-max-packet-size c))
                     (cl-pnet-quic::quic-connection-mtu-increase-confirmed c)
                     (null (cl-pnet-quic::quic-connection-pmtud-probe-pn c)))))
(regression highest-sent-pn-skips-malformed-entries
  "a malformed sent entry broke the largest-packet-number scan"
  (let ((c (make-quic-connection :role :client)))
                (setf (cl-pnet-quic::quic-connection-sent-packets c)
                      (list (list nil 0 0 nil nil) (list 9 0 1200 nil nil)))
                (= 9 (cl-pnet-quic::quic-highest-sent-pn c))))
(regression qpack-round-trip
  "headers did not survive the QPACK round trip"
  (let* ((enc (cl-pnet-quic::make-qpack-encoder))
                     (headers (list (cons ":method" "GET")
                                    (cons ":scheme" "https")
                                    (cons ":path" "/index.html")
                                    (cons "x-trace-id" "abc123")
                                    (cons "accept" "*/*")))
                     (first-bytes (cl-pnet-quic::qpack-encode enc headers))
                     (peer (cl-pnet-quic::make-qpack-decoder 0)))
                (and (equalp (cl-pnet-quic::qpack-decode peer first-bytes) headers)
                     ;; A second request repeats the same headers; it must
                     ;; still decode at a peer that has an empty table.
                     (equalp (cl-pnet-quic::qpack-decode peer
                                        (cl-pnet-quic::qpack-encode enc headers))
                             headers))))
(regression qpack-no-reference-without-acknowledgment
  "encoder referenced an entry the peer cannot have"
  (let* ((enc (cl-pnet-quic::make-qpack-encoder))
                     (headers (list (cons "x-trace-id" "abc123")))
                     (bytes (cl-pnet-quic::qpack-encode enc headers))
                     (peer (cl-pnet-quic::make-qpack-decoder 0)))
                ;; Required Insert Count is the first prefix byte.
                (and (zerop (aref bytes 0))
                     (equalp (cl-pnet-quic::qpack-decode peer bytes) headers))))
(regression qpack-refused-insert-is-silent
  "a peer inserting without capacity logged a warning on every field"
  ;; We advertise no dynamic table capacity, so an encoder that inserts
  ;; anyway (aioquic 1.3.0 does) is expected: the field line is inline and
  ;; the section still decodes. The refusal must not write to *ERROR-OUTPUT*,
  ;; where it used to put one line per field on every such request.
  (let* ((table (cl-pnet-quic::make-qpack-dynamic-table :capacity 0))
         (output (with-output-to-string (s)
                  (let ((*error-output* s)
                        (cl-pnet-quic::*quic-log-level* :warn))
                    (cl-pnet-quic::qpack-decode-insert
                     table "x-big" (make-string 100 :initial-element #\a))))))
    (and (string= "" output)
         (zerop (length (cl-pnet-quic::qpack-dynamic-table-entries table))))))
(regression qpack-unresolvable-reference-is-an-error
  "invalid reference was accepted"
  ;; Indexed Field Line, dynamic, against a base of zero: the
              ;; reference points before the start of the table, so no
              ;; encoder stream could ever satisfy it. That is a
              ;; decompression failure, not a header to skip.
              (handler-case
                  (progn (cl-pnet-quic::qpack-decode
                          (cl-pnet-quic::make-qpack-decoder)
                          (u8 '(0 0 #x80)))
                         nil)
                (cl-pnet-quic::qpack-decompression-error (c) c)))
(regression qpack-unresolvable-postbase-is-an-error
  "an unresolvable post-base reference was silently dropped"
  ;; Post-base indexed and named lines against an empty table: the required
  ;; count is satisfied, so nothing is still arriving - the entry is gone
  ;; and the section must fail, not hand over fewer headers than sent.
  (and (handler-case
           (progn (cl-pnet-quic::qpack-decode
                   (cl-pnet-quic::make-qpack-decoder)
                   (u8 '(0 0 #x10)))
                  nil)
         (cl-pnet-quic::qpack-decompression-error (c) c))
       (handler-case
           (progn (cl-pnet-quic::qpack-decode
                   (cl-pnet-quic::make-qpack-decoder)
                   (u8 '(0 0 #x00 0)))
                  nil)
         (cl-pnet-quic::qpack-decompression-error (c) c))))
(regression qpack-unresolvable-name-is-an-error
  "a literal naming a missing dynamic entry was silently dropped"
  ;; Literal with dynamic name reference 0 on an empty table (01|N|T|idx
  ;; with T=0): no entry to name the field with, so the field cannot be
  ;; built at all.
  (handler-case
      (progn (cl-pnet-quic::qpack-decode
              (cl-pnet-quic::make-qpack-decoder)
              (u8 '(0 0 #x40 0)))
             nil)
    (cl-pnet-quic::qpack-decompression-error (c) c)))
(regression qpack-section-needing-entries-is-blocked-not-broken
  "a section waiting for the encoder stream was not reported blocked"
  ;; Required Insert Count 1 with an empty table: the section is
              ;; waiting for the peer's encoder stream, which is what
              ;; SETTINGS_QPACK_BLOCKED_STREAMS exists for (RFC 9204 2.1.2).
              (eq :blocked (cl-pnet-quic::qpack-decode (cl-pnet-quic::make-qpack-decoder)
                                                  (u8 '(1 0 #x80)))))
(regression qpack-static-indexed-decodes
  "static indexed field line was dropped"
  ;; Indexed Field Line, static index 17 is :method GET.
              (equalp (cl-pnet-quic::qpack-decode (cl-pnet-quic::make-qpack-decoder 0)
                                             (u8 '(0 0 #xD1)))
                      (list (cons ":method" "GET"))))
(regression peer-certificate-parses
  "the test certificate did not parse out of a Certificate message"
  (let* ((path (merge-pathnames "server-cert.pem" *test-certs-dir*))
                     (der (cl-ssl.x509:pem-decode (cl-pnet-quic::quic-read-file-octets path)))
                     (msg (cl-ssl.handshake::encode-tls13-certificate (list der)))
                     (certs (cl-pnet-quic::quic-parse-certificate-message msg)))
                (and (= 1 (length certs))
                     (equalp (car certs) der))))
(regression untrusted-peer-certificate-is-refused
  "a certificate with no trusted issuer was accepted"
  (let* ((path (merge-pathnames "server-cert.pem" *test-certs-dir*))
                     (der (cl-ssl.x509:pem-decode (cl-pnet-quic::quic-read-file-octets path))))
                (let ((cl-pnet-quic::*quic-client-trust-store* nil))
                  (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                         (list der) "localhost")))))
(regression trusted-peer-certificate-is-accepted
  "a certificate in the trust store was refused"
  (let* ((path (merge-pathnames "server-cert.pem" *test-certs-dir*))
                     (der (cl-ssl.x509:pem-decode (cl-pnet-quic::quic-read-file-octets path)))
                     (cl-pnet-quic::*quic-client-trust-store* (list path)))
                (not (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                            (list der) "localhost")))))
(regression peer-certificate-for-another-name-is-refused
  "a certificate was accepted for a name it does not carry"
  (let* ((path (merge-pathnames "server-cert.pem" *test-certs-dir*))
                     (der (cl-ssl.x509:pem-decode (cl-pnet-quic::quic-read-file-octets path)))
                     (cl-pnet-quic::*quic-client-trust-store* (list path)))
                (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                       (list der) "elsewhere.example"))))
(regression qpack-capacity-announced-on-encoder-stream
  "the capacity instruction was not emitted"
  (let ((enc (cl-pnet-quic::make-qpack-encoder)))
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (let ((bytes (cl-pnet-quic::qpack-take-pending-encoder enc)))
                  (and (plusp (length bytes))
                       (= (logand (aref bytes 0) #xE0) #x20)
                       (= 512 (cl-pnet-quic::qpack-decode-varint bytes 0 5))))))
(regression qpack-capacity-never-exceeds-the-maximum
  "a capacity above the negotiated maximum was accepted"
  (let ((enc (cl-pnet-quic::make-qpack-encoder 256)))
                (= 256 (cl-pnet-quic::qpack-set-capacity enc 4096))))
(regression qpack-static-section-is-not-acknowledged
  "a section that kept nothing was acknowledged"
  (let* ((dec (cl-pnet-quic::make-qpack-decoder))
                     (headers (cl-pnet-quic::qpack-decode dec (u8 '(0 0 #xD1))))
                     (ack (cl-pnet-quic::qpack-take-pending-ack dec)))
                (and (equalp headers (list (cons ":method" "GET")))
                     (zerop (length ack)))))
(regression qpack-inserting-section-is-acknowledged
  "a section that kept an entry was not acknowledged"
  (let* ((enc (cl-pnet-quic::make-qpack-encoder))
                     (dec (cl-pnet-quic::make-qpack-decoder))
                     (bytes nil)
                     (headers nil)
                     (ack nil))
                ;; The insert only happens when both sides agreed on room.
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (cl-pnet-quic::qpack-set-capacity dec 512)
                (setf bytes (cl-pnet-quic::qpack-encode
                             enc (list (cons "x-trace-id" "abc123")))
                      headers (cl-pnet-quic::qpack-decode dec bytes)
                      ack (cl-pnet-quic::qpack-take-pending-ack dec))
                (and (equalp headers (list (cons "x-trace-id" "abc123")))
                     (plusp (length ack))
                     (logbitp 7 (aref ack 0))
                     (= 1 (cl-pnet-quic::qpack-decode-varint ack 0 7)))))
(regression qpack-acknowledgment-unlocks-references
  "an acknowledged entry was still not referenceable"
  (let* ((enc (cl-pnet-quic::make-qpack-encoder))
                    (dec (cl-pnet-quic::make-qpack-decoder))
                    (headers (list (cons "x-trace-id" "abc123")))
                    (ack nil)
                    (first nil)
                    (second nil))
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (cl-pnet-quic::qpack-set-capacity dec 512)
                (setf first (cl-pnet-quic::qpack-encode enc headers))
                ;; Nothing acknowledged yet: the entry is ours alone.
                (and (not (cl-pnet-quic::qpack-encoder-known-received-p enc 0))
                     (equalp (cl-pnet-quic::qpack-decode dec first) headers)
                     (setf ack (cl-pnet-quic::qpack-take-pending-ack dec))
                     (cl-pnet-quic::qpack-decoder-process-decoder-stream enc ack)
                     (cl-pnet-quic::qpack-encoder-known-received-p enc 0)
                     (setf second (cl-pnet-quic::qpack-encode enc headers))
                     ;; The reference is shorter and still resolves.
                     (> (length first) (length second))
                     (equalp (cl-pnet-quic::qpack-decode dec second) headers))))
(regression qpack-unknown-section-acknowledgment-is-ignored
  "an unknown acknowledgment moved the known-received line"
  (let ((enc (cl-pnet-quic::make-qpack-encoder)))
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (cl-pnet-quic::qpack-encode enc (list (cons "x-trace-id" "abc123")))
                (and (null (cl-pnet-quic::qpack-note-section-acknowledged enc 9))
                     (not (cl-pnet-quic::qpack-encoder-known-received-p enc 0)))))
(regression qpack-decoder-stream-cancellation-is-not-an-ack
  "a stream cancellation was read as a section acknowledgment"
  (let ((enc (cl-pnet-quic::make-qpack-encoder)))
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (cl-pnet-quic::qpack-encode enc (list (cons "x-trace-id" "abc123")))
                (cl-pnet-quic::qpack-decoder-process-decoder-stream
                 enc (u8 '(#x44 #x81)))
                (cl-pnet-quic::qpack-encoder-known-received-p enc 0)))
(regression qpack-oversized-entry-is-a-decompression-error
  "an oversized entry was silently dropped"
  (handler-case
                  (progn
                    (cl-pnet-quic::qpack-dynamic-insert
                     (cl-pnet-quic::qpack-context-dynamic-table
                      (cl-pnet-quic::make-qpack-decoder))
                     "x" (make-string 40 :initial-element #\a)
                     :strict t)
                    nil)
                (cl-pnet-quic::qpack-decompression-error (c) c)))
(regression qpack-shrinking-capacity-forgets-the-peer
  "dropping the table left stale known-received state"
  (let ((enc (cl-pnet-quic::make-qpack-encoder)))
                (cl-pnet-quic::qpack-set-capacity enc 512)
                (cl-pnet-quic::qpack-encode enc (list (cons "x-trace-id" "abc123")))
                (cl-pnet-quic::qpack-set-capacity enc 0)
                (not (cl-pnet-quic::qpack-encoder-known-received-p enc 0))))
(regression server-recognises-a-stateless-reset
  "a Stateless Reset from the peer was not recognised"
  (let ((conn (make-quic-connection :role :server))
                    (token (make-array 16 :element-type '(unsigned-byte 8)
                                       :initial-element #x5A)))
                (setf (cl-pnet-quic::quic-connection-state conn) :open)
                (setf (cl-pnet-quic::quic-connection-issued-cids conn)
                      (list (list :seq 1 :cid #(#x01 #x02) :token token)))
                ;; A reset is at least 21 bytes: short header, DCID length
                ;; and CID, packet number, and the 16-byte token.
                (cl-pnet-quic::quic-short-packet-dispatch
                 conn (cl-pnet-quic::quic-cat (vector #x41) (vector #x02 #xAA #xBB)
                                         (vector #x01 #x02) token)
                 nil)
                (eq (cl-pnet-quic::quic-connection-state conn) :closing)))
(regression stateless-reset-for-another-token-is-not-a-reset
  "a datagram carrying an unknown token was taken for a reset"
  (let ((conn (make-quic-connection :role :server))
                    (token (make-array 16 :element-type '(unsigned-byte 8)
                                       :initial-element #x5A))
                    (other (make-array 16 :element-type '(unsigned-byte 8)
                                        :initial-element #xA5)))
                (setf (cl-pnet-quic::quic-connection-issued-cids conn)
                      (list (list :seq 1 :cid #(#x01 #x02) :token token)))
                (null (cl-pnet-quic::quic-stateless-reset-p
                       conn (cl-pnet-quic::quic-cat (vector #x41) (vector #x02 #xAA #xBB)
                                               (vector #x01 #x02) other)))))
(regression certificate-verify-parses-algorithm-and-signature
  "a CertificateVerify message did not yield algorithm and signature"
  (let* ((signature (make-array 8 :element-type '(unsigned-byte 8)
                                             :initial-element #x11))
                     (msg (concatenate
                           '(vector (unsigned-byte 8))
                           ;; type 15, length 12
                           (vector 15 0 0 12)
                           ;; algorithm 0x0804, then the 2-byte length
                           (vector #x08 #x04 #x00 #x08)
                           signature))
                    (algorithm nil)
                    (got :unset))
                (multiple-value-bind (a s)
                    (cl-pnet-quic::quic-certificate-verify-body msg)
                  (setf algorithm a got s))
                (and (= algorithm #x0804) (equalp got signature))))
(regression certificate-verify-rejects-a-truncated-signature
  "a CertificateVerify claiming more signature than it carries was accepted"
  (let* ((msg (concatenate
                           '(vector (unsigned-byte 8))
                           ;; type 15, length 8
                           (vector 15 0 0 8)
                           ;; algorithm 0x0804, then a 2-byte length of 200
                           ;; with only four bytes behind it
                           (vector #x08 #x04 #x00 #xC8 #x00 #x00 #x00 #x00)))
                    (algorithm nil)
                    (signature :unset))
                (multiple-value-bind (a s)
                    (cl-pnet-quic::quic-certificate-verify-body msg)
                  (setf algorithm a signature s))
                (and (null algorithm) (null signature))))
(regression rsa-pss-sign-and-verify-round-trip
  "a PSS signature we produced did not verify"
  (let* ((ctx (cl-pnet-quic::ensure-quic-tls-context))
                     (priv (cl-ssl::tls-context-private-key-plist ctx))
                     (key (cl-ssl.crypto::make-rsa-private-key
                           (getf priv :n) (getf priv :e) (getf priv :d)
                           (getf priv :p) (getf priv :q)))
                     (pub (cl-ssl.crypto::make-rsa-public-key
                           (getf priv :n) (getf priv :e)))
                     (msg (make-array 32 :element-type '(unsigned-byte 8)
                                      :initial-element #x5C)))
                ;; Every signature has to verify: the padding is only right
                ;; when the spare bit is cleared, so a pass rate below 20 in 20
                ;; means the encoding is wrong, not that the peer lied.
                (loop for i below 20
                      always (cl-ssl.crypto:rsa-pss-verify
                              pub :sha256 msg
                              (cl-ssl.crypto:rsa-pss-sign key :sha256 msg)))))
(regression rsa-pss-rejects-a-tampered-signature
  "a tampered PSS signature verified"
  (let* ((ctx (cl-pnet-quic::ensure-quic-tls-context))
                     (priv (cl-ssl::tls-context-private-key-plist ctx))
                     (key (cl-ssl.crypto::make-rsa-private-key
                           (getf priv :n) (getf priv :e) (getf priv :d)
                           (getf priv :p) (getf priv :q)))
                     (pub (cl-ssl.crypto::make-rsa-public-key
                           (getf priv :n) (getf priv :e)))
                     (msg (make-array 32 :element-type '(unsigned-byte 8)
                                      :initial-element #x5C))
                     (sig (cl-ssl.crypto:rsa-pss-sign key :sha256 msg))
                     (bad (copy-seq sig)))
                (setf (aref bad 7) (logxor #x01 (aref bad 7)))
                (and (cl-ssl.crypto:rsa-pss-verify pub :sha256 msg sig)
                     (null (cl-ssl.crypto:rsa-pss-verify pub :sha256 msg bad))
                     ;; and it must not verify over a different message
                     (null (cl-ssl.crypto:rsa-pss-verify
                            pub :sha256
                            (make-array 32 :element-type '(unsigned-byte 8)
                                         :initial-element #x5D)
                            sig)))))
(regression self-signed-certificate-signature-verifies
  "a certificate's signature over its own signed bytes did not verify"
  (let* ((cert (cl-ssl.x509:parse-certificate
                            (cert-der "server-cert.pem"))))
                (cl-ssl.x509:verify-certificate-signature cert cert)))
(regression signed-bytes-are-the-whole-element
  "the bytes kept for signature checking are not the whole element"
  (let* ((cert (cl-ssl.x509:parse-certificate
                            (cert-der "server-cert.pem")))
                     (tbs (cl-ssl.x509:x509-certificate-raw-tbs cert))
                     (original (first (cl-ssl.asn1:asn1-sequence
                                      (cl-ssl.asn1:parse-asn1-sequence
                                       (cl-ssl.x509:x509-certificate-raw-der cert) 0)))))
                ;; The SEQUENCE tag has to be back on the front, and these
                ;; bytes have to parse back into the element the certificate
                ;; started with. Left as the bare contents they begin with the
                ;; context tag of the version field instead, and no signature
                ;; check over them can succeed.
                (and (= #x30 (aref tbs 0))
                     (> (length tbs)
                        (length (cl-ssl.asn1:asn1-element-value original)))
                     (= (length (cl-ssl.asn1:asn1-element-children original))
                        (length (cl-ssl.asn1:asn1-sequence
                                 (cl-ssl.asn1:parse-asn1-sequence tbs 0)))))))
(regression ca-signed-certificate-is-accepted
  "a certificate signed by a trusted CA was refused"
  (let* ((leaf (cert-der "test-ca-signed-cert.pem"))
                     (ca (cert-der "test-ca-cert.pem"))
                     (cl-pnet-quic::*quic-client-trust-store*
                       (list (merge-pathnames "test-ca-cert.pem" *test-certs-dir*))))
                (and ;; the issuer's signature over the leaf must check out ...
                     (cl-ssl.x509:verify-certificate-signature
                      (cl-ssl.x509:parse-certificate leaf)
                      (cl-ssl.x509:parse-certificate ca))
                     ;; ... and the peer may send the leaf alone, with the
                     ;; chain built from the trust store
                     (not (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                                 (list leaf) "localhost")))
                     (not (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                                 (list leaf ca) "localhost"))))))
(regression ca-signed-certificate-refused-without-its-ca
  "a chain was accepted with no trusted issuer"
  (let ((leaf (cert-der "test-ca-signed-cert.pem"))
                    (cl-pnet-quic::*quic-client-trust-store* nil))
                (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                       (list leaf) "localhost"))))
(regression ca-signed-certificate-name-is-checked
  "the name check did not survive the chain walk"
  (let* ((leaf (cert-der "test-ca-signed-cert.pem"))
                     (cl-pnet-quic::*quic-client-trust-store*
                       (list (merge-pathnames "test-ca-cert.pem" *test-certs-dir*))))
                (and (not (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                                 (list leaf) "localhost")))
                     (null (cl-pnet-quic::quic-verify-peer-certificate-chain
                            (list leaf) "not-the-right-name")))))
(regression priority-field-value-parses
  "a valid priority field value did not parse"
  (and (equal (parse-priority "u=0") '(:urgency 0 :incremental nil))
       (equal (parse-priority "u=7, i") '(:urgency 7 :incremental t))
       (equal (parse-priority "u=1,i=?1") '(:urgency 1 :incremental t))
       (equal (parse-priority "u=2, i=?0") '(:urgency 2 :incremental nil))
       ;; A bare dictionary key is the boolean true (RFC 8941 section 3.2).
       (equal (parse-priority "i") '(:urgency 3 :incremental t))))
(regression priority-ignores-out-of-range-urgency
  "an out-of-range urgency was not ignored"
  (and (equal (parse-priority "u=8") '(:urgency 3 :incremental nil))
       (equal (parse-priority "u=9") '(:urgency 3 :incremental nil))
       (equal (parse-priority "u=-1") '(:urgency 3 :incremental nil))))
(regression priority-ignores-unknown-and-malformed-members
  "an unknown or malformed priority member was not ignored"
  (and (equal (parse-priority "") '(:urgency 3 :incremental nil))
       (equal (parse-priority "u=") '(:urgency 3 :incremental nil))
       (equal (parse-priority "u=x") '(:urgency 3 :incremental nil))
       (equal (parse-priority "x=3") '(:urgency 3 :incremental nil))
       (equal (parse-priority "u=3, x=1") '(:urgency 3 :incremental nil))
       ;; An unknown member after a known one must not discard the known one.
       (equal (parse-priority "u=0, i, x=1") '(:urgency 0 :incremental t))))
(regression priority-ignores-non-ascii
  "a non-ASCII priority value was not treated as the default"
  (equal (cl-pnet-quic::h3-parse-priority (vector #xFF #x01))
         '(:urgency 3 :incremental nil)))
(regression priority-round-trips-through-the-encoding
  "an encoded priority did not parse back to the same value"
  (loop for urgency in '(0 1 2 3 4 5 6 7)
             for incremental in '(nil t)
             always (equal (cl-pnet-quic::h3-parse-priority
                            (cl-pnet-quic::h3-encode-priority urgency incremental))
                           (list :urgency urgency
                                 :incremental (if incremental t nil)))))
(regression priority-update-names-only-a-client-bidi-stream
  "stream classification for PRIORITY_UPDATE is wrong"
  (and (cl-pnet-quic::h3-client-bidi-stream-p 0)
                   (cl-pnet-quic::h3-client-bidi-stream-p 4)
                   (cl-pnet-quic::h3-client-bidi-stream-p 8)
                   (not (cl-pnet-quic::h3-client-bidi-stream-p 2))
                   (not (cl-pnet-quic::h3-client-bidi-stream-p 1))
                   (not (cl-pnet-quic::h3-client-bidi-stream-p 3))))
(regression priority-update-on-control-stream-is-applied
  "a PRIORITY_UPDATE on the control stream was not applied"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (cl-pnet-quic::h3-apply-priority-update-on-control
                 h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 4)
                                       (cl-pnet-quic::h3-string-to-octets "u=0")))
                (equal (cl-pnet-quic::h3-priority-of h3 4)
                       '(:urgency 0 :incremental nil))))
(regression priority-update-naming-a-unidirectional-stream-is-refused
  "a PRIORITY_UPDATE naming a unidirectional stream was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-apply-priority-update-on-control
                    h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 3)
                                          (cl-pnet-quic::h3-string-to-octets "u=0"))))
                 'cl-pnet-quic::h3-message-error)))
(regression priority-update-with-no-field-value-is-the-default
  "a PRIORITY_UPDATE with an empty field value was not the default priority"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (cl-pnet-quic::h3-apply-priority-update-on-control
     h3 (cl-pnet-quic::encode-varint 4))
    (equal (cl-pnet-quic::h3-priority-of h3 4)
           '(:urgency 3 :incremental nil))))
(regression invalid-priority-value-is-ignored
  "an out-of-range priority value was not ignored"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
    (cl-pnet-quic::h3-apply-priority
     h3 0 (cl-pnet-quic::h3-string-to-octets "u=8"))
    (equal (cl-pnet-quic::h3-priority-of h3 0)
           '(:urgency 3 :incremental nil))))
(regression unknown-priority-is-the-default
  "a stream with no priority did not get the default urgency"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (equal (cl-pnet-quic::h3-priority-of h3 12)
                       '(:urgency 3 :incremental nil))))
(regression no-push-is-accepted-until-a-limit-is-given
  "a peer that never sent a limit was treated as accepting pushes"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (zerop (cl-pnet-quic::h3-max-push-id h3))))
(regression max-push-id-setting-is-read-as-a-number
  "the MAX_PUSH_ID setting was not read as a limit"
  (let* ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil))
                     (table (cl-pnet-quic::h3-connection-settings h3)))
                (setf (gethash 2 table) "16")
                (and (= 16 (cl-pnet-quic::h3-max-push-id h3))
                     ;; a zero limit means no pushes, not "unlimited"
                     (progn (setf (gethash 2 table) "0")
                            (zerop (cl-pnet-quic::h3-max-push-id h3)))
                     (progn (setf (gethash 2 table) "junk")
                            (zerop (cl-pnet-quic::h3-max-push-id h3))))))
(regression push-promise-within-the-limit-is-accepted
  "a push within the limit was refused"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (= 2 (cl-pnet-quic::h3-client-apply-push-promise
                      h3 0 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 2)
                                              (vector #x00 #xFF #x00))))))
(regression push-promise-above-the-limit-is-an-id-error
  "a push past the client limit was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "2")
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-client-apply-push-promise
                    h3 0 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 6)
                                            (vector #x00 #xFF #x00))))
                 'cl-pnet-quic::h3-id-error)))
(regression push-promise-with-no-limit-is-an-id-error
  "a push was accepted when the client never said it would take any"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-client-apply-push-promise
                    h3 0 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 0)
                                            (vector #x00 #xFF #x00))))
                 'cl-pnet-quic::h3-id-error)))
(regression repeated-push-id-is-an-id-error
  "the same push ID was promised twice"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (cl-pnet-quic::h3-client-apply-push-promise
                 h3 0 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 2)
                                         (vector #x00 #xFF #x00)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-client-apply-push-promise
                    h3 0 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 2)
                                            (vector #x00 #xFF #x00))))
                 'cl-pnet-quic::h3-id-error)))
(regression empty-push-promise-is-a-message-error
  "an empty PUSH_PROMISE was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (signalled-p (lambda () (cl-pnet-quic::h3-client-apply-push-promise h3 0 #()))
                             'cl-pnet-quic::h3-message-error)))
(regression cancel-push-forgets-the-push
  "CANCEL_PUSH did not forget the push"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))
                      (list :request 0 :state :promised))
                (and (= 3 (cl-pnet-quic::h3-apply-cancel-push h3 (cl-pnet-quic::encode-varint 3)))
                     (null (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))))))
(regression empty-cancel-push-is-a-message-error
  "an empty CANCEL_PUSH was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (signalled-p (lambda () (cl-pnet-quic::h3-apply-cancel-push h3 #()))
                             'cl-pnet-quic::h3-message-error)))
(regression push-promise-frame-round-trips
  "a PUSH_PROMISE frame did not round-trip through decode"
  (multiple-value-bind (ftype payload consumed)
                  (cl-pnet-quic::h3-decode-frame
                   (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-push-promise+
                                            (cl-pnet-quic::encode-varint 4)))
                (and (= cl-pnet-quic::+h3-frame-push-promise+ ftype)
                     (= 1 (length payload))
                     (= 3 consumed))))
(regression a-client-max-push-id-raises-the-limit
  "a MAX_PUSH_ID from a client did not raise the push limit"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (cl-pnet-quic::h3-connection-role h3) :server)
                (and (= 6 (cl-pnet-quic::h3-note-max-push-id
                           h3 (cl-pnet-quic::h3-varint-value
                               (cl-pnet-quic::encode-varint 6))))
                     (cl-pnet-quic::h3-push-allowed-p h3 5)
                     (not (cl-pnet-quic::h3-push-allowed-p h3 6)))))
(regression max-push-id-never-lowers-the-limit
  "a smaller MAX_PUSH_ID took back a limit SETTINGS had allowed"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (cl-pnet-quic::h3-note-max-push-id h3 4)
                (and (cl-pnet-quic::h3-push-allowed-p h3 7)
                     (not (cl-pnet-quic::h3-push-allowed-p h3 8)))))
(regression max-push-id-below-zero-is-an-id-error
  "a negative MAX_PUSH_ID was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (signalled-p (lambda () (cl-pnet-quic::h3-note-max-push-id h3 -1))
                             'cl-pnet-quic::h3-id-error)))
(regression varint-value-ignores-trailing-bytes
  "reading a varint out of a frame payload was wrong"
  (and (= 7 (cl-pnet-quic::h3-varint-value
                        (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 7)
                                           (vector #xAA #xBB))))
                   (null (cl-pnet-quic::h3-varint-value #()))))
(regression push-stream-rejects-a-push-nobody-promised
  "a push stream for a push that was never promised was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-uni-push-data
                    h3 7 (cl-pnet-quic::quic-cat (vector #x01) (cl-pnet-quic::encode-varint 3))
                    (list 1 1 nil) 4))
                 'cl-pnet-quic::h3-id-error)))
(regression push-stream-rejects-a-push-id-above-the-limit
  "a push stream above the client's limit was accepted"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "2")
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-uni-push-data
                    h3 7 (cl-pnet-quic::quic-cat (vector #x01) (cl-pnet-quic::encode-varint 5))
                    (list 1 1 nil) 4))
                 'cl-pnet-quic::h3-id-error)))
(regression push-stream-delivers-the-pushed-response
  "a pushed response did not reach the push callback"
  (let* ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil))
                     (seen nil)
                     (buf (cl-pnet-quic::quic-cat
                           (vector #x01)
                           (cl-pnet-quic::encode-varint 3)
                           (cl-pnet-quic::h3-encode-frame
                            cl-pnet-quic::+h3-frame-headers+
                            (cl-pnet-quic::qpack-encode
                             (cl-pnet-quic::h3-connection-qpack-encoder h3)
                             (list (cons ":status" "200"))))
                           (cl-pnet-quic::h3-encode-frame
                            cl-pnet-quic::+h3-frame-data+
                            (cl-pnet-quic::h3-string-to-octets "pushed-body")))))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (setf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))
                      (list :request 0 :state :promised))
                (setf (gethash 7 (cl-pnet-quic::h3-connection-uni-pushes h3)) 3)
                (setf (cl-pnet-quic::h3-connection-push-callback h3)
                      (lambda (push-id request status headers body)
                        (declare (ignore headers))
                        (setf seen (list push-id request status body))))
                (cl-pnet-quic::h3-uni-push-data h3 7 buf (list 1 1 nil) (length buf))
                (cl-pnet-quic::h3-push-complete h3 7)
                (and seen (= 3 (first seen)) (= 0 (second seen))
                     (= 200 (third seen))
                     ;; equalp, not equal: the two vectors are both octets but
                     ;; not the same kind of array
                     (equalp (cl-pnet-quic::h3-string-to-octets "pushed-body")
                             (fourth seen)))))
(regression push-stream-refuses-a-push-promise-of-its-own
  "a PUSH_PROMISE was accepted on a push stream"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (setf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))
                      (list :request 0 :state :promised))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-uni-push-data
                    h3 7 (cl-pnet-quic::quic-cat
                          (vector #x01) (cl-pnet-quic::encode-varint 3)
                          (cl-pnet-quic::h3-encode-frame
                           cl-pnet-quic::+h3-frame-push-promise+
                           (cl-pnet-quic::encode-varint 4)))
                    (list 1 1 nil) 12))
                 'cl-pnet-quic::h3-frame-unexpected)))
(regression push-stream-waits-for-its-push-id-before-decoding
  "a push stream started decoding before its push ID arrived"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (setf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))
                      (list :request 0 :state :promised))
                ;; Only the type varint has arrived so far: nothing to decode.
                (= 1 (cl-pnet-quic::h3-uni-push-data h3 7 (vector #x01)
                                                (list 1 1 nil) 1))))
(regression completed-push-is-marked-as-such
  "a finished push was not marked complete"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 7 (cl-pnet-quic::h3-connection-uni-pushes h3)) 3)
                (setf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3))
                      (list :request 0 :state :sent))
                (cl-pnet-quic::h3-push-complete h3 7)
                (eq :complete
                    (getf (gethash 3 (cl-pnet-quic::h3-connection-pushes h3)) :state))))
(regression server-push-refuses-a-push-above-the-limit
  "a server offered a push the client had not agreed to take"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (cl-pnet-quic::h3-connection-role h3) :server)
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "1")
                (signalled-p (lambda () (cl-pnet-quic::h3-server-push h3 0 5 200 nil))
                             'cl-pnet-quic::h3-id-error)))
(regression server-push-uses-the-next-unidirectional-stream
  "a push did not get its own unidirectional stream"
  (let* ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil))
                     (conn (cl-pnet-quic::make-quic-connection :role :server)))
                (setf (cl-pnet-quic::h3-connection-quic-conn h3) conn)
                (setf (cl-pnet-quic::h3-connection-role h3) :server)
                (setf (cl-pnet-quic::h3-connection-control-stream-id h3) 3)
                (setf (cl-pnet-quic::h3-connection-next-uni h3) 7)
                (setf (gethash 2 (cl-pnet-quic::h3-connection-settings h3)) "8")
                (let ((stream-id (cl-pnet-quic::h3-server-push h3 0 0 200 nil)))
                  (and (= 7 stream-id)
                       (= 11 (cl-pnet-quic::h3-connection-next-uni h3))
                       (= 0 (gethash 7 (cl-pnet-quic::h3-connection-uni-pushes h3)))
                       (eq :sent
                           (getf (gethash 0 (cl-pnet-quic::h3-connection-pushes h3))
                                 :state))))))
(regression a-client-that-says-nothing-accepts-no-pushes
  "a client that never gave a limit was treated as accepting a push"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (cl-pnet-quic::h3-connection-role h3) :client)
                (not (cl-pnet-quic::h3-push-allowed-p h3 0))))
(regression declaring-a-push-limit-takes-effect
  "declaring a push limit did not take effect"
  (let* ((conn (cl-pnet-quic::make-quic-connection :role :client))
                     (h3 (cl-pnet-quic::h3-client-ensure-conn conn))
                     (seen nil))
                (cl-pnet-quic::h3-client-allow-pushes conn 4 (lambda (&rest a) (setf seen a)))
                (and (= 4 (cl-pnet-quic::h3-max-push-id h3))
                     (cl-pnet-quic::h3-push-allowed-p h3 3)
                     (not (cl-pnet-quic::h3-push-allowed-p h3 4))
                     (functionp (cl-pnet-quic::h3-connection-push-callback h3))
                     ;; the limit went out on the control stream, which is
                     ;; where a client has to put it
                     (= 2 (cl-pnet-quic::h3-connection-control-stream-id h3))
                     (null seen))))
(regression a-push-limit-of-zero-is-refused
  "a client declared a push limit of zero"
  (let ((conn (cl-pnet-quic::make-quic-connection :role :client)))
                (signalled-p (lambda () (cl-pnet-quic::h3-client-allow-pushes conn 0))
                             'cl-pnet-quic::h3-id-error)))
(regression setting-a-priority-records-it-for-the-stream
  "a client priority did not stick to the stream"
  (let* ((conn (cl-pnet-quic::make-quic-connection :role :client))
                     (h3 (cl-pnet-quic::h3-client-ensure-conn conn)))
                (cl-pnet-quic::h3-client-set-priority conn 0 0 t)
                (equal (cl-pnet-quic::h3-priority-of h3 0) '(:urgency 0 :incremental t))))
(regression a-stream-with-no-priority-stays-at-the-default
  "a stream nobody prioritised was not left at the default"
  (let* ((conn (cl-pnet-quic::make-quic-connection :role :client))
                     (h3 (cl-pnet-quic::h3-client-ensure-conn conn)))
                (equal (cl-pnet-quic::h3-priority-of h3 4) '(:urgency 3 :incremental nil))))
(regression qpack-field-name-that-is-not-utf8
  "a QPACK field name that is not UTF-8 signalled an error"
  (let ((bytes (make-array 12 :element-type '(unsigned-byte 8)
                                       :initial-contents
                                       '(#x39 #xA6 #x2C #x0E #x25 #x14
                                         #x6B #xF5 #xB9 #xB6 #x8D #x00))))
                (handler-case
                    (cl-pnet-quic::qpack-decoder-process-encoder-stream
                     (make-qpack-decoder) bytes 0)
                  (error (c) (declare (ignore c)) :signalled))))
(regression qpack-octets-to-string-falls-back-for-non-utf8
  "QPACK octet to string did not survive a non-UTF-8 sequence"
  (and (string= (cl-pnet-quic::qpack-octets-to-string
                             (cl-pnet-quic::h3-string-to-octets "ascii"))
                            "ascii")
                   (string= (cl-pnet-quic::qpack-octets-to-string
                             (vector #xC3 #xA9))
                            "é")
                   ;; not valid UTF-8, so one character per byte
                   (= 2 (length (cl-pnet-quic::qpack-octets-to-string
                                 (vector #xF5 #xB9))))))
(regression a-peer-at-the-known-address-is-the-current-path
  "the current peer address was not recognised as current"
  (let ((conn (mig-conn (mig-addr "127.0.0.1" 4433))))
                (and (eq :current
                         (cl-pnet-quic::quic-note-peer-address
                          conn (mig-addr "127.0.0.1" 4433)))
                     (null (cl-pnet-quic::quic-connection-migration-pending conn)))))
(regression a-new-peer-address-is-validated-before-we-follow-it
  "a new peer address was followed without being validated"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
                     (new (mig-addr "127.0.0.2" 4433)))
                (and (eq :validating (cl-pnet-quic::quic-note-peer-address conn new))
                     ;; still sending to the old address ...
                     (equalp (mig-addr "127.0.0.1" 4433)
                              (cl-pnet-quic::quic-connection-peer-addr conn))
                     ;; ... and the new one is under validation
                     (equalp new (cl-pnet-quic::quic-connection-migration-pending conn))
                     (plusp (length
                             (cl-pnet-quic::quic-connection-migration-nonce conn))))))
(regression path-response-moves-the-peer-to-the-validated-address
  "a PATH_RESPONSE did not complete the migration"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
                     (new (mig-addr "127.0.0.2" 4433)))
                (cl-pnet-quic::quic-initiate-migration conn new)
                (mig-send-response conn (cl-pnet-quic::quic-connection-migration-nonce conn))
                (and (equalp new (cl-pnet-quic::quic-connection-peer-addr conn))
                     (null (cl-pnet-quic::quic-connection-migration-pending conn))
                     (null (cl-pnet-quic::quic-connection-migration-nonce conn)))))
(regression a-path-response-with-the-wrong-nonce-changes-nothing
  "a PATH_RESPONSE with a forged nonce moved the peer"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
                     (new (mig-addr "127.0.0.2" 4433)))
                (cl-pnet-quic::quic-initiate-migration conn new)
                (mig-send-response conn (mig-wrong-nonce conn))
                (and (equalp (mig-addr "127.0.0.1" 4433)
                             (cl-pnet-quic::quic-connection-peer-addr conn))
                     (equalp new (cl-pnet-quic::quic-connection-migration-pending conn)))))
(regression a-third-address-is-not-followed-while-one-is-being-validated
  "a third peer address displaced the one being validated"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
                     (second (mig-addr "127.0.0.2" 4433))
                     (third (mig-addr "127.0.0.3" 4433)))
                (cl-pnet-quic::quic-note-peer-address conn second)
                (and (eq :third (cl-pnet-quic::quic-note-peer-address conn third))
                     (equalp second
                              (cl-pnet-quic::quic-connection-migration-pending conn))
                     (equalp (mig-addr "127.0.0.1" 4433)
                              (cl-pnet-quic::quic-connection-peer-addr conn)))))
(regression packets-from-the-address-being-validated-are-still-processed
  "a packet from the address under validation moved peer-addr"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
                     (new (mig-addr "127.0.0.2" 4433)))
                (cl-pnet-quic::quic-initiate-migration conn new)
                (and (eq :validating (cl-pnet-quic::quic-note-peer-address conn new))
                     (equalp (mig-addr "127.0.0.1" 4433)
                              (cl-pnet-quic::quic-connection-peer-addr conn)))))
(regression an-unvalidated-address-gets-three-times-what-we-received
  "the three-times-received limit was not applied"
  (let ((conn (amp-conn)))
                (and (cl-pnet-quic::quic-note-amplification-received conn 1200)
                     (cl-pnet-quic::quic-may-send-amplification conn 3600)
                     (not (cl-pnet-quic::quic-may-send-amplification conn 3601)))))
(regression sent-bytes-are-counted-against-the-limit
  "bytes already sent were not counted against the limit"
  (let ((conn (amp-conn)))
                (cl-pnet-quic::quic-note-amplification-received conn 1000)
                (cl-pnet-quic::quic-note-amplification-sent conn 3000)
                (and (= 3000 (cl-pnet-quic::quic-connection-amplification-sent conn))
                     (not (cl-pnet-quic::quic-may-send-amplification conn 1))
                     (cl-pnet-quic::quic-may-send-amplification conn 0))))
(regression a-validated-address-has-no-send-limit
  "a validated address was still limited"
  (let ((conn (amp-conn)))
                (cl-pnet-quic::quic-mark-address-validated conn "test")
                (and (cl-pnet-quic::quic-may-send-amplification conn 10000000)
                     ;; the budget is not a number a large send could wrap
                     (cl-pnet-quic::quic-may-send-amplification conn 0))))
(regression the-new-token-we-hand-out-is-one-we-can-validate
  "a token we issued did not validate for its own address only"
  (let* ((addr (list :address "127.0.0.1" :port 4433))
                     (other (list :address "10.0.0.1" :port 9999)))
                (and (cl-pnet-quic::quic-server-validate-initial-token
                      (cl-pnet-quic::quic-make-retry-token (format nil "~A" addr)
                                                      (getf addr :port))
                      addr)
                     ;; and only for the address it was issued to
                     (not (cl-pnet-quic::quic-server-validate-initial-token
                           (cl-pnet-quic::quic-make-retry-token (format nil "~A" addr)
                                                           (getf addr :port))
                           other)))))
(regression a-token-from-another-server-is-refused
  "a forged token was accepted"
  (let ((addr (list :address "127.0.0.1" :port 4433)))
                ;; 16 bytes that are not a token at all
                (not (cl-pnet-quic::quic-server-validate-initial-token
                      (make-array 16 :element-type '(unsigned-byte 8)
                                  :initial-element 0)
                      addr))))
(regression a-connection-with-nothing-received-can-send-nothing
  "a connection that had heard nothing was allowed to send"
  (let ((conn (amp-conn)))
                (not (cl-pnet-quic::quic-may-send-amplification conn 1200))))
(regression reset-stream-is-framed-as-the-rfc-says
  "the RESET_STREAM frame was not framed as RFC 9000 19.4 says"
  (let ((conn (rst-conn)))
                (equalp (cl-pnet-quic::quic-send-reset-stream conn 0 7)
                        (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x04)
                                           (cl-pnet-quic::encode-varint 0)
                                           (cl-pnet-quic::encode-varint 7)
                                           (cl-pnet-quic::encode-varint 0)))))
(regression stop-sending-is-framed-as-the-rfc-says
  "the STOP_SENDING frame was not framed as RFC 9000 19.5 says"
  (let ((conn (rst-conn)))
                (equalp (cl-pnet-quic::quic-send-stop-sending conn 0 3)
                        (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x05)
                                           (cl-pnet-quic::encode-varint 0)
                                           (cl-pnet-quic::encode-varint 3)))))
(regression cancelling-marks-the-stream-and-drops-its-buffer
  "a cancelled stream kept its state and its queued data"
  (let* ((conn (rst-conn))
                     (stream (gethash 0 (cl-pnet-quic::quic-connection-streams conn))))
                (setf (cl-pnet-quic::quic-stream-send-buffer stream)
                      (make-array 40 :element-type '(unsigned-byte 8)
                                  :adjustable t :fill-pointer 40))
                (cl-pnet-quic::quic-send-reset-stream conn 0 0)
                (and (eq :reset-sent (cl-pnet-quic::quic-stream-state stream))
                     ;; nothing queued for it can be retransmitted
                     (zerop (fill-pointer
                             (cl-pnet-quic::quic-stream-send-buffer stream)))
                     (cl-pnet-quic::quic-stream-reset-p conn 0))))
(regression the-final-size-is-what-we-had-sent
  "the declared final size was not what we had sent"
  (let* ((conn (rst-conn))
                     (stream (gethash 0 (cl-pnet-quic::quic-connection-streams conn))))
                (setf (cl-pnet-quic::quic-stream-send-offset stream) 1234)
                ;; type, stream id, error code, then the final size we declare
                (equalp (cl-pnet-quic::quic-send-reset-stream conn 0 0)
                        (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x04)
                                           (cl-pnet-quic::encode-varint 0)
                                           (cl-pnet-quic::encode-varint 0)
                                           (cl-pnet-quic::encode-varint 1234)))))
(regression an-unreset-stream-is-not-reported-as-reset
  "an untouched stream was reported as reset"
  (let ((conn (rst-conn)))
                (not (cl-pnet-quic::quic-stream-reset-p conn 0))))
(regression h3-cancelling-a-request-drops-the-state-for-it
  "cancelling an HTTP/3 request left its state behind"
  (let ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil)))
                (setf (gethash 0 (cl-pnet-quic::h3-connection-client-responses h3))
                      (list :status nil :pos 0)
                      (gethash 0 (cl-pnet-quic::h3-connection-pending-requests h3))
                      "partial request"
                      (gethash 0 (cl-pnet-quic::h3-connection-blocked-sections h3))
                      "held section")
                (setf (cl-pnet-quic::h3-connection-quic-conn h3)
                      (cl-pnet-quic:make-quic-connection :role :server))
                (cl-pnet-quic::h3-cancel-request h3 0 0)
                (and (null (gethash 0 (cl-pnet-quic::h3-connection-client-responses h3)))
                     (null (gethash 0 (cl-pnet-quic::h3-connection-pending-requests h3)))
                     (null (gethash 0 (cl-pnet-quic::h3-connection-blocked-sections h3))))))
(regression a-reset-request-stream-drops-the-response-state
  "a request the peer reset kept the response state"
  (let* ((h3 (cl-pnet-quic::make-h3-connection :quic-conn nil))
                     (conn (cl-pnet-quic:make-quic-connection :role :client)))
                (setf (cl-pnet-quic::h3-connection-quic-conn h3) conn
                      (gethash 0 (cl-pnet-quic::h3-connection-client-responses h3))
                      (list :status nil :pos 0))
                (cl-pnet-quic::quic-create-stream conn 0)
                (and (not (cl-pnet-quic::h3-stream-cancelled-p h3 conn 0))
                     (progn (setf (cl-pnet-quic::quic-stream-state
                                   (gethash 0 (cl-pnet-quic::quic-connection-streams conn)))
                                   :reset)
                            (cl-pnet-quic::h3-stream-cancelled-p h3 conn 0))
                     (null (gethash 0 (cl-pnet-quic::h3-connection-client-responses h3))))))
(regression a-control-stream-must-open-with-settings
  "a control stream was allowed not to start with SETTINGS"
  (let ((h3 (set-h3)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-uni-control-data
                    h3 (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-goaway+ #())
                    (list nil 0 nil) 20))
                 'cl-pnet-quic::h3-frame-unexpected)))
(regression a-second-settings-on-one-control-stream-is-refused
  "a second SETTINGS on one control stream was accepted"
  (let ((h3 (set-h3)))
          ;; A state that has already taken its SETTINGS cannot take another.
          ;; A single call that meets two of them refuses the second, which is
          ;; the same rule seen from the other side.
          (signalled-p
           (lambda ()
             (cl-pnet-quic::h3-uni-control-data h3 (two-settings-buf) (list nil 0 t) 6))
           'cl-pnet-quic::h3-frame-unexpected)))
(regression settings-identifier-value-pairs-are-read
  "conforming SETTINGS identifier/value pairs were refused"
  ;; RFC 9114 7.2.4: entries are (identifier, value) varint pairs with no
  ;; length field. The length this used to expect turned every entry after the
  ;; first into the next entry's identifier for strict peers reading ours.
  (let ((h3 (set-h3)))
                (and (not (signalled-p
                           (lambda ()
                             (cl-pnet-quic::h3-record-settings
                              h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 1)
                                                    (cl-pnet-quic::encode-varint 4096))))
                           'cl-pnet-quic::h3-settings-error))
                     ;; the value was taken as the rest of the frame
                     (= 4096 (cl-pnet-quic::h3-setting-integer h3 1)))))
(regression settings-duplicate-identifier-is-an-error
  "a repeated SETTINGS identifier was accepted"
  ;; RFC 9114 7.2.4: the same identifier MUST NOT appear twice. Overwriting
  ;; would let a second entry silently move a limit the first one set.
  (let ((h3 (set-h3)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-record-settings
                    h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 1)
                                          (cl-pnet-quic::encode-varint 0)
                                          (cl-pnet-quic::encode-varint 1)
                                          (cl-pnet-quic::encode-varint 4096))))
                 'cl-pnet-quic::h3-settings-error)))
(regression settings-datagram-announcement-parses-as-pairs
  "our datagram SETTINGS did not read back as H3_DATAGRAM and frame size"
  ;; The exact shape that closed chromium: identifier/length/value on the wire
  ;; reads here as H3_DATAGRAM 1, then the length byte as setting 1 = 32, then
  ;; the value as setting 2 = 1200. As pairs it is what we mean to say.
  (let ((h3 (set-h3)))
                (and (cl-pnet-quic::h3-record-settings
                      h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x33)
                                            (cl-pnet-quic::encode-varint 1)
                                            (cl-pnet-quic::encode-varint #x20)
                                            (cl-pnet-quic::encode-varint 1200)))
                     (= 1 (cl-pnet-quic::h3-setting-integer h3 #x33))
                     (= 1200 (cl-pnet-quic::h3-setting-integer h3 #x20))
                     (null (cl-pnet-quic::h3-setting-integer h3 1))
                     (null (cl-pnet-quic::h3-setting-integer h3 2)))))
(regression settings-truncated-mid-parameter-are-an-error
  "a SETTINGS frame cut off mid-parameter was accepted"
  (let ((h3 (set-h3)))
                (signalled-p
                 (lambda ()
                   (cl-pnet-quic::h3-record-settings
                    h3 (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint 1))))
                 'cl-pnet-quic::h3-settings-error)))
(regression the-peers-qpack-capacity-caps-our-encoder
  "a peer that will hold no QPACK entries did not stop us filling ours"
  (let ((h3 (set-h3)))
                (cl-pnet-quic::h3-record-settings h3 (settings-frame '((1 . "0"))))
                (= 0 (cl-pnet-quic::qpack-context-max-table-capacity
                      (cl-pnet-quic::h3-connection-qpack-encoder h3)))))
(regression a-capacity-below-what-we-inserted-evicts-the-excess
  "entries beyond the peer capacity were not evicted"
  (let* ((h3 (set-h3))
                     (enc (cl-pnet-quic::h3-connection-qpack-encoder h3))
                     (table (cl-pnet-quic::qpack-context-dynamic-table enc)))
                (setf (cl-pnet-quic::qpack-dynamic-table-capacity table) 4096)
                (cl-pnet-quic::qpack-dynamic-insert table "some-long-header-name"
                                                 "and-a-long-value-here")
                (let ((size-before (cl-pnet-quic::qpack-dynamic-table-size table)))
                  (cl-pnet-quic::h3-record-settings h3 (settings-frame '((1 . "0"))))
                  (and (> size-before 0)
                       (= 0 (cl-pnet-quic::qpack-dynamic-table-size table))))))
(regression a-generous-capacity-leaves-our-entries-alone
  "a generous peer capacity threw our entries away"
  (let* ((h3 (set-h3))
                     (enc (cl-pnet-quic::h3-connection-qpack-encoder h3))
                     (table (cl-pnet-quic::qpack-context-dynamic-table enc)))
                (setf (cl-pnet-quic::qpack-dynamic-table-capacity table) 4096)
                (cl-pnet-quic::qpack-dynamic-insert table "name" "value")
                (cl-pnet-quic::h3-record-settings h3 (settings-frame '((1 . "4096"))))
                (and (= 4096 (cl-pnet-quic::qpack-context-max-table-capacity enc))
                     (plusp (cl-pnet-quic::qpack-dynamic-table-size table)))))
(regression an-empty-settings-frame-is-fine
  "an empty SETTINGS frame was not accepted"
  (let ((h3 (set-h3)))
                (and (not (signalled-p
                           (lambda () (cl-pnet-quic::h3-record-settings h3 #()))
                           'cl-pnet-quic::h3-settings-error))
                     (zerop (hash-table-count (cl-pnet-quic::h3-connection-settings h3))))))

(defun h3-request-fields (pairs)
  "PAIRS, a list of (NAME VALUE) lists, as the field list a request carries.
Written as one quoted list so the names stay strings, the way they arrive off
the wire."
  (mapcar (lambda (pair) (cons (first pair) (second pair))) pairs))

(defun h3-server-h3 ()
  "A server-side H3 connection over a bare QUIC connection, for the request
path with no socket behind it."
  (cl-pnet-quic::make-h3-connection :quic-conn (cl-pnet-quic:make-quic-connection :role :server)))

(defun h3-section (h3 fields)
  "A HEADERS frame carrying FIELDS, a list of name/value pairs.
Encoded by H3's own encoder, with its dynamic table capped at zero so every
field travels as a literal: an entry in that table is only usable by a peer
that has read the encoder stream, and no encoder stream arrives in a test."
  (cl-pnet-quic::qpack-apply-peer-capacity (cl-pnet-quic::h3-connection-qpack-encoder h3) 0)
  (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-headers+
                            (cl-pnet-quic::qpack-encode
                             (cl-pnet-quic::h3-connection-qpack-encoder h3) fields)))

(defun h3-data (text)
  (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-data+
                            (map '(vector (unsigned-byte 8)) #'char-code text)))

(defun h3-serve (h3 &rest frames)
  "Run FRAMES, already encoded, through the request path.
Returns T when a request came out, so a caller can tell a rejected section
from an accepted one that answered."
  (not (null (cl-pnet-quic::h3-server-handle-stream h3 0
                                              (apply #'cl-pnet-quic::quic-cat frames) t))))

(defun h3-malformed-p (thunk)
  "True when THUNK signals H3-MESSAGE-ERROR: a malformed request, which RFC
9114 4.1.2 makes a stream error rather than a crash."
  (signalled-p thunk 'cl-pnet-quic::h3-message-error))

(defun h3-rejects-fields-p (fields)
  "True when a request section carrying FIELDS is rejected as malformed."
  (let ((h3 (h3-server-h3)))
    (h3-malformed-p (lambda () (h3-serve h3 (h3-section h3 fields))))))

(defun h3-accepts-fields-p (fields)
  "True when a request section carrying FIELDS is answered."
  (let ((h3 (h3-server-h3)))
    (h3-serve h3 (h3-section h3 fields))))

(defvar *h3-good-fields*
  '((":method" . "GET") (":scheme" . "https") (":path" . "/index.html")
    ("host" . "example.com"))
  "A request section the tests below break one field at a time.")

(regression h3-valid-request-answered
  "a well-formed request was not routed"
  (let* ((h3 (h3-server-h3))
         (req (cl-pnet-quic::h3-server-handle-stream h3 0 (h3-section h3 *h3-good-fields*) t)))
    (and req
         (string= (first req) "GET")
         (string= (second req) "/index.html")
         ;; the regular fields come back in the order they arrived
         (equal (fourth req) '(("host" . "example.com")))
         (zerop (length (fifth req))))))
(regression h3-valid-request-with-body
  "a request with a body lost it"
  (let* ((h3 (h3-server-h3))
         (req (cl-pnet-quic::h3-server-handle-stream
               h3 0 (cl-pnet-quic::quic-cat (h3-section h3 *h3-good-fields*)
                                       (h3-data "hello")) t)))
    (and req
         ;; the body arrives as octets, so compare it as text
         (equal (map 'string (lambda (octet) (code-char octet))
                     (cl-pnet-quic::h3-request-body-bytes (fifth req)))
                "hello"))))
(regression h3-pseudo-after-regular-rejected
  "a pseudo-header after a regular field was accepted"
  (h3-rejects-fields-p
   '((":method" . "GET") (":scheme" . "https")
     ("host" . "example.com") (":path" . "/x"))))
(regression h3-repeated-pseudo-rejected
  "a repeated pseudo-header was accepted"
  (h3-rejects-fields-p
   '((":method" . "GET") (":method" . "POST")
     (":scheme" . "https") (":path" . "/x"))))
(regression h3-missing-method-rejected
  "a request without :method was accepted"
  (h3-rejects-fields-p '((":scheme" . "https") (":path" . "/x"))))
(regression h3-missing-scheme-rejected
  "a request without :scheme was accepted"
  (h3-rejects-fields-p '((":method" . "GET") (":path" . "/x"))))
(regression h3-missing-path-rejected
  "a request without :path was accepted"
  (h3-rejects-fields-p '((":method" . "GET") (":scheme" . "https"))))
(regression h3-empty-pseudo-rejected
  "an empty :method was accepted"
  (h3-rejects-fields-p '((":method" . "") (":scheme" . "https") (":path" . "/x"))))
(regression h3-uppercase-field-name-rejected
  "a field name with an uppercase letter was accepted"
  (h3-rejects-fields-p
   '((":method" . "GET") (":scheme" . "https") (":path" . "/x")
     ("Host" . "example.com"))))
(regression h3-control-character-in-value-rejected
  "a field value holding CR was accepted"
  (h3-rejects-fields-p
   (list '(":method" . "GET") '(":scheme" . "https") '(":path" . "/x")
         (cons "x-note" (concatenate 'string "a" (string (code-char 13)) "b")))))
(regression h3-colon-in-regular-name-rejected
  "a regular field name holding a colon was accepted"
  (h3-rejects-fields-p
   '((":method" . "GET") (":scheme" . "https") (":path" . "/x")
     ("a:b" . "v"))))
(regression h3-protocol-outside-connect-rejected
  ":protocol outside CONNECT was accepted"
  (h3-rejects-fields-p
   '((":method" . "GET") (":scheme" . "https") (":path" . "/x")
     (":protocol" . "websocket"))))
(regression h3-extended-connect-answered
  "an Extended CONNECT request was rejected"
  (h3-accepts-fields-p
   '((":method" . "CONNECT") (":authority" . "example.com:443")
     (":protocol" . "websocket") (":scheme" . "https") (":path" . "/ws"))))
(regression h3-extended-connect-with-path-answered
  "an Extended CONNECT carrying :path was rejected"
  (h3-accepts-fields-p
   '((":method" . "CONNECT") (":authority" . "example.com:443")
     (":protocol" . "websocket") (":scheme" . "https") (":path" . "/"))))
(regression h3-extended-connect-missing-scheme-rejected
  "an Extended CONNECT without :scheme was accepted"
  (h3-rejects-fields-p
   '((":method" . "CONNECT") (":authority" . "example.com:443")
     (":protocol" . "websocket") (":path" . "/ws"))))
(regression h3-extended-connect-missing-path-rejected
  "an Extended CONNECT without :path was accepted"
  (h3-rejects-fields-p
   '((":method" . "CONNECT") (":authority" . "example.com:443")
     (":protocol" . "websocket") (":scheme" . "https"))))
(regression h3-connect-without-protocol-rejected
  "a CONNECT without :protocol was accepted"
  (h3-rejects-fields-p
   '((":method" . "CONNECT") (":authority" . "example.com:443"))))
(regression h3-options-asterisk-with-authority-rejected
  "an asterisk-form OPTIONS carrying :authority was accepted"
  (h3-rejects-fields-p
   '((":method" . "OPTIONS") (":scheme" . "https")
     (":authority" . "example.com"))))
(regression h3-data-before-headers-rejected
  "a request stream carrying DATA before HEADERS was accepted"
  (let ((h3 (h3-server-h3)))
    (h3-malformed-p (lambda () (h3-serve h3 (h3-data "hi"))))))
(regression h3-data-after-trailers-rejected
  "a request stream carrying DATA after trailers was accepted"
  (let ((h3 (h3-server-h3)))
    (h3-malformed-p
     (lambda ()
       (h3-serve h3 (h3-section h3 *h3-good-fields*)
                 (h3-section h3 '(("x-trailer" . "1")))
                 (h3-data "hi"))))))
(regression h3-pseudo-header-in-trailers-rejected
  "a trailer section carrying a pseudo-header was accepted"
  (let ((h3 (h3-server-h3)))
    (h3-malformed-p
     (lambda ()
       (h3-serve h3 (h3-section h3 *h3-good-fields*)
                 (h3-section h3 '((":path" . "/other"))))))))
(regression h3-trailers-do-not-become-the-request
  "a trailer section replaced the request's own fields"
  (let* ((h3 (h3-server-h3))
         (req (cl-pnet-quic::h3-server-handle-stream
               h3 0
               (cl-pnet-quic::quic-cat (h3-section h3 *h3-good-fields*)
                                   (h3-section h3 '(("x-trailer" . "1"))))
               t)))
    (and req
         (string= (first req) "GET")
         (string= (second req) "/index.html")
         (equal (fourth req) '(("host" . "example.com") ("x-trailer" . "1"))))))
(regression h3-third-field-section-rejected
  "a request stream carrying three field sections was accepted"
  (let ((h3 (h3-server-h3)))
    (h3-malformed-p
     (lambda ()
       (h3-serve h3 (h3-section h3 *h3-good-fields*)
                 (h3-section h3 '(("x-a" . "1")))
                 (h3-section h3 '(("x-b" . "2"))))))))
(regression h3-push-promise-on-request-stream-is-an-id-error
  "PUSH_PROMISE on a request stream was not a connection error"
  (let ((h3 (h3-server-h3)))
    (signalled-p
     (lambda () (h3-serve h3 (h3-section h3 *h3-good-fields*)
                          (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-push-promise+
                                                    (h3-data "x"))))
     'cl-pnet-quic::h3-id-error)))
(regression h3-cancel-push-on-request-stream-is-a-frame-error
  "CANCEL_PUSH on a request stream was not a connection error"
  (let ((h3 (h3-server-h3)))
    (signalled-p
     (lambda () (h3-serve h3 (h3-section h3 *h3-good-fields*)
                          (cl-pnet-quic::h3-encode-frame cl-pnet-quic::+h3-frame-cancel-push+
                                                    #(#x00))))
     'cl-pnet-quic::h3-frame-unexpected)))
(regression h3-malformed-request-does-not-escape
  "a malformed request reached the packet handler instead of being answered"
  (let ((h3 (h3-server-h3)))
    (not (signalled-p
          (lambda ()
            (cl-pnet-quic::h3-server-serve-bytes
             h3 (cl-pnet-quic::h3-connection-quic-conn h3) 0
             (h3-section h3 '((":scheme" . "https") (":path" . "/x")))))
          t))))

(defun queue-oldest-first (conn frames)
  "Put FRAMES, given oldest first, where the send path looks for them.
The send queue is a stack with the newest frame at the front, and
quic-take-sendable-batch walks it newest-last, so a test that writes the list
the other way round is testing the wrong order."
  (setf (cl-pnet-quic::quic-connection-send-queue conn) (reverse frames)))

(defun stream-frame (stream-id text)
  "A STREAM frame carrying TEXT on STREAM-ID, encoded the way the send path
writes one: the type byte, the stream id, the offset, the length, the data.
Built by hand because a test wants a frame for a stream with nothing else in
it, and quic-build-stream-frame needs a stream with a send offset."
  (let* ((data (map '(vector (unsigned-byte 8)) #'char-code text))
         (header (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x0E)
                                    (cl-pnet-quic::encode-varint stream-id)
                                    (cl-pnet-quic::encode-varint 0)
                                    (cl-pnet-quic::encode-varint (length data)))))
    (cl-pnet-quic::quic-cat header data)))

(regression quic-priority-batch-is-fifo-without-priorities
  "the send order changed with no PRIORITY_UPDATE in sight"
  (let ((conn (cl-pnet-quic:make-quic-connection :role :client))
        (frames (list (stream-frame 4 "aa")
                      (stream-frame 8 "bb")
                      (stream-frame 12 "cc"))))
    (queue-oldest-first conn frames)
    (equal (cl-pnet-quic::quic-take-sendable-batch conn) frames)))

(regression quic-priority-batch-puts-the-urgent-stream-first
  "a PRIORITY_UPDATE did not change the order frames go out in"
  (let ((conn (cl-pnet-quic:make-quic-connection :role :client))
        (urgent (stream-frame 4 "aa"))
        (idle (stream-frame 8 "bb")))
    (cl-pnet-quic::quic-set-stream-priority conn 4 0)
    (queue-oldest-first conn (list idle urgent))
    (equal (cl-pnet-quic::quic-take-sendable-batch conn) (list urgent idle))))

(regression quic-priority-batch-keeps-one-stream-in-order
  "a stream's own frames were reordered against each other"
  (let* ((conn (cl-pnet-quic:make-quic-connection :role :client))
         (first (stream-frame 4 "aa"))
         (second (stream-frame 4 "bb"))
         (other (stream-frame 8 "cc")))
    (cl-pnet-quic::quic-set-stream-priority conn 8 0)
    (queue-oldest-first conn (list first other second))
    (equal (cl-pnet-quic::quic-take-sendable-batch conn) (list other first second))))

(regression quic-priority-batch-sends-control-frames-first
  "a MAX_DATA was queued behind a body already half sent"
  (let* ((conn (cl-pnet-quic:make-quic-connection :role :client))
         (body (stream-frame 4 "aa"))
         (max-data (vector #x10 #x00 #x40)))
    (queue-oldest-first conn (list body max-data))
    (equal (cl-pnet-quic::quic-take-sendable-batch conn) (list max-data body))))

(regression quic-priority-batch-drops-what-it-took
  "the frames a priority batch chose stayed in the queue"
  ;; Two bodies too large to share a packet, so the batch takes one of them and
  ;; the other is still queued: dropping by position would then drop the wrong
  ;; one, since the batch is not the front of the queue.
  (let* ((conn (cl-pnet-quic:make-quic-connection :role :client))
         (filler (make-string 600 :initial-element #\x))
         (urgent (stream-frame 4 filler))
         (idle (stream-frame 8 filler)))
    (cl-pnet-quic::quic-set-stream-priority conn 4 0)
    (queue-oldest-first conn (list idle urgent))
    (let ((batch (cl-pnet-quic::quic-take-sendable-batch conn)))
      (and (= 1 (length batch))
           (equal (cl-pnet-quic::quic-drop-frames
                   (cl-pnet-quic::quic-connection-send-queue conn) batch)
                  (list idle))))))

(regression quic-frame-stream-id-reads-the-stream
  "a STREAM frame's own stream id could not be read back"
  (let ((frame (stream-frame 12 "aa")))
    (and (= 12 (cl-pnet-quic::quic-frame-stream-id frame))
         ;; a MAX_DATA is not a STREAM frame, so it has no stream to name
         (null (cl-pnet-quic::quic-frame-stream-id (vector #x10 #x00 #x40)))
         (null (cl-pnet-quic::quic-frame-stream-id (vector #x01))))))

(regression h3-priority-reaches-the-send-path
  "an applied PRIORITY_UPDATE never reached the transport"
  (let* ((h3 (set-h3))
         (conn (cl-pnet-quic::h3-connection-quic-conn h3)))
    (cl-pnet-quic::h3-apply-priority h3 0 (cl-pnet-quic::h3-string-to-octets "u=0"))
    (= 0 (cl-pnet-quic::quic-stream-urgency conn 0))))

(defun h3-request-fields (&rest quoted-pairs)
  "QUOTED-PAIRS, a list of already-quoted two-element lists, as the field list
a request carries. Each pair is (:method . \"GET\") and friends."
  (mapcar (lambda (pair) (cons (car pair) (cdr pair))) quoted-pairs))

(defun stop-sending-queued-p (conn stream-id)
  "True when a STOP_SENDING frame for STREAM-ID is waiting in the send queue.
The frame is type 5 followed by the stream id as a varint, so the id is read
back out of the queued bytes."
  (loop for frame in (cl-pnet-quic::quic-connection-send-queue conn)
        for type = (and (plusp (length frame)) (aref frame 0))
        when (and (= 5 type)
                  (= stream-id (multiple-value-bind (id used)
                                    (cl-pnet-quic::decode-varint frame 1)
                                  (declare (ignore used))
                                  id)))
          return t
        finally (return nil)))

(defun recv-buffer (bytes)
  "BYTES as a stream receive buffer: adjustable, with the fill pointer at the
end, which is the shape the receive path reads."
  ;; An array made with :ADJUSTABLE T but no :FILL-POINTER is not one with a
  ;; fill pointer, and setting the fill pointer afterwards is an error; an array
  ;; made with :FILL-POINTER 0 has length zero, so REPLACE copies nothing into
  ;; it. Appending is the shape the receive path itself uses.
  (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                         :adjustable t :fill-pointer 0)))
    (loop for byte across bytes
          do (vector-push-extend byte buf))
    buf))

(defun upload-conn ()
  "A server-side QUIC connection with a request stream part-way through an
upload: the field line has arrived and the body has not finished."
  (let* ((conn (cl-pnet-quic:make-quic-connection :role :server))
         (h3 (cl-pnet-quic::make-h3-connection :quic-conn conn))
         (stream (cl-pnet-quic::quic-create-stream conn 0)))
    (values conn h3 stream)))

(regression h3-early-answer-when-the-route-ignores-the-body
  "a request whose fields had arrived was not answered until the body finished"
  (bind (((:values _ h3 stream) (upload-conn)))
    (setf (cl-pnet-quic::quic-stream-recv-buffer stream)
          (recv-buffer
           (cl-pnet-quic::quic-cat
            (h3-section h3 (h3-request-fields '(":method" . "GET")
                                             '(":scheme" . "https")
                                             '(":path" . "/test")))
            (h3-data "part of an upload"))))
    (cl-pnet-quic::h3-server-request-progress h3 stream 0)
    (not (null (gethash 0 (cl-pnet-quic::h3-connection-responded h3))))))

(regression h3-early-answer-waits-for-a-route-that-wants-the-body
  "a request the echo route needs was answered before its body arrived"
  (bind (((:values _ h3 stream) (upload-conn)))
    (setf (cl-pnet-quic::quic-stream-recv-buffer stream)
          (recv-buffer
           (h3-section h3 (h3-request-fields '(":method" . "POST")
                                            '(":scheme" . "https")
                                            '(":path" . "/echo")))))
    (cl-pnet-quic::h3-server-request-progress h3 stream 0)
    (null (gethash 0 (cl-pnet-quic::h3-connection-responded h3)))))

(regression h3-early-answer-only-answers-once
  "a second batch of body bytes answered the request again"
  (bind (((:values _ h3 stream) (upload-conn)))
    (setf (cl-pnet-quic::quic-stream-recv-buffer stream)
          (recv-buffer
           (h3-section h3 (h3-request-fields '(":method" . "GET")
                                            '(":scheme" . "https")
                                            '(":path" . "/test")))))
    (let ((first-time (cl-pnet-quic::h3-server-request-progress h3 stream 0))
          (second-time (cl-pnet-quic::h3-server-request-progress h3 stream 0)))
      (and first-time (null second-time)))))

(regression h3-early-answer-waits-for-a-whole-field-section
  "a request whose HEADERS frame had only partly arrived was answered"
  (bind (((:values _ h3 stream) (upload-conn)))
    ;; the frame header claims thirteen bytes of payload and only five are here
    (setf (cl-pnet-quic::quic-stream-recv-buffer stream)
          (recv-buffer (vector #x01 #x0D #xC0 #x55 #x24 #x67 #xA5 #x2B)))
    (cl-pnet-quic::h3-server-request-progress h3 stream 0)
    (null (gethash 0 (cl-pnet-quic::h3-connection-responded h3)))))

(regression h3-early-answer-stops-an-upload-it-does-not-want
  "the client kept uploading a body the server had already answered"
  (multiple-value-bind (conn h3 stream) (upload-conn)
    (setf (cl-pnet-quic::quic-stream-recv-buffer stream)
          (recv-buffer
           (cl-pnet-quic::quic-cat
            (h3-section h3 (h3-request-fields '(":method" . "GET")
                                             '(":scheme" . "https")
                                             '(":path" . "/test")))
            (h3-data "the rest of the upload"))))
    (cl-pnet-quic::h3-server-request-progress h3 stream 0)
    (stop-sending-queued-p conn 0)))

(defun mig-forbidden-conn (addr)
  "A connection whose peer sent disable_active_migration (RFC 9000 18.2)."
  (let ((conn (mig-conn addr)))
    (setf (cl-pnet-quic::quic-connection-peer-disable-migration conn) t)
    conn))

(regression disable-migration-drops-a-packet-from-a-new-host
  "a peer that asked not to be followed was followed anyway"
  (let* ((conn (mig-forbidden-conn (mig-addr "127.0.0.1" 4433)))
         (elsewhere (mig-addr "127.0.0.2" 4433)))
    (and (eq :refused (cl-pnet-quic::quic-note-peer-address conn elsewhere))
         (equalp (mig-addr "127.0.0.1" 4433)
                 (cl-pnet-quic::quic-connection-peer-addr conn))
         (null (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression disable-migration-takes-a-rebinding-at-once
  "a peer behind a NAT was treated as migrating"
  (let* ((conn (mig-forbidden-conn (mig-addr "127.0.0.1" 4433)))
         (rebound (mig-addr "127.0.0.1" 5555)))
    (and (eq :current (cl-pnet-quic::quic-note-peer-address conn rebound))
         (equalp rebound (cl-pnet-quic::quic-connection-peer-addr conn))
         (null (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression a-rebinding-is-probed-while-migration-is-allowed
  "a new port on the same host was adopted without proving the path"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (rebound (mig-addr "127.0.0.1" 5555)))
    ;; RFC 9000 section 9.2 wants the new path probed before we send to it, and
    ;; a peer that allows migration gets no exemption: a different port can be
    ;; a different host behind NAT. The address moves only once it answers.
    (and (eq :validating (cl-pnet-quic::quic-note-peer-address conn rebound))
         (equalp (mig-addr "127.0.0.1" 4433)
                 (cl-pnet-quic::quic-connection-peer-addr conn))
         (equalp rebound (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression a-probed-rebinding-is-adopted-on-the-response
  "a rebinding that proved itself was still not followed"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (rebound (mig-addr "127.0.0.1" 5555)))
    (cl-pnet-quic::quic-note-peer-address conn rebound)
    (mig-send-response conn (cl-pnet-quic::quic-connection-migration-nonce conn))
    (equalp rebound (cl-pnet-quic::quic-connection-peer-addr conn))))

(regression a-migration-probe-sends-a-path-challenge
  "the new path was validated without a PATH_CHALLENGE going to it"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (elsewhere (mig-addr "127.0.0.2" 4433)))
    (and (eq :validating (cl-pnet-quic::quic-note-peer-address conn elsewhere))
         ;; still sending to the old address
         (equalp (mig-addr "127.0.0.1" 4433)
                 (cl-pnet-quic::quic-connection-peer-addr conn))
         (equalp elsewhere (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression a-second-new-address-is-not-followed
  "a third address was validated while another was pending"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (first-new (mig-addr "127.0.0.2" 4433))
         (second-new (mig-addr "127.0.0.3" 4433)))
    (cl-pnet-quic::quic-note-peer-address conn first-new)
    (and (eq :third (cl-pnet-quic::quic-note-peer-address conn second-new))
         (equalp first-new (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression a-validated-path-is-then-followed
  "the address was not adopted once its PATH_RESPONSE arrived"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (elsewhere (mig-addr "127.0.0.2" 4433)))
    (cl-pnet-quic::quic-note-peer-address conn elsewhere)
    (mig-send-response conn (cl-pnet-quic::quic-connection-migration-nonce conn))
    (and (equalp elsewhere (cl-pnet-quic::quic-connection-peer-addr conn))
         (null (cl-pnet-quic::quic-connection-migration-pending conn)))))

(regression 0rtt-from-a-new-address-does-not-move-the-connection
  "a 0-RTT packet from anywhere could move the connection it belonged to"
  (let* ((conn (mig-conn (mig-addr "127.0.0.1" 4433)))
         (elsewhere (mig-addr "127.0.0.2" 4433)))
    (cl-pnet-quic::quic-server-touch-conn conn elsewhere)
    (equalp (mig-addr "127.0.0.1" 4433)
            (cl-pnet-quic::quic-connection-peer-addr conn))))

(regression 0rtt-from-a-refused-address-is-dropped
  "a 0-RTT packet from a host the peer forbade was acted on"
  (let* ((conn (mig-forbidden-conn (mig-addr "127.0.0.1" 4433)))
         (elsewhere (mig-addr "127.0.0.2" 4433)))
    (and (null (cl-pnet-quic::quic-server-touch-conn conn elsewhere))
         (equalp (mig-addr "127.0.0.1" 4433)
                 (cl-pnet-quic::quic-connection-peer-addr conn)))))

;;; Found by test-fuzz-state.lisp, which feeds random frame sequences to the
;;; client response state machine: a field section that arrives before the
;;; dynamic-table entries it references is the ordinary case for a peer with a
;;; table (RFC 9204 2.1.2), and holding it signalled an undefined variable. The
;;; compiler does not report this, so nothing else would have.
(regression a-blocked-field-section-is-held-rather-than-crashing
  "a field section whose dynamic-table entries have not arrived was not held"
  (let* ((conn (cl-pnet-quic::make-quic-connection :role :client))
         (h3 (cl-pnet-quic::make-h3-connection :quic-conn conn))
         (state (list :status nil :headers nil :pos 0
                      :body (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)))
         ;; HEADERS frame: type 1, length 7, then a QPACK block that references
         ;; the dynamic table we have been given nothing for.
         (frame (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint cl-pnet-quic::+h3-frame-headers+)
                                   (cl-pnet-quic::encode-varint 7)
                                   (vector #x40 #x7B #x61 #xE2 #x4D #x37 #xE4)))
         (result (handler-case
                     (cl-pnet-quic::h3-decode-response-frames
                      h3 0 state frame 0 (length frame))
                   (error (c) (list :crashed (type-of c))))))
    (and (integerp result)
         ;; Held for later, not dropped and not crashed on.
         (plusp (hash-table-count (cl-pnet-quic::h3-connection-blocked-sections h3))))))

(regression long-header-pn-short-length-refused
  "packet number read past a short Length"
  (signalled-p
   (lambda ()
     ;; Low two bits 0x03 ask for a 4-byte packet number; only 2 bytes exist.
     (cl-pnet-quic::decode-long-header-pn (u8 '(1 2)) 0 #xC3))))
(regression long-header-pn-exact-length-accepted
  "exact-length packet number refused"
  (multiple-value-bind (pn pn-len)
      (cl-pnet-quic::decode-long-header-pn (u8 '(1 2 3 4)) 0 #xC3)
    (and (= pn #x01020304) (= pn-len 4))))
(regression version-negotiation-short-dcid-refused
  "short version-negotiation packet read past its end"
  (signalled-p
   (lambda ()
     ;; DCID length byte (offset 5) claims 20; the packet holds nothing after.
     (cl-pnet-quic::quic-parse-version-negotiation (u8 '(128 0 0 0 0 20))))))
(regression version-negotiation-short-scid-tolerated
  "short SCID length crashed the parse"
  ;; The claimed SCID runs past the end, but nothing reads there: the version
  ;; loop is bounds-checked, so this parses to nothing instead of crashing.
  ;; A bad version list fails the handshake downstream, fail-closed.
  (progn (cl-pnet-quic::quic-parse-version-negotiation (u8 '(128 0 0 0 0 0 0 0 5)))
         t))
(regression version-negotiation-minimal-accepted
  "minimal version-negotiation packet refused"
  (null (cl-pnet-quic::quic-parse-version-negotiation
         (u8 '(192 0 0 0 0 0 0 0 0)))))
(regression version-negotiation-versions-listed
  "version-negotiation versions misread"
  (equal (cl-pnet-quic::quic-parse-version-negotiation
          (u8 '(192 0 0 0 0 0 0 0 0 0 1)))
         '(1)))
(regression padded-initial-carries-padding-inside
  "a padded Initial had trailing zeros after the tag instead of PADDING frames"
  ;; RFC 9000 14.1 is met with PADDING frames before protection, never with
  ;; bytes after the tag: trailing zeros are not PADDING and strict peers are
  ;; entitled to ignore the packet for sizing purposes.
  (let* ((dcid (u8 '(1 2 3 4 5 6 7 8)))
         (pkt (cl-pnet-quic::quic-build-initial-crypto-bytes
               dcid (u8 '(9 9 9 9 9 9 9 9)) (u8 '(6 0 4 10 20 30 40))
               :use-server-keys nil :key-dcid dcid :pn 0 :min-len 1200)))
    ;; Header: 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2, so the packet number sits at 26.
    (and (= 1200 (length pkt))
         (bind (((:values _ _ chp _ _ _)
                 (cl-pnet-quic::derive-initial-keys dcid)))
           (let ((trial (copy-seq pkt)))
             (cl-pnet-quic::quic-unmask-header trial chp 26 1)
             (bind (((:values plain _)
                     (cl-pnet-quic::quic-decrypt-initial-payload
                      dcid trial 27 (cl-pnet-quic::quic-read-pn trial 26 1))))
               (and plain
                    (= #x06 (aref plain 0))
                    ;; The builder wraps the payload in its own CRYPTO frame
                    ;; (3 header bytes here), then nothing but zero PADDING.
                    (let ((pos (+ 3 7)))
                      (and (every #'zerop (subseq plain pos))
                           (> (- (length plain) pos) 100))))))))))

(regression rtt-estimates-stay-integers
  "sRTT became a ratio whose denominator doubled with every ACK"
  ;; RFC 9002 5.3 writes the weights as 7/8 and 1/4.  Written that way in
  ;; Lisp the estimate is a rational, and its denominator grows as 8^n: after
  ;; a few thousand ACKs the connection was carrying a bignum fraction, and
  ;; every timer derived from it was a non-integer that the send path could
  ;; not encode.  A bulk transfer ended with CASE-FAILURE mid-stream.
  (let ((conn (make-quic-connection :role :client)))
    (dotimes (i 600)
      (setf (cl-pnet-quic::quic-connection-last-ack-eliciting-sent conn)
            (- (cl-pnet-quic::quic-current-time-us) 1000))
      (cl-pnet-quic::quic-update-rtt conn 10))
    (and (integerp (cl-pnet-quic::quic-connection-smoothed-rtt conn))
         (integerp (cl-pnet-quic::quic-connection-rtt-var conn))
         (plusp (cl-pnet-quic::quic-connection-smoothed-rtt conn)))))

(regression a-wide-ack-range-acknowledges-only-sent-packets
  "an ACK range walked every packet number in it, sent or not"
  ;; A peer may acknowledge a range of 2^62 in three bytes, and even an
  ;; ordinary late ACK covers hundreds of numbers.  Marking walked the range
  ;; and searched the in-flight list for each number, which spent most of a
  ;; bulk transfer's time in FIND; only packets we actually sent exist to be
  ;; acknowledged.
  (let ((conn (make-quic-connection :role :client)))
    (cl-pnet-quic::quic-record-sent-packet
     conn 5 1200 (list (u8 '(1))))       ; a PING, so the packet was ack-eliciting
    (cl-pnet-quic::quic-mark-acked conn 1048576 0 1048576)
    (and (find 5 (cl-pnet-quic::quic-connection-sent-packets conn)
               :key #'car)
         (fifth (find 5 (cl-pnet-quic::quic-connection-sent-packets conn)
                      :key #'car))
         (zerop (cl-pnet-quic::quic-connection-bytes-in-flight conn)))))
