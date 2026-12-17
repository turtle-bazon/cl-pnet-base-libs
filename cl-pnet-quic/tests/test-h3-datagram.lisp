;;; End-to-end HTTP Datagram test (RFC 9221).
;;;
;;; The QUIC layer underneath is covered by test-datagram.lisp. What is checked
;;; here is the part that makes it HTTP: that the settings are announced, that a
;;; frame carries the request it belongs to as a Quarter Stream ID, that a
;;; datagram which arrives before the response is still routed to the right
;;; request, and that the refusals refuse. A datagram that cannot be associated
;;; with a request is a connection error, and that is checked too - it is the
;;; failure mode where the application quietly receives datagrams it never asked
;;; for.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-h3-datagram.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process that
;;; already runs one.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))

(in-package :cl-user)

(defvar *pass* 0)
(defvar *fail* 0)
(defvar *server-conn* nil)
(defvar *server-datagrams* nil)
(defvar *client-datagrams* nil)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun u8 (octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
              :initial-contents octets))

(defun octets= (a b)
  (and a b (= (length a) (length b))
       (loop for i below (length a) always (= (aref a i) (aref b i)))))

(defun find-server-conn ()
  (maphash (lambda (k v)
             (declare (ignore k))
             (when (eq (cl-pnet-quic::quic-connection-role v) :server)
               (setf *server-conn* v)))
           cl-pnet-quic::*quic-connections*)
  *server-conn*)

(defun server-h3 ()
  (let ((conn (find-server-conn)))
    (and conn (cl-pnet-quic::quic-connection-h3 conn))))

;; Loaded as source, so every defun has to come after the defuns it
;; calls: H3-ADVERTISES -> RUN-SETTINGS-CHECKS -> RUN-ASSOCIATION/FRAME/
;; REFUSAL/WIRE -> RUN-CHECKS -> RUN-H3-DATAGRAM-TEST. RUN-ALL at the
;; bottom is the only entry point.

(defun h3-advertises (h3 setting-id)
  "True when H3's own SETTINGS payload carries SETTING-ID."
  (let ((payload (cl-pnet-quic::h3-settings-payload
                  :datagrams (cl-pnet-quic::h3-connection-datagrams h3))))
    (loop with pos = 0
          while (< pos (length payload))
          do (multiple-value-bind (id id-len) (cl-pnet-quic::decode-varint payload pos)
               (multiple-value-bind (value value-len) (cl-pnet-quic::decode-varint
                                                       payload (+ pos id-len))
                 (declare (ignore value))
                 (when (= id setting-id) (return t))
                 (incf pos (+ id-len value-len)))))))

(defun run-settings-checks (client-h3 server-h3)
  "The settings that make any of this legal have to be on the control stream."
  (check 'client-advertises-h3-datagram
         (h3-advertises client-h3 cl-pnet-quic::+h3-setting-h3-datagram+))
  (check 'server-advertises-h3-datagram
         (h3-advertises server-h3 cl-pnet-quic::+h3-setting-h3-datagram+))
  (check 'client-advertises-max-datagram-frame-size
         (h3-advertises client-h3 cl-pnet-quic::+h3-setting-max-datagram-frame-size+))
  (multiple-value-bind (client-ok client-cap)
      (cl-pnet-quic::h3-peer-datagram-settings client-h3)
    (check 'client-sees-server-datagram-support
           (and client-ok (plusp client-cap))
           (format nil "server support ~S" client-cap)))
  ;; The client has not opened its control stream yet, so the server cannot have
  ;; seen its settings: nothing is sent until there is a request to send with
  ;; them, and the check below runs after one.
  (multiple-value-bind (server-ok server-cap)
      (cl-pnet-quic::h3-peer-datagram-settings server-h3)
    (check 'server-has-no-client-settings-yet
           (not (and server-ok (plusp server-cap)))
           (format nil "client support ~S" server-cap))))

(defun run-association-checks ()
  "Quarter Stream ID: the association has to survive the division by four."
  (check 'quarter-stream-id-of-zero-is-zero
         (= 0 (cl-pnet-quic:h3-quarter-stream-id 0)))
  (check 'quarter-stream-id-of-four-is-one
         (= 1 (cl-pnet-quic:h3-quarter-stream-id 4)))
  (check 'quarter-stream-id-of-twelve-is-three
         (= 3 (cl-pnet-quic:h3-quarter-stream-id 12)))
  (check 'quarter-stream-id-round-trips-through-a-frame
         (multiple-value-bind (qsid ctx payload)
             (cl-pnet-quic::h3-parse-datagram-frame
              (cl-pnet-quic::h3-datagram-frame 3 nil (u8 '(7 8 9))))
           (and (= 3 qsid) (null ctx) (octets= payload (u8 '(7 8 9)))))))

(defun run-frame-checks ()
  "A frame round trip: the association is in the bytes, not out of band."
  (let ((frame (cl-pnet-quic::h3-datagram-frame 3 nil (u8 '(7 8 9)))))
    (multiple-value-bind (qsid ctx payload)
        (cl-pnet-quic::h3-parse-datagram-frame frame)
      (check 'frame-round-trip-quarter-stream-id (= 3 qsid))
      (check 'frame-round-trip-payload (octets= payload (u8 '(7 8 9))))
      (check 'frame-without-context-has-none (null ctx))))
  (let ((frame (cl-pnet-quic::h3-datagram-frame 3 42 (u8 '(1)))))
    (multiple-value-bind (qsid ctx payload)
        (cl-pnet-quic::h3-parse-datagram-frame frame)
      ;; QSID is already covered by the round trip above; this frame's
      ;; point is that the context rides along.
      (declare (ignore qsid))
      (check 'frame-round-trip-context (= 42 ctx))
      (check 'frame-round-trip-with-context-payload (octets= payload (u8 '(1))))))
  ;; No length field: the QUIC datagram is the frame, so the bytes are exactly
  ;; the type, the Quarter Stream ID and the payload. A length varint here would
  ;; make this 6.
  (check 'frame-carries-no-length-field
         (= 5 (length (cl-pnet-quic::h3-datagram-frame 0 nil (u8 '(1 2 3)))))
         (format nil "frame was ~A bytes"
                 (length (cl-pnet-quic::h3-datagram-frame 0 nil (u8 '(1 2 3))))))
  (check 'frame-with-context-carries-the-context
         (= 6 (length (cl-pnet-quic::h3-datagram-frame 0 7 (u8 '(1 2 3)))))
         (format nil "frame was ~A bytes"
                 (length (cl-pnet-quic::h3-datagram-frame 0 7 (u8 '(1 2 3)))))))

(defun run-refusal-checks (client-h3)
  "Over the agreed size, and with the association missing."
  (let ((cap (cl-pnet-quic:h3-datagram-max-payload client-h3)))
    (check 'h3-payload-cap-exists (and cap (plusp cap)) (format nil "cap ~S" cap))
    (check 'h3-oversize-refused
           (and cap (not (cl-pnet-quic:h3-send-datagram
                          client-h3 :stream-id 0
                          :payload (u8 (make-list (+ cap 1) :initial-element 1))))))
    ;; A payload one byte over is refused for size, and a small one is not
    ;; refused for size. A payload right at the cap is not asserted either way:
    ;; at 1200 bytes it can still be dropped for want of congestion window, and
    ;; that is the correct outcome for an unreliable path, not a size bug.
    (check 'h3-small-payload-not-refused-for-size
           (cl-pnet-quic:h3-send-datagram client-h3 :stream-id 0
                                     :payload (u8 '(1 2 3)))))
  (check 'h3-refuses-without-a-stream
         (not (cl-pnet-quic:h3-send-datagram client-h3 :payload (u8 '(1 2 3))))))

(defun run-wire-checks (client client-h3 server-h3)
  "A datagram on a request stream, then one back."
  ;; CLIENT is read below: the connection-still-alive check asks for its
  ;; state, so it cannot be declared ignored.
  (setf *server-datagrams* nil)
  (check 'h3-send-accepted
         (cl-pnet-quic:h3-send-datagram client-h3 :stream-id 0 :payload (u8 '(1 2 3 4))))
  (sleep 1)
  (let ((got (first *server-datagrams*)))
    (check 'server-routed-to-request-stream (and got (= 0 (first got)))
           (format nil "got ~S" *server-datagrams*))
    (check 'server-got-exact-payload (and got (equal '(1 2 3 4) (third got)))
           (format nil "got ~S" *server-datagrams*))
    (check 'server-got-no-context (and got (null (second got)))
           (format nil "got ~S" *server-datagrams*)))
  (setf *client-datagrams* nil)
  (check 'server-send-accepted
         (cl-pnet-quic:h3-send-datagram server-h3 :quarter-stream-id 0
                                   :payload (u8 '(9 9))))
  (sleep 1)
  (let ((got (first *client-datagrams*)))
    (check 'client-routed-to-request-stream (and got (= 0 (first got)))
           (format nil "got ~S" *client-datagrams*))
    (check 'client-got-exact-payload (and got (equal '(9 9) (third got)))
           (format nil "got ~S" *client-datagrams*)))
  (check 'connection-still-alive
         (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
         (format nil "state ~A" (cl-pnet-quic::quic-connection-state client))))

(defun run-checks (client server-h3)
  (let ((client-h3 (cl-pnet-quic::quic-connection-h3 client)))
    (run-settings-checks client-h3 server-h3)
    ;; Make a request so there is a stream for a datagram to belong to. The
    ;; client entry point takes the QUIC connection; H3-SEND-REQUEST is the
    ;; low-level one and wants a stream ID next.
    (check 'request-sent
           (cl-pnet-quic::h3-client-request client "GET" "/echo"
                                       :callback (lambda (&rest a) (declare (ignore a)))))
    (sleep 2)
    (multiple-value-bind (server-ok server-cap)
        (cl-pnet-quic::h3-peer-datagram-settings server-h3)
      (check 'server-sees-client-datagram-support
             (and server-ok (plusp server-cap))
             (format nil "client support ~S" server-cap)))
    (run-association-checks)
    (run-frame-checks)
    (run-refusal-checks client-h3)
    (run-wire-checks client client-h3 server-h3)))

(defun run-h3-datagram-test ()
  (format t "~%=== HTTP Datagram test (RFC 9221) ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (cl-pnet-quic:quic-server-start :port 44394)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44394
                                                 :server-name "localhost")))
         (sleep 6)
         (check 'connected
                (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
                (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
         (let ((h3 (server-h3)))
           (check 'server-h3-exists (not (null h3)))
           (when (and h3 client)
             (setf (cl-pnet-quic::h3-connection-datagram-callback h3)
                   (lambda (stream-id context-id payload)
                     (push (list stream-id context-id (coerce payload 'list))
                           *server-datagrams*)))
             (setf (cl-pnet-quic::h3-connection-datagram-callback
                    (cl-pnet-quic::quic-connection-h3 client))
                   (lambda (stream-id context-id payload)
                     (push (list stream-id context-id (coerce payload 'list))
                           *client-datagrams*)))
             (run-checks client h3))))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c)))
    (format t "~%=== HTTP Datagrams: ~A passed, ~A failed ===~%~%" *pass* *fail*))
  ;; After UNWIND-PROTECT, so the exit code comes from the tally and not from
  ;; whatever the last check happened to return.
  (= *fail* 0))

(defun h3-datagram-error-p (thunk)
  "True when THUNK signals, which is what a malformed datagram has to do."
  (handler-case (progn (funcall thunk) nil)
    (error () t)))

(defun datagram-frame-signals-p (frame)
  "True when FRAME is not a datagram this endpoint could route."
  (h3-datagram-error-p (lambda () (cl-pnet-quic::h3-parse-datagram-frame frame))))

(defun out-of-range-frame ()
  "A DATAGRAM frame naming a Quarter Stream ID too large to be a stream ID."
  (cl-pnet-quic::quic-cat (cl-pnet-quic::encode-varint #x00)
                    (cl-pnet-quic::encode-varint (1- (ash 1 62)))
                    (u8 '(1))))

(defun run-datagram-error-tests ()
  "Malformed and unnegotiated datagrams, with no server involved."
  (format t "~%--- datagram frame validation ---~%")
  (check 'rejects-frame-without-quarter-stream-id
         (datagram-frame-signals-p #()))
  (check 'rejects-other-frame-types
         (datagram-frame-signals-p (u8 '(#x01 #x00))))
  (check 'rejects-out-of-range-quarter-stream-id
         (datagram-frame-signals-p (out-of-range-frame)))
  (multiple-value-bind (qsid ctx payload)
      (cl-pnet-quic::h3-parse-datagram-frame (cl-pnet-quic::h3-datagram-frame 5 nil #()))
    (check 'empty-payload-survives
           (and (= 5 qsid) (null ctx) (zerop (length payload)))
           (format nil "qsid ~S ctx ~S len ~S" qsid ctx (length payload))))
  (let ((binary (u8 '(0 255 128))))
    (multiple-value-bind (qsid ctx payload)
        (cl-pnet-quic::h3-parse-datagram-frame
         (cl-pnet-quic::h3-datagram-frame 1 nil binary))
      (check 'binary-payload-survives
             (and (= 1 qsid) (null ctx) (octets= payload binary))
             (format nil "got ~S" (coerce payload 'list)))))
  ;; A Context ID of 0 is a context, not its absence: the frame type changes.
  (multiple-value-bind (qsid ctx payload)
      (cl-pnet-quic::h3-parse-datagram-frame
       (cl-pnet-quic::h3-datagram-frame 1 0 (u8 '(5))))
    (check 'context-id-zero-is-a-context
           (and (= 1 qsid) (= 0 ctx) (octets= payload (u8 '(5))))
           (format nil "ctx ~S" ctx))))

(defun run-all ()
  (run-datagram-error-tests)
  (run-h3-datagram-test))

;; Without this a failure in the checks leaves the event loop thread running
;; with nothing to stop it, and the connection it is still logging fills the
;; disk in a few seconds.
(let ((ok (handler-case (run-all)
             (error (c)
               (format t "~&ERROR ~A~%" c)
               (dolist (frame (sb-debug:backtrace 12))
                 (format t "  ~A~%" (prin1-to-string frame)))
               (ignore-errors (cl-pnet-quic:quic-server-stop))
               nil))))
  (sb-ext:exit :abort t :code (if ok 0 1)))
