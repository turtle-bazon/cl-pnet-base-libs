;;; End-to-end TLS 1.3 key update test.
;;;
;;; Key update is implemented on both sides and nothing exercised it: a
;;; peer that rotates its keys and then finds its traffic unreadable - or
;;; unreadable by us - is a connection that dies in the field, well past the
;;; point where any of the other tests would notice. RFC 9001 section 6 has
;;; no frame for it, the signal is the key_phase bit in the short header, so
;;; the only way to know it works is to do it and send data both ways.
;;;
;;; One connection against the test server: a request is answered, the client
;;; rotates its keys and a second request goes over the new ones, the server
;;; rotates and replies, and a third request has to arrive after both. The
;;; data has to turn up on the stream it was sent on, which is why the checks
;;; name streams rather than reading whatever is lying around.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-key-update.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process
;;; that already runs one - two concurrent ev_run calls trip libev's
;;; recursion-during-release assertion.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(ql:quickload :cl-pnet-quic)

;;; The test server uses the repository's self-signed certificate, so the
;;; client has to trust it and address it by the name it carries. Without
;;; this the client refuses the certificate, which is the point: a QUIC
;;; client that cannot verify a peer has no authentication at all.
(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))

(in-package :cl-user)

(defvar *pass* 0)
(defvar *fail* 0)
(defvar *server-conn* nil)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun string-to-list (s)
  "Octets of S as a list of integers."
  (loop for c across s collect (char-code c)))

(defun u8 (octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
              :initial-contents octets))

(defun find-server-conn ()
  "The server side of the connection, once it exists."
  (maphash (lambda (k v)
             (declare (ignore k))
             (when (eq (cl-pnet-quic::quic-connection-role v) :server)
               (setf *server-conn* v)))
           cl-pnet-quic::*quic-connections*)
  *server-conn*)

(defun stream-bytes (conn stream-id)
  "The bytes CONN holds on STREAM-ID, or NIL."
  (let ((s (and conn (cl-pnet-quic::quic-get-stream conn stream-id))))
    (and s (copy-seq (cl-pnet-quic::quic-stream-recv-buffer s)))))

(defun octets-equal (octets string)
  (and octets
       (string= string
                (flexi-streams:octets-to-string octets :external-format :latin-1))))

(defun server-saw (stream-id string)
  "True when the server holds STRING on STREAM-ID."
  (octets-equal (stream-bytes (find-server-conn) stream-id) string))

(defun client-saw (client stream-id string)
  "True when CLIENT holds STRING on STREAM-ID."
  (octets-equal (stream-bytes client stream-id) string))

(defun phase-one (client)
  "A request over the original keys, then the client rotates them."
  (cl-pnet-quic:quic-client-send-data client 0 (u8 (string-to-list "before-update")))
  (sleep 2)
  (check 'request-before-update (server-saw 0 "before-update")
         "the server did not get the first request")
  (let ((rotated (cl-pnet-quic::quic-send-key-update client)))
    (check 'client-rotated-keys rotated "the client could not rotate")
    (check 'key-phase-flipped (and rotated
                                 (cl-pnet-quic::quic-connection-send-key-phase client))
           "the key_phase bit was not flipped")))

(defun phase-two (client)
  "A request over the client's new keys, then the server rotates and replies."
  (cl-pnet-quic:quic-client-send-data client 4 (u8 (string-to-list "after-update")))
  (sleep 2)
  (check 'request-after-client-update (server-saw 4 "after-update")
         "the server could not read the client's new keys")
  (let ((server (find-server-conn)))
    (check 'server-rotated-keys (and server (cl-pnet-quic::quic-send-key-update server))
           "the server could not rotate")
    (cl-pnet-quic:quic-server-send-data server 0
                                   (u8 (string-to-list "server-after-update")))
    (sleep 4)
    (check 'reply-after-server-update
           (client-saw client 0 "server-after-update")
           "the client could not read the server's new keys")
    (check 'client-followed-server-update
           (not (cl-pnet-quic::quic-connection-send-key-phase client))
           "the client did not update its send keys in response (RFC 9001 6.2)")))

(defun phase-three (client)
  "A last request, over keys both ends have since rotated."
  (cl-pnet-quic:quic-client-send-data client 8 (u8 (string-to-list "final")))
  (sleep 2)
  (check 'request-after-both-updates (server-saw 8 "final")
         "traffic stopped after both ends rotated"))

(defun run-key-update-test ()
  (format t "~%=== Key update test ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*)
        cl-pnet-quic::*quic-0rtt-received* nil)
  (cl-pnet-quic:quic-server-start :port 44391)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44391
                                                  :server-name "localhost")))
         (sleep 6)
         (check 'connected
                (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
                (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
         (phase-one client)
         (phase-two client)
         (phase-three client))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c))))
  ;; Outside UNWIND-PROTECT: it returns the value of its cleanup form, so the
  ;; tally left inside it was reading QUIC-SERVER-STOP's return and the process
  ;; exited 1 with every check passing.
  (format t "~%=== Key update: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(uiop:quit (if (run-key-update-test) 0 1))
