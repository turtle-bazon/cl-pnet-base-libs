;;; End-to-end resumption and 0-RTT test.

;;;
;;; Two connections against one server: the first collects a session
;;; ticket, the second resumes with it and sends 0-RTT data. Checks that
;;; the server accepted the PSK, saw the early data, and echoed the
;;; stream back.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-0rtt.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process
;;; that already runs one - two concurrent ev_run calls trip libev's
;;; recursion-during-release assertion.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

;;; The test server uses the repository's self-signed certificate, so the
;;; client has to trust it and address it by the name it carries. Without
;;; this the client refuses the certificate, which is the point: a QUIC
;;; client that cannot verify a peer has no authentication at all.
(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))

(in-package :cl-user)

(defvar *pass* 0)
(defvar *fail* 0)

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

(defun 0rtt-server-echo-of-stream (conn sid)
  "What the server side buffered on STREAM-ID, or NIL."
  (let ((s (cl-pnet-quic::quic-get-stream conn sid)))
    (when s (copy-seq (cl-pnet-quic::quic-stream-recv-buffer s)))))

(defun 0rtt-start-server ()
  "Point the server at the repository certificate, start it on 44390, and get
the event loop running on its own thread."
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*)
        cl-pnet-quic::*quic-0rtt-received* nil)
  (cl-pnet-quic:quic-server-start :port 44390)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el"))

(defun 0rtt-check-resumption (c2 payload)
  "The second connection resumed, and the early data we sent is what the
server ended up holding on stream 0."
  (check 'resumption-state
         (member (cl-pnet-quic::quic-connection-state c2) '(:1rtt :confirmed))
         (format nil "state ~A" (cl-pnet-quic::quic-connection-state c2)))
  (check 'psk-accepted
         (cl-pnet-quic::quic-connection-psk-accepted c2)
         "server rejected the PSK offer")
  (check 'early-data-delivered
         cl-pnet-quic::*quic-0rtt-received*
         "no 0-RTT data reached the server")
  (let ((echo nil))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                 (unless echo
                   (setf echo (0rtt-server-echo-of-stream v 0)))))
             cl-pnet-quic::*quic-connections*)
    (check 'early-data-echoed
           (and echo (plusp (length echo))
                (string= payload
                         (flexi-streams:octets-to-string
                          echo :external-format :latin-1)))
           (format nil "server stream 0 held ~A"
                   (if echo (length echo) :nothing)))))

(defun 0rtt-resume-and-check (ticket payload)
  "Reconnect with TICKET, sending PAYLOAD as 0-RTT, and check the outcome."
  (let ((c2 (cl-pnet-quic:quic-client-connect
             "127.0.0.1" 44390 :server-name "localhost"
             :resume-ticket ticket
             :early-data (list (list 0 (u8 (string-to-list payload)))))))
    (sleep 6)
    (0rtt-check-resumption c2 payload)))

(defun 0rtt-check-declined (c2)
  "An offer for an unknown ticket is declined, but the handshake still
completes full. RFC 9001 4.6.2: a declined offer is a full handshake, not a
failure - and none of the early data sent on the declined offer may be
processed as 0-RTT."
  (check 'declined-state
         (member (cl-pnet-quic::quic-connection-state c2) '(:1rtt :confirmed))
         (format nil "state ~A" (cl-pnet-quic::quic-connection-state c2)))
  (check 'psk-not-accepted
         (null (cl-pnet-quic::quic-connection-psk-accepted c2))
         "server accepted an offer for a ticket it never issued")
  (check 'declined-early-data-not-processed
         (null cl-pnet-quic::*quic-0rtt-received*)
         "early data sent on a declined offer was processed as 0-RTT"))

(defun 0rtt-resume-bogus-and-check (ticket payload)
  "Reconnect offering a ticket the server never issued, and check the decline
is a clean full handshake. Only the ticket identity is forged; the PSK and the
rest are the real ones, so this is exactly what a replayed-or-guessed ticket
looks like on the wire."
  (let* ((bogus (copy-list ticket))
         (fake-id (cl-ssl.crypto:generate-random-bytes 16)))
    (setf (getf bogus :ticket) fake-id)
    (setf cl-pnet-quic::*quic-0rtt-received* nil)
    (let ((c2 (cl-pnet-quic:quic-client-connect
               "127.0.0.1" 44390 :server-name "localhost"
               :resume-ticket bogus
               :early-data (list (list 0 (u8 (string-to-list payload)))))))
      (sleep 6)
      (0rtt-check-declined c2))))

(defun run-0rtt-test ()
  (format t "~%=== 0-RTT resumption test ===~%~%")
  (0rtt-start-server)
  (let ((c1 (cl-pnet-quic:quic-client-connect "127.0.0.1" 44390 :server-name "localhost")))
    (sleep 6)
    (let ((ticket (cl-pnet-quic::quic-connection-resumption-ticket c1)))
      (check 'session-ticket-issued (and ticket t) "no ticket on the first connection")
      (when ticket
        (0rtt-resume-and-check ticket "early-hello-0rtt")
        (0rtt-resume-bogus-and-check ticket "early-hello-bogus"))))
  (handler-case (cl-pnet-quic:quic-server-stop)
    (serious-condition (c) (format t "  Server stop error: ~A~%" c)))
  (format t "~%=== 0-RTT: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

;;; The server is stopped on every way out of this form, not just the way that
;;; works. A QUIC server left running keeps its port bound and its loop turning,
;;; and the next run in the same working tree then talks to a stale server
;;; instead of this one - which looks exactly like a defect in the code under
;;; test, and is not one. That has already cost an hour once.
(let ((ok (run-0rtt-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (sb-ext:exit :abort t :code (if ok 0 1)))
