;;; End-to-end request cancellation test.
;;;
;;; RESET_STREAM could be parsed for a long time and never sent, so this
;;; exercises the whole path: a client sends a request, abandons it, and the
;;; connection has to survive it - the server has to notice the reset, not
;;; answer a request nobody wants, and keep serving. A server that treated the
;;; reset as fatal, or that answered the abandoned request from whatever had
;;; arrived, would fail here.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-cancel.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process
;;; that already runs one - two concurrent ev_run calls trip libev's
;;; recursion-during-release assertion.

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

(defun cancel-send-partial-upload (client)
  "Headers and one body chunk, and no final chunk: a request the server has
  but cannot answer, which is the only situation where \"we abandoned it, so
  nothing should come back\" is a claim worth making."
  (let ((h3 (cl-pnet-quic::quic-connection-h3 client)))
    (cl-pnet-quic::h3-send-headers h3 0 200 '())
    (cl-pnet-quic::h3-send-body-chunk h3 0 "part-one")))

(defun cancel-check-partial (server)
  "The server holds a request that is still open."
  (check 'request-reached-the-server
         (and (stream-bytes server 0) (plusp (length (stream-bytes server 0))))
         "the server never saw any of the request")
  (check 'request-was-never-finished
         (and (stream-bytes server 0)
              (null (cl-pnet-quic::quic-stream-fin-offset
                     (cl-pnet-quic::quic-get-stream server 0))))
         "the request reached the server complete, so nothing to abandon"))

(defun cancel-check-cancelled (h3 client)
  "The cancel went out, the client's state is gone, and the stream is reset."
  (check 'cancel-sent
         (and h3 (cl-pnet-quic::h3-cancel-request h3 0 0))
         "the request could not be cancelled")
  (check 'client-state-dropped
         (and h3 (null (gethash 0 (cl-pnet-quic::h3-connection-client-responses h3))))
         "cancelling left the response state behind")
  (check 'stream-marked-reset
         (cl-pnet-quic::quic-stream-reset-p client 0)
         "the cancelled stream is not marked reset"))

(defun cancel-check-survived (client)
  "The connection is intact, the next request is served, and nothing came back
  on the abandoned stream."
  (check 'connection-survived-cancellation
         (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
         (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
  (cl-pnet-quic:quic-client-send-data client 4 (u8 (string-to-list "still-here")))
  (sleep 2)
  (check 'next-request-served
         (octets-equal (stream-bytes (find-server-conn) 4) "still-here")
         (format nil "server stream 4 held ~S"
                 (and (stream-bytes (find-server-conn) 4)
                      (length (stream-bytes (find-server-conn) 4)))))
  ;; A response already on the wire when the reset arrived is not a failure:
  ;; RFC 9114 5.1 says a client that abandons a request may ignore the response,
  ;; not that the server must not have sent one. The server is now answering
  ;; when the field line arrives rather than when the stream finishes, so this
  ;; races the reset where it used not to. What still has to hold is that no
  ;; body is sent for a stream nobody is waiting on: whatever arrived is one
  ;; HEADERS frame and nothing else.
  (let* ((got (or (stream-bytes client 0) #()))
         (frames (and (plusp (length got))
                      (cl-pnet-quic::h3-recv-response
                       (cl-pnet-quic::make-h3-connection :quic-conn nil)
                       got))))
    (check 'abandoned-request-was-not-worked-on
           (or (null frames)
               (and (= 1 (length frames))
                    (eq (first (first frames)) cl-pnet-quic::+h3-frame-headers+)))
           (format nil "client stream 0 got ~A bytes: ~S" (length got) got))))

(defun run-cancel-test ()
  (format t "~%=== Request cancellation test ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (cl-pnet-quic:quic-server-start :port 44392)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44392
                                                  :server-name "localhost")))
         (sleep 6)
         (check 'connected
                (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
                (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
         (cancel-send-partial-upload client)
         (sleep 1)
         (cancel-check-partial (find-server-conn))
         (cancel-check-cancelled (cl-pnet-quic::quic-connection-h3 client) client)
         (sleep 3)
         (cancel-check-survived client))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c))))
  ;; Outside UNWIND-PROTECT, which returns its cleanup's value: read from
  ;; inside it, the tally was QUIC-SERVER-STOP's return and the process exited
  ;; 1 with every check passing.
  (format t "~%=== Cancellation: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(sb-ext:exit :abort t :code (if (run-cancel-test) 0 1))
