(load (merge-pathnames "pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(defvar *cert-dir*
  *pnet-test-certs-dir*
  "Repository certificates, wherever the checkout lives.")

;;; The server presents the repository's self-signed certificate, so the
;;; client has to trust it and address it by the name it carries. Without
;;; both, the client refuses the certificate before any HTTP/3 stream exists.

(format t "~%=== H3 Integration Test ===~%")
(force-output)

;;; The server presents the repository's self-signed certificate, so the
;;; client has to trust it and address it by the name it carries. Without
;;; both, the client refuses the certificate before any HTTP/3 stream exists.
(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *cert-dir*))
      cl-pnet-quic:*quic-server-cert-path*
      (merge-pathnames "server-cert.pem" *cert-dir*)
      cl-pnet-quic:*quic-server-key-path*
      (merge-pathnames "server-key.pem" *cert-dir*))

(defvar *response-sent* nil)
(defvar *response-status* nil)
(defvar *response-body* nil)

(defun test-response-callback (stream-id status headers body)
  "Remember the server's response for the final check."
  (declare (ignore stream-id headers))
  (setf *response-sent* t
        *response-status* status
        *response-body* (flexi-streams:octets-to-string body :external-format :utf-8)))

(format t "1. Starting QUIC/H3 server...~%")
(force-output)

(let ((passed nil))
  (unwind-protect
       (progn
         (cl-pnet-quic:quic-server-start :port 44340)
         (format t "   Server started on UDP 44340~%")
         (force-output)
         (let ((conn (cl-pnet-quic:quic-client-connect "127.0.0.1" 44340
                                                  :server-name "localhost")))
           (bt:make-thread (lambda () (cl-pnet:event-loop-run)) :name "event-loop")
           (sleep 5)
           (format t "2. Client state: ~A~%" (cl-pnet-quic::quic-connection-state conn))
           (force-output)
           (when (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
             (format t "3. Handshake complete, sending H3 request...~%")
             (force-output)
             (let ((stream-id (cl-pnet-quic:h3-client-request
                               conn "GET" "/test"
                               :headers (list (cons "host" "localhost"))
                               :callback #'test-response-callback)))
               (assert stream-id)
               (format t "   Sent H3 request on stream ~A~%" stream-id)
               (force-output)
               (sleep 3)
               (setf passed (and *response-sent*
                                 (= *response-status* 200)
                                 (string= *response-body* "hello from pesekey")))))))
    (ignore-errors (cl-pnet-quic:quic-server-stop)))
  (format t "~%=== H3 INTEGRATION TEST ~A ===~%"
          (if passed "PASSED" "FAILED"))
  (when passed
    (format t "   Response: ~A~%" *response-body*))
  (force-output)
  (sb-ext:exit :abort t :code (if passed 0 1)))
