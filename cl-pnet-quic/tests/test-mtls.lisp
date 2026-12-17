;;; End-to-end mutual TLS test.
;;;
;;; A QUIC server that authenticates its clients sends a CertificateRequest,
;;; and the client answers with a Certificate and a CertificateVerify. This
;;; runs the handshake with that configured and checks the server accepted
;;; the certificate, then runs it again with a certificate from the wrong CA
;;; and checks the handshake was refused.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-mtls.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process
;;; that already runs one - two concurrent ev_run calls trip libev's
;;; recursion-during-release assertion.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(defparameter *cert-dir*
  *pnet-test-certs-dir*
  "Repository certificates, wherever the checkout lives.")

;; The server certificate is self-signed, so the client trusts it explicitly
;; and addresses it by the name it carries.
(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *cert-dir*)))

(in-package :cl-user)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun wait-for-state (conn want timeout)
  "Poll until CONN reaches a state in WANT, or TIMEOUT seconds pass.
Returns the state, so the caller can report what it got instead of timing out."
  (let ((deadline (+ (get-internal-real-time) (* timeout internal-time-units-per-second))))
    (loop while (< (get-internal-real-time) deadline)
          do (let ((state (cl-pnet-quic::quic-connection-state conn)))
               (when (member state want) (return state)))
             (sleep 0.02))
    (cl-pnet-quic::quic-connection-state conn)))

(defun mtls-start-server (port)
  (setf cl-pnet-quic:*quic-server-cert-path* (merge-pathnames "server-cert.pem" *cert-dir*)
        cl-pnet-quic:*quic-server-key-path* (merge-pathnames "server-key.pem" *cert-dir*))
  (cl-pnet-quic:quic-server-start :port port)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "mtls-el"))

(defun mtls-set-client-cert (name)
  "Offer the certificate named by NAME, or none when NAME is NIL.
NAME is a file stem: the certificate is NAME-cert.pem and the key beside it is
NAME-key.pem. Both are built from that one stem on purpose, because deriving
one path from the other by string surgery is how a test ends up signing with
the certificate."
  (setf cl-pnet-quic:*quic-client-cert-path*
        (and name (merge-pathnames (format nil "~A-cert.pem" name) *cert-dir*))
        cl-pnet-quic:*quic-client-key-path*
        (and name (merge-pathnames (format nil "~A-key.pem" name) *cert-dir*))))

(defun server-connections ()
  "Every server-side connection we currently hold, as a list."
  (let ((found '()))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                 (push v found)))
             cl-pnet-quic::*quic-connections*)
    found))

(defun new-server-connection (before)
  "The server connection that was not in BEFORE, or NIL.
Each handshake creates one on each side, and the client cannot see the
server's object, so the test watches the server's table for a newcomer."
  (let ((after (server-connections)))
    (first (set-difference after before :test #'eq))))

(defun mtls-server-verdict (before)
  "The server connection that is not in BEFORE, and whether it has accepted
the client's authentication. Verdict is NIL while the server is still
handshaking, or when it has rejected the client."
  (let ((conn (new-server-connection before)))
    (when conn
      (let ((state (cl-pnet-quic::quic-connection-state conn)))
        (cond ((member state '(:1rtt :confirmed)) (values conn t))
              ((member state '(:closing :drained :closed)) (values conn nil)))))))

(defun wait-for-server-verdict (before)
  "Wait for the server to have finished with this client's authentication.
Returns (values connection accepted). The client moves to 1-RTT as soon as it
has sent its own Finished, so the server is a step behind and sampling it once
is a race; here we wait for a verdict either way: accepted (1-RTT) or refused
(closing, drained or closed). After the timeout we report what we have and let
the assertions say what is wrong."
  (let ((deadline (+ (get-internal-real-time)
                     (* 8 internal-time-units-per-second))))
    (loop
      (multiple-value-bind (conn verdict) (mtls-server-verdict before)
        (when (or verdict conn
                  (>= (get-internal-real-time) deadline))
          (return (values conn verdict))))
      (sleep 0.05))))

(defun mtls-run (label port cert-stem expect-cert)
  "One handshake against a server that demands a client certificate, offering
the certificate named by CERT-STEM. EXPECT-CERT says whether the server
should accept it. Returns the client connection."
  (mtls-set-client-cert cert-stem)
  (format t "~%--- ~A ---~%" label)
  (let ((before (server-connections)))
    (let ((conn (cl-pnet-quic:quic-client-connect "127.0.0.1" port
                                            :server-name "localhost")))
      (wait-for-state conn '(:1rtt :closing) 8)
      (multiple-value-bind (server-conn accepted)
          (wait-for-server-verdict before)
        (let ((got-cert (and server-conn
                             (not (null
                                   (cl-pnet-quic::quic-connection-client-certificate
                                    server-conn)))))
              (up (string-upcase label)))
          (check (intern (concatenate 'string up "-CERTIFICATE"))
                 (eq got-cert (if expect-cert t nil))
                 (format nil "server accepted a client certificate: ~S" got-cert))
          (check (intern (concatenate 'string up "-HANDSHAKE"))
                 (eq accepted (if expect-cert t nil))
                 (format nil "server reached ~A"
                         (if server-conn
                             (cl-pnet-quic::quic-connection-state server-conn)
                             :no-server-connection)))
          conn)))))

(defun run-mtls-test ()
  (format t "~%=== QUIC mutual TLS test ===~%~%")
  ;; One server, one event loop: starting a second ev_run in the same process
  ;; trips libev's recursion-during-release assertion.
  (setf cl-pnet-quic:*quic-server-client-trust-store*
        (list (merge-pathnames "test-client-ca-cert.pem" *cert-dir*)))
  (mtls-start-server 44370)
  ;; A client whose certificate this CA signed completes the handshake.
  (mtls-run "trusted" 44370 "test-client" t)
  ;; A client offering a certificate that chains to no accepted CA is refused:
  ;; the server verifies the chain, so presenting any old certificate is not
  ;; enough. The server's own certificate is not signed by the client CA.
  (mtls-run "untrusted" 44370 "server" nil)
  (cl-pnet-quic:quic-server-stop)
  (format t "~%=== mutual TLS: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

;;; The server is stopped on every way out of this form, not just the way that
;;; works. A QUIC server left running keeps its port bound and its loop turning,
;;; and the next run in the same working tree then talks to a stale server
;;; instead of this one - which looks exactly like a defect in the code under
;;; test, and is not one. That has already cost an hour once.
(sb-ext:exit :abort t :code
             (if (unwind-protect
                      (run-mtls-test)
                    (ignore-errors (cl-pnet-quic:quic-server-stop)))
                 0 1))
