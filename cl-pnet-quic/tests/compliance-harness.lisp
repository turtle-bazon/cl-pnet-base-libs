;;; Publishable QUIC/HTTP3 compliance harness.
;;;
;;; Runs client-side compliance checks against a QUIC/HTTP3 target.
;;; Configure with environment variables:
;;;
;;;   QUIC_TARGET_HOST            default 127.0.0.1
;;;   QUIC_TARGET_PORT            default 4433
;;;   QUIC_TARGET_PATH            default /
;;;   QUIC_TARGET_SERVER_NAME     default QUIC_TARGET_HOST
;;;   QUIC_TARGET_ALPN            default h3
;;;   QUIC_TRUST_CERT            path to a PEM trust store (optional)
;;;   QUIC_EXPECTED_STATUS       default 200
;;;   QUIC_EXPECTED_BODY         substring expected in the response body (optional)
;;;   QUIC_TIMEOUT                seconds, default 10
;;;   QUIC_OUTPUT                JSON report path (optional)
;;;
;;; Run:
;;;   sbcl --non-interactive --load cl-pnet-quic/tests/compliance-harness.lisp

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(in-package :cl-user)

(defvar *harness-results* nil)
(defvar *harness-pass* 0)
(defvar *harness-fail* 0)

(defun harness-config (name default)
  (or (uiop:getenv name) default))

(defun harness-int (name default)
  (let ((v (uiop:getenv name)))
    (if v (parse-integer v :junk-allowed t) default)))

(defun harness-record (name passed detail)
  (push (list :name name :passed (if passed t nil) :detail (or detail ""))
        *harness-results*)
  (if passed (incf *harness-pass*) (incf *harness-fail*))
  (format t "  ~A ~A~@[  ~A~]~%" (if passed "PASS" "FAIL") name detail)
  (force-output))

(defun harness-wait (done-p timeout)
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (loop until (or (funcall done-p)
                    (>= (get-internal-real-time) deadline))
          do (sleep 0.05))
    (funcall done-p)))

(defun harness-json-escape (s)
  (let ((out (make-string-output-stream)))
    (loop for ch across (princ-to-string s) do
      (case ch
        (#\" (write-string "\\\"" out))
        (#\\ (write-string "\\\\" out))
        (#\Newline (write-string "\\n" out))
        (t (write-char ch out))))
    (get-output-stream-string out)))

(defun harness-write-json (path)
  (with-open-file (s path :direction :output :if-exists :supersede)
    (format s "{~%  \"summary\": {\"passed\": ~D, \"failed\": ~D, \"total\": ~D},~%"
            *harness-pass* *harness-fail* (+ *harness-pass* *harness-fail*))
    (format s "  \"target\": {\"host\": \"~A\", \"port\": ~D, \"path\": \"~A\"},~%"
            (harness-config "QUIC_TARGET_HOST" "127.0.0.1")
            (harness-int "QUIC_TARGET_PORT" 4433)
            (harness-config "QUIC_TARGET_PATH" "/"))
    (format s "  \"results\": [~%")
    (loop for r in (nreverse *harness-results*)
          for i from 0 do
      (format s "    {\"name\": \"~A\", \"passed\": ~A, \"detail\": \"~A\"}~:[~;,~]~%"
              (harness-json-escape (getf r :name))
              (if (getf r :passed) "true" "false")
              (harness-json-escape (getf r :detail))
              (< i (1- (length *harness-results*)))))
    (format s "  ]~%}~%")))

(defun run-compliance-harness ()
  (setf *harness-results* nil *harness-pass* 0 *harness-fail* 0)
  (let* ((host (harness-config "QUIC_TARGET_HOST" "127.0.0.1"))
         (port (harness-int "QUIC_TARGET_PORT" 4433))
         (path (harness-config "QUIC_TARGET_PATH" "/"))
         (sni (harness-config "QUIC_TARGET_SERVER_NAME" host))
         (alpn (harness-config "QUIC_TARGET_ALPN" "h3"))
         (timeout (harness-int "QUIC_TIMEOUT" 10))
         (expected-status (harness-int "QUIC_EXPECTED_STATUS" 200))
         (expected-body (uiop:getenv "QUIC_EXPECTED_BODY"))
         (trust-cert (uiop:getenv "QUIC_TRUST_CERT"))
         (answers (make-hash-table :test 'eql)))
    (when trust-cert
      (setf cl-pnet-quic:*quic-client-trust-store*
            (list (pathname trust-cert))))
    (format t "~%=== QUIC/HTTP3 Compliance Harness ===~%")
    (format t "Target: ~A:~D~%Path: ~A~%ALPN: ~A~%~%" host port path alpn)
    (force-output)
    (handler-case
        (let ((conn (cl-pnet-quic:quic-client-connect host port
                                                 :server-name sni
                                                 :alpn (list alpn))))
          (bt:make-thread (lambda () (handler-case (cl-pnet:event-loop-run)
                                       (serious-condition (c) (format t "  EL: ~A~%" c))))
                          :name "event-loop")
          (unwind-protect
               (progn
                 (harness-record 'handshake
                                 (harness-wait (lambda ()
                                                 (member (cl-pnet-quic::quic-connection-state conn)
                                                         '(:1rtt :confirmed)))
                                               timeout)
                                 (format nil "state=~A"
                                         (cl-pnet-quic::quic-connection-state conn)))
                 (harness-record 'quic-version-v1
                                 (= (cl-pnet-quic::quic-connection-version conn) #x00000001)
                                 (format nil "version=#x~8,'0X"
                                         (cl-pnet-quic::quic-connection-version conn)))
                 (harness-record 'alpn-h3
                                 (equal (cl-pnet-quic::quic-connection-negotiated-alpn conn) alpn)
                                 (format nil "negotiated=~A" (cl-pnet-quic::quic-connection-negotiated-alpn conn)))
                 (let ((stream-id (cl-pnet-quic:h3-client-request
                                   conn "GET" path
                                   :headers (list (cons "host" (or sni host)))
                                   :callback (lambda (sid status headers body)
                                               (declare (ignore sid headers))
                                               (setf (gethash sid answers) (list status body))))))
                   (harness-record 'request-sent (not (null stream-id))
                                  (if stream-id (format nil "stream=~D" stream-id) "no stream"))
                   (let ((done (harness-wait (lambda () (gethash stream-id answers)) timeout)))
                     (let* ((resp (gethash stream-id answers))
                            (status (first resp))
                            (body (second resp))
                            (body-text (when body
                                         (ignore-errors (flexi-streams:octets-to-string body :external-format :utf-8)))))
                       (harness-record 'http-status
                                      (eql status expected-status)
                                      (format nil "status=~A expected=~A" status expected-status))
                       (harness-record 'http-body-present
                                      (and body (plusp (length body)))
                                      (format nil "bytes=~A" (if body (length body) 0)))
                       (when expected-body
                         (harness-record 'http-body-contains-expected
                                        (and body-text (search expected-body body-text))
                                        (format nil "expected=~S" expected-body)))))))
          (ignore-errors (cl-pnet-quic:quic-client-close conn))))
    (serious-condition (c)
      (harness-record 'harness-crash nil (princ-to-string c))))
  (let ((out (uiop:getenv "QUIC_OUTPUT")))
    (when out (harness-write-json out)))
  (format t "~%=== ~A passed, ~A failed ===~%" *harness-pass* *harness-fail*)
  (force-output)
  (= *harness-fail* 0)))

(unwind-protect
    (sb-ext:exit :abort t :code (if (run-compliance-harness) 0 1))
  (ignore-errors (cl-pnet-quic:quic-server-stop)))
