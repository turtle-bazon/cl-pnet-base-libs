;;; Interop against headless chromium: the strict browser HTTP/3 peer, run live.
;;;
;;; The parser suite pins what our messages mean; this pins that a real
;;; browser completes a handshake, reads our responses and renders the body.
;;; Chromium is driven with --origin-to-force-quic-on so its first connection
;;; is QUIC rather than TCP-plus-Alt-Svc, and it pins our self-signed test
;;; certificate with --ignore-certificate-errors-spki-list, computed from the
;;; certificate file at run time so rotating the test certificate does not
;;; silently unpin the target. No bypass flag substitutes: plain
;;; --ignore-certificate-errors and --allow-insecure-localhost do not apply
;;; to QUIC certificate verification in this build (netlog: CERTIFICATE_
;;; VERIFY_FAILED, alert 46), while the SPKI pin verifies the handshake
;;; through (netlog: CERTIFICATE_VERIFIED, CRYPTO_HANDSHAKE_COMPLETE).
;;;
;;; On request only (make interop-chromium), never in make test: it needs a
;;; chromium binary, and a missing peer is a skip, not a pass.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-interop-chromium.lisp

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun repo-file (relative)
  "RELATIVE under the working tree root, without hardcoding where it is."
  (merge-pathnames relative
                   (uiop:ensure-directory-pathname
                    (or (uiop:getenv "CL_PNET_ROOT")
                        (truename (merge-pathnames "../../"
                                                   (make-pathname :name nil :type nil
                                                                  :defaults *load-truename*)))))))

(defun chromium-present-p ()
  "T when a chromium binary answers."
  (let ((proc (sb-ext:run-program "/bin/sh" '("-c" "command -v chromium")
                                  :wait t :output nil :error nil)))
    (zerop (sb-ext:process-exit-code proc))))

(defun cert-spki-pin ()
  "Base64 SHA-256 of the test certificate's SPKI, or NIL when openssl or the
certificate is missing."
  (let ((proc (sb-ext:run-program
               "/bin/sh"
               (list "-c" (format nil "openssl x509 -in ~A -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary 2>/dev/null | openssl base64 2>/dev/null"
                                  (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))
               :wait t :output :stream :error nil)))
    (when (zerop (sb-ext:process-exit-code proc))
      (let ((line (read-line (sb-ext:process-output proc) nil nil)))
        (and line (string-trim '(#\Space #\Tab #\Newline #\Return) line))))))

(defun read-file-text (path)
  (when (probe-file path)
    (with-open-file (s path)
      (let ((buf (make-string (file-length s))))
        (read-sequence buf s)
        buf))))

(defun run-chromium-test ()
  (setf *pass* 0 *fail* 0)
  (format t "~%=== chromium interop test ===~%~%")
  (unless (chromium-present-p)
    (format t "  SKIP CHROMIUM-GET-200  no chromium binary~%")
    (format t "~%=== chromium interop: skipped, 0 failed ===~%~%")
    (return-from run-chromium-test t))
  (let ((pin (cert-spki-pin)))
    (unless pin
      (format t "  SKIP CHROMIUM-GET-200  openssl or the test certificate is missing~%")
      (format t "~%=== chromium interop: skipped, 0 failed ===~%~%")
      (return-from run-chromium-test t))
    (setf cl-pnet-quic:*quic-server-cert-path*
          (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
          cl-pnet-quic:*quic-server-key-path*
          (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
    (setf cl-pnet-quic::*quic-completed-handshakes* 0)
    (cl-pnet-quic:quic-server-start :port 44425)
    (bt:make-thread
     (lambda ()
       (handler-case (cl-pnet:event-loop-run)
         (serious-condition (c) (format t "  EL: ~A~%" c))))
     :name "el")
    (unwind-protect
         (let ((out "/tmp/chromium-interop-out.txt"))
           (when (probe-file out) (delete-file out))
           (sb-ext:run-program
            "/bin/sh"
            (list "-c" (format nil "timeout 60s chromium --headless=new --disable-gpu --enable-quic --origin-to-force-quic-on=127.0.0.1:44425 --ignore-certificate-errors-spki-list=~A --dump-dom --virtual-time-budget=15000 'https://127.0.0.1:44425/' > ~A 2>/dev/null"
                               pin out))
            :wait t)
           (sleep 1)
           (let ((text (or (read-file-text out) "")))
             (check 'chromium-get-200
                    (search "hello from pesekey" text)
                    (format nil "dom was: ~A" (subseq text 0 (min 200 (length text)))))
             (check 'chromium-handshake-counted
                    (> cl-pnet-quic::*quic-completed-handshakes* 0)
                    (format nil "completed=~A"
                            cl-pnet-quic::*quic-completed-handshakes*))))
      (handler-case (cl-pnet-quic:quic-server-stop)
        (serious-condition (c) (format t "  Server stop error: ~A~%" c)))))
  (format t "~%=== chromium interop: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(let ((ok (run-chromium-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (sb-ext:exit :abort t :code (if ok 0 1)))
