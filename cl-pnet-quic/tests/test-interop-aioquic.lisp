;;; Interop against aioquic: the strict third-party HTTP/3 peer, run live.
;;;
;;; The parser suite pins what our messages mean; this pins that a real
;;; implementation completes a handshake and reads our responses. aioquic
;;; parses SETTINGS as identifier/value varint pairs with no length field,
;;; exactly as RFC 9114 section 7.2.4 says; the length our payloads used to
;;; carry made it read the length as the next identifier, which is also what
;;; closed chromium with H3_SETTINGS_ERROR before the format was fixed.
;;;
;;; On request only (make interop-aioquic), never in make test: it needs a
;;; python3 with aioquic installed, and a missing peer is a skip, not a pass.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-interop-aioquic.lisp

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

(defun repo-root ()
  "The working tree root, without hardcoding where it is checked out."
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "CL_PNET_ROOT")
       (truename (merge-pathnames "../../"
                                  (make-pathname :name nil :type nil
                                                 :defaults *load-truename*))))))

(defun aioquic-present-p ()
  "T when python3 can import aioquic. Through /bin/sh: run-program here does
not resolve bare program names, which is why the existing external test also
goes through the shell."
  (let ((proc (sb-ext:run-program "/bin/sh" '("-c" "python3 -c 'import aioquic'")
                                  :wait t :output nil :error nil)))
    (zerop (sb-ext:process-exit-code proc))))

(defun read-file-text (path)
  (when (probe-file path)
    (with-open-file (s path)
      (let ((buf (make-string (file-length s))))
        (read-sequence buf s)
        buf))))

(defun run-aioquic-test ()
  (setf *pass* 0 *fail* 0)
  (format t "~%=== aioquic interop test ===~%~%")
  (unless (aioquic-present-p)
    (format t "  SKIP AIOQUIC-GET-200  python3+aioquic not installed~%")
    (format t "~%=== aioquic interop: skipped, 0 failed ===~%~%")
    (return-from run-aioquic-test t))
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (setf cl-pnet-quic::*quic-completed-handshakes* 0)
  (cl-pnet-quic:quic-server-start :port 44424)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (flet ((fetch (path tag)
                ;; Next to this file, not via the repo-root dance: the driver
                ;; needs truth here, not convention.
                (let ((out (format nil "/tmp/aioquic-interop-~A.txt" tag)))
                  (when (probe-file out) (delete-file out))
                  (sb-ext:run-program
                   "/bin/sh"
                   (list "-c" (format nil "timeout 30s python3 ~A 127.0.0.1 44424 ~A > ~A 2>&1"
                                      (merge-pathnames "aioquic-h3-get.py" *load-truename*)
                                      path out))
                   :wait t)
                  (sleep 1)
                  (or (read-file-text out) ""))))
         (let ((text (fetch "/" "small")))
           (check 'aioquic-get-200
                  (and (search "STATUS: 200" text)
                       (search "BODY: hello from pesekey" text))
                  (format nil "client said: ~A" (subseq text 0 (min 200 (length text)))))
           (check 'aioquic-handshake-counted
                  (> cl-pnet-quic::*quic-completed-handshakes* 0)
                  (format nil "completed=~A"
                          cl-pnet-quic::*quic-completed-handshakes*)))
         ;; A body larger than one packet used to be queued as a single
         ;; oversized STREAM frame, which the send path never picks: the
         ;; response arrived with headers and no data at all.
         (let ((text (fetch "/large" "large")))
           (check 'aioquic-get-large-body
                  (and (search "STATUS: 200" text)
                       (search "BODYLEN: 5000" text))
                  (format nil "client said: ~A" (subseq text 0 (min 200 (length text)))))))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c))))
  (format t "~%=== aioquic interop: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(let ((ok (run-aioquic-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (sb-ext:exit :abort t :code (if ok 0 1)))
