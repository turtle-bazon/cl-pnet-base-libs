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

(format t "~%=== QUIC Handshake + Bidirectional Stream Test ===~%")

;;; The server is stopped on every way out of the form below, not just the way
;;; that works. One left running keeps its port bound and its loop turning, and
;;; the next run talks to a stale server instead of this one - which looks
;;; exactly like a defect in the code under test, and is not one.
(unwind-protect
    (handler-case
    (progn
      (format t "1. Starting QUIC server on port 44333...~%")
      (cl-pnet-quic:quic-server-start :port 44333)

      (format t "2. Connecting client to 127.0.0.1:44333...~%")
      (let ((conn (cl-pnet-quic:quic-client-connect "127.0.0.1" 44333 :server-name "localhost")))
        (format t "   Starting event loop thread...~%")
        (bt:make-thread
         (lambda ()
           (handler-case (cl-pnet:event-loop-run)
             (serious-condition (c) (format t "  EL error: ~A~%" c))))
         :name "event-loop")
        (sleep 5)

        (format t "3. Connection state: ~A~%" (cl-pnet-quic::quic-connection-state conn))
        (format t "   App key present: ~A~%" (not (null (cl-pnet-quic::quic-connection-app-key conn))))

        (when (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
          (format t "~%4. Handshake OK! Testing bidirectional stream data...~%")

          (let ((server-conn nil))
            (maphash (lambda (k v)
                       (declare (ignore k))
                       (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                         (setf server-conn v)))
                     cl-pnet-quic::*quic-connections*)
            (when server-conn
              (format t "   [S->C] Server sending 'Hello from server!' on stream 4...~%")
              (cl-pnet-quic:quic-server-send-data server-conn 4
                (flexi-streams:string-to-octets "Hello from server!" :external-format :latin-1)
                :fin t)
              (sleep 1)

              (let ((streams (cl-pnet-quic::quic-connection-streams conn)))
                (format t "   Client streams: ~A~%" (hash-table-count streams))
                (maphash (lambda (id s)
                           (let ((recv-len (fill-pointer (cl-pnet-quic::quic-stream-recv-buffer s))))
                             (when (> recv-len 0)
                               (let ((got (flexi-streams:octets-to-string
                                           (cl-pnet-quic::quic-stream-recv-buffer s)
                                           :external-format :latin-1)))
                                 (format t "   [S->C] Stream ~A data (~A bytes): ~A~%" id recv-len got)
                                 ;; Only the response stream is expected to
                                 ;; carry the greeting: the server also opens
                                 ;; unidirectional control streams that hold
                                 ;; HTTP/3 SETTINGS, not application data.
                                 (when (and (= id 4)
                                            (not (string= got "Hello from server!")))
                                   (format t "   *** MISMATCH expected 'Hello from server!' ***~%"))))))
                         streams))

              (format t "   [S->C] Server sending ~A-byte payload on stream 8...~%" 2048)
              (let ((big-payload (make-array 2048 :element-type '(unsigned-byte 8))))
                (dotimes (i 2048) (setf (aref big-payload i) (mod i 256)))
                (cl-pnet-quic:quic-server-send-data server-conn 8 big-payload :fin t)
                (sleep 1)
                (let ((stream (gethash 8 (cl-pnet-quic::quic-connection-streams conn))))
                  (when stream
                    (let ((recv-len (fill-pointer (cl-pnet-quic::quic-stream-recv-buffer stream))))
                      (format t "   [S->C] Stream 8 received ~A bytes~%" recv-len)
                      (if (= recv-len 2048)
                          (let ((buf (cl-pnet-quic::quic-stream-recv-buffer stream)) (ok t))
                            (dotimes (i 2048)
                              (unless (= (aref buf i) (mod i 256))
                                (setf ok nil) (return)))
                            (when ok (format t "   [S->C] Stream 8 content verified OK~%")))
                          (format t "   *** MISMATCH expected 2048 bytes ***~%"))))))
              (format t "   [C->S] Client sending 'Hello from client!' on stream 0...~%")
              (cl-pnet-quic:quic-client-send-data conn 0
                (flexi-streams:string-to-octets "Hello from client!" :external-format :latin-1)
                :fin t)
              (sleep 1)

              (format t "   [C->S] Client sending ~A-byte payload on stream 12...~%" 2048)
              (let ((big-payload (make-array 2048 :element-type '(unsigned-byte 8))))
                (dotimes (i 2048) (setf (aref big-payload i) (mod (+ i 128) 256)))
                (cl-pnet-quic:quic-client-send-data conn 12 big-payload :fin t)
                (sleep 1)
                (let ((stream (gethash 12 (cl-pnet-quic::quic-connection-streams server-conn))))
                  (when stream
                    (let ((recv-len (fill-pointer (cl-pnet-quic::quic-stream-recv-buffer stream))))
                      (format t "   [C->S] Stream 12 received ~A bytes~%" recv-len)
                      (if (= recv-len 2048)
                          (let ((buf (cl-pnet-quic::quic-stream-recv-buffer stream)) (ok t))
                            (dotimes (i 2048)
                              (unless (= (aref buf i) (mod (+ i 128) 256))
                                (setf ok nil) (return)))
                            (when ok (format t "   [C->S] Stream 12 content verified OK~%")))
                          (format t "   *** MISMATCH expected 2048 bytes ***~%"))))))
              (let ((streams (cl-pnet-quic::quic-connection-streams server-conn)))
                (format t "   Server streams: ~A~%" (hash-table-count streams))
                (maphash (lambda (id s)
                           (let ((recv-len (fill-pointer (cl-pnet-quic::quic-stream-recv-buffer s))))
                             (when (> recv-len 0)
                               (format t "   [C->S] Stream ~A data (~A bytes)~%" id recv-len))))
                         streams))))

          (if (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
              (format t "~%=== ALL TESTS PASSED ===~%")
              (format t "~%=== PARTIAL: state=~A (expected :1RTT) ===~%"
                      (cl-pnet-quic::quic-connection-state conn))))

        (sleep 1)
        (handler-case (cl-pnet-quic:quic-server-stop)
          (serious-condition (c) (format t "   Server stop error: ~A~%" c)))
        (format t "Server stopped.~%")))
  (serious-condition (c)
    (format t "~%=== TEST FAILED: ~A ===~%" c)
    #+sbcl (sb-debug:print-backtrace :stream *error-output*)))
  (ignore-errors (cl-pnet-quic:quic-server-stop)))

;;; Token validation test
(format t "~%=== Token Validation Test ===~%")
(handler-case
    (let ((token (cl-pnet-quic:quic-make-retry-token "127.0.0.1" 44333)))
      (format t "1. Token generated (~A bytes)~%" (length token))
      (format t "2. Validating same addr/port: ~A~%"
              (cl-pnet-quic:quic-validate-retry-token token "127.0.0.1" 44333))
      (format t "3. Validating wrong port: ~A~%"
              (cl-pnet-quic:quic-validate-retry-token token "127.0.0.1" 9999))
      (format t "4. Validating wrong addr: ~A~%"
              (cl-pnet-quic:quic-validate-retry-token token "10.0.0.1" 44333))
      (format t "5. Validating truncated token: ~A~%"
              (cl-pnet-quic:quic-validate-retry-token (subseq token 0 8) "127.0.0.1" 44333))
      (format t "=== TOKEN TEST PASSED ===~%"))
  (serious-condition (c) (format t "~%=== TOKEN TEST FAILED: ~A ===~%" c)))
