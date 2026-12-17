;;; QUIC/H3 Test Suite
;;; Uses SBCL semaphores for reliable async synchronization.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)
(asdf:load-system :metabang-bind)

;;; The test server uses the repository's self-signed certificate, so the
;;; client has to trust it and address it by the name it carries. Without
;;; this the client refuses the certificate, which is the point: a QUIC
;;; client that cannot verify a peer has no authentication at all.
(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))


(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun wait-for-signal (sem &optional (timeout 10))
  "Wait on SEM up to TIMEOUT seconds. Returns T if signaled, NIL on timeout."
  (sb-thread:wait-on-semaphore sem :timeout timeout))

(defun make-signaling-callback ()
  "Returns (values sem result-cell callback).
   SEM is signaled when callback fires. RESULT-CELL holds (data)."
  (let ((sem (sb-thread:make-semaphore :count 0))
        (cell (list nil)))
    (values sem cell
            (lambda (c sid data)
              (declare (ignore c sid))
              (setf (car cell) data)
              (sb-thread:signal-semaphore sem)))))

(defun suite-find-server-conn ()
  "The server-side connection for the client we just connected."
  (let ((server-conn nil))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                 (setf server-conn v)))
             cl-pnet-quic::*quic-connections*)
    server-conn))

(defun suite-wait-state (conn states timeout-secs)
  "T when CONN's state joins STATES within TIMEOUT-SECS seconds. The client
check below polls; the server-side check used to assert once, so a server
a hundred milliseconds behind its client failed the run with nothing wrong."
  (let ((deadline (+ (get-universal-time) timeout-secs)))
    (loop while (< (get-universal-time) deadline)
          when (member (cl-pnet-quic::quic-connection-state conn) states)
            return t
          do (sleep 0.1))))

(defun suite-check-handshake (conn)
  "The client's connection reaches 1-RTT. The handshake fires no stream
callback, so poll the connection state."
  (check 'handshake
         (let ((deadline (+ (get-internal-real-time)
                            (* 5 internal-time-units-per-second))))
           (loop while (< (get-internal-real-time) deadline)
                 do (when (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
                      (return t))
                    (sleep 0.01)))
         (format nil "state=~A" (cl-pnet-quic::quic-connection-state conn))))

(defun suite-check-small-streams (conn server-conn)
  "One stream in each direction, then a 2048-byte stream in each direction."
  (when server-conn
    (multiple-value-bind (sem cell cb) (make-signaling-callback)
      (setf (cl-pnet-quic::quic-connection-stream-complete-callback conn) cb)
      (cl-pnet-quic:quic-server-send-data server-conn 4
        (flexi-streams:string-to-octets "Hello from server!" :external-format :latin-1)
        :fin t)
      (check 'server-to-client-stream
             (and (wait-for-signal sem 5) (car cell))
             "timeout")))
  (when server-conn
    (multiple-value-bind (sem cell cb) (make-signaling-callback)
      (setf (cl-pnet-quic::quic-connection-stream-complete-callback server-conn) cb)
      (cl-pnet-quic:quic-client-send-data conn 0
        (flexi-streams:string-to-octets "Hello from client!" :external-format :latin-1)
        :fin t)
      (check 'client-to-server-stream
             (and (wait-for-signal sem 5) (car cell))
             "timeout")))
  (when server-conn
    (multiple-value-bind (sem cell cb) (make-signaling-callback)
      (setf (cl-pnet-quic::quic-connection-stream-complete-callback conn) cb)
      (let ((big (make-array 2048 :element-type '(unsigned-byte 8))))
        (dotimes (i 2048) (setf (aref big i) (mod i 256)))
        (cl-pnet-quic:quic-server-send-data server-conn 8 big :fin t)
        (let ((got (and (wait-for-signal sem 10) (car cell))))
          (check 'large-payload
                 (and got (= (length got) 2048))
                 (format nil "got ~A bytes" (if got (length got) 0)))))))
  (when server-conn
    (multiple-value-bind (sem cell cb) (make-signaling-callback)
      (setf (cl-pnet-quic::quic-connection-stream-complete-callback server-conn) cb)
      (let ((big (make-array 2048 :element-type '(unsigned-byte 8))))
        (dotimes (i 2048) (setf (aref big i) (mod (+ i 128) 256)))
        (cl-pnet-quic:quic-client-send-data conn 12 big :fin t)
        (let ((got (and (wait-for-signal sem 10) (car cell))))
          (check 'large-payload-reverse
                 (and got (= (length got) 2048))
                 (format nil "got ~A bytes" (if got (length got) 0))))))))

(defun suite-check-multiple-streams (conn server-conn)
  "Two client streams at once reach the server intact."
  (when server-conn
    (multiple-value-bind (sem16 cell16 cb16) (make-signaling-callback)
      (multiple-value-bind (sem20 cell20 cb20) (make-signaling-callback)
        (setf (cl-pnet-quic::quic-connection-stream-complete-callback server-conn)
              (lambda (c sid data)
                (cond ((= sid 16) (funcall cb16 c sid data))
                      ((= sid 20) (funcall cb20 c sid data)))))
        (cl-pnet-quic:quic-client-send-data conn 16 #(65 66) :fin t)
        (cl-pnet-quic:quic-client-send-data conn 20 #(67 68) :fin t)
        (let ((s16 (and (wait-for-signal sem16 5) (car cell16)))
              (s20 (and (wait-for-signal sem20 5) (car cell20))))
          (check 'multiple-streams
                 (and s16 s20 (= (length s16) 2) (= (length s20) 2))
                 "timeout"))))))

(defun suite-check-h3-request (conn server-conn)
  "An HTTP/3 request on stream 24, which is unused because stream 4 is
half-closed-local from the small-stream test."
  (when (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
    (multiple-value-bind (sem cell cb) (make-signaling-callback)
      (setf (cl-pnet-quic::quic-connection-stream-complete-callback server-conn) cb)
      (let ((h3 (cl-pnet-quic:make-h3-connection :quic-conn conn)))
        (cl-pnet-quic:h3-send-request h3 24 "GET" "/test"
                                (list (cons "host" "localhost"))))
      (let ((got (and (wait-for-signal sem 5) (car cell))))
        (check 'h3-request-sent
               (and got (> (length got) 0))
               (format nil "got ~A bytes" (if got (length got) 0)))))))

(defun suite-start-server ()
  "Point the server at the repository certificate, start it on 44399, and get
the event loop running on its own thread."
  (setf cl-pnet-quic::*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*))
  (setf cl-pnet-quic::*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (format t "Starting server...~%")
  (force-output)
  (cl-pnet-quic:quic-server-start :port 44399)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL error: ~A~%" c))))
   :name "event-loop"))

(defun suite-check-version (conn server-conn)
  "The negotiated version is QUIC v1 on both ends. The external suite asserts
this against a third-party peer; the internal suite asserts the same against
our own, so a version regression fails here rather than only in interop."
  (check 'quic-version-v1-client
         (= (cl-pnet-quic::quic-connection-version conn) #x00000001)
         (format nil "version=#x~8,'0X"
                 (cl-pnet-quic::quic-connection-version conn)))
  (when server-conn
    (check 'quic-version-v1-server
           (= (cl-pnet-quic::quic-connection-version server-conn) #x00000001)
           (format nil "version=#x~8,'0X"
                   (cl-pnet-quic::quic-connection-version server-conn)))))

(defun suite-check-wire-traffic (server-conn)
  "Packets went both ways on the live connection: the server sent some, and it
received client packets. Same evidence the external suite reads off its
connection, so the internal run proves as much about the wire as the interop
run does."
  (when server-conn
    (let ((sent (length (cl-pnet-quic::quic-connection-sent-packets server-conn)))
          (recvd (cl-pnet-quic::quic-connection-largest-recv-pn server-conn)))
      (check 'packets-sent (> sent 0)
             (format nil "sent-packets=~A" sent))
      (check 'client-packets-received (>= recvd 0)
             (format nil "largest-recv-pn=~A" recvd)))))

(defun suite-run-network-tests ()
  "The live-connection checks: handshake, streams, then HTTP/3."
  (format t "Connecting client...~%")
  (force-output)
  (let ((conn (cl-pnet-quic:quic-client-connect "127.0.0.1" 44399 :server-name "localhost")))
    (suite-check-handshake conn)
    (let ((server-conn (suite-find-server-conn)))
      (when (and (member (cl-pnet-quic::quic-connection-state conn) '(:1rtt :confirmed))
                 server-conn)
        ;; The external suite's handshake check reads the server side, so this
        ;; one does too: both ends in 1-RTT, not just the client.
        (check 'handshake-server-side
               (suite-wait-state server-conn '(:1rtt :confirmed) 10)
               (format nil "server state=~A"
                       (cl-pnet-quic::quic-connection-state server-conn))))
      (suite-check-version conn server-conn)
      (suite-check-small-streams conn server-conn)
      (suite-check-multiple-streams conn server-conn)
      (suite-check-h3-request conn server-conn)
      (suite-check-wire-traffic server-conn))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c)))))

(load (merge-pathnames "test-parser-regressions.lisp"
                         (make-pathname :name nil :type nil :defaults *load-truename*)))

(defun run-parser-regression-tests ()
  "Fold the offline parser regressions into this suite's counters."
  (format t "~%--- parser regressions ---~%")
  (dolist (r (cl-pnet-quic-parser-tests::run-parser-regressions))
    (destructuring-bind (name passed detail) r
      (check name passed detail))))

(defun run-tests ()
  (setf *pass* 0 *fail* 0)
  (format t "~%=== QUIC/H3 Test Suite ===~%~%")
  (force-output)
  (handler-case
      (progn
        (suite-start-server)
        (suite-run-network-tests))
    (serious-condition (c)
      ;; Counted, so a crash cannot read as a clean run with fewer checks.
      (incf *fail*)
      (format t "~%=== CRASH: ~A ===~%" c)))
  (run-parser-regression-tests)
  (format t "~%=== ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (force-output)
  (= *fail* 0))

(sb-ext:exit :abort t :code (if (run-tests) 0 1))
