;;; External QUIC compliance test
;;; Tests our implementation against gnutls QUIC client (ngtcp2-based).

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

;;; The HTTP/3 datagram announcement is off for this run. The nghttp3 bundled
;;; with gnutls 3.8.x implements the pre-final draft of the datagram extension,
;;; where 0x33 is MAX_DATAGRAM_FRAME_SIZE rather than H3_DATAGRAM, so it reads
;;; our H3_DATAGRAM of 1 as a one-byte frame size, below the minimum, and
;;; answers H3_SETTINGS_ERROR before the connection is usable. One identifier
;;; cannot mean both things, this implementation follows the final RFC 9221, and
;;; this suite is here to measure interop with what is installed - so the switch
;;; is off and the collision is recorded in *H3-SEND-DATAGRAM-SETTINGS*. With it
;;; off the SETTINGS payload is empty again, exactly as before datagrams existed.
(setf cl-pnet-quic:*h3-send-datagram-settings* nil)

;;; Say so in the output, every run. This test is the only place that exercises
;;; a real third-party peer, so a line saying which mode it ran in is the only
;;; record of it that survives; and when the nghttp3 behind gnutls is upgraded
;;; to the final RFC 9221, this line is what makes it obvious that the switch
;;; below is no longer needed and can go.
(format t "~&=== external interop: HTTP Datagrams ANNOUNCED OFF, draft-mode peer ===~%")

(defvar *pass* 0)
(defvar *fail* 0)
(defvar *errors* nil)
(defvar *bg-client-proc* nil
  "Background gtlsclient process kept alive for tests needing a live conn.")

(defun find-live-server-conn ()
  "A :1rtt/:confirmed server conn, or NIL when none exists."
  (let ((found nil))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (and (eq (cl-pnet-quic::quic-connection-role v) :server)
                          (member (cl-pnet-quic::quic-connection-state v) '(:1rtt :confirmed)))
                 (setf found v)))
             cl-pnet-quic::*quic-connections*)
    found))

(defun ensure-live-server-conn ()
  "Return a live server conn, spawning a background gtlsclient when needed."
  (or (find-live-server-conn)
      (progn
        (setf *bg-client-proc*
              (sb-ext:run-program "/bin/sh"
                                  (list "-c" "exec gtlsclient --timeout=30s --handshake-timeout=10s --max-streams-bidi=10 127.0.0.1 44400 https://127.0.0.1:44400/ > /dev/null 2>&1")
                                  :wait nil))
        (loop repeat 100
              for c = (find-live-server-conn)
              when c return c
              do (sleep 0.1))
        (find-live-server-conn))))

(defun kill-bg-client ()
  "Stop the background gtlsclient, if any."
  (when (and *bg-client-proc* (sb-ext:process-alive-p *bg-client-proc*))
    (sb-ext:process-kill *bg-client-proc* 9))
  (setf *bg-client-proc* nil))

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (push (format nil "~A: ~A" name detail) *errors*)
             (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun read-file-head (path n)
  "The first N characters of PATH, or NIL when it is not there."
  (when (probe-file path)
    (with-open-file (s path)
      (let ((buf (make-string (min n (file-length s)))))
        (read-sequence buf s)
        buf))))

(defun count-server-conns-in-1rtt ()
  "How many connections the server currently holds in 1-RTT.
Drained connections may already be pruned from the table, so this is a lower
bound and the completed-handshake counter is the other half of the evidence."
  (let ((count 0))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (eq (cl-pnet-quic::quic-connection-state v) :1rtt)
                 (incf count)))
             cl-pnet-quic::*quic-connections*)
    count))

(defun run-gtlsclient (cmd)
  "Run CMD through the shell, waiting for a live server connection instead
of a fixed sleep, then kill it if it is still going. A loaded machine can
take longer than five seconds to finish a handshake that takes milliseconds
unloaded; the deadline below is the bound, not the wait."
  (let ((proc (sb-ext:run-program "/bin/sh" (list "-c" (concatenate 'string "exec " cmd))
                                  :wait nil :output :stream :error :stream)))
    (loop repeat 300
          when (or (find-live-server-conn)
                   (> cl-pnet-quic::*quic-completed-handshakes* 0)
                   (not (sb-ext:process-alive-p proc)))
            return nil
          do (sleep 0.1))
    (when (sb-ext:process-alive-p proc)
      (sb-ext:process-kill proc 9))
    (sleep 0.5)))

(defun external-test-1-handshake ()
  "gnutls QUIC client completes a handshake against our server."
  (format t "~%--- Test 1: gnutls QUIC client handshake ---~%")
  (force-output)
  (let ((output-file "/tmp/quic-compliance-out.txt")
        (error-file "/tmp/quic-compliance-err.txt"))
    (dolist (f (list output-file error-file))
      (when (probe-file f) (delete-file f)))
    (let ((cmd (format nil "gtlsclient --timeout=10s --no-quic-dump --exit-on-all-streams-close --handshake-timeout=10s --max-streams-bidi=10 127.0.0.1 44400 https://127.0.0.1:44400/test > ~A 2> ~A"
                        output-file error-file)))
      (format t "  Running: ~A~%" cmd)
      (force-output)
      (run-gtlsclient cmd))
    (let ((err (read-file-head error-file 500)))
      (when err
        (format t "  stderr: ~A~%" err)))
    (let ((conns (count-server-conns-in-1rtt)))
      (check 'server-received-connection
             (or (> conns 0)
                 (> cl-pnet-quic::*quic-completed-handshakes* 0))
             (format nil "conns-in-1rtt=~A, total-conns=~A, completed=~A"
                     conns
                     (hash-table-count cl-pnet-quic::*quic-connections*)
                     cl-pnet-quic::*quic-completed-handshakes*)))
    (let ((output (read-file-head output-file 2000))
          (err (read-file-head error-file 2000)))
      (when output
        (format t "  stdout (~A chars): ~A~%" (length output)
                (subseq output 0 (min 200 (length output)))))
      (when err
        (format t "  stderr (~A chars): ~A~%" (length err)
                (subseq err 0 (min 200 (length err))))))))

(defun external-test-2-server-data ()
  "The server can push data on a stream of the live connection."
  (format t "~%--- Test 2: Server->Client stream data ---~%")
  (force-output)
  (let ((server-conn (ensure-live-server-conn)))
    (if server-conn
        (progn
          (cl-pnet-quic:quic-server-send-data server-conn 1
            (flexi-streams:string-to-octets "Hello from server!" :external-format :latin-1)
            :fin t)
          (sleep 1)
          (check 'server-sent-data t "sent 18 bytes on stream 1"))
        (check 'server-sent-data nil "no live server conn"))))

(defun external-test-3-version ()
  "The connection we handed out is QUIC version 1."
  (format t "~%--- Test 3: QUIC version field ---~%")
  (force-output)
  (let ((server-conn (ensure-live-server-conn)))
    (if server-conn
        (progn
          (check 'quic-version-v1
                 (= (cl-pnet-quic::quic-connection-version server-conn) #x00000001)
                 (format nil "version=#x~8,'0X"
                         (cl-pnet-quic::quic-connection-version server-conn)))
          (kill-bg-client))
        (check 'quic-version-v1 nil "no live server conn"))))

(defun external-test-4-wire-traffic ()
  "Traffic went both ways. tcpdump needs root, so verify via a fresh client
exchange plus server-side evidence instead: the server must have sent packets
(loss-detection log non-empty) and received client packets (largest received
PN >= 0) on a server connection."
  (format t "~%--- Test 4: Bidirectional wire traffic ---~%")
  (force-output)
  (let ((cmd (format nil "exec gtlsclient --timeout=5s --no-quic-dump --no-http-dump --exit-on-all-streams-close --handshake-timeout=5s --max-streams-bidi=10 127.0.0.1 44400 https://127.0.0.1:44400/ > /dev/null 2>&1")))
    (sb-ext:run-program "/bin/sh" (list "-c" cmd) :wait t)
    (sleep 1))
  (let ((sent 0) (recvd nil))
    (maphash (lambda (k v)
               (declare (ignore k))
               (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                 (setf sent (+ sent (length (cl-pnet-quic::quic-connection-sent-packets v))))
                 (when (>= (cl-pnet-quic::quic-connection-largest-recv-pn v) 0)
                   (setf recvd t))))
             cl-pnet-quic::*quic-connections*)
    (check 'packets-captured (and (> sent 0) recvd)
           (format nil "sent-packets=~A client-pkts-received=~A" sent recvd))))

(defun external-start-server ()
  "Point the server at the repository certificate, start it, and get the
event loop running on its own thread."
  (setf cl-pnet-quic::*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*))
  (setf cl-pnet-quic::*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (format t "Starting QUIC server on port 44400...~%")
  (force-output)
  (cl-pnet-quic:quic-server-start :port 44400)
  (format t "Server started, starting event loop...~%")
  (force-output)
  (let ((el-ready (sb-thread:make-semaphore :count 0)))
    (bt:make-thread
     (lambda ()
       (sb-thread:signal-semaphore el-ready)
       (handler-case (cl-pnet:event-loop-run)
         (serious-condition (c)
           (format t "  EL error: ~A~%" c)
           (force-output))))
     :name "event-loop")
    (sb-thread:wait-on-semaphore el-ready :timeout 2)
    (sleep 0.3)))

(defun run-external-test ()
  (setf *pass* 0 *fail* 0 *errors* nil)
  (setf cl-pnet-quic::*quic-completed-handshakes* 0)
  (format t "~%=== External QUIC Compliance Test ===~%~%")
  (force-output)

  (handler-case
      (progn
        (external-start-server)
        (external-test-1-handshake)
        ;; Test 2 needs a live connection (drained ones are pruned).
        (external-test-2-server-data)
        (external-test-3-version)
        (external-test-4-wire-traffic)
        (format t "~%Cleaning up...~%")
        (force-output)
        (handler-case (cl-pnet-quic:quic-server-stop)
          (serious-condition (c) (format t "  Stop error: ~A~%" c))))

    (serious-condition (c)
      ;; Counted, so a crash cannot read as a clean run with fewer checks.
      (incf *fail*)
      (format t "~%=== CRASH: ~A ===~%" c)))

  (format t "~%=== ~A passed, ~A failed ===~%" *pass* *fail*)
  (when *errors*
    (format t "~%Failures:~%")
    (dolist (e (reverse *errors*))
      (format t "  - ~A~%" e)))
  (force-output)
  (= *fail* 0))

;;; The server is stopped on every way out of this form, not just the way that
;;; works. A QUIC server left running keeps its port bound and its loop turning,
;;; and the next run in the same working tree then talks to a stale server
;;; instead of this one - which looks exactly like a defect in the code under
;;; test, and is not one. That has already cost an hour once.
(sb-ext:exit :abort t :code
             (if (unwind-protect
                      (run-external-test)
                    (ignore-errors (cl-pnet-quic:quic-server-stop)))
                 0 1))
