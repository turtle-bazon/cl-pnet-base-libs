;;; Interop-scenario tests: the standard exchanges, run live.
;;;
;;; The parser suite pins what each message means; these pin that the
;;; exchanges actually happen between our own client and server. Retry forces
;;; the address-validation round trip, and a server close has to reach the
;;; client as a state change rather than silence.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-interop.lisp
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

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun interop-start-server (port)
  "Point the server at the repository certificate and start it on PORT, with
the event loop on its own thread."
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (cl-pnet-quic:quic-server-start :port port)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el"))

(defun interop-wait-state (conn states timeout-secs)
  "T when CONN reaches one of STATES within TIMEOUT-SECS seconds."
  (let ((deadline (+ (get-universal-time) timeout-secs)))
    (loop while (< (get-universal-time) deadline)
          when (member (cl-pnet-quic::quic-connection-state conn) states)
            return t
          do (sleep 0.1))))

(defun run-interop-test ()
  (format t "~%=== Interop scenarios test ===~%~%")
  ;; Retry round trip: the server challenges every tokenless Initial, and the
  ;; client answers with a token and completes the handshake anyway.
  (setf cl-pnet-quic::*quic-require-retry* t)
  (interop-start-server 44393)
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44393
                                                  :server-name "localhost")))
         (check 'retry-handshake-completes
                (interop-wait-state client '(:1rtt :confirmed) 15)
                (format nil "state ~A"
                        (cl-pnet-quic::quic-connection-state client)))
         (check 'retry-was-used
                (let ((used nil))
                  (maphash (lambda (k v)
                             (declare (ignore k))
                             (when (and (eq (cl-pnet-quic::quic-connection-role v) :server)
                                        (cl-pnet-quic::quic-connection-retry-used-p v))
                               (setf used t)))
                           cl-pnet-quic::*quic-connections*)
                  used)
                "no server connection went through Retry")
         ;; Server close propagation: closing the server side has to move the
         ;; client out of 1-RTT, not leave it sending into silence.
         (let ((server-conn nil))
           (maphash (lambda (k v)
                      (declare (ignore k))
                      (when (eq (cl-pnet-quic::quic-connection-role v) :server)
                        (setf server-conn v)))
                    cl-pnet-quic::*quic-connections*)
           (when server-conn
             (cl-pnet-quic::quic-close-connection server-conn)
             (check 'close-reaches-client
                    (interop-wait-state client '(:closing :drained :closed) 10)
                    (format nil "client state ~A"
                            (cl-pnet-quic::quic-connection-state client))))))
    (setf cl-pnet-quic::*quic-require-retry* nil)
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c))))
  ;; Outside UNWIND-PROTECT, which returns its cleanup's value: read from
  ;; inside it, the tally was QUIC-SERVER-STOP's return and the process exited
  ;; 1 with every check passing.
  (format t "~%=== Interop scenarios: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(defun interop-wait-peer-addr (conn host port timeout-secs)
  "T when CONN's peer address becomes HOST:PORT within TIMEOUT-SECS."
  (let ((deadline (+ (get-universal-time) timeout-secs)))
    (loop while (< (get-universal-time) deadline)
          for addr = (cl-pnet-quic::quic-connection-peer-addr conn)
          when (and (equal (getf addr :address) host)
                    (= (getf addr :port) port))
            return t
          do (sleep 0.2))))

(defun run-preferred-test ()
  (format t "~%=== Preferred address migration test ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  ;; The preferred address lives on its own port, so migration is observable:
  ;; same host, different port, and the server answers from there afterwards.
  (cl-pnet-quic:quic-server-start :port 44402
                             :preferred-address "127.0.0.1" :preferred-port 44403)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44402
                                                  :server-name "localhost")))
         (check 'preferred-handshake-completes
                (interop-wait-state client '(:1rtt :confirmed) 15)
                (format nil "state ~A"
                        (cl-pnet-quic::quic-connection-state client)))
         ;; The client validates toward the preferred address once confirmed,
         ;; and its peer address follows when validation succeeds.
         (check 'preferred-migrated
                (interop-wait-peer-addr client "127.0.0.1" 44403 15)
                (format nil "peer ~A"
                        (cl-pnet-quic::quic-connection-peer-addr client)))
         ;; Traffic still flows on the migrated path, client to server.
         (cl-pnet-quic:quic-client-send-data client 0
           (flexi-streams:string-to-octets "after-migration" :external-format :latin-1)
           :fin t)
         (check 'preferred-traffic-flows
                (loop repeat 100
                      for got = (let ((found nil))
                                  (maphash (lambda (k v)
                                             (declare (ignore k))
                                             (when (and (eq (cl-pnet-quic::quic-connection-role v) :server)
                                                        (cl-pnet-quic::quic-get-stream v 0))
                                               (setf found (copy-seq (cl-pnet-quic::quic-stream-recv-buffer
                                                                      (cl-pnet-quic::quic-get-stream v 0))))))
                                           cl-pnet-quic::*quic-connections*)
                                  found)
                      when (and got (search "after-migration"
                                            (flexi-streams:octets-to-string got :external-format :latin-1)))
                        return t
                      do (sleep 0.1))
                "migrated bytes never arrived"))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c))))
  (format t "~%=== Preferred address: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(defun run-ipv6-test ()
  (format t "~%=== IPv6 loopback test ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  ;; The whole stack in v6: server bound to ::1, client dialling ::1. The only
  ;; v6-specific step is the client's socket family, which follows the dialled
  ;; address; everything above the socket passes addresses as strings.
  (let ((server (cl-pnet-quic:quic-server-start :address "::1" :port 44422)))
    (if (null server)
        ;; Absence of v6 is not a failure of the stack, same as the socket
        ;; contract tests: note it and stay green.
        (format t "  SKIP IPV6-HANDSHAKE-COMPLETES  no IPv6 loopback on this host~%")
        (progn
          (bt:make-thread
           (lambda ()
             (handler-case (cl-pnet:event-loop-run)
               (serious-condition (c) (format t "  EL: ~A~%" c))))
           :name "el")
          (unwind-protect
               (let ((client (cl-pnet-quic:quic-client-connect "::1" 44422
                                                          :server-name "localhost")))
                 (check 'ipv6-handshake-completes
                        (interop-wait-state client '(:1rtt :confirmed) 15)
                        (format nil "state ~A"
                                (cl-pnet-quic::quic-connection-state client)))
                 ;; Traffic still flows on the v6 path, client to server.
                 (cl-pnet-quic:quic-client-send-data client 0
                   (flexi-streams:string-to-octets "over-ipv6" :external-format :latin-1)
                   :fin t)
                 (check 'ipv6-traffic-flows
                        (loop repeat 100
                              for got = (let ((found nil))
                                          (maphash (lambda (k v)
                                                     (declare (ignore k))
                                                     (when (and (eq (cl-pnet-quic::quic-connection-role v) :server)
                                                                (cl-pnet-quic::quic-get-stream v 0))
                                                       (setf found (copy-seq (cl-pnet-quic::quic-stream-recv-buffer
                                                                              (cl-pnet-quic::quic-get-stream v 0))))))
                                                   cl-pnet-quic::*quic-connections*)
                                          found)
                              when (and got (search "over-ipv6"
                                                    (flexi-streams:octets-to-string got :external-format :latin-1)))
                                return t
                              do (sleep 0.1))
                        "v6 bytes never arrived"))
            (handler-case (cl-pnet-quic:quic-server-stop)
              (serious-condition (c) (format t "  Server stop error: ~A~%" c)))))))
  (format t "~%=== IPv6 loopback: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(let ((ok (run-interop-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (setf *pass* 0 *fail* 0)
  (when ok
    (setf ok (run-preferred-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (setf *pass* 0 *fail* 0)
  (when ok
    (setf ok (run-ipv6-test)))
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (sb-ext:exit :abort t :code (if ok 0 1)))
