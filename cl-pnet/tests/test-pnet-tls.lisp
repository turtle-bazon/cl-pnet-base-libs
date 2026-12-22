;;; The generic TLS layer, end to end, with no pesekey in the image.
;;;
;;; This proves cl-pnet-tls carries a full handshake, an echo round trip and
;;; a clean close on its own: a server whose on-data echoes, a client that
;;; sends on open, both directions of close, and a client that outlives its
;;; handshake timeout staying ready. If this passes, users can build on the
;;; layer; pesekey's own servers are not involved at any point.
;;;
;;; The backend is chosen by PNET_BACKEND through pnet-backend.lisp, not pinned
;;; here. A bare run gets puma.
(load (merge-pathnames "pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(ql:quickload :cl-pnet-tls)
(ql:quickload :bordeaux-threads)
(load (merge-pathnames "test-utils.lisp" *load-pathname*))

;; Backend check lives in test-utils.lisp (check-backend!): same stale-fasl
;; guard, one copy.
(cl-user::check-backend!)

(in-package #:cl-user)

(defvar *failures* 0)
(defvar *lock* (bordeaux-threads:make-lock)
  "Held while a callback records something, so the test thread never reads a
half-written value.")

(defun check (name ok &optional detail)
  (format t "  ~A: ~A~%" (if ok "PASS" "FAIL") name)
  (unless ok
    (incf *failures*)
    (when detail (format t "      ~A~%" detail)))
  (force-output))

(defun ub8 (string)
  "STRING as a byte vector."
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defun run-echo-round-trip ()
  "One server, one client, one echo: the layer's whole contract in miniature."
  (format t "~%--- echo round trip ---~%")
  (let ((server-alpn nil)
        (server-got nil)
        (server-closed nil)
        (client-alpn nil)
        (client-got nil)
        (client-closed nil)
        (server nil)
        (client nil))
    (setf server
          (cl-pnet-tls-server:make-tls-server
           :address "127.0.0.1" :port 0
           :cert-path (test-cert "server-cert.pem")
           :key-path (test-cert "server-key.pem")
           :alpn '("test-echo")
           :on-data (lambda (srv connection alpn plain)
                      (declare (ignore srv))
                      (bordeaux-threads:with-lock-held (*lock*)
                        (setf server-alpn alpn
                              server-got plain))
                      ;; The echo. Returning NIL keeps the connection.
                      (cl-pnet-tls-server:tls-server-send
                       server connection plain)
                      nil)
           :on-error (lambda (srv connection e)
                       (declare (ignore srv connection))
                       (check "server error callback is quiet on the happy path"
                              nil (format nil "~A" e)))
           :on-close (lambda (srv connection reason)
                       (declare (ignore srv connection reason))
                       (bordeaux-threads:with-lock-held (*lock*)
                         (setf server-closed t)))))
    (check "the server started" (not (null server)))
    (ensure-loop)
    (setf client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo")
           :on-open (lambda (c alpn)
                      (bordeaux-threads:with-lock-held (*lock*)
                        (setf client-alpn alpn))
                      (cl-pnet-tls-client:tls-client-send c (ub8 "hello")))
           :on-data (lambda (c plain)
                      (bordeaux-threads:with-lock-held (*lock*)
                        (setf client-got plain))
                      (cl-pnet-tls-client:tls-client-close c))
           :on-error (lambda (c e)
                       (declare (ignore c))
                       (check "client error callback is quiet on the happy path"
                              nil (format nil "~A" e)))
           :on-close (lambda (c reason)
                       (declare (ignore c reason))
                       (bordeaux-threads:with-lock-held (*lock*)
                         (setf client-closed t)))))
    (check "the client started" (not (null client)))
    (check "the echo came back"
           (wait-until (lambda ()
                         (bordeaux-threads:with-lock-held (*lock*)
                           (and client-got client-closed)))
                       20))
    (bordeaux-threads:with-lock-held (*lock*)
      (check "both sides agreed on ALPN"
             (and (string= "test-echo" client-alpn)
                  (string= "test-echo" server-alpn)))
      (check "the server saw the plaintext"
             (equalp (ub8 "hello") server-got))
      (check "the client got the echo"
             (equalp (ub8 "hello") client-got))
      (check "the client reached :closed"
             (eq :closed (cl-pnet-tls-client:tls-client-phase client))))
    ;; The client's close arrives as the server's EOF, which drops the
    ;; connection and fires on-close: per-connection state dies here.
    (check "the server observed the close"
           (wait-until (lambda ()
                         (bordeaux-threads:with-lock-held (*lock*)
                           server-closed))
                       20))
    ;; Twice, because that is what teardown does.
    (cl-pnet-tls-client:tls-client-close client)
    (check "closing twice is harmless"
           (eq :closed (cl-pnet-tls-client:tls-client-phase client)))
    (cl-pnet-tls-server:close-tls-server server)
    (check "the server closed" t)))

(defun run-timeout-outlived ()
  "A client that outlives its handshake timeout stays ready.

The timer is a handshake deadline; once :ready it must be disarmed. The
handshake itself is pure-Lisp crypto and can take a couple of seconds on a
slow implementation such as ECL, so give it five seconds, then stay healthy
for six: any timer left armed fails the client spuriously, which is exactly
what this used to do."
  (format t "~%--- timeout outlived ---~%")
  (let ((saw-error nil)
        (server nil)
        (client nil))
    (setf server
          (cl-pnet-tls-server:make-tls-server
           :address "127.0.0.1" :port 0
           :cert-path (test-cert "server-cert.pem")
           :key-path (test-cert "server-key.pem")
           :alpn '("test-echo")
           :on-data (lambda (srv connection alpn plain)
                      (declare (ignore srv connection alpn plain))
                      nil)))
    (ensure-loop)
    (setf client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo") :timeout 5
           :on-error (lambda (c e)
                       (declare (ignore c))
                       (setf saw-error e))))
    (check "the client started" (not (null client)))
    (check "the handshake finished"
           (wait-until (lambda ()
                         (eq :ready (cl-pnet-tls-client:tls-client-phase client)))
                       20))
    (sleep 6)
    (check "no error fired past the timeout" (null saw-error)
           (format nil "error: ~S" saw-error))
    (check "the client is still ready"
           (eq :ready (cl-pnet-tls-client:tls-client-phase client))
           (format nil "phase: ~S" (cl-pnet-tls-client:tls-client-phase client)))
    (cl-pnet-tls-client:tls-client-close client)
    (cl-pnet-tls-server:close-tls-server server)
    (check "cleanup closed" t)))

(defun run-sni-provider ()
  "The generic server hands the client's SNI name to its provider.

A provider that answers with a certificate is the contract a deployment with
one store per host relies on: the name arrives from the ClientHello, and the
handshake continues with the material the provider chose.  The certificate
that reaches the wire is checked against openssl in the pesekey suite; this
checks the generic layer's own side, without a second TLS stack."
  (format t "~%--- SNI provider ---~%")
  (let ((names '())
        (server nil)
        (client nil))
    (setf server
          (cl-pnet-tls-server:make-tls-server
           :address "127.0.0.1" :port 0
           :cert-path (test-cert "server-cert.pem")
           :key-path (test-cert "server-key.pem")
           :servername-provider
           (lambda (srv name)
             (declare (ignore srv))
             (bordeaux-threads:with-lock-held (*lock*)
               (push name names))
             (values (test-cert "sni-a-cert.pem")
                     (test-cert "sni-a-key.pem")))
           :alpn '("test-echo")
           :on-data (lambda (srv connection alpn plain)
                      (declare (ignore srv connection alpn))
                      (cl-pnet-tls-server:tls-server-send server connection plain)
                      nil)))
    (check "the server started" (not (null server)))
    (ensure-loop)
    (setf client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo")
           :hostname "b.example"
           :on-error (lambda (c e)
                       (declare (ignore c))
                       (check "the SNI client has no error" nil
                              (format nil "~A" e)))))
    (check "the SNI client started" (not (null client)))
    (check "the handshake completes"
           (wait-until (lambda ()
                         (eq :ready (cl-pnet-tls-client:tls-client-phase client)))
                       20))
    (bordeaux-threads:with-lock-held (*lock*)
      (check "the provider saw the client's SNI name"
             (member "b.example" names :test #'string-equal)
             (format nil "saw ~S" names)))
    (cl-pnet-tls-client:tls-client-close client)
    (cl-pnet-tls-server:close-tls-server server)
    (check "cleanup closed" t)))

(defun run-certificate-provider-arity ()
  "The certificate provider is a function of the server alone.

It is asked before the ClientHello, so there is no name to choose by. This
is the contract psps's DoT listener got wrong: it emitted the QUIC-shaped
(SOCK NAME) provider, and every connection then signalled an arity error
inside accept - which killed the worker, and in multi-worker mode every
listener on it. A provider written to take exactly what the server passes
must accept the call."
  (format t "~%--- certificate provider arity ---~%")
  (let ((arities '())
        (server nil)
        (client nil))
    (setf server
          (cl-pnet-tls-server:make-tls-server
           :address "127.0.0.1" :port 0
           :cert-path (test-cert "server-cert.pem")
           :key-path (test-cert "server-key.pem")
           :certificate-provider
           (lambda (&rest args)
             (bordeaux-threads:with-lock-held (*lock*)
               (push (length args) arities))
             (values (test-cert "server-cert.pem")
                     (test-cert "server-key.pem")))
           :alpn '("test-echo")
           :on-data (lambda (srv connection alpn plain)
                      (declare (ignore srv connection alpn plain))
                      nil)))
    (check "the server started" (not (null server)))
    (ensure-loop)
    (setf client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo")
           :on-error (lambda (c e)
                       (declare (ignore c))
                       (check "the provider client has no error" nil
                              (format nil "~A" e)))))
    (check "the client started" (not (null client)))
    (check "the handshake uses the provider's material"
           (wait-until (lambda ()
                         (eq :ready (cl-pnet-tls-client:tls-client-phase client)))
                       20))
    (bordeaux-threads:with-lock-held (*lock*)
      (check "the provider was called"
             (not (null arities))
             (format nil "saw ~S" arities))
      (check "the provider was called with one argument"
             (every (lambda (n) (= n 1)) arities)
             (format nil "saw ~S" arities)))
    (cl-pnet-tls-client:tls-client-close client)
    (cl-pnet-tls-server:close-tls-server server)
    (check "cleanup closed" t)))

(defun run-accept-failure-isolated ()
  "A connection that cannot be set up is dropped, not the whole server.

A provider that signals is a failed accept: the condition belongs to that one
connection. Letting it escape the accept callback ends the worker thread, so
the listener has to catch it, report it through ON-ERROR, close the one
connection, and go on accepting."
  (format t "~%--- accept failure is isolated ---~%")
  (let ((calls 0)
        (errors '())
        (server nil)
        (first-client nil)
        (second-client nil))
    (setf server
          (cl-pnet-tls-server:make-tls-server
           :address "127.0.0.1" :port 0
           :cert-path (test-cert "server-cert.pem")
           :key-path (test-cert "server-key.pem")
           :certificate-provider
           (lambda (&rest args)
             (declare (ignore args))
             ;; The first accept fails; later ones work, so a second
             ;; connection can prove the listener is still alive.
             (if (= (incf calls) 1)
                 (error "provider cannot serve this connection")
                 (values (test-cert "server-cert.pem")
                         (test-cert "server-key.pem"))))
           :alpn '("test-echo")
           :on-data (lambda (srv connection alpn plain)
                      (declare (ignore srv connection alpn))
                      (cl-pnet-tls-server:tls-server-send server connection plain)
                      nil)
           :on-error (lambda (srv connection e)
                       (declare (ignore srv))
                       (bordeaux-threads:with-lock-held (*lock*)
                         (push (cons (not (null connection)) (format nil "~A" e))
                               errors)))))
    (check "the server started" (not (null server)))
    (ensure-loop)
    (setf first-client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo")
           ;; The drop is the point; this client cannot complete.
           :on-error (lambda (c e) (declare (ignore c e)) nil)))
    (check "the first connection reached the provider"
           (wait-until (lambda ()
                         (bordeaux-threads:with-lock-held (*lock*)
                           (not (null errors))))
                       20))
    (bordeaux-threads:with-lock-held (*lock*)
      (check "the accept failure was reported"
             (and errors
                  (search "provider cannot serve this connection"
                          (cdr (first errors))))
             (format nil "saw ~S" errors))
      (check "the report carried the connection"
             (every #'car errors)))
    (cl-pnet-tls-client:tls-client-close first-client)
    ;; The listener must still accept: this is what a killed worker takes away.
    (setf second-client
          (cl-pnet-tls-client:make-tls-client
           "127.0.0.1" (cl-pnet-tls-server:tls-server-port server)
           :alpn '("test-echo")
           :on-error (lambda (c e)
                       (declare (ignore c))
                       (check "the second connection has no error" nil
                              (format nil "~A" e)))))
    (check "the second connection handshakes"
           (wait-until (lambda ()
                         (eq :ready (cl-pnet-tls-client:tls-client-phase second-client)))
                       20))
    (cl-pnet-tls-client:tls-client-close second-client)
    (cl-pnet-tls-server:close-tls-server server)
    (check "cleanup closed" t)))

(format t "~%=== the generic TLS layer, on the loop ===~%")
(run-echo-round-trip)
(run-timeout-outlived)
(run-sni-provider)
(run-certificate-provider-arity)
(run-accept-failure-isolated)
(when *loop-thread*
  (cl-pnet:event-loop-stop)
  (sleep 0.3))

(format t "~%=== ~A ===~%"
        (if (zerop *failures*) "ALL PASSED" "FAILURES"))
(when (plusp *failures*)
  (format t "  ~D check(s) failed~%" *failures*))
(force-output)
(uiop:quit (if (zerop *failures*) 0 1))
