(in-package #:cl-pnet-tls-server)

;;; Generic event-driven TLS server: the event loop, and nothing in it that
;;; waits, with no application protocol inside.
;;;
;;; There is no accept to block on and no thread per connection: the listener
;;; hands us a connection and then hands us its bytes as they arrive, and every
;;; read of TLS is a step that answers :starved when the peer has not sent all
;;; of what it asked for. The connection's own bytes live in a buffered stream,
;;; the same one the handshake reads from and writes to, so the only thing this
;;; file has to do with the socket is feed what arrived and send what went out.
;;;
;;; Decrypted bytes leave through the server's ON-DATA callback, which answers
;;; :CLOSE to drop the connection and anything else to keep it. Nothing here
;;; knows HTTP, or any other protocol above the records: ALPN is reported, not
;;; dispatched.
;;;
;;; A connection is used from the loop thread and from whatever threads call
;;; TLS-SERVER-SEND, TLS-SERVER-DROP-CONNECTION or CLOSE-TLS-SERVER. Each
;;; connection has a recursive lock around its cl-ssl context and state; the
;;; server's connection table has its own lock, held only for table operations
;;; and never across a connection lock or a callback. User callbacks run with
;;; the connection lock fully released.

(defvar *debug* nil
  "Log handshakes and drops to standard output when true. Per-server :DEBUG
overrides this default.")

(defstruct (tls-server (:constructor %make-tls-server))
  listener
  ;; Set under CONNECTIONS-LOCK when CLOSE-TLS-SERVER starts, so an accept
  ;; that was already in flight cannot add a fresh connection after the
  ;; table was snapshotted for closing.
  (stopped nil)
  (alpn nil)
  (protocols '(:tls-1.3 :tls-1.2))
  cert-path
  key-path
  (ocsp-response nil)
  (certificate-provider nil)
  ;; Function of (SERVER SERVER-NAME) returning (VALUES cert-path key-path).
  ;; It runs during the handshake, so a listener on a shared port can serve
  ;; the certificate of the name the client actually asked for.
  (servername-provider nil)
  (verify-mode :none)
  (client-ca nil)
  (max-early-data nil)
  (connections (make-hash-table :test 'eq))
  (connections-lock
   (bordeaux-threads:make-lock "cl-pnet tls server connections"))
  (context-lock
   (bordeaux-threads:make-lock "cl-pnet tls server context"))
  ;; FFI backend only: a fully configured context whose OpenSSL SSL_CTX is
  ;; shared by every connection. Building it per connection re-read the
  ;; certificate and key on the event-loop thread and serialised handshakes.
  (context-template nil)
  (context-template-stamp nil)
  on-data
  on-error
  on-close
  (debug nil))

(defstruct tls-server-conn-state
  server                             ; the tls-server this belongs to
  connection                         ; the cl-pnet connection
  (context nil)                      ; cl-ssl tls-context
  (stream nil)                       ; cl-ssl buffered TLS stream
  (alpn nil)                         ; protocol the peer and we agreed on
  (handshake-done nil)               ; past the handshake
  (closing nil)                      ; goodbye queued, drop on its finish
  (dropped nil)                      ; removed and closed; never touch again
  (timer nil)                        ; goodbye fallback when the loop is gone
  (early-data nil)                   ; buffered 0-RTT chunks pending handshake done
  (lock (cl-pnet-tls-lock:make-tls-lock "cl-pnet tls server connection")))

(defmacro with-tls-server-conn-lock ((st) &body body)
  "Evaluate BODY holding ST's recursive lock."
  `(cl-pnet-tls-lock:with-tls-lock-held ((tls-server-conn-state-lock ,st))
     ,@body))

(defmacro without-tls-server-conn-lock ((st) &body body)
  "Evaluate BODY with every acquisition of ST's lock held by this thread
released, restoring the same depth afterwards. Only valid inside
WITH-TLS-SERVER-CONN-LOCK."
  `(cl-pnet-tls-lock:without-tls-lock ((tls-server-conn-state-lock ,st))
     ,@body))

(defmacro with-tls-server-conn-callback ((st) &body body)
  "Run a transport callback for ST with the lock held around entry but
released around BODY. Safe whether the callback fires synchronously inside an
already-locked caller or later on another thread."
  `(with-tls-server-conn-lock (,st)
     (without-tls-server-conn-lock (,st)
       ,@body)))

(defun tls-server-find-connection (server connection)
  "CONNECTION's state on SERVER, looked up under the table lock."
  (bordeaux-threads:with-lock-held ((tls-server-connections-lock server))
    (gethash connection (tls-server-connections server))))

(defun tls-server-debug-enabled (server)
  "Whether SERVER logs. The :DEBUG initarg wins; *DEBUG* is the default."
  (or (tls-server-debug server) *debug*))

(defun tls-server-context-material (server)
  "VALUES cert-path key-path currently in force for SERVER.

A certificate provider is the soft path for hot reload: asking it on every
connection is what makes a later update take effect on the next handshake
without a listener restart. Without one, the server keeps the certificate
and key it received at start time."
  (if (tls-server-certificate-provider server)
      (funcall (tls-server-certificate-provider server) server)
      (values (tls-server-cert-path server)
              (tls-server-key-path server))))

(defun tls-server-context-stamp (cert-path key-path)
  "A value that changes whenever CERT-PATH or KEY-PATH is replaced.

Comparing paths alone misses a renewal that rewrites the same file, which is
exactly what a certificate store does, so the write date is part of the
stamp. An unreadable file contributes NIL and forces a rebuild."
  (list cert-path key-path
        (and cert-path (ignore-errors (file-write-date cert-path)))
        (and key-path (ignore-errors (file-write-date key-path)))))

(defun tls-server-build-context (server cert-path key-path)
  "Build and configure a complete context for SERVER with CERT-PATH/KEY-PATH."
  (let ((ctx (cl-ssl:make-tls-context
              :max-early-data (tls-server-max-early-data server)
              ;; RFC 8446 first, and TLS 1.2 because it is stepped now too. A
              ;; peer that asks for 1.3 gets 1.3; the order is the preference.
              ;; The keyword is :TLS-1.2 with a dot, as everywhere else in this
              ;; library, and the dashed spelling is a different keyword that
              ;; matches nothing: it is silently not a version at all.
              :protocols (tls-server-protocols server)
              :verify-mode (tls-server-verify-mode server)
              :servername-provider
              (let ((provider (tls-server-servername-provider server)))
                (and provider
                     (lambda (name)
                       (funcall provider server name)))))))
    ;; The template's own list of versions has to be copied along with its
    ;; ALPN protocols and cipher suites, or every connection would be offered
    ;; what this function asked for and not what the caller did.
    (setf (cl-ssl:tls-context-alpn-protocols ctx) (tls-server-alpn server))
    (when (tls-server-client-ca server)
      (ignore-errors
        (cl-ssl:tls-context-load-ca-certificates ctx (tls-server-client-ca server))))
    (when cert-path
      (cl-ssl:tls-context-load-certificate ctx cert-path))
    (when key-path
      (cl-ssl:tls-context-load-private-key ctx key-path))
    (when (tls-server-ocsp-response server)
      (ignore-errors
        (setf (cl-ssl:tls-context-ocsp-response ctx)
              (tls-server-ocsp-response server))))
    ctx))

(defun tls-server-conn-context (server)
  "A TLS context for one connection.

The FFI backend keeps a fully configured template and gives each connection
a clone that shares its OpenSSL SSL_CTX. An SSL_CTX holds the certificate,
key and protocol configuration and is meant to be shared; the SSL object and
its sequence numbers are what belong to one connection. Rebuilding the
SSL_CTX per connection read the certificate and key from disk on the loop
thread and serialised every handshake. The template is rebuilt only when the
certificate or key material actually changes, so hot reload still works."
  ;; The material provider is user code and runs outside the context lock.
  ;; The template itself is built and shared under the lock.
  #+ssl-backend-ffi
  (multiple-value-bind (cert-path key-path)
      (tls-server-context-material server)
    (let ((stamp (tls-server-context-stamp cert-path key-path)))
      (bordeaux-threads:with-lock-held ((tls-server-context-lock server))
        (let ((template (tls-server-context-template server)))
          (unless (and template
                       (equal stamp (tls-server-context-template-stamp server)))
            (setf template (tls-server-build-context server cert-path key-path)
                  (tls-server-context-template server) template
                  (tls-server-context-template-stamp server) stamp))
          (cl-ssl:tls-context-share template)))))
  #-ssl-backend-ffi
  (multiple-value-bind (cert-path key-path)
      (tls-server-context-material server)
    (tls-server-build-context server cert-path key-path)))

(defun tls-server-ub8-vector (data)
  "DATA as a simple (UNSIGNED-BYTE 8) array.

The crypto below this point declares its buffers as SIMPLE-ARRAY (UNSIGNED-BYTE
8) and will not take anything else, and a response built by CONCATENATE is a
SIMPLE-VECTOR of T whose elements happen to be octets. The check is on the array
header, not the contents, so a perfectly good response is refused by a TLS 1.2
record - which encrypts, where TLS 1.3's keystream path had not objected yet.
A streamed body already hands over a simple octet piece, so that piece is used
as it is: copying every 64 KiB piece of a long body was pure churn."
  (if (typep data '(simple-array (unsigned-byte 8) (*)))
      data
      (let ((out (make-array (length data) :element-type '(unsigned-byte 8))))
        (replace out data)
        out)))

(defun tls-server-send (server connection data &key on-write on-error)
  "Send DATA to the peer on CONNECTION as a TLS record, flushed at once.

DATA is anything of octets; the copy to a simple array is the price of the
crypto's buffer declarations. Signals when CONNECTION is unknown: sending on
a dropped connection is a caller bug, not a quiet no-op.

ON-WRITE is called with the octet count once the encrypted record has been
accepted by the socket, so a caller sending a body piece by piece can wait
for the previous piece before producing the next. ON-ERROR hears about a
failed submission instead."
  (let ((st (tls-server-find-connection server connection)))
    (unless st
      (error "tls-server-send: unknown connection"))
    (with-tls-server-conn-lock (st)
      (when (or (tls-server-conn-state-dropped st)
                (tls-server-conn-state-closing st))
        (error "tls-server-send: unknown connection"))
      (cl-ssl:tls-send-application-data (tls-server-conn-state-context st)
                                        (tls-server-ub8-vector data))
      (tls-server-flush server st :on-write on-write :on-error on-error))))

(defun tls-server-flush (server st &key on-write on-error)
  "Send whatever the TLS layer has written for ST. The buffered stream collects
the records so that one turn of the event loop turns into one write, whatever
number of messages the turn produced. ON-WRITE and ON-ERROR are the socket
write's own callbacks, for callers that need to pace what they send next."
  (declare (ignore server))
  (with-tls-server-conn-lock (st)
    (unless (tls-server-conn-state-dropped st)
      (let ((out (cl-ssl::tls-buffered-output
                  (tls-server-conn-state-stream st))))
        (when out
          (cl-pnet:send-data
           (tls-server-conn-state-connection st) out
           :on-write (and on-write
                          (lambda (n)
                            (with-tls-server-conn-callback (st)
                              (funcall on-write n))))
           :on-error (and on-error
                          (lambda (status)
                            (with-tls-server-conn-callback (st)
                              (funcall on-error status))))))))))

(defun tls-server-accept-connection (server connection)
  "A connection has arrived. It says nothing yet: the first bytes are the start
of a ClientHello, and the handshake is stepped from there."
  (let* ((ctx (tls-server-conn-context server))
         (stream (cl-ssl:make-tls-buffered-stream #()))
         (st (make-tls-server-conn-state :server server
                                         :connection connection
                                         :context ctx
                                         :stream stream)))
    ;; The context reads and writes this stream, so a record the peer has half
    ;; sent is finished by the next turn rather than read from its first byte.
    (setf (cl-ssl:tls-context-stream ctx) stream)
    (let ((stopped nil))
      (bordeaux-threads:with-lock-held ((tls-server-connections-lock server))
        (if (tls-server-stopped server)
            (setf stopped t)
            (setf (gethash connection (tls-server-connections server)) st)))
      (if stopped
          (progn
            (cl-pnet:close-connection connection)
            nil)
          st))))

(defun tls-server-stop-conn-timer (st)
  "Disarm ST's goodbye fallback, if it is still armed. Caller holds ST's lock."
  (when (tls-server-conn-state-timer st)
    (ignore-errors
      (cl-pnet:timer-stop (tls-server-conn-state-timer st)))
    (setf (tls-server-conn-state-timer st) nil)))

(defun tls-server-send-close-notify (server st finish-thunk)
  "Say goodbye on ST's ready connection, then run FINISH-THUNK.
Caller holds ST's lock.

The client's close has the same shape: a bare TCP FIN makes the peer
report decode_error, so both ways get a close_notify. FINISH-THUNK runs
exactly once - through the write callbacks, immediately when there is nothing
to send or the send is refused, or through a fallback timer when no running
loop can deliver the callbacks. Only for past-handshake connections; callers
handle the rest."
  (declare (ignore server))
  (if (not (tls-server-conn-state-handshake-done st))
      (funcall finish-thunk)
      (handler-case
          (progn
            (cl-ssl:tls-close (tls-server-conn-state-context st))
            (let ((out (cl-ssl:tls-buffered-output
                        (tls-server-conn-state-stream st)))
                  (connection (tls-server-conn-state-connection st)))
              (if (or (null out) (null connection))
                  (funcall finish-thunk)
                  (let ((timer
                          ;; Released around timer-start: a foreign creation
                          ;; waits for the loop pump, which may be waiting for
                          ;; this connection's lock.
                          (without-tls-server-conn-lock (st)
                            (cl-pnet:timer-start
                             5 0
                             (lambda () (funcall finish-thunk))))))
                    (cond
                      ((tls-server-conn-state-dropped st)
                       (when timer
                         (without-tls-server-conn-lock (st)
                           (ignore-errors (cl-pnet:timer-stop timer)))))
                      (t
                       (when timer
                         (setf (tls-server-conn-state-timer st) timer))
                       (let ((accepted
                               (cl-pnet:send-data
                                connection out
                                :on-write (lambda (n)
                                            (declare (ignore n))
                                            (funcall finish-thunk))
                                :on-error (lambda (status)
                                            (declare (ignore status))
                                            (funcall finish-thunk)))))
                         (unless accepted
                           (funcall finish-thunk)))))))))
        (error (e)
          (declare (ignore e))
          (funcall finish-thunk)))))

(defun tls-server-drop-now (server connection st why)
  "The connection is over, or was never going to be. Nothing is left
to read and anything already written has gone with the socket.
ON-CLOSE hears about it last, so per-connection application state can
die with the connection. Exactly once: the DROPPED flag is the guard,
checked under ST's lock."
  (with-tls-server-conn-lock (st)
    (unless (tls-server-conn-state-dropped st)
      (setf (tls-server-conn-state-dropped st) t)
      (when (tls-server-debug-enabled server)
        (format t "TLS: dropping connection~A~%"
                (if why (format nil ": ~A" why) ""))
        (force-output))
      (tls-server-stop-conn-timer st)
      (bordeaux-threads:with-lock-held ((tls-server-connections-lock server))
        (remhash connection (tls-server-connections server)))
      (without-tls-server-conn-lock (st)
        (cl-pnet:close-connection connection))
      (let ((on-close (tls-server-on-close server)))
        (when on-close
          (without-tls-server-conn-lock (st)
            (funcall on-close server connection why)))))))

(defun tls-server-drop-connection (server connection &optional why)
  "Drop CONNECTION, saying goodbye first when there is a session to
close. The TCP close waits for the goodbye: closing first cancels
queued bytes, so a synchronous close after the response loses the
close_notify it just queued. A second drop finds :closing and does
nothing; the goodbye's finish does the dropping."
  (let ((st (tls-server-find-connection server connection)))
    (when st
      (with-tls-server-conn-lock (st)
        (unless (or (tls-server-conn-state-closing st)
                    (tls-server-conn-state-dropped st))
          (setf (tls-server-conn-state-closing st) t)
          (tls-server-send-close-notify
           server st
           (lambda ()
             (tls-server-drop-now server connection st why))))))))

(defun tls-server-report-signalled (server e)
  "Print E and where it was signalled, then hand it back - when this server
wants logging. Quiet by default: a handshake that fails on a silent server is
a connection that closes for no stated reason, but that is what silence was
asked for, and the condition is still re-signalled for the caller to handle.

A handshake that fails on a loud server is otherwise a connection that closes
for no stated reason, which a client cannot tell from a server that hung up on
it. HANDLER-BIND runs before the stack unwinds, so the backtrace taken here is
the stack the error happened on and not the stack this function is running in."
  (when (tls-server-debug-enabled server)
    (format *error-output* "~&TLS: ~A~%" e)
    #+sbcl
    (dolist (frame (sb-debug:backtrace 16))
      (format *error-output* "   ~A~%" frame))
    (force-output *error-output*)))

(defun tls-server-step-once (server st data)
  "One turn of the TLS layer for ST with DATA, reporting where a failure came
from if it fails. The re-signal is deliberate: this only adds a stack trace to
what the caller is about to handle anyway."
  (handler-bind ((error (lambda (e)
                          (tls-server-report-signalled server e)
                          (error e))))
    (tls-server-advance st data)))

(defun tls-server-conn-read (server connection data)
  "The event loop has bytes for this connection, or NIL for the end of it."
  (let ((st (tls-server-find-connection server connection)))
    (unless st
      (return-from tls-server-conn-read nil))
    (with-tls-server-conn-lock (st)
      ;; Dying already: the goodbye's finish drops. Anything arriving now
      ;; is a peer racing our close, not a new turn to step.
      (when (or (tls-server-conn-state-closing st)
                (tls-server-conn-state-dropped st))
        (return-from tls-server-conn-read nil))
      (if (null data)
          ;; The peer is gone. Hand back whatever the TLS layer had written for
          ;; it, which for a close_notify is a record the peer will not read.
          (progn (tls-server-flush server st)
                 (tls-server-drop-connection server connection "peer closed"))
          (handler-case
              ;; Whatever this turn produced goes to the socket before anything
              ;; decides the connection is finished, or the response of a
              ;; connection that answers and then closes is the one that is lost.
              (let ((status (tls-server-step-once server st data)))
                (unless (or (tls-server-conn-state-closing st)
                            (tls-server-conn-state-dropped st))
                  (tls-server-flush server st))
                (when (eq status :closed)
                  (tls-server-drop-connection server connection "finished")))
            (cl-ssl::tls-need-more-input ()
              ;; A step that ran out of bytes has already asked for them, and
              ;; whatever it wrote before running out still has to go out.
              (unless (or (tls-server-conn-state-closing st)
                          (tls-server-conn-state-dropped st))
                (tls-server-flush server st)))
            (error (e)
              (let ((on-error (tls-server-on-error server)))
                (when on-error
                  (without-tls-server-conn-lock (st)
                    (funcall on-error server connection e))))
              (tls-server-drop-connection server connection e)))))))

(defun tls-server-advance (st data)
  "Feed DATA to the TLS layer and give it every step it can take with it. Each
step either finishes a message, or says the peer has not sent enough, which is
where this function goes back to the event loop and waits.
Returns :closed when the connection is finished with, :open otherwise."
  (let ((server (tls-server-conn-state-server st)))
    (cl-ssl:tls-buffered-feed (tls-server-conn-state-stream st) data)
    (unless (tls-server-conn-state-handshake-done st)
      (let ((step (cl-ssl:tls-server-handshake-step (tls-server-conn-state-context st)
                                                   (tls-server-conn-state-stream st))))
        (cond
          ((eq step :starved) nil)
          ((eq step :peer-gone) (return-from tls-server-advance :closed))
          ((eq step :done)
           #+ssl-backend-ffi
           (tls-server-buffer-early-data st)
           (tls-server-handshake-done st)
           #+ssl-backend-ffi
           (tls-server-flush-early-data st))))
      ;; TLS 1.3 0-RTT: read any early data the peer sent before the
      ;; handshake finished, so it reaches the application instead of
      ;; being dropped.  OpenSSL buffers it; reading here is what makes
      ;; it available.  Failures are non-fatal: a rejected ticket just
      ;; means no early data.
      #+ssl-backend-ffi
      (when (not (tls-server-conn-state-handshake-done st))
        (tls-server-buffer-early-data st))
      (when (tls-server-debug-enabled server)
        ;; A handshake that stalls is otherwise invisible: the step says the peer
        ;; has not sent enough and the connection sits there being patient.
        ;; One line, not the backend's internal phase: cl-ssl-lisp and OpenSSL do
        ;; not expose the same progress state.
        (format t "TLS: ~A bytes in, handshake step~%" (length data))
        (force-output)))
    ;; Application bytes only past the handshake: the handshake step and the
    ;; data reader share one record reader, so a data read on a starved
    ;; handshake would complete - and consume - the handshake's own record,
    ;; stalling it forever, or hand a pre-keys record's raw payload onward.
    (if (tls-server-conn-state-handshake-done st)
        (case (tls-server-read-application-data st)
          ((:eof :closed) :closed)
          (t :open))
        :open)))


(defun tls-server-buffer-early-data (st)
  "Read all currently available 0-RTT early data into ST's buffer.

Only when the server actually enabled early data. Calling SSL_read_early_data
after SSL_accept has completed is not allowed and makes OpenSSL abort the
connection with \"called a function you should not call\"."
  (unless (plusp (or (tls-server-max-early-data
                      (tls-server-conn-state-server st))
                     0))
    (return-from tls-server-buffer-early-data nil))
  (loop
    (let ((buf (make-array 16384 :element-type '(unsigned-byte 8))))
      (multiple-value-bind (n status)
          (cl-ssl:tls13-read-early-data (tls-server-conn-state-context st) buf)
        (when (and n (plusp n))
          (push (subseq buf 0 n) (tls-server-conn-state-early-data st)))
        (unless (eq status :success) (return))))))


(defun tls-server-flush-early-data (st)
  "Dispatch buffered 0-RTT early data to the application now that the
handshake is complete."
  (let ((chunks (reverse (tls-server-conn-state-early-data st))))
    (setf (tls-server-conn-state-early-data st) nil)
    (dolist (chunk chunks)
      (when (or (tls-server-conn-state-closing st)
                (tls-server-conn-state-dropped st))
        (return))
      (when (eq (tls-server-handle-plaintext st chunk) :close)
        (return)))))

(defun tls-server-handshake-done (st)
  "The handshake is finished: remember what we agreed on so the bytes that come
next can be read as the application protocol rather than as TLS."
  (setf (tls-server-conn-state-handshake-done st) t
        (tls-server-conn-state-alpn st)
        (cl-ssl:tls-get-alpn (tls-server-conn-state-context st)))
  (when (tls-server-debug (tls-server-conn-state-server st))
    (format t "TLS: handshake done, ALPN=~A~%"
            (tls-server-conn-state-alpn st))
    (force-output)))

(defun tls-server-read-application-data (st)
  "Hand every whole application record we have to the ON-DATA callback. A
record that is still arriving is left in the reader, and the next call
finishes it. Returns :eof once the peer is gone, and :ok while it is not."
  (block read-all
    (loop
      (when (or (tls-server-conn-state-closing st)
                (tls-server-conn-state-dropped st))
        (return-from read-all :eof))
      (multiple-value-bind (plain status)
          (cl-ssl:tls-receive-application-data-step
           (tls-server-conn-state-context st))
        (ecase status
          (:starved (return-from read-all :ok))
          (:eof (return-from read-all :eof))
          (:ok
           (when (eq (tls-server-handle-plaintext st plain) :close)
             (return-from read-all :eof))
           ;; The callback may have dropped or started closing the connection
           ;; while the lock was released around it.
           (when (or (tls-server-conn-state-closing st)
                     (tls-server-conn-state-dropped st))
             (return-from read-all :eof))))))))

(defun tls-server-handle-plaintext (st plain)
  "One record of the peer's application data, to whoever owns this server.
The callback answers :CLOSE to drop the connection after this turn - which is
also what a callback that signals gets, via the drop in CONN-READ. The lock is
released around the callback."
  (let* ((server (tls-server-conn-state-server st))
         (connection (tls-server-conn-state-connection st))
         (alpn (tls-server-conn-state-alpn st))
         (answer nil))
    (without-tls-server-conn-lock (st)
      (setf answer (funcall (tls-server-on-data server) server
                            connection alpn plain)))
    (unless (or (tls-server-conn-state-closing st)
                (tls-server-conn-state-dropped st))
      (tls-server-flush server st)
      (when (eq answer :close) :close))))

(defun tls-server-connection-alpn (server connection)
  "The ALPN protocol negotiated on CONNECTION, or NIL before (or without) one."
  (let ((st (tls-server-find-connection server connection)))
    (when st
      (with-tls-server-conn-lock (st)
        (tls-server-conn-state-alpn st)))))

(defun tls-server-port (server)
  "The port SERVER's listener is bound to."
  (let ((listener
          (bordeaux-threads:with-lock-held ((tls-server-connections-lock server))
            (tls-server-listener server))))
    (and listener (cl-pnet:listener-bound-port listener))))

(defun make-tls-server (&key (address "127.0.0.1") (port 0)
                             cert-path key-path certificate-provider
                             servername-provider
                             ocsp-response
                             (verify-mode :none)
                             client-ca
                             (max-early-data nil)
                             (alpn '("http/1.1"))
                             (protocols '(:tls-1.3 :tls-1.2))
                             on-data on-error on-close
                             (reuseport nil)
                             (backlog 4096)
                             debug)
  "Start a TLS server on the event loop and return it.

ON-DATA is called with the server, the connection, the negotiated ALPN and
each plaintext record; it answers :CLOSE to drop the connection after the
turn. ON-ERROR is called with the server, the connection and the condition
when a connection cannot be set up, and on a handshake or record failure,
before the drop. ON-CLOSE is called with the server, the connection and the
reason after every drop, so per-connection application state can die with the
connection. ALPN is offered, never dispatched: what the bytes mean is the
caller's business alone."
  (unless on-data
    (error "make-tls-server: :on-data is required"))
  (let ((server (%make-tls-server
                 :alpn alpn :protocols protocols
                 :cert-path (and cert-path (pathname cert-path))
                 :key-path (and key-path (pathname key-path))
                 :certificate-provider certificate-provider
                 :servername-provider servername-provider
                 :ocsp-response ocsp-response
                 :verify-mode verify-mode
                 :client-ca client-ca
                 :max-early-data max-early-data
                 :on-data on-data :on-error on-error :on-close on-close
                 :debug debug)))
    (setf (tls-server-listener server)
          (cl-pnet:make-tcp-listener
           address port
           :backlog backlog
           :reuseport reuseport
           :read-cb (lambda (connection data)
                      (tls-server-conn-read server connection data))
           :on-accept (lambda (connection)
                        ;; A connection that cannot even be set up - a
                        ;; certificate provider that signals, a certificate
                        ;; that vanished between accept and handshake - is that
                        ;; connection's problem. Letting the condition escape
                        ;; the accept callback ends the worker thread, and in
                        ;; multi-worker mode that takes every listener on it
                        ;; down too. Report it the way a handshake failure is
                        ;; reported, then drop the one connection.
                        (handler-case
                            (tls-server-accept-connection server connection)
                          (error (e)
                            (when on-error
                              (ignore-errors
                                (funcall on-error server connection e)))
                            (ignore-errors
                              (cl-pnet:close-connection connection)))))))
    server))

(defun close-tls-server (server)
  "Stop SERVER's listener and drop every connection it is serving.
Each connection says its own goodbye first, through the same gated
close as any other drop; the finishes land on the loop."
  (let ((connections nil)
        (listener nil))
    (bordeaux-threads:with-lock-held ((tls-server-connections-lock server))
      (setf (tls-server-stopped server) t)
      (maphash (lambda (connection st)
                 (declare (ignore st))
                 (push connection connections))
               (tls-server-connections server))
      (setf listener (tls-server-listener server)
            (tls-server-listener server) nil))
    (dolist (connection connections)
      (tls-server-drop-connection
       server connection "server stopping"))
    (when listener
      (cl-pnet:close-listener listener)))
  (values))
