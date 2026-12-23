(in-package #:cl-pnet-tls-client)

;;; Event-driven TLS client: the shared loop, and no read that waits.
;;;
;;; TCP connect, the TLS handshake, and application records all arrive through
;;; cl-pnet callbacks. The handshake is stepped with
;;; CL-SSL:TLS-CLIENT-HANDSHAKE-STEP, which answers :STARVED while the peer is
;;; still talking; application records are read with
;;; CL-SSL:TLS-RECEIVE-APPLICATION-DATA-STEP. Bytes received before the client
;;; is ready are not application data, and bytes sent before it is ready are
;;; queued rather than refused.
;;;
;;; A client is used from the loop thread (read and timeout callbacks) and from
;;; whatever thread called TLS-CLIENT-SEND or TLS-CLIENT-CLOSE. The recursive
;;; lock serializes those users around the cl-ssl context and the state below;
;;; user callbacks run with the lock fully released, so they may re-enter the
;;; client or take their own locks without inverting ours.

(defstruct (tls-client-state (:constructor %make-tls-client-state))
  connection
  context
  stream
  (phase :connecting)
  (alpn nil)
  ;; Set before a ready connection's goodbye is started: no more records are
  ;; read or sent while close_notify is in flight.
  (closing nil)
  on-open
  on-data
  on-error
  on-close
  (pending nil)
  (timer nil)
  (lock (cl-pnet-tls-lock:make-tls-lock "cl-pnet tls client")))

(defmacro with-tls-client-lock ((client) &body body)
  "Evaluate BODY holding CLIENT's recursive lock."
  `(cl-pnet-tls-lock:with-tls-lock-held ((tls-client-state-lock ,client))
     ,@body))

(defmacro without-tls-client-lock ((client) &body body)
  "Evaluate BODY with every acquisition of CLIENT's lock held by this thread
released, restoring the same depth afterwards. Only valid inside
WITH-TLS-CLIENT-LOCK. Used for user callbacks and loop-pump waits."
  `(cl-pnet-tls-lock:without-tls-lock ((tls-client-state-lock ,client))
     ,@body))

(defun tls-client-phase (client)
  "CLIENT's phase: :CONNECTING, :HANDSHAKE, :READY, or :CLOSED."
  (with-tls-client-lock (client)
    (tls-client-state-phase client)))

(defun tls-client-alpn (client)
  "The ALPN protocol negotiated for CLIENT, or NIL."
  (with-tls-client-lock (client)
    (tls-client-state-alpn client)))

(defun %tls-client-bytes (data)
  "DATA as a new simple (UNSIGNED-BYTE 8) vector."
  (let* ((length (length data))
         (out (make-array length :element-type '(unsigned-byte 8))))
    (dotimes (i length out)
      (let ((element (elt data i)))
        (setf (aref out i)
              (if (characterp element) (char-code element) element))))))

(defun %tls-client-stop-timer (client)
  "Disarm CLIENT's timeout, if it has one. Caller holds the lock."
  (let ((timer (tls-client-state-timer client)))
    (when timer
      (setf (tls-client-state-timer client) nil)
      (cl-pnet:timer-stop timer))))

(defun %tls-client-flush (client)
  "Send whatever the TLS layer has written for CLIENT. Caller holds the lock."
  (let ((out (cl-ssl:tls-buffered-output (tls-client-state-stream client))))
    (when out
      (let ((connection (tls-client-state-connection client)))
        (unless (cl-pnet:send-data
                 connection out
                 :on-error (lambda (status)
                             (%tls-client-fail client status)))
          (%tls-client-fail client :send-failed))))))

(defun %tls-client-finish-locked (client reason kind)
  "CLIENT is over because of REASON. Tell its KIND callback once - :ERROR to
on-error, anything else to on-close. Caller holds the lock; the lock is dropped
while the TCP connection closes and while the user callback runs."
  (unless (eq (tls-client-state-phase client) :closed)
    (setf (tls-client-state-phase client) :closed
          (tls-client-state-closing client) nil)
    (%tls-client-stop-timer client)
    (let ((connection (tls-client-state-connection client))
          (callback (ecase kind
                      (:error (tls-client-state-on-error client))
                      (:close (tls-client-state-on-close client)))))
      (when connection
        (without-tls-client-lock (client)
          (cl-pnet:close-connection connection)))
      (when callback
        (without-tls-client-lock (client)
          (funcall callback client reason))))))

(defun %tls-client-finish (client reason kind)
  "Locked entry point for %TLS-CLIENT-FINISH-LOCKED."
  (with-tls-client-lock (client)
    (%tls-client-finish-locked client reason kind)))

(defun %tls-client-fail (client reason)
  "CLIENT is over because of REASON. Tell its error callback once."
  (%tls-client-finish client reason :error))

(defun %tls-client-close-finished (client reason)
  "The close_notify started by TLS-CLIENT-CLOSE was written or given up on."
  (with-tls-client-lock (client)
    (unless (eq (tls-client-state-phase client) :closed)
      (%tls-client-finish-locked client reason :close))))

(defun %tls-client-send-close-notify (client reason)
  "Say goodbye on CLIENT's ready connection, then finish it with REASON.
Caller holds the lock and CLIENT is ready and marked closing.

A bare TCP FIN makes the peer report decode_error; close_notify both ways is
the clean close. The finish runs exactly once: through the write callbacks
when the send resolves, immediately when there is nothing to send or the send
is refused, or through a fallback timer when no running loop can deliver the
callbacks. Anything that signals on the way - dead socket, torn-down context -
finishes immediately instead."
  (handler-case
      (progn
        (cl-ssl:tls-close (tls-client-state-context client))
        (let ((out (cl-ssl:tls-buffered-output
                    (tls-client-state-stream client)))
              (connection (tls-client-state-connection client)))
          (if (or (null out) (null connection))
              (%tls-client-finish-locked client reason :close)
              (let ((timer
                      ;; The lock is released around timer-start: a foreign
                      ;; start waits for the loop pump, which may itself be
                      ;; waiting for this client's lock.
                      (without-tls-client-lock (client)
                        (cl-pnet:timer-start
                         5 0
                         (lambda () (%tls-client-close-finished client reason))))))
                (cond
                  ((eq (tls-client-state-phase client) :closed)
                   (when timer
                     (without-tls-client-lock (client)
                       (ignore-errors (cl-pnet:timer-stop timer)))))
                  (t
                   (when timer
                     (setf (tls-client-state-timer client) timer))
                   (let ((accepted
                           (cl-pnet:send-data
                            connection out
                            :on-write (lambda (n)
                                        (declare (ignore n))
                                        (%tls-client-close-finished
                                         client reason))
                            :on-error (lambda (status)
                                        (declare (ignore status))
                                        (%tls-client-close-finished
                                         client reason)))))
                     ;; Accepted: the report comes through the callbacks
                     ;; above, or the fallback if they never come. Refused:
                     ;; finish now; the timer disarms itself.
                     (unless accepted
                       (%tls-client-close-finished client reason)))))))))
    (error (e)
      (declare (ignore e))
      (%tls-client-close-finished client reason))))

(defun %tls-client-closed (client reason)
  "CLIENT is over without an error. Tell its close callback once.

The TCP close waits for the goodbye when there is one: closing first
cancels queued bytes, so a synchronous close after an async send loses
the close_notify it just queued. A second close finds :closed or :closing.
Closing mid-handshake stays an abortive TCP close, which is ordinary TLS
behavior."
  (with-tls-client-lock (client)
    (unless (or (eq (tls-client-state-phase client) :closed)
                (tls-client-state-closing client))
      (if (not (eq (tls-client-state-phase client) :ready))
          (%tls-client-finish-locked client reason :close)
          (progn
            (setf (tls-client-state-closing client) t)
            (%tls-client-send-close-notify client reason))))))

(defun %tls-client-send-now (client bytes)
  "Encrypt BYTES as application data and send the resulting records.
Caller holds the lock."
  (cl-ssl:tls-send-application-data (tls-client-state-context client) bytes)
  (%tls-client-flush client)
  (not (eq (tls-client-state-phase client) :closed)))

(defun %tls-client-ready (client)
  "The handshake is done: remember ALPN and send what waited for it.
Caller holds the lock."
  (let ((queued (tls-client-state-pending client)))
    (setf (tls-client-state-phase client) :ready
          (tls-client-state-alpn client)
          (cl-ssl:tls-get-alpn (tls-client-state-context client))
          (tls-client-state-pending client) nil)
    ;; The timer was a handshake deadline. Leaving it armed would fail a
    ;; healthy connection the moment it outlives :timeout.
    (%tls-client-stop-timer client)
    (dolist (bytes queued)
      (when (eq (tls-client-state-phase client) :ready)
        (%tls-client-send-now client bytes)))
    (when (eq (tls-client-state-phase client) :ready)
      (%tls-client-flush client))
    (when (eq (tls-client-state-phase client) :ready)
      (let ((on-open (tls-client-state-on-open client))
            (alpn (tls-client-state-alpn client)))
        (when on-open
          (without-tls-client-lock (client)
            (funcall on-open client alpn)))))))

(defun %tls-client-advance-handshake (client)
  "Take every handshake step CLIENT can take with the bytes it has.
Caller holds the lock."
  (handler-case
      (progn
        (multiple-value-bind (context status)
            (cl-ssl:tls-client-handshake-step (tls-client-state-context client)
                                              (tls-client-state-stream client))
          (declare (ignore context))
          (ecase status
            (:starved nil)
            (:peer-gone (%tls-client-closed client :peer-closed))
            (:done (%tls-client-ready client))))
        (unless (or (eq (tls-client-state-phase client) :closed)
                    (tls-client-state-closing client))
          (%tls-client-flush client)))
    (cl-ssl:tls-need-more-input ()
      (unless (or (eq (tls-client-state-phase client) :closed)
                  (tls-client-state-closing client))
        (%tls-client-flush client)))
    (error (e)
      (%tls-client-fail client e))))

(defun %tls-client-read-application (client)
  "Hand every whole application record to CLIENT's data callback.
Caller holds the lock; the lock is released around each callback."
  (loop
    (when (or (eq (tls-client-state-phase client) :closed)
              (tls-client-state-closing client))
      (return nil))
    (multiple-value-bind (plain status)
        (cl-ssl:tls-receive-application-data-step
         (tls-client-state-context client))
      (ecase status
        (:starved (return nil))
        (:eof (return (%tls-client-closed client :peer-closed)))
        (:ok
         (let ((on-data (tls-client-state-on-data client)))
           (when (and on-data
                      (eq (tls-client-state-phase client) :ready)
                      (not (tls-client-state-closing client)))
             (without-tls-client-lock (client)
               (funcall on-data client plain))))
         ;; Re-checked after the callback: it may have closed this client.
         (when (or (eq (tls-client-state-phase client) :closed)
                   (tls-client-state-closing client))
           (return nil)))))))

(defun %tls-client-read (client data)
  "The event loop has DATA for CLIENT, or NIL for the end of it."
  (with-tls-client-lock (client)
    (unless (or (eq (tls-client-state-phase client) :closed)
                (tls-client-state-closing client))
      (if (null data)
          (%tls-client-closed client :peer-closed)
          (handler-case
              (progn
                (cl-ssl:tls-buffered-feed (tls-client-state-stream client) data)
                (unless (eq (tls-client-state-phase client) :ready)
                  (%tls-client-advance-handshake client))
                (when (and (eq (tls-client-state-phase client) :ready)
                           (not (tls-client-state-closing client)))
                  (%tls-client-read-application client)))
            (cl-ssl:tls-need-more-input ()
              (unless (or (eq (tls-client-state-phase client) :closed)
                          (tls-client-state-closing client))
                (%tls-client-flush client)))
            (error (e)
              (%tls-client-fail client e)))))))

(defun %tls-client-begin (client connection)
  "The TCP connection is up: start the TLS handshake over it."
  (with-tls-client-lock (client)
    (unless (or (eq (tls-client-state-phase client) :closed)
                (tls-client-state-closing client))
      (handler-case
          (progn
            (setf (tls-client-state-connection client) connection
                  (tls-client-state-phase client) :handshake)
            (%tls-client-advance-handshake client))
        (error (e)
          (%tls-client-fail client e))))))

(defun %tls-client-context (&key protocols verify-mode ca-certificates
                                   hostname alpn)
  "A client context offering PROTOCOLS and asking for ALPN.

When verification is requested and no CA material was supplied, trust the
system store - on Debian that is /etc/ssl/certs/ca-certificates.crt, which
CL-SSL.X509:MAKE-DEFAULT-CA-STORE reads (and caches). Without this a client
that asked for :PEER but did not name a bundle could only fail every
handshake with \"No CA certificates loaded\". :VERIFY-MODE :NONE is the
explicit way to ignore certificate errors."
  (let* ((verify (or verify-mode :none))
         (trust (or ca-certificates
                    (and (member verify '(:peer :fail-if-no-peer-cert))
                         (cl-ssl.x509:make-default-ca-store)))))
    (cl-ssl:make-tls-context
     :protocols (or protocols '(:tls-1.3 :tls-1.2))
     :alpn-protocols alpn
     :verify-mode verify
     :ca-certificates trust
     :hostname hostname)))

(defun %tls-client-arm-timeout (client timeout)
  "Arm CLIENT's TIMEOUT if it is still in the handshake. The lock is released
around timer-start so the loop pump can service a foreign timer creation
without waiting on this client's lock."
  (when timeout
    (with-tls-client-lock (client)
      (when (and (member (tls-client-state-phase client)
                         '(:connecting :handshake))
                 (not (tls-client-state-closing client))
                 (null (tls-client-state-timer client)))
        (let ((timer
                (without-tls-client-lock (client)
                  (cl-pnet:timer-start
                   timeout 0
                   (lambda () (%tls-client-fail client :timeout))))))
          (cond
            ((and timer
                  (not (eq (tls-client-state-phase client) :closed))
                  (member (tls-client-state-phase client)
                          '(:connecting :handshake))
                  (null (tls-client-state-timer client)))
             (setf (tls-client-state-timer client) timer))
            (timer
             (without-tls-client-lock (client)
               (ignore-errors (cl-pnet:timer-stop timer))))))))))

(defun %tls-client-connect (client address port timeout)
  "Connect CLIENT's TCP transport and arm its optional TIMEOUT."
  (labels ((on-read (data)
             (%tls-client-read client data))
           (on-connected (connection)
             (%tls-client-begin client connection))
           (on-failed (status)
             (%tls-client-fail client status)))
    (let ((connection (cl-pnet:make-tcp-connection
                       address port
                       :read-cb #'on-read
                       :on-connect #'on-connected
                       :on-error #'on-failed)))
      (unless connection
        (%tls-client-fail client :connect-failed)
        (return-from %tls-client-connect nil))
      (with-tls-client-lock (client)
        (unless (eq (tls-client-state-phase client) :closed)
          (setf (tls-client-state-connection client) connection)))
      (%tls-client-arm-timeout client timeout)
      connection)))

(defun make-tls-client (address port &key protocols alpn verify-mode
                                     ca-certificates hostname timeout
                                     on-open on-data on-error on-close)
  "Connect to ADDRESS:PORT and run a TLS handshake without blocking.

ON-OPEN is called with the client and ALPN when the handshake finishes.
ON-DATA is called with the client and each plaintext record. ON-ERROR is
called with the client and a reason; ON-CLOSE with the client and a reason.
TIMEOUT, when supplied, fails a client that has not become ready in time."
  (let* ((context (%tls-client-context :protocols protocols
                                             :verify-mode verify-mode
                                             :ca-certificates ca-certificates
                                             :hostname hostname
                                             :alpn alpn))
         (stream (cl-ssl:make-tls-buffered-stream #()))
         (client (%make-tls-client-state :context context
                                  :stream stream
                                  :on-open on-open
                                  :on-data on-data
                                  :on-error on-error
                                  :on-close on-close)))
    (setf (cl-ssl:tls-context-stream context) stream)
    (when (%tls-client-connect client address port timeout)
      client)))

(defun make-tls-client-on-connection (connection &key protocols alpn verify-mode
                                                  ca-certificates hostname timeout
                                                  on-open on-data on-error on-close)
  "Wrap an existing TCP CONNECTION with TLS. Starts the handshake over the
existing connection without creating a new TCP connection."
  (let* ((context (%tls-client-context :protocols protocols
                                             :verify-mode verify-mode
                                             :ca-certificates ca-certificates
                                             :hostname hostname
                                             :alpn alpn))
         (stream (cl-ssl:make-tls-buffered-stream #()))
         (client (%make-tls-client-state :context context
                                  :stream stream
                                  :on-open on-open
                                  :on-data on-data
                                  :on-error on-error
                                  :on-close on-close)))
    (setf (cl-ssl:tls-context-stream context) stream)
    ;; The connection's bytes belong to TLS now.  The wrapper takes over the
    ;; read side as well as the write side: without this the handshake has
    ;; nothing to step on, and an upgraded connection - StartTLS, above all -
    ;; would sit in :HANDSHAKE while its ServerHello was read by the old
    ;; plaintext callback.
    (cl-pnet:tcp-read connection (lambda (data) (%tls-client-read client data)))
    (%tls-client-begin client connection)
    (%tls-client-arm-timeout client timeout)
    client))

(defun tls-client-send (client data)
  "Send DATA as TLS application data, queuing it until the handshake is done.
Returns T when the bytes were accepted and NIL when CLIENT is closed or
closing."
  (let ((bytes (%tls-client-bytes data)))
    (with-tls-client-lock (client)
      (ecase (tls-client-state-phase client)
        (:ready
         (if (tls-client-state-closing client)
             nil
             (%tls-client-send-now client bytes)))
        ((:connecting :handshake)
         (if (tls-client-state-closing client)
             nil
             (progn
               (setf (tls-client-state-pending client)
                     (nconc (tls-client-state-pending client) (list bytes)))
               t)))
        (:closed nil)))))

(defun tls-client-close (client)
  "Close CLIENT and tell its close callback. Safe to call more than once."
  (%tls-client-closed client :local-close)
  (values))
