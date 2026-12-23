(in-package :cl-pnet-quic)

;;; ---------------------------------------------------------------------------
;;; QUIC application-protocol registry
;;;
;;; QUIC does not know HTTP/3, DoQ, or any other ALPN protocol. The transport
;;; only knows that a negotiated ALPN selects a protocol entry; each protocol
;;; owns its connection state, stream callbacks, and optional per-stream
;;; progress handling.
;;;
;;; This registry is the seam: H3, DoQ, and external protocol modules register
;;; themselves here instead of the QUIC core hard-coding protocol names.
;;; ---------------------------------------------------------------------------

(defvar *quic-stream-protocols* (make-hash-table :test 'equal)
  "Negotiated ALPN name -> protocol entry plist.

The entry may contain:
  :ENGINE          called with the handshake-complete server connection.
  :STOP            called with a server socket being stopped.
  :SERVER-INIT     called with a server connection once 1-RTT keys exist,
                   before the handshake completes (optional early state).
  :CLIENT-INIT     called with a client connection once ALPN is negotiated.
  :STREAM-PROGRESS called as (CONN STREAM STREAM-ID) on new stream bytes.
  :CONNECTION-ERROR called as (CONN CONDITION) when the transport records a
                   fatal handshake/connection error on CONN.
  :STREAM-RESET    called as (CONN STREAM-ID ERROR-CODE CONDITION) when the
                   peer sends RESET_STREAM for STREAM-ID.")

(defun quic-stream-protocol-entry (alpn)
  "The protocol entry for ALPN, or NIL when none is registered."
  (when alpn
    (gethash alpn *quic-stream-protocols*)))

(defun quic-register-stream-protocol (alpn engine &optional stop
                                      &key server-init client-init stream-progress
                                        connection-error stream-reset)
  "Register ENGINE as the stream protocol for ALPN.

ENGINE is a function of one QUIC connection. STOP, when given, is a function
of one server socket, called when that socket is stopped. SERVER-INIT is an
optional function of a server connection called when 1-RTT keys become usable
but before the handshake finishes. CLIENT-INIT is an optional function of a
client connection called when ALPN has been negotiated. STREAM-PROGRESS is an
optional function called as (CONN STREAM STREAM-ID) when stream bytes arrive.
CONNECTION-ERROR is an optional function called as (CONN CONDITION) when the
transport records a fatal connection or handshake error. STREAM-RESET is an
optional function called as (CONN STREAM-ID ERROR-CODE CONDITION) when the
peer resets a stream. Registering the same ALPN again replaces the previous
entry."
  (setf (gethash alpn *quic-stream-protocols*)
        (list :engine engine
              :stop stop
              :server-init server-init
              :client-init client-init
              :stream-progress stream-progress
              :connection-error connection-error
              :stream-reset stream-reset))
  (values alpn engine stop))

(defun quic-stream-protocol-engine (alpn)
  "The registered stream engine for ALPN, or NIL when the ALPN has no engine."
  (getf (quic-stream-protocol-entry alpn) :engine))

(defun quic-stream-protocol-server-init (alpn)
  "The registered server early-init hook for ALPN, or NIL."
  (getf (quic-stream-protocol-entry alpn) :server-init))

(defun quic-stream-protocol-client-init (alpn)
  "The registered client init hook for ALPN, or NIL."
  (getf (quic-stream-protocol-entry alpn) :client-init))

(defun quic-stream-protocol-progress (alpn)
  "The registered stream-progress hook for ALPN, or NIL."
  (getf (quic-stream-protocol-entry alpn) :stream-progress))

(defun quic-stream-protocol-connection-error (alpn)
  "The registered connection-error hook for ALPN, or NIL."
  (getf (quic-stream-protocol-entry alpn) :connection-error))

(defun quic-stream-protocol-stream-reset (alpn)
  "The registered stream-reset hook for ALPN, or NIL."
  (getf (quic-stream-protocol-entry alpn) :stream-reset))

(defun quic-stream-protocol-stop (sock)
  "Drop every registered protocol's per-socket state for stopped SOCK."
  (maphash (lambda (alpn entry)
             (declare (ignore alpn))
             (let ((stop (getf entry :stop)))
               (when stop
                 (ignore-errors (funcall stop sock)))))
           *quic-stream-protocols*)
  sock)

(defun quic-server-sweep-completed-streams (conn receive)
  "Hand every already-completed client-bidi stream to RECEIVE.

An engine is started after the first flight, so a client-initiated stream can
be finished before the engine installed its completion callback. RECEIVE is
called as (FUNCALL RECEIVE CONN STREAM-ID BYTES)."
  (maphash (lambda (id stream)
             (when (and (zerop (logand id 3))
                        (quic-stream-complete-p stream))
               (funcall receive conn id (quic-stream-recv-buffer stream))))
           (quic-connection-streams conn))
  conn)
