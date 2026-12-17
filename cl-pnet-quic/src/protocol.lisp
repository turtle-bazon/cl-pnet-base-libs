(in-package :cl-pnet-quic)

;;; ---------------------------------------------------------------------------
;;; QUIC application-protocol registry
;;;
;;; QUIC does not know HTTP/3, DoQ, or any other ALPN protocol. The server
;;; transport only knows that a negotiated ALPN implies a stream engine, and
;;; each engine owns completed streams from the first 1-RTT packet onward.
;;; This registry is the seam: H3 and external protocol modules register
;;; themselves, and the server dispatches through the table instead of
;;; hard-coding protocol names.
;;; ---------------------------------------------------------------------------

(defvar *quic-stream-protocols* (make-hash-table :test 'equal)
  "Negotiated ALPN name -> (engine . stop) plist.

ENGINE is called with the handshake-complete QUIC connection and owns the
connection's streams. STOP is optional: it receives a server socket that is
being stopped, so an engine can drop per-socket application state.")

(defun quic-register-stream-protocol (alpn engine &optional stop)
  "Register ENGINE as the stream protocol for ALPN.

ENGINE is a function of one QUIC connection. STOP, when given, is a function
of one server socket, called when that socket is stopped. Registering the same
ALPN again replaces the previous pair."
  (setf (gethash alpn *quic-stream-protocols*)
        (list engine stop))
  (values alpn engine stop))

(defun quic-stream-protocol-engine (alpn)
  "The registered stream engine for ALPN, or NIL when the ALPN has no engine."
  (when alpn
    (first (gethash alpn *quic-stream-protocols*))))

(defun quic-stream-protocol-stop (sock)
  "Drop every registered protocol's per-socket state for stopped SOCK."
  (maphash (lambda (alpn entry)
             (declare (ignore alpn))
             (let ((stop (second entry)))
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
