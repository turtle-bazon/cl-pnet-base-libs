;;; End-to-end QUIC DATAGRAM frame test (RFC 9220).
;;;
;;; A DATAGRAM frame is the layer HTTP Datagrams (RFC 9221) are carried on, and
;;; it has properties nothing else in this implementation has: it is never
;;; retransmitted, it is not attached to a stream, and the peer has to have
;;; agreed to receive it through a transport parameter before a single byte may
;;; be sent. Parsing one could work forever without any of that being true on
;;; the wire, so this test runs a real client against a real server and checks
;;; that the bytes arrive, that both ends can send, and that the refusals
;;; happen: no parameter advertised, and a payload over what was agreed.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-datagram.lisp
;;;
;;; Note: this starts its own event loop, so do not load it into a process that
;;; already runs one.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(setf cl-pnet-quic:*quic-client-trust-store*
      (list (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)))

(in-package :cl-user)

(defvar *pass* 0)
(defvar *fail* 0)
(defvar *server-conn* nil)
(defvar *received* nil)
(defvar *received-at-client* nil)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun u8 (octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
              :initial-contents octets))

(defun octets= (a b)
  (and a b (= (length a) (length b))
       (loop for i below (length a) always (= (aref a i) (aref b i)))))

(defun find-server-conn ()
  "The server side of the connection, once it exists."
  (maphash (lambda (k v)
             (declare (ignore k))
             (when (eq (cl-pnet-quic::quic-connection-role v) :server)
               (setf *server-conn* v)))
           cl-pnet-quic::*quic-connections*)
  *server-conn*)

(defun run-wire-checks (client server)
  (setf *received* nil)
  (setf (cl-pnet-quic:quic-connection-datagram-callback server)
        (lambda (payload) (setf *received* (copy-seq payload))))
  (setf (cl-pnet-quic:quic-connection-datagram-callback client)
        (lambda (payload) (setf *received-at-client* (copy-seq payload))))

  ;; The parameter has to have crossed in the handshake, or nothing may be sent.
  (check 'peer-datagram-limit-known
         (plusp (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size client))
         (format nil "client sees ~A"
                 (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size client)))
  (check 'peer-datagram-limit-known-server
         (plusp (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size server))
         (format nil "server sees ~A"
                 (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size server)))

  (let ((payload (u8 '(1 2 3 4 5))))
    (check 'client-send-accepted (cl-pnet-quic:quic-send-datagram client payload))
    (sleep 1)
    (check 'server-received-exact-bytes
           (octets= *received* payload)
           (format nil "got ~S" (and *received* (coerce *received* 'list)))))

  (let ((payload (u8 '(65 66 67))))
    (setf *received-at-client* nil)
    (check 'server-send-accepted (cl-pnet-quic:quic-send-datagram server payload))
    (sleep 1)
    (check 'client-received-exact-bytes
           (octets= *received-at-client* payload)
           (format nil "got ~S"
                   (and *received-at-client* (coerce *received-at-client* 'list))))
    (check 'server-send-accepted-again
           (cl-pnet-quic:quic-send-datagram server (u8 '(9 9 9)))))

  ;; Over the agreed size, and with nothing agreed at all.
  (let* ((cap (cl-pnet-quic::quic-datagram-max-payload client))
         (too-big (u8 (make-list (+ (or cap 100) 1) :initial-element 7))))
    (check 'size-cap-exists (and cap (plusp cap)) (format nil "cap ~S" cap))
    (check 'oversize-refused
           (not (cl-pnet-quic:quic-send-datagram client too-big))
           "a frame larger than max_datagram_frame_size was accepted"))
  (let ((old (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size client)))
    (unwind-protect
         (progn
           (setf (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size client) 0)
           (check 'no-parameter-means-refused
                  (not (cl-pnet-quic:quic-send-datagram client (u8 '(1)))))
           (check 'no-parameter-means-no-cap
                  (null (cl-pnet-quic::quic-datagram-max-payload client))))
      (setf (cl-pnet-quic::quic-connection-peer-max-datagram-frame-size client) old)))

  ;; An empty datagram is legal: a zero-length payload with a type byte.
  (setf *received* nil)
  (check 'empty-datagram-accepted
         (cl-pnet-quic:quic-send-datagram client #()))
  (sleep 1)
  (check 'empty-datagram-received (and *received* (zerop (length *received*)))
         (format nil "got ~S" (and *received* (length *received*))))
  (check 'connection-still-alive
         (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
         (format nil "state ~A" (cl-pnet-quic::quic-connection-state client))))

(defun run-datagram-test ()
  (format t "~%=== QUIC DATAGRAM test (RFC 9220) ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (cl-pnet-quic:quic-server-start :port 44393)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44393
                                                 :server-name "localhost")))
         (sleep 6)
         (check 'connected
                (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
                (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
         (let ((server (find-server-conn)))
           (check 'server-conn-exists (not (null server)))
           (when (and server client)
             (run-wire-checks client server))))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c)))
    (format t "~%=== Datagrams: ~A passed, ~A failed ===~%~%" *pass* *fail*))
  ;; After UNWIND-PROTECT, so the exit code comes from the tally and not from
  ;; whatever the last check returned.
  (= *fail* 0))

(sb-ext:exit :abort t :code (if (run-datagram-test) 0 1))
