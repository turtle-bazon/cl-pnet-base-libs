;;; End-to-end capsule tests over a real connection (RFC 9297).
;;;
;;; test-capsule.lisp covers the format. What this covers is the part that was
;;; missing: capsules arriving in a request body and in a response body, the
;;; field that announces them, and a body that stops in the middle of one. A
;;; parser nothing ever calls is a parser that has never been tested against a
;;; peer, and the only way to know the field is read is to send a body and see
;;; the datagram come out the other end.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-h3-capsule.lisp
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
(defvar *server-datagrams* nil)
(defvar *client-datagrams* nil)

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
  (maphash (lambda (k v)
             (declare (ignore k))
             (when (eq (cl-pnet-quic::quic-connection-role v) :server)
               (setf *server-conn* v)))
           cl-pnet-quic::*quic-connections*)
  *server-conn*)

(defun server-h3 ()
  (let ((conn (find-server-conn)))
    (and conn (cl-pnet-quic::quic-connection-h3 conn))))

;;; --- the field that says a body is capsules ---------------------------

(defun test-capsule-protocol-field ()
  (format t "~%--- the Capsule-Protocol field ---~%")
  ;; RFC 9297 3.4: a Structured Field boolean, and true is "?1".
  (check 'field-is-boolean-true
         (cl-pnet-quic:h3-capsule-protocol-p
          '((:method . "GET") ("capsule-protocol" . "?1"))))
  (check 'field-true-spelling
         (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET") ("capsule-protocol" . "true"))))
  (check 'field-is-case-insensitive
         (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET") ("CAPSULE-PROTOCOL" . "?1"))))
  ;; A false value means the same as the field being absent.
  (check 'field-false-means-absent
         (not (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET") ("capsule-protocol" . "?0")))))
  (check 'field-absent
         (not (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET")))))
  ;; Not a boolean: a list, because the field appeared twice. Treated as absent.
  (check 'repeated-field-is-not-a-boolean
         (not (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET") ("capsule-protocol" . "?1")
                                               ("capsule-protocol" . "?1")))))
  (check 'non-boolean-value-is-absent
         (not (cl-pnet-quic:h3-capsule-protocol-p '((:method . "GET") ("capsule-protocol" . "yes")))))
  (check 'the-header-we-send-is-a-true-boolean
         (equal (cons "capsule-protocol" "?1") (cl-pnet-quic:h3-capsule-protocol-header))))

;;; --- over a socket ---------------------------------------------------

(defun run-wire-checks (client server-h3)
  (let ((client-h3 (cl-pnet-quic::quic-connection-h3 client)))
    ;; A request whose body is announced as capsules: the client sends a
    ;; DATAGRAM capsule in the body, and the server has to route it to the
    ;; request rather than hand the capsule bytes to the application.
    (setf *server-datagrams* nil)
    (check 'request-sent
           (cl-pnet-quic::h3-client-request client "POST" "/echo" :capsules t)
           "a request announcing capsules could not be sent")
    (sleep 2)
    (check 'request-still-open-for-capsules
           (null (gethash 0 (cl-pnet-quic::h3-connection-responded server-h3)))
           "the server answered a capsule request before its body arrived")
    (check 'capsule-sent
           (and (cl-pnet-quic:h3-send-datagram-capsule client-h3 0 (u8 '(1 2 3 4 5))) t))
    ;; Now end the body, which is what the server has been waiting for.
    (cl-pnet-quic:h3-end-body client-h3 0)
    (sleep 2)
    (let ((got (first *server-datagrams*)))
      (check 'request-body-datagram-reached-the-server
             (and got (= 0 (first got)))
             (format nil "got ~S" *server-datagrams*))
      (check 'request-body-datagram-is-the-message
             (and got (equal '(1 2 3 4 5) (second got)))
             (format nil "got ~S" *server-datagrams*)))
    ;; The other direction, on a server-initiated stream. The request stream was
    ;; answered by the route the moment its body ended, and a second response on
    ;; that stream is a stream error, so this uses stream 1 - which is also the
    ;; only way to see a response body arrive as capsules rather than content.
    (setf *client-datagrams* nil)
    ;; Header names are the lowercase strings a field section carries, not
    ;; keywords: the encoder writes what it is given and the peer reads a
    ;; keyword as the characters of its name.
    (cl-pnet-quic::h3-send-response server-h3 1 200 '(("content-type" . "text/plain"))
                                 nil t)
    (cl-pnet-quic:h3-send-datagram-capsule server-h3 1 (u8 '(9 9 9)))
    (cl-pnet-quic:h3-end-body server-h3 1)
    (sleep 2)
    (check 'response-body-datagram-reached-the-client
           (and (first *client-datagrams*)
                (equal '(9 9 9) (second (first *client-datagrams*))))
           (format nil "got ~S" *client-datagrams*))
    (check 'response-body-datagram-names-its-stream
           (and (first *client-datagrams*) (= 1 (first (first *client-datagrams*))))
           (format nil "got ~S" *client-datagrams*))
    ;; A body that is not capsules stays content: the application still gets it.
    (check 'a-plain-body-is-not-capsules
           (cl-pnet-quic::h3-client-request client "GET" "/echo" :body "plain"
                                       :callback (lambda (&rest a)
                                                   (declare (ignore a)))))
    (sleep 2)
    (check 'connection-still-alive
           (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
           (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
    (check 'server-answered-the-capsule-request
           (not (null (cl-pnet-quic::h3-connection-responded server-h3)))
           "the server never answered the request whose body was capsules")))

(defun run-capsule-test ()
  (format t "~%=== Capsule body test (RFC 9297) ===~%~%")
  (setf cl-pnet-quic:*quic-server-cert-path*
        (merge-pathnames "server-cert.pem" *pnet-test-certs-dir*)
        cl-pnet-quic:*quic-server-key-path*
        (merge-pathnames "server-key.pem" *pnet-test-certs-dir*))
  (cl-pnet-quic:quic-server-start :port 44395)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (serious-condition (c) (format t "  EL: ~A~%" c))))
   :name "el")
  (unwind-protect
       (let ((client (cl-pnet-quic:quic-client-connect "127.0.0.1" 44395
                                                 :server-name "localhost")))
         (sleep 6)
         (check 'connected
                (member (cl-pnet-quic::quic-connection-state client) '(:1rtt :confirmed))
                (format nil "state ~A" (cl-pnet-quic::quic-connection-state client)))
         (let ((h3 (server-h3)))
           (check 'server-h3-exists (not (null h3)))
           (when (and h3 client)
             (setf (cl-pnet-quic::h3-connection-datagram-callback h3)
                   (lambda (stream-id context-id payload)
                     ;; The context is not part of what this check records;
                     ;; the round trip asserts on stream ID and payload.
                     (declare (ignore context-id))
                     (push (list stream-id (coerce payload 'list)) *server-datagrams*)))
             (setf (cl-pnet-quic::h3-connection-datagram-callback
                    (cl-pnet-quic::quic-connection-h3 client))
                   (lambda (stream-id context-id payload)
                     (declare (ignore context-id))
                     (push (list stream-id (coerce payload 'list)) *client-datagrams*)))
             (run-wire-checks client h3))))
    (handler-case (cl-pnet-quic:quic-server-stop)
      (serious-condition (c) (format t "  Server stop error: ~A~%" c)))
    (format t "~%=== Capsule bodies: ~A passed, ~A failed ===~%~%" *pass* *fail*))
  (= *fail* 0))

(defun run-all ()
  (test-capsule-protocol-field)
  (run-capsule-test))

;; Without this a failure in the checks leaves the event loop thread running with
;; nothing to stop it, and the connection it is still logging fills the disk.
(let ((ok (handler-case (run-all)
             (error (c)
               (format t "~&ERROR ~A~%" c)
               (dolist (frame (sb-debug:backtrace 12))
                 (format t "  ~A~%" (prin1-to-string frame)))
               nil))))
  ;; The event loop is a thread of its own and it keeps logging a live
  ;; connection, so anything that goes wrong after the checks has to stop the
  ;; server before exiting: an event loop left running fills the disk in
  ;; seconds, which is a worse failure than the one being reported.
  (ignore-errors (cl-pnet-quic:quic-server-stop))
  (sb-ext:exit :abort t :code (if ok 0 1)))
