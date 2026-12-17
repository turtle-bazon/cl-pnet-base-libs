(load (merge-pathnames "pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

;; Simple H3 app test
(defvar *request-received* nil)

(defun test-h3-app (method path headers body)
  "Simulate an H3 request handler."
  (setf *request-received* t)
  (format t "~%=== H3 REQUEST RECEIVED ===~%")
  (format t "Method: ~A~%" method)
  (format t "Path: ~A~%" path)
  (format t "Headers: ~A~%" headers)
  (format t "Body: ~A~%" (when body (length body)))
  (format t "============================~%")
  (force-output)
  ;; Return response
  (values 200
          '(("content-type" . "text/plain"))
          (format nil "Hello from H3! Method: ~A Path: ~A" method path)))

;; Start QUIC server with H3 callback
(format t "~%Starting QUIC server with H3 callback...~%")
(force-output)

(let ((sock (cl-pnet-quic:quic-server-start :port 44333)))
  ;; Install H3 callback on all new connections
  (let ((original-fn (symbol-function 'cl-pnet-quic::quic-server-find-or-create-conn)))
    (setf (symbol-function 'cl-pnet-quic::quic-server-find-or-create-conn)
          (lambda (pkt sock)
            (let ((conn (funcall original-fn pkt sock)))
              (unless (cl-pnet-quic::quic-connection-stream-complete-callback conn)
                (setf (cl-pnet-quic::quic-connection-stream-complete-callback conn)
                      (lambda (quic-conn stream-id data)
                        (handler-case
                            (let* ((h3-conn (cl-pnet-quic:make-h3-connection :quic-conn quic-conn))
                                   (frames (cl-pnet-quic:h3-recv-response h3-conn data)))
                              (let ((method nil) (path nil) (headers nil) (body nil))
                                (dolist (f frames)
                                  (destructuring-bind (ftype payload) f
                                    (cond
                                      ((= ftype #x01) ; HEADERS
                                       (let ((decoded (cl-pnet-quic:qpack-decode
                                                       (cl-pnet-quic::h3-connection-qpack-decoder h3-conn) payload)))
                                         (dolist (h decoded)
                                           (cond
                                             ((string= (car h) ":method") (setf method (cdr h)))
                                             ((string= (car h) ":path") (setf path (cdr h)))
                                             (t (push (cons (string-downcase (car h)) (cdr h)) headers))))))
                                      ((= ftype #x00) ; DATA
                                       (setf body (if body
                                                     (concatenate '(vector (unsigned-byte 8)) body payload)
                                                     payload))))))
                                (when (and method path)
                                  (multiple-value-bind (status resp-headers resp-body)
                                      (test-h3-app method path (nreverse headers) body)
                                    (let ((body-bytes (if (stringp resp-body)
                                                         (flexi-streams:string-to-octets resp-body :external-format :utf-8)
                                                         resp-body)))
                                      (cl-pnet-quic:h3-send-response h3-conn stream-id status
                                                               resp-headers body-bytes))))))
                          (error (e)
                            (format t "H3 error: ~A~%" e)
                            (force-output))))))
              conn))))
  (format t "H3 server started on UDP 44333~%")
  (format t "Running event loop...~%")
  (force-output)
  (cl-pnet:event-loop-run))
