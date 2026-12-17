(in-package #:pnet-examples)

(defun run-tunnel (&key (listen-port 7003) (target-host "127.0.0.1") (target-port 80))
  "Run a TCP tunnel/proxy."
  (let ((listener (make-tcp-listener "0.0.0.0" listen-port
                                     :on-accept (lambda (client)
                                                 (format t "tunnel: client connected~%")
                                                 (establish-tunnel client target-host target-port))
                                     :on-error (lambda (err)
                                                 (format *error-output* "tunnel: listen error ~A~%" err)))))
    (when listener
      (format t "tunnel: listening on ~D -> ~A:~D~%" listen-port target-host target-port)
      (event-loop-run))))

(defun establish-tunnel (client target-host target-port)
  (let ((upstream nil))
    (labels ((cleanup ()
               (format t "tunnel: closing~%")
               (when client (close-connection client))
               (when upstream (close-connection upstream))))
      (setf upstream
            (make-tcp-connection target-host target-port
                                :on-connect (lambda (conn)
                                             (format t "tunnel: connected to ~A:~D~%" target-host target-port)
                                             (on-data client (lambda (data)
                                                              (when upstream
                                                                (send-data upstream data
                                                                           :on-error (lambda (err)
                                                                                      (format *error-output* "tunnel: upstream error ~A~%" err)
                                                                                      (cleanup))))))
                                             (on-data conn (lambda (data)
                                                           (send-data client data
                                                                      :on-error (lambda (err)
                                                                                 (format *error-output* "tunnel: client error ~A~%" err)
                                                                                 (cleanup))))))
                                :on-error (lambda (err)
                                            (format *error-output* "tunnel: upstream connect error ~A~%" err)
                                            (cleanup)))))))

(defun run-delayed-tunnel (&key (listen-port 7005) (target-host "127.0.0.1") (target-port 80)
                               (delay 0.5))
  "Run a TCP tunnel with configurable delay on forwarding."
  (let ((listener (make-tcp-listener "0.0.0.0" listen-port
                                     :on-accept (lambda (client)
                                                 (format t "delayed-tunnel: client connected~%")
                                                 (establish-delayed-tunnel client target-host target-port delay))
                                     :on-error (lambda (err)
                                                 (format *error-output* "delayed-tunnel: listen error ~A~%" err)))))
    (when listener
      (format t "delayed-tunnel: listening on ~D -> ~A:~D (delay ~Fs)~%"
              listen-port target-host target-port delay)
      (event-loop-run))))

(defun establish-delayed-tunnel (client target-host target-port delay)
  (let ((upstream nil))
    (labels ((cleanup ()
               (format t "delayed-tunnel: closing~%")
               (when client (close-connection client))
               (when upstream (close-connection upstream)))
             (fwd (conn data direction)
               (let ((d (if (functionp delay) (funcall delay) delay)))
                 (format t "delayed-tunnel: ~A ~D bytes (delay ~Fs)~%" direction (length data) d)
                 (timer-start d 0 (lambda ()
                   (send-data conn data
                              :on-error (lambda (err)
                                         (format *error-output* "delayed-tunnel: send error ~A~%" err)
                                         (cleanup))))))))
      (setf upstream
            (make-tcp-connection target-host target-port
                                :on-connect (lambda (conn)
                                             (format t "delayed-tunnel: connected to ~A:~D~%" target-host target-port)
                                             (on-data client (lambda (data)
                                                              (when upstream (fwd upstream data "client->upstream"))))
                                             (on-data conn (lambda (data)
                                                           (fwd client data "upstream->client"))))
                                :on-error (lambda (err)
                                            (format *error-output* "delayed-tunnel: upstream connect error ~A~%" err)
                                            (cleanup)))))))
