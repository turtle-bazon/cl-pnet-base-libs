(in-package #:pnet-examples)

(defun run-echo-server (&key (port 7000))
  (let ((listener (make-tcp-listener "0.0.0.0" port
                                     :on-accept (lambda (conn)
                                                 (format t "echo: client connected~%")
                                                 (handle-echo conn))
                                     :on-error (lambda (err)
                                                 (format *error-output* "echo: listen error ~A~%" err)))))
    (when listener
      (format t "echo-server: listening on port ~D~%" port)
      (event-loop-run))))

(defun handle-echo (conn)
  (on-data conn (lambda (data)
                  (format t "echo: received ~D bytes~%" (length data))
                  (send-data conn data
                             :on-error (lambda (err)
                                         (format *error-output* "echo: send error ~A~%" err))))))

(defun run-delayed-echo-server (&key (port 7001) (delay 1.0))
  (let ((listener (make-tcp-listener "0.0.0.0" port
                                     :on-accept (lambda (conn)
                                                 (format t "delayed-echo: client connected~%")
                                                 (handle-delayed-echo conn delay))
                                     :on-error (lambda (err)
                                                 (format *error-output* "delayed-echo: listen error ~A~%" err)))))
    (when listener
      (format t "delayed-echo-server: listening on port ~D~%" port)
      (event-loop-run))))

(defun handle-delayed-echo (conn delay)
  (on-data conn (lambda (data)
                  (let ((d (if (functionp delay) (funcall delay) delay)))
                    (format t "delayed-echo: ~D bytes, delay ~Fs~%" (length data) d)
                          (timer-start d 0 (lambda ()
                      (send-data conn data
                                 :on-error (lambda (err)
                                             (format *error-output* "delayed-echo: error ~A~%" err)
                                             (close-connection conn)))))))))

(defun run-udp-echo-server (&key (port 7002))
  (let ((socket (make-udp-socket "0.0.0.0" port)))
    (when socket
      (format t "udp-echo-server: listening on port ~D~%" port)
      (recv-data socket (lambda (data addr)
                        (format t "udp-echo: received ~D bytes from ~A~%" (length data) addr)
                        (send-to socket data addr
                                 :on-error (lambda (err)
                                            (format *error-output* "udp-echo: send error ~A~%" err)))))
      (event-loop-run))))

(defun run-udp-delayed-echo-server (&key (port 7003) (delay 0.5))
  (let ((socket (make-udp-socket "0.0.0.0" port)))
    (when socket
      (format t "udp-delayed-echo-server: listening on port ~D~%" port)
      (recv-data socket (lambda (data addr)
                        (let ((d (if (functionp delay) (funcall delay) delay)))
                          (format t "udp-delayed-echo: ~D bytes from ~A, delay ~Fs~%" (length data) addr d)
                    (timer-start d 0 (lambda ()
                            (send-to socket data addr
                                     :on-error (lambda (err)
                                                (format *error-output* "udp-delayed-echo: error ~A~%" err))))))))
      (event-loop-run))))
