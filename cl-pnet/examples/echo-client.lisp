(in-package #:pnet-examples)

(defun run-echo-client (message &key (host "127.0.0.1") (port 7000))
  "Send MESSAGE to the echo server and return the reply as a string."
  (let ((conn nil)
        (reply nil))
    (setf conn
          (make-tcp-connection
           host port
           :on-connect (lambda (c)
                         (send-data c message
                                    :on-error (lambda (err)
                                                (format *error-output*
                                                        "echo-client: send error ~A~%" err)
                                                (close-connection c)
                                                (event-loop-stop))))
           :read-cb (lambda (data)
                      (when data
                        (setf reply (copy-seq data))
                        (close-connection conn)
                        (event-loop-stop)))
           :on-error (lambda (err)
                       (format *error-output* "echo-client: connect error ~A~%" err)
                       (event-loop-stop))))
    (when conn
      (event-loop-run)
      (drain-close-callbacks)
      (when reply
        (map 'string #'code-char reply)))))
