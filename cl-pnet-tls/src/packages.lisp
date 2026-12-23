(defpackage #:cl-pnet-tls-lock
  (:use #:cl)
  (:export #:make-tls-lock
           #:with-tls-lock-held
           #:without-tls-lock))

(defpackage #:cl-pnet-tls-client
  (:use #:cl)
  (:export #:make-tls-client
            #:make-tls-client-on-connection
           #:tls-client-send
           #:tls-client-close
           #:tls-client-phase
           #:tls-client-alpn))

(defpackage #:cl-pnet-tls-server
  (:use #:cl)
  (:export #:*debug*
           #:make-tls-server
           #:close-tls-server
           #:tls-server-accept-connection
           #:tls-server-send
           #:tls-server-send
           #:tls-server-port
           #:tls-server-connection-alpn
           #:tls-server-drop-connection
           #:tls-server-drop-now))
