(defpackage #:cl-puma
  (:use #:cl)
  (:import-from #:cffi
                #:defcfun
                #:defcstruct)
  (:export #:puma
           #:puma-p
           #:make-puma
           #:destroy-puma
           #:puma-kernel-handle
           #:puma-wake-read-fd
           #:puma-wake-write-fd
           #:puma-platform
           #:puma-alloc-events
           #:event-count
           #:puma-event-token
           #:puma-event-revents
           #:puma-event-bytes-transferred
           #:puma-event-overlapped

           #:puma-add-socket
           #:puma-modify-socket
           #:puma-remove-socket
           #:puma-poll
           #:puma-wake
           #:puma-drain-wake

           #:puma-register-signal
           #:puma-event-signal

           #:+puma-readable+
           #:+puma-writable+
           #:+puma-error+
           #:+puma-hangup+
           #:+puma-eof+
           #:+puma-infinite+))
