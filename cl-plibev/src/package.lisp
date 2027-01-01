(defpackage #:cl-plibev
  (:use #:cl #:cffi)
  (:export #:ev-run
           #:ev-break
           #:ev-io-init
           #:ev-io-start
           #:ev-io-stop
           #:ev-io-set
           #:ev-io-size
           #:ev-now-update
           #:ev-timer-init
           #:ev-timer-start
           #:ev-timer-stop
           #:ev-timer-size
           #:ev-signal-init
           #:ev-signal-start
           #:ev-signal-stop
           #:ev-signal-size
           #:ev-async-init
           #:ev-async-start
           #:ev-async-stop
           #:ev-async-send
           #:+ev-async-size+
           #:ev-default-loop
           #:ev-loop-new
           #:ev-loop-destroy
           #:+ev-read+
           #:+ev-write+
           #:ev-io
           #:ev-timer
           #:ev-signal))
