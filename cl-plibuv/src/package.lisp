(defpackage #:cl-plibuv
  (:use #:cl #:cffi)
  ;; Loop, TCP and UDP entry points.
  (:export #:uv-loop-init #:uv-loop-close #:uv-loop-new #:uv-loop-delete
           #:uv-loop-default #:uv-run #:uv-stop
           #:uv-tcp-init #:uv-pipe-init #:uv-tcp-bind #:uv-tcp-open
           #:uv-accept #:uv-tcp-getsockname #:uv-tcp-getpeername
           #:uv-tcp-connect #:uv-pipe-connect
           #:uv-udp-init #:uv-udp-bind #:uv-udp-open #:uv-udp-recv-start
           #:uv-udp-recv-stop #:uv-udp-send #:uv-udp-getsockname
           ;; Timers, signals, polls and streams.
           #:uv-update-time #:uv-timer-init #:uv-timer-start #:uv-timer-stop
           #:uv-signal-init #:uv-signal-start #:uv-signal-stop
           #:uv-poll-init #:uv-poll-init-socket #:uv-poll-start #:uv-poll-stop
           #:+uv-readable+ #:+uv-writable+ #:+uv-disconnect+
           #:uv-listen #:uv-read-start #:uv-read-stop #:uv-write
           #:uv-try-write #:uv-close #:uv-is-closing
           #:uv-async-init #:uv-async-send #:uv-unref #:uv-ref
           ;; Handle size helpers and the uv_buf layout.
           #:pnet-uv-tcp-size #:pnet-uv-pipe-size #:pnet-uv-udp-size
           #:pnet-uv-async-size #:pnet-uv-timer-size #:pnet-uv-signal-size
           #:pnet-uv-poll-size #:pnet-uv-write-size #:pnet-uv-udp-send-size
           #:pnet-uv-connect-size
           #:pnet-uv-buf-init #:pnet-uv-buf-base))
