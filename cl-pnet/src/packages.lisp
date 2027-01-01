(defpackage #:cl-pnet
  (:use #:cl)
  ;; The gray stream entry points, imported so that a method on STREAM-READ-BYTE
  ;; here is a method on the function a gray stream is actually read with.
  ;; Without this each one silently becomes a generic of its own that nothing
  ;; calls, and the stream has no working read or write at all.
  (:import-from #:trivial-gray-streams
               #:stream-listen
               #:stream-read-byte
               #:stream-read-sequence
               #:stream-write-byte
               #:stream-write-sequence)
  (:export #:*backend*
           #:event-loop-run
           #:event-loop-run-once
           #:event-loop-stop
           #:tcp-listen
           #:tcp-read
           #:tcp-write
           #:tcp-close
           #:tcp-listen-close
           #:tcp-connect
           #:udp-listen
           #:udp-recv
           #:udp-send
           #:udp-close
           #:udp-client
           #:timer-start
           #:timer-stop
           #:call-on-loop
           #:current-loop
           #:submit-work
           #:stop-work-pool
           #:*work-pool-size*
           #:*work-pool-queue-limit*
           #:read-file-async
           #:write-file-async
           #:file-size-async
           #:fd-watch
           #:fd-unwatch
           #:fd-watcher
           #:fd-watcher-p
           #:fd-watcher-fd
           #:fd-watcher-active
            #:signal-start
            #:signal-stop
            #:drain-close-callbacks
            #:listener-bound-address
            #:listener-bound-port
            #:socket-bound-address
            #:socket-bound-port
            #:fd-loop-owned-p
           #:connection-fileno
           #:connection-local-port
           #:make-tcp-listener
           #:make-tcp-connection
           #:unix-connect
           #:close-connection
           #:close-listener
           #:close-udp-socket
           #:on-data
           #:send-data
           #:as-ub8-vector
           #:concat-octets
           #:make-udp-socket
           #:make-udp-client
           #:recv-data
           #:*udp-recv-batch-size*
           #:*udp-recv-buffer-size*
           #:send-to
           #:send-to-batch
           #:send-file
           #:listener
           #:listenerp
           #:copy-listener
           #:listener-handle
           #:listener-address
           #:listener-port
           #:connection
           #:connectionp
           #:copy-connection
           #:connection-backend
           #:connection-handle
           #:connection-closed
           #:connection-read-stopped
           #:connection-close-pending
           #:connection-peer-address
           #:make-fd-stream
           #:fd-stream
           #:strerror))

;; Exported beside the DEFPACKAGE form, which is at its length limit.
(export (list (intern "SET-UDP-RECEIVE-BUFFER" '#:cl-pnet)) '#:cl-pnet)
