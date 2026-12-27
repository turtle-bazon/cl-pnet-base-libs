;; flexi-streams translates end-of-line characters in string<->octets
;; conversions: *default-eol-style* is :crlf on Windows and :lf elsewhere
;; (flexi-streams specials.lisp).  This codebase was written against the
;; Unix behaviour everywhere, and the Windows default silently corrupted
;; every raw byte converted on that path (e.g. HTTP request heads grew a
;; stray CR at each line ending and the server answered 400).  Pin the
;; Unix behaviour on every platform; Linux/BSD see no change.
(eval-when (:compile-toplevel :load-toplevel :execute)
  (setf flexi-streams:*default-eol-style* :lf))

(defpackage #:cl-pnet-quic
  (:use #:cl)
  (:export #:quic-connection #:make-quic-connection
            #:quic-connection-negotiated-alpn #:quic-connection-alpn-protocols
            #:quic-connection-state
            #:quic-connection-error
            #:quic-connection-allow-untrusted #:quic-connection-trust-store
            #:quic-connection-application-state
           #:quic-connection-id #:make-quic-connection-id
           #:quic-packet #:encode-long-header #:decode-long-header #:encode-short-header
           #:quic-varint #:encode-varint #:decode-varint
           #:quic-crypto #:derive-initial-keys #:derive-initial-secret
           #:quic-aead-encrypt #:quic-aead-decrypt #:quic-hp-mask #:quic-build-nonce #:quic-unmask-header
           ;; Client certificate policy: a trust store to verify against,
           ;; and the switch that turns verification off for a test harness.
           #:*quic-client-trust-store*
           #:*quic-client-allow-untrusted*
           ;; mutual TLS: the CAs whose certificates may sign a client
           ;; certificate, and the certificate we offer when asked
           #:*quic-server-client-trust-store*
           #:*quic-client-cert-path*
           #:*quic-client-key-path*
           #:quic-send-stream-data #:quic-recv-stream-data #:quic-connection #:quic-stream
           #:quic-send-ping #:quic-send-connection-close
           ;; RFC 9220 QUIC DATAGRAM frames
           #:quic-send-datagram #:quic-datagram-max-payload
           #:quic-connection-datagram-callback #:quic-send-connection-close-app
           #:quic-send-crypto-data #:quic-send-1rtt #:quic-send-1rtt-packet
           #:quic-process-frames #:quic-build-ack-frame #:quic-maybe-send-ack
           #:quic-server-start #:quic-server-stop #:quic-server-send-data
           #:quic-server-bound-port #:*quic-server-protocols* #:*quic-server-sockets*
           #:*quic-socket-cert-providers*
           #:quic-register-stream-protocol #:quic-stream-protocol-engine
           #:quic-stream-protocol-stop #:*quic-stream-protocols*
           #:quic-stream-protocol-client-init
           #:quic-stream-protocol-server-init
           #:quic-stream-protocol-progress
           #:quic-stream-protocol-connection-error
           #:quic-stream-protocol-stream-reset
           #:quic-server-sweep-completed-streams
           #:*quic-server-connection-open-callback*
           #:quic-client-connect #:quic-client-send-data #:quic-client-close
           #:quic-handshake-do #:quic-handshake-complete-p
           ;; Loss detection / congestion control
           #:quic-record-sent-packet #:quic-detect-lost-packets
           #:quic-on-packet-acked #:quic-on-loss-detection-timeout
           #:quic-may-send-packet #:quic-on-congestion-event
           ;; Flow control
           #:quic-can-send-data #:quic-check-flow-control
           #:quic-consume-stream-data #:quic-discard-stream-data
           #:quic-send-max-data #:quic-send-max-stream-data #:quic-send-max-streams
           #:quic-send-streams-blocked
           #:quic-connection-peer-max-streams-bidi
           #:quic-connection-peer-max-streams-uni
           ;; RESET_STREAM / STOP_SENDING / path / connection ID
           #:quic-send-reset-stream #:quic-send-path-response
           #:quic-process-reset-stream #:quic-process-stop-sending
           #:quic-send-stop-sending #:quic-stream-reset-p
           #:quic-process-path-challenge #:quic-process-path-response
           #:quic-initiate-migration
           #:quic-process-new-connection-id #:quic-process-retire-connection-id
           ;; Version negotiation
           #:quic-build-version-negotiation-packet #:quic-is-version-negotiation-p
           #:quic-parse-version-negotiation #:quic-server-send-version-negotiation
           ;; Maintenance
           #:quic-connection-maintenance #:quic-flush-send-queue #:quic-take-send-queue
           #:quic-queue-frame
           ;; Retry
           #:quic-build-retry-packet #:quic-is-retry-packet-p
           #:quic-make-retry-token #:quic-validate-retry-token
           ;; Key update
           #:quic-send-key-update
           #:quic-send-new-token #:quic-process-new-token
           ;; PMTUD / ECN
           #:quic-maybe-send-pmtud-probe #:quic-pmtud-probe-acked #:quic-pmtud-probe-lost
           #:quic-validate-ecn
           ;; Logging
           #:quic-log #:*quic-log-level*
           ;; Callbacks
           #:quic-connection-stream-complete-callback #:quic-connection-udp-socket
           #:quic-connection-blocked-send-resume-hook
           #:quic-connection-blocked-sends
           #:quic-stream-output-pending-p
           ;; Stream/protocol support used by application protocols
           #:quic-cat #:quic-close-connection #:quic-connection-peer-addr
           #:quic-connection-role #:quic-connection-streams
           #:quic-frame-error #:quic-get-stream #:quic-send-blocked-data
           #:quic-set-stream-priority #:quic-stream-complete-p
           #:quic-stream-contiguous #:quic-stream-fin-offset
           #:quic-stream-id #:quic-stream-recv-buffer #:quic-stream-state
           ;; GOAWAY / shutdown
           #:quic-server-shutdown
           ;; Cert config
           #:*quic-server-cert-path* #:*quic-server-key-path*))
(defpackage #:cl-pnet-quic.crypto
  (:use #:cl)
  (:export #:derive-initial-keys #:quic-hkdf-extract #:quic-aead-encrypt #:quic-aead-decrypt))
