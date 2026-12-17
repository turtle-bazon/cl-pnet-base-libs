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
            #:quic-connection-allow-untrusted #:quic-connection-trust-store
           #:quic-connection-id #:make-quic-connection-id
           #:quic-packet #:encode-long-header #:decode-long-header #:encode-short-header
           #:quic-varint #:encode-varint #:decode-varint
           #:quic-crypto #:derive-initial-keys #:derive-initial-secret
           #:quic-aead-encrypt #:quic-aead-decrypt #:quic-hp-mask #:quic-build-nonce #:quic-unmask-header
           #:qpack-encode #:qpack-decode #:make-qpack-encoder #:make-qpack-decoder
            #:h3-connection #:make-h3-connection #:h3-encode-frame #:h3-decode-frame
            #:h3-client-request #:h3-send-request #:h3-send-response #:h3-recv-response
            ;; Application dispatch: when bound, the server engine routes every
            ;; request through it instead of its built-in route table.
            #:*h3-server-handler*
            ;; Client certificate policy: a trust store to verify against,
            ;; and the switch that turns verification off for a test harness.
            #:*quic-client-trust-store*
            #:*quic-client-allow-untrusted*
            ;; mutual TLS: the CAs whose certificates may sign a client
            ;; certificate, and the certificate we offer when asked
            #:*quic-server-client-trust-store*
            #:*quic-client-cert-path*
            #:*quic-client-key-path*
            #:h3-send-headers #:h3-send-body-chunk #:h3-send-body-final
            #:h3-connection-body-streams #:h3-connection-quic-conn
           ;; Server push and priorities (RFC 9114 section 8.2, RFC 9214)
           #:h3-client-allow-pushes #:h3-client-set-priority #:h3-server-push
           #:h3-cancel-request #:h3-stream-cancelled-p
           #:h3-send-max-push-id #:h3-send-push-promise #:h3-send-cancel-push
           #:h3-priority-of #:h3-push-allowed-p
           #:quic-send-stream-data #:quic-recv-stream-data #:quic-connection #:quic-stream
           #:quic-send-ping #:quic-send-connection-close
           ;; RFC 9220 QUIC DATAGRAM frames
           #:quic-send-datagram #:quic-datagram-max-payload
           ;; RFC 9221 HTTP Datagrams
           #:h3-send-datagram #:h3-datagram-max-payload #:h3-enable-datagrams
           #:h3-quarter-stream-id #:h3-connection-datagram-callback
           #:*h3-send-datagram-settings*
           ;; RFC 9297 capsule protocol
           #:make-capsule-parser #:capsule-encode #:capsule-datagram
           #:capsule-parser-push #:capsule-parser-finish #:capsule-dispatch
           #:capsule-known-p #:capsule-error #:capsule-length-error
           #:h3-capsule-protocol-p #:h3-capsule-protocol-header
           #:h3-structured-boolean #:capsule-datagram-payload #:h3-end-body
           #:h3-send-datagram-capsule #:h3-datagram-capsule-handler
           #:h3-unknown-capsule-handler #:capsule-datagram-value
           #:h3-connection-datagram-callback
           #:quic-connection-datagram-callback #:quic-connection-datagram-callback #:quic-send-connection-close-app
           #:quic-send-crypto-data #:quic-send-1rtt #:quic-send-1rtt-packet
           #:quic-process-frames #:quic-build-ack-frame #:quic-maybe-send-ack
            #:quic-server-start #:quic-server-stop #:quic-server-send-data
            #:quic-server-bound-port #:*quic-server-protocols* #:*quic-server-sockets*
            #:*quic-socket-cert-providers*
            #:quic-register-stream-protocol #:quic-stream-protocol-engine
            #:quic-stream-protocol-stop #:*quic-stream-protocols*
            #:quic-server-sweep-completed-streams
            #:*quic-server-connection-open-callback*
            #:h3-register-server-handler #:h3-server-handler-for-socket
            #:h3-current-connection #:h3-current-stream-id
            #:h3-current-peer-address
            ;; RFC 9220 Extended CONNECT tunnel (WebSocket among others)
            #:h3-extended-connect-p #:h3-set-stream-ws-callbacks
            #:h3-remove-stream-ws-callbacks #:h3-ws-send-data #:h3-ws-close-stream
            #:h3-client-ws-request #:h3-client-clear-tunnel-handoff
            #:h3-client-install-deferred-upgrades
           #:quic-client-connect #:quic-client-send-data #:quic-client-close
           #:quic-handshake-do #:quic-handshake-complete-p
           ;; Loss detection / congestion control
           #:quic-record-sent-packet #:quic-detect-lost-packets
           #:quic-on-packet-acked #:quic-on-loss-detection-timeout
           #:quic-may-send-packet #:quic-on-congestion-event
           ;; Flow control
           #:quic-can-send-data #:quic-check-flow-control
            #:quic-send-max-data #:quic-send-max-stream-data #:quic-send-max-streams
           ;; RESET_STREAM / STOP_SENDING / path / connection ID
           #:quic-send-reset-stream #:quic-send-path-response
           #:quic-process-reset-stream #:quic-process-stop-sending
           #:quic-send-reset-stream #:quic-send-stop-sending #:quic-stream-reset-p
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
             ;; GOAWAY / shutdown
             #:quic-server-shutdown
             #:h3-send-goaway #:h3-process-goaway #:h3-draining-p
             ;; Cert config
             #:*quic-server-cert-path* #:*quic-server-key-path*))
(defpackage #:cl-pnet-quic.crypto
  (:use #:cl)
  (:export #:derive-initial-keys #:quic-hkdf-extract #:quic-aead-encrypt #:quic-aead-decrypt))
