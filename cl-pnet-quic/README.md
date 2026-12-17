# cl-pnet-quic

Pure Common Lisp QUIC over `cl-pnet`.

Implements RFC 9000 QUIC v1, RFC 9001 TLS 1.3 integration, RFC 9002 loss
recovery, and RFC 9220 QUIC DATAGRAM frames over `cl-pnet` UDP and `cl-ssl`
TLS 1.3 crypto primitives. Application protocols register themselves by ALPN
with `quic-register-stream-protocol`; HTTP/3 is provided separately by
`cl-pnet-http3`.

Source layout:

- `src/varint.lisp` — RFC 9000 variable-length integers
- `src/packet.lisp` — long/short packet headers and packet types
- `src/crypto.lisp` — initial key derivation and packet protection
- `src/transport.lisp` — connection, stream, flow control and loss recovery
- `src/protocol.lisp` — ALPN application-protocol registration and hooks
- `src/handshake.lisp`, `src/server.lisp`, `src/client.lisp` — handshake and endpoints
- `src/verify.lisp` — certificate verification

Test certificates are generated on demand by `../tests/make-test-certs.sh`
into `../build/test-certs/`; no certificate or private key is committed.

## License

GPL-3.0-or-later
