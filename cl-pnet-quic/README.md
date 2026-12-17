# cl-pnet-quic

Pure Common Lisp QUIC and HTTP/3 over `cl-pnet`.

Implements RFC 9000 QUIC v1, RFC 9001 TLS 1.3 integration, RFC 9002 loss
recovery, RFC 9114 HTTP/3, and QPACK over `cl-pnet` UDP and `cl-ssl` TLS 1.3
crypto primitives.

Source layout:

- `src/varint.lisp` — RFC 9000 variable-length integers
- `src/packet.lisp` — long/short packet headers and packet types
- `src/crypto.lisp` — initial key derivation and packet protection
- `src/transport.lisp` — connection, stream, flow control and loss recovery
- `src/qpack.lisp` — QPACK header compression
- `src/h3.lisp` — HTTP/3 framing
- `src/handshake.lisp`, `src/server.lisp`, `src/client.lisp` — handshake and endpoints
- `src/verify.lisp`, `src/capsule.lisp`, `src/h3-datagram.lisp` — certificate
  verification, RFC 9297 capsules, and RFC 9221 HTTP datagrams

Test certificates are generated on demand by `../tests/make-test-certs.sh`
into `../build/test-certs/`; no certificate or private key is committed.

## License

GPL-3.0-or-later
