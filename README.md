# cl-pnet-base-libs

Base networking libraries: event-loop backends, socket FFI, core network
abstraction, TLS, and QUIC/HTTP3.

## Systems

| System | Description | Depends on |
|---|---|---|
| `cl-plibev` | CFFI wrapper for libev | `cffi` |
| `cl-plibuv` | CFFI wrapper for libuv | `cffi` |
| `cl-pnet-sockets` | POSIX socket FFI bindings | `cffi` |
| `cl-puma` | Pure Lisp epoll/kqueue/IOCP multiplexing | `cffi`, conditional `cl-pnet-sockets` |
| `cl-pnet` | Network abstraction layer | one of the backends, `cl-pnet-sockets`, `trivial-gray-streams`, `cffi`, `static-vectors`, `bordeaux-threads`, `cl-cht` |
| `cl-pnet-tls` | Event-driven TLS client and server | `cl-pnet`, `cl-ssl` |
| `cl-pnet-quic` | Pure Lisp QUIC and HTTP/3 | `cl-pnet`, `cl-ssl`, `cl-cht`, `ironclad-unsafe`, `bordeaux-threads`, `flexi-streams` |

External dependencies are standard Quicklisp/local-dist systems. Native
requirements: `libev` and `libuv` shared libraries for the FFI backends.

## Backend selection

`cl-pnet` uses **puma by default on all systems** (`:pnet-backend-puma`).
The other backends are available with an explicit compile-time feature:

- `:pnet-backend-puma` — default on all systems
- `:pnet-backend-libev`
- `:pnet-backend-libuv`

Push an alternative feature before loading/compiling `cl-pnet` to select it.
Each backend must use a separate SBCL process and a clean ASDF fasl cache; the
cache path is not keyed by features.

Tests select the backend with `PNET_BACKEND=puma|libev|libuv` (default `puma`)
and the TLS backend with `SSL_BACKEND=lisp|ffi`.

## Loading standalone

Point ASDF at this repository tree via its source registry, e.g.
`(asdf:initialize-source-registry (list :source-registry (list :tree "/path/to/cl-pnet-base-libs/") :inherit-configuration))`,
then load systems by name. No Quicklisp local-project setup or
`system-index.txt` is required. The test helper `cl-pnet/tests/pnet-backend.lisp`
does this automatically and selects the backend from `PNET_BACKEND`.

## Tests

Test certificates are generated on demand by `tests/make-test-certs.sh` using
`openssl`; they are written to `build/test-certs/` (ignored by Mercurial) and
no private keys are committed. Override the location with
`CL_PNET_TEST_CERTS`; override the repo root lookup with `CL_PNET_ROOT`.

```sh
make test-certs
make test-pnet-libev
make test-pnet-puma
make test-pnet-libuv
make test-pnet-tls
make test-quic-core
make test-quic-extra
```

Other targets: `test-datagram`, `test-h3-datagram`, `test-capsule`,
`test-h3-capsule`, `test-h3-integration`, `test-fuzz`, `test-fuzz-parsers`,
and optional peer tests `interop-aioquic`, `interop-chromium`,
`test-external-compliance`.

## License

GPL-3.0-or-later. Each system directory carries its own `LICENSE`.
