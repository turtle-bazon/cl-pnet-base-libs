# cl-pnet-base-libs

`cl-pnet-base-libs` is a general-purpose library for non-blocking, event-driven
programming in Common Lisp. Its goal is to make asynchronous I/O and networking
feel natural in Lisp: callbacks drive TCP and UDP sockets, files, timers,
signals, and descriptor watches, with TLS and QUIC built on the same event loop.
The underlying loop can be libev, libuv, or puma without changing how user code
is written.

## Systems

### Backends

| System | Description |
|---|---|
| `cl-plibev` | CFFI wrapper for libev |
| `cl-plibuv` | CFFI wrapper for libuv |
| `cl-puma` | Pure Lisp epoll/kqueue/IOCP multiplexing |

### Other systems

| System | Description |
|---|---|
| `cl-pnet-sockets` | POSIX socket FFI bindings |
| `cl-pnet` | Event-driven TCP and UDP network abstraction layer |
| `cl-pnet-tls` | Event-driven TLS client and server |
| `cl-pnet-quic` | Pure Lisp QUIC |

Native requirements: `libev` and `libuv` shared libraries for the FFI
backends.

## Transports

`cl-pnet` supports both TCP and UDP:

- TCP listeners (`make-tcp-listener`) and client connections
  (`make-tcp-connection`)
- UDP bound sockets (`make-udp-socket`) and clients (`make-udp-client`),
  with `recv-data` and `send-to` for datagrams
- Unix-domain connects, timers, signals, async file I/O, and file-descriptor
  watches

All transports run on the same event loop across the libev, libuv, and puma
backends. The `pnet-examples` system includes TCP and UDP echo-server examples.

## Backend selection

`cl-pnet` uses **puma by default on all systems** (`:pnet-backend-puma`).
The other backends are available with an explicit compile-time feature:

- `:pnet-backend-puma` — default on all systems
- `:pnet-backend-libev`
- `:pnet-backend-libuv`

Push the feature before loading or compiling `cl-pnet`. The default puma
backend needs no extra step:

```sh
sbcl --load ~/quicklisp/setup.lisp \
     --eval '(ql:quickload "cl-pnet")'
```

To select another backend, push its feature before `cl-pnet` is loaded or
compiled:

```sh
sbcl --eval '(pushnew :pnet-backend-libev *features*)' \
     --load ~/quicklisp/setup.lisp \
     --eval '(ql:quickload "cl-pnet")'
```

The same `pushnew` works before a standalone ASDF load:

```lisp
(pushnew :pnet-backend-libev *features*)
(asdf:load-system "cl-pnet")
```

Each backend must use a separate Lisp process because the backend feature is
read at compile time. The Makefile keys the ASDF fasl cache by backend and SSL
backend (`build/fasl/<pnet-backend>-<ssl-backend>`), so switching `PNET_BACKEND`
does not reuse another backend's fasls. Tests print a
`[pnet-backend] backend=... ssl=...` line when they start.

The `test-pnet-libev`, `test-pnet-puma`, and `test-pnet-libuv` targets select
their backend directly. The libev target runs the facade suite plus the libev
backend-internal suite (`cl-pnet-backend-libev`), the puma target runs the
facade suite plus `cl-puma`, and the libuv target runs the facade suite only
because there is no libuv-specific suite. Other protocol tests read
`PNET_BACKEND=puma|libev|libuv` (default `puma`) and the TLS backend from
`SSL_BACKEND=lisp|ffi`, for example:

```sh
PNET_BACKEND=libev make test-quic-core
```

## Example

A minimal TCP echo server:

```lisp
(defun echo-server (&key (port 7000))
  (let ((listener
          (cl-pnet:make-tcp-listener
           "127.0.0.1" port
           :on-accept
           (lambda (conn)
             (cl-pnet:on-data conn
                              (lambda (data)
                                (cl-pnet:send-data conn data))))
           :on-error
           (lambda (err)
             (format *error-output* "listen error: ~A~%" err)))))
    (when listener
      (format t "listening on port ~D~%"
              (cl-pnet:listener-bound-port listener))
      (cl-pnet:event-loop-run))))
```

A client that connects, sends a message, and returns the echo:

```lisp
(defun echo-client (message &key (host "127.0.0.1") (port 7000))
  (let ((conn nil)
        (reply nil))
    (setf conn
          (cl-pnet:make-tcp-connection
           host port
           :on-connect
           (lambda (c)
             (cl-pnet:send-data c message))
           :read-cb
           (lambda (data)
             (when data
               (setf reply (copy-seq data))
               (cl-pnet:close-connection conn)
               (cl-pnet:event-loop-stop)))
           :on-error
           (lambda (err)
             (format *error-output* "connect error: ~A~%" err)
             (cl-pnet:event-loop-stop))))
    (when conn
      (cl-pnet:event-loop-run)
      (cl-pnet:drain-close-callbacks)
      (when reply
        (map 'string #'code-char reply)))))
```

Start the server in one SBCL process, then run
`(echo-client "hello")` in another. The same examples live in
`cl-pnet/examples/echo-server.lisp` and `cl-pnet/examples/echo-client.lisp`
as `pnet-examples:run-echo-server` and `pnet-examples:run-echo-client`.

## Loading standalone

Point ASDF at this repository tree via its source registry, e.g.
`(asdf:initialize-source-registry (list :source-registry (list :tree "/path/to/cl-pnet-base-libs/") :inherit-configuration))`,
then load systems by name. No Quicklisp local-project setup or
`system-index.txt` is required. The test helper `cl-pnet/tests/pnet-backend.lisp`
does this automatically and selects the backend from `PNET_BACKEND`.

## On Windows

Winsock is started when the first socket is made, not only when this library
is loaded, so a program saved with `save-lisp-and-die` works too. To start it
up front, call `cl-pnet-sockets:ensure-winsock`.

`event-loop-run` blocks, and on Windows `exit` waits for the loop's thread
while it sits in `select()`. A program that wants to end stops the loop first,
from a timer, an exit hook, or with `call-on-loop`:

```lisp
(cl-pnet:call-on-loop (lambda () (cl-pnet:event-loop-stop)))
```

`*per-thread-loops-p*` adds one loop per thread, so stop the loop of the
thread whose run is to end.

## License

GPL-3.0-or-later. Each system directory carries its own `LICENSE`.
