# cl-puma

puma is **Performant Unified Multiplexing Architecture**.

`cl-puma` is the pure Common Lisp multiplexing layer intended to become the
third `cl-pnet` backend. It talks to each operating system’s native kernel
multiplexer directly, without a userspace event wheel:

- Linux: `epoll` + `eventfd`
- BSD/macOS: `kqueue` + pipe
- Windows: IOCP + `PostQueuedCompletionStatus`

The API above those kernel objects is shared: one `puma` owns one multiplexer,
one wake channel, one reusable native event array, and event tokens/revent
mapping.

Design goals:

- fully implemented in Common Lisp
- no userspace event wheel between the loop and the kernel
- no hidden cross-thread wakeups
- reusable buffers and fixed-size event arrays
- predictable, low-overhead kernel handoff
- implementation that is friendly to disassembly review and benchmarking

## Platform status

- Linux: implemented and load-tested here.
- BSD/macOS: kqueue backend is included; needs native validation on
  FreeBSD/OpenBSD/NetBSD/macOS.
- Windows: `select()`-based readiness backend, validated under Wine (UDP
  sockets, timers, `call-on-loop`).  There is no IOCP backend.

Windows is intentionally not modeled as epoll.  A future IOCP backend would be
a completion model, so Unicode APIs, `OVERLAPPED` buffers, and `AcceptEx` need
their own backend work.

## License

GNU General Public License 3.0, see `LICENSE`.
