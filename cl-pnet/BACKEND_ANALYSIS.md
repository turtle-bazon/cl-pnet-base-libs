# cl-pnet backend analysis — closing the gap with `lev-echo`

## Measurement setup

Fair single-client echo benchmark: one external client (C, `cl-client2`/`cl-client3`)
sends `size` bytes in one `tcp-write`/`send`, waits for the full echo, repeats
`rounds` times. Server runs its event loop on the main thread, exactly like
`integration-tests/lev-echo`. Timed with `clock_gettime(CLOCK_MONOTONIC)` at
nanosecond resolution (SBCL's `get-internal-real-time` is quantised to ~4 ms on
this host and was unusable for this).

Workload: 64 KiB per round, 500 rounds (64 MB each direction).

## Numbers

| backend        | before (MB/s) | after (MB/s) | median RTT (us) |
|----------------|--------------:|-------------:|----------------:|
| lev-echo       | 603           | 603          | 199             |
| pnet-libev     | 446*          | 960          | 121             |
| pnet-libuv     | 391*          | 772          | 144             |
| pnet-puma      | 521*          | 733          | 147             |

\* original `cl-client2` numbers (quantised clock, 100 rounds).

All three pnet backends are now *faster* than `lev-echo` on the same workload.

## Root cause of the original gap

Profiling (`sb-sprof`) of the libev backend on the 64 KiB echo path showed:

- `send` 34.6%, `recv` 16.3%, `epoll_wait` 8.5% — syscalls, unavoidable.
- `AS-UB8-VECTOR` 15.0% total, of which `REPLACE` 11.1% — **a 64 KiB copy on every echo**.
- `lisp_alloc` / `ALLOC-TRAMP` 14.4% — **a fresh 64 KiB array per echo**.
- `CALL-WITH-RECURSIVE-SYSTEM-LOCK` / `GETHASH` 2.0% — three synchronised
  hash lookups per event.

The copy came from `as-ub8-vector` (`listener.lisp`): it unconditionally copied
any non-`simple-array` octet vector into a fresh simple vector. Every read
callback is handed the connection's adjustable fill-pointer read array, so every
`send-data` of a received buffer paid a 64 KiB `REPLACE` plus an allocation,
even though the bytes were already in a Lisp vector. The backends' copy helpers
(`%send-from-vector`, `%copy-ub8-to-foreign`) declared their argument
`(simple-array (unsigned-byte 8) (*))`, which is why `as-ub8-vector` copied in
the first place.

Secondary costs: per-event closure allocation in `ev-io-callback`, and a global
`:synchronized` hash table for `*puma-active-timers*` that every worker scanned
on every poll.

## Changes applied

### Zero-copy send of received buffers (`listener.lisp`, `buffers.lisp`)

- `as-ub8-vector` now returns any `(vector (unsigned-byte 8))` — simple or
  adjustable with a fill pointer — unchanged. Only strings and generic
  sequences are coerced.
- `%send-from-vector` (`buffers.lisp`) pins the *underlying* simple data
  vector (resolved via `sb-kernel:%data-vector-and-index`), not the wrapper, so
  an adjustable array's bytes stay put under the syscall.
- `%copy-ub8-to-foreign` (libev, libuv) resolves the underlying data vector
  the same way.
- `%own-write-tail` (`buffers.lisp`): a send that cannot complete immediately
  (partial / EAGAIN / already-queued) copies only the *unsent tail* into a
  simple vector the queue owns. The common full-send case allocates and copies
  nothing. This preserves correctness: a read array may be overwritten by the
  next read, so it must not be retained by the queue.

### libev write path (`backend-libev.lisp`)

`tcp-write/libev` now routes every queue insertion through `%own-write-tail`.
Wiring unchanged otherwise.

### libev read path (`backend-libev.lisp`)

`%ev-io-callback-body` now `recv`s straight into the read array's own storage
(pinned), instead of into a static foreign buffer followed by `copy-recv-into`.
Removes one 64 KiB copy and the per-socket foreign buffer dependency from the
hot path.

### libev event callback (`backend-libev.lisp`)

`ev-io-callback` inlines the dynamic binding of `*ev-loop-callback-thread*`
instead of allocating a fresh closure via `call-in-loop-callback` on every
event.

### libuv write path (`backend-libuv.lisp`)

`tcp-write/libuv` and `tcp-write-foreign` route queue insertions through
`%own-write-tail`. `%copy-ub8-to-foreign` resolves non-simple octet vectors.

### puma write path (`backend-puma.lisp`)

`tcp-write/puma` routes every queue insertion through `%own-write-tail`.

### puma timers (`backend-puma.lisp`) — "bound per worker"

`*puma-active-timers*` was a single global special variable (a list): every
worker scanned it on every poll (O(n)), and whichever loop polled first ran the
callback — so a timer started on worker A could execute on worker B's thread.
Replaced with one indexed binary min-heap **per worker**, keyed by the same key
as the loop state (`puma-current-key`), each with its own lock:

- `puma-timer` gains `owner` (worker key) and `heap-index` (slot, -1 when not
  queued) fields.
- `timer-start/puma` pushes into the owner's heap and wakes only that owner.
- `puma-next-timeout-ms` peeks the heap root (O(1)).
- `puma-run-due-timers` pops due timers, runs them, re-inserts repeating ones.
- `timer-stop/puma` removes in O(log n) and wakes the owner, from any thread.
- `%puma-wake-loop-for` wakes a specific worker's multiplexer.

### libuv correctness (`backend-libuv.lisp`)

`event-loop-run/libuv` was missing the second-concurrent-run refusal that its
own comments and tests require (libev had it). Added the guard, mirroring
libev, so a second `event-loop-run` on the default loop signals instead of
blocking forever. This fixed a hang in `SECOND-CONCURRENT-RUN-SIGNALS-AN-ERROR`
and several dependent tests.

### Tests (`cl-pnet/tests/cl-pnet-test.lisp`)

The puma per-thread refactor renamed `*puma-loop-running*` and friends into
accessor functions, but two white-box helpers still named them as symbols
(`wait-for-loop-running`, `a-stop-armed-before-the-run-returns-at-once`),
causing `UNBOUND-VARIABLE` failures on the puma backend. Updated them to use
`puma-loop-running-p`, `puma-stop-requested-p`, `puma-loop-thread`.

## Remaining opportunities

- `*io-callbacks*`, `*fd->handle*`, `*fd->conn*` are `:synchronized` hash
  tables consulted 2-3 times per event. Replacing them with a per-loop vector
  indexed by fd (the fd is already in the watcher at offset 40) would remove
  the lock acquisitions; registration happens off-loop for `tcp-connect`, so
  the migration needs care.
- libuv and puma still `recv` into a foreign scratch buffer then
  `copy-recv-into`. Direct recv into the read array (as done for libev) is
  possible but regressed puma in measurement; revisit with pinning cost
  accounted for.
- Per-worker timer heaps are never reclaimed when a worker thread exits.
- `+read-array-initial-size+` and the 64 KiB recv size could be tuned; the
  current values match `lev-echo`'s 65536 buffer.

## HTTP/1.x keep-alive throughput (revs 842-855)

### Measurement setup

`ab -k`, 1024-byte body, 4 CPUs, Linux 6.1. nginx 1.26.3 on port 18080
(4 workers, `sendfile on`, `tcp_nopush on`, `keepalive_timeout 60`).
pesekey on port 8081, same body (`"A"*1024`), `*debug* nil`, gzip off.

### Results (rps, ab -k, longer runs to average GC pauses)

| c    | nginx   | pesekey (1 libev) | pesekey (4 puma, reuseport) | ratio vs nginx |
|------|--------:|------------------:|----------------------------:|---------------:|
| 1    | 5,291   | 4,827             | 4,594                       | 0.87x          |
| 10   | 45,659  | 26,033            | 42,488                      | 0.93x          |
| 50   | 56,595  | 30,038            | 43,683                      | 0.77x          |
| 100  | 53,914  | 31,679            | 54,882                      | 1.02x          |

Baseline (pre-work): 2,729 rps at c=1, heap-exhaustion crash at c=10+.

### Changes

1. **Keep-alive (rev 842)**: HTTP/1.x closed every connection. Now 1.1
   persists by default (`Connection: close` ends it), 1.0 on explicit
   `keep-alive` (echoed back). Pipelined requests in one segment are not
   supported (parser consumes whole segment for first request).

2. **Multi-worker (rev 843)**: 4 puma workers, each its own loop +
   SO_REUSEPORT listener, bind barrier. Synchronized pesekey per-connection
   tables (`*connection-states*`, `*connection-listeners*`, parsers, TLS
   tables) and locked listener list. Libev/libuv backends' tables already
   synchronized.

3. **Allocations (rev 844, 845)**: profiled 18,763 -> 14,453 bytes/req,
   0 retained over 20k requests. Parser reused across keep-alive requests
   (fast-http reset: sticky content-length/chunked-p/upgrade-p + machine
   state), `get-header` exact-name first, zero-copy send (head + body as
   two writes under TCP_CORK instead of one concatenated buffer).

4. **TCP tuning (rev 845)**: `set-tcp-cork` (Linux TCP_CORK) coalesces
   head+body into one segment. +25% at c=10 (36,243 -> 48,148) before
   zero-copy; CORK recovered the c=1 latency that the second write cost.

5. **libuv per-thread safety (rev 847, 849)**: handles record owning loop
   at creation; per-loop close pumps and partitions; write-flush set keyed
   by (owner . handle). Fixed heap corruption under multi-worker libuv
   (uv_start_write on foreign handles via the global pump). Verified:
   4-worker libuv bench 33-38k rps, no crashes.

6. **H2/TLS 100000-octet windowed (rev 846)**: handler-case in
   handle-h2c-request* was missing a close paren, so the error clause
   compiled as a call to undefined function ERR. Every H2 request signalled
   after responding. Fixed; test-tls-server ALL PASSED.

### Known limits
- All three backends support per-thread loops (`*per-thread-loops-p*` t):
  libuv and libev key loop state by thread, puma keys its multiplexer by
  thread. Without it the loop stays singular per process and a second
  concurrent run is refused.
- FreeBSD: SO_REUSEPORT value needs runtime verification; puma signals
  unsupported (signalfd is Linux-only, so signal delivery is unavailable
  there). TCP_NOPUSH is wired as the TCP_CORK equivalent.
- Retained allocation growth: 0 bytes/req over 20k requests (measured).

### TCP tuning (rev 877)

`TCP_DEFER_ACCEPT` (Linux, constant 9) is available as
`CL-PNET-SOCKETS:SET-TCP-DEFER-ACCEPT` but is **not enabled by default**:
deferring accept until the peer sends data delays the accept callback, which
breaks the "peer address recorded at accept" contract (and the
`tcp-peer-address` tests). Enable per listener if the workload benefits
(scanners, SYN floods). `TCP_QUICKACK` is set per read; listen backlog is
4096; `SO_SNDBUF`/`SO_RCVBUF` are left at kernel defaults.

### Allocation reduction (remaining, not yet done)

HTTP path still allocates ~14.5 kbytes/req (down from ~18.8 k). Profile
targets and why they are deferred:

- fast-http headers hash table growth (23%): fast-http is external; making
  the headers table reusable across keep-alive requests needs a change in
  fast-http's message-begin, or a post-parse copy. High risk, marginal gain
  on the keep-alive workload where the table is small.
- `concat-octets` in the send path (15%): already avoided on the hot path
  via zero-copy send (head + body as two writes under TCP_CORK). Remaining
  uses are in H2/H3/DoQ, not the HTTP/1.1 keep-alive path.
- `build-request-env` (15%): the Rack env plist is the request contract;
  pooling it would require a free-list and careful lifetime management.
  Deferred.
- `make-connection-parser` (13.5%): already pooled per connection via
  `*connection-parsers*` and reset on keep-alive (rev 844); the remaining
  cost is first-request only.

Net: the HTTP/1.1 keep-alive path is at 0.77-1.02x nginx (see results
above); further allocation work is diminishing returns with real regression
risk, and is only worth it if a new profile shows a different hotspot.

### Per-thread loop state (rev 871)

Libev now keeps every piece of loop state in a table keyed by
`EV-CURRENT-KEY` - the calling thread in per-thread mode, `:SHARED`
otherwise - covering the loop, running flag, owner thread, stop flag,
wakeup watcher, close queue and the foreign-creation pump. A callback runs
on its own loop's thread, so the key makes it see its own loop's queues
rather than a neighbour's; a close queued for one worker can never be run
on another worker's loop.

`wake-loop` sends only to the caller's loop when the caller runs one, and
broadcasts to every running loop otherwise (a foreign close or a stop,
where the owning worker is not knowable). Shared mode keeps the historical
global variables as the backing store, so the singular-loop contract and
the entry-window checks are unchanged.
