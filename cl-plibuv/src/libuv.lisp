(in-package #:cl-plibuv)

#+(or win32 windows) (cffi:defctype size-t :unsigned-long-long)
#-(or win32 windows) (cffi:defctype size-t :unsigned-long)

(define-foreign-library libuv
  (:unix "libuv.so.1")
  (:unix "libuv.so")
  ;; See cl-plibev: macOS SIP removes DYLD_FALLBACK_LIBRARY_PATH before the
  ;; shell starts, so name the Homebrew directories in the loader itself.
  (:darwin "libuv.dylib"
           :search-path ("/opt/homebrew/lib/" "/usr/local/lib/"
                         "/opt/homebrew/opt/libuv/lib/"
                         "/usr/local/opt/libuv/lib/"))
  (:windows (:or "libuv-1.dll" "libuv.dll"))
  (t (:default "libuv")))

(use-foreign-library libuv)

;;; libuv structs (opaque - we only pass pointers around)
(cffi:defcstruct uv-loop)
(cffi:defcstruct uv-handle)
(cffi:defcstruct uv-tcp)
(cffi:defcstruct uv-udp)
(cffi:defcstruct uv-timer)
(cffi:defcstruct uv-signal)
(cffi:defcstruct uv-poll)

;;; Size functions (no wrapper needed - these are libuv native)
(defcfun ("uv_handle_size" uv-handle-size) :size
  (type :int))

(defcfun ("uv_req_size" uv-req-size) :size
  (type :int))

;;; Enum values for handle/req types (from uv.h)
(defparameter +uv-tcp+ 12)
(defparameter +uv-udp+ 15)
(defparameter +uv-timer+ 13)
(defparameter +uv-signal+ 16)
(defparameter +uv-poll+ 8)
(defparameter +uv-async+ 1)
(defparameter +uv-write+ 3)
(defparameter +uv-udp-send+ 5)
(defparameter +uv-connect+ 3)
(defparameter +uv-named-pipe+ 7)

;;; Size helpers
(defun pnet-uv-tcp-size () (uv-handle-size +uv-tcp+))
(defun pnet-uv-pipe-size () (uv-handle-size +uv-named-pipe+))
(defun pnet-uv-udp-size () (uv-handle-size +uv-udp+))
(defun pnet-uv-async-size () (uv-handle-size +uv-async+))
(defun pnet-uv-timer-size () (uv-handle-size +uv-timer+))
(defun pnet-uv-signal-size () (uv-handle-size +uv-signal+))
(defun pnet-uv-poll-size () (uv-handle-size +uv-poll+))
(defun pnet-uv-write-size () (uv-req-size +uv-write+))
(defun pnet-uv-udp-send-size () (uv-req-size +uv-udp-send+))
(defun pnet-uv-connect-size () (uv-req-size +uv-connect+))

;;; uv_buf_t layout: { char* base (offset 0); size_t len (offset of size_t) }
;;; This is the same on Linux and macOS.
(defun pnet-uv-buf-init (buf base len)
  #+(or win32 windows) (progn
            (setf (cffi:mem-ref buf :unsigned-int 0) len)
            (setf (cffi:mem-ref buf :pointer 8) base))
  #-(or win32 windows) (progn
            (setf (cffi:mem-ref buf :pointer 0) base)
            (let ((size-t-offset (cffi:foreign-type-size 'size-t)))
              (setf (cffi:mem-ref buf 'size-t size-t-offset) len))))

(defun pnet-uv-buf-base (buf)
  (cffi:mem-ref buf :pointer 0))

;;; Loop functions
(defcfun ("uv_loop_init" uv-loop-init) :int
  (loop :pointer))

(defcfun ("uv_loop_new" uv-loop-new) :pointer)

(defcfun ("uv_loop_delete" uv-loop-delete) :void
  (loop :pointer))

(defcfun ("uv_loop_close" uv-loop-close) :int
  (loop :pointer))

(defcfun ("uv_default_loop" uv-loop-default) :pointer)

(defcfun ("uv_run" uv-run) :int
  (loop :pointer)
  (mode :unsigned-int))

(defcfun ("uv_stop" uv-stop) :void
  (loop :pointer))

;;; TCP functions
(defcfun ("uv_tcp_init" uv-tcp-init) :int
  (loop :pointer)
  (handle :pointer))

(defcfun ("uv_pipe_init" uv-pipe-init) :int
  (loop :pointer)
  (handle :pointer)
  (ipc :int))

(defcfun ("uv_pipe_connect" uv-pipe-connect) :void
  (req :pointer)
  (handle :pointer)
  (name :string)
  (callback :pointer))

(defcfun ("uv_tcp_bind" uv-tcp-bind) :int
  (handle :pointer)
  (addr :pointer)
  (flags :unsigned-int))

(defcfun ("uv_tcp_open" uv-tcp-open) :int
  (handle :pointer)
  (sock :size))

(defcfun ("uv_accept" uv-accept) :int
  (server :pointer)
  (client :pointer))

(defcfun ("uv_tcp_getsockname" uv-tcp-getsockname) :int
  (handle :pointer)
  (name :pointer)
  (namelen :pointer))

(defcfun ("uv_tcp_getpeername" uv-tcp-getpeername) :int
  (handle :pointer)
  (name :pointer)
  (namelen :pointer))

(defcfun ("uv_tcp_connect" uv-tcp-connect) :int
  (req :pointer)
  (handle :pointer)
  (addr :pointer)
  (cb :pointer))

;;; UDP functions
(defcfun ("uv_udp_init" uv-udp-init) :int
  (loop :pointer)
  (handle :pointer))

(defcfun ("uv_udp_bind" uv-udp-bind) :int
  (handle :pointer)
  (addr :pointer)
  (flags :unsigned-int))

(defcfun ("uv_udp_open" uv-udp-open) :int
  (handle :pointer)
  (sock :size))

(defcfun ("uv_udp_recv_start" uv-udp-recv-start) :int
  (handle :pointer)
  (alloc-cb :pointer)
  (recv-cb :pointer))

(defcfun ("uv_udp_recv_stop" uv-udp-recv-stop) :int
  (handle :pointer))

(defcfun ("uv_udp_send" uv-udp-send) :int
  (req :pointer)
  (handle :pointer)
  (bufs :pointer)
  (nbufs :unsigned-int)
  (addr :pointer)
  (cb :pointer))

(defcfun ("uv_udp_getsockname" uv-udp-getsockname) :int
  (handle :pointer)
  (name :pointer)
  (namelen :pointer))

;;; Timer functions
;; uv_timer_start counts TIMEOUT from the loop's cached time (loop->time),
;; which uv_run only refreshes on entry and each turn. Refresh it after a long
;; off-loop pause so a fresh timer is not born already expired.
(defcfun ("uv_update_time" uv-update-time) :void
  (loop :pointer))

(defcfun ("uv_timer_init" uv-timer-init) :int
  (loop :pointer)
  (handle :pointer))

(defcfun ("uv_timer_start" uv-timer-start) :int
  (handle :pointer)
  (cb :pointer)
  (timeout :uint64)
  (repeat :uint64))

(defcfun ("uv_timer_stop" uv-timer-stop) :int
  (handle :pointer))

;;; Signal functions
(defcfun ("uv_signal_init" uv-signal-init) :int
  (loop :pointer)
  (handle :pointer))

(defcfun ("uv_signal_start" uv-signal-start) :int
  (handle :pointer)
  (cb :pointer)
  (signum :int))

(defcfun ("uv_signal_stop" uv-signal-stop) :int
  (handle :pointer))

;;; Poll functions: readiness of an arbitrary fd (pipes, pidfds, ttys)
(defconstant +uv-readable+ 1)
(defconstant +uv-writable+ 2)
(defconstant +uv-disconnect+ 4)

(defcfun ("uv_poll_init" uv-poll-init) :int
  (loop :pointer)
  (handle :pointer)
  (fd :int))

;; uv_os_sock_t is an int fd on Unix and a SOCKET handle on Windows, where
;; uv_poll_init would take a C-runtime fd and reject it.
#+(or win32 windows) (cffi:defctype uv-os-sock-t :unsigned-long-long)
#-(or win32 windows) (cffi:defctype uv-os-sock-t :int)

(defcfun ("uv_poll_init_socket" uv-poll-init-socket) :int
  (loop :pointer)
  (handle :pointer)
  (socket uv-os-sock-t))

(defcfun ("uv_poll_start" uv-poll-start) :int
  (handle :pointer)
  (events :int)
  (cb :pointer))

(defcfun ("uv_poll_stop" uv-poll-stop) :int
  (handle :pointer))

;;; Generic stream functions
(defcfun ("uv_listen" uv-listen) :int
  (stream :pointer)
  (backlog :int)
  (cb :pointer))

(defcfun ("uv_read_start" uv-read-start) :int
  (stream :pointer)
  (alloc-cb :pointer)
  (read-cb :pointer))

(defcfun ("uv_read_stop" uv-read-stop) :int
  (stream :pointer))

(defcfun ("uv_write" uv-write) :int
  (req :pointer)
  (handle :pointer)
  (bufs :pointer)
  (nbufs :unsigned-int)
  (cb :pointer))

(defcfun ("uv_try_write" uv-try-write) :int
  (handle :pointer)
  (bufs :pointer)
  (nbufs :unsigned-int))

(defcfun ("uv_close" uv-close) :void
  (handle :pointer)
  (cb :pointer))

(defcfun ("uv_is_closing" uv-is-closing) :int
  (handle :pointer))

(defcfun ("uv_async_init" uv-async-init) :int
  (loop :pointer)
  (handle :pointer)
  (cb :pointer))

(defcfun ("uv_async_send" uv-async-send) :void
  (handle :pointer))

(defcfun ("uv_unref" uv-unref) :void
  (handle :pointer))

(defcfun ("uv_ref" uv-ref) :void
  (handle :pointer))
