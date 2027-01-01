(in-package #:cl-pnet-sockets)

;;; libc bindings for POSIX sockets
#+(or win32 windows)
(progn
  ;; ws2_32 SOCKET is UINT_PTR - 64 bits on x64 - not a 32-bit int.  Every
  ;; fd-shaped parameter and result crosses the FFI as PNET-SOCKET: :int on
  ;; Unix (unchanged) and :unsigned-long-long on Windows.  Before this was
  ;; a type, a live socket handle read as :ssize by the libuv layer hit an
  ;; :int parameter and the whole listen died on a type error.
  (cffi:defctype pnet-socket
    #+(or x86-64 x86_64 amd64 64-bit 64-bit-target x64 win64 arm64 aarch64) :unsigned-long-long
    #-(or x86-64 x86_64 amd64 64-bit 64-bit-target x64 win64 arm64 aarch64) :unsigned-int))
#-(or win32 windows)
(progn
  (cffi:defctype pnet-socket :int))

#+(or win32 windows)
(defconstant +invalid-socket+ #xFFFFFFFFFFFFFFFF)
#-(or win32 windows)
(defconstant +invalid-socket+ -1)

(defun socket-valid-p (fd)
  "True when FD is a descriptor the kernel handed out.

Windows reports failure as INVALID_SOCKET, (SOCKET)(~0), which is still a
positive integer; comparing against zero misses it and treats the failure as
a live descriptor, so the next call runs on a handle that never existed.
POSIX reports -1."
  (and (integerp fd)
       (/= fd +invalid-socket+)
       (>= fd 0)))
#-(or win32 windows)
(progn
  (define-foreign-library libc
    (:freebsd "libc.so.7")
    (:unix "libc.so.6")
    (:unix "libc.so")
    (:darwin "libc.dylib")
    (t (:default "libc")))
  (use-foreign-library libc))

#+(or win32 windows)
(progn
  (define-foreign-library ws2-32
    (:windows "ws2_32.dll"))
  (use-foreign-library ws2-32)
  (define-foreign-library pnet-kernel32
    (:windows "kernel32.dll"))
  (use-foreign-library pnet-kernel32)
  ;; WSAStartup before anything else.
  (defcfun ("WSAStartup" c-wsa-startup) :int
    (wVersionRequested :unsigned-short)
    (lpWSAData :pointer))
  (defcfun ("WSACleanup" c-wsa-cleanup) :int)
  (defcfun ("GetCurrentProcessId" c-get-current-process-id) :unsigned-long)
  (cffi:with-foreign-object (data :unsigned-char 512)
    (c-wsa-startup #x0202 data))
  (defvar *winsock-process* nil
    "The process WSAStartup ran in, as GetCurrentProcessId answers it.

A program saved with SAVE-LISP-AND-DIE starts as a new process with this
variable as it was at save time but with no Winsock behind it, so the
process id is what tells a working Winsock from a stale name: every socket
the program opens calls ENSURE-WINSOCK, which starts Winsock again whenever
the id has changed.")
  (defun ensure-winsock ()
    "Make sure Winsock is started in this process.
Call it before anything that opens a socket; a no-op once Winsock runs
here, and it starts it again in a dumped program."
    (let ((pid (c-get-current-process-id)))
      (unless (eql pid *winsock-process*)
        (cffi:with-foreign-object (data :unsigned-char 512)
          (c-wsa-startup #x0202 data))
        (setf *winsock-process* pid)))))

#-(or win32 windows)
(defun ensure-winsock ()
  "Nothing to do off Windows: a POSIX socket needs no process-wide start."
  nil)

;;; Socket constants
(defconstant +af-inet+ 2)
#+(or linux) (defconstant +af-inet6+ 10)
#+(or freebsd netbsd openbsd dragonfly) (defconstant +af-inet6+ 28)
#+darwin (defconstant +af-inet6+ 30)
#+(or win32 windows) (defconstant +af-inet6+ 23)
(defconstant +af-unix+ 1)
(defconstant +sock-stream+ 1)
(defconstant +sock-dgram+ 2)
(defconstant +ipproto-tcp+ 6)
(defconstant +ipproto-udp+ 17)
(defconstant +sockaddr-size+ 16)
(defconstant +sockaddr-in6-size+ 28)

;;; Socket functions
(defcfun ("socket" %c-socket) pnet-socket
  (domain :int)
  (type :int)
  (protocol :int))

(defun c-socket (domain type protocol)
  "Open a socket; on Windows this first makes sure Winsock runs here.

Every socket in this library and in cl-pnet is made through here, so a
program saved with SAVE-LISP-AND-DIE gets Winsock started again on its first
socket instead of failing every call."
  (ensure-winsock)
  (%c-socket domain type protocol))

(defcfun ("bind" c-bind) :int
  (fd pnet-socket)
  (addr :pointer)
  (len :unsigned-int))

(defcfun ("listen" c-listen) :int
  (fd pnet-socket)
  (backlog :int))

(defcfun ("accept" c-accept) pnet-socket
  (fd pnet-socket)
  (addr :pointer)
  (len :pointer))

(defcfun ("connect" c-connect) :int
  (fd pnet-socket)
  (addr :pointer)
  (len :unsigned-int))

#+(or win32 windows) (defcfun ("closesocket" c-close) :int (fd pnet-socket))
#-(or win32 windows) (defcfun ("close" c-close) :int (fd pnet-socket))

;; SHUT-WR is 1 on both POSIX (SHUT_WR) and Winsock (SD_SEND), so a caller
;; can half-close without knowing which platform it is on.
(defcfun ("shutdown" c-shutdown) :int
  (fd pnet-socket)
  (how :int))

(defcfun ("recv" c-recv) :int
  (fd pnet-socket)
  (buf :pointer)
  (len :unsigned-int)
  (flags :int))

;; READ works on pipes, terminals and files, where RECV answers ENOTSOCK.
#-(or win32 windows) (defcfun ("read" c-read) :long
  (fd :int)
  (buf :pointer)
  (len :size))
#+(or win32 windows) (defcfun ("_read" c-read) :int
  (fd :int)
  (buf :pointer)
  (len :unsigned-int))

;; WRITE works on pipes, terminals and files, where SEND answers ENOTSOCK.
#-(or win32 windows) (defcfun ("write" c-write) :long
  (fd :int)
  (buf :pointer)
  (len :size))
#+(or win32 windows) (defcfun ("_write" c-write) :int
  (fd :int)
  (buf :pointer)
  (len :unsigned-int))

(defcfun ("recvfrom" c-recvfrom) :int
  (fd pnet-socket)
  (buf :pointer)
  (len :unsigned-int)
  (flags :int)
  (src-addr :pointer)
  (addrlen :pointer))

(defcfun ("send" c-send) :int
  (fd pnet-socket)
  (buf :pointer)
  (len :unsigned-int)
  (flags :int))

(defcfun ("sendto" c-sendto) :int
  (fd pnet-socket)
  (buf :pointer)
  (len :unsigned-int)
  (flags :int)
  (dest-addr :pointer)
  (addrlen :unsigned-int))

;;; sendfile: zero-copy file-to-socket transfer (Linux)
#+linux
(defcfun ("sendfile" c-sendfile) :long
  (out-fd :int)
  (in-fd :int)
  (offset :pointer)
  (count :unsigned-long))

#-linux
(defun c-sendfile (out-fd in-fd offset count)
  (declare (ignore out-fd in-fd offset count))
  -1)

;;; sendmmsg (Linux) — batched send for multiple datagrams in one syscall.
(cffi:defcstruct iovec
  (iov-base :pointer)
  (iov-len :size))

(cffi:defcstruct msghdr
  (msg-name :pointer)
  (msg-namelen :unsigned-int)
  (msg-iov :pointer)
  (msg-iovlen :size)
  (msg-control :pointer)
  (msg-controllen :size)
  (msg-flags :int))

(cffi:defcstruct mmsghdr
  (msg-hdr (:struct msghdr))
  (msg-len :unsigned-int))

#+linux (defcfun ("sendmmsg" c-sendmmsg) :int
  (fd pnet-socket)
  (msgvec :pointer)
  (vlen :unsigned-int)
  (flags :int))
#-linux (defun c-sendmmsg (fd msgvec vlen flags)
  (declare (ignore flags))
  ;; Non-Linux fallback: send each datagram with sendto, returning how many
  ;; the kernel accepted (or -1 on outright failure).
  (let ((sent 0))
    (dotimes (i vlen)
      (let* ((msg (cffi:mem-aptr msgvec '(:struct mmsghdr) i))
             (hdr msg)
             (iov (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-iov))
             (buf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base))
             (len (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len))
             (dest (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-name))
             (destlen (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-namelen)))
        (let ((n (c-sendto fd buf len 0 dest destlen)))
          (if (>= n 0)
              (progn
                (setf (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len) n)
                (incf sent))
              (return)))))
    (if (and (zerop sent) (> vlen 0)) -1 sent)))

;;; recvmmsg (Linux) — batched receive: several datagrams per syscall.
;;;
;;; A batch is an array of MMSGHDR, each with its own iovec, its own buffer
;;; and its own peer address; the kernel fills in the address and the length
;;; of every datagram it read.
;;;
;;; glibc's prototype has five arguments, the last a TIMESPEC*: the kernel
;;; takes a timeout even for the non-blocking case, and a four-argument call
;;; leaves the fifth register undefined, which is an intermittent EFAULT.
;;; Pass a null pointer for "use the socket's flags".
#+linux (defcfun ("recvmmsg" c-recvmmsg) :int
  (fd pnet-socket)
  (msgvec :pointer)
  (vlen :unsigned-int)
  (flags :int)
  (timeout :pointer))
#-linux (defun c-recvmmsg (fd msgvec vlen flags timeout)
  (declare (ignore flags timeout))
  ;; Non-Linux fallback: receive up to VLEN datagrams using recvfrom, filling
  ;; successive entries of MSGVEC, so the batched-receive path works on
  ;; FreeBSD. Returns the number received, or -1 on failure.
  (when (zerop vlen)
    (return-from c-recvmmsg 0))
  (let ((total 0))
    (dotimes (i vlen)
      (let* ((msg (cffi:mem-aptr msgvec '(:struct mmsghdr) i))
             (hdr msg)
             (iov (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-iov))
             (buf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base))
             (len (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len))
             (peer (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-name))
             (peerlen-ptr (cffi:foreign-slot-pointer hdr '(:struct msghdr) 'msg-namelen)))
        (setf (cffi:mem-ref peerlen-ptr :unsigned-int) +sockaddr-in6-size+)
        (let ((n (c-recvfrom fd buf len 0 peer peerlen-ptr)))
          (cond
            ((> n 0)
             (setf (cffi:foreign-slot-value hdr '(:struct msghdr) 'msg-namelen)
                   (cffi:mem-ref peerlen-ptr :unsigned-int)
                   (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len) n)
             (incf total))
            ((= n 0)
             (return))
            (t
             (if (zerop total)
                 (return-from c-recvmmsg -1)
                 (return)))))))
    (if (> total 0) total (if (= total 0) 0 -1))))

;;; ---- one entry of an mmsghdr array ----
;;;
;;; A batch is an array of MMSGHDR; each entry points at its own IOVEC, its
;;; own datagram buffer and its own peer sockaddr.  CFFI resolves a struct's
;;; slots by the symbols the structure was defined with, so filling an entry
;;; belongs here, beside those definitions, rather than at a call site in
;;; another package.  The caller allocates one FOREIGN-ALLOC per array
;;; (COUNT * FOREIGN-TYPE-SIZE) and walks it with MEM-APTR.
;;;
;;; The MSGHDR accessors are used on an MMSGHDR pointer on purpose: MSG-HDR
;;; is the structure's first slot, so the two pointers are the same address.

(declaim (inline mmsg-set-recv mmsg-reset-recv mmsg-set-send mmsg-length mmsg-peer))

(defun mmsg-set-recv (msg iov buffer buffer-len peer)
  "Lay out the MMSGHDR at MSG for receiving one datagram.

IOV is the entry's iovec, BUFFER the octets to receive into, BUFFER-LEN
its capacity, and PEER a sockaddr with room for an IPv6 address.  The
kernel overwrites the peer length and the received length on every call,
so MMSG-RESET-RECV puts them back before the next one."
  (setf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base) buffer
        (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len) buffer-len
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-name) peer
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-namelen) +sockaddr-in6-size+
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iov) iov
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iovlen) 1
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-control) (cffi:null-pointer)
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-controllen) 0
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-flags) 0
        (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len) 0)
  msg)

(defun mmsg-reset-recv (msg)
  "Put MSG back in the state RECVMMSG expects before another call.

The kernel writes the peer address length it filled in - 16 for an IPv4
peer, 28 for IPv6 - and writing that back would let a later IPv6 datagram
be truncated to an IPv4 sockaddr.  The received length is reset for the
same reason, so a short batch can never leave a stale length on an entry a
caller did not look at."
  (setf (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-namelen) +sockaddr-in6-size+
        (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len) 0)
  msg)

(defun mmsg-set-send (msg iov dest dest-len buffer len)
  "Lay out the MMSGHDR at MSG for sending LEN octets from BUFFER to DEST."
  (setf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base) buffer
        (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len) len
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-name) dest
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-namelen) dest-len
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iov) iov
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iovlen) 1
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-control) (cffi:null-pointer)
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-controllen) 0
        (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-flags) 0
        (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len) 0)
  msg)

(defun mmsg-length (msg)
  "Octets the kernel received into, or sent from, MSG's buffer."
  (cffi:foreign-slot-value msg '(:struct mmsghdr) 'msg-len))

(defun mmsg-peer (msg)
  "The sockaddr the kernel filled in for MSG, after RECVMMSG."
  (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-name))

(defcfun ("setsockopt" c-setsockopt) :int
  (fd pnet-socket)
  (level :int)
  (optname :int)
  (optval :pointer)
  (optlen :unsigned-int))

(defcfun ("getsockopt" c-getsockopt) :int
  (fd pnet-socket)
  (level :int)
  (optname :int)
  (optval :pointer)
  (optlen :pointer))

(defcfun ("getsockname" c-getsockname) :int
  (fd pnet-socket)
  (addr :pointer)
  (addrlen :pointer))

(defcfun ("getpeername" c-getpeername) :int
  (fd pnet-socket)
  (addr :pointer)
  (addrlen :pointer))


#+(or win32 windows) (progn
          (defcfun ("FormatMessageA" c-format-message) :uint32
            (dwFlags :uint32)
            (lpSource :pointer)
            (dwMessageId :uint32)
            (dwLanguageId :uint32)
            (lpBuffer :pointer)
            (nSize :uint32)
            (arguments :pointer))
          (defun c-strerror (errnum)
            ;; Every :pointer argument is a pointer, including the two that
            ;; are meant to be NULL: CFFI's SBCL backend checks the type, and
            ;; an integer 0 there is a TYPE-ERROR about SYSTEM-AREA-POINTER,
            ;; which replaced the real socket error with a confusing one.
            (cffi:with-foreign-object (buf :char 512)
              (let ((n (c-format-message #x00001000 (cffi:null-pointer) errnum 0
                                         buf 512 (cffi:null-pointer))))
                (if (zerop n)
                    (format nil "WSA error ~D" errnum)
                    (let ((s (cffi:foreign-string-to-lisp buf)))
                      (string-right-trim '(#\Return #\Newline #\Space) s)))))))
#-(or win32 windows) (defcfun ("strerror" c-strerror) :string
          (errnum :int))

#+(or win32 windows) (defcfun ("WSAGetLastError" c-errno) :int)
#-(or win32 windows) (progn
          #+linux (defcfun ("__errno_location" c-errno-location) :pointer)
          #+(or darwin freebsd netbsd openbsd dragonfly) (defcfun ("__error" c-errno-location) :pointer)
          (defun c-errno ()
            "Current thread's errno value."
            (cffi:mem-ref (c-errno-location) :int)))

;;; On Windows ECL a foreign call goes through libffi, and by the time a
;;; second call to WSAGetLastError runs the thread's socket error has been
;;; reset.  A non-blocking send that filled the socket buffer then looks
;;; like a real error with errno 0: the write queue is dropped and the rest
;;; of a response body never leaves.  Fetch the error inside the same C
;;; expression as the send so both come from the one syscall result.
#+(and ecl (or win32 windows))
(progn
  ;; The header is only needed by the C compiler branch.  A plain top-level
  ;; FFI:CLINES ends up in bytecode fasls too, where loading it fails because
  ;; the interpreter cannot process CLINES.  A bytecode build does not emit
  ;; the inline C at all, so its branch needs nothing from winsock2.h.
  (ext:with-backend
    :bytecodes nil
    :c/c++ (ffi:clines "#include <winsock2.h>"))
  (defun send-with-errno (fd buf len flags)
    (ext:with-backend
      :bytecodes
      (let ((result (c-send fd buf len flags)))
        (values result (if (minusp result) (c-errno) 0)))
      :c/c++
      #+(or x86-64 x86_64 amd64 64-bit 64-bit-target x64 win64 arm64 aarch64)
      (ffi:c-inline (fd buf len flags)
                    (:unsigned-long-long :pointer-void :unsigned-int :int)
                    (values :int :int)
                    "{
                       int r = send((SOCKET)#0, (const char *)#1, #2, #3);
                       @(return 0) = r;
                       @(return 1) = (r < 0) ? (int)WSAGetLastError() : 0;
                     }"
                    :side-effects t)
      #-(or x86-64 x86_64 amd64 64-bit 64-bit-target x64 win64 arm64 aarch64)
      (ffi:c-inline (fd buf len flags)
                    (:unsigned-int :pointer-void :unsigned-int :int)
                    (values :int :int)
                    "{
                       int r = send((SOCKET)#0, (const char *)#1, #2, #3);
                       @(return 0) = r;
                       @(return 1) = (r < 0) ? (int)WSAGetLastError() : 0;
                     }"
                    :side-effects t))))
#-(and ecl (or win32 windows))
(defun send-with-errno (fd buf len flags)
  (let ((result (c-send fd buf len flags)))
    (values result (if (minusp result) (c-errno) 0))))

;; EINTR is 4 on every system these backends run on, so the read loops can
;; spell it out; EAGAIN is not portable. Linux chose 11, the BSDs and macOS
;; kept the historical 35, and Winsock reports WSAEWOULDBLOCK (10035). Testing
;; the literal 11 turns a full socket buffer into a "real error" everywhere
;; else: the write queue is dropped, the rest of a body is never sent, and a
;; close that waits for it never completes.
#+linux
(defconstant +eagain+ 11)
#+(or win32 windows)
(defconstant +eagain+ 10035)
#-(or linux win32 windows)
(defconstant +eagain+ 35)
(defcfun ("htons" htons) :unsigned-short
  (hostshort :unsigned-short))

(defcfun ("htonl" htonl) :unsigned-int
  (hostlong :unsigned-int))

(defcfun ("inet_addr" inet-addr) :unsigned-int
  (cp :string))

(defcfun ("inet_pton" c-inet-pton) :int (af :int) (src :string) (dst :pointer))
(defcfun ("inet_ntop" c-inet-ntop) :pointer (af :int) (src :pointer) (dst :pointer) (size :unsigned-int))

;;; sockaddr_in struct
#+(or linux win32 windows darwin)
(cffi:defcstruct sockaddr-in
  (sin-family :unsigned-short)
  (sin-port :unsigned-short)
  (sin-addr :unsigned-int)
  (sin-zero :char :count 8))

#+(or freebsd netbsd openbsd dragonfly)
(cffi:defcstruct sockaddr-in
  (sin-len :unsigned-char)
  (sin-family :unsigned-char)
  (sin-port :unsigned-short)
  (sin-addr :unsigned-int)
  (sin-zero :char :count 8))

;;; sockaddr_un struct (for Unix-domain sockets).  The BSDs put sun_len
;;; before sun_family, so the family is one byte there and two on Linux -
;;; but sun_path starts at offset two in both, which is what the helper
;;; below relies on.
#+(or linux win32 windows)
(cffi:defcstruct sockaddr-un
  (sun-family :unsigned-short)
  (sun-path :char :count 108))

#+(or darwin freebsd netbsd openbsd dragonfly)
(cffi:defcstruct sockaddr-un
  (sun-len :unsigned-char)
  (sun-family :unsigned-char)
  (sun-path :char :count 104))

;;; sockaddr_in6 struct (for IPv6)
#+(or linux win32 windows darwin)
(cffi:defcstruct sockaddr-in6
  (sin6-family :unsigned-short)
  (sin6-port :unsigned-short)
  (sin6-flowinfo :unsigned-int)
  (sin6-addr :char :count 16)
  (sin6-scope-id :unsigned-int))

#+(or freebsd netbsd openbsd dragonfly)
(cffi:defcstruct sockaddr-in6
  (sin6-len :unsigned-char)
  (sin6-family :unsigned-char)
  (sin6-port :unsigned-short)
  (sin6-flowinfo :unsigned-int)
  (sin6-addr :char :count 16)
  (sin6-scope-id :unsigned-int))

;;; fcntl constants
(defconstant +f-getfl+ 3)
(defconstant +f-setfl+ 4)
(defconstant +f-getfd+ 1)   ; F_GETFD: ask whether a descriptor is still open
#+(or linux) (defconstant +o-nonblock+ 2048)
#+(or freebsd netbsd openbsd dragonfly) (defconstant +o-nonblock+ 4)
#+darwin (defconstant +o-nonblock+ 4)
#+(or win32 windows) (defconstant +o-nonblock+ 0)

;;; MSG_NOSIGNAL to prevent SIGPIPE on broken connections
#+(or win32 windows) (defvar +msg-nosignal+ 0)
#+(or freebsd netbsd openbsd dragonfly) (defvar +msg-nosignal+ 0)
#-(or win32 windows freebsd netbsd openbsd dragonfly) (defvar +msg-nosignal+ #x4000)
;;; MSG_DONTWAIT for non-blocking I/O without setting socket flags
#+(or win32 windows) (defvar +msg-dontwait+ 0)
#+(or freebsd netbsd openbsd dragonfly) (defvar +msg-dontwait+ #x80)
#-(or win32 windows freebsd netbsd openbsd dragonfly) (defvar +msg-dontwait+ #x40)
;;; MSG_PEEK to peek at data without consuming it
#+(or win32 windows) (defvar +msg-peek+ 2)
#-(or win32 windows) (defvar +msg-peek+ #x02)

(defconstant +ipproto-ip+ 0)
(defconstant +ip-tos+ 1)

;;; TCP keepalive constants
#+(or win32 windows) (defconstant +sol-socket+ #xFFFF)
#+(or freebsd netbsd openbsd dragonfly darwin) (defconstant +sol-socket+ #xFFFF)
#-(or win32 windows freebsd netbsd openbsd dragonfly darwin) (defconstant +sol-socket+ 1)
#+(or win32 windows) (defconstant +so-keepalive+ 8)
#+(or freebsd netbsd openbsd dragonfly) (defconstant +so-keepalive+ 8)
#-(or win32 windows freebsd netbsd openbsd dragonfly) (defconstant +so-keepalive+ 9)
#+(or win32 windows) (defconstant +so-rcvtimeo+ #x1006)   ; SO_RCVTIMEO
#+(or freebsd netbsd openbsd dragonfly) (defconstant +so-rcvtimeo+ #x1006)   ; SO_RCVTIMEO
#-(or win32 windows freebsd netbsd openbsd dragonfly) (defconstant +so-rcvtimeo+ 20)   ; SO_RCVTIMEO: stop a read that nothing will answer
#+(or win32 windows) (defconstant +so-sndtimeo+ #x1005)   ; SO_SNDTIMEO
#+(or freebsd netbsd openbsd dragonfly) (defconstant +so-sndtimeo+ #x1005)   ; SO_SNDTIMEO
#-(or win32 windows freebsd netbsd openbsd dragonfly) (defconstant +so-sndtimeo+ 21)   ; SO_SNDTIMEO

;;; Send/receive buffer sizes. Larger buffers reduce syscall frequency on
;;; busy connections; the kernel doubles the requested value on Linux for
;;; accounting overhead, so a request of N yields ~2N of usable space.
#+linux
(progn
  (defconstant +so-sndbuf+ 7)
  (defconstant +so-rcvbuf+ 8))
#+(or win32 windows freebsd netbsd openbsd dragonfly darwin)
(progn
  (defconstant +so-sndbuf+ #x1001)
  (defconstant +so-rcvbuf+ #x1002))

;;; SO_REUSEADDR and SO_REUSEPORT both say who may share a port, and both
;;; only count when set before bind - the kernel forms the group at bind
;;; time, so setting either afterwards does nothing. Unlike the keepalive
;;; options above, their numbers differ per platform: Linux grew
;;; SO_REUSEPORT in 3.9 with kernel load-balancing across the group; the
;;; BSDs had it for decades, balancing per socket in the kernel hash.
#+linux
(defconstant +so-reuseaddr+ 2)
#+(or win32 windows)
(defconstant +so-reuseaddr+ 4)
#-(or linux win32 windows)
(defconstant +so-reuseaddr+ 4)
#+linux
(defconstant +so-reuseport+ 15)
#+(or win32 windows)
(defconstant +so-reuseport+ 0)
#-(or linux win32 windows)
(defconstant +so-reuseport+ #x0200)

;;; The option a socket sets to let another socket bind its port too, for
;;; TCP and UDP alike. Windows has no SO_REUSEPORT at all: SO_REUSEADDR
;;; there is the one that lets a second socket bind the port, though
;;; Windows then hands each datagram, or each connection, to one socket of
;;; the pair rather than spreading them across the group. Elsewhere
;;; SO_REUSEPORT is the sharing option, and the kernel balances across the
;;; members.
#+(or win32 windows)
(defconstant +reuseport-option+ +so-reuseaddr+)
#-(or win32 windows)
(defconstant +reuseport-option+ +so-reuseport+)

;;; IPV6_V6ONLY decides whether an AF_INET6 wildcard listener also accepts
;;; IPv4-mapped connections. Like the reuse options it only counts before
;;; bind, and the numbers differ: Linux chose 26, the BSDs, macOS and Windows
;;; already had 27.
(defconstant +ipproto-ipv6+ 41)
#+linux
(defconstant +ipv6-v6only+ 26)
#-linux
(defconstant +ipv6-v6only+ 27)
#+linux
(defconstant +so-error+ 4)
#-linux
(defconstant +so-error+ #x1007)
(defconstant +ipp+tcp+ 6)

;;; The keepalive knobs are not the same numbers everywhere, and getting one
;;; wrong is not a quiet no-op: on FreeBSD the Linux numbers name different
;;; options, and TCP_KEEPIDLE's Linux value 4 is FreeBSD's TCP_NOPUSH - so
;;; "set the idle timeout" corked the socket instead, and every small send
;;; sat in the kernel buffer until the connection closed.  Linux: 4/5/6.
;;; FreeBSD and DragonFly: 256/512/1024.
#+linux
(progn
  (defconstant +tcp-keepidle+ 4)
  (defconstant +tcp-keepintvl+ 5)
  (defconstant +tcp-keepcnt+ 6))
#+(or freebsd dragonfly)
(progn
  (defconstant +tcp-keepidle+ 256)
  (defconstant +tcp-keepintvl+ 512)
  (defconstant +tcp-keepcnt+ 1024))
#+linux
(defconstant +tcp-quickack+ 12
  "TCP_QUICKACK: acknowledge immediately instead of using delayed ACKs.

A receiver that reads only part of what was sent leaves the rest of the
window closed, and the sender cannot push the remainder until the receiver
acknowledges.  With delayed ACKs that wait is milliseconds; on a loopback
echo of a 64 KiB message it is the whole difference between the message
going out in one read and going out in two, with a wait in between.")

(defconstant +tcp-nodelay+ 1
  "TCP_NODELAY: send small writes immediately instead of waiting for more
to coalesce.  Without it a response written in two pieces - which is what
a read callback that echoes each chunk produces - waits for the peer to
acknowledge the first piece before the second goes out, and on loopback
that is a delayed-ACK stall, not a fast one.")
#+darwin
(defconstant +tcp-keepalive+ 0x10
  "Darwin's TCP_KEEPALIVE: the idle timeout, but in milliseconds.")

;;; fcntl
#-(or win32 windows) (defcfun ("fcntl" c-fcntl) :int
  (fd pnet-socket)
  (cmd :int)
  (arg :int))
#+(or win32 windows) (defun c-fcntl (fd cmd arg)
  (declare (ignore fd cmd arg))
  -1)

#+linux
(defun set-tcp-quickack (fd)
  "Acknowledge immediately: do not hold the ACK for the delayed-ACK timer.

The kernel turns this off again on its own after a while, so a server that
keeps a connection busy wants to set it again; setting it per read is
cheap (one setsockopt) and is what keeps a steady stream of small
requests from paying the delayed-ACK wait."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) 1)
    (c-setsockopt fd +ipp+tcp+ +tcp-quickack+ optval (cffi:foreign-type-size :int))))

#-linux
(defun set-tcp-quickack (fd)
  "No-op: only Linux has TCP_QUICKACK."
  (declare (ignore fd))
  nil)

;;; Disable Nagle: send each write as its own segment.
(defun set-tcp-nodelay (fd)
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) 1)
    (c-setsockopt fd +ipp+tcp+ +tcp-nodelay+ optval (cffi:foreign-type-size :int))))

(defun set-socket-send-buffer (fd size)
  "Set SO_SNDBUF to SIZE on FD. Returns T on success."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) size)
    (zerop (c-setsockopt fd +sol-socket+ +so-sndbuf+ optval
                        (cffi:foreign-type-size :int)))))

(defun set-socket-recv-buffer (fd size)
  "Set SO_RCVBUF to SIZE on FD. Returns T on success."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) size)
    (zerop (c-setsockopt fd +sol-socket+ +so-rcvbuf+ optval
                        (cffi:foreign-type-size :int)))))

#+linux
(defconstant +tcp-cork+ 3
  "TCP_CORK: hold partial frames until uncorked or full. A response written
as head + body goes out as two segments under TCP_NODELAY; corked, the
kernel coalesces them into one without any userspace copy - the zero-copy
send's missing half. Uncorking flushes immediately, so cork-around-writes
never delays: the worst case is the same two segments uncorked late.")

#+linux
(defun set-tcp-cork (fd on)
  "Cork (ON true) or uncork a TCP socket. Uncorking sends what corking held."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) (if on 1 0))
    (c-setsockopt fd +ipproto-tcp+ +tcp-cork+ optval (cffi:foreign-type-size :int))))

#+(or freebsd darwin openbsd netbsd dragonfly)
(progn
  (defconstant +tcp-nopush+ 4 "TCP_NOPUSH: BSD equivalent of TCP_CORK.")
  (defun set-tcp-cork (fd on)
    "Cork (ON true) or uncork a TCP socket using TCP_NOPUSH on BSD."
    (cffi:with-foreign-object (optval :int)
      (setf (cffi:mem-ref optval :int) (if on 1 0))
      (c-setsockopt fd +ipproto-tcp+ +tcp-nopush+ optval (cffi:foreign-type-size :int)))))

#-(or linux freebsd darwin openbsd netbsd dragonfly)
(defun set-tcp-cork (fd on)
  "No-op: only Linux has TCP_CORK."
  (declare (ignore fd on))
  nil)

#+linux
(defconstant +tcp-defer-accept+ 9
  "TCP_DEFER_ACCEPT: accept a listening socket only once the peer has sent
data. Saves an accept + close cycle on connections that never send.")

#+linux
(defun set-tcp-defer-accept (fd &optional (seconds 1))
  "Enable TCP_DEFER_ACCEPT on listening socket FD."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) seconds)
    (c-setsockopt fd +ipproto-tcp+ +tcp-defer-accept+ optval
                  (cffi:foreign-type-size :int))))

#-linux
(defun set-tcp-defer-accept (fd &optional (seconds 1))
  "No-op: only Linux has TCP_DEFER_ACCEPT."
  (declare (ignore fd seconds))
  nil)

;;; File open flags
#+linux (defconstant +o-rdonly+ 0)
#-linux (defconstant +o-rdonly+ 0)

;;; File operations
#+linux (defcfun ("open" c-open) :int (path :string) (flags :int) (mode :int))
#-linux (defun c-open (path flags mode) (declare (ignore path flags mode)) -1)

#+linux (defcfun ("lseek" c-lseek) :long (fd pnet-socket) (offset :long) (whence :int))
#-linux (defun c-lseek (fd offset whence) (declare (ignore fd offset whence)) -1)

;;; SEEK constants
(defconstant +seek-set+ 0)
(defconstant +seek-cur+ 1)
(defconstant +seek-end+ 2)

;;; Helper to set non-blocking
#+(or win32 windows) (defun set-nonblocking (fd)
  (cffi:with-foreign-object (mode :int)
    (setf (cffi:mem-ref mode :int) 1)
    (cffi:foreign-funcall "ioctlsocket" pnet-socket fd :unsigned-int #x8004667E :pointer mode :int)))
#-(or win32 windows) (defun set-nonblocking (fd)
  (let ((flags (c-fcntl fd +f-getfl+ 0)))
    (c-fcntl fd +f-setfl+ (logior flags +o-nonblock+))))

;;; Lisp-octet I/O for callers that drive their own FD-WATCH.  The CFFI
;;; buffer lives here, so a caller in another package never has to marshal
;;; octets by hand.

(defun send-octets (fd octets &key (start 0) (end (length octets)))
  "Send OCTETS[START:END] on FD without blocking.

Returns (values COUNT ERRNO).  COUNT is octets sent, or -1 when the socket
would block; EINTR is retried here rather than reported.  ERRNO is 0 when
COUNT is not -1."
  (let ((count (- end start)))
    (when (>= start end)
      (return-from send-octets (values 0 0)))
    (cffi:with-foreign-object (buffer :unsigned-char count)
      (loop for i below count
            do (setf (cffi:mem-aref buffer :unsigned-char i)
                     (aref octets (+ start i))))
      (loop
        (multiple-value-bind (result errno)
            (send-with-errno fd buffer count +msg-nosignal+)
          (cond
            ((not (minusp result)) (return (values result 0)))
            ((eql errno 4))       ; EINTR: try again
            (t (return (values result errno)))))))))

(defun receive-octets (fd size)
  "Read up to SIZE octets from FD without blocking.

Returns (values OCTETS COUNT ERRNO).  COUNT is octets read, 0 at end of
file, or -1 when nothing is ready; OCTETS is NIL unless COUNT is positive.
ERRNO is 0 unless COUNT is -1.  EINTR is retried here."
  (when (zerop size)
    (return-from receive-octets (values nil 0 0)))
  (cffi:with-foreign-object (buffer :unsigned-char size)
    (loop
      (let ((count (c-recv fd buffer size 0)))
        (cond
          ((plusp count)
           (let ((octets (make-array count :element-type '(unsigned-byte 8))))
             (loop for i below count
                   do (setf (aref octets i)
                            (cffi:mem-aref buffer :unsigned-char i)))
             (return (values octets count 0))))
          ((zerop count) (return (values nil 0 0)))
          ((eql (c-errno) 4))           ; EINTR: try again
          (t (return (values nil -1 (c-errno)))))))))

(defun read-octets (fd size)
  "Read up to SIZE octets from any descriptor, not only a socket.

Pipes, terminals and regular files reject RECV with ENOTSOCK, so stdin is
read with READ.  Returns (values OCTETS COUNT ERRNO) like RECEIVE-OCTETS:
COUNT is 0 at end of file and -1 when a non-blocking descriptor has nothing
ready.  EINTR is retried here."
  (when (zerop size)
    (return-from read-octets (values nil 0 0)))
  (cffi:with-foreign-object (buffer :unsigned-char size)
    (loop
      (let ((count (c-read fd buffer size)))
        (cond
          ((plusp count)
           (let ((octets (make-array count :element-type '(unsigned-byte 8))))
             (loop for i below count
                   do (setf (aref octets i)
                            (cffi:mem-aref buffer :unsigned-char i)))
             (return (values octets count 0))))
          ((zerop count) (return (values nil 0 0)))
          ((eql (c-errno) 4))           ; EINTR: try again
          (t (return (values nil -1 (c-errno)))))))))

(defun write-octets (fd octets &key (start 0) (end (length octets)))
  "Write OCTETS[START:END] to any descriptor, not only a socket.

Pipes and terminals reject SEND with ENOTSOCK, so a child process's stdin is
written with WRITE.  Returns (values COUNT ERRNO).  COUNT is octets written,
or -1 when a non-blocking descriptor would block; ERRNO is 0 unless COUNT is
-1.  EINTR is retried here."
  (let ((count (- end start)))
    (when (or (zerop count) (minusp count))
      (return-from write-octets (values 0 0)))
    (cffi:with-foreign-object (buffer :unsigned-char count)
      (loop for i below count
            do (setf (cffi:mem-aref buffer :unsigned-char i)
                     (aref octets (+ start i))))
      (loop
        (let ((result (c-write fd buffer count)))
          (cond
            ((not (minusp result)) (return (values result 0)))
            ((eql (c-errno) 4))             ; EINTR: try again
            (t (return (values -1 (c-errno))))))))))

(defun socket-error (fd)
  "SO_ERROR of FD, and whether the kernel answered."
  (cffi:with-foreign-objects ((value :int) (length :unsigned-int))
    (setf (cffi:mem-ref length :unsigned-int) (cffi:foreign-type-size :int))
    (if (minusp (c-getsockopt fd +sol-socket+ +so-error+ value length))
        (values (c-errno) nil)
        (values (cffi:mem-ref value :int) t))))

;;; Unix-domain sockets, for local services such as an ssh-agent.  The
;;; connect is non-blocking like every other path here: a caller watches the
;;; returned descriptor instead of waiting for the kernel.

(defun %connect-pending-errno-p (errno)
  (member errno '(36 37 114 115)))

(defun connect-unix (path)
  "Open a non-blocking Unix-domain socket connected to PATH.

Returns (values FD :CONNECTED) when it connected at once, (values FD
:PENDING) when the caller must watch FD for writability and then check
SOCKET-ERROR, or (values NIL ERRNO) when the connect could not start.  The
caller owns FD on the first two answers and closes it; on failure this
function has already closed it."
  (let ((fd (c-socket +af-unix+ +sock-stream+ 0)))
    (unless (socket-valid-p fd)
      (return-from connect-unix (values nil (c-errno))))
    (when (minusp (set-nonblocking fd))
      (let ((errno (c-errno)))
        (c-close fd)
        (return-from connect-unix (values nil errno))))
    (handler-case
        (multiple-value-bind (address length) (make-sockaddr-un path)
          (unwind-protect
               (let ((result (c-connect fd address length))
                     (errno (c-errno)))
                 (cond
                   ((zerop result) (values fd :connected))
                   ((or (%connect-pending-errno-p errno) (eql errno 4))
                    (values fd :pending))
                   (t (c-close fd) (values nil errno))))
            (cffi:foreign-free address)))
      (error (condition)
        (c-close fd)
        (error condition)))))

#-(or win32 windows) (defcfun ("umask" c-umask) :unsigned-int (mask :unsigned-int))

;;; ---- TCP connect with an optional bound source ----
;;;
;;; ssh's BindAddress and BindInterface choose where a connection comes
;;; from.  Both are applied before connect, because the kernel fixes the
;;; source at connect time.

(defun ipv4-address-p (address)
  "T when ADDRESS is a dotted-quad IPv4 literal.

Unlike INET-ADDR, INET-PTON rejects malformed input, so a typo in a bind
address refuses the connection instead of binding 255.255.255.255."
  (and (stringp address)
       (not (ipv6-address-p address))
       (cffi:with-foreign-object (buffer :unsigned-char 4)
         (= 1 (c-inet-pton +af-inet+ address buffer)))))

#-(or win32 windows)
(cffi:defcstruct ifaddrs
  (ifa-next :pointer)
  (ifa-name :pointer)
  (ifa-flags :unsigned-int)
  (ifa-addr :pointer)
  (ifa-netmask :pointer)
  (ifa-ifu :pointer)
  (ifa-data :pointer))

#-(or win32 windows)
(defcfun ("getifaddrs" c-getifaddrs) :int (ifap :pointer))
#-(or win32 windows)
(defcfun ("freeifaddrs" c-freeifaddrs) :void (ifa :pointer))

#-(or win32 windows)
(defun %ipv6-unsuitable-source-p (addr)
  "T for an IPv6 address that OpenSSH avoids on the first pass:
loopback or link-local."
  (let ((bytes (cffi:foreign-slot-pointer addr '(:struct sockaddr-in6)
                                          'sin6-addr)))
    (let ((all-zero-except-last
            (loop for i below 15 always (zerop (cffi:mem-aref bytes :unsigned-char i)))))
      (or (and all-zero-except-last
               (= (cffi:mem-aref bytes :unsigned-char 15) 1))
          (and (= (cffi:mem-aref bytes :unsigned-char 0) #xfe)
               (= (logand (cffi:mem-aref bytes :unsigned-char 1) #xc0)
                  #x80))))))

#-(or win32 windows)
(defun interface-bind-address (interface ipv6)
  "The address to bind for INTERFACE, in IPV6's family, as (VALUES TEXT ERRNO).

Mirrors ssh's CHECK_IFADDRS: a non-loopback (and, for IPv6, non-link-local)
address wins, and only when none exists does a local one count.  NIL with
an errno means the interface has no usable address, so the caller fails
closed rather than connecting unbound."
  (unless (and (stringp interface) (plusp (length interface)))
    (return-from interface-bind-address (values nil 22)))
  (cffi:with-foreign-object (head :pointer)
    (setf (cffi:mem-ref head :pointer) (cffi:null-pointer))
    (when (minusp (c-getifaddrs head))
      (return-from interface-bind-address (values nil (c-errno))))
    (let ((first (cffi:mem-ref head :pointer)))
      (unwind-protect
           (let ((preferred nil)
                 (fallback nil))
             (loop with node = first
                   while (and node (not (cffi:null-pointer-p node)))
                   do (let* ((type '(:struct ifaddrs))
                             (name (cffi:foreign-slot-value node type 'ifa-name))
                             (flags (cffi:foreign-slot-value node type 'ifa-flags))
                             (addr (cffi:foreign-slot-value node type 'ifa-addr)))
                        (when (and addr
                                   (not (cffi:null-pointer-p addr))
                                   (not (zerop (logand flags 1))) ; IFF_UP
                                   (= (sockaddr-family addr)
                                      (if ipv6 +af-inet6+ +af-inet+))
                                   (string= (cffi:foreign-string-to-lisp name)
                                            interface))
                          (let ((text (if ipv6
                                          (sockaddr-in6-to-string addr)
                                          (sockaddr-in-to-string addr))))
                            (when text
                              (if (and (zerop (logand flags 8)) ; IFF_LOOPBACK
                                       (not (and ipv6
                                                 (%ipv6-unsuitable-source-p addr))))
                                  (unless preferred (setf preferred text))
                                  (unless fallback (setf fallback text))))))
                      (setf node
                            (cffi:foreign-slot-value node type 'ifa-next))))
             (if (or preferred fallback)
                 (values (or preferred fallback) 0)
                 (values nil 19)))       ; ENODEV: no usable address
        (c-freeifaddrs first)))))

#+(or win32 windows)
(defun interface-bind-address (interface ipv6)
  (declare (ignore interface ipv6))
  (values nil 95))                       ; EOPNOTSUPP

#-(or win32 windows)
(defun list-machine-interfaces ()
  "All IPv4 and IPv6 addresses assigned to this machine.

Returns (VALUES INTERFACES ERRNO).  On success ERRNO is zero and INTERFACES
is a list of plists, one per address:

  (:name NAME :address TEXT :family :ipv4|:ipv6 :up BOOL :loopback BOOL)

An interface with several addresses appears once per address.  Addresses of
families other than IPv4 and IPv6 are omitted.  On failure INTERFACES is NIL
and ERRNO is the system error number."
  (cffi:with-foreign-object (head :pointer)
    (setf (cffi:mem-ref head :pointer) (cffi:null-pointer))
    (when (minusp (c-getifaddrs head))
      (return-from list-machine-interfaces (values nil (c-errno))))
    (let ((first (cffi:mem-ref head :pointer))
          (entries nil))
      (unwind-protect
           (progn
             (loop with node = first
                   while (and node (not (cffi:null-pointer-p node)))
                   do (let* ((type '(:struct ifaddrs))
                             (name (cffi:foreign-slot-value node type 'ifa-name))
                             (flags (cffi:foreign-slot-value node type 'ifa-flags))
                             (addr (cffi:foreign-slot-value node type 'ifa-addr)))
                        (when (and addr
                                   (not (cffi:null-pointer-p addr))
                                   name
                                   (not (cffi:null-pointer-p name)))
                          (let ((family (sockaddr-family addr)))
                            (when (or (= family +af-inet+)
                                      (= family +af-inet6+))
                              (let ((text (if (= family +af-inet6+)
                                              (sockaddr-in6-to-string addr)
                                              (sockaddr-in-to-string addr))))
                                (when text
                                  (push (list
                                         :name (cffi:foreign-string-to-lisp name)
                                         :address text
                                         :family (if (= family +af-inet6+)
                                                     :ipv6 :ipv4)
                                         :up (not (zerop (logand flags 1)))
                                         :loopback
                                         (not (zerop (logand flags 8))))
                                        entries))))))
                        (setf node
                              (cffi:foreign-slot-value node type 'ifa-next))))
             (values (nreverse entries) 0))
        (c-freeifaddrs first)))))

#+(or win32 windows)
(defun list-machine-interfaces ()
  "Windows has no getifaddrs enumeration: returns (VALUES NIL 95)."
  (values nil 95))                       ; EOPNOTSUPP

(defun connect-tcp (address port &key bind-address bind-interface)
  "Open a non-blocking TCP socket connected to ADDRESS:PORT.

BIND-ADDRESS is a numeric local address to bind first; BIND-INTERFACE names
an interface whose address is used instead (BIND-ADDRESS wins when both are
given, as in ssh).  ADDRESS must be numeric, since the caller resolves
names without blocking the event loop.

Returns (values FD :CONNECTED), (values FD :PENDING) when the caller must
watch FD for writability and then check SOCKET-ERROR, or (values NIL NIL
ERRNO STAGE) on failure, where STAGE is :SOCKET, :BIND-INTERFACE,
:BIND-ADDRESS, :NONBLOCKING or :CONNECT.  The caller owns FD when one is
returned."
  (let* ((ipv6 (ipv6-address-p address))
         (family (if ipv6 +af-inet6+ +af-inet+))
         (fd (c-socket family +sock-stream+ 0)))
    (unless (socket-valid-p fd)
      (return-from connect-tcp (values nil nil (c-errno) :socket)))
    (labels ((fail (errno stage)
               (c-close fd)
               (return-from connect-tcp (values nil nil errno stage)))
             (bind-local (local-address)
               (unless (eql (ipv6-address-p local-address) ipv6)
                 (fail 22 :bind-address))
               (unless (or ipv6 (ipv4-address-p local-address))
                 (fail 22 :bind-address))
               (multiple-value-bind (ptr length)
                   (make-sockaddr local-address 0)
                 (unless ptr
                   (fail 22 :bind-address))
                 (unwind-protect
                      (when (minusp (c-bind fd ptr length))
                        (fail (c-errno) :bind-address))
                   (cffi:foreign-free ptr)))))
      (cond
        (bind-address
         (bind-local bind-address))
        (bind-interface
         (multiple-value-bind (local errno)
             (interface-bind-address bind-interface ipv6)
           (unless local
             (fail errno :bind-interface))
           (bind-local local))))
      (when (minusp (set-nonblocking fd))
        (fail (c-errno) :nonblocking))
      (handler-case
          (multiple-value-bind (ptr length) (make-sockaddr address port)
            (unless ptr
              (fail 22 :connect))
            (unwind-protect
                 (let ((result (c-connect fd ptr length))
                       (errno (c-errno)))
                   (cond
                     ((zerop result) (values fd :connected))
                     ((or (%connect-pending-errno-p errno) (eql errno 4))
                      (values fd :pending))
                     (t (fail errno :connect))))
              (cffi:foreign-free ptr)))
        (error (condition)
          (c-close fd)
          (error condition))))))

(defun listen-unix (path &key (backlog 128) unlink (mask nil))
  "Bind a non-blocking Unix-domain listener to PATH, or signal.

An existing path is not unlinked unless UNLINK is true, which mirrors
OpenSSH's StreamLocalBindUnlink: replacing a live socket is the caller's
decision, not this function's.  MASK, when given, is the umask in force
while the socket file is created, so its mode is #o777 less MASK."
  (let ((fd (c-socket +af-unix+ +sock-stream+ 0)))
    (unless (socket-valid-p fd)
      (error "cannot create a Unix socket: ~A" (c-strerror (c-errno))))
    (when unlink
      ;; A failed unlink is not fatal: bind reports the real reason, and a
      ;; missing file is the ordinary case.
      (ignore-errors (delete-file path)))
    (handler-case
        (let (#-(or win32 windows) (saved-mask (and mask (c-umask mask))))
          (unwind-protect
               (multiple-value-bind (address length) (make-sockaddr-un path)
                 (unwind-protect
                      (when (minusp (c-bind fd address length))
                        (error "cannot bind ~A: ~A"
                               path (c-strerror (c-errno))))
                   (cffi:foreign-free address)))
            #-(or win32 windows) (when mask (c-umask saved-mask))))
      (error (condition)
        (c-close fd)
        (error condition)))
    (when (minusp (c-listen fd backlog))
      (let ((errno (c-errno)))
        (c-close fd)
        (error "cannot listen on ~A: ~A" path (c-strerror errno))))
    (when (minusp (set-nonblocking fd))
      (let ((errno (c-errno)))
        (c-close fd)
        (error "cannot make ~A non-blocking: ~A" path (c-strerror errno))))
    fd))

(defun accept-socket (fd)
  "Accept one pending connection on FD without blocking; NIL when none."
  (let ((connection (c-accept fd (cffi:null-pointer) (cffi:null-pointer))))
    (when (socket-valid-p connection) connection)))

;;; ---- Passing descriptors over a Unix socket ----
;;;
;;; SCM_RIGHTS carries open descriptors as ancillary data on a sendmsg.  A
;;; control socket uses it to hand a session's stdin, stdout and stderr to the
;;; process that owns the SSH connection, which is how OpenSSH multiplexes.
;;; Each send carries one dummy byte so a plain receive returns a whole
;;; message, as OpenSSH's mm_send_fd does.

#-(or win32 windows)
(defconstant +scm-rights+ 1)

;; glibc types cmsg_len as size_t; the BSDs use socklen_t.  Both layout the
;; level and type as int, so only the length field and the alignment differ.
#+linux
(cffi:defcstruct cmsghdr
  (cmsg-len :size)
  (cmsg-level :int)
  (cmsg-type :int))
#-linux
(cffi:defcstruct cmsghdr
  (cmsg-len :unsigned-int)
  (cmsg-level :int)
  (cmsg-type :int))

(defun %cmsg-align (size)
  "SIZE rounded up to the alignment a cmsghdr field needs.

Linux aligns cmsg by size_t and FreeBSD by register_t, so the pointer size
is the alignment there; Darwin's __DARWIN_ALIGN32 is 4 even on 64-bit."
  (let ((align #+darwin 4
               #-darwin (cffi:foreign-type-size :pointer)))
    (logand (+ size (1- align)) (lognot (1- align)))))

(defun %cmsg-space (payload)
  "Bytes needed for one control message carrying PAYLOAD bytes."
  (+ (%cmsg-align (cffi:foreign-type-size '(:struct cmsghdr)))
     (%cmsg-align payload)))

(defun %cmsg-length (pointer)
  #+linux (cffi:foreign-slot-value pointer '(:struct cmsghdr) 'cmsg-len)
  #-linux (cffi:foreign-slot-value pointer '(:struct cmsghdr) 'cmsg-len))

(defun (setf %cmsg-length) (value pointer)
  (setf (cffi:foreign-slot-value pointer '(:struct cmsghdr) 'cmsg-len) value))

#-(or win32 windows) (defcfun ("sendmsg" c-sendmsg) :long
  (fd pnet-socket)
  (msg :pointer)
  (flags :int))
#-(or win32 windows) (defcfun ("recvmsg" c-recvmsg) :long
  (fd pnet-socket)
  (msg :pointer)
  (flags :int))
#+(or win32 windows) (defun c-sendmsg (fd msg flags)
  (declare (ignore fd msg flags)) -1)
#+(or win32 windows) (defun c-recvmsg (fd msg flags)
  (declare (ignore fd msg flags)) -1)

#-(or win32 windows)
(defcfun ("socketpair" c-socketpair) :int
  (domain :int)
  (type :int)
  (protocol :int)
  (sv :pointer))

#-(or win32 windows)
(defun make-socketpair (&key (type +sock-stream+))
  "A connected pair of Unix-domain sockets as (VALUES FIRST SECOND).

Both descriptors are owned by the caller, which must close each one.  An
error answers (VALUES NIL ERRNO), since the errno is what says why the
kernel refused."
  (cffi:with-foreign-object (sv :int 2)
    (if (zerop (c-socketpair +af-unix+ type 0 sv))
        (values (cffi:mem-aref sv :int 0)
                (cffi:mem-aref sv :int 1))
        (values nil (c-errno)))))

#+(or win32 windows)
(defun make-socketpair (&key (type +sock-stream+))
  (declare (ignore type))
  (error "socketpair is not supported on this platform"))

#-(or win32 windows)
(defun send-fd (socket fd)
  "Hand FD to the peer of the Unix SOCKET; T when the kernel took it.

One descriptor per message, as OpenSSH's multiplex protocol expects.  The
caller keeps ownership: the kernel duplicates the descriptor into the peer."
  (let* ((header (%cmsg-align (cffi:foreign-type-size '(:struct cmsghdr))))
         (space (%cmsg-space (cffi:foreign-type-size :int))))
    (cffi:with-foreign-objects ((iov '(:struct iovec))
                                (msg '(:struct msghdr))
                                (control :unsigned-char space)
                                (byte :unsigned-char))
      (setf (cffi:mem-ref byte :unsigned-char) 0)
      (dotimes (i space)
        (setf (cffi:mem-aref control :unsigned-char i) 0))
      ;; CMSG_LEN(payload): the header plus the payload, not the padded
      ;; CMSG_SPACE, or the kernel counts the padding as extra descriptors.
      (setf (%cmsg-length control) (+ header (cffi:foreign-type-size :int))
            (cffi:foreign-slot-value control '(:struct cmsghdr) 'cmsg-level)
            +sol-socket+
            (cffi:foreign-slot-value control '(:struct cmsghdr) 'cmsg-type)
            +scm-rights+)
      (setf (cffi:mem-ref (cffi:inc-pointer control header) :int) fd)
      (setf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base) byte
            (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len) 1)
      (setf (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-name)
            (cffi:null-pointer)
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-namelen) 0
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iov) iov
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iovlen) 1
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-control) control
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-controllen) space
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-flags) 0)
      (loop
        (let ((result (c-sendmsg socket msg 0)))
          (cond
            ((not (minusp result)) (return t))
            ((eql (c-errno) 4))         ; EINTR
            (t (return nil))))))))

#-(or win32 windows)
(defun receive-fd (socket &key (block nil))
  "Take one descriptor off the Unix SOCKET.
Returns (VALUES FD ERRNO): FD when a message arrived, NIL with ERRNO 11 when
nothing is ready (unless BLOCK), and NIL with another ERRNO on failure.  The
message's dummy byte is consumed here, so callers must not mix this with a
read that expects packet framing until the descriptor has been taken."
  (let* ((header (%cmsg-align (cffi:foreign-type-size '(:struct cmsghdr))))
         (int-size (cffi:foreign-type-size :int))
         (space (%cmsg-space int-size)))
    (cffi:with-foreign-objects ((iov '(:struct iovec))
                                (msg '(:struct msghdr))
                                (control :unsigned-char space)
                                (byte :unsigned-char))
      (dotimes (i space)
        (setf (cffi:mem-aref control :unsigned-char i) 0))
      (setf (cffi:foreign-slot-value iov '(:struct iovec) 'iov-base) byte
            (cffi:foreign-slot-value iov '(:struct iovec) 'iov-len) 1)
      (setf (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-name)
            (cffi:null-pointer)
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-namelen) 0
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iov) iov
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-iovlen) 1
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-control) control
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-controllen) space
            (cffi:foreign-slot-value msg '(:struct msghdr) 'msg-flags) 0)
      (let ((result (c-recvmsg socket msg (if block 0 +msg-dontwait+))))
        (when (minusp result)
          (return-from receive-fd (values nil (c-errno))))
        (when (zerop result)
          (return-from receive-fd (values nil 0)))
        (let ((length (%cmsg-length control))
              (level (cffi:foreign-slot-value control '(:struct cmsghdr)
                                              'cmsg-level))
              (type (cffi:foreign-slot-value control '(:struct cmsghdr)
                                             'cmsg-type)))
          (if (and (>= length (+ header int-size))
                   (= level +sol-socket+)
                   (= type +scm-rights+))
              (let ((count (floor (- length header) int-size)))
                ;; The protocol sends one at a time; close any extras rather
                ;; than leaking descriptors a malformed peer slipped in.
                (loop for i from 1 below count
                      do (ignore-errors
                           (c-close (cffi:mem-ref
                                     (cffi:inc-pointer control
                                                       (+ header (* i int-size)))
                                     :int))))
                (values (cffi:mem-ref (cffi:inc-pointer control header) :int)
                        0))
              (values nil 0)))))))

#+(or win32 windows)
(defun send-fd (socket fd)
  (declare (ignore socket fd))
  (error "passing descriptors over a socket is not supported on this platform"))
#+(or win32 windows)
(defun receive-fd (socket &key block)
  (declare (ignore socket block))
  (error "passing descriptors over a socket is not supported on this platform"))

;;; Enable TCP keepalive with custom intervals
;;; idle-sec: seconds before first keepalive probe
;;; interval-sec: seconds between probes
;;; max-probes: number of unacknowledged probes before dropping connection
#+(or win32 windows) (defun set-tcp-keepalive (fd &key (idle-sec 60) (interval-sec 10) (max-probes 6))
  (declare (ignore idle-sec interval-sec max-probes))
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) 1)
    (c-setsockopt fd +sol-socket+ +so-keepalive+ optval (cffi:foreign-type-size :int))))
#-(or win32 windows) (defun set-tcp-keepalive (fd &key (idle-sec 60) (interval-sec 10) (max-probes 6))
  (declare (ignorable idle-sec interval-sec max-probes))
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) 1)
    (c-setsockopt fd +sol-socket+ +so-keepalive+ optval (cffi:foreign-type-size :int)))
  ;; Only probe on a platform whose option numbers are known here.  A wrong
  ;; number is worse than the default: it does not fail, it sets something
  ;; else (FreeBSD's TCP_NOPUSH was the one that cost a whole test run), so
  ;; an unknown platform keeps the system default intervals.
  #+(or linux freebsd dragonfly)
  (progn
    (cffi:with-foreign-object (optval :int)
      (setf (cffi:mem-ref optval :int) idle-sec)
      (c-setsockopt fd +ipp+tcp+ +tcp-keepidle+ optval (cffi:foreign-type-size :int)))
    (cffi:with-foreign-object (optval :int)
      (setf (cffi:mem-ref optval :int) interval-sec)
      (c-setsockopt fd +ipp+tcp+ +tcp-keepintvl+ optval (cffi:foreign-type-size :int)))
    (cffi:with-foreign-object (optval :int)
      (setf (cffi:mem-ref optval :int) max-probes)
      (c-setsockopt fd +ipp+tcp+ +tcp-keepcnt+ optval (cffi:foreign-type-size :int))))
  #+darwin
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) (* idle-sec 1000))
    (c-setsockopt fd +ipp+tcp+ +tcp-keepalive+ optval (cffi:foreign-type-size :int))))

(defun set-socket-option (fd level option value)
  "Set an integer socket option on FD. T when the kernel took it, NIL when it
refused - which the caller has to decide how to report, since the option may
not exist at all on this kernel: SO_REUSEPORT needs Linux 3.9, and a bind
that silently left the group would fail later as somebody else's
EADDRINUSE."
  (cffi:with-foreign-object (optval :int)
    (setf (cffi:mem-ref optval :int) value)
    (zerop (c-setsockopt fd level option optval (cffi:foreign-type-size :int)))))

(defun set-reuseport (fd)
  "Let socket FD share its port with another that asks for the same.

Sets SO_REUSEPORT where the kernel has it and SO_REUSEADDR on Windows,
which has no SO_REUSEPORT (see +REUSEPORT-OPTION+). T when the kernel
took the option, NIL when it refused - a socket that bound without it
would be an outsider to any group and fail later as somebody else's
EADDRINUSE."
  (set-socket-option fd +sol-socket+ +reuseport-option+ 1))

#-(or win32 windows) (defun set-listener-reuseaddr (fd)
  "Let TCP listener FD rebind its port while old connections sit in TIME_WAIT.

Does nothing on Windows, where the rebind needs no option and SO_REUSEADDR
would hand the port to any second live listener - that sharing is asked for
with SET-REUSEPORT, and refused otherwise."
  (set-socket-option fd +sol-socket+ +so-reuseaddr+ 1))

#+(or win32 windows) (defun set-listener-reuseaddr (fd)
  "Let TCP listener FD rebind its port while old connections sit in TIME_WAIT.

A no-op on Windows, which rebinds such a port without asking and where
SO_REUSEADDR would let a second live listener take the port (see
SET-REUSEPORT)."
  (declare (ignore fd))
  t)

#+(or win32 windows) (defun close-open-fd (fd)
  (when (socket-valid-p fd)
    (ignore-errors (c-close fd)))
  nil)
#-(or win32 windows) (defun close-open-fd (fd)
  "Close FD if it is still open, and do nothing when it is not.

For the libuv adoption paths, where a bind refusal may or may not have
already closed the descriptor handed to the handle: asking with F_GETFD
cannot itself close anything, so this cannot take out an unrelated
descriptor the caller opened in between - the hazard every double close
turns into, once numbers are recycled."
  (when (and fd (>= fd 0) (>= (c-fcntl fd +f-getfd+ 0) 0))
    (c-close fd))
  nil)

;;; Helper to create sockaddr-in
(defun make-sockaddr-in (address port)
  (let ((ptr (cffi:foreign-alloc '(:struct sockaddr-in))))
    (setf (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-family) +af-inet+
          (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-port) (htons port)
          (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-addr) (inet-addr address))
    ptr))

;;; Helper to create sockaddr-un
(defun make-sockaddr-un (path)
  "A sockaddr_un pointer for the Unix socket named PATH, and its length.

The caller frees the pointer.  PATH is a filesystem name, so the address
must leave room for its NUL terminator; a name too long for the field is
refused rather than silently truncated into a different socket."
  (unless (stringp path)
    (error "a Unix socket path must be a string, not ~S" path))
  (let* ((type '(:struct sockaddr-un))
         (offset (cffi:foreign-slot-offset type 'sun-path))
         (capacity (- (cffi:foreign-type-size type) offset))
         (length (length path))
         (ptr (cffi:foreign-alloc type)))
    (when (>= length capacity)
      (cffi:foreign-free ptr)
      (error "Unix socket path is too long for sockaddr_un: ~A" path))
    #+(or darwin freebsd netbsd openbsd dragonfly)
    (progn
      (setf (cffi:foreign-slot-value ptr type 'sun-len) (+ offset length 1))
      (setf (cffi:foreign-slot-value ptr type 'sun-family) +af-unix+))
    #-(or darwin freebsd netbsd openbsd dragonfly)
    (setf (cffi:foreign-slot-value ptr type 'sun-family) +af-unix+)
    (loop for i below length
          do (setf (cffi:mem-aref ptr :char (+ offset i))
                   (char-code (char path i))))
    (setf (cffi:mem-aref ptr :char (+ offset length)) 0)
    (values ptr (+ offset length 1))))

;;; Helper to extract address and port from sockaddr-in
(defun sockaddr-in-to-string (ptr)
  (let* ((port (htons (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-port)))
         (addr (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-addr)))
    (values (format nil "~d.~d.~d.~d"
                    (logand addr #xff)
                    (logand (ash addr -8) #xff)
                    (logand (ash addr -16) #xff)
                    (logand (ash addr -24) #xff))
            port)))

(defun ipv6-address-p (address)
  "T when ADDRESS names an IPv6 literal. A colon never appears in an IPv4
literal or a bare hostname, so its presence is the whole test."
  (not (null (and (stringp address) (find #\: address)))))

;;; Helper to create sockaddr-in6. Returns the pointer, or NIL when ADDRESS
;;; does not parse - unlike make-sockaddr-in, whose inet_addr folds failure
;;; into 255.255.255.255, this fails closed so a bad bind stays a NIL socket
;;; rather than a socket on somebody else's broadcast address.
(defun make-sockaddr-in6 (address port)
  (let ((ptr (cffi:foreign-alloc '(:struct sockaddr-in6))))
    (setf (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-family) +af-inet6+
          (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-port) (htons port)
          (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-flowinfo) 0
          (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-scope-id) 0)
    (if (= 1 (c-inet-pton +af-inet6+ address
                          (cffi:foreign-slot-pointer ptr '(:struct sockaddr-in6) 'sin6-addr)))
        ptr
        (progn (cffi:foreign-free ptr)
               nil))))

;;; Helper to extract address and port from sockaddr-in6
(defun sockaddr-in6-to-string (ptr)
  (cffi:with-foreign-object (buf :char 46)
    (let ((port (htons (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-port))))
      (if (cffi:null-pointer-p
           (c-inet-ntop +af-inet6+
                        (cffi:foreign-slot-pointer ptr '(:struct sockaddr-in6) 'sin6-addr)
                        buf 46))
          (values nil nil)
          (values (cffi:foreign-string-to-lisp buf) port)))))

;;; Family-dispatched helpers, for code that handles either address family

(defun sockaddr-family (ptr)
  "The sin_family / sin6_family of the sockaddr at PTR."
  #+(or linux win32 windows darwin)
  (cffi:mem-ref ptr :unsigned-short)
  #+(or freebsd netbsd openbsd dragonfly)
  (cffi:mem-ref ptr :unsigned-char 1))

(defun sockaddr-peer-key (ptr)
  "The (values address-key port) of the sockaddr at PTR, host order for both,
read straight from the struct so nothing is formatted.
ADDRESS-KEY is the IPv4 address as its own 32-bit slot value - a fixnum,
equal for every packet from the same peer, usable as an EQL hash key - and
NIL for other families: an IPv6 address is 128 bits with no such key, so
callers caching per-peer strings must skip it. The port is read either way,
as SOCKADDR-IN-TO-STRING reads it (HTONS undoes itself)."
  (if (= (sockaddr-family ptr) +af-inet6+)
      (values nil
              (htons (cffi:foreign-slot-value ptr '(:struct sockaddr-in6)
                                              'sin6-port)))
      (values (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-addr)
              (htons (cffi:foreign-slot-value ptr '(:struct sockaddr-in)
                                              'sin-port)))))

(defun make-sockaddr (address port)
  "A sockaddr pointer for ADDRESS:PORT in the matching family, with its length.
Returns (values ptr len); (values nil 0) when ADDRESS parses in neither
family. The caller frees the pointer."
  (if (ipv6-address-p address)
      (let ((ptr (make-sockaddr-in6 address port)))
        (if ptr
            (values ptr +sockaddr-in6-size+)
            (values nil 0)))
      (values (make-sockaddr-in address port) +sockaddr-size+)))

(defun sockaddr-to-string (ptr)
  "The (values address port) of the sockaddr at PTR, in either family."
  (if (= (sockaddr-family ptr) +af-inet6+)
      (sockaddr-in6-to-string ptr)
      (sockaddr-in-to-string ptr)))

;;; getaddrinfo, for the one thing the usual resolution path discards: the
;;; canonical name reported after following a CNAME.  BURZAY's event-loop API
;;; wraps this in a worker thread; the call itself blocks on the system
;;; resolver, exactly as ssh's resolve_canonicalize() does.

(defconstant +af-unspec+ 0)
(defconstant +ai-canonname+ 2)

;;; struct addrinfo puts ai_canonname before ai_addr on the BSDs and after
;;; it on Linux, so the slot order is the whole platform difference.  Windows
;;; uses the BSD order but SIZE_T for ai_addrlen.
#+(or win32 windows)
(cffi:defcstruct addrinfo
  (ai-flags :int)
  (ai-family :int)
  (ai-socktype :int)
  (ai-protocol :int)
  (ai-addrlen #+(or 64-bit 64-bit-target) :unsigned-long-long #-(or 64-bit 64-bit-target) :unsigned-int)
  (ai-canonname :pointer)
  (ai-addr :pointer)
  (ai-next :pointer))

#+(and (not win32) (not windows) (or darwin freebsd netbsd openbsd dragonfly))
(cffi:defcstruct addrinfo
  (ai-flags :int)
  (ai-family :int)
  (ai-socktype :int)
  (ai-protocol :int)
  (ai-addrlen :unsigned-int)
  (ai-canonname :pointer)
  (ai-addr :pointer)
  (ai-next :pointer))

#+(and (not win32) (not windows) (not (or darwin freebsd netbsd openbsd dragonfly)))
(cffi:defcstruct addrinfo
  (ai-flags :int)
  (ai-family :int)
  (ai-socktype :int)
  (ai-protocol :int)
  (ai-addrlen :unsigned-int)
  (ai-addr :pointer)
  (ai-canonname :pointer)
  (ai-next :pointer))

(defcfun ("getaddrinfo" c-getaddrinfo) :int
  (node :string) (service :pointer) (hints :pointer) (result :pointer))

(defcfun ("freeaddrinfo" c-freeaddrinfo) :void
  (result :pointer))

(defun zero-foreign-struct (ptr type)
  "Write zero bytes through PTR, the layout of TYPE."
  (dotimes (index (cffi:foreign-type-size type))
    (setf (cffi:mem-aref ptr :unsigned-char index) 0)))

(defun addrinfo-canonical-name (node)
  "NODE's ai_canonname, or NIL when the resolver reported none."
  (let ((name (cffi:foreign-slot-value node '(:struct addrinfo) 'ai-canonname)))
    (unless (cffi:null-pointer-p name)
      (cffi:foreign-string-to-lisp name))))

(defun lookup-host-canonical (host &key family)
  "Resolve HOST with the system resolver, also returning its canonical name.

FAMILY, when :INET or :INET6, restricts the answer to that address family.
Returns (values ADDRESS CANONICAL-NAME).  CANONICAL-NAME is the name
getaddrinfo obtained after following a CNAME, or NIL when it reported none.
Signals SIMPLE-ERROR when HOST does not resolve.  Blocking: BURZAY's
RESOLVE-HOST-CANONICAL runs it on a worker thread."
  ;; The resolver goes through Winsock on Windows too, so a saved program
  ;; needs it started before a name is looked up, not only before a socket.
  (ensure-winsock)
  (cffi:with-foreign-object (hints '(:struct addrinfo))
    (zero-foreign-struct hints '(:struct addrinfo))
    (setf (cffi:foreign-slot-value hints '(:struct addrinfo) 'ai-flags)
          +ai-canonname+
          (cffi:foreign-slot-value hints '(:struct addrinfo) 'ai-family)
          (case family
            (:inet +af-inet+)
            (:inet6 +af-inet6+)
            (t +af-unspec+))
          (cffi:foreign-slot-value hints '(:struct addrinfo) 'ai-socktype)
          +sock-stream+)
    (cffi:with-foreign-object (result :pointer)
      (let ((code (c-getaddrinfo host (cffi:null-pointer) hints result)))
        (when (/= code 0)
          (error 'simple-error
                 :format-control "getaddrinfo failed for ~A (~D)"
                 :format-arguments (list host code)))
        (let ((node (cffi:mem-ref result :pointer)))
          (when (cffi:null-pointer-p node)
            (error 'simple-error
                   :format-control "getaddrinfo failed for ~A (~D)"
                   :format-arguments (list host code)))
          (unwind-protect
               (multiple-value-bind (address port)
                   (sockaddr-to-string
                    (cffi:foreign-slot-value node '(:struct addrinfo) 'ai-addr))
                 (declare (ignore port))
                 (values address (addrinfo-canonical-name node)))
            (c-freeaddrinfo node)))))))

(defun lookup-host-addresses (host &key family)
  "Resolve HOST with the system resolver, returning every address.

The list holds numeric address strings in the order getaddrinfo returned
them, so a caller can try each in turn: a name that has both A and AAAA
records has two entries, and the first may be of a family the peer does not
listen on.  FAMILY, when :INET or :INET6, restricts the answer to that
address family.  Signals SIMPLE-ERROR when HOST does not resolve.  Blocking:
BURZAY's RESOLVE-HOST-ADDRESSES runs it on a worker thread."
  ;; Winsock resolves names too; a saved program must have it started here.
  (ensure-winsock)
  (cffi:with-foreign-object (hints '(:struct addrinfo))
    (zero-foreign-struct hints '(:struct addrinfo))
    (setf (cffi:foreign-slot-value hints '(:struct addrinfo) 'ai-family)
          (case family
            (:inet +af-inet+)
            (:inet6 +af-inet6+)
            (t +af-unspec+))
          (cffi:foreign-slot-value hints '(:struct addrinfo) 'ai-socktype)
          +sock-stream+)
    (cffi:with-foreign-object (result :pointer)
      (let ((code (c-getaddrinfo host (cffi:null-pointer) hints result)))
        (when (/= code 0)
          (error 'simple-error
                 :format-control "getaddrinfo failed for ~A (~D)"
                 :format-arguments (list host code)))
        (let ((head (cffi:mem-ref result :pointer))
              (addresses '()))
          (when (cffi:null-pointer-p head)
            (error 'simple-error
                   :format-control "getaddrinfo failed for ~A (~D)"
                   :format-arguments (list host code)))
          (unwind-protect
               (do ((node head (cffi:foreign-slot-value node '(:struct addrinfo)
                                                        'ai-next)))
                   ((cffi:null-pointer-p node) (nreverse addresses))
                 (multiple-value-bind (address port)
                     (sockaddr-to-string
                      (cffi:foreign-slot-value node '(:struct addrinfo) 'ai-addr))
                   (declare (ignore port))
                   (push address addresses)))
            (c-freeaddrinfo head)))))))

(defun address-literal-p (address)
  "True when ADDRESS is an IPv4 dotted quad or an IPv6 literal."
  (and (stringp address)
       (plusp (length address))
       (or (ipv6-address-p address)
           (loop for ch across address
                 always (or (digit-char-p ch) (char= ch #\.))))))

(defun resolve-bind-address (address &key family)
  "ADDRESS as a numeric string to bind, and the family it belongs to.

A literal is returned unchanged, so an ordinary bind takes exactly the path
it always did.  A name is resolved with the system resolver, restricted to
FAMILY when it is :INET or :INET6: a listener that has to honour an address
family cannot let the resolver answer with the other one.  Returns
\(values NIL NIL) when the name does not resolve."
  (cond
    ((address-literal-p address)
     (values address (if (ipv6-address-p address) :inet6 :inet)))
    (t
     (handler-case
         (multiple-value-bind (resolved canonical)
             (lookup-host-canonical address :family family)
           (declare (ignore canonical))
           (values resolved (if (ipv6-address-p resolved) :inet6 :inet)))
       (error () (values nil nil))))))

;;; Fill-in-place counterpart to make-sockaddr, for callers that keep one
;;; buffer across many sends

(defun %parse-dotted-quad (address)
  "ADDRESS as the value INET-ADDR returns for it, when ADDRESS is a strict
a.b.c.d decimal literal, or NIL - the accumulation below is inet_addr's
byte order read on this host: first octet in the low byte. Only plain
decimal parts without leading zeros qualify, for exactly those strings
decimal arithmetic and inet_aton agree byte for byte, and every other
spelling (the 127.1 shorthand, hex, octal, junk, whitespace) falls
through to inet_addr, which is the path MAKE-SOCKADDR always took for it."
  (let ((a 0) (part 0) (digits 0) (parts 0)
        (len (length address)))
    (loop for i from 0 below len
          do (let ((ch (char address i)))
               (cond ((char= ch #\.)
                      (unless (and (> digits 0) (<= part 255))
                        (return nil))
                      (setf a (logior a (ash part (* 8 parts))))
                      (incf parts)
                      (setf part 0 digits 0))
                     ((char<= #\0 ch #\9)
                      ;; A leading zero only qualifies when the zero is the
                      ;; whole part: 010 is octal to inet_aton but ten to
                      ;; us, so anything else is not ours to take.
                      (when (and (zerop digits) (char= ch #\0)
                                 (< (1+ i) len)
                                 (char/= (char address (1+ i)) #\.))
                        (return nil))
                      (setf part (+ (* part 10) (- (char-code ch) 48)))
                      (incf digits))
                     (t (return nil))))
          finally (return (when (and (= parts 3) (> digits 0) (<= part 255))
                            (logior a (ash part (* 8 parts))))))))

(defun sockaddr-fill (ptr address port)
  "Fill the sockaddr at PTR - space for a sockaddr-in6 - with ADDRESS:PORT,
returning the sockaddr's length, or 0 when ADDRESS parses in neither
family. The family, port and address bytes are the ones MAKE-SOCKADDR
would produce for every ADDRESS it accepts: a strict decimal quad is
parsed here in Lisp, with no inet_addr call and no string conversion,
while anything else falls through to the same inet_addr / inet_pton path,
shorthand forms included. PTR's storage belongs to the caller and
outlives the call; a 0 answer leaves PTR unspecified."
  (if (ipv6-address-p address)
      (progn
        (setf (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-family) +af-inet6+
              (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-port) (htons port)
              (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-flowinfo) 0
              (cffi:foreign-slot-value ptr '(:struct sockaddr-in6) 'sin6-scope-id) 0)
        (if (= 1 (c-inet-pton +af-inet6+ address
                              (cffi:foreign-slot-pointer ptr '(:struct sockaddr-in6)
                                                         'sin6-addr)))
            +sockaddr-in6-size+
            0))
      (progn
        (setf (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-family) +af-inet+
              (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-port) (htons port)
              (cffi:foreign-slot-value ptr '(:struct sockaddr-in) 'sin-addr)
              (or (%parse-dotted-quad address) (inet-addr address)))
        +sockaddr-size+)))
