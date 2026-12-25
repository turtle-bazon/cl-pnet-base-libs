(in-package #:cl-puma)

;;; Windows backend: select()-based readiness multiplexer.

;;; Winsock bindings and WSAStartup live in cl-pnet-sockets.  Reuse them
;;; instead of declaring a second set of :int socket functions here:
;;; SOCKET is pointer-sized on 64-bit Windows, and a 32-bit declaration
;;; truncates both handles and INVALID_SOCKET.

(defconstant +fd-set-capacity+ 4096)
(defconstant +fd-array-offset+
  ;; Winsock FD_SET is { u_int fd_count; SOCKET fd_array[]; }.  SOCKET is
  ;; pointer-sized (UINT_PTR), so the array starts at offset 8 on 64-bit
  ;; Windows and offset 4 on 32-bit; compute it from the shared type.
  (let ((alignment (cffi:foreign-type-alignment 'cl-pnet-sockets:pnet-socket)))
    (* alignment (ceiling 4 alignment))))
(defconstant +fd-set-size+
  (+ +fd-array-offset+
     (* +fd-set-capacity+
        (cffi:foreign-type-size 'cl-pnet-sockets:pnet-socket))))
(defconstant +infinite+ #xFFFFFFFF)

(defun %fd-set-count (fdset) (cffi:mem-ref fdset :unsigned-int 0))
(defun %fd-zero (fdset) (setf (cffi:mem-ref fdset :unsigned-int 0) 0))
(defun %fd-offset (index)
  (+ +fd-array-offset+
     (* index (cffi:foreign-type-size 'cl-pnet-sockets:pnet-socket))))
(defun %fd-set (fdset fd)
  (let ((count (%fd-set-count fdset)))
    (when (< count +fd-set-capacity+)
      (setf (cffi:mem-ref fdset 'cl-pnet-sockets:pnet-socket (%fd-offset count))
            fd)
      (setf (cffi:mem-ref fdset :unsigned-int 0) (1+ count)))))
(defun %fd-isset (fdset fd)
  (let ((count (%fd-set-count fdset)))
    (dotimes (i count nil)
      (when (= (cffi:mem-ref fdset 'cl-pnet-sockets:pnet-socket (%fd-offset i))
               fd)
        (return t)))))

(cffi:defcstruct timeval
  (tv-sec :long)
  (tv-usec :long))

(defcfun ("select" c-select) :int
  (nfds :int) (readfds :pointer) (writefds :pointer) (exceptfds :pointer) (timeout :pointer))

(defun %ntohs (value)
  (logior (ash (logand value #xff) 8)
          (ash (logand value #xff00) -8)))

(defparameter *puma-registrations* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))
(defparameter *puma-events* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))
(defparameter *puma-wake-ports* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))

;;; The wake channel is a UDP socket bound to an ephemeral loopback port and
;;; registered for reading.  A datagram to it makes select return, so a timer
;;; armed - or a loop stopped - from another thread takes effect at once.
;;; Binding port 0 and asking the kernel what it got keeps two loops in one
;;; process from colliding on a fixed port.
(defun make-puma (&key (max-events 1024))
  (let* ((wake-sock (cl-pnet-sockets:c-socket
                     cl-pnet-sockets:+af-inet+
                     cl-pnet-sockets:+sock-dgram+
                     cl-pnet-sockets:+ipproto-udp+))
         (wake-valid (cl-pnet-sockets:socket-valid-p wake-sock))
         (wake-port
           (when wake-valid
             (cffi:with-foreign-object (addr :unsigned-char 16)
               (setf (cffi:mem-ref addr :unsigned-short 0) cl-pnet-sockets:+af-inet+
                     (cffi:mem-ref addr :unsigned-short 2) 0
                     (cffi:mem-ref addr :unsigned-int 4) #x0100007F)
               (when (zerop (cl-pnet-sockets:c-bind wake-sock addr 16))
                 (cffi:with-foreign-object (len :int)
                   (setf (cffi:mem-ref len :int) 16)
                   (when (zerop (cl-pnet-sockets:c-getsockname wake-sock addr len))
                     (%ntohs (cffi:mem-ref addr :unsigned-short 2))))))))
         (wake-ready
           ;; Non-blocking: DRAIN-WAKE reads until the queue is empty.
           ;; A socket that failed to bind, report its port, or turn
           ;; non-blocking is closed here rather than leaked while PUMA
           ;; stores -1.
           (and wake-valid wake-port
                (zerop (cl-pnet-sockets:set-nonblocking wake-sock)))))
    (when (and wake-valid (not wake-ready))
      (cl-pnet-sockets:c-close wake-sock))
    (when wake-ready
      (setf (gethash wake-sock *puma-wake-ports*) wake-port))
    (let ((puma (%make-puma :platform :windows
                            :kernel-handle 1
                            :wake-read-fd (if wake-ready wake-sock -1)
                            :wake-write-fd (if wake-ready wake-sock -1)
                            :max-events max-events
                            :event-count 0)))
      (when wake-ready
        (push (list wake-sock +puma-readable+)
              (gethash puma *puma-registrations*)))
      puma)))

(defun destroy-puma (puma)
  (let ((wake (puma-wake-read-fd puma)))
    (when (cl-pnet-sockets:socket-valid-p wake)
      (remhash wake *puma-wake-ports*)
      (cl-pnet-sockets:c-close wake)))
  (remhash puma *puma-registrations*)
  (remhash puma *puma-events*)
  t)

(defun puma-add-socket (puma fd token events)
  (declare (ignore token))
  (push (list fd events) (gethash puma *puma-registrations*))
  ;; select() builds its descriptor sets from *PUMA-REGISTRATIONS* on the
  ;; loop thread, so adding a socket from another thread must wake a sleeping
  ;; poll; the new descriptor is otherwise not watched until the next timer
  ;; or unrelated event (seen on Windows as fresh connections stalling until
  ;; their request timeout).
  (puma-wake puma)
  (values t 0))

(defun puma-modify-socket (puma fd token events)
  (declare (ignore token))
  ;; ASSOC's :KEY is applied to the item, not to the alist elements: with
  ;; :KEY #'FIRST the call was (FIRST FD), a type error on every change of
  ;; interest.  The car of each registration is already the fd.
  (let ((reg (assoc fd (gethash puma *puma-registrations*))))
    (when reg (setf (second reg) events)))
  ;; An interest change (for example arming writes on a connection whose
  ;; read interest was registered) also has to wake select to rebuild its
  ;; sets, since the kernel does not see the new interest until then.
  (puma-wake puma)
  (values t 0))

(defun puma-remove-socket (puma fd)
  (setf (gethash puma *puma-registrations*)
        (remove fd (gethash puma *puma-registrations*) :key #'first))
  (values t 0))

(defun puma-poll (puma timeout-ms)
  (when (null puma) (return-from puma-poll 0))
  (when (< timeout-ms 0) (setf timeout-ms 10))
  (let ((readfds (cffi:foreign-alloc :char :count +fd-set-size+))
        (writefds (cffi:foreign-alloc :char :count +fd-set-size+))
        (exceptfds (cffi:foreign-alloc :char :count +fd-set-size+))
        (timeout-ptr (cffi:foreign-alloc '(:struct timeval))))
    (unwind-protect
         (progn
           (%fd-zero readfds)
           (%fd-zero writefds)
           (%fd-zero exceptfds)
           (setf (cffi:foreign-slot-value timeout-ptr '(:struct timeval) 'tv-sec)
                 (floor timeout-ms 1000)
                 (cffi:foreign-slot-value timeout-ptr '(:struct timeval) 'tv-usec)
                 (* (mod timeout-ms 1000) 1000))
           ;; Watch only what each descriptor asked for.  Putting every
           ;; socket in writefds made select return at once for any writable
           ;; socket - the loop never slept, the very fault the empty-queue
           ;; path avoids on epoll - and it reported writable events to a
           ;; caller that had restored read-only interest.  Errors are the
           ;; exception: select reports failed connects and OOB data in
           ;; exceptfds whatever the interest, and they matter anyway.
           (dolist (reg (gethash puma *puma-registrations*))
             (let ((fd (first reg))
                   (interest (second reg)))
               (when (logtest +puma-readable+ interest)
                 (%fd-set readfds fd))
               (when (logtest +puma-writable+ interest)
                 (%fd-set writefds fd))
               (%fd-set exceptfds fd)))
           (let ((n (c-select 0 readfds writefds exceptfds timeout-ptr)))
             (when (< n 0) (setf n 0))
             (let ((evs nil))
               (dolist (reg (gethash puma *puma-registrations*))
                 (let ((fd (first reg))
                       (interest (second reg)))
                   (let ((revents 0))
                     (when (%fd-isset readfds fd)
                       (setf revents (logior revents +puma-readable+)))
                     (when (%fd-isset writefds fd)
                       (setf revents (logior revents +puma-writable+)))
                     (when (%fd-isset exceptfds fd)
                       (setf revents (logior revents +puma-error+)))
                     (when (plusp revents)
                       (push (cons fd revents) evs)))))
               (setf evs (nreverse evs))
               (setf (gethash puma *puma-events*) evs)
               (setf (puma-event-count puma) (length evs))
               (length evs))))
      (cffi:foreign-free readfds)
      (cffi:foreign-free writefds)
      (cffi:foreign-free exceptfds)
      (cffi:foreign-free timeout-ptr))))

(defun puma-event-token (puma index)
  (let ((evs (gethash puma *puma-events*)))
    (if (and evs (< index (length evs)))
        (car (nth index evs))
        0)))

(defun puma-event-revents (puma index)
  (let ((evs (gethash puma *puma-events*)))
    (if (and evs (< index (length evs)))
        (cdr (nth index evs))
        0)))

(defun puma-event-bytes-transferred (puma index)
  (declare (ignore puma index))
  0)

(defun puma-event-overlapped (puma index)
  (declare (ignore puma index))
  nil)

(defun puma-wake (puma)
  "Wake a polling puma from any thread."
  (when puma
    (let* ((sock (puma-wake-write-fd puma))
           (port (and (cl-pnet-sockets:socket-valid-p sock)
                      (gethash sock *puma-wake-ports*))))
      (when port
        (cffi:with-foreign-object (addr :unsigned-char 16)
          (setf (cffi:mem-ref addr :unsigned-short 0) cl-pnet-sockets:+af-inet+
                (cffi:mem-ref addr :unsigned-short 2) (cl-pnet-sockets:htons port)
                (cffi:mem-ref addr :unsigned-int 4) #x0100007F)
          (cffi:with-foreign-object (byte :unsigned-char)
            (setf (cffi:mem-ref byte :unsigned-char) 1)
            (cl-pnet-sockets:c-sendto sock byte 1 0 addr 16))))))
  t)

(defun puma-drain-wake (puma)
  "Read every queued wake datagram; the socket is non-blocking."
  (when puma
    (let ((sock (puma-wake-read-fd puma)))
      (when (cl-pnet-sockets:socket-valid-p sock)
        (cffi:with-foreign-object (buf :unsigned-char 64)
          (loop while (> (cl-pnet-sockets:c-recv sock buf 64 0) 0))))))
  nil)

(defun puma-register-signal (puma signal)
  (declare (ignore puma signal))
  (values nil 95))

(defun puma-event-signal (puma index)
  (declare (ignore puma index))
  nil)