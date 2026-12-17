(in-package #:cl-puma)

;;; Windows backend: select()-based readiness multiplexer.

(cffi:define-foreign-library puma-ws2-32
  (:windows "ws2_32.dll"))
(cffi:use-foreign-library puma-ws2-32)

(cffi:define-foreign-library puma-kernel32
  (:windows "kernel32.dll"))
(cffi:use-foreign-library puma-kernel32)

(defcfun ("WSAStartup" c-wsa-startup) :int
  (wVersionRequested :unsigned-short)
  (lpWSAData :pointer))
(defcfun ("WSACleanup" c-wsa-cleanup) :int)
(cffi:with-foreign-object (data :unsigned-char 512)
  (c-wsa-startup #x0202 data))

(defconstant +fd-set-capacity+ 4096)
(defconstant +fd-array-offset+ 8)
(defconstant +fd-set-size+ (+ +fd-array-offset+ (* +fd-set-capacity+ 8)))
(defconstant +infinite+ #xFFFFFFFF)

(defun %fd-set-count (fdset) (cffi:mem-ref fdset :unsigned-int 0))
(defun %fd-zero (fdset) (setf (cffi:mem-ref fdset :unsigned-int 0) 0))
(defun %fd-set (fdset fd)
  (let ((count (%fd-set-count fdset)))
    (when (< count +fd-set-capacity+)
      (setf (cffi:mem-ref fdset :unsigned-long-long (+ +fd-array-offset+ (* count 8))) fd)
      (setf (cffi:mem-ref fdset :unsigned-int 0) (1+ count)))))
(defun %fd-isset (fdset fd)
  (let ((count (%fd-set-count fdset)))
    (dotimes (i count nil)
      (when (= (cffi:mem-ref fdset :unsigned-long-long (+ +fd-array-offset+ (* i 8))) fd)
        (return t)))))

(cffi:defcstruct timeval
  (tv-sec :long)
  (tv-usec :long))

(defcfun ("select" c-select) :int
  (nfds :int) (readfds :pointer) (writefds :pointer) (exceptfds :pointer) (timeout :pointer))

(defcfun ("socket" c-socket) :int (domain :int) (type :int) (protocol :int))
(defcfun ("bind" c-bind) :int (fd :int) (addr :pointer) (len :unsigned-int))
(defcfun ("closesocket" c-closesocket) :int (fd :int))
(defcfun ("send" c-send) :int (fd :int) (buf :pointer) (len :unsigned-int) (flags :int))
(defcfun ("recv" c-recv) :int (fd :int) (buf :pointer) (len :unsigned-int) (flags :int))
(defcfun ("sendto" c-sendto) :int (fd :int) (buf :pointer) (len :unsigned-int) (flags :int) (dest :pointer) (addrlen :unsigned-int))
(defcfun ("htons" htons) :unsigned-short (hostshort :unsigned-short))
(defcfun ("ntohs" ntohs) :unsigned-short (netshort :unsigned-short))
(defcfun ("getsockname" c-getsockname) :int
  (fd :int) (name :pointer) (namelen :pointer))

(defconstant +af-inet+ 2)
(defconstant +sock-dgram+ 2)

(defparameter *puma-registrations* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))
(defparameter *puma-events* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))
(defparameter *puma-wake-ports* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t))

;;; The wake channel is a UDP socket bound to an ephemeral loopback port and
;;; registered for reading.  A datagram to it makes select return, so a timer
;;; armed - or a loop stopped - from another thread takes effect at once.
;;; Binding port 0 and asking the kernel what it got keeps two loops in one
;;; process from colliding on a fixed port.
(defun make-puma (&key (max-events 1024))
  (let* ((wake-sock (c-socket +af-inet+ +sock-dgram+ 17))
         (wake-port
           (when (>= wake-sock 0)
             (cffi:with-foreign-object (addr :unsigned-char 16)
               (setf (cffi:mem-ref addr :unsigned-short 0) +af-inet+
                     (cffi:mem-ref addr :unsigned-short 2) 0
                     (cffi:mem-ref addr :unsigned-int 4) #x0100007F)
               (when (zerop (c-bind wake-sock addr 16))
                 (cffi:with-foreign-object (len :int)
                   (setf (cffi:mem-ref len :int) 16)
                   (when (zerop (c-getsockname wake-sock addr len))
                     (ntohs (cffi:mem-ref addr :unsigned-short 2)))))))))
    (when (and wake-port (>= wake-sock 0))
      (setf (gethash wake-sock *puma-wake-ports*) wake-port)
      ;; Non-blocking: DRAIN-WAKE reads until the queue is empty.
      (cffi:with-foreign-object (mode :unsigned-long)
        (setf (cffi:mem-ref mode :unsigned-long) 1)
        (cffi:foreign-funcall "ioctlsocket" :int wake-sock
                              :unsigned-int #x8004667E :pointer mode :int)))
    (let ((puma (%make-puma :platform :windows
                            :kernel-handle 1
                            :wake-read-fd (if wake-port wake-sock -1)
                            :wake-write-fd (if wake-port wake-sock -1)
                            :max-events max-events
                            :event-count 0)))
      (when wake-port
        (push (list wake-sock +puma-readable+)
              (gethash puma *puma-registrations*)))
      puma)))

(defun destroy-puma (puma)
  (let ((wake (puma-wake-read-fd puma)))
    (when (and wake (>= wake 0))
      (remhash wake *puma-wake-ports*)
      (c-closesocket wake)))
  (remhash puma *puma-registrations*)
  (remhash puma *puma-events*)
  t)

(defun puma-add-socket (puma fd token events)
  (declare (ignore token))
  (push (list fd events) (gethash puma *puma-registrations*))
  (values t 0))

(defun puma-modify-socket (puma fd token events)
  (declare (ignore token))
  ;; ASSOC's :KEY is applied to the item, not to the alist elements: with
  ;; :KEY #'FIRST the call was (FIRST FD), a type error on every change of
  ;; interest.  The car of each registration is already the fd.
  (let ((reg (assoc fd (gethash puma *puma-registrations*))))
    (when reg (setf (second reg) events)))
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
        (timeout-ptr (if (>= timeout-ms 0)
                         (cffi:foreign-alloc :unsigned-char :count 8)
                         (cffi:null-pointer))))
    (unwind-protect
         (progn
           (%fd-zero readfds)
           (%fd-zero writefds)
           (%fd-zero exceptfds)
           (unless (cffi:null-pointer-p timeout-ptr)
             (setf (cffi:mem-ref timeout-ptr :long 0) (floor timeout-ms 1000)
                   (cffi:mem-ref timeout-ptr :long 4) (* (mod timeout-ms 1000) 1000)))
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
      (unless (cffi:null-pointer-p timeout-ptr) (cffi:foreign-free timeout-ptr)))))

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
           (port (and (integerp sock) (>= sock 0)
                      (gethash sock *puma-wake-ports*))))
      (when port
        (cffi:with-foreign-object (addr :unsigned-char 16)
          (setf (cffi:mem-ref addr :unsigned-short 0) +af-inet+
                (cffi:mem-ref addr :unsigned-short 2) (htons port)
                (cffi:mem-ref addr :unsigned-int 4) #x0100007F)
          (cffi:with-foreign-object (byte :unsigned-char)
            (setf (cffi:mem-ref byte :unsigned-char) 1)
            (c-sendto sock byte 1 0 addr 16))))))
  t)

(defun puma-drain-wake (puma)
  "Read every queued wake datagram; the socket is non-blocking."
  (when puma
    (let ((sock (puma-wake-read-fd puma)))
      (when (and (integerp sock) (>= sock 0))
        (cffi:with-foreign-object (buf :unsigned-char 64)
          (loop while (> (c-recv sock buf 64 0) 0))))))
  nil)

(defun puma-register-signal (puma signal)
  (declare (ignore puma signal))
  (values nil 95))

(defun puma-event-signal (puma index)
  (declare (ignore puma index))
  nil)