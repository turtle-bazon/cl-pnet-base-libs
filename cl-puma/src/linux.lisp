(in-package #:cl-puma)

;;; Linux backend: epoll + eventfd.
;;;
;;; The event array is allocated once, eventfd wakes the loop from any thread,
;;; and the compatibility token is stored directly in epoll_event.data.

(defconstant +epollin+  #x001)
(defconstant +epollout+ #x004)
(defconstant +epollerr+ #x008)
(defconstant +epollhup+ #x010)
(defconstant +epollrdhup+ #x2000)
(defconstant +epollet+ #x80000000)

(defconstant +epoll-ctl-add+ 1)
(defconstant +epoll-ctl-del+ 2)
(defconstant +epoll-ctl-mod+ 3)

(defconstant +efd-nonblock+ #x800)

;;; Linux packs epoll_event as a 32-bit mask immediately followed by the
;;; 64-bit data union: sizeof = 12 on x86-64, not CFFI's naturally padded 16.
;;; The two 32-bit halves below give that layout; TOKEN is read and written as
;;; a single uint64 at offset 4.
(cffi:defcstruct puma-epoll-event
  (events :uint32)
  (data :uint32)
  (data-high :uint32))

(defconstant +puma-epoll-event-size+
  (cffi:foreign-type-size '(:struct puma-epoll-event)))

;;; These offsets are passed as literal numbers to CFFI:MEM-REF below rather
;;; than through these constants.  On ECL 24.5 the CFFI ECL backend's inline
;;; %MEM-REF compiler macro with a DEFCONSTANT symbol as the offset expands
;;; to ffi:c-inline with :cl-index and ECL emits a call to ecl_to_cl_index,
;;; which its headers do not declare; gcc then rejects the generated C with
;;; -Werror=implicit-function-declaration.  Literal offsets avoid that path.
(defconstant +puma-epoll-event-data-offset+ 4
  "Offset of epoll_event's data union, matching the packed kernel struct.")

(defconstant +puma-epoll-event-events-offset+ 0
  "Offset of epoll_event's events mask.")

(defcfun ("epoll_create1" c-epoll-create1) :int
  (flags :int))

(defcfun ("epoll_ctl" c-epoll-ctl) :int
  (epfd :int)
  (op :int)
  (fd :int)
  (event :pointer))

(defcfun ("epoll_wait" c-epoll-wait) :int
  (epfd :int)
  (events :pointer)
  (maxevents :int)
  (timeout-ms :int))

(defcfun ("close" c-close) :int
  (fd :int))

(defcfun ("eventfd" c-eventfd) :int
  (initval :uint)
  (flags :int))

(defcfun ("read" c-eventfd-read) :int
  (fd :int)
  (buf :pointer)
  (count :unsigned-long))

(defcfun ("write" c-eventfd-write) :int
  (fd :int)
  (buf :pointer)
  (count :unsigned-long))

(defun %die-if-negative (fd format &rest args)
  (when (< fd 0)
    (error format (apply #'format nil args)))
  fd)

(defun %puma-linux-event-ptr (puma index)
  (cffi:inc-pointer (puma-native-events puma)
                    (* index +puma-epoll-event-size+)))

(defun make-puma (&key (max-events 1024))
  "Make an epoll puma with an eventfd wake channel."
  (let ((epfd (c-epoll-create1 0))
        (wake-fd (c-eventfd 0 +efd-nonblock+)))
    (%die-if-negative epfd "puma: epoll_create1 failed: ~A"
                      (cl-pnet-sockets:c-errno))
    (%die-if-negative wake-fd "puma: eventfd failed: ~A"
                      (cl-pnet-sockets:c-errno))
    (let ((puma (%make-puma :platform :linux
                            :kernel-handle epfd
                            :wake-read-fd wake-fd
                            :wake-write-fd wake-fd
                            :max-events max-events
                            :event-count 0
                            :wake-buffer (cffi:foreign-alloc :unsigned-long :count 1))))
      ;; The wake token must be nonzero: eventfd adds this value to its
      ;; counter, and a zero write leaves the counter at zero - readable
      ;; never becomes true and the wake is lost. Foreign-alloc does not
      ;; zero memory, and fresh pages usually are zero, so an
      ;; uninitialised buffer wakes only by luck of reused heap garbage.
      ;; The buffer keeps a nonzero value for life: writes never modify
      ;; the source, and drains only store drained counters, which are
      ;; nonzero whenever the wake fd was reported readable.
      (setf (cffi:mem-ref (puma-wake-buffer puma) :uint64) 1)
      (puma-alloc-events puma '(:struct puma-epoll-event) max-events)
      (multiple-value-bind (ok errno)
          (puma-add-socket puma wake-fd wake-fd +puma-readable+)
        (unless ok
          (destroy-puma puma)
          (error "puma: could not register eventfd wake channel: ~A" errno)))
      puma)))

(defun destroy-puma (puma)
  "Close descriptors and free native buffers."
  (let ((events (puma-native-events puma))
        (wake-buffer (puma-wake-buffer puma)))
    (when events
      (cffi:foreign-free events)
      (setf (puma-native-events puma) nil))
    (when wake-buffer
      (cffi:foreign-free wake-buffer)
      (setf (puma-wake-buffer puma) nil))
    (let ((fd (puma-wake-read-fd puma)))
      (when (>= fd 0)
        (c-close fd)
        (setf (puma-wake-read-fd puma) -1
              (puma-wake-write-fd puma) -1)))
    (let ((epfd (puma-kernel-handle puma)))
      (when (>= epfd 0)
        (c-close epfd)
        (setf (puma-kernel-handle puma) -1)))))
(defun %puma-interest-mask (interest)
  (logior (if (logtest interest +puma-readable+) +epollin+ 0)
          (if (logtest interest +puma-writable+) +epollout+ 0)))

(defun %puma-events-mask (revents)
  (logior (if (logtest revents +epollin+) +puma-readable+ 0)
          (if (logtest revents +epollout+) +puma-writable+ 0)
          (if (logtest revents +epollerr+) +puma-error+ 0)
          (if (logtest revents +epollhup+) +puma-hangup+ 0)
          (if (logtest revents +epollrdhup+) +puma-eof+ 0)))

(defun puma-add-socket (puma fd token events)
  (declare (type cl-puma:puma puma)
           (type fixnum fd token)
           (type (integer 0 #.most-positive-fixnum) events))
  "Add FD with TOKEN and cl-puma interest EVENTS to PUMA."
  (cffi:with-foreign-object (event '(:struct puma-epoll-event))
    (setf (cffi:mem-ref event :uint32 0)
          (%puma-interest-mask events)
          (cffi:mem-ref event :uint64 4)
          token)
    (let ((ok (c-epoll-ctl (puma-kernel-handle puma) +epoll-ctl-add+ fd event)))
      (if (zerop ok)
          (values t 0)
          (values nil (cl-pnet-sockets:c-errno))))))

(defun puma-modify-socket (puma fd token events)
  (declare (type cl-puma:puma puma)
           (type fixnum fd token)
           (type (integer 0 #.most-positive-fixnum) events))
  "Replace FD's registered interest."
  (cffi:with-foreign-object (event '(:struct puma-epoll-event))
    (setf (cffi:mem-ref event :uint32 0)
          (%puma-interest-mask events)
          (cffi:mem-ref event :uint64 4)
          token)
    (let ((ok (c-epoll-ctl (puma-kernel-handle puma) +epoll-ctl-mod+ fd event)))
      (if (zerop ok)
          (values t 0)
          (values nil (cl-pnet-sockets:c-errno))))))

(defun puma-remove-socket (puma fd)
  "Remove FD from PUMA."
  (let ((ok (c-epoll-ctl (puma-kernel-handle puma) +epoll-ctl-del+ fd (cffi:null-pointer))))
    (if (zerop ok)
        (values t 0)
        (values nil (cl-pnet-sockets:c-errno)))))

(defun puma-poll (puma timeout-ms)
  (declare (type cl-puma:puma puma)
           (type (integer -1) timeout-ms))
  "Poll for at most TIMEOUT-MS milliseconds; infinite when negative."
  (let ((n (c-epoll-wait (puma-kernel-handle puma)
                         (puma-native-events puma)
                         (puma-max-events puma)
                         timeout-ms)))
    (setf (puma-event-count puma) n)
    n))

(defun puma-event-token (puma index)
  (declare (type cl-puma:puma puma)
           (type fixnum index))
  "TOKEN registered for event INDEX."
  (declare (ignore puma))
  (cffi:mem-ref (%puma-linux-event-ptr puma index)
                :uint64
                4))

(defun puma-event-revents (puma index)
  (declare (type cl-puma:puma puma)
           (type fixnum index))
  "cl-puma readiness mask for event INDEX."
  (%puma-events-mask
   (cffi:mem-ref (%puma-linux-event-ptr puma index)
                 :uint32
                 0)))

(defun puma-wake (puma)
  "Wake a polling puma from any thread."
  (let ((written (c-eventfd-write (puma-wake-write-fd puma)
                                  (puma-wake-buffer puma)
                                  8)))
    (when (= written 8)
      t)))

(defun puma-drain-wake (puma)
  "Drain one eventfd wake token, if present."
  (let ((read (c-eventfd-read (puma-wake-read-fd puma)
                              (puma-wake-buffer puma)
                              8)))
    (when (= read 8)
      t)))
