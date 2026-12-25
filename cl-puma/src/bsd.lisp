(in-package #:cl-puma)

;;; BSD/macOS backend: kqueue + pipe.
;;;
;;; kqueue gives the one-syscall readiness design Linux gets from epoll. It has
;;; no eventfd, so the wake channel is a nonblocking pipe registered for
;;; readability. Signal filters live in the same kqueue and use the signal
;;; number as their event token.

(defconstant +ev-add+     #x0001)
(defconstant +ev-delete+  #x0002)
(defconstant +ev-enable+  #x0004)
(defconstant +ev-disable+ #x0008)
(defconstant +ev-error+   #x4000)
(defconstant +ev-eof+     #x8000)

(defconstant +evfilt-read+   -1)
(defconstant +evfilt-write+  -2)
(defconstant +evfilt-signal+ -6)

(defconstant +f-getfl+ 3)
(defconstant +f-setfl+ 4)
(defconstant +o-nonblock+ #x4)

(defcfun ("kqueue" c-kqueue) :int)

(defcfun ("close" c-close) :int
  (fd :int))

(defcfun ("pipe" c-pipe) :int
  (fds :pointer))

(defcfun ("fcntl" c-fcntl) :int
  (fd :int)
  (cmd :int)
  (arg :int))

(defcfun ("read" c-pipe-read) :int
  (fd :int)
  (buf :pointer)
  (count :unsigned-long))

(defcfun ("write" c-pipe-write) :int
  (fd :int)
  (buf :pointer)
  (count :unsigned-long))

(cffi:defcstruct kqueue-event
  (ident :uint64)
  (filter :int16)
  (flags :uint16)
  (fflags :uint32)
  (data :int64)
  (udata :pointer)
  ;; FreeBSD extended struct kevent with ext[4] (64 bytes total).  Darwin
  ;; and the other BSDs use the 32-byte classic layout.
  #+freebsd
  (ext :uint64 :count 4))

(defconstant +kqueue-event-size+
  (cffi:foreign-type-size '(:struct kqueue-event)))

(defcfun ("kevent" c-kevent) :int
  (kq :int)
  (changelist :pointer)
  (nchanges :int)
  (eventlist :pointer)
  (nevents :int)
  (timeout :pointer))

(cffi:defcstruct kqueue-timespec
  (tv-sec :int64)
  (tv-nsec :int64))

(defconstant +kqueue-timespec-size+
  (cffi:foreign-type-size '(:struct kqueue-timespec)))

(defun %set-nonblocking (fd)
  (let ((flags (c-fcntl fd +f-getfl+ 0)))
    (unless (>= flags 0)
      (return-from %set-nonblocking nil))
    (let ((ok (c-fcntl fd +f-setfl+ (logior flags +o-nonblock+))))
      (when (< ok 0) nil))))

(defun %puma-bsd-event-ptr (puma index)
  (cffi:inc-pointer (puma-native-events puma)
                    (* index +kqueue-event-size+)))

(defun %kevent-ident (puma index)
  (cffi:mem-ref (%puma-bsd-event-ptr puma index)
                :uint64
                (cffi:foreign-slot-offset '(:struct kqueue-event) 'ident)))

(defun %kevent-filter (puma index)
  (cffi:mem-ref (%puma-bsd-event-ptr puma index)
                :int16
                (cffi:foreign-slot-offset '(:struct kqueue-event) 'filter)))

(defun %kevent-flags (puma index)
  (cffi:mem-ref (%puma-bsd-event-ptr puma index)
                :uint16
                (cffi:foreign-slot-offset '(:struct kqueue-event) 'flags)))

(defun %make-kevent-entry (ident filter flags token)
  (let ((entry (cffi:foreign-alloc '(:struct kqueue-event))))
    (setf (cffi:foreign-slot-value entry '(:struct kqueue-event) 'ident) ident
          (cffi:foreign-slot-value entry '(:struct kqueue-event) 'filter) filter
          (cffi:foreign-slot-value entry '(:struct kqueue-event) 'flags) flags
          (cffi:foreign-slot-value entry '(:struct kqueue-event) 'fflags) 0
          (cffi:foreign-slot-value entry '(:struct kqueue-event) 'data) 0
          (cffi:foreign-slot-value entry '(:struct kqueue-event) 'udata)
          (cffi:make-pointer token))
    #+freebsd
    (dotimes (i 4)
      (setf (cffi:mem-aref (cffi:foreign-slot-pointer entry '(:struct kqueue-event) 'ext) :uint64 i) 0))
    entry))

(defun %free-kevent-entry (entry)
  (when entry
    (cffi:foreign-free entry)))

(defun %copy-kevent-entry (src dest)
  (setf (cffi:foreign-slot-value dest '(:struct kqueue-event) 'ident)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'ident)
        (cffi:foreign-slot-value dest '(:struct kqueue-event) 'filter)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'filter)
        (cffi:foreign-slot-value dest '(:struct kqueue-event) 'flags)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'flags)
        (cffi:foreign-slot-value dest '(:struct kqueue-event) 'fflags)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'fflags)
        (cffi:foreign-slot-value dest '(:struct kqueue-event) 'data)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'data)
        (cffi:foreign-slot-value dest '(:struct kqueue-event) 'udata)
        (cffi:foreign-slot-value src '(:struct kqueue-event) 'udata))
  #+freebsd
  (dotimes (i 4)
    (setf (cffi:mem-aref (cffi:foreign-slot-pointer dest '(:struct kqueue-event) 'ext) :uint64 i)
          (cffi:mem-aref (cffi:foreign-slot-pointer src '(:struct kqueue-event) 'ext) :uint64 i)))
  dest)

(defun %apply-kevent-changes (puma changes)
  "Apply a list of allocated kevent entries and free them. Returns (values ok errno).

This is the single owner of CHANGES; callers must not free them again."
  (let* ((count (length changes))
         (array (when (plusp count)
                  (cffi:foreign-alloc '(:struct kqueue-event) :count count))))
    (unless (plusp count)
      (return-from %apply-kevent-changes (values t 0)))
    (unwind-protect
         (progn
           (loop for entry in changes
                 for i from 0
                 do (%copy-kevent-entry
                     entry
                     (cffi:inc-pointer array (* i +kqueue-event-size+))))
           (let ((result (c-kevent (puma-kernel-handle puma)
                                   array count
                                   (cffi:null-pointer) 0
                                   (cffi:null-pointer))))
             (if (zerop result)
                 (values t 0)
                 (values nil (cl-pnet-sockets:c-errno)))))
      (cffi:foreign-free array))
    (map nil #'%free-kevent-entry changes)
    (values t 0)))

(defun %puma-interest-changes (fd token events &key modify)
  "Build kqueue changes for a requested interest set."
  (let ((entries nil))
    (when modify
      (push (%make-kevent-entry fd +evfilt-read+ +ev-delete+ token) entries)
      (push (%make-kevent-entry fd +evfilt-write+ +ev-delete+ token) entries))
    (when (logtest events +puma-readable+)
      (push (%make-kevent-entry fd +evfilt-read+
                                (logior +ev-add+ +ev-enable+)
                                token)
            entries))
    (when (logtest events +puma-writable+)
      (push (%make-kevent-entry fd +evfilt-write+
                                (logior +ev-add+ +ev-enable+)
                                token)
            entries))
    (nreverse entries)))

(defun make-puma (&key (max-events 1024))
  "Make a kqueue puma with a nonblocking pipe wake channel."
  (let ((kq (c-kqueue)))
    (when (< kq 0)
      (error "puma: kqueue failed: ~A" (cl-pnet-sockets:c-errno)))
    (let ((pipe (cffi:foreign-alloc :int :count 2)))
      (unwind-protect
           (cond
             ((/= (c-pipe pipe) 0)
              (c-close kq)
              (error "puma: pipe failed: ~A" (cl-pnet-sockets:c-errno)))
             (t
              (let ((read-fd (cffi:mem-aref pipe :int 0))
                    (write-fd (cffi:mem-aref pipe :int 1)))
                (%set-nonblocking read-fd)
                (%set-nonblocking write-fd)
                (let ((puma (%make-puma :platform :bsd
                                        :kernel-handle kq
                                        :wake-read-fd read-fd
                                        :wake-write-fd write-fd
                                        :max-events max-events
                                        :event-count 0
                                        :wake-buffer (cffi:foreign-alloc
                                                      :char :count 256)
                                        :timer-storage (cffi:foreign-alloc
                                                        '(:struct kqueue-timespec)))))
                  (puma-alloc-events puma '(:struct kqueue-event) max-events)
                  (multiple-value-bind (ok errno)
                      (puma-add-socket puma read-fd read-fd +puma-readable+)
                    (unless ok
                      (destroy-puma puma)
                      (error "puma: could not register pipe wake channel: ~A" errno)))
                  puma))))
        (cffi:foreign-free pipe)))))

(defun destroy-puma (puma)
  "Close descriptors and free native buffers."
  (let ((events (puma-native-events puma))
        (wake-buffer (puma-wake-buffer puma))
        (timer-storage (puma-timer-storage puma)))
    (when events
      (cffi:foreign-free events)
      (setf (puma-native-events puma) nil))
    (when wake-buffer
      (cffi:foreign-free wake-buffer)
      (setf (puma-wake-buffer puma) nil))
    (when timer-storage
      (cffi:foreign-free timer-storage)
      (setf (puma-timer-storage puma) nil))
    (let ((fd (puma-wake-read-fd puma)))
      (when (>= fd 0)
        (c-close fd)
        (let ((wfd (puma-wake-write-fd puma)))
          (when (and (>= wfd 0) (/= wfd fd))
            (c-close wfd)))
        (setf (puma-wake-read-fd puma) -1
              (puma-wake-write-fd puma) -1)))
    (let ((kq (puma-kernel-handle puma)))
      (when (>= kq 0)
        (c-close kq)
        (setf (puma-kernel-handle puma) -1)))))

(defun puma-add-socket (puma fd token events)
  "Register FD with TOKEN and cl-puma interest EVENTS."
  (let ((changes (%puma-interest-changes fd token events :modify nil)))
    (multiple-value-prog1 (%apply-kevent-changes puma changes)
      ;; kqueue changes made by another thread do not necessarily wake a
      ;; blocked kevent(), so the loop has to be told explicitly to re-poll
      ;; with the new registration.
      (puma-wake puma))))

(defun %puma-delete-filter (puma fd token filter)
  "Delete FILTER from FD, ignoring ENOENT.  One syscall per filter.

FreeBSD stops processing a changelist at the first failing entry: deleting
a filter that was never registered (-1, ENOENT) would otherwise swallow the
EV_ADD that follows it, leaving the descriptor unwatched.  Issuing each
delete on its own makes a missing filter harmless."
  (let ((entry (%make-kevent-entry fd filter +ev-delete+ token)))
    (%apply-kevent-changes puma (list entry))))

(defun puma-modify-socket (puma fd token events)
  "Replace FD's interest set by deleting and re-adding its filters."
  (%puma-delete-filter puma fd token +evfilt-read+)
  (%puma-delete-filter puma fd token +evfilt-write+)
  (let ((changes (%puma-interest-changes fd token events :modify nil)))
    (multiple-value-prog1 (%apply-kevent-changes puma changes)
      ;; As in PUMA-ADD-SOCKET: a thread changing interest may not be the
      ;; loop thread waiting in kevent().
      (puma-wake puma))))

(defun puma-remove-socket (puma fd)
  "Delete both read and write registrations for FD."
  (%puma-delete-filter puma fd fd +evfilt-read+)
  (%puma-delete-filter puma fd fd +evfilt-write+))

(defun %puma-timespec (puma timeout-ms)
  "Return CFFI pointer for TIMEOUT-MS, or null for infinite."
  (if (< timeout-ms 0)
      (cffi:null-pointer)
      (let ((seconds (floor timeout-ms 1000))
            (nanoseconds (* (mod timeout-ms 1000) 1000000)))
        (setf (cffi:foreign-slot-value (puma-timer-storage puma)
                                       '(:struct kqueue-timespec)
                                       'tv-sec)
              seconds
              (cffi:foreign-slot-value (puma-timer-storage puma)
                                       '(:struct kqueue-timespec)
                                       'tv-nsec)
              nanoseconds)
        (puma-timer-storage puma))))

(defun puma-poll (puma timeout-ms)
  "Wait for at most TIMEOUT-MS milliseconds; infinite when negative."
  (let ((n (c-kevent (puma-kernel-handle puma)
                     (cffi:null-pointer) 0
                     (puma-native-events puma)
                     (puma-max-events puma)
                     (%puma-timespec puma timeout-ms))))
    (when (< n 0)
      ;; EINTR is the only expected failure; report no events rather than
      ;; leaving a negative count for callers that may index with it.
      (setf n 0))
    (setf (puma-event-count puma) n)
    n))

(defun puma-event-token (puma index)
  "TOKEN registered for event INDEX."
  (cffi:pointer-address
   (cffi:mem-ref (%puma-bsd-event-ptr puma index)
                 :pointer
                 (cffi:foreign-slot-offset '(:struct kqueue-event) 'udata))))

(defun puma-event-revents (puma index)
  "cl-puma readiness mask for event INDEX."
  (let ((filter (%kevent-filter puma index))
        (flags (%kevent-flags puma index))
        (mask 0))
    (when (= filter +evfilt-read+)
      (setf mask (logior mask +puma-readable+)))
    (when (= filter +evfilt-write+)
      (setf mask (logior mask +puma-writable+)))
    (when (logtest flags +ev-error+)
      (setf mask (logior mask +puma-error+)))
    (when (logtest flags +ev-eof+)
      (setf mask (logior mask +puma-eof+)))
    mask))

(defun puma-wake (puma)
  "Wake a polling puma from any thread."
  (let ((written (c-pipe-write (puma-wake-write-fd puma)
                               (puma-wake-buffer puma)
                               1)))
    (when (= written 1)
      t)))

(defun puma-drain-wake (puma)
  "Drain every queued pipe wake token."
  (let ((drained nil)
        (fd (puma-wake-read-fd puma)))
    (loop for read = (c-pipe-read fd (puma-wake-buffer puma) 256)
          while (> read 0)
          do (setf drained t))
    drained))

(defun puma-register-signal (puma signal)
  "Register SIGNAL with kqueue. Returns (values ok errno)."
  (let ((entry (%make-kevent-entry signal +evfilt-signal+
                                   (logior +ev-add+ +ev-enable+)
                                   signal)))
    (%apply-kevent-changes puma (list entry))))

(defun puma-event-signal (puma index)
  "Signal number when event INDEX is a signal event, else NIL."
  (when (= (%kevent-filter puma index) +evfilt-signal+)
    (%kevent-ident puma index)))
