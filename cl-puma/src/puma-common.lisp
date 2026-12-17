(in-package #:cl-puma)

;;; Platform-independent cl-puma state.
;;;
;;; A puma owns one kernel multiplexer handle, one wake channel, and one
;;; reusable native event array. Everything else is per platform:
;;;
;;;   Linux   epoll + eventfd
;;;   BSD     kqueue + pipe
;;;   Windows IOCP + PostQueuedCompletionStatus
;;;
;;; The native event array is allocated once, so polling does not allocate.
;;; Tokens are CFFI-sized unsigned integers; cl-pnet stores descriptor numbers
;;; there, but completion keys work too.

(defconstant +puma-readable+ #x0001)
(defconstant +puma-writable+ #x0002)
(defconstant +puma-error+    #x0004)
(defconstant +puma-hangup+   #x0008)
(defconstant +puma-eof+      #x0010)
(defconstant +puma-infinite+ -1)

(defstruct (puma (:constructor %make-puma))
  "One cl-puma multiplexer."
  (platform :unsupported
            :type (member :linux :bsd :windows))
  ;; epfd, kqueue fd, or IOCP HANDLE truncated to a fixnum.
  (kernel-handle 0 :type fixnum)
  ;; eventfd, pipe read end, or -1 on IOCP.
  (wake-read-fd -1 :type fixnum)
  ;; eventfd write echo, pipe write end, or -1 on IOCP.
  (wake-write-fd -1 :type fixnum)
  (max-events 1024 :type fixnum)
  event-count
  (native-events nil)
  (native-event-size 0 :type fixnum)
  (native-event-type nil)
  timer-storage
  wake-buffer)

(defun event-count (puma)
  "Events delivered by the last puma-poll call."
  (puma-event-count puma))

(defun puma-alloc-events (puma type count)
  "Allocate the reusable native event array for PUMA."
  (setf (puma-native-event-type puma) type
        (puma-native-event-size puma) (cffi:foreign-type-size type)
        (puma-native-events puma) (cffi:foreign-alloc type :count count))
  (puma-native-events puma))
