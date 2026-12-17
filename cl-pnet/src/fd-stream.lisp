(in-package #:cl-pnet)

;;; Binary stream wrapping a raw file descriptor for CL stream protocol and CFFI interop

(defclass fd-stream (trivial-gray-streams:fundamental-binary-input-stream
                     trivial-gray-streams:fundamental-binary-output-stream)
  ((fd :initarg :fd :accessor fd-stream-fd)
   (read-buf :initform (make-array 4096 :element-type '(unsigned-byte 8))
             :accessor fd-stream-read-buf)
   (read-buf-pos :initform 0 :accessor fd-stream-read-buf-pos)
   (read-buf-len :initform 0 :accessor fd-stream-read-buf-len)))

(defmethod stream-element-type ((stream fd-stream))
  '(unsigned-byte 8))

(defmethod stream-read-byte ((stream fd-stream))
  (when (>= (fd-stream-read-buf-pos stream)
            (fd-stream-read-buf-len stream))
    (let ((buf-len (length (fd-stream-read-buf stream))))
      (cffi:with-foreign-object (fbuf :unsigned-char buf-len)
        (let ((n (cl-pnet-sockets:c-recv (fd-stream-fd stream)
                                         fbuf buf-len 0)))
          (if (and n (> n 0))
              (progn
                (dotimes (i n)
                  (setf (aref (fd-stream-read-buf stream) i)
                        (cffi:mem-aref fbuf :unsigned-char i)))
                (setf (fd-stream-read-buf-pos stream) 0
                      (fd-stream-read-buf-len stream) n))
              (return-from stream-read-byte nil))))))
  (let ((byte (aref (fd-stream-read-buf stream)
                    (fd-stream-read-buf-pos stream))))
    (incf (fd-stream-read-buf-pos stream))
    byte))

(defmethod stream-read-sequence ((stream fd-stream) sequence start end &key)
  (let ((pos start))
    (loop while (< pos end)
          do (let ((byte (stream-read-byte stream)))
               (unless byte
                 (return-from stream-read-sequence (- pos start)))
               (setf (aref sequence pos) byte)
               (incf pos)))
    (- pos start)))

(defmethod stream-write-byte ((stream fd-stream) byte)
  (cffi:with-foreign-object (fbuf :unsigned-char 1)
    (setf (cffi:mem-aref fbuf :unsigned-char 0) byte)
    (cl-pnet-sockets:c-send (fd-stream-fd stream) fbuf 1
                            cl-pnet-sockets:+msg-nosignal+))
  byte)

(defmethod stream-write-sequence ((stream fd-stream) sequence start end &key)
  (let* ((len (- end start)))
    (cffi:with-foreign-object (buf :unsigned-char len)
      (dotimes (i len)
        (setf (cffi:mem-aref buf :unsigned-char i) (aref sequence (+ start i))))
      (cl-pnet-sockets:c-send (fd-stream-fd stream) buf len
                              cl-pnet-sockets:+msg-nosignal+))
    sequence))

(defmethod stream-clear-input ((stream fd-stream))
  (setf (fd-stream-read-buf-pos stream) 0
        (fd-stream-read-buf-len stream) 0)
  nil)

(defmethod stream-clear-output ((stream fd-stream))
  nil)

(defmethod stream-force-output ((stream fd-stream))
  nil)

(defmethod stream-finish-output ((stream fd-stream))
  nil)

(defmethod stream-listen ((stream fd-stream))
  (or (< (fd-stream-read-buf-pos stream)
         (fd-stream-read-buf-len stream))
      (cffi:with-foreign-object (fbuf :unsigned-char 1)
        (let ((n (cl-pnet-sockets:c-recv (fd-stream-fd stream)
                                         fbuf 1
                                         (logior cl-pnet-sockets:+msg-peek+
                                                 cl-pnet-sockets:+msg-dontwait+))))
          (when (= n 1)
            (setf (aref (fd-stream-read-buf stream) 0)
                  (cffi:mem-aref fbuf :unsigned-char 0))
            (setf (fd-stream-read-buf-pos stream) 0
                  (fd-stream-read-buf-len stream) 1))
          (= n 1)))))

(defmethod stream-file-position ((stream fd-stream) &optional position)
  (declare (ignore position))
  nil)

(defun make-fd-stream (fd)
  "Create a binary stream wrapping raw FD for TLS handshake.

The caller must ensure the descriptor is not also read by the event loop
while this stream is active: wrapping a loop-owned descriptor puts two
readers on one socket - the loop's watcher and this stream's blocking
c-recv. Safe when the caller has taken the fd out of the loop (the loop is
single-threaded and the caller runs inside its callback, so no concurrent
epoll dispatch can interleave), and closes the fd when done."
  (when (fd-loop-owned-p fd)
    (error "make-fd-stream: fd ~D is owned by the ~A event loop; wrap only descriptors the loop does not own." fd *backend*))
  (make-instance 'fd-stream :fd fd))
