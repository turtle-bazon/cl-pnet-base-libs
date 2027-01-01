(in-package #:cl-puma/tests)

;;; Puma adapter internals.
;;;
;;; CL-PNET-SUITE tests the facade: send, receive, close, callback shapes.
;;; These tests reach into CL-PNET's puma adapter - its write-queue cell
;;; layout, its interest bookkeeping and its dispatch error report - so they
;;; belong to the backend, not to the facade suite.  They run only when the
;;; puma backend is compiled in, which is also the only time the adapter
;;; exists.

(def-suite cl-puma
  :description "Internals of the puma backend adapter")

(in-suite cl-puma)

(test a-puma-write-queue-cell-ends-in-nil
  "The puma write queue's last cell has NIL as its successor, not (NIL).

Each cell is (ENTRY . NEXT-CELL), and TRY-FLUSH-PUMA-WRITE-QUEUE takes (CDR
CELL) as the next cell. Built as (LIST ENTRY NIL) the last cell's successor
was the one-element list (NIL): the flush left that phantom cell as the queue,
so a piece queued from the write callback was linked onto the old, detached
chain and never sent. The body pump then waited for its ON-WRITE until the
peer closed - a large body stalled once the socket buffer filled.

Two appends are enough: the second is reachable from the first, and the
second's successor is the end of the queue."
  (let* ((handle (cl-pnet::make-puma-connection-handle :fd -1))
         (a (make-array 1 :element-type '(unsigned-byte 8)))
         (b (make-array 1 :element-type '(unsigned-byte 8))))
    (cl-pnet::%puma-queue-append handle a 0 1 nil nil)
    (cl-pnet::%puma-queue-append handle b 0 1 nil nil)
    (let ((queue (cl-pnet::puma-connection-handle-write-queue handle)))
      (is (eq (first (car queue)) a) "the first cell does not hold the first entry")
      (is (eq (first (car (cdr queue))) b)
          "the second cell is not reached through the first cell's CDR")
      (is (eq (cl-pnet::puma-connection-handle-write-queue-tail handle) (cdr queue))
          "the tail is not the last cell")
      (is (null (cdr (cdr queue)))
          "the last cell's successor is ~S, not NIL - a phantom cell"
          (cdr (cdr queue))))))

(test puma-error-line-is-elided-in-the-middle
  "One frame can print a connection with its whole receive buffer. The report
keeps the head and the tail of that line and elides the middle, so the frame
name and the argument's shape stay readable without the zeros."
  (let* ((line (concatenate 'string "head-"
                            (make-string 1000 :initial-element #\0)
                            "-tail"))
         (elided (cl-pnet::%elide-middle line 40)))
    (is (<= (length elided) 40))
    (is (search "head-" elided))
    (is (search "-tail" elided))
    (is (search "..." elided))
    (is (not (search (make-string 20 :initial-element #\0) elided)))
    ;; A line that fits is returned untouched.
    (is (string= line (cl-pnet::%elide-middle line 10000)))))

(test puma-error-report-keeps-the-head-and-the-tail
  "A report is capped, and the cap elides the middle rather than the end, so
both the frame nearest the failure and the frame nearest the loop survive."
  (let* ((lines (loop for i below 100 collect (format nil "frame-~D" i)))
         (capped (cl-pnet::%cap-lines lines 25)))
    (is (= 25 (length capped)))
    (is (string= "frame-0" (first capped)))
    (is (string= "frame-99" (car (last capped))))
    (is (search "76 lines omitted"
                (find-if (lambda (line) (search "omitted" line)) capped)))
    ;; Nothing is dropped when the report already fits.
    (is (equal lines (cl-pnet::%cap-lines lines 1000)))))

(test puma-error-report-is-bounded-and-elided
  "An arity slip printed the whole connection, receive buffer included. The
report now has a line budget and a width budget, and elides the middle of
both so the failing call and the loop frame both survive."
  (let* ((big (concatenate 'string
                           "HEAD" (make-string 100000 :initial-element #\x)
                           "TAIL"))
         (condition (make-condition 'simple-error
                                    :format-control "invalid number of arguments: ~A"
                                    :format-arguments (list big)))
         (lines (let ((cl-pnet::*puma-error-max-lines* 25)
                      (cl-pnet::*puma-error-max-line-length* 200))
                  (cl-pnet::%puma-error-report-lines condition))))
    (is (<= (length lines) 25))
    (is (every (lambda (line) (<= (length line) 200)) lines))
    (is (search "invalid number of arguments:" (first lines)))
    (is (search "HEAD" (first lines)))
    (is (search "TAIL" (first lines)))
    (is (search "..." (first lines)))))

(test puma-error-report-writes-one-event
  "The report reaches *ERROR-OUTPUT* as the same text the budget produced."
  (let* ((condition (make-condition 'simple-error
                                    :format-control "invalid number of arguments: ~A"
                                    :format-arguments (list 1)))
         (expected (cl-pnet::%puma-error-report-lines condition))
         (output (with-output-to-string (s)
                   (let ((*error-output* s))
                     (cl-pnet::%report-puma-dispatch-error condition)))))
    (is (search "cl-pnet puma socket error: invalid number of arguments: 1"
                output))
    (is (= (length expected)
           (count #\Newline output)))))

(test puma-empty-write-queue-drops-writable-interest
  "A writable registration with nothing queued turns itself off.

Every streaming reply used to leave EPOLLOUT armed after the queue drained,
so the loop thread never slept: each wait returned at once with nothing to
send.  The empty-queue path in TRY-FLUSH-PUMA-WRITE-QUEUE must restore the
read-only interest."
  (let* ((observed nil)
         (listener (cl-pnet:make-tcp-listener "127.0.0.1" 0))
         (client (cl-pnet:make-tcp-connection
                  "127.0.0.1" (cl-pnet:listener-bound-port listener)
                  :on-connect
                  (lambda (connection)
                    (let* ((handle (cl-pnet::connection-handle connection))
                           (fd (cl-pnet::puma-connection-handle-fd handle))
                           (puma (cl-pnet::ensure-puma)))
                      (labels ((writable-p ()
                                 (let ((count (cl-puma:puma-poll puma 0))
                                       (seen nil))
                                   (dotimes (index count seen)
                                     (when (and
                                            (= fd (cl-puma:puma-event-token
                                                   puma index))
                                            (logtest
                                             cl-puma:+puma-writable+
                                             (cl-puma:puma-event-revents
                                              puma index)))
                                       (setf seen t))))))
                        ;; Arm writing the way a queued send does, then make
                        ;; sure the kernel really reports it.
                        (cl-puma:puma-modify-socket
                         puma fd fd (cl-pnet::puma-interest t t))
                        (let ((before (writable-p)))
                          (cl-pnet::try-flush-puma-write-queue fd)
                          (setf observed (list :before before
                                               :after (writable-p))))))
                    (cl-pnet:event-loop-stop)))))
    (unwind-protect
         (progn
           (cl-pnet:event-loop-run)
           (is (eq t (getf observed :before))
               "the writable registration was not visible to epoll")
           (is (null (getf observed :after))
               "an empty write queue stayed registered for writing"))
      (cl-pnet:close-connection client)
      (cl-pnet:close-listener listener)
      (cl-pnet:drain-close-callbacks))))

(test a-read-callback-can-replace-its-connection
  "Closing a connection from its EOF callback and opening another keeps the new one.

The EOF read callback can close its own connection, freeing the descriptor,
and open its replacement before returning to dispatch. The descriptor number
is reused. Dispatch then handled the old event's HUP by closing the handle
now registered for that number, silently killing the replacement, whose
connect callback never ran. Retry code does exactly this replacement."
  (let ((drop-listener
          (cl-pnet:make-tcp-listener
           "127.0.0.1" 0
           :on-accept (lambda (conn) (cl-pnet:close-connection conn))))
        (echo-listener
          (cl-pnet:make-tcp-listener
           "127.0.0.1" 0
           :read-cb (lambda (conn data)
                      (when data (cl-pnet:send-data conn data)))))
        (old nil)
        (new nil)
        (received nil)
        (eof-seen nil)
        (timed-out nil)
        (timer nil))
    (unwind-protect
         (progn
           (setf old
                 (cl-pnet:make-tcp-connection
                  "127.0.0.1" (cl-pnet:listener-bound-port drop-listener)
                  :on-connect
                  (lambda (conn)
                    (setf old conn)
                    ;; An unread request left behind when the server closes is
                    ;; what makes the close an RST, so the client's event also
                    ;; reports HUP.  That is what a retrying proxy sends.
                    (cl-pnet:send-data conn #(1 2 3 4))
                    (setf timer
                          (cl-pnet:timer-start
                           2.0 0
                           (lambda ()
                             (setf timed-out t)
                             (cl-pnet:event-loop-stop)))))
                  :read-cb
                  (lambda (data)
                    (when (and (null data) (not eof-seen))
                      (setf eof-seen t)
                      (cl-pnet:close-connection old)
                      (setf new
                            (cl-pnet:make-tcp-connection
                             "127.0.0.1"
                             (cl-pnet:listener-bound-port echo-listener)
                             :on-connect
                             (lambda (conn)
                               (cl-pnet:send-data conn #(111 107)))
                             :read-cb
                             (lambda (reply)
                               (when reply
                                 (setf received (copy-seq reply))
                                 (cl-pnet:event-loop-stop)))))))))
           (cl-pnet:event-loop-run)
           (is (eq t eof-seen) "the first connection never saw its end of file")
           (is (not timed-out)
               "the replacement connection did not answer before the deadline")
           (is (equalp received #(111 107))
               "the replacement connection received ~S" received)
           (is (and new (not (cl-pnet:connection-closed new)))
               "the replacement connection was closed under it"))
      (when timer (cl-pnet:timer-stop timer))
      (when old (cl-pnet:close-connection old))
      (when new (cl-pnet:close-connection new))
      (cl-pnet:close-listener drop-listener)
      (cl-pnet:close-listener echo-listener)
      (cl-pnet:drain-close-callbacks))))

#+(or win32 windows mswindows mingw32 mingw64
      bsd freebsd darwin netbsd openbsd)
(test puma-add-socket-wakes-poll
  "Registering a socket from another thread interrupts a sleeping poll.

The Windows select backend rebuilds its descriptor sets on the loop thread
only when the poll starts, and kqueue changes from another thread need not
wake a blocked kevent.  Without an explicit wake, a newly registered socket
is not watched until an unrelated timer or event wakes the loop."
  (let* ((puma (cl-puma:make-puma))
         (sock (cl-pnet-sockets:c-socket
                cl-pnet-sockets:+af-inet+
                cl-pnet-sockets:+sock-dgram+
                cl-pnet-sockets:+ipproto-udp+))
         (result :unfinished)
         (thread nil))
    (unwind-protect
         (progn
           (is (cl-pnet-sockets:socket-valid-p sock)
               "could not create the socket to register")
           (setf thread
                 (bt:make-thread
                  (lambda ()
                    (setf result (cl-puma:puma-poll puma 2000)))))
           ;; Give the poll thread time to enter the kernel wait.
           (sleep 0.15)
           (let ((start (get-internal-real-time)))
             (cl-puma:puma-add-socket puma sock sock cl-puma:+puma-readable+)
             (bt:join-thread thread)
             (let ((elapsed (/ (- (get-internal-real-time) start)
                               internal-time-units-per-second)))
               (is (< elapsed 1.0)
                   "a sleeping poll took ~,3Fs after another thread registered a socket"
                   elapsed)
               (is (>= result 1)
                   "the poll reported ~S events after the wake" result))))
      (when (and thread (bt:thread-alive-p thread))
        (cl-puma:puma-wake puma)
        (bt:join-thread thread))
      (cl-puma:destroy-puma puma)
      (when (cl-pnet-sockets:socket-valid-p sock)
        (cl-pnet-sockets:c-close sock)))))

(test puma-udp-send-buffer-stays-on-the-handle
  "A UDP socket keeps one send buffer, on its puma handle, until it is closed.

The buffer used to be stored with GETF on the fresh plist every SEND-TO call
received: SETF of a new key put it in that call's own variable, so the
connection never saw it and each datagram leaked another 65535 octets."
  (let* ((sock (cl-pnet:make-udp-socket "127.0.0.1" 0))
         (handle (and sock (getf (cl-pnet::connection-handle sock) :handle))))
    (is (not (null sock)) "could not make a UDP socket")
    (unwind-protect
         (progn
           (is (typep handle 'cl-pnet::puma-udp-handle))
           (is (null (cl-pnet::puma-udp-handle-send-buf handle))
               "a fresh socket already has a send buffer")
           (let ((target (list :address "127.0.0.1"
                               :port (cl-pnet:socket-bound-port sock))))
             (is (cl-pnet:send-to sock (vector 1) target))
             (let ((buf (cl-pnet::puma-udp-handle-send-buf handle)))
               (is (not (null buf))
                   "SEND-TO did not store its buffer on the handle")
               (is (cl-pnet:send-to sock (vector 2) target))
               (is (eql buf (cl-pnet::puma-udp-handle-send-buf handle))
                   "the second SEND-TO allocated another buffer"))))
      (when sock
        (cl-pnet:close-udp-socket sock)
        (cl-pnet:drain-close-callbacks)
        (is (null (cl-pnet::puma-udp-handle-send-buf handle))
            "close did not free the send buffer")))))

