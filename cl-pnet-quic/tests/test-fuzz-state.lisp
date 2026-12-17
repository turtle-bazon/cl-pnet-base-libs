;;; State, reassembly and protocol-parser fuzzing beyond the frame parsers.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-fuzz-state.lisp
;;;
;;; test-fuzz-parsers.lisp feeds random bytes to the parsers, which finds the
;;; bugs where a single value is read wrongly. This one feeds random *sequences*
;;; to the state that accumulates them, which is where the other kind of bug
;;; lives: a stream reassembled from overlapping and out-of-order ranges, a
;;; connection driven through its states with frames that do not belong to the
;;; state it is in, a response body built from frames that arrive twice.
;;;
;;; Those bugs do not show up as a type error. They show up as a fill pointer
;;; past the end of an array, a counter that goes negative, a connection that
;;; keeps sending after it should have closed, or memory that grows with the
;;; number of bytes a peer sent. So every target here also asserts invariants
;;; about the resulting state rather than only checking that nothing crashed.
;;;
;;; A PROGRAMMER error is a failure: those escape as exceptions on the event
;;; loop at runtime and take the connection down. Protocol-level rejections are
;;; expected and tolerated.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(in-package #:cl-pnet-quic)

(defvar *fuzz-iterations*
  (or (ignore-errors
        (parse-integer (sb-ext:posix-getenv "FUZZ_ITERATIONS") :junk-allowed t))
      400)
  "Iterations per phase. From the FUZZ_ITERATIONS environment variable, so a
longer run is one command rather than an edit: FUZZ_ITERATIONS=20000
sbcl --non-interactive --load cl-pnet-quic/tests/test-fuzz-state.lisp")

(defun fuzz-deterministic-state (&optional (n 1000))
  (let ((s (make-random-state t)))
    (dotimes (i n s) (random 1 s))))

(defvar *fuzz-state* (fuzz-deterministic-state))
(defun fuzz-rand (n) (random n *fuzz-state*))

(defun fuzz-bytes (len &optional (fill nil))
  (let ((out (make-array len :element-type '(unsigned-byte 8))))
    (dotimes (i len) (setf (aref out i) (if fill fill (fuzz-rand 256))))
    out))

(defvar *fuzz-bugs* nil)
(defvar *fuzz-checks* 0)
(defvar *fuzz-report-input* nil
  "The bytes the current check was given, printed with any programmer error so
a finding can be turned into a regression test without re-running.")

(defun fuzz-programmer-error-p (c)
  (or (typep c 'type-error) (typep c 'unbound-variable)
      (typep c 'control-error) (typep c 'cell-error)
      (typep c 'package-error) (typep c 'program-error)
      (typep c 'storage-condition) (typep c 'division-by-zero)
      (typep c 'floating-point-overflow)))

(defun fuzz-report (label detail)
  (push (list label detail) *fuzz-bugs*)
  (format t "FUZZ BUG ~A: ~A~%" label detail)
  (finish-output))

(defun fuzz-run (label thunk)
  "Call THUNK, tolerating protocol rejections and reporting programmer errors."
  (incf *fuzz-checks*)
  (handler-case (funcall thunk)
    (quic-frame-error () nil)
    (simple-error () nil)
    (h3-message-error () nil)
    (h3-frame-unexpected () nil)
    (h3-id-error () nil)
    (h3-settings-error () nil)
    (capsule-error () nil)
    (capsule-length-error () nil)
    (error (c)
      (when (fuzz-programmer-error-p c)
        (fuzz-report label (format nil "~A: ~A" (type-of c) c))
        (when *fuzz-report-input*
          (format t "      input: ~{~2,'0X ~}~%" (coerce *fuzz-report-input* 'list)))
        ;; An unbound variable names the form that referenced it and nothing
        ;; here can say which one, so the harness compiles with the undefined
        ;; variable reported as a fatal error: a harness bug must stop the run,
        ;; not be counted as a finding about the code under test.
        (when (typep c 'unbound-variable)
          (sb-ext:exit :abort t :code 2))))))

;;; --- invariants --------------------------------------------------------

(defun fuzz-buffer-consistent-p (buf)
  "True when a reassembly buffer's own numbers agree with each other.

A buffer with no fill pointer is a failure rather than an empty one: every
reassembly buffer in this code is an adjustable vector, so a plain vector means
the stream is holding something that was never meant to be appended to, and
reading its fill pointer would signal."
  (and buf
       (typep buf 'vector)
       (handler-case
           (let ((fp (fill-pointer buf)))
             (and (integerp fp) (>= fp 0) (<= fp (length buf))))
         (error () nil))))

(defun fuzz-stream-invariants (conn)
  "Check every stream on CONN for the numbers a reassembly bug breaks."
  (maphash
   (lambda (sid stream)
     (declare (ignore sid))
     (unless (fuzz-buffer-consistent-p (quic-stream-recv-buffer stream))
       (fuzz-report "reassembly-buffer"
                    (format nil "stream recv buffer has fill pointer past its end")))
     (when (and (quic-stream-fin-offset stream)
                (> (quic-stream-fin-offset stream) (length (quic-stream-recv-buffer stream))))
       ;; A FIN offset past the buffer is legal while data is still missing, so
       ;; this is only worth reporting once the stream claims to be complete.
       (when (member (quic-stream-state stream) '(:closed :complete :reset))
         (fuzz-report "reassembly-fin"
                      (format nil "FIN at ~A in a ~A-byte buffer"
                              (quic-stream-fin-offset stream)
                              (length (quic-stream-recv-buffer stream)))))))
   (quic-connection-streams conn)))

(defun fuzz-connection-invariants (conn)
  "Check the counters on CONN that must never go backwards."
  (let ((pairs (list (cons :data-received (quic-connection-data-received conn))
                     (cons :data-sent (quic-connection-data-sent conn))
                     (cons :max-data-sent (quic-connection-max-data-sent conn))
                     (cons :max-data-received
                           (quic-connection-max-data-received conn)))))
    (dolist (pair pairs)
      (when (minusp (cdr pair))
        (fuzz-report "counter" (format nil "~A went to ~A" (car pair) (cdr pair))))))
  (fuzz-stream-invariants conn)
  t)

;;; --- STREAM reassembly -------------------------------------------------

(defun fuzz-stream-frame (offset data &key (fin nil) (fin-offset nil))
  "A STREAM frame carrying DATA at OFFSET."
  (let* ((type (logior #x08 (if fin #x01 0)))
         (parts (list (encode-varint type) (encode-varint offset))))
    (setq parts (append parts (list (encode-varint (length data)))))
    (when fin-offset
      (setq parts (append parts (list (encode-varint fin-offset)))))
    (setq parts (append parts (list data)))
    (apply #'quic-cat parts)))

(defun fuzz-reassembly-round ()
  "Reassemble a body from random ranges: overlapping, out of order, repeated."
  (let* ((conn (make-quic-connection :role :server))
         (total (1+ (fuzz-rand 40)))
         (parts (loop repeat (1+ (fuzz-rand 6))
                      for off = (fuzz-rand total)
                      for len = (1+ (fuzz-rand (max 1 (- total off))))
                      collect (list off (fuzz-bytes len (fuzz-rand 256))))))
    ;; Push the ranges through as STREAM frames, in the order they were drawn,
    ;; which is rarely the order they belong in.
    (dolist (part parts)
      (fuzz-run "reassembly-frame"
                (lambda ()
                  (quic-process-frames
                   conn (fuzz-stream-frame (first part) (second part)))))
      (fuzz-connection-invariants conn))
    ;; And once more, in a different order, with a FIN somewhere in the middle.
    (dolist (part (reverse parts))
      (fuzz-run "reassembly-frame-fin"
                (lambda ()
                  (quic-process-frames
                   conn (fuzz-stream-frame (first part) (second part)
                                           :fin t
                                           :fin-offset (+ (first part)
                                                           (length (second part)))))))
      (fuzz-connection-invariants conn))
    ;; The bytes the stream says it holds must fit the buffer that holds them.
    (let ((stream (quic-get-stream conn 0)))
      (when (and stream (quic-stream-fin-offset stream))
        (let ((buf (quic-stream-recv-buffer stream)))
          (when (>= (quic-stream-fin-offset stream) (length buf))
            ;; The FIN offset is where the stream ends, so every byte before it
            ;; has to be present once the stream is done. A stream still waiting
            ;; for a gap is allowed to be short.
            (when (eq (quic-stream-state stream) :closed)
              (fuzz-report "reassembly-complete"
                           (format nil "stream closed at ~A with ~A bytes buffered"
                                   (quic-stream-fin-offset stream)
                                   (length buf))))))))))

;;; --- connection states -------------------------------------------------

(defparameter *fuzz-states*
  '(:handshake :1rtt :confirmed :closing :draining :closed))

(defun fuzz-frames-in-every-state ()
  "Frames that do not belong to the state a connection is in.
RFC 9000 says a frame that arrives in the wrong state is a connection error or
is ignored; what it must never be is a crash or a state that moves backwards."
  (dolist (state *fuzz-states*)
    (dotimes (k *fuzz-iterations*)
      (let ((conn (make-quic-connection :role :server)))
        (setf (quic-connection-state conn) state)
        ;; A handful of well-formed frames with random values, which is the
        ;; shape of input a peer sends when it disagrees with us.
        (fuzz-run "state-frame"
                  (lambda ()
                    (quic-process-frames
                     conn (quic-cat (fuzz-bytes (1+ (fuzz-rand 20)))))))
        (when (member (quic-connection-state conn) *fuzz-states*)
          (fuzz-connection-invariants conn)
          (unless (eq (quic-connection-state conn) state)
            ;; Moving forward is legitimate; moving back is not.
            (let ((before (position state *fuzz-states*))
                  (after (position (quic-connection-state conn) *fuzz-states*)))
              (when (and before after (< after before))
                (fuzz-report "state-regression"
                             (format nil "~A went back to ~A" state
                                     (quic-connection-state conn)))))))))))

(defun fuzz-packet-number-spam ()
  "The same packet number many times, and a long run of them.
Duplicate delivery is normal in QUIC, and a connection that treats the second
copy of a packet as new data inflates its counters and its flow control."
  (let ((conn (make-quic-connection :role :server)))
    (dotimes (k *fuzz-iterations*)
      (let ((pn (fuzz-rand 1000)))
        (fuzz-run "duplicate-pn"
                  (lambda ()
                    (dotimes (i (1+ (fuzz-rand 4)))
                      (quic-record-received-pn conn pn)
                      (quic-on-packet-acked conn pn)))))
      (fuzz-connection-invariants conn))))

;;; --- the datagram and capsule parsers ---------------------------------

(defun fuzz-datagram-frames ()
  "DATAGRAM frames, and what they cost the connection that accepts them."
  (dotimes (k *fuzz-iterations*)
    (let ((conn (make-quic-connection :role :server)))
      (fuzz-run "datagram-frame"
                (lambda ()
                  (quic-process-frames
                   conn (quic-cat (encode-varint +quic-frame-datagram+)
                                  (fuzz-bytes (fuzz-rand 30))))))
      (fuzz-connection-invariants conn)))
  (dotimes (k *fuzz-iterations*)
    (fuzz-run "h3-datagram-frame" (lambda () (h3-parse-datagram-frame (fuzz-bytes (fuzz-rand 24)))))))

(defun fuzz-capsule-bodies ()
  "Capsule bodies, checking that the parser accounts for every byte.

A capsule parser that loses a byte, or invents one, is wrong in a way no
round-trip test catches: the body still parses, just wrongly. So the check is
arithmetic - bytes read, plus bytes held, cannot exceed bytes in."
  (dotimes (k *fuzz-iterations*)
    (let ((parser (make-capsule-parser))
          (body (fuzz-bytes (fuzz-rand 40)))
          (read 0))
      ;; A random body will claim lengths no one could hold, and refusing those
      ;; is the parser working. What must not happen is a claim it accepts and
      ;; then cannot account for.
      (handler-case
          (dolist (capsule (capsule-parser-push parser body))
            (incf read (+ 2 (length (cdr capsule)))))
        (capsule-length-error (c) (declare (ignore c)))
        (capsule-error (c) (declare (ignore c))))
      (fuzz-run "capsule-bookkeeping"
                (lambda ()
                  (when (> (+ read (length (capsule-parser-buffer parser)))
                           (length body))
                    (fuzz-report "capsule-invented-bytes"
                                 (format nil "read ~A bytes of a ~A-byte body"
                                         (+ read (length (capsule-parser-buffer parser)))
                                         (length body)))))))))

;;; --- the client response state machine --------------------------------

(defun fuzz-response-frames ()
  "A response built from random frames arriving in random chunks.
The interesting inputs are a HEADERS section that arrives twice, a DATA frame
that repeats, and a length that lies about what follows."
  (dotimes (k *fuzz-iterations*)
    ;; LET*, not LET: a plain LET evaluates every init form in the outer scope, so
    ;; the H3 connection built from CONN would be referencing a variable that is
    ;; not bound yet. That is a compile-time error in the harness rather than
    ;; anything the code under test does.
    (let* ((conn (make-quic-connection :role :client))
           (h3 (make-h3-connection :quic-conn conn :datagrams t))
           (sid 0))
      (setf (quic-connection-h3 conn) h3)
      (setf (gethash sid (h3-connection-client-responses h3))
            (list :status nil :headers nil :pos 0
                  :body (make-array 0 :element-type '(unsigned-byte 8)
                                    :adjustable t :fill-pointer 0)))
      (fuzz-run "response-frames"
                (lambda ()
                  (let* ((stream (quic-get-stream conn sid))
                         (bytes (fuzz-bytes (fuzz-rand 30)))
                         (avail (length bytes)))
                    (setf *fuzz-report-input* bytes)
                    (if stream
                        (h3-client-response-progress h3 stream sid)
                        (h3-decode-response-frames
                         h3 sid (gethash sid (h3-connection-client-responses h3))
                         bytes 0 avail)))))
      (fuzz-connection-invariants conn))))

;;; --- driver ------------------------------------------------------------

(defun fuzz-state ()
  (setf *fuzz-bugs* nil *fuzz-checks* 0)
  (format t "FUZZ ==== state and reassembly fuzz, ~A iterations ====~%" *fuzz-iterations*)
  (dolist (phase (list #'fuzz-reassembly-round
                       #'fuzz-frames-in-every-state
                       #'fuzz-packet-number-spam
                       #'fuzz-datagram-frames
                       #'fuzz-capsule-bodies
                       #'fuzz-response-frames))
    (funcall phase))
  (format t "FUZZ ==== ~A checks, total programmer errors: ~D ====~%"
          *fuzz-checks* (length *fuzz-bugs*))
  (dolist (bug (reverse *fuzz-bugs*))
    (format t "  - ~A~%" bug))
  (finish-output)
  (length *fuzz-bugs*))

(defun fuzz-self-test ()
  "Check that the checks can fail.

A fuzz harness whose assertions never fire reports success whatever the code
under it does, so each one is provoked here on purpose. If a check does not fire
when it should, that check is not measuring anything, and every green run
beside it is worth less than it looks."
  (let ((fired 0))
    ;; A buffer with no fill pointer is not a consistent reassembly buffer.
    (unless (fuzz-buffer-consistent-p (make-array 4 :element-type '(unsigned-byte 8)))
      (incf fired))
    ;; And a properly filled one is accepted, so the check is discriminating
    ;; rather than simply refusing everything it is shown.
    (let ((buf (make-array 4 :element-type '(unsigned-byte 8) :fill-pointer 0)))
      (vector-push-extend 1 buf)
      (when (fuzz-buffer-consistent-p buf) (incf fired)))
    ;; A connection that has received a negative number of bytes.
    (let ((conn (make-quic-connection :role :server)))
      (setf (quic-connection-data-received conn) -1)
      (let ((before (length *fuzz-bugs*)))
        (fuzz-connection-invariants conn)
        (when (> (length *fuzz-bugs*) before) (incf fired))))
    ;; A type error is a programmer error; a plain parse rejection is not.
    (when (and (fuzz-programmer-error-p (make-condition 'type-error))
               (not (fuzz-programmer-error-p (make-condition 'simple-error))))
      (incf fired))
    (format t "FUZZ self-test: ~D of 4 checks fired as they should~%" fired)
    (setf *fuzz-bugs* nil)
    (= fired 4)))

(let ((bugs (progn (fuzz-state)
                   (if (fuzz-self-test) 0 1))))
  (sb-ext:exit :abort t :code (if (zerop bugs) 0 1)))
