;;; Deterministic parser fuzzing for the QUIC/H3 wire parsers.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-fuzz-parsers.lisp
;;;
;;; Feeds random, truncated and mutated inputs to every wire parser and
;;; flags PROGRAMMER errors (type errors, unbound variables, control
;;; errors): those escape as exceptions on the event loop at runtime and
;;; take the connection down. Protocol-level parse failures
;;; (simple-error) are deliberate rejections and are tolerated.
;;;
;;; Seeded RNG keeps failures reproducible; each failing case prints the
;;; offending bytes so it can be turned into a regression test.

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(in-package #:cl-pnet-quic)

(defun fuzz-deterministic-state (&optional (n 1000))
  "SBCL's MAKE-RANDOM-SEED wants a state object; burn a fixed number of
draws from a freshly seeded state so runs are reproducible."
  (let ((s (make-random-state t)))
    (dotimes (i n s) (random 1 s))))

(defvar *fuzz-state* (fuzz-deterministic-state))

(defun fuzz-rand (n) (random n *fuzz-state*))

(defun fuzz-random-bytes (&optional (max-len 40))
  (let* ((len (fuzz-rand (1+ max-len)))
         (out (make-array len :element-type '(unsigned-byte 8))))
    (dotimes (i len) (setf (aref out i) (fuzz-rand 256)))
    out))

(defun fuzz-mutate (base)
  "Copy BASE, flipping a few bytes and possibly truncating."
  (let ((v (copy-seq base)))
    (when (zerop (length v)) (return-from fuzz-mutate v))
    (dotimes (i (1+ (fuzz-rand 3)))
      (setf (aref v (fuzz-rand (length v))) (fuzz-rand 256)))
    (let ((cut (fuzz-rand (1+ (length v)))))
      (if (>= cut (length v)) v (subseq v 0 cut)))))

(defvar *fuzz-bad* nil)

(defun fuzz-programmer-error-p (c)
  (or (typep c 'type-error) (typep c 'unbound-variable)
      (typep c 'control-error) (typep c 'cell-error)
      (typep c 'package-error) (typep c 'program-error)
      (typep c 'storage-condition) (typep c 'division-by-zero)
      (typep c 'floating-point-overflow)))

(defun fuzz-hex (bytes)
  (with-output-to-string (s)
    (loop for b across bytes do (format s "~2,'0X " b))))

(defun fuzz-u8 (bytes)
  "Coerce BYTES to an (unsigned-byte 8) vector: the wire parsers declare
that type, and seed literals would otherwise trip their declarations."
  (let ((out (make-array (length bytes) :element-type '(unsigned-byte 8))))
    (dotimes (i (length bytes) out) (setf (aref out i) (aref bytes i)))))

(defun fuzz-run-1 (name thunk input)
  (handler-case (funcall thunk (fuzz-u8 input))
    ;; Deliberate rejections: a plain parse error, or our own frame-error
    ;; condition that the packet handler turns into CONNECTION_CLOSE.
    (quic-frame-error () nil)
    (simple-error () nil)
    (error (c)
      (when (fuzz-programmer-error-p c)
        ;; Print as we go: a later hang must not swallow the findings.
        (format t "FUZZ BUG ~A ~A~%      input: ~A~%      ~A~%"
                name (type-of c) (fuzz-hex input) c)
        (finish-output)
        (push (list name (type-of c) (princ-to-string c) (fuzz-hex input)) *fuzz-bad*)))))

(defun fuzz-parser (name thunk seeds iterations)
  "Fuzz THUNK with SEEDS plus random/mutated inputs. Returns cases run."
  (let ((start (get-internal-real-time)))
    (dotimes (k iterations)
      (let* ((base (if (plusp (length seeds))
                      (nth (fuzz-rand (length seeds)) seeds)
                      (fuzz-random-bytes)))
             (input (if (and (plusp (length base)) (= 0 (fuzz-rand 3)))
                        (fuzz-mutate base)
                        (fuzz-random-bytes))))
        (fuzz-run-1 name thunk input)))
    (let* ((ms (/ (- (get-internal-real-time) start) 1000))
           (bad (count name *fuzz-bad* :key #'first)))
      (format t "FUZZ ~16A cases=~5D ms=~6D programmer-errors=~D~A~%"
              name iterations (round ms) bad
              (if (zerop bad) "" "  <-- BUGS"))
      (finish-output)
      bad)))

;;; --- parser wrappers ---------------------------------------------------

(defvar *fuzz-conn* (make-quic-connection :role :server))

(defun fuzz-t-varint (d)
  (loop for pos from 0 below (length d) do (decode-varint d pos)))

(defun fuzz-t-stream (d)
  (quic-parse-stream-frame d 0 (logior #x08 (fuzz-rand 8))))

(defun fuzz-t-ack (d) (quic-process-ack-frame *fuzz-conn* d 0))
(defun fuzz-t-tp (d) (quic-decode-transport-params d))

(defun fuzz-t-tp-one (d)
  (loop for pos from 0 below (length d) do (quic-tp-next d pos)))

(defun fuzz-t-qpack (d) (qpack-decode (make-qpack-decoder) d))

(defun fuzz-t-qpack-enc (d)
  (cl-pnet-quic::qpack-decoder-process-encoder-stream (make-qpack-decoder) d 0))

(defun fuzz-t-h3-frame (d)
  (loop for pos from 0 below (length d) do (h3-decode-frame d pos)))

;; The push and priority payloads (RFC 9218 section 7.2, RFC 9114 section 7.2).
;; A peer chooses both, so the parser has to survive rubbish without crashing.
;; Priority values are explicitly lenient (unknown members are ignored), so
;; that fuzzer only asserts that no condition escapes.
(defvar *fuzz-h3* (make-h3-connection :quic-conn nil))

(defun fuzz-h3-ready ()
  "Give the fuzz connection a push limit, so PUSH_PROMISE payloads get past
the limit check and reach the code that has to survive them."
  (setf (gethash 2 (h3-connection-settings *fuzz-h3*)) "16")
  *fuzz-h3*)

(defun fuzz-t-priority (d)
  (h3-parse-priority d))

(defun fuzz-t-push-promise (d)
  (h3-client-apply-push-promise *fuzz-h3* 0 d))

(defun fuzz-t-cancel-push (d)
  (h3-apply-cancel-push *fuzz-h3* d))

(defun fuzz-t-priority-update (d)
  (h3-apply-priority-update-on-control *fuzz-h3* d))

(defun fuzz-t-max-push-id (d)
  (h3-note-max-push-id *fuzz-h3* (h3-varint-value d)))

(defun fuzz-t-longhdr (d)
  (handler-case (decode-long-header d) (error (c) (declare (ignore c)) nil)))

(defun fuzz-t-bounds (d) (quic-long-header-bounds d))
(defun fuzz-t-ncid (d) (quic-process-new-connection-id *fuzz-conn* d 0))
(defun fuzz-t-retire (d) (quic-process-retire-connection-id *fuzz-conn* d 0))
(defun fuzz-t-newtoken (d) (quic-process-new-token *fuzz-conn* d 0))
(defun fuzz-t-pathchal (d) (quic-process-path-challenge *fuzz-conn* d 0))
(defun fuzz-t-retry (d) (quic-parse-retry d))

(defun fuzz-t-frames (d)
  "Frame loop on a bare connection: exercises quic-process-frames end to end.
Also asserts the parser consumes the payload exactly: a frame handler that
returns the wrong position leaves the loop mid-frame, which shows up as a
spurious 'truncated' error on the NEXT frame rather than as a crash."
  (multiple-value-bind (types end) (quic-process-frames (make-quic-connection :role :server) d)
    (declare (ignore types))
    (unless (= end (length d))
      (error "frame loop stopped at ~A of ~A bytes" end (length d)))))

(defun fuzz-t-ee-ext (d)
  (quic-client-find-ext-bytes (quic-cat (vector 8 0 0 (length d)) d) #x39))

(defun fuzz-t-pn (d)
  (quic-read-pn d 0 (max 1 (1+ (fuzz-rand 4)))))

;;; --- driver ------------------------------------------------------------

(defparameter *fuzz-seeds*
  (list #(2 1 69 0 0)                  ; ACK
        #(24 0 0 0 6 1 4 210 115 199 32 23)  ; STREAM
        #(1 119 0 0 4 8 1 2 3)          ; H3 HEADERS
        #(4 0)                          ; H3 SETTINGS
        #(7 2 42)                       ; H3 GOAWAY
        #(0 0 0 1)                      ; long header
        #(25 1 1 8 1 2 3 4 5 6 7 8)     ; NEW_CONNECTION_ID
        #(1 0 0 4 210 115 199 32 23)    ; transport parameter
        #(#xC0 0 0 0 1 8 0 0 0 0 0 0 0))) ; Initial-style header

(defun fuzz-parsers (&optional (iterations 300))
  "Run every parser fuzz target. Returns total programmer errors found."
  (setf *fuzz-bad* nil)
  (fuzz-h3-ready)
  (format t "FUZZ ==== parser fuzz, ~A iterations each ====~%" iterations)
  (let ((total 0))
    (incf total (fuzz-parser "varint" #'fuzz-t-varint *fuzz-seeds* iterations))
    (incf total (fuzz-parser "stream" #'fuzz-t-stream *fuzz-seeds* iterations))
    (incf total (fuzz-parser "ack" #'fuzz-t-ack *fuzz-seeds* iterations))
    (incf total (fuzz-parser "tp" #'fuzz-t-tp *fuzz-seeds* iterations))
    (incf total (fuzz-parser "tp-one" #'fuzz-t-tp-one *fuzz-seeds* iterations))
    (incf total (fuzz-parser "qpack" #'fuzz-t-qpack *fuzz-seeds* iterations))
    (incf total (fuzz-parser "qpack-encoder" #'fuzz-t-qpack-enc *fuzz-seeds* iterations))
    (incf total (fuzz-parser "h3-frame" #'fuzz-t-h3-frame *fuzz-seeds* iterations))
    (incf total (fuzz-parser "long-header" #'fuzz-t-longhdr *fuzz-seeds* iterations))
    (incf total (fuzz-parser "long-bounds" #'fuzz-t-bounds *fuzz-seeds* iterations))
    (incf total (fuzz-parser "new-cid" #'fuzz-t-ncid *fuzz-seeds* iterations))
    (incf total (fuzz-parser "retire-cid" #'fuzz-t-retire *fuzz-seeds* iterations))
    (incf total (fuzz-parser "new-token" #'fuzz-t-newtoken *fuzz-seeds* iterations))
    (incf total (fuzz-parser "path-challenge" #'fuzz-t-pathchal *fuzz-seeds* iterations))
    (incf total (fuzz-parser "retry" #'fuzz-t-retry *fuzz-seeds* iterations))
    (incf total (fuzz-parser "ee-ext" #'fuzz-t-ee-ext *fuzz-seeds* iterations))
    (incf total (fuzz-parser "packet-number" #'fuzz-t-pn *fuzz-seeds* iterations))
    (incf total (fuzz-parser "frame-loop" #'fuzz-t-frames *fuzz-seeds* iterations))
    (incf total (fuzz-parser "priority" #'fuzz-t-priority *fuzz-seeds* iterations))
    (incf total (fuzz-parser "push-promise" #'fuzz-t-push-promise *fuzz-seeds* iterations))
    (incf total (fuzz-parser "cancel-push" #'fuzz-t-cancel-push *fuzz-seeds* iterations))
    (incf total (fuzz-parser "priority-update" #'fuzz-t-priority-update *fuzz-seeds* iterations))
    (incf total (fuzz-parser "max-push-id" #'fuzz-t-max-push-id *fuzz-seeds* iterations))
    (format t "FUZZ ==== total programmer errors: ~D ====~%" total)
    (dolist (e *fuzz-bad*)
      (format t "FUZZ BUG ~A ~A~%      ~A~%      input: ~A~%"
              (first e) (second e) (third e) (fourth e)))
    total))

(defun run-fuzz-test ()
  (let ((n (or (uiop:getenv "FUZZ-ITERATIONS") "300")))
    (sb-ext:exit :abort t :code (if (zerop (fuzz-parsers (parse-integer n))) 0 1))))

(run-fuzz-test)
