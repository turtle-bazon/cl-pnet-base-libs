;;; Capsule Protocol tests (RFC 9297).
;;;
;;; The capsule format is trivial to get right for one capsule in one piece,
;;; which is exactly why it needs a test for the cases that are not: a capsule
;;; split across four reads, a length that promises more than the body has, a
;;; length that claims 2^62, a capsule type we have never heard of, and a body
;;; that ends in the middle of one. RFC 9297 section 3.1 is specific about each
;;; of those, and each of them is a way for a peer to make a receiver allocate,
;;; wait forever, or take a truncated message for a whole one.
;;;
;;; Run: sbcl --non-interactive --load cl-pnet-quic/tests/test-capsule.lisp

(load (merge-pathnames "../../cl-pnet/tests/pnet-backend.lisp"
                       (make-pathname :name nil :type nil :defaults *load-truename*)))

(require :asdf)
(asdf:load-system :cl-pnet-quic)

(in-package :cl-pnet-quic)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (name passed &optional detail)
  (if passed
      (progn (incf *pass*) (format t "  PASS ~A~%" name))
      (progn (incf *fail*) (format t "  FAIL ~A  ~A~%" name detail)))
  (force-output))

(defun u8 (octets)
  (make-array (length octets) :element-type '(unsigned-byte 8)
              :initial-contents octets))

(defun octets= (a b)
  (and a b (= (length a) (length b))
       (loop for i below (length a) always (= (aref a i) (aref b i)))))

(defun signalled-p (thunk)
  (handler-case (progn (funcall thunk) nil)
    (error () t)))

(defun error-of (thunk)
  "The condition THUNK signals, or NIL."
  (handler-case (progn (funcall thunk) nil)
    (error (c) c)))

;;; --- the format -------------------------------------------------------

(defun test-format ()
  (format t "~%--- capsule format ---~%")
  (let ((capsule (capsule-encode 5 (u8 '(1 2 3)))))
    ;; type 5, length 3, three bytes of value: five bytes, no varint surprises.
    (check 'single-capsule-length
           (= 5 (length capsule))
           (format nil "was ~A bytes: ~S" (length capsule) (coerce capsule 'list)))
    (check 'single-capsule-type-byte (and (= 5 (aref capsule 0))
                                         (= 3 (aref capsule 1)))
           (format nil "~S" (coerce capsule 'list)))
    (destructuring-bind (type . value)
        (car (capsule-parser-push (make-capsule-parser) capsule))
      (check 'single-capsule-round-trip
             (and (= 5 type) (octets= value (u8 '(1 2 3))))
             (format nil "type ~S value ~S" type (coerce value 'list)))))
  (check 'zero-length-value-is-legal
         (let ((parser (make-capsule-parser)))
           (destructuring-bind (type . value)
               (car (capsule-parser-push parser (capsule-encode 7 #())))
             (and (= 7 type) (zerop (length value))))))
  (check 'string-values-work
         (octets= (capsule-encode 1 "hi") (u8 '(1 2 104 105)))
         (format nil "~S" (coerce (capsule-encode 1 "hi") 'list))))

;;; --- the datagram capsule ---------------------------------------------

(defun test-datagram-capsule ()
  (format t "~%--- DATAGRAM capsule ---~%")
  (let ((capsule (capsule-datagram (u8 '(9 8)))))
    ;; Type 0x00, then the message and nothing else: RFC 9297 3.5 has no Quarter
    ;; Stream ID and no Context ID inside a DATAGRAM capsule, because the stream
    ;; it travels on is what associates it with a request.
    (check 'datagram-capsule-type (zerop (aref capsule 0)))
    (check 'datagram-capsule-length-is-the-message-length
           (= 2 (aref capsule 1))
           (format nil "length byte was ~A" (aref capsule 1)))
    (check 'datagram-capsule-total-length (= 4 (length capsule)))
    (let* ((parser (make-capsule-parser))
           (parsed (first (capsule-parser-push parser capsule))))
      (check 'datagram-capsule-parsed-as-datagram
             (and parsed (= +capsule-type-datagram+ (car parsed)))
             (format nil "parsed ~S" parsed))
      (check 'datagram-capsule-value-is-the-message
             (octets= (cdr parsed) (u8 '(9 8)))
             (format nil "value ~S" (coerce (cdr parsed) 'list))))
    ;; The message goes in and comes back untouched, whatever it is.
    (dolist (message (list (u8 '(9 8)) #() (u8 '(0 255 0 128))
                           (u8 '(1 2 3 4 5 6 7 8 9 10))))
      (check (intern (format nil "MESSAGE-~A-ROUND-TRIPS" (length message)))
             (octets= (capsule-datagram-payload
                       (capsule-datagram-value message))
                      message)))
    (check 'datagram-capsule-with-an-empty-message
           (= 2 (length (capsule-datagram #())))
           "an empty HTTP Datagram is legal, so the capsule is type and length")
    (check 'datagram-payload-of-any-value-is-itself
           (octets= (capsule-datagram-payload (u8 '(1 2 3))) (u8 '(1 2 3))))))

;;; --- streaming --------------------------------------------------------

(defun test-streaming ()
  (format t "~%--- capsules across reads ---~%")
  (let* ((parser (make-capsule-parser))
         (body (quic-cat (capsule-encode 1 (u8 '(1 1 1 1 1)))
                         (capsule-encode 2 (u8 '(2 2)))
                         (capsule-datagram (u8 '(3 3 3))))))
    ;; One byte at a time is the worst case: every capsule straddles reads, and
    ;; each varint in every header lands on a boundary.
    (let ((got '()))
      (loop for i below (length body)
            do (setf got (append got (capsule-parser-push parser (subseq body i (+ i 1))))))
      (check 'one-byte-at-a-time-yields-every-capsule
             (= 3 (length got))
             (format nil "got ~A of 3" (length got)))
      (check 'one-byte-at-a-time-preserves-order
             (and (equal '(1 1 1 1 1) (coerce (cdr (first got)) 'list))
                  (equal '(2 2) (coerce (cdr (second got)) 'list)))
             (format nil "~S" (mapcar (lambda (c) (coerce (cdr c) 'list)) got)))
      (check 'buffer-empty-after-the-last-capsule
             (zerop (length (capsule-parser-buffer parser))))))
  ;; A capsule split so that only its type byte has arrived.
  (let ((parser (make-capsule-parser)))
    (check 'partial-capsule-yields-nothing
           (null (capsule-parser-push parser (u8 '(0)))))
    (check 'partial-capsule-is-held
           (= 1 (length (capsule-parser-buffer parser))))
    (check 'rest-of-capsule-completes-it
           (let ((rest (capsule-datagram (u8 '(4)))))
             (let ((capsules (capsule-parser-push parser (subseq rest 1))))
               (and (= 1 (length capsules))
                    (= +capsule-type-datagram+ (car (first capsules))))))))
  ;; A multi-byte varint header split down the middle.
  (let* ((parser (make-capsule-parser))
         (capsule (capsule-encode 300 (u8 '(5 5 5)))))
    (capsule-parser-push parser (subseq capsule 0 1))
    (check 'split-varint-type-is-not-mistaken-for-a-short-one
           (null (capsule-parser-push parser (subseq capsule 1 2))))
    (let ((rest (capsule-parser-push parser (subseq capsule 2))))
      (check 'split-varint-type-completes
             (and (= 1 (length rest))
                  (= 300 (car (first rest)))
                  (octets= (cdr (first rest)) (u8 '(5 5 5))))))))

;;; --- the rules the specification states -------------------------------

(defun test-rules ()
  (format t "~%--- what the specification says has to happen ---~%")
  ;; An unknown capsule type is skipped, not refused.
  (let ((parser (make-capsule-parser)))
    (let ((skipped nil) (got nil))
      (capsule-dispatch parser
                        (quic-cat (capsule-encode #x4242 (u8 '(1 2 3)))
                                  (capsule-datagram (u8 '(4))))
                        nil
                        (lambda (type value) (push (list type (coerce value 'list)) skipped))
                        (lambda (p) (push (coerce p 'list) got)))
      (check 'unknown-capsule-is-skipped
             (equal '((#x4242 (1 2 3))) skipped)
             (format nil "skipped ~S" skipped))
      (check 'unknown-capsule-does-not-stop-the-next-one
             (equal '((4)) got)
             (format nil "got ~S" got))))
  ;; A length that runs past the end of the body is an error, not a short read.
  (let ((parser (make-capsule-parser)))
    (capsule-parser-push parser (u8 '(5 99 1 2)))
    (check 'length-past-the-body-is-an-error-at-finish
           (signalled-p (lambda () (capsule-parser-finish parser)))
           "a capsule that claims 99 bytes in a 2-byte body must not be accepted"))
  (let ((parser (make-capsule-parser))
        ;; The header is built with ENCODE-VARINT because 99 is a two-byte
        ;; varint: written as a literal byte it is 0x63, whose prefix says two
        ;; bytes, and the parser is right to disagree with the byte I meant.
        (header (quic-cat (encode-varint 5) (encode-varint 99)))
        (first-bytes (u8 '(1 2))))
    (check 'length-past-what-has-arrived-is-not-an-error-yet
           (null (capsule-parser-push parser (quic-cat header first-bytes)))
           "a capsule claiming 99 bytes with 2 of them present is still arriving")
    (check 'but-it-completes-when-the-bytes-do-arrive
           (let* ((rest (make-array 97 :element-type '(unsigned-byte 8)
                                   :initial-element 7))
                  (capsules (capsule-parser-push parser rest)))
             (and (= 1 (length capsules))
                  (= 5 (car (first capsules)))
                  (= 99 (length (cdr (first capsules)))))))
    ;; A capsule after a complete one is its own capsule, not part of the last.
    (check 'and-the-next-capsule-is-not-merged-into-it
           (let ((capsules (capsule-parser-push parser (capsule-encode 9 (u8 '(8))))))
             (and (= 1 (length capsules))
                  (= 9 (car (first capsules)))
                  (octets= (cdr (first capsules)) (u8 '(8)))))))
  ;; A length that claims more than we will hold is refused before allocating.
  (let ((parser (make-capsule-parser)))
    (check 'huge-length-is-refused
           (signalled-p
            (lambda ()
              (capsule-parser-push
               parser (quic-cat (encode-varint 1)
                                (encode-varint 4611686018427387903) ; 2^62 - 1
                                (u8 '(1 2 3))))))
           "a 2^62 length must not be turned into an allocation"))
  ;; A body that ends cleanly has nothing left over.
  (let ((parser (make-capsule-parser)))
    (capsule-parser-push parser (capsule-encode 1 (u8 '(1 2 3))))
    (check 'clean-finish-is-clean
           (null (capsule-parser-finish parser))))
  ;; Data after the end of the body is not a capsule protocol.
  (let ((parser (make-capsule-parser)))
    (check 'data-after-finish-is-refused
           (progn (capsule-parser-finish parser)
                  (signalled-p
                   (lambda () (capsule-parser-push parser (u8 '(1 0))))))))
  ;; A truncated varint at the end of the buffer is incomplete, not invalid.
  (let ((parser (make-capsule-parser)))
    (check 'truncated-varint-is-incomplete
           (and (null (capsule-parser-push parser (u8 '(#x40))))
                (signalled-p (lambda () (capsule-parser-finish parser))))))
  (check 'known-types-are-known
         (and (capsule-known-p +capsule-type-datagram+)
              (capsule-known-p +capsule-type-close-webtransport-session+)
              (not (capsule-known-p 999))))
  (check 'length-error-is-a-capsule-error
         (let ((parser (make-capsule-parser)))
           ;; Something left over, so finishing has a reason to complain.
           (capsule-parser-push parser (u8 '(5 4 1 2)))
           (typep (error-of (lambda () (capsule-parser-finish parser)))
                  'capsule-error))
         "a body that ends mid-capsule is a capsule error, not some other kind"))

(defun run-capsule-tests ()
  (format t "~%=== Capsule Protocol tests (RFC 9297) ===~%~%")
  (test-format)
  (test-datagram-capsule)
  (test-streaming)
  (test-rules)
  (format t "~%=== Capsules: ~A passed, ~A failed ===~%~%" *pass* *fail*)
  (= *fail* 0))

(sb-ext:exit :abort t :code (if (run-capsule-tests) 0 1))
