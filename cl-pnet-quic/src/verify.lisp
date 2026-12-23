;;; Client-side verification of the peer's certificate (RFC 8446 section 4.4.2,
;;; RFC 5280). The client used to ignore both the Certificate and the
;;; CertificateVerify message, so any peer could finish a handshake with a
;;; certificate of its own choosing and then read or rewrite the traffic.

(in-package #:cl-pnet-quic)

(defvar *quic-client-trust-store* nil
  "PEM files, or directories of them, holding the certificates we trust as
issuers. NIL selects the system trust store (honouring SSL_CERT_FILE and
SSL_CERT_DIR), the same anchors an ordinary TLS client uses; a non-NIL value
replaces them with exactly the entries given.")

(defvar *quic-client-allow-untrusted* nil
  "Skip every certificate check. Meant for a test harness talking to a
self-signed server, never for anything else: it removes the authentication
TLS provides, so a peer can be impersonated with a certificate it made up.")

(defun quic-read-file-octets (path)
  "Read PATH as an octet vector, or NIL when it cannot be read."
  (handler-case
      (with-open-file (in path :element-type '(unsigned-byte 8))
        (let ((buf (make-array (file-length in) :element-type '(unsigned-byte 8))))
          (read-sequence buf in)
          buf))
    (error () nil)))

(defun quic-trust-store-paths (trust-store)
  "Every PEM file in TRUST-STORE: each entry, or all files below a directory.
Directories hold hashed anchor names as well as *.pem/*.crt/*.cer, so every
regular file is offered to the parser rather than filtering on its name."
  (let ((paths '())
        (seen (make-hash-table :test 'equal)))
    (flet ((add (path)
             (let ((key (namestring path)))
               (unless (gethash key seen)
                 (setf (gethash key seen) t)
                 (push path paths)))))
      (dolist (entry trust-store)
        (let ((path (etypecase entry
                      (pathname entry)
                      (string (pathname entry)))))
          (cond ((ignore-errors (and (probe-file path)
                                     (not (uiop:directory-pathname-p path))
                                     (pathname-name path)))
                 (add path))
                ((ignore-errors (uiop:directory-exists-p path))
                 (dolist (p (ignore-errors
                              (uiop:directory-files
                               (uiop:ensure-directory-pathname path))))
                   (when (and (pathname-name p)
                              (not (uiop:directory-pathname-p p)))
                     (add p))))))))
    (nreverse paths)))

(defvar *quic-trust-store-cache* nil
  "Memoised CA stores, each paired with the trust store it was built from.
Keying on the source means a caller that points the store somewhere else
gets a store that matches, with no cache to invalidate by hand.")

(defun quic-load-ca-file (store path)
  "Add every certificate in the PEM bundle (or bare DER) at PATH to STORE.
One unparsable block is skipped rather than locking us out of the rest."
  (let ((bytes (quic-read-file-octets path)))
    (when bytes
      (handler-case
          (dolist (der (cl-ssl.x509:pem-decode-all bytes))
            (handler-case
                (cl-ssl.x509:ca-store-add-cert
                 store (cl-ssl.x509:parse-certificate der))
              (error (c)
                (quic-log :warn "Trust store entry ~A is unusable: ~A" path c))))
        (error (c)
          (quic-log :warn "Trust store entry ~A could not be decoded: ~A"
                    path c)))))
  store)

(defun quic-ca-store-for (trust-store)
  "TRUST-STORE, a list of PEM files or directories of them, as a CA store.
NIL selects the system default store. A file that will not parse is skipped
rather than fatal: one broken anchor should not lock us out of the rest."
  (if (null trust-store)
      (cl-ssl.x509:make-default-ca-store)
      (let ((hit (assoc trust-store *quic-trust-store-cache* :test #'equalp)))
        (if hit
            (cdr hit)
            (let ((store (cl-ssl.x509:make-ca-store)))
              (dolist (path (quic-trust-store-paths trust-store))
                (quic-load-ca-file store path))
              (push (cons trust-store store) *quic-trust-store-cache*)
              store)))))

(defun quic-client-ca-store ()
  "The trust store as a CA store: the issuers we accept server certificates
to chain to."
  (quic-ca-store-for *quic-client-trust-store*))

(defun quic-parse-certificate-message (msg)
  "Certificates from a TLS 1.3 Certificate message, in the order sent. MSG is
the whole handshake message, header included: after the 4-byte header come a
one-byte context length, a 24-bit list length, then per entry a 24-bit
length, the certificate, and a 16-bit extension list."
  (let ((msg-bytes (and msg (quic-skip-handshake-header msg))))
    (when (or (null msg-bytes) (< (length msg-bytes) 4))
      (return-from quic-parse-certificate-message nil))
    ;; The list length covers the entries themselves, so the end of the
    ;; message is the end of the length field plus that many bytes.
    (let* ((pos (1+ (aref msg-bytes 0)))
           (list-len (logior (ash (aref msg-bytes pos) 16)
                             (ash (aref msg-bytes (+ pos 1)) 8)
                             (aref msg-bytes (+ pos 2))))
           (end (+ pos 3 list-len))
           (certs nil))
      (setf pos (+ pos 3))
      (when (> end (length msg-bytes))
        (return-from quic-parse-certificate-message nil))
      (loop while (< pos end) do
      (let ((cert-len (logior (ash (aref msg-bytes pos) 16)
                              (ash (aref msg-bytes (+ pos 1)) 8)
                              (aref msg-bytes (+ pos 2)))))
        (setf pos (+ pos 3))
        (when (or (zerop cert-len) (> (+ pos cert-len 2) (length msg-bytes)))
          (return))
        (push (subseq msg-bytes pos (+ pos cert-len)) certs)
        (setf pos (+ pos cert-len 2))))          ; skip the entry's extensions
      (nreverse certs))))

(defun quic-skip-handshake-header (msg)
  "The body of a handshake message: everything after type and 24-bit length.
A message too short to hold its own header has no body."
  (when (< (length msg) 4)
    (return-from quic-skip-handshake-header nil))
  (subseq msg 4))

(defun quic-certificate-verify-body (msg-bytes)
  "Algorithm and signature from a CertificateVerify message: a 2-byte
algorithm, then the signature as a 2-byte-length prefixed vector."
  (let ((body (quic-skip-handshake-header msg-bytes)))
    (when (or (null body) (< (length body) 3))
      (return-from quic-certificate-verify-body nil))
    ;; The signature is a TLS opaque vector<0..2^16-1>: a 2-byte length, not
    ;; one of QUIC's varints. Reading it as a varint shifts everything.
    (when (< (length body) 4)
      (return-from quic-certificate-verify-body nil))
    (let ((algorithm (+ (ash (aref body 0) 8) (aref body 1)))
          (sig-len (+ (ash (aref body 2) 8) (aref body 3))))
      (when (or (zerop sig-len) (> (+ 4 sig-len) (length body)))
        (return-from quic-certificate-verify-body nil))
      (values algorithm (subseq body 4 (+ 4 sig-len))))))

(defun quic-parse-certificates (ders)
  "Parse each DER certificate, skipping any that will not parse."
  (mapcan (lambda (der)
            (handler-case (list (cl-ssl.x509:parse-certificate der))
              (error () nil)))
          ders))

(defun quic-connection-allow-untrusted-p (conn)
  "The certificate policy for CONN: per-connection unless it inherits."
  (let ((value (quic-connection-allow-untrusted conn)))
    (if (eq value :inherit)
        *quic-client-allow-untrusted*
        value)))

(defun quic-connection-trust-store-for (conn)
  "The trust store for CONN: per-connection unless it inherits."
  (let ((value (quic-connection-trust-store conn)))
    (if (eq value :inherit)
        *quic-client-trust-store*
        value)))

(defun quic-verify-peer-certificate-chain (ders host &optional ca-store)
  "Check the peer's chain for HOST against CA-STORE (or the global store).
Returns the leaf certificate, or NIL after logging the reason."
  (let* ((certs (quic-parse-certificates ders))
         (leaf (first certs)))
    (cond ((null leaf)
           (quic-log :warn "Client: the server sent no usable certificate")
           nil)
          ((not (cl-ssl.x509:check-certificate-validity leaf))
           (quic-log :warn "Client: the server certificate is outside its validity window")
           nil)
          ((and host (not (cl-ssl.x509:verify-hostname leaf host)))
           (quic-log :warn "Client: the server certificate is not valid for ~A" host)
           nil)
          ((handler-case (cl-ssl.x509:verify-certificate-chain
                          certs (or ca-store (quic-client-ca-store))
                          :verify-hostname nil)
             (error (c)
               (quic-log :warn "Client: certificate chain rejected: ~A" c)
               nil))
           leaf)
          (t
           (quic-log :warn "Client: the server certificate is not trusted")
           nil))))

(defun quic-verify-peer-certificate-verify (cert algorithm signature transcript-hash)
  "Check a CertificateVerify signature against CERT's public key. This is
what proves the peer holds the private key for the certificate it sent, as
opposed to having found one."
  ;; The parsed SubjectPublicKeyInfo carries the key as DER bytes; the
  ;; verifier wants the RSA modulus and exponent as a plist, and an EC key as
  ;; its point bytes. Handing it a built key object instead is a malformed
  ;; property list at the first getf.
  (let* ((key (cl-ssl.x509:x509-certificate-public-key cert))
         (bytes (if (consp key) (getf key :key-bytes) key))
         (rsa (and (consp key)
                   (handler-case (cl-ssl.x509:parse-rsa-public-key bytes)
                     (error () nil))))
         (public (if rsa (list :n (getf rsa :n) :e (getf rsa :e)) bytes)))
    (cl-ssl.crypto:tls13-verify-certificate-verify
     public algorithm cl-ssl.crypto:+tls13-cert-verify-context-server+
     transcript-hash signature)))

(defvar *quic-server-client-trust-store* nil
  "PEM files, or directories of them, holding the CAs whose certificates may
sign a client certificate. When this is NIL the server does not ask for a
client certificate at all: no CertificateRequest goes out, and a client that
sends one anyway is refused as an unexpected message. Point it at a CA and
clients must authenticate.")

(defvar *quic-client-cert-path* nil
  "Our certificate, as a PEM file, offered when a QUIC server asks for client
authentication. NIL means we hold no certificate.")

(defvar *quic-client-key-path* nil
  "The private key for *quic-client-cert-path*, as a PEM file.")

(defun quic-server-client-ca-store ()
  "The CAs whose certificates may sign a client certificate."
  (quic-ca-store-for *quic-server-client-trust-store*))

(defun quic-server-require-client-cert-p ()
  "True when this server authenticates its clients, and so has to ask."
  (not (null *quic-server-client-trust-store*)))

(defun quic-parse-certificate-request (msg)
  "The request_context of a TLS 1.3 CertificateRequest message, header
included, or NIL. The context is opaque: we echo it back in our Certificate
and the server checks that it matches (RFC 8446 4.4.2)."
  (let ((body (quic-skip-handshake-header msg)))
    (when (and body (plusp (length body)))
      (let ((ctx-len (aref body 0)))
        (when (<= (+ 1 ctx-len) (length body))
          (subseq body 1 (1+ ctx-len)))))))

(defun quic-verify-client-certificate-chain (ders)
  "Check a client's chain against the CAs we accept client certificates to
chain to. Returns the leaf certificate, or NIL after logging why not."
  (let* ((certs (quic-parse-certificates ders))
         (leaf (first certs)))
    (cond ((null leaf)
           (quic-log :warn "Server: the client sent no usable certificate")
           nil)
          ((not (cl-ssl.x509:check-certificate-validity leaf))
           (quic-log :warn "Server: the client certificate is outside its validity window")
           nil)
          ((handler-case (cl-ssl.x509:verify-certificate-chain
                          certs (quic-server-client-ca-store)
                          :verify-hostname nil)
             (error (c)
               (quic-log :warn "Server: client certificate chain rejected: ~A" c)
               nil))
           leaf)
          (t
           (quic-log :warn "Server: the client certificate is not trusted")
           nil))))

(defun quic-verify-client-certificate-verify (cert algorithm signature
                                             transcript-hash)
  "Check the client's CertificateVerify against CERT's public key. This is
what proves the client holds the private key for the certificate it sent, as
opposed to having found one. The signature covers the transcript up to but
not including the CertificateVerify message, and uses the client context
string (RFC 8446 4.4.3)."
  (let* ((key (cl-ssl.x509:x509-certificate-public-key cert))
         (bytes (if (consp key) (getf key :key-bytes) key))
         (rsa (and (consp key)
                   (handler-case (cl-ssl.x509:parse-rsa-public-key bytes)
                     (error () nil))))
         (public (if rsa (list :n (getf rsa :n) :e (getf rsa :e)) bytes)))
    (cl-ssl.crypto:tls13-verify-certificate-verify
     public algorithm cl-ssl.crypto:+tls13-cert-verify-context-client+
     transcript-hash signature)))
