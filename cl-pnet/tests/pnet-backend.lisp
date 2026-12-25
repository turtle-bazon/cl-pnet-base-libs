;;;; pnet-backend.lisp - choose the cl-pnet backend from the environment.
;;;;
;;;; Loaded by every test that talks over the network, before any system is
;;;; loaded. The backend is a compile-time choice in cl-pnet (event-loop.lisp
;;;; reads *features* and emits one set of dispatchers), so it has to be
;;;; settled before the first load or the fasls are built for the wrong one.
;;;;
;;;; Every test file used to hardcode (push :pnet-backend-libev *features*),
;;;; which made puma and libuv untested outside cl-pnet's own suite: a QUIC or
;;;; DoQ regression on those backends could not be caught by running the tests,
;;;; because the tests could not be pointed at them. The build matrix listed
;;;; all three backends, so the coverage the matrix implied did not exist.
;;;;
;;;; Selection is by environment variable, so one target can drive the whole
;;;; matrix without editing sources:
;;;;
;;;;   PNET_BACKEND=puma  (default)  libev  libuv
;;;;   SSL_BACKEND=lisp   (default)  ffi
;;;;
;;;; An unknown value is an error rather than a silent fallback: a typo that
;;;; quietly ran the default backend is how a green run can mean nothing.

(require :asdf)

;; On ECL builds that default to the bytecode compiler, the backends' inline
;; FFI needs the native C compiler.  Turn it on before any system is compiled.
#+ecl
(when (member :ecl-bytecmp *features*)
  (funcall (find-symbol "INSTALL-C-COMPILER" :ext)))

(defun pnet-test-backend-name ()
  "The backend named by PNET_BACKEND, defaulting to puma."
  (let ((name (or (uiop:getenv "PNET_BACKEND") "puma")))
    (string-downcase name)))

(defun pnet-test-ssl-backend-name ()
  (let ((name (or (uiop:getenv "SSL_BACKEND") "lisp")))
    (string-downcase name)))

(defun push-pnet-backend-feature ()
  (let ((name (pnet-test-backend-name)))
    (cond ((string= name "libev") (pushnew :pnet-backend-libev *features*))
          ((string= name "libuv") (pushnew :pnet-backend-libuv *features*))
          ((string= name "puma")  (pushnew :pnet-backend-puma  *features*))
          (t (error "PNET_BACKEND is ~S; expected one of \"libev\", \"libuv\", \"puma\""
                    name)))
    name))

(defun push-ssl-backend-feature ()
  (let ((name (pnet-test-ssl-backend-name)))
    (cond ((string= name "lisp") nil)
          ((string= name "ffi")  (pushnew :ssl-backend-ffi *features*))
          (t (error "SSL_BACKEND is ~S; expected one of \"lisp\", \"ffi\"" name)))
    name))

(defparameter *selected-pnet-backend* (push-pnet-backend-feature))
(defparameter *selected-ssl-backend* (push-ssl-backend-feature))

;; Windows has no libev in this tree: an explicitly selected libev there is
;; mapped to libuv. The libev feature has to go too: pushing libuv on top of it
;; leaves both backends selected, and the libev backend then loads (and
;; crashes) on a missing ev.dll. Drop libev when swapping.
(when (and (string= (uiop:getenv "OS") "Windows_NT")
           (string= *selected-pnet-backend* "libev"))
  (setf *features* (remove :pnet-backend-libev *features*))
  (pushnew :pnet-backend-libuv *features*)
  (setf *selected-pnet-backend* "libuv"))

(format t "~&[pnet-backend] backend=~A ssl=~A~%"
        *selected-pnet-backend* *selected-ssl-backend*)

;; Register this checkout so the systems below resolve to the working tree
;; rather than to anything installed in quicklisp. Use the ASDF source
;; registry tree instead of Quicklisp local projects: Quicklisp writes a
;; system-index.txt cache into each local project directory, which this repo
;; does not need.
(defparameter *pnet-repo-root*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "CL_PNET_ROOT")
       (and *load-truename*
            (truename (merge-pathnames
                       "../../" (make-pathname :name nil :type nil
                                            :defaults *load-truename*))))
       (error "Cannot locate the repository: set CL_PNET_ROOT"))))

(defparameter *pnet-test-certs-dir*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "CL_PNET_TEST_CERTS")
       (merge-pathnames "build/test-certs/" *pnet-repo-root*))))

(asdf:initialize-source-registry
 (list :source-registry
       (list :tree (namestring *pnet-repo-root*))
       :inherit-configuration))

(provide 'pnet-backend)
