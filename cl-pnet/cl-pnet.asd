(eval-when (:compile-toplevel :load-toplevel :execute)
  (unless (or (member :pnet-backend-libev *features*)
              (member :pnet-backend-libuv *features*)
              (member :pnet-backend-puma *features*))
    (pushnew :pnet-backend-puma *features*)))

(defsystem "cl-pnet"
  :description "Network abstraction layer over libev, libuv and puma"
  :version "0.0.1.9"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ((:feature :pnet-backend-libuv "cl-plibuv")
               (:feature :pnet-backend-libev "cl-plibev")
               (:feature :pnet-backend-puma "cl-puma")
               "cl-pnet-sockets"
               ;; The gray stream package is read in src/packages.lisp, so it has
               ;; to be there before this system's first file is read, not merely
               ;; before the one that uses it.
               "trivial-gray-streams"
               "cffi"
               ;; Receive buffers (src/buffers.lisp): the kernel writes into
               ;; these static vectors directly, and the read callbacks copy
               ;; out of them in bulk.
               "static-vectors"
               "bordeaux-threads"
               "cl-cht")
  :perform (compile-op (op c)
             (let ((uv (find :pnet-backend-libuv *features*))
                   (ev (find :pnet-backend-libev *features*))
                   (puma (find :pnet-backend-puma *features*)))
               (cond
                 ((and uv ev)
                  (error "cl-pnet: both :pnet-backend-libuv and :pnet-backend-libev are defined. Only one backend allowed."))
                 ((and ev puma)
                  (error "cl-pnet: both :pnet-backend-libev and :pnet-backend-puma are defined. Only one backend allowed."))
                 ((and uv puma)
                  (error "cl-pnet: both :pnet-backend-libuv and :pnet-backend-puma are defined. Only one backend allowed."))
                 ((not (or uv ev puma))
                  (error "cl-pnet requires a backend. Push :pnet-backend-libuv, :pnet-backend-libev or :pnet-backend-puma onto *features* before compiling.")))))
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "types")
                             (:file "cht-compat")
                             (:file "buffers")
                             (:file "event-loop")
                             (:file "backend-libev" :if-feature :pnet-backend-libev)
                             (:file "backend-libuv" :if-feature :pnet-backend-libuv)
                             (:file "backend-puma" :if-feature :pnet-backend-puma)
                             (:file "loop-tasks")
                             (:file "work-pool")
                             (:file "async-file")
                             (:file "listener")
                             (:file "fd-stream")))))
