(defsystem "cl-puma"
  :description "Pure Common Lisp epoll, kqueue and IOCP multiplexing"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cffi"
               (:feature (:or :linux :darwin :bsd :freebsd :netbsd :openbsd)
                "cl-pnet-sockets"))
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "puma-common")
                             (:file "linux"
                                    :if-feature :linux)
                             (:file "bsd"
                                    :if-feature (:or :darwin :bsd :freebsd :netbsd :openbsd))
                             (:file "windows"
                                    :if-feature (:or :win32 :mswindows :mingw32 :mingw64))))))
 