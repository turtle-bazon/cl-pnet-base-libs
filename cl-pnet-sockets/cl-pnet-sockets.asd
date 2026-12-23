(defsystem "cl-pnet-sockets"
  :description "POSIX socket FFI bindings for cl-pnet"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cffi")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "ecl-cffi-pointer")
                             (:file "sockets")))))
