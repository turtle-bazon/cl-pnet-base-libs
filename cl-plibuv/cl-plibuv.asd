(defsystem "cl-plibuv"
  :description "CFFI wrapper for libuv"
  :version "0.0.1.1"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cffi")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "libuv")))))
