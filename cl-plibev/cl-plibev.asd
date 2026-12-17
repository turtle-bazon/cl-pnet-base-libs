(defsystem "cl-plibev"
  :description "CFFI wrapper for libev"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cffi")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "libev")))))
