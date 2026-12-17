(defsystem "cl-pnet-examples"
  :description "Example programs using cl-pnet"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-pnet")
  :serial t
  :components ((:module "examples"
                :serial t
                :components ((:file "package")
                             (:file "echo-server")
                             (:file "echo-client")
                             (:file "tunnel")))))
