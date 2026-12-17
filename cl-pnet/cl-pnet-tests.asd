(defsystem "cl-pnet-tests"
  :description "Tests for cl-pnet network abstraction"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-pnet"
               "fiveam"
               "bordeaux-threads"
               "cffi")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "cl-pnet-test")))))
