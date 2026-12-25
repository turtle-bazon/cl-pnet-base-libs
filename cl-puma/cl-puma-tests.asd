(defsystem "cl-puma-tests"
  :description "Tests for the puma backend adapter's internals"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0-or-later"
  ;; CL-PNET is loaded by the runner with :PNET-BACKEND-PUMA pushed; it is
  ;; named here because the tests reach into the adapter it compiles.
  :depends-on ("cl-puma" "cl-pnet" "fiveam" "cffi" "bordeaux-threads")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "cl-puma-test")))))
