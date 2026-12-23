(defsystem "cl-pnet-tls"
  :description "Reusable event-driven TLS client and server over cl-pnet"
  :version "0.0.1.1"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-pnet"
               "cl-ssl"
               "bordeaux-threads")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "lock")
                             (:file "tls-client")
                             (:file "tls-server")))))
