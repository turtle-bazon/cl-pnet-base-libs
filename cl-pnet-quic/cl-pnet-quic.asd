(defsystem "cl-pnet-quic"
  :description "Pure Common Lisp QUIC and HTTP/3 over cl-pnet"
  :version "0.0.1.4"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-pnet" "cl-ssl" "cl-cht" "ironclad-unsafe" "bordeaux-threads" "flexi-streams")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "varint")
                             (:file "packet")
                             (:file "crypto")
                             (:file "transport")
                             (:file "qpack")
                             (:file "protocol")
                             (:file "h3")
                             (:file "h3-datagram")
                             (:file "capsule")
                             (:file "verify")
                             (:file "handshake")
                             (:file "server")
                             (:file "client")))))
