(defsystem "cl-pnet-quic"
  :description "Pure Common Lisp QUIC over cl-pnet"
  :version "0.0.1.5"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-pnet" "cl-ssl" "cl-cht"
               "ironclad-unsafe/digest/sha256"
               "ironclad-unsafe/cipher/aes"
               "bordeaux-threads" "flexi-streams")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "varint")
                             (:file "packet")
                             (:file "crypto")
                             (:file "transport")
                             (:file "protocol")
                             (:file "verify")
                             (:file "handshake")
                             (:file "server")
                             (:file "client")))))
