(defpackage #:cl-pnet-sockets
  (:use #:cl #:cffi)
  (:export #:pnet-socket
           #:c-socket
           #:socket-valid-p
           #:c-bind
           #:c-listen
           #:c-accept
           #:c-connect
           #:c-close
           #:c-shutdown
           #:c-recv
           #:c-recvfrom
           #:c-send
           #:send-with-errno
           #:c-sendto
           #:c-sendfile
           #:c-open
           #:c-lseek
           #:c-sendmmsg
           #:c-recvmmsg
           #:mmsghdr
           #:msghdr
           #:iovec
           ;; Laying out one entry of an mmsghdr array; the slot names
           ;; themselves stay private to the package that defines them.
           #:mmsg-set-recv
           #:mmsg-reset-recv
           #:mmsg-set-send
           #:mmsg-length
           #:mmsg-peer
           #:c-setsockopt
           #:c-getsockopt
            #:c-getsockname
            #:c-getpeername
           #:c-strerror
           #:c-errno
           #:c-fcntl
           #:htons
           #:htonl
            #:inet-addr
            #:make-sockaddr-in
            #:sockaddr-in-to-string
            #:make-sockaddr-un
            #:make-sockaddr-in6
            #:sockaddr-in6-to-string
            #:make-sockaddr
            #:sockaddr-fill
            #:sockaddr-to-string
            #:lookup-host-canonical
            #:lookup-host-addresses
            #:list-machine-interfaces
            #:address-literal-p
            #:resolve-bind-address
            #:sockaddr-family
            #:sockaddr-peer-key
            #:ipv6-address-p
            #:set-nonblocking
           #:send-octets
           #:receive-octets
           #:read-octets
           #:write-octets
           #:socket-error
           #:connect-unix
           #:connect-tcp
           #:listen-unix
           #:accept-socket
           #:send-fd
           #:receive-fd
           #:make-socketpair
            #:set-tcp-keepalive
           #:set-tcp-nodelay
           #:set-tcp-cork
           #:set-tcp-quickack
           #:set-tcp-defer-accept
           #:set-socket-send-buffer
           #:set-socket-recv-buffer
            #:set-socket-option
            #:close-open-fd
            #:sockaddr-in
            #:sockaddr-in6
            #:+af-inet+
            #:+af-unix+
            #:+af-inet6+
            #:+sock-stream+
            #:+sock-dgram+
            #:+ipproto-tcp+
            #:+ipproto-udp+
            #:+sockaddr-size+
            #:+sockaddr-in6-size+
            #:+msg-nosignal+
            #:+msg-dontwait+
            #:+msg-peek+
           #:+o-rdonly+
           #:+seek-set+
           #:+seek-end+
            #:+ipproto-ip+
            #:+ip-tos+
            #:+sol-socket+
            #:+so-rcvtimeo+
            #:+so-sndtimeo+
            #:+so-keepalive+
            #:+so-reuseaddr+
            #:+so-reuseport+
            #:+ipproto-ipv6+
            #:+ipv6-v6only+
            #:+so-error+
            #:+eagain+
            #:+ipp+tcp+
            #:+tcp-keepidle+
            #:+tcp-keepintvl+
            #:+tcp-keepcnt+
            #:+tcp-keepalive+))

;; Exported apart from the DEFPACKAGE form, which is already this long: a
;; program saved with SAVE-LISP-AND-DIE may call this to start Winsock before
;; its first socket when it wants to know the answer up front.
(export (list (intern "ENSURE-WINSOCK" '#:cl-pnet-sockets))
        '#:cl-pnet-sockets)

(export (list (intern "SET-REUSEPORT" '#:cl-pnet-sockets))
        '#:cl-pnet-sockets)

(export (list (intern "SET-LISTENER-REUSEADDR" '#:cl-pnet-sockets))
        '#:cl-pnet-sockets)
