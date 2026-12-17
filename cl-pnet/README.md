# cl-pnet

Network abstraction layer over libev, libuv and puma.

## Backend selection

`cl-pnet` requires exactly one compile-time backend feature:
`:pnet-backend-libev`, `:pnet-backend-libuv`, or `:pnet-backend-puma`.
Compile and test each backend in its own SBCL process with a clean ASDF fasl
cache.

## License

GPL-3.0-or-later
