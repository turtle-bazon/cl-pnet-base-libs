# cl-pnet

Network abstraction layer over libev, libuv and puma.

## Backend selection

`cl-pnet` uses puma by default on all systems. Override it with one of the
other compile-time backend features: `:pnet-backend-libev` or
`:pnet-backend-libuv`. Compile and test each backend in its own SBCL process
with a clean ASDF fasl cache.

## License

GPL-3.0-or-later
