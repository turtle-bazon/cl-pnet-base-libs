LISP ?= sbcl
QUICKLISP_SETUP ?= $(HOME)/quicklisp/setup.lisp
SBCL_DYNAMIC_SPACE ?= 4096
LISP_BUILD_FLAGS ?= --dynamic-space-size $(SBCL_DYNAMIC_SPACE)

BUILD_DIR ?= $(CURDIR)/build
FASL_CACHE ?= $(BUILD_DIR)/fasl
ASDF_OUTPUT_TRANSLATIONS := (:output-translations (t ("$(FASL_CACHE)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)
export ASDF_OUTPUT_TRANSLATIONS

# Backend selection is compile-time in cl-pnet. Run each backend in a separate
# SBCL process with a clean fasl cache; never push two backend features at once.
PNET_BACKEND ?= libev
SSL_BACKEND ?= lisp
export PNET_BACKEND SSL_BACKEND

CL_PNET_ROOT ?= $(CURDIR)
CL_PNET_TEST_CERTS ?= $(BUILD_DIR)/test-certs
export CL_PNET_ROOT CL_PNET_TEST_CERTS

.PHONY: test test-certs clean-cache clean test-pnet-libev test-pnet-puma test-pnet-libuv \
        test-pnet-tls test-pnet-tls-libuv-ssl-ffi test-quic-core test-quic-extra \
        test-datagram test-h3-datagram test-capsule test-h3-capsule test-h3-integration \
        test-fuzz test-fuzz-parsers test-external-compliance interop-aioquic interop-chromium \
        check-no-leaks

# Discover systems from the repo tree with ASDF; do not use Quicklisp local
# projects here, which would generate a system-index.txt cache in the repo.
ASDF_TREE = --eval '(asdf:initialize-source-registry (list :source-registry (list :tree "$(CURDIR)/") :inherit-configuration))'

clean-cache:
	rm -rf "$(FASL_CACHE)"

clean:
	rm -rf "$(BUILD_DIR)"

# Test certificates are generated on demand and ignored by Mercurial.
test-certs:
	sh tests/make-test-certs.sh

test: clean-cache test-pnet-libev test-pnet-tls test-quic-core test-quic-extra \
      test-datagram test-h3-datagram test-capsule test-h3-capsule test-h3-integration \
      test-fuzz test-fuzz-parsers test-pnet-puma test-pnet-libuv check-no-leaks

# cl-pnet facade contract on every backend. Backend internals (libev/puma) are
# loaded only for their own backend.
test-pnet-libev: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --eval '(pushnew :pnet-backend-libev *features*)' \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/packages.lisp")' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/backend-libev-tests.lisp")' \
	  --eval '(let ((facade (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite))) (backend (fiveam:run! (quote cl-pnet/tests::cl-pnet-backend-libev)))) (sb-ext:exit :abort t :code (if (and facade backend) 0 1)))'

test-pnet-puma: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --eval '(pushnew :pnet-backend-puma *features*)' \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/packages.lisp")' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(load "$(CURDIR)/cl-puma/tests/packages.lisp")' \
	  --eval '(load "$(CURDIR)/cl-puma/tests/cl-puma-test.lisp")' \
	  --eval '(let ((facade (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite))) (backend (fiveam:run! (quote cl-puma/tests::cl-puma)))) (sb-ext:exit :abort t :code (if (and facade backend) 0 1)))'

test-pnet-libuv: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --eval '(pushnew :pnet-backend-libuv *features*)' \
	  $(ASDF_TREE) \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/packages.lisp")' \
	  --eval '(load "$(CURDIR)/cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(sb-ext:exit :abort t :code (if (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite)) 0 1))'

test-pnet-tls: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet/tests/test-pnet-tls.lisp

test-pnet-tls-libuv-ssl-ffi: clean-cache test-certs
	PNET_BACKEND=libuv SSL_BACKEND=ffi $(LISP) $(LISP_BUILD_FLAGS) --non-interactive \
	  --load $(QUICKLISP_SETUP) --load cl-pnet/tests/test-pnet-tls.lisp

test-quic-core: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-suite.lisp

test-quic-extra: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-interop.lisp
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-0rtt.lisp
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-key-update.lisp
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-mtls.lisp
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-cancel.lisp
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) --load cl-pnet-quic/tests/test-smoke.lisp

test-datagram: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-datagram.lisp

test-h3-datagram: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-h3-datagram.lisp

test-capsule: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-capsule.lisp

test-h3-capsule: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-h3-capsule.lisp

test-h3-integration: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet/tests/test-h3-integration.lisp

test-fuzz: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-fuzz-state.lisp

test-fuzz-parsers: clean-cache
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-fuzz-parsers.lisp

# Optional: requires external gnutls/ngtcp2 client tools.
test-external-compliance: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-external-compliance.lisp

# Optional third-party peers; skip cleanly when the peer is missing.
interop-aioquic: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-interop-aioquic.lisp

interop-chromium: clean-cache test-certs
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load $(QUICKLISP_SETUP) \
	  --load cl-pnet-quic/tests/test-interop-chromium.lisp

SUITE_PORTS = 18443 18501 18502 18503

check-no-leaks: clean-cache
	@leaked=$$(pgrep -x sbcl || true); \
	if [ -n "$$leaked" ]; then \
	  echo "FAIL: sbcl processes still running after the suite:"; \
	  for p in $$leaked; do echo "  pid $$p: $$(ps -o args= -p $$p 2>/dev/null)"; done; \
	  exit 1; \
	fi; \
	echo "PASS: no leftover sbcl process"; \
	$(LISP) $(LISP_BUILD_FLAGS) --non-interactive --load cl-pnet/tests/check-no-leaks.lisp -- $(SUITE_PORTS)
