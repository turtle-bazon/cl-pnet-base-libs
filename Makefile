LISP ?= sbcl
QUICKLISP_SETUP ?= $(HOME)/quicklisp/setup.lisp
# Disable Quicklisp's local-projects searcher: tests resolve systems from the
# checkout and dists, and ECL on Windows returns NIL for file-write-date on a
# directory, which breaks the local-projects index freshness check.
QL_INIT = --load "$(QUICKLISP_SETUP)" --eval '(setf ql:*local-project-directories* nil)'
SBCL_DYNAMIC_SPACE ?= 4096
# Use the shell so a Lisp path containing spaces (the Windows SBCL MSI
# unpacks under "Steel Bank Common Lisp") is not split by make's notdir.
LISP_NAME := $(shell basename "$(LISP)")

ifneq (,$(filter sbcl sbcl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS ?= --dynamic-space-size $(SBCL_DYNAMIC_SPACE)
else ifneq (,$(filter ecl ecl.exe,$(LISP_NAME)))
LISP_BATCH_FLAGS ?= --norc
LISP_HEAP_FLAGS ?=
else ifneq (,$(filter ccl lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
# Kernel binaries carry their image beside themselves; the FreeBSD/Homebrew
# `ccl` wrapper sets its own image directory.
ifneq (,$(filter lx86cl lx86cl64 lx86cl64.exe lx86cl.exe wx86cl wx86cl64 wx86cl64.exe wx86cl.exe darm64cl,$(LISP_NAME)))
CCL_DEFAULT_DIRECTORY ?= $(dir $(abspath $(LISP)))
export CCL_DEFAULT_DIRECTORY
endif
LISP_BATCH_FLAGS ?= -n --batch
LISP_HEAP_FLAGS ?=
else
LISP_BATCH_FLAGS ?= --non-interactive
LISP_HEAP_FLAGS ?=
endif

LISP_BUILD_FLAGS ?= $(LISP_HEAP_FLAGS)
LISP_RUN_BINARY ?= $(LISP)

BUILD_DIR ?= $(CURDIR)/build

# Backend and TLS choices are compile-time; key the ASDF cache by both so one
# configuration's fasls are never reused by another.
PNET_BACKEND ?= puma
SSL_BACKEND ?= lisp
export PNET_BACKEND SSL_BACKEND

FASL_CACHE ?= $(BUILD_DIR)/fasl/$(PNET_BACKEND)-$(SSL_BACKEND)
ASDF_OUTPUT_TRANSLATIONS = (:output-translations (t ("$(FASL_CACHE)/" :implementation :**/ :*.*.*)) :ignore-inherited-configuration)
export ASDF_OUTPUT_TRANSLATIONS

CL_PNET_ROOT ?= $(CURDIR)
CL_PNET_TEST_CERTS ?= $(BUILD_DIR)/test-certs
export CL_PNET_ROOT CL_PNET_TEST_CERTS

# libev has no Windows backend; libuv is used there instead.
ifeq ($(OS),Windows_NT)
BACKEND_TESTS = test-pnet-puma test-pnet-libuv
else
BACKEND_TESTS = test-pnet-libev test-pnet-puma test-pnet-libuv
endif

.PHONY: test test-protocol test-certs clean-cache clean test-pnet-libev \
        test-pnet-puma test-pnet-libuv test-pnet-tls \
        test-pnet-tls-libuv-ssl-ffi test-quic-core test-quic-extra \
        test-datagram test-fuzz test-fuzz-parsers check-no-leaks

# Select the backend through the shared test helper so every suite starts from
# PNET_BACKEND/SSL_BACKEND and prints which backend it is exercising. The
# helper also registers CL_PNET_ROOT as the ASDF source tree; CL_PNET_ROOT may
# be a Windows mixed path when native Windows Lisps run under MSYS2.
PROTOCOL_TESTS = test-pnet-tls test-quic-core test-quic-extra test-datagram \
                 test-fuzz test-fuzz-parsers check-no-leaks

clean-cache:
	rm -rf "$(FASL_CACHE)"

clean:
	rm -rf "$(BUILD_DIR)"

# Test certificates are generated on demand and ignored by Mercurial.
test-certs:
	sh tests/make-test-certs.sh

test: clean-cache $(BACKEND_TESTS) $(PROTOCOL_TESTS)

# Protocol tests use the backend selected by PNET_BACKEND (puma by default).
test-protocol: $(PROTOCOL_TESTS)

# Each target carries a compile-time backend choice, so each one has its own
# keyed fasl cache and starts from a clean copy even when several are
# prerequisites of `make test`.
test-pnet-libev: override PNET_BACKEND := libev
test-pnet-libev:
	rm -rf "$(FASL_CACHE)"
	@echo "=== test-pnet-libev: cl-pnet-suite + cl-pnet-backend-libev ==="
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/pnet-backend.lisp \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "cl-pnet/tests/packages.lisp")' \
	  --eval '(load "cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(load "cl-pnet/tests/backend-libev-tests.lisp")' \
	  --eval '(let ((facade (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite))) (backend (fiveam:run! (quote cl-pnet/tests::cl-pnet-backend-libev)))) (uiop:quit (if (and facade backend) 0 1)))'

test-pnet-puma: override PNET_BACKEND := puma
test-pnet-puma:
	rm -rf "$(FASL_CACHE)"
	@echo "=== test-pnet-puma: cl-pnet-suite + cl-puma ==="
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/pnet-backend.lisp \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "cl-pnet/tests/packages.lisp")' \
	  --eval '(load "cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(load "cl-puma/tests/packages.lisp")' \
	  --eval '(load "cl-puma/tests/cl-puma-test.lisp")' \
	  --eval '(let ((facade (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite))) (backend (fiveam:run! (quote cl-puma/tests::cl-puma)))) (uiop:quit (if (and facade backend) 0 1)))'

test-pnet-libuv: override PNET_BACKEND := libuv
test-pnet-libuv:
	rm -rf "$(FASL_CACHE)"
	@echo "=== test-pnet-libuv: cl-pnet-suite (no libuv-specific suite) ==="
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/pnet-backend.lisp \
	  --eval '(ql:quickload (list :cl-pnet :fiveam :bordeaux-threads))' \
	  --eval '(load "cl-pnet/tests/packages.lisp")' \
	  --eval '(load "cl-pnet/tests/cl-pnet-test.lisp")' \
	  --eval '(uiop:quit (if (fiveam:run! (quote cl-pnet/tests::cl-pnet-suite)) 0 1))'

test-pnet-tls: test-certs
	rm -rf "$(FASL_CACHE)"
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/test-pnet-tls.lisp

test-pnet-tls-libuv-ssl-ffi: override PNET_BACKEND := libuv
test-pnet-tls-libuv-ssl-ffi: override SSL_BACKEND := ffi
test-pnet-tls-libuv-ssl-ffi: test-certs
	rm -rf "$(FASL_CACHE)"
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) \
	  $(QL_INIT) --load cl-pnet/tests/test-pnet-tls.lisp

test-quic-core: clean-cache test-certs
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet-quic/tests/test-suite.lisp

test-quic-extra: clean-cache test-certs
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) --load cl-pnet-quic/tests/test-interop.lisp
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) --load cl-pnet-quic/tests/test-0rtt.lisp
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) --load cl-pnet-quic/tests/test-key-update.lisp
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) --load cl-pnet-quic/tests/test-mtls.lisp
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) --load cl-pnet-quic/tests/test-smoke.lisp

test-datagram: clean-cache test-certs
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet-quic/tests/test-datagram.lisp

test-fuzz: clean-cache
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet-quic/tests/test-fuzz-state.lisp

test-fuzz-parsers: clean-cache
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet-quic/tests/test-fuzz-parsers.lisp

SUITE_PORTS = 18443 18501 18502 18503

# A CCL `ccl` wrapper execs its kernel binary, whose process name is not `ccl`.
ifneq (,$(filter ccl,$(LISP_NAME)))
LEAK_NAMES = $(LISP_NAME) lx86cl64 lx86cl darm64cl
else
LEAK_NAMES = $(LISP_NAME)
endif

ifeq ($(OS),Windows_NT)
check-no-leaks:
	rm -rf "$(FASL_CACHE)"
	@leaked=$$(MSYS2_ARG_CONV_EXCL='*' tasklist.exe /FI "IMAGENAME eq $(LISP_NAME)" /NH 2>/dev/null | grep -iF "$(LISP_NAME)" || true); \
	if [ -n "$$leaked" ]; then \
	  echo "FAIL: Lisp processes still running after the suite:"; \
	  echo "$$leaked"; \
	  exit 1; \
	fi; \
	echo "PASS: no leftover Lisp process"; \
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/check-no-leaks.lisp -- $(SUITE_PORTS)
else
check-no-leaks:
	rm -rf "$(FASL_CACHE)"
	@leaked=$$(for name in $(LEAK_NAMES); do pgrep -x "$$name" || true; done | sort -u); \
	if [ -n "$$leaked" ]; then \
	  echo "FAIL: Lisp processes still running after the suite:"; \
	  for p in $$leaked; do echo "  pid $$p: $$(ps -o args= -p $$p 2>/dev/null)"; done; \
	  exit 1; \
	fi; \
	echo "PASS: no leftover Lisp process"; \
	"$(LISP)" $(LISP_BUILD_FLAGS) $(LISP_BATCH_FLAGS) $(QL_INIT) \
	  --load cl-pnet/tests/check-no-leaks.lisp -- $(SUITE_PORTS)
endif
