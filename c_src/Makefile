# Called by rebar3 (see rebar.config). Configures and builds the NIF with CMake.
#
# Variables you can override (as make variables or environment variables):
#   SQISIGN_BACKEND  ref | arm64 | broadwell  (default: arm64 on 64-bit ARM, ref elsewhere)
#   CMAKE            cmake executable (default: cmake)
#   NM               nm executable used by the link checks (default: nm)
#   SANITIZE         address  - build with AddressSanitizer, for development
#                    only; see the README for how to run the tests with it
#
# broadwell needs BMI2/ADX, so a binary built with it only runs on CPUs that
# have them; it is never chosen automatically.

CMAKE ?= cmake
ERL ?= erl
NM ?= nm
export NM

# For SANITIZE=address test runs, libasan is preloaded into the Erlang VM
# (see the README). Keep it out of the build tools this Makefile runs: CMake,
# for one, crashes with it preloaded.
unexport LD_PRELOAD

UNAME_M := $(shell uname -m)
ifneq (,$(filter arm64 aarch64,$(UNAME_M)))
DEFAULT_BACKEND := arm64
else
DEFAULT_BACKEND := ref
endif
SQISIGN_BACKEND ?= $(DEFAULT_BACKEND)

ifeq (,$(filter ref arm64 broadwell,$(SQISIGN_BACKEND)))
$(error SQISIGN_BACKEND must be ref, arm64 or broadwell (got '$(SQISIGN_BACKEND)'))
endif

CMAKE_EXTRA :=
BUILD_SUFFIX :=
ifeq ($(SANITIZE),address)
CMAKE_EXTRA := -DCMAKE_BUILD_TYPE=RelWithDebInfo \
	"-DCMAKE_C_FLAGS=-fsanitize=address -fno-omit-frame-pointer" \
	"-DCMAKE_MODULE_LINKER_FLAGS=-fsanitize=address"
BUILD_SUFFIX := -asan
else ifneq (,$(SANITIZE))
$(error SANITIZE must be empty or 'address' (got '$(SANITIZE)'))
else
CMAKE_EXTRA := -DCMAKE_BUILD_TYPE=Release
endif

BUILD_DIR := $(CURDIR)/_build/$(SQISIGN_BACKEND)$(BUILD_SUFFIX)
PRIV_DIR := $(abspath $(CURDIR)/../priv)
NIF := $(PRIV_DIR)/sqisign_nif.so

ERTS_INCLUDE_DIR ?= $(shell $(ERL) -noshell -eval 'io:format("~ts/erts-~ts/include", [code:root_dir(), erlang:system_info(version)]), halt().' 2>/dev/null)

.PHONY: all configure clean

all: configure
	$(CMAKE) --build $(BUILD_DIR) --target sqisign_nif --parallel
	sh ./check_symbols.sh $(BUILD_DIR) $(BUILD_DIR)/sqisign_nif.so
	@mkdir -p $(PRIV_DIR)
	@# Always install: each backend has its own build directory, so the file
	@# in priv/ may come from a different backend than the one just built.
	@# Copy then rename rather than copying over the old file: macOS caches a
	@# binary's code signature per file, and loading a file rewritten in place
	@# gets the process killed (SIGKILL) on Apple Silicon.
	cp $(BUILD_DIR)/sqisign_nif.so $(NIF).tmp
	mv -f $(NIF).tmp $(NIF)

configure:
	@command -v $(CMAKE) >/dev/null 2>&1 || { echo "cmake not found (need 3.13+); install it or set CMAKE=/path/to/cmake" >&2; exit 1; }
	@command -v $(NM) >/dev/null 2>&1 || { echo "nm not found (needed for link checks); install binutils or set NM=/path/to/nm" >&2; exit 1; }
	@test -f ../vendor/the-sqisign/CMakeLists.txt || { echo "SQIsign sources missing; run: git submodule update --init" >&2; exit 1; }
	@test -f "$(ERTS_INCLUDE_DIR)/erl_nif.h" || { echo "erl_nif.h not found (ERTS_INCLUDE_DIR='$(ERTS_INCLUDE_DIR)'); check that '$(ERL)' runs, or set ERTS_INCLUDE_DIR" >&2; exit 1; }
	$(CMAKE) -S . -B $(BUILD_DIR) \
		-DSQISIGN_BUILD_TYPE=$(SQISIGN_BACKEND) \
		-DERTS_INCLUDE_DIR=$(ERTS_INCLUDE_DIR) \
		$(CMAKE_EXTRA) >/dev/null

clean:
	rm -rf $(CURDIR)/_build $(NIF)
