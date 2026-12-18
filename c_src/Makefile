# Called by rebar3 (see rebar.config). Configures and builds the NIF with CMake.
#
# Variables you can override:
#   SQISIGN_BACKEND  ref | arm64 | broadwell  (default: arm64 on 64-bit ARM, ref elsewhere)
#   CMAKE            cmake executable (default: cmake)
#
# broadwell needs BMI2/ADX, so a binary built with it only runs on CPUs that
# have them; it is never chosen automatically.

CMAKE ?= cmake
ERL ?= erl

UNAME_M := $(shell uname -m)
ifneq (,$(filter arm64 aarch64,$(UNAME_M)))
DEFAULT_BACKEND := arm64
else
DEFAULT_BACKEND := ref
endif
SQISIGN_BACKEND ?= $(DEFAULT_BACKEND)

BUILD_DIR := $(CURDIR)/_build/$(SQISIGN_BACKEND)
PRIV_DIR := $(abspath $(CURDIR)/../priv)
NIF := $(PRIV_DIR)/sqisign_nif.so

ERTS_INCLUDE_DIR ?= $(shell $(ERL) -noshell -eval 'io:format("~ts/erts-~ts/include", [code:root_dir(), erlang:system_info(version)]), halt().')

.PHONY: all configure clean

all: configure
	$(CMAKE) --build $(BUILD_DIR) --target sqisign_nif --parallel
	./check_symbols.sh $(BUILD_DIR) $(BUILD_DIR)/sqisign_nif.so
	@mkdir -p $(PRIV_DIR)
	@# Always copy: each backend has its own build directory, so the file in
	@# priv/ may come from a different backend than the one just built.
	cp $(BUILD_DIR)/sqisign_nif.so $(NIF)

configure:
	@command -v $(CMAKE) >/dev/null 2>&1 || { echo "cmake not found (need 3.13+); install it or set CMAKE=/path/to/cmake" >&2; exit 1; }
	@test -f ../vendor/the-sqisign/CMakeLists.txt || { echo "SQIsign sources missing; run: git submodule update --init" >&2; exit 1; }
	$(CMAKE) -S . -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Release \
		-DSQISIGN_BUILD_TYPE=$(SQISIGN_BACKEND) \
		-DERTS_INCLUDE_DIR=$(ERTS_INCLUDE_DIR) >/dev/null

clean:
	rm -rf $(CURDIR)/_build $(NIF)
