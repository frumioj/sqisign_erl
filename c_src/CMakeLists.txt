# Builds sqisign_nif.so in the build directory (the Makefile copies it to
# priv/): the Erlang NIF linked statically against all
# three SQIsign parameter sets from the vendored library.
cmake_minimum_required(VERSION 3.13)
project(sqisign_nif C)

set(SQISIGN_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../vendor/the-sqisign" CACHE PATH "SQIsign source tree")
set(ERTS_INCLUDE_DIR "" CACHE PATH "erts include directory (contains erl_nif.h)")
set(SQISIGN_BUILD_TYPE "ref" CACHE STRING "SQIsign backend: ref, broadwell or arm64")

if(NOT EXISTS "${ERTS_INCLUDE_DIR}/erl_nif.h")
  message(FATAL_ERROR "erl_nif.h not found in ERTS_INCLUDE_DIR='${ERTS_INCLUDE_DIR}'")
endif()
if(NOT EXISTS "${SQISIGN_SOURCE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "SQIsign sources missing at ${SQISIGN_SOURCE_DIR}; run: git submodule update --init")
endif()

set(SQISIGN_LEVELS p324_3 p500_27 p664_17)
string(TOUPPER "${SQISIGN_BUILD_TYPE}" SQISIGN_BUILD_TYPE_UPPER)

# Static libraries only, linked into one loadable module.
set(BUILD_SHARED_LIBS OFF)

# SQIsign enables link-time optimization for its own libraries (except in
# Debug builds). With GCC that produces "slim" LTO objects, containing only
# compiler IR, which resolve only if the final link also runs with LTO. So
# use LTO for our targets and the NIF link whenever the toolchain supports
# it. (macOS's linker reads Clang's LTO bitcode either way, which is why a
# mismatch only fails on Linux.)
include(CheckIPOSupported)
check_ipo_supported(RESULT SQISIGN_NIF_IPO_SUPPORTED OUTPUT SQISIGN_NIF_IPO_OUTPUT LANGUAGES C)
if(SQISIGN_NIF_IPO_SUPPORTED)
  set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
else()
  message(STATUS "LTO not supported by this toolchain: ${SQISIGN_NIF_IPO_OUTPUT}")
endif()
set(ENABLE_SIGN ON CACHE BOOL "" FORCE)

# All three levels go into one binary. Without this, each level defines the
# same level-dependent sqisign_gen_* symbols (bounded big integers) and the
# linker silently picks one level's copy for all of them.
# Directory-scoped so it also applies to the SQIsign subproject below.
add_compile_definitions(SQISIGN_NAMESPACE_GENERIC_AS_VARIANT=1)

add_subdirectory("${SQISIGN_SOURCE_DIR}" sqisign EXCLUDE_FROM_ALL)

# The NIF's own code is compiled on its own, with no SQIsign usage
# requirements: each level's library carries a different SQISIGN_VARIANT
# definition, and linking all three would put conflicting copies on the
# compile line. The module target below only links objects and libraries.
add_library(sqisign_nif_main OBJECT sqisign_nif.c secure.c hedge.c)
# hedge.c uses SQIsign's SHAKE256 (fips202.h, level-independent).
target_include_directories(sqisign_nif_main PRIVATE "${ERTS_INCLUDE_DIR}"
  "${SQISIGN_SOURCE_DIR}/src/common/generic/include")
target_compile_definitions(sqisign_nif_main PRIVATE SQISIGN_NIF_BACKEND="${SQISIGN_BUILD_TYPE}")
# Everything here ends up in a shared module, so it must be position
# independent. CMake does not add -fPIC to OBJECT libraries by itself, and
# without it x86-64 GCC uses the executable-only TLS model for hedge.c's
# thread-local state (R_X86_64_TPOFF32), which the module link rejects.
set_target_properties(sqisign_nif_main PROPERTIES C_STANDARD 11 C_VISIBILITY_PRESET hidden
  POSITION_INDEPENDENT_CODE ON)
target_compile_options(sqisign_nif_main PRIVATE -Wall -Wextra -Werror)

add_library(sqisign_nif MODULE $<TARGET_OBJECTS:sqisign_nif_main>)

# One small object per level that includes that level's api.h and exports a
# table of sizes and function pointers. api.h cannot be included for more than
# one level in the same translation unit.
foreach(LEVEL ${SQISIGN_LEVELS})
  add_library(sqisign_nif_${LEVEL} OBJECT variant.c)
  set_target_properties(sqisign_nif_${LEVEL} PROPERTIES POSITION_INDEPENDENT_CODE ON)
  target_link_libraries(sqisign_nif_${LEVEL} PRIVATE sqisign_${LEVEL}_nistapi)
  # The SQIsign build sets these per directory, so they do not reach this
  # directory's targets; api.h needs them to resolve namespaced symbol names.
  target_compile_definitions(sqisign_nif_${LEVEL} PRIVATE
    SQISIGN_BUILD_TYPE_${SQISIGN_BUILD_TYPE_UPPER}
    ENABLE_SIGN
    SQISIGN_NIF_VARIANT=sqisign_nif_${LEVEL})
  target_sources(sqisign_nif PRIVATE $<TARGET_OBJECTS:sqisign_nif_${LEVEL}>)

  # SQIsign compiles its common library once, with no level set. With
  # SQISIGN_NAMESPACE_GENERIC_AS_VARIANT the level code expects per-level PRNG
  # symbols (sqisign_<level>_<type>_prng_*, and the sqisign_secure_* helpers
  # prng.c uses), which that single copy does not define, so build prng.c and
  # mem.c once per level. The rest of the common code (randombytes, SHAKE, ...)
  # is level-independent and not namespaced, and still comes from
  # sqisign_common_sys. check_symbols.sh fails the build if anything is missing.
  #
  # These are object files linked directly into the NIF, not a static
  # library: GNU ld scans static archives once, left to right, and only takes
  # members that resolve symbols already seen as missing. The SQIsign
  # libraries that call the PRNG come later on the link line, so an archive
  # here would be skipped (macOS's ld does not care about order). Objects are
  # always linked, and since all their symbols are level-prefixed, a
  # duplicate would be a hard link error.
  add_library(sqisign_nif_common_${LEVEL} OBJECT
    "${SQISIGN_SOURCE_DIR}/src/common/generic/prng.c"
    "${SQISIGN_SOURCE_DIR}/src/common/generic/mem.c")
  target_include_directories(sqisign_nif_common_${LEVEL} PRIVATE
    "${SQISIGN_SOURCE_DIR}/src/common/generic/include" "${SQISIGN_SOURCE_DIR}/include")
  # randombytes is renamed in these objects only, so the library's one
  # draw of randomness (prng_seed) goes to hedge.c, which derives the hedged
  # seed while a signature is being made. The vendored sources are unchanged.
  target_compile_definitions(sqisign_nif_common_${LEVEL} PRIVATE
    SQISIGN_VARIANT=${LEVEL} SQISIGN_BUILD_TYPE_${SQISIGN_BUILD_TYPE_UPPER} ENABLE_SIGN
    randombytes=sqisign_nif_randombytes)
  set_target_properties(sqisign_nif_common_${LEVEL} PROPERTIES C_STANDARD 11 POSITION_INDEPENDENT_CODE ON)
  target_sources(sqisign_nif PRIVATE $<TARGET_OBJECTS:sqisign_nif_common_${LEVEL}>)

  target_link_libraries(sqisign_nif PRIVATE sqisign_${LEVEL}_nistapi)
endforeach()

# The per-level prng.c objects call SHAKE in sqisign_common_sys. Linking it
# last-listed here keeps it after everything that needs it.
target_link_libraries(sqisign_nif PRIVATE sqisign_common_sys)

# keypair and sign run on threads with private stacks (secure.c).
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
target_link_libraries(sqisign_nif PRIVATE Threads::Threads)

set_target_properties(sqisign_nif PROPERTIES
  PREFIX ""
  SUFFIX ".so"
  LINKER_LANGUAGE C)

# Export only nif_init; everything else (including SQIsign's crypto_sign_*)
# stays private to the module.
if(APPLE)
  target_link_options(sqisign_nif PRIVATE -undefined dynamic_lookup -Wl,-exported_symbol,_nif_init)
else()
  target_link_options(sqisign_nif PRIVATE "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
endif()
