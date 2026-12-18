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
add_library(sqisign_nif_main OBJECT sqisign_nif.c)
target_include_directories(sqisign_nif_main PRIVATE "${ERTS_INCLUDE_DIR}")
target_compile_definitions(sqisign_nif_main PRIVATE SQISIGN_NIF_BACKEND="${SQISIGN_BUILD_TYPE}")
set_target_properties(sqisign_nif_main PROPERTIES C_STANDARD 11 C_VISIBILITY_PRESET hidden)
target_compile_options(sqisign_nif_main PRIVATE -Wall -Wextra -Werror)

add_library(sqisign_nif MODULE $<TARGET_OBJECTS:sqisign_nif_main>)

# One small object per level that includes that level's api.h and exports a
# table of sizes and function pointers. api.h cannot be included for more than
# one level in the same translation unit.
foreach(LEVEL ${SQISIGN_LEVELS})
  add_library(sqisign_nif_${LEVEL} OBJECT variant.c)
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
  add_library(sqisign_nif_common_${LEVEL} STATIC
    "${SQISIGN_SOURCE_DIR}/src/common/generic/prng.c"
    "${SQISIGN_SOURCE_DIR}/src/common/generic/mem.c")
  target_include_directories(sqisign_nif_common_${LEVEL} PRIVATE
    "${SQISIGN_SOURCE_DIR}/src/common/generic/include" "${SQISIGN_SOURCE_DIR}/include")
  target_compile_definitions(sqisign_nif_common_${LEVEL} PRIVATE
    SQISIGN_VARIANT=${LEVEL} SQISIGN_BUILD_TYPE_${SQISIGN_BUILD_TYPE_UPPER} ENABLE_SIGN)
  set_target_properties(sqisign_nif_common_${LEVEL} PROPERTIES C_STANDARD 11 POSITION_INDEPENDENT_CODE ON)

  target_link_libraries(sqisign_nif PRIVATE sqisign_${LEVEL}_nistapi sqisign_nif_common_${LEVEL})
endforeach()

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
