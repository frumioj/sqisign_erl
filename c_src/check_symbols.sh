#!/bin/sh
# Link checks for the NIF that the linker itself does not do.
#
# 1. No global symbol may be defined in more than one of the static libraries
#    linked into the NIF. With static archives the linker does not report such
#    clashes; it silently uses whichever copy it finds first, which for the
#    level-dependent big-integer code means memory corruption.
# 2. The NIF must not have unresolved SQIsign symbols. On macOS the NIF is
#    linked with -undefined dynamic_lookup (so enif_* resolve at load time),
#    which also hides missing library symbols until the NIF fails to load.
#
# Usage: check_symbols.sh <cmake build dir> <path to sqisign_nif.so>
set -eu

build_dir=$1
nif=$2

# SQIsign's static libraries; its test builds (deterministic RNG) are never
# linked into the NIF. (The per-level prng.c/mem.c are linked as objects, so
# the linker itself rejects duplicates among them.)
archives=$(find "$build_dir" -name 'libsqisign_*.a' ! -name '*test*' | sort)
if [ -z "$archives" ]; then
    echo "check_symbols: no SQIsign archives found under $build_dir" >&2
    exit 1
fi

# Each archive's defined global symbols, once per archive; then any symbol
# that appears in more than one archive.
dups=$(for a in $archives; do
           "${NM:-nm}" -g "$a" 2>/dev/null | awk 'NF == 3 && $2 ~ /^[TDBSRC]$/ { print $3 }' | sort -u
       done | sort | uniq -d)

if [ -n "$dups" ]; then
    count=$(printf '%s\n' "$dups" | wc -l | tr -d ' ')
    echo "check_symbols: $count symbol(s) defined in more than one SQIsign library, e.g.:" >&2
    printf '%s\n' "$dups" | head -10 >&2
    exit 1
fi

if [ -n "$nif" ]; then
    missing=$("${NM:-nm}" -u "$nif" | grep -E 'sqisign|prng|randombytes|ibz_|quat_|ec_|fp2?_' || true)
    if [ -n "$missing" ]; then
        echo "check_symbols: $nif has unresolved SQIsign symbols:" >&2
        printf '%s\n' "$missing" | head -10 >&2
        exit 1
    fi
fi

echo "check_symbols: OK ($(printf '%s\n' "$archives" | wc -l | tr -d ' ') libraries, no duplicates, no unresolved SQIsign symbols)"
