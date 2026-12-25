#!/bin/bash
# Runs the tests/memcheck.rs of a crate under valgrind, which reports every branch
# and every address that depends on memory marked as secret: see
# secret-bytes/src/memcheck.rs. Linux, x86-64 or AArch64.
#
#   tools/memcheck.sh <crate> [test filter]
#
# MEMCHECK_FLAGS   more flags for the compiler (-C target-cpu=x86-64-v3, say)
# VALGRIND_FLAGS   more flags for valgrind (-s for every place it reports)
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { sed -n '2,10p' "$0"; exit 2; }
crate=$1; shift
target=$(rustc -vV | sed -n 's/^host: //p')
var=CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_RUNNER
# What memcheck reports on purpose in the tests' own counter-examples goes to
# stderr too; whether the count was as expected is for the tests to say.
export "$var=valgrind --quiet --error-limit=no --num-callers=6 --read-inline-info=no --suppressions=$PWD/tools/valgrind.supp ${VALGRIND_FLAGS:-}"
# Linked statically: valgrind wants the debug symbols of a shared C library, which
# not every machine has.
export RUSTFLAGS="--cfg secret_bytes_memcheck -C target-feature=+crt-static ${MEMCHECK_FLAGS:-}"
# A target directory of its own, or every build after this one starts anew.
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target}/memcheck
exec cargo test --release --package "$crate" --test memcheck -- --test-threads=1 "$@"
