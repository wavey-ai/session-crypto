#!/bin/bash
# Lists the divisions in the compiled code of a crate, by function: their time
# depends on the operands on most processors, and memcheck does not see them.
#
#   tools/no_division.sh <crate> [cargo arguments, e.g. --target aarch64-apple-darwin]
#
# It looks at an optimised build of the library by itself. Generic and inline
# functions are compiled where they are used: look at the crate that uses them too,
# or at an example (--example NAME).
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { sed -n '2,10p' "$0"; exit 2; }
crate=$1; shift
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target}/no_division
rm -rf "$CARGO_TARGET_DIR"
what=(--lib); for a in "$@"; do [ "$a" = --example ] && what=(); done
cargo rustc --quiet --release --package "$crate" "${what[@]}" "$@" -- --emit asm -C lto=off -C codegen-units=1
files=$(find "$CARGO_TARGET_DIR" -name "${crate//-/_}*.s" -o -name '*.s' -path '*examples*')
[ -n "$files" ] || { echo "no assembly found"; exit 1; }
# shellcheck disable=SC2086
awk '
  /^[^ \t.#"].*:/ || /^"/ { name = $0 }
  /^[ \t]+(v?p?i?divs?[a-z]*|[us]div|[us]rem|v?div[ps][sd]|v?f?sqrt[a-z]*|fdiv)[ \t]/ { count++; print FILENAME ":" FNR ": " name " " $0 }
  END { print count + 0, "divisions"; exit count > 0 }
' $files
