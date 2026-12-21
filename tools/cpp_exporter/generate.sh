#!/bin/sh
# Builds the exporter against the ORIGINAL C++ code (without modifying it) and
# regenerates tests/vectors/cpp_golden.txt. Needs MSYS2 UCRT64 (g++, NTL, GMP).
#   sh tools/cpp_exporter/generate.sh [path_to_cpp_project]
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CPP="${1:-$ROOT/../DKG}"
OUT="${TMPDIR:-/tmp}/cpp_exporter"
mkdir -p "$OUT"
g++ -std=c++17 -O2 -I "$CPP/include" \
    "$HERE/exporter.cpp" \
    "$CPP"/src/protocolo_avss/auxiliares/*.cpp \
    "$CPP"/src/protocolo_avss/deal.cpp "$CPP"/src/protocolo_avss/getshare.cpp \
    -lntl -lgmp $( [ "$(uname -o 2>/dev/null)" = "Msys" ] && echo -lbcrypt ) \
    -o "$OUT/exporter"
"$OUT/exporter" "$ROOT/tests/vectors/cpp_golden.txt"
echo "Wrote $ROOT/tests/vectors/cpp_golden.txt ($(wc -l < "$ROOT/tests/vectors/cpp_golden.txt") lines)"
