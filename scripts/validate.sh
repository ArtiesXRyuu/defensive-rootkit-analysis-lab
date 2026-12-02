#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
export CXX="${LAB_COMPILER:-g++}"
configuration="${LAB_CONFIGURATION:-Release}"
extra=()
if [[ "$configuration" == Sanitized ]]; then
  configuration=Debug
  extra+=("-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer")
  extra+=("-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined")
fi
cmake -S . -B build/part04 -G Ninja "-DCMAKE_BUILD_TYPE=$configuration" "${extra[@]}"
cmake --build build/part04
ctest --test-dir build/part04 --output-on-failure
if [[ "${LAB_CONFIGURATION:-}" != Sanitized ]]; then
  build/part10/ci-venv/bin/python -B scripts/validate.py core
fi
