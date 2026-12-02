#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -lt 1 ]]; then printf '%s\n' "Usage: bash scripts/demo.sh VERIFIED_LINUX_WHEEL_CACHE [...]"; exit 2; fi
unset PYTHONPATH PYTHONHOME
mkdir -p build
stage=$(mktemp -d "$(pwd)/build/part11-linux-XXXXXXXX")
mkdir "$stage/source" "$stage/dist" "$stage/outside"
cp CMakeLists.txt pyproject.toml README.md "$stage/source"
for item in src native schemas rules requirements; do
  find "$item" -type f ! -name "*.pyc" ! -path "*/__pycache__/*" -exec cp --parents -t "$stage/source" {} +
done
cmake -S "$stage/source" -B "$stage/native" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build "$stage/native"
python3.12 -m venv "$stage/runtime"
py="$stage/runtime/bin/python"
cache=()
for folder in "$@"; do cache+=(--find-links "$folder"); done
"$py" -m pip --disable-pip-version-check install --no-index "${cache[@]}" --require-hashes -r requirements/part10-runtime-linux-py312.lock -r requirements/part10-validation-linux-py312.lock
"$py" -m build --wheel --no-isolation --outdir "$stage/dist" "$stage/source"
"$py" -m pip --disable-pip-version-check install --no-index --no-deps "$stage"/dist/*.whl
"$py" -m pip --disable-pip-version-check check
install -D "$stage/native/native/defensive-lab-native" "$stage/runtime/libexec/defensive-lab/defensive-lab-native"
"$py" -I -B scripts/demo.py --cli "$stage/runtime/bin/defensive-lab" --outside "$stage/outside" --evidence "$stage/evidence"

