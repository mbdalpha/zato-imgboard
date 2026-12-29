#!/usr/bin/env bash
# Local run: scanner + web on http://127.0.0.1:3003, admin on http://127.0.0.1:3004
set -euo pipefail
cd "$(dirname "$0")"
[ -f model/model.onnx ] && [ -f lists/words.txt ] && [ -f lists/ip-spam6.txt ] || ./fetch.sh
export ORT_LIB="${ORT_LIB:-$(nix build --no-link --print-out-paths nixpkgs#onnxruntime)/lib/libonnxruntime.so}"
export ZATO_DATA="${ZATO_DATA:-$PWD/data}"
export ZATO_SOCKET="${ZATO_SOCKET:-$ZATO_DATA/scan.sock}"
mkdir -p "$ZATO_DATA" && chmod 700 "$ZATO_DATA"
GOTOOLCHAIN=auto go build -o bin/zato .
[ -f "$ZATO_DATA/admin.hash" ] || ./bin/zato set-password
./bin/zato scan & scan=$!
trap 'kill $scan 2>/dev/null' EXIT
./bin/zato web
