#!/bin/sh
# Builds the WebAssembly half of the offline copy (cmd/mhpwasm) and copies the matching Go JS runtime glue.
# Run via `go generate ./internal/offline` before building mhp (the outputs are embedded).
set -e
cd "$(dirname "$0")"
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o mhp.wasm ../../cmd/mhpwasm
# zstd -19: 1.7 MB against gzip -9's 2.2; the page unpacks it with fzstd.js (browsers unpack only gzip/deflate natively,
# and the zstd decoder inside the wasm cannot unpack the wasm itself)
zstd -q -19 -f --rm mhp.wasm -o mhp.wasm.zst
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" wasm_exec.js
