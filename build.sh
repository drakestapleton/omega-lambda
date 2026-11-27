#!/bin/sh
set -eu

OMC="${OMC:-$HOME/canon/omega-mv/seed/out/omc}"
SHA256_OM="${SHA256_OM:-$HOME/canon/omega-mv/seed/ng/sha256.om}"
PIN_SHA="28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072"

if [ ! -x "$OMC" ]; then
  echo "ERROR: omc not found or not executable: $OMC" >&2
  exit 2
fi
if [ ! -f "$SHA256_OM" ]; then
  echo "ERROR: sha256.om not found: $SHA256_OM" >&2
  exit 2
fi

GOT_SHA="$(sha256sum "$OMC" | awk '{print $1}')"
if [ "$GOT_SHA" != "$PIN_SHA" ]; then
  echo "ERROR: omc sha256 mismatch: got $GOT_SHA expected $PIN_SHA" >&2
  exit 2
fi

mkdir -p bin

compile_unit() {
  out_bin="$1"
  shift
  echo "[omega-lambda] compiling $out_bin"
  {
    printf 'om2\n'
    cat "$SHA256_OM" "$@"
  } | "$OMC" > "${out_bin}.tmp"
  chmod +x "${out_bin}.tmp"
  mv -f "${out_bin}.tmp" "$out_bin"
}

compile_unit bin/omega-lambdad     om/lambda_core.om om/lambda_server.om
compile_unit bin/lambda-gate       om/lambda_core.om om/lambda_gate.om
compile_unit bin/lambda-bench      om/lambda_core.om om/lambda_bench.om
compile_unit bin/lambda-threat-gate om/lambda_core.om om/lambda_threat_suite.om

ls -lh bin/omega-lambdad bin/lambda-gate bin/lambda-bench bin/lambda-threat-gate
sha256sum bin/omega-lambdad bin/lambda-gate bin/lambda-bench bin/lambda-threat-gate
