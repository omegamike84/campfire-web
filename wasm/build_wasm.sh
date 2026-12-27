#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${SCRIPT_DIR}/.cache"
LIBOQS_SRC="${CACHE_DIR}/liboqs"
LIBOQS_BUILD="${CACHE_DIR}/liboqs-build"
MONO_SRC="${CACHE_DIR}/monocypher"
OUT_DIR="${WEB_ROOT}/public/assets"
OUT_WASM="${OUT_DIR}/campfire_pq.wasm"

EMSDK_DIR="${EMSDK_DIR:-${HOME}/emsdk}"
if [[ -f "${EMSDK_DIR}/emsdk_env.sh" ]]; then
  # shellcheck disable=SC1090
  source "${EMSDK_DIR}/emsdk_env.sh" >/dev/null
fi

if ! command -v emcc >/dev/null 2>&1; then
  echo "error: emcc not found (set EMSDK_DIR or activate emsdk)" >&2
  exit 1
fi

if [[ ! -d "${LIBOQS_SRC}" || ! -d "${MONO_SRC}" ]]; then
  echo "error: missing ${LIBOQS_SRC} or ${MONO_SRC} (clone pinned liboqs 0.15.0 & monocypher 4.0.2)" >&2
  exit 1
fi

mkdir -p "${LIBOQS_BUILD}" "${OUT_DIR}"

echo "==> Configuring liboqs (minimal ML-KEM-768 + ML-DSA-65, no OpenSSL)..."
emcmake cmake -S "${LIBOQS_SRC}" -B "${LIBOQS_BUILD}" \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=OFF \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_PERMIT_UNSUPPORTED_ARCHITECTURE=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;SIG_ml_dsa_65"

echo "==> Building liboqs..."
cmake --build "${LIBOQS_BUILD}" --target oqs --parallel

echo "==> Compiling standalone campfire_pq.wasm..."
emcc -O2 \
  -I"${LIBOQS_BUILD}/include" \
  -I"${MONO_SRC}/src" \
  -I"${MONO_SRC}/src/optional" \
  "${SCRIPT_DIR}/campfire_pq.c" \
  "${MONO_SRC}/src/monocypher.c" \
  "${MONO_SRC}/src/optional/monocypher-ed25519.c" \
  "${LIBOQS_BUILD}/lib/liboqs.a" \
  -sSTANDALONE_WASM=1 \
  --no-entry \
  -sERROR_ON_UNDEFINED_SYMBOLS=0 \
  -sALLOW_MEMORY_GROWTH=1 \
  -sINITIAL_MEMORY=4194304 \
  -sMAXIMUM_MEMORY=268435456 \
  -sSTACK_SIZE=1048576 \
  -sEXPORTED_FUNCTIONS='["_cf_init","_cf_alloc","_cf_free","_cf_wipe_and_free","_cf_mlkem768_keypair","_cf_mlkem768_encaps","_cf_mlkem768_decaps","_cf_x25519_pubkey","_cf_x25519_dh","_cf_mldsa65_keypair","_cf_mldsa65_sign","_cf_mldsa65_verify","_cf_ed25519_pubkey","_cf_ed25519_sign","_cf_ed25519_verify","_cf_argon2id"]' \
  -o "${OUT_WASM}"

chmod 0644 "${OUT_WASM}"

SIZE_BYTES="$(wc -c < "${OUT_WASM}")"
SRI_HASH="$(openssl dgst -sha384 -binary "${OUT_WASM}" | openssl base64 -A)"
echo "==> Built ${OUT_WASM} (${SIZE_BYTES} bytes)"
echo "==> SRI: sha384-${SRI_HASH}"
