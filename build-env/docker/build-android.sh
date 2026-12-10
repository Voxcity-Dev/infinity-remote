#!/usr/bin/env bash
# Infinity Remote - build Android (JNI puro, sem Flutter) dentro do container
# infinity-remote-build:android.
#
# Uso (de dentro da raiz do repo, no host):
#   docker build -t infinity-remote-build:android -f build-env/docker/Dockerfile.android build-env/docker
#   C=$HOME/.cache/infinity-remote-android
#   mkdir -p "$C/vcpkg-installed"
#   docker run --rm --cpus=4 --memory=16g -u $(id -u):$(id -g) \
#     -v "$PWD":/workspace -v "$C":/cache -v "$C/vcpkg-installed":/opt/vcpkg/installed \
#     infinity-remote-build:android bash build-env/docker/build-android.sh <homolog|prod> [abi...]
#
# ABIs aceitas: arm64-v8a armeabi-v7a x86_64 (padrão: todas as 3).
# Saída: dist-android/<abi>/librustdesk.so e dist-android/<abi>/libc++_shared.so
set -euo pipefail

ENV_NAME="${1:?uso: build-android.sh <homolog|prod> [abi...]}"
shift
ABIS=("$@")
if [ "${#ABIS[@]}" -eq 0 ]; then
  ABIS=(arm64-v8a armeabi-v7a x86_64)
fi

cd /workspace

export CARGO_HOME=/cache/cargo
export PATH=/cache/cargo/bin:/opt/cargo/bin:$PATH
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export VCPKG_MAX_CONCURRENCY="${VCPKG_MAX_CONCURRENCY:-4}"
export CARGO_INCREMENTAL=0
mkdir -p "$CARGO_HOME" "$HOME" "$VCPKG_DEFAULT_BINARY_CACHE" "$VCPKG_DOWNLOADS" dist-android
[ -e "$CARGO_HOME/bin" ] || ln -s /opt/cargo/bin "$CARGO_HOME/bin"

# shellcheck source=../carregar-env.sh
. build-env/carregar-env.sh "$ENV_NAME"

t0=$(date +%s)
step() { echo; echo "== [$(( $(date +%s) - t0 ))s] $*"; }

for abi in "${ABIS[@]}"; do
  case "$abi" in
    arm64-v8a)
      TARGET=aarch64-linux-android
      NDK_LIB_DIR=aarch64-linux-android
      ;;
    armeabi-v7a)
      TARGET=armv7-linux-androideabi
      NDK_LIB_DIR=arm-linux-androideabi
      ;;
    x86_64)
      TARGET=x86_64-linux-android
      NDK_LIB_DIR=x86_64-linux-android
      ;;
    *)
      echo "ERRO: ABI '${abi}' inválida (use arm64-v8a, armeabi-v7a ou x86_64)" >&2
      exit 1
      ;;
  esac

  step "vcpkg deps (${abi})"
  ./flutter/build_android_deps.sh "$abi"

  step "cargo ndk (${abi} -> ${TARGET}, sem flutter)"
  cargo ndk --platform 21 --target "$TARGET" build --locked --release --lib

  mkdir -p "dist-android/${abi}"
  cp "target/${TARGET}/release/liblibrustdesk.so" "dist-android/${abi}/librustdesk.so"
  cp "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/${NDK_LIB_DIR}/libc++_shared.so" \
     "dist-android/${abi}/libc++_shared.so"
done

step "fim"
ls -lh dist-android/*/*.so
sha256sum dist-android/*/*.so
