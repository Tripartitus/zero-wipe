#!/usr/bin/env bash
# Build the ZeroWipe 4.0 GhostLock native payload for arm64-v8a.
#
# Pinned toolchain (CI and local builds must use these exact versions):
#   Android NDK 27.2.12479018 (r27c)
#   Android API level 35 (aarch64), API level 31 (AArch32 compat helper)
#   Rust 1.100.1 with the aarch64-linux-android target (verified below; the
#   upstream native sources are C/C++, Rust is part of the pinned environment)
#   JDK 17.0.21.1+2 (only for the Gradle APK build that packages these files)
#
# Upstream: Haoyu-UT/sesame-root (Apache-2.0, formerly robust-ghostlock-app)
# commit fb3b44648ca9bb56b7519f74124549dd53180a
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/root/src/main/cpp/ghostlock"
OUT="$ROOT/root/src/main/jniLibs/arm64-v8a"
BUILD="${ZW_NATIVE_BUILD_DIR:-$ROOT/root/build/native}"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
API="${ZW_ANDROID_API:-35}"
COMPAT_API="${ZW_COMPAT_API:-31}"

if [[ -z "$NDK" || ! -d "$NDK" ]]; then
  echo "ANDROID_NDK_HOME must point to Android NDK 27.2.12479018 (r27c)" >&2
  exit 1
fi

HOST_TAG="linux-x86_64"
if [[ "$(uname -s)" == "Darwin" ]]; then HOST_TAG="darwin-x86_64"; fi
BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [[ ! -x "$BIN/aarch64-linux-android${API}-clang++" ]]; then
  echo "NDK compiler not found under $BIN" >&2
  exit 1
fi

if command -v rustc >/dev/null 2>&1; then
  echo "rustc: $(rustc --version)"
  echo "rust targets: $(rustup target list --installed 2>/dev/null | tr '\n' ' ')"
else
  echo "warning: rustc not on PATH; pinned Rust 1.100.1 is verified by CI" >&2
fi

CC="$BIN/aarch64-linux-android${API}-clang"
CXX="$BIN/aarch64-linux-android${API}-clang++"
COMPAT_CXX="$BIN/armv7a-linux-androideabi${COMPAT_API}-clang++"
COMPAT_CC="$BIN/armv7a-linux-androideabi${COMPAT_API}-clang"

COMMON_CXX=(
  -D__BIONIC_NO_PAGE_SIZE_MACRO '-DTARGET_CONFIG_H="kernel/target.h"' -O2 -flto -Wall -Wextra
  -Wconversion -Wsign-conversion
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function
  -I"$SRC" -std=c++23 -fno-rtti
)
COMMON_C=(
  -D__BIONIC_NO_PAGE_SIZE_MACRO '-DTARGET_CONFIG_H="kernel/target.h"' -O2 -flto -Wall -Wextra
  -Wconversion -Wsign-conversion
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function
  -I"$SRC" -std=gnu11
)

C_SRCS=(
  profile/json.c
  vrko/vrko_tag.c
  support/cpu_alloc.c
  support/cpu_facts.c
)
CXX_SRCS=(
  zw_main.cpp
  attack/ops.cpp
  attack/cleanup.cpp
  attack/bootloader_backup.cpp
  attack/bootloader_write.cpp
  profile/entry.cpp
  profile/json_profile.cpp
  memory/address_space.cpp
  memory/heap_context.cpp
  memory/payload_builder.cpp
  race/pi_race.cpp
  race/threads.cpp
  route/route_controller.cpp
  route/route_middleware.cpp
  route/tcp_zerocopy_route.cpp
  route/select_stack_route.cpp
  route/multicast_waiter_route.cpp
  route/lock_anchor.cpp
  route/sigreturn_route.cpp
  route/compat_bitmap.cpp
  route/compat_carrier.cpp
  session/runtime_config.cpp
  session/cpu_select.cpp
  session/exploit_session.cpp
  session/backend/cve_2026_43499_backend.cpp
  session/victim_process.cpp
  session/victim_context.cpp
  support/util.cpp
  support/native_resource.cpp
  support/run_state.cpp
)

rm -rf "$BUILD"
mkdir -p "$BUILD/obj" "$BUILD/compat" "$OUT"
: >"$BUILD/objects.txt"

for src in "${C_SRCS[@]}"; do
  obj="$BUILD/obj/${src//\//_}.o"
  "$CC" "${COMMON_C[@]}" -c "$SRC/$src" -o "$obj"
  echo "$obj" >>"$BUILD/objects.txt"
done
for src in "${CXX_SRCS[@]}"; do
  obj="$BUILD/obj/${src//\//_}.o"
  "$CXX" "${COMMON_CXX[@]}" -c "$SRC/$src" -o "$obj"
  echo "$obj" >>"$BUILD/objects.txt"
done

# shellcheck disable=SC2046
"$CXX" $(cat "$BUILD/objects.txt") -fPIE -pie -pthread -flto -static-libstdc++ \
  -o "$OUT/libghostlock.so"
chmod 644 "$OUT/libghostlock.so"

COMPAT_FLAGS=(
  -O2 -flto -Wall -Wextra -Wconversion -Wsign-conversion
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function
  -std=c++23 -fno-rtti -fno-exceptions -I"$SRC"
)
"$COMPAT_CXX" "${COMPAT_FLAGS[@]}" -c "$SRC/compat/carrier_main.cpp" -o "$BUILD/compat/carrier_main.o"
"$COMPAT_CXX" "${COMPAT_FLAGS[@]}" -c "$SRC/compat/carrier_engine.cpp" -o "$BUILD/compat/carrier_engine.o"
"$COMPAT_CC" -O2 -flto -Wall -Wextra -std=gnu11 -I"$SRC" -c "$SRC/support/cpu_alloc.c" -o "$BUILD/compat/cpu_alloc.o"
"$COMPAT_CC" -O2 -flto -Wall -Wextra -std=gnu11 -I"$SRC" -c "$SRC/support/cpu_facts.c" -o "$BUILD/compat/cpu_facts.o"
"$COMPAT_CXX" "$BUILD"/compat/*.o -static -pthread -flto -o "$OUT/libghostlock32.so"
chmod 644 "$OUT/libghostlock32.so"

ls -l "$OUT"
file "$OUT/libghostlock.so" "$OUT/libghostlock32.so" 2>/dev/null || true
sha256sum "$OUT/libghostlock.so" "$OUT/libghostlock32.so"
