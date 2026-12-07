#!/usr/bin/env bash
#
# mayhem/build.sh — build hlsdl's fuzz harnesses (sanitized) and the upstream CLI (normal flags,
# the test.sh oracle). Runs as `mayhem` in /mayhem; re-runnable and offline (deps are apt pkgs).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) The project, sanitized: every upstream source except main.c (the harnesses replace main()),
#    with the same sources/defines upstream's CMakeLists.txt builds on Linux.
#    build-fuzz/ is covered by upstream's .gitignore (/build-*/).
OBJ=build-fuzz
mkdir -p "$OBJ"
CFLAGS_FUZZ="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu11 -D_GNU_SOURCE=1 -pthread -Isrc"
for s in aes_openssl curl hls misc msg mpegts; do
  $CC $CFLAGS_FUZZ -fsanitize=fuzzer-no-link -c "src/$s.c" -o "$OBJ/$s.o"
done
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
PROJ_OBJS=("$OBJ"/aes_openssl.o "$OBJ"/curl.o "$OBJ"/hls.o "$OBJ"/misc.o "$OBJ"/msg.o "$OBJ"/mpegts.o "$OBJ"/lsan_off.o)
LIBS=(-lcurl -lcrypto -lpthread -lstdc++)

# 2) Harnesses. libFuzzer targets get a fuzzer binary + a -standalone reproducer.
for h in fuzz_media_playlist fuzz_master_playlist fuzz_aes128_vod; do
  $CC $CFLAGS_FUZZ -c "mayhem/harnesses/$h.c" -o "$OBJ/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$h.o" "${PROJ_OBJS[@]}" "${LIBS[@]}" -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$h.o" "${PROJ_OBJS[@]}" "${LIBS[@]}" -o "/mayhem/$h-standalone"
done
# File-input targets (their own main(), one process per input): the code they reach exit()s on
# some malformed streams, which a persistent libFuzzer process would report as a crash. Each is
# both the Mayhem target and its own reproducer (copied to -standalone for the naming convention).
for h in fuzz_ts_merge fuzz_sample_aes; do
  $CC $CFLAGS_FUZZ -c "mayhem/harnesses/$h.c" -o "$OBJ/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/$h.o" "${PROJ_OBJS[@]}" "${LIBS[@]}" -o "/mayhem/$h"
  cp -f "/mayhem/$h" "/mayhem/$h-standalone"
done

# 3) The upstream CLI with upstream's CMake and NORMAL flags (the test.sh oracle).
#    build-tests/ is covered by upstream's .gitignore (/build-*/).
cmake -S . -B build-tests -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS"
