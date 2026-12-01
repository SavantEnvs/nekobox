#!/usr/bin/env bash
#
# mayhem/build.sh — builds nekobox's subscription/import code into libFuzzer harnesses, their
# standalone reproducers, and the known-answer self test (mayhem/selftest).
#
# Upstream's CMake builds one monolithic Qt Widgets GUI executable (plus a Go core), so instead
# of building the app we compile the production translation units that make up the import /
# export / config-builder code (src/gharqad/configs, dataStore, ...) directly, exactly as the
# CMake target does (C++20, include roots src/ and the thrift gen dir, SKIP_LEVELDB /
# SKIP_JS_UPDATER), once with $SANITIZER_FLAGS for the fuzzers and once with normal flags for
# the self test. GUI-only definitions from main.cpp are in mayhem/harnesses/nk_app_globals.cpp.
#
# Dependencies: Qt6, yaml-cpp, OpenSSL, Boost, thrift, libcurl from apt; cpr (upstream's git
# submodule src/3rdparty/cpr, not packaged in Debian) prebuilt at the submodule's commit under
# /opt/toolchains/deps/cpr-cdbbd90 by mayhem/Dockerfile. No network access.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${CPR_PREFIX:=/opt/toolchains/deps/cpr-cdbbd90}"
export SRC SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
M="$SRC/mayhem"
B="$M/build"
OUT="$M/out"
mkdir -p "$B/gen/gen-cpp" "$B/moc" "$B/fuzz" "$B/test" "$OUT"

# --- generated code ---------------------------------------------------------------------------
# thrift RPC types (upstream's CMake runs the same `thrift --gen cpp`). Thrift 0.19 emits
# ListConnectionsResp, which holds a std::vector<ConnectionMetaData>, before ConnectionMetaData
# is defined; clang in C++20 rejects that (MSVC/GCC builds upstream accept it). Generate from a
# copy with that struct moved after its element type — same types, same wire format.
awk '/^struct ListConnectionsResp/{f=1} f{buf=buf $0 "\n"; if(/^}/){f=0}; next}
     /^service /&&!d{printf "%s\n", buf; d=1} {print}' \
    core/server/gen/libcore.thrift > "$B/gen/libcore.thrift"
thrift --gen cpp --out "$B/gen/gen-cpp" "$B/gen/libcore.thrift"

MOC=/usr/lib/qt6/libexec/moc
"$MOC" src/nekobox/configs/sub/GroupUpdater.hpp -o "$B/moc/moc_GroupUpdater.cpp"
"$MOC" src/nekobox/api/RPC.h -o "$B/moc/moc_RPC.cpp"

# --- sources ----------------------------------------------------------------------------------
G=src/gharqad
SOURCES=(
  $G/configs/proxy/*.cpp
  $G/configs/sub/GroupUpdater.cpp $G/configs/sub/HappDecrypt.cpp
  $G/configs/ConfigBuilder.cpp
  $(ls $G/dataStore/*.cpp | grep -v '/HTTPRequestHelper.cpp$')   # needs the GUI main window
  $G/global/CountryHelper.cpp
  $G/api/RPC.cpp
  "$B/gen/gen-cpp/libcore_types.cpp" "$B/gen/gen-cpp/LibcoreService.cpp"
  "$B/moc/moc_GroupUpdater.cpp" "$B/moc/moc_RPC.cpp"
  "$M/harnesses/nk_app_globals.cpp"
)
QT_PKGS="Qt6Core Qt6Gui Qt6Widgets Qt6Network Qt6Concurrent Qt6DBus"
CXXDEFS="-std=c++20 -fPIC -w -DSKIP_LEVELDB=yes -DSKIP_JS_UPDATER=yes -DSKIP_UPDATE_BUTTON=yes"
INCS="-I$SRC/src -I$B/gen -I$B/gen/gen-cpp -I$CPR_PREFIX/include $(pkg-config --cflags $QT_PKGS yaml-cpp thrift)"
LIBS="$(pkg-config --libs $QT_PKGS yaml-cpp thrift) $CPR_PREFIX/lib/libcpr.a -lcurl -lssl -lcrypto -lboost_filesystem -ldl -lpthread"

# compile <objdir> <flags...> -- <sources...> ; one object per source, in parallel
compile() {
  local dir="$1"; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  printf '%s\0' "$@" | xargs -0 -P "$MAYHEM_JOBS" -I{} bash -c '
    f="$1"; shift; d="$1"; shift
    o="$d/$(echo "$f" | sed "s#^$SRC/##; s#/#_#g").o"
    $CXX "$@" -c "$f" -o "$o"' _ {} "$dir" "${flags[@]}"
}

# --- fuzz build: project TUs + harnesses with sanitizers, coverage and DWARF 3 ---------------
FUZZ_FLAGS="$CXXDEFS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link $INCS"
rm -f "$B/fuzz"/*.o
# shellcheck disable=SC2086
compile "$B/fuzz" $FUZZ_FLAGS -- "${SOURCES[@]}"
# sys/Settings.cpp (getResource/getCorePath, the WindowSettings store) destroys a
# unique_ptr<Shortcuts>, whose class (and RTTI) lives in the GUI-only global/GuiUtils.cpp. UBSan's
# vptr check needs that RTTI at link time, so only this file is built with -fno-sanitize=vptr;
# every other UBSan check and ASan stay on here, and nothing in it parses input.
# shellcheck disable=SC2086
compile "$B/fuzz" $FUZZ_FLAGS -fno-sanitize=vptr -- $G/sys/Settings.cpp
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$B/lsan_off.o"

TARGETS=(fuzz_subscription fuzz_sharelink fuzz_clash fuzz_singbox_json fuzz_config_builder)
for t in "${TARGETS[@]}"; do
  # shellcheck disable=SC2086
  $CXX $FUZZ_FLAGS -c "$M/harnesses/$t.cpp" -o "$B/$t.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$t.o" "$B"/fuzz/*.o "$B/lsan_off.o" \
       $LIBS -o "$OUT/$t"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$t.o" "$B"/fuzz/*.o "$B/lsan_off.o" \
       $LIBS -o "$OUT/$t-standalone"
done

# --- self test: same TUs, normal flags --------------------------------------------------------
TEST_FLAGS="$CXXDEFS -O1 $COVERAGE_FLAGS $INCS"
rm -f "$B/test"/*.o
# shellcheck disable=SC2086
compile "$B/test" $TEST_FLAGS -- "${SOURCES[@]}" $G/sys/Settings.cpp "$M/selftest/nk_selftest.cpp"
# shellcheck disable=SC2086
$CXX $COVERAGE_FLAGS "$B"/test/*.o $LIBS -o "$OUT/nk_selftest"

echo "built: $(cd "$OUT" && ls | tr '\n' ' ')"
