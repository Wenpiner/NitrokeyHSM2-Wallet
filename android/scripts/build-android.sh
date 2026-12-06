#!/usr/bin/env bash
set -euo pipefail

# Build script for Nitrokey HSM 2 Wallet Android native library & APK.
# Usage:
#   ./android/scripts/build-android.sh so-only
#   ./android/scripts/build-android.sh debug
#   ./android/scripts/build-android.sh release

REQUIRED_RUST_VERSION="1.99.0"
REQUIRED_CARGO_NDK_VERSION="3.5.4"
REQUIRED_NDK_VERSION="27.2.12479018"
REQUIRED_JDK_MAJOR="17"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
RUST_DIR="$REPO_ROOT/rust"

usage() {
    echo "Usage: $0 <so-only|debug|release>" >&2
    exit 1
}

if [[ $# -ne 1 ]]; then
    usage
fi

MODE="$1"
case "$MODE" in
    so-only|debug|release) ;;
    *) usage ;;
esac

die() {
    echo "ERROR: $*" >&2
    exit 1
}

resolve_ndk_home() {
    if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
        echo "$ANDROID_NDK_HOME"
        return 0
    fi
    local sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    local candidates=()
    if [[ -n "$sdk_root" ]]; then
        candidates+=("$sdk_root/ndk/$REQUIRED_NDK_VERSION")
    fi
    candidates+=(
        "$HOME/Android/Sdk/ndk/$REQUIRED_NDK_VERSION"
        "$HOME/Android/ndk/$REQUIRED_NDK_VERSION"
        "$HOME/Library/Android/sdk/ndk/$REQUIRED_NDK_VERSION"
    )
    local c
    for c in "${candidates[@]}"; do
        if [[ -d "$c" ]]; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

check_toolchains() {
    command -v rustc >/dev/null 2>&1 || die "rustc not found in PATH"
    command -v cargo >/dev/null 2>&1 || die "cargo not found in PATH"
    command -v rustup >/dev/null 2>&1 || die "rustup not found in PATH"
    command -v cargo-ndk >/dev/null 2>&1 || die "cargo-ndk not found (expected $REQUIRED_CARGO_NDK_VERSION)"
    command -v java >/dev/null 2>&1 || die "java not found (expected JDK $REQUIRED_JDK_MAJOR)"
    command -v unzip >/dev/null 2>&1 || die "unzip not found in PATH"

    local rustc_ver
    rustc_ver="$(cd "$RUST_DIR" && rustc --version)"
    if [[ "$rustc_ver" != *"$REQUIRED_RUST_VERSION"* ]]; then
        die "Rust $REQUIRED_RUST_VERSION required (found: $rustc_ver). Check rust/rust-toolchain.toml."
    fi

    local installed_targets
    installed_targets="$(cd "$RUST_DIR" && rustup target list --installed)"
    if ! echo "$installed_targets" | grep -qx "aarch64-linux-android"; then
        die "Rust target aarch64-linux-android is not installed. Run: rustup target add aarch64-linux-android"
    fi

    local cargo_ndk_ver
    cargo_ndk_ver="$(cargo ndk --version)"
    if [[ "$cargo_ndk_ver" != *"$REQUIRED_CARGO_NDK_VERSION"* ]]; then
        die "cargo-ndk $REQUIRED_CARGO_NDK_VERSION required (found: $cargo_ndk_ver)"
    fi

    local java_ver_out
    java_ver_out="$(java -version 2>&1)"
    if ! echo "$java_ver_out" | grep -qE "version \"${REQUIRED_JDK_MAJOR}(\.|\"|$)"; then
        die "JDK $REQUIRED_JDK_MAJOR required (found: $(echo "$java_ver_out" | head -n 1))"
    fi

    ANDROID_NDK_HOME="$(resolve_ndk_home)" || die "Android NDK $REQUIRED_NDK_VERSION not found; set ANDROID_NDK_HOME"
    export ANDROID_NDK_HOME

    if [[ -f "$ANDROID_NDK_HOME/source.properties" ]]; then
        local ndk_rev
        ndk_rev="$(grep -E '^Pkg\.Revision' "$ANDROID_NDK_HOME/source.properties" | awk -F'=' '{gsub(/[[:space:]]/, "", $2); print $2}')"
        if [[ "$ndk_rev" != "$REQUIRED_NDK_VERSION" ]]; then
            die "Android NDK $REQUIRED_NDK_VERSION required (found: $ndk_rev at $ANDROID_NDK_HOME)"
        fi
    elif [[ "$(basename "$ANDROID_NDK_HOME")" != "$REQUIRED_NDK_VERSION" ]]; then
        die "Android NDK $REQUIRED_NDK_VERSION required (found path: $ANDROID_NDK_HOME)"
    fi

    local readelf_matches=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf)
    if [[ ! -x "${readelf_matches[0]:-}" ]]; then
        die "llvm-readelf not found under $ANDROID_NDK_HOME/toolchains/llvm/prebuilt/*/bin/"
    fi
    LLVM_READELF="${readelf_matches[0]}"
}

verify_16kb_alignment() {
    local so_path="$1"
    [[ -f "$so_path" ]] || die "Shared library not found for alignment check: $so_path"

    echo "Checking 16 KB (0x4000) ELF PT_LOAD alignment: $so_path"
    local readelf_out
    readelf_out="$("$LLVM_READELF" -l "$so_path")"
    echo "$readelf_out" | grep -E '^\s*LOAD\s' || true

    local load_count
    load_count="$(echo "$readelf_out" | grep -cE '^\s*LOAD\s' || true)"
    if [[ "$load_count" -eq 0 ]]; then
        die "No PT_LOAD segments found in $so_path"
    fi

    local bad_align
    bad_align="$(echo "$readelf_out" | awk '
        /^[[:space:]]*LOAD[[:space:]]/ {
            align = $NF
            if (align != "0x4000") {
                print $0
            }
        }
    ')"
    if [[ -n "$bad_align" ]]; then
        die "PT_LOAD segment(s) in $so_path are not aligned to 0x4000:\n$bad_align"
    fi
    echo "OK: all $load_count PT_LOAD segment(s) in $(basename "$so_path") aligned to 0x4000"
}

build_native_and_bindings() {
    local jnilibs_dir="$ANDROID_DIR/app/src/main/jniLibs"
    local uniffi_out="$ANDROID_DIR/app/build/generated/uniffi/kotlin"
    local stripped_so="$jnilibs_dir/arm64-v8a/libnitrokey_wallet_core.so"
    local unstripped_so="$RUST_DIR/target/aarch64-linux-android/release/libnitrokey_wallet_core.so"

    mkdir -p "$jnilibs_dir" "$uniffi_out"

    echo "Building wallet-android-ffi (arm64-v8a release)..."
    (
        cd "$RUST_DIR"
        cargo ndk -t arm64-v8a -o ../android/app/src/main/jniLibs build --release -p wallet-android-ffi
    )

    [[ -f "$stripped_so" ]] || die "Expected .so not produced at $stripped_so"
    if [[ -f "$unstripped_so" ]]; then
        echo "Preserved unstripped symbols at: $unstripped_so"
    fi

    echo "Generating UniFFI Kotlin bindings..."
    local bindgen_lib="$unstripped_so"
    if [[ ! -f "$bindgen_lib" ]]; then
        bindgen_lib="$stripped_so"
    fi
    (
        cd "$RUST_DIR"
        cargo run -p wallet-android-ffi --bin uniffi-bindgen -- generate \
            --library "$bindgen_lib" \
            --language kotlin \
            --out-dir "$uniffi_out"
    )

    local expected_kt="$uniffi_out/uniffi/nitrokey_wallet_core/nitrokey_wallet_core.kt"
    if [[ ! -f "$expected_kt" ]]; then
        echo "Directory listing of $uniffi_out:" >&2
        find "$uniffi_out" -maxdepth 4 >&2 || true
        die "Expected UniFFI Kotlin binding not generated at $expected_kt"
    fi
}

build_and_verify_apk() {
    local task="$1"
    local apk_rel="$2"
    local apk_path="$ANDROID_DIR/$apk_rel"

    if [[ ! -x "$ANDROID_DIR/gradlew" || ! -f "$ANDROID_DIR/gradle/wrapper/gradle-wrapper.jar" ]]; then
        die "Gradle wrapper missing ($ANDROID_DIR/gradlew or gradle-wrapper.jar). Run 'gradle wrapper --gradle-version 8.11.1' in $ANDROID_DIR first."
    fi

    echo "Running ./gradlew $task ..."
    (
        cd "$ANDROID_DIR"
        ./gradlew "$task"
    )

    [[ -f "$apk_path" ]] || die "Expected APK not found at $apk_path"
    echo "Built APK: $apk_path"

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR:-}"' EXIT

    unzip -q -o "$apk_path" \
        "lib/arm64-v8a/libnitrokey_wallet_core.so" \
        "lib/arm64-v8a/libjnidispatch.so" \
        -d "$TMP_DIR"

    verify_16kb_alignment "$TMP_DIR/lib/arm64-v8a/libnitrokey_wallet_core.so"
    verify_16kb_alignment "$TMP_DIR/lib/arm64-v8a/libjnidispatch.so"
}

check_toolchains
build_native_and_bindings

case "$MODE" in
    so-only)
        verify_16kb_alignment "$ANDROID_DIR/app/src/main/jniLibs/arm64-v8a/libnitrokey_wallet_core.so"
        ;;
    debug)
        build_and_verify_apk "assembleDebug" "app/build/outputs/apk/debug/app-debug.apk"
        ;;
    release)
        build_and_verify_apk "assembleRelease" "app/build/outputs/apk/release/app-release-unsigned.apk"
        ;;
esac
