#!/usr/bin/env bash
#
# Cross-compile nmap, ncat, and nping (with static OpenSSL) for Android using NDK 27,
# 16 KB ELF page-aligned, and install binaries into app/src/main/jniLibs/<abi>/
# and data files into app/src/main/assets/nmap/.
#
# Usage:
#   ./scripts/build-nmap.sh
#   ABIS="arm64-v8a" ./scripts/build-nmap.sh   # build a subset of ABIs
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

NMAP_VERSION="${NMAP_VERSION:-7.993}"
NMAP_SHA256="270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59"
NMAP_URL="https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2"

OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.10}"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"

API_LEVEL="${API_LEVEL:-24}"
ABIS="${ABIS:-arm64-v8a armeabi-v7a x86_64 x86}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

BUILD_ROOT="${BUILD_ROOT:-${ROOT_DIR}/.nmap-build}"
DOWNLOAD_DIR="${BUILD_ROOT}/downloads"
JNILIBS_DIR="${ROOT_DIR}/app/src/main/jniLibs"
ASSETS_DIR="${ROOT_DIR}/app/src/main/assets/nmap"

log() {
    printf '\n==> %s\n' "$*"
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

find_ndk() {
    local candidates=()
    [[ -n "${ANDROID_NDK_HOME:-}" ]] && candidates+=("$ANDROID_NDK_HOME")
    [[ -n "${ANDROID_NDK_ROOT:-}" ]] && candidates+=("$ANDROID_NDK_ROOT")
    [[ -n "${ANDROID_NDK:-}" ]] && candidates+=("$ANDROID_NDK")

    local sdk_dirs=()
    [[ -n "${ANDROID_HOME:-}" ]] && sdk_dirs+=("$ANDROID_HOME")
    [[ -n "${ANDROID_SDK_ROOT:-}" ]] && sdk_dirs+=("$ANDROID_SDK_ROOT")
    if [[ -f "${ROOT_DIR}/local.properties" ]]; then
        local prop_sdk
        prop_sdk="$(sed -n 's/^sdk\.dir=//p' "${ROOT_DIR}/local.properties" | tr -d '\r' | head -n 1)"
        [[ -n "$prop_sdk" ]] && sdk_dirs+=("$prop_sdk")
    fi
    sdk_dirs+=("${HOME}/Android/Sdk" "/opt/Android/Sdk" "/usr/local/lib/android/sdk")

    for sdk in "${sdk_dirs[@]}"; do
        if [[ -d "${sdk}/ndk" ]]; then
            local match
            while IFS= read -r match; do
                [[ -n "$match" ]] && candidates+=("$match")
            done < <(find "${sdk}/ndk" -maxdepth 1 -mindepth 1 -type d -name '27.*' | sort -Vr)
        fi
    done

    for cand in "${candidates[@]}"; do
        if [[ -f "${cand}/source.properties" ]]; then
            local rev
            rev="$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "${cand}/source.properties" | tr -d '\r')"
            if [[ "$rev" == 27.* ]]; then
                echo "$cand"
                return 0
            fi
        fi
    done

    die "Android NDK 27 not found. Install NDK 27 (e.g. via sdkmanager 'ndk;27.2.12479018') or set ANDROID_NDK_HOME."
}

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    else
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    fi
    if [[ "$actual" != "$expected" ]]; then
        die "SHA256 mismatch for ${file}: expected ${expected}, got ${actual}"
    fi
}

download_file() {
    local url="$1"
    local dest="$2"
    local expected_sha="$3"

    mkdir -p "$(dirname "$dest")"
    if [[ ! -f "$dest" ]]; then
        log "Downloading $(basename "$dest")"
        curl -fL --retry 3 -o "${dest}.tmp" "$url"
        mv "${dest}.tmp" "$dest"
    fi
    verify_sha256 "$dest" "$expected_sha"
}

detect_host_tag() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}-${arch}" in
        Linux-x86_64)  echo "linux-x86_64" ;;
        Darwin-x86_64) echo "darwin-x86_64" ;;
        Darwin-arm64)  echo "darwin-x86_64" ;; # NDK ships universal binaries under darwin-x86_64
        *) die "Unsupported host platform: ${os}-${arch}" ;;
    esac
}

abi_config() {
    local abi="$1"
    case "$abi" in
        arm64-v8a)
            CLANG_PREFIX="aarch64-linux-android"
            HOST_TRIPLE="aarch64-linux-android"
            OPENSSL_TARGET="android-arm64"
            EXPECTED_MACHINE="AArch64"
            ;;
        armeabi-v7a)
            CLANG_PREFIX="armv7a-linux-androideabi"
            HOST_TRIPLE="arm-linux-androideabi"
            OPENSSL_TARGET="android-arm"
            EXPECTED_MACHINE="ARM"
            ;;
        x86_64)
            CLANG_PREFIX="x86_64-linux-android"
            HOST_TRIPLE="x86_64-linux-android"
            OPENSSL_TARGET="android-x86_64"
            EXPECTED_MACHINE="Advanced Micro Devices X86-64"
            ;;
        x86)
            CLANG_PREFIX="i686-linux-android"
            HOST_TRIPLE="i686-linux-android"
            OPENSSL_TARGET="android-x86"
            EXPECTED_MACHINE="Intel 80386"
            ;;
        *)
            die "Unsupported ABI: ${abi}"
            ;;
    esac
}

build_openssl() {
    local abi="$1"
    local prefix="$2"
    local src_dir="${BUILD_ROOT}/openssl-${abi}"

    if [[ -f "${prefix}/lib/libssl.a" && -f "${prefix}/lib/libcrypto.a" ]]; then
        log "OpenSSL ${OPENSSL_VERSION} for ${abi} already built, skipping"
        return 0
    fi

    log "Building OpenSSL ${OPENSSL_VERSION} for ${abi}"
    rm -rf "$src_dir" "$prefix"
    mkdir -p "$src_dir"
    tar -xzf "${DOWNLOAD_DIR}/openssl-${OPENSSL_VERSION}.tar.gz" -C "$src_dir" --strip-components=1

    (
        cd "$src_dir"
        export ANDROID_NDK_ROOT="$NDK_DIR"
        export PATH="${TOOLCHAIN_BIN}:${PATH}"

        ./Configure "$OPENSSL_TARGET" \
            "-D__ANDROID_API__=${API_LEVEL}" \
            --prefix="$prefix" \
            --openssldir="${prefix}/ssl" \
            no-shared \
            no-tests \
            no-apps \
            no-docs \
            no-ui-console

        make -j"$JOBS" build_libs
        make install_dev
    )
}

build_nmap() {
    local abi="$1"
    local openssl_prefix="$2"
    local stage_dir="$3"
    local src_dir="${BUILD_ROOT}/nmap-${abi}"

    log "Building Nmap ${NMAP_VERSION} (nmap, ncat, nping) for ${abi}"
    rm -rf "$src_dir" "$stage_dir"
    mkdir -p "$src_dir"
    tar -xjf "${DOWNLOAD_DIR}/nmap-${NMAP_VERSION}.tar.bz2" -C "$src_dir" --strip-components=1

    # Ensure liblua and liblinear use the NDK llvm-ar / llvm-ranlib rather than host tools
    sed -i \
        -e "s|^AR= ar rcu|AR= ${TOOLCHAIN_BIN}/llvm-ar rcu|" \
        -e "s|^RANLIB= ranlib|RANLIB= ${TOOLCHAIN_BIN}/llvm-ranlib|" \
        "${src_dir}/liblua/Makefile"
    sed -i \
        -e "s|^AR = ar|AR ?= ar|" \
        -e "s|^RANLIB = ranlib|RANLIB ?= ranlib|" \
        "${src_dir}/liblinear/Makefile"
    # Bionic's IN6_IS_ADDR_UNSPECIFIED macro expects struct in6_addr*, not libdnet's ip6_addr_t*
    sed -i \
        -e 's|IN6_IS_ADDR_UNSPECIFIED(&entry->route_gw\.addr_ip6)|IN6_IS_ADDR_UNSPECIFIED((const struct in6_addr *)\&entry->route_gw.addr_ip6)|' \
        "${src_dir}/libdnet-stripped/src/route-linux.c"
    # Bionic's <sys/un.h> does not define BSD's SUN_LEN macro
    sed -i \
        -e 's|# include <sys/un.h>|# include <sys/un.h>\n# include <stddef.h>\n# include <string.h>\n# ifndef SUN_LEN\n#  define SUN_LEN(ptr) (offsetof(struct sockaddr_un, sun_path) + strlen((ptr)->sun_path))\n# endif|' \
        "${src_dir}/ncat/sockaddr_u.h"

    (
        cd "$src_dir"
        export CC="${TOOLCHAIN_BIN}/${CLANG_PREFIX}${API_LEVEL}-clang"
        export CXX="${TOOLCHAIN_BIN}/${CLANG_PREFIX}${API_LEVEL}-clang++"
        export AR="${TOOLCHAIN_BIN}/llvm-ar"
        export AS="${CC}"
        export LD="${TOOLCHAIN_BIN}/ld.lld"
        export RANLIB="${TOOLCHAIN_BIN}/llvm-ranlib"
        export STRIP="${TOOLCHAIN_BIN}/llvm-strip"
        export NM="${TOOLCHAIN_BIN}/llvm-nm"
        export OBJCOPY="${TOOLCHAIN_BIN}/llvm-objcopy"

        export CFLAGS="-O2 -fPIE"
        export CXXFLAGS="-O2 -fPIE"
        export LDFLAGS="-pie -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -static-libstdc++"

        # Cross-compilation cache hints for libpcap / nmap configure
        export ac_cv_linux_vers=5
        export pcap_cv_linux_vers=5

        ./configure \
            --host="$HOST_TRIPLE" \
            --prefix=/usr \
            --disable-shared \
            --enable-static \
            --disable-nls \
            --without-zenmap \
            --without-ndiff \
            --with-openssl="$openssl_prefix" \
            --with-libpcap=included \
            --with-libpcre=included \
            --with-libz=included \
            --with-libdnet=included \
            --with-liblua=included \
            --with-liblinear=included \
            --with-libssh2=included

        make -j"$JOBS"
        make DESTDIR="$stage_dir" install
    )
}

verify_binary() {
    local bin="$1"
    local expected_machine="$2"
    local readelf_bin="${TOOLCHAIN_BIN}/llvm-readelf"

    [[ -f "$bin" ]] || die "Expected binary missing: ${bin}"

    local header
    header="$("$readelf_bin" -h "$bin")"
    if ! grep -q "Machine:[[:space:]]*${expected_machine}" <<<"$header"; then
        die "Wrong ELF machine for ${bin}: expected ${expected_machine}"
    fi
    if ! grep -q "Type:[[:space:]]*DYN" <<<"$header"; then
        die "Binary is not PIE (ET_DYN): ${bin}"
    fi

    # Verify all PT_LOAD segments are 16 KB (0x4000) aligned
    local bad_align
    bad_align="$("$readelf_bin" -lW "$bin" | awk '$1 == "LOAD" { align = strtonum($NF); if (align < 16384) print $0 }')"
    if [[ -n "$bad_align" ]]; then
        die "Binary ${bin} has PT_LOAD segment with alignment < 16 KB:\n${bad_align}"
    fi

    # Verify no unexpected non-system shared library dependencies
    local needed
    needed="$("$readelf_bin" -d "$bin" | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\]/\1/p')"
    local lib
    while IFS= read -r lib; do
        [[ -z "$lib" ]] && continue
        case "$lib" in
            libc.so|libm.so|libdl.so|liblog.so|libz.so) ;;
            *) die "Unexpected shared library dependency in ${bin}: ${lib}" ;;
        esac
    done <<<"$needed"
}

install_assets() {
    local stage_dir="$1"
    local nmap_share="${stage_dir}/usr/share/nmap"
    local ncat_share="${stage_dir}/usr/share/ncat"
    local zip_path="${ASSETS_DIR}/nmap-data.zip"

    [[ -d "$nmap_share" ]] || die "Staged nmap data directory missing: ${nmap_share}"

    log "Packaging Nmap data files into ${zip_path}"
    rm -rf "$ASSETS_DIR"
    mkdir -p "$ASSETS_DIR"

    local count
    count="$(python3 - "$nmap_share" "$ncat_share" "$zip_path" <<'PY'
import os, sys, zipfile

nmap_share, ncat_share, zip_path = sys.argv[1:4]
entries = []
for root, dirs, files in os.walk(nmap_share):
    dirs.sort()
    for name in sorted(files):
        full = os.path.join(root, name)
        rel = os.path.relpath(full, nmap_share).replace(os.sep, "/")
        entries.append((rel, full))

ca_bundle = os.path.join(ncat_share, "ca-bundle.crt")
if os.path.isfile(ca_bundle):
    entries.append(("ca-bundle.crt", ca_bundle))

entries.sort(key=lambda x: x[0])
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for rel, full in entries:
        zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        with open(full, "rb") as f:
            zf.writestr(zi, f.read())

print(len(entries))
PY
)"

    printf '%s\n' "${NMAP_VERSION}" > "${ASSETS_DIR}/nmap-version.txt"
    printf '%s\n' "${count}" > "${ASSETS_DIR}/file-count.txt"

    log "Bundled ${count} Nmap data files into ${zip_path} ($(du -h "$zip_path" | awk '{print $1}'), version ${NMAP_VERSION})"
}

main() {
    NDK_DIR="$(find_ndk)"
    HOST_TAG="$(detect_host_tag)"
    TOOLCHAIN_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
    [[ -d "$TOOLCHAIN_BIN" ]] || die "NDK toolchain bin dir not found: ${TOOLCHAIN_BIN}"

    log "Using NDK 27 at ${NDK_DIR} (API ${API_LEVEL}, jobs=${JOBS})"
    log "Target ABIs: ${ABIS}"

    download_file "$OPENSSL_URL" "${DOWNLOAD_DIR}/openssl-${OPENSSL_VERSION}.tar.gz" "$OPENSSL_SHA256"
    download_file "$NMAP_URL" "${DOWNLOAD_DIR}/nmap-${NMAP_VERSION}.tar.bz2" "$NMAP_SHA256"

    local assets_installed=0
    local abi
    for abi in $ABIS; do
        abi_config "$abi"

        local openssl_prefix="${BUILD_ROOT}/prefix-openssl-${abi}"
        local stage_dir="${BUILD_ROOT}/stage-${abi}"

        build_openssl "$abi" "$openssl_prefix"
        build_nmap "$abi" "$openssl_prefix" "$stage_dir"

        local out_dir="${JNILIBS_DIR}/${abi}"
        mkdir -p "$out_dir"

        local tool
        for tool in nmap ncat nping; do
            local src_bin="${stage_dir}/usr/bin/${tool}"
            local dst_bin="${out_dir}/lib${tool}.so"
            cp "$src_bin" "$dst_bin"
            "${TOOLCHAIN_BIN}/llvm-strip" --strip-unneeded "$dst_bin"
            chmod 755 "$dst_bin"
            verify_binary "$dst_bin" "$EXPECTED_MACHINE"
        done

        log "Verified ${abi}: $(ls -lh "${out_dir}"/lib*.so | awk '{print $9 " (" $5 ")"}' | paste -sd ', ' -)"

        if [[ "$assets_installed" -eq 0 ]]; then
            install_assets "$stage_dir"
            assets_installed=1
        fi
    done

    log "Done! Built binaries in ${JNILIBS_DIR} and data assets in ${ASSETS_DIR}"
}

main "$@"
