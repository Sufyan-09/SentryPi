#!/usr/bin/env bash
# Build and install Snort 3 and LibDAQ 3 from source on Raspberry Pi OS / Debian / Ubuntu.
#
# Snort 3 is not packaged by Debian (its "snort" package is Snort 2.9) and Debian's
# libdaq-dev is DAQ 2, which Snort 3 cannot use. Both are built from upstream
# release tags on GitHub. Takes roughly 20 to 40 minutes on a Raspberry Pi 5.
#
# Usage (as root):
#   sudo bash deploy/snort/build-snort3.sh
#
# Environment overrides:
#   SNORT_VERSION   Snort 3 release tag            (default below)
#   DAQ_VERSION     LibDAQ release tag             (default below)
#   PREFIX          install prefix                 (default /usr/local)
#   MAKE_JOBS       parallel jobs; use 2 on a 4 GB Pi (default: number of CPUs)
#   BUILD_DIR       scratch directory              (default /tmp/snort3-build)
#   SKIP_APT=1      do not install build dependencies (they are already present)
#
# This script only builds and installs. It does not enable or start Snort; see
# deploy/snort/README.md for the remaining steps.
set -euo pipefail

SNORT_VERSION="${SNORT_VERSION:-3.13.3.0}"
DAQ_VERSION="${DAQ_VERSION:-3.0.29}"
PREFIX="${PREFIX:-/usr/local}"
MAKE_JOBS="${MAKE_JOBS:-$(nproc)}"
BUILD_DIR="${BUILD_DIR:-/tmp/snort3-build}"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "run as root (sudo)" >&2
    exit 1
fi

if [[ "${SKIP_APT:-0}" != "1" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    # Required by Snort 3 (see its README) plus the autotools LibDAQ's bootstrap needs.
    apt-get install -y --no-install-recommends \
        build-essential cmake pkg-config autoconf automake libtool flex libfl-dev bison git ca-certificates \
        libdumbnet-dev libhwloc-dev libluajit-5.1-dev libssl-dev libpcap-dev libpcre2-dev \
        zlib1g-dev liblzma-dev libunwind-dev uuid-dev libmnl-dev
fi

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

fetch() {  # fetch <owner/repo> <tag> <dir>: shallow clone of one release tag
    if [[ ! -d "$3" ]]; then
        echo "cloning https://github.com/$1 at $2"
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$2" \
            "https://github.com/$1.git" "$3"
    fi
}

# --- LibDAQ 3 ---------------------------------------------------------------
fetch snort3/libdaq "v$DAQ_VERSION" "libdaq-$DAQ_VERSION"
(
    cd "libdaq-$DAQ_VERSION"
    ./bootstrap
    ./configure --prefix="$PREFIX"
    make -j"$MAKE_JOBS"
    make install
)
ldconfig

# --- Snort 3 ----------------------------------------------------------------
fetch snort3/snort3 "$SNORT_VERSION" "snort3-$SNORT_VERSION"
(
    cd "snort3-$SNORT_VERSION"
    rm -rf build
    PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}" \
        ./configure_cmake.sh --prefix="$PREFIX" --with-daq-includes="$PREFIX/include" \
        --with-daq-libraries="$PREFIX/lib"
    cd build
    make -j"$MAKE_JOBS"
    make install
)
ldconfig

"$PREFIX/bin/snort" -V
echo
echo "Snort $SNORT_VERSION installed under $PREFIX. Next: deploy/snort/README.md"
