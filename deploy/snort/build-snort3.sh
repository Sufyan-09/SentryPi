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
# Each release tag is pinned to the commit it pointed to when it was reviewed, and the
# script refuses to build if the clone is at any other commit (a moved or replaced tag).
#
# Environment overrides:
#   SNORT_VERSION   Snort 3 release tag            (default below)
#   SNORT_COMMIT    expected commit of that tag    (required when SNORT_VERSION is changed)
#   DAQ_VERSION     LibDAQ release tag             (default below)
#   DAQ_COMMIT      expected commit of that tag    (required when DAQ_VERSION is changed)
#   PREFIX          install prefix                 (default /usr/local)
#   MAKE_JOBS       parallel jobs; use 2 on a 4 GB Pi (default: number of CPUs)
#   BUILD_DIR       scratch directory              (default /tmp/snort3-build)
#   SKIP_APT=1      do not install build dependencies (they are already present)
#   DEPS_ONLY=1     only install the dependencies (CI uses this when the build is cached)
#
# This script only builds and installs. It does not enable or start Snort; see
# deploy/snort/README.md for the remaining steps.
set -euo pipefail

# Pinned with: git ls-remote https://github.com/snort3/<repo>.git refs/tags/<tag>
DEFAULT_SNORT_VERSION="3.13.3.0"
DEFAULT_SNORT_COMMIT="8c5d93cfcd3acf10b6e2e5521cf77ade0d270b16"
DEFAULT_DAQ_VERSION="3.0.29"
DEFAULT_DAQ_COMMIT="c8d4083904f7791f596d853178aca4ef1e20f7d3"

SNORT_VERSION="${SNORT_VERSION:-$DEFAULT_SNORT_VERSION}"
DAQ_VERSION="${DAQ_VERSION:-$DEFAULT_DAQ_VERSION}"
if [[ "$SNORT_VERSION" == "$DEFAULT_SNORT_VERSION" ]]; then
    SNORT_COMMIT="${SNORT_COMMIT:-$DEFAULT_SNORT_COMMIT}"
fi
if [[ "$DAQ_VERSION" == "$DEFAULT_DAQ_VERSION" ]]; then
    DAQ_COMMIT="${DAQ_COMMIT:-$DEFAULT_DAQ_COMMIT}"
fi
if [[ -z "${SNORT_COMMIT:-}" || -z "${DAQ_COMMIT:-}" ]]; then
    echo "a changed SNORT_VERSION or DAQ_VERSION needs SNORT_COMMIT / DAQ_COMMIT (see the header)" >&2
    exit 1
fi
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
if [[ "${DEPS_ONLY:-0}" == "1" ]]; then
    exit 0
fi

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

fetch() {  # fetch <owner/repo> <tag> <dir> <commit>: shallow clone of one tag, verified
    if [[ ! -d "$3" ]]; then
        echo "cloning https://github.com/$1 at $2"
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$2" \
            "https://github.com/$1.git" "$3"
    fi
    local actual
    actual="$(git -C "$3" rev-parse HEAD)"
    if [[ "$actual" != "$4" ]]; then
        echo "$1 $2 is at $actual, expected $4: refusing to build (delete $BUILD_DIR/$3 to re-fetch)" >&2
        exit 1
    fi
    echo "verified $1 $2 at $4"
}

# --- LibDAQ 3 ---------------------------------------------------------------
fetch snort3/libdaq "v$DAQ_VERSION" "libdaq-$DAQ_VERSION" "$DAQ_COMMIT"
(
    cd "libdaq-$DAQ_VERSION"
    ./bootstrap
    ./configure --prefix="$PREFIX"
    make -j"$MAKE_JOBS"
    make install
)
ldconfig

# --- Snort 3 ----------------------------------------------------------------
fetch snort3/snort3 "$SNORT_VERSION" "snort3-$SNORT_VERSION" "$SNORT_COMMIT"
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

# A PREFIX outside the linker's search path (CI builds into the home directory) needs
# LibDAQ on LD_LIBRARY_PATH to run.
LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$PREFIX/bin/snort" -V
echo
echo "Snort $SNORT_VERSION installed under $PREFIX. Next: deploy/snort/README.md"
