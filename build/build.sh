#!/usr/bin/env bash
set -euo pipefail

WORKDIR="$(pwd)"

DOCKER_TTY_ARGS=()
if [ -t 0 ] && [ -t 1 ]; then
    DOCKER_TTY_ARGS=(-it)
fi

function fail() {
    echo "$1" >&2
    exit 1
}

function build_image() {
    docker build -t builder -f "$WORKDIR/build/Dockerfile.builder" "$WORKDIR"
}

BUILD_BUILDER_IMAGE=0
GENERATE_CMAKE=0
BUILD_PROBE=0
BUILD_LOADER=0
BUILD_WEB=0
BUILD_APP_IMAGE=0

APP_IMAGE_NAME="homenetworktracker"
APP_IMAGE_TAG="latest"

while [[ $# -ge 1 ]]; do
    case "$1" in
        --all)
            shift
            BUILD_BUILDER_IMAGE=1
            GENERATE_CMAKE=1
            BUILD_PROBE=1
            BUILD_LOADER=1
            BUILD_WEB=1
            BUILD_APP_IMAGE=1
            ;;
        --build-app-image)
            shift
            BUILD_APP_IMAGE=1
            ;;
        --image-tag)
            shift
            [[ $# -ge 1 ]] || fail "--image-tag requires a value"
            APP_IMAGE_TAG="$1"
            shift
            ;;
        --build-builder-image)
            shift
            BUILD_BUILDER_IMAGE=1
            ;;
        --generate-cmake)
            shift
            GENERATE_CMAKE=1
            ;;
        --build-probe)
            shift
            BUILD_PROBE=1
            ;;
        --build-loader)
            shift
            BUILD_LOADER=1
            ;;
        --build-web)
            shift
            BUILD_WEB=1
            ;;
        *)
            fail "unknown build argument: $1"
            ;;
    esac
done

if (( BUILD_BUILDER_IMAGE == 1 )); then
    build_image
fi

if (( GENERATE_CMAKE == 1 )); then
    docker run "${DOCKER_TTY_ARGS[@]}" --rm -w "$WORKDIR/build" \
        -v "$WORKDIR:$WORKDIR" \
        builder sh -c 'rm -rf CMakeCache.txt CMakeFiles Makefile cmake_install.cmake compile_commands.json && cmake ../probe'
else
    echo "Skipping cmake generation"
fi

if (( BUILD_PROBE == 1 )); then
    docker run "${DOCKER_TTY_ARGS[@]}" --rm -w "$WORKDIR/build" \
        -v "$WORKDIR:$WORKDIR" \
        builder make
else
    echo "Skipping probe build"
fi

if (( BUILD_LOADER == 1 )); then
    docker run "${DOCKER_TTY_ARGS[@]}" --rm -w "$WORKDIR/go-loader" \
        -v "$WORKDIR:$WORKDIR" \
        -v "$WORKDIR/build/go-cache:/root/.cache/go-build" \
        -v "$WORKDIR/build/go-mod-cache:/go/pkg/mod" \
        builder make
else
    echo "Skipping loader build"
fi

if (( BUILD_WEB == 1 )); then
    docker run "${DOCKER_TTY_ARGS[@]}" --rm -w "$WORKDIR/web" \
        -v "$WORKDIR:$WORKDIR" \
        --user "$(id -u):$(id -g)" \
        -e CI=true \
        -e HOME=/tmp \
        -e COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
        -e PNPM_STORE_DIR=/tmp/.pnpm-store \
        node:20 sh -c 'corepack pnpm install --frozen-lockfile --store-dir /tmp/.pnpm-store && corepack pnpm build'
else
    echo "Skipping web build"
fi

if (( BUILD_APP_IMAGE == 1 )); then
    [[ -f "$WORKDIR/build/cgroup_tracker.bpf.o" ]] || fail "missing $WORKDIR/build/cgroup_tracker.bpf.o (run ./build/build.sh --build-probe)"
    [[ -f "$WORKDIR/build/dns_sniffer.bpf.o" ]] || fail "missing $WORKDIR/build/dns_sniffer.bpf.o (run ./build/build.sh --build-probe)"
    [[ -f "$WORKDIR/go-loader/go-loader" ]] || fail "missing $WORKDIR/go-loader/go-loader (run ./build/build.sh --build-loader)"
    [[ -f "$WORKDIR/web/dist/index.html" ]] || fail "missing $WORKDIR/web/dist/index.html (run ./build/build.sh --build-web)"

    docker build --pull --rm \
        -f "$WORKDIR/Dockerfile" \
        -t "${APP_IMAGE_NAME}:${APP_IMAGE_TAG}" \
        "$WORKDIR"
else
    echo "Skipping app image build"
fi
