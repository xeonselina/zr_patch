#!/usr/bin/env bash
set -euo pipefail

IMAGE="zr-qemu-dev:ubuntu24.04"
BUILD_VOL="zr-qemu-build"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ZR_PATCH_DIR="$(dirname "$SCRIPT_DIR")"
ZR_QEMU_DIR="${ZR_QEMU_DIR:-$(dirname "$ZR_PATCH_DIR")/zr-qemu}"

case "${1:-shell}" in
  build-image)
    docker build -t "$IMAGE" "$SCRIPT_DIR"
    ;;
  build-qemu)
    JOBS="${2:-4}"
    [[ "$JOBS" =~ ^[1-9][0-9]?$ && "$JOBS" -le 64 ]] || {
      echo "jobs must be 1..64" >&2
      exit 2
    }
    test -f "$ZR_QEMU_DIR/tools/build.py"
    # Upstream writes only the build receipt here; the source stays read-only.
    docker run --rm \
      -v "$ZR_QEMU_DIR:/workspace/zr-qemu:ro" \
      -v "$ZR_QEMU_DIR/.local:/workspace/zr-qemu/.local" \
      -v "$BUILD_VOL:/opt/zr-qemu-build" \
      "$IMAGE" \
      bash -lc "
        set -euo pipefail
        if [ ! -d /opt/zr-qemu-build/venv ]; then
          python3 -m venv /opt/zr-qemu-build/venv
          /opt/zr-qemu-build/venv/bin/pip install --upgrade pip
          /opt/zr-qemu-build/venv/bin/pip install -r /workspace/zr-qemu/requirements.txt
        fi
        /opt/zr-qemu-build/venv/bin/python /workspace/zr-qemu/tools/build.py \
          --work-dir /opt/zr-qemu-build/work --jobs '$JOBS'
      "
    ;;
  test)
    docker run --rm \
      -v "$ZR_QEMU_DIR:/workspace/zr-qemu:ro" \
      -v "$BUILD_VOL:/opt/zr-qemu-build" \
      "$IMAGE" \
      bash -lc "
        set -euo pipefail
        source /opt/zr-qemu-build/venv/bin/activate
        cd /workspace/zr-qemu
        bash tests/run.sh
      "
    ;;
  shell)
    docker run --rm -it \
      -v "$ZR_QEMU_DIR:/workspace/zr-qemu:ro" \
      -v "$ZR_PATCH_DIR:/workspace/zr_patch" \
      -v "$BUILD_VOL:/opt/zr-qemu-build" \
      "$IMAGE" \
      bash -lc "
        if [ -f /opt/zr-qemu-build/venv/bin/activate ]; then
          source /opt/zr-qemu-build/venv/bin/activate
        fi
        exec bash
      "
    ;;
  *)
    echo "Usage: $0 {build-image|build-qemu [jobs]|test|shell}" >&2
    exit 2
    ;;
esac
