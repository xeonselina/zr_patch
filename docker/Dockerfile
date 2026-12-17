FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    exfatprogs \
    gdb \
    git \
    libfdt-dev \
    libglib2.0-dev \
    libjpeg-dev \
    libpixman-1-dev \
    libx264-dev \
    libx265-dev \
    ninja-build \
    patch \
    pkg-config \
    python3 \
    python3-pip \
    python3-venv \
    xz-utils \
    zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/zr-qemu
