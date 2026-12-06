FROM golang:1.25.7-bookworm

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential \
      clang \
      cmake \
      libdw-dev \
      libelf-dev \
      libzstd-dev \
      pkg-config \
      zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

CMD ["/bin/bash"]
