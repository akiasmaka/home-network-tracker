FROM debian:bookworm-slim

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates \
      libdw1 \
      libelf1 \
      libzstd1 \
      zlib1g && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /tracker

COPY ./build/cgroup_tracker.bpf.o ./build/cgroup_tracker.bpf.o
COPY ./build/dns_sniffer.bpf.o ./build/dns_sniffer.bpf.o
COPY ./go-loader/go-loader ./go-loader
COPY ./web/dist/ ./web/dist/

EXPOSE 5000

ENTRYPOINT ["./go-loader"]
