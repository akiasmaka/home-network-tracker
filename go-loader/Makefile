OUTPUT ?= ../build
LIBBPF_OBJ := $(abspath $(OUTPUT)/libbpf/libbpf.a)

CC ?= clang
GOARCH ?= $(shell go env GOARCH)

CGO_CFLAGS := -I$(abspath $(OUTPUT)) -I$(abspath $(OUTPUT)/libbpf)
CGO_LDFLAGS := $(LIBBPF_OBJ) -lelf -lz -ldw -lzstd
GO_LDFLAGS := -s -w

.PHONY: all go-loader clean

all: go-loader

go-loader: $(OUTPUT)/cgroup_tracker.bpf.o $(OUTPUT)/dns_sniffer.bpf.o $(LIBBPF_OBJ)
	CGO_ENABLED=1 \
	CC="$(CC)" \
	CGO_CFLAGS="$(CGO_CFLAGS)" \
	CGO_LDFLAGS="$(CGO_LDFLAGS)" \
	GOOS=linux \
	GOARCH="$(GOARCH)" \
	go build \
		-ldflags "$(GO_LDFLAGS)" \
		-o go-loader ./cmd/main.go

clean:
	rm -f go-loader
