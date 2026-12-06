package bpf

import (
	"path/filepath"
	"testing"
)

func TestNewRunnerMissingFileReturnsError(t *testing.T) {
	_, err := NewRunner(filepath.Join(t.TempDir(), "does-not-exist.bpf.o"))
	if err == nil {
		t.Fatal("expected error for missing BPF ELF file")
	}
}

func TestRunnerClosedStateIsIdempotentAndSafe(t *testing.T) {
	r := &Runner{}
	r.Close()
	r.Close() // idempotent second call must not panic

	if err := r.LoadProgram("cgroup_count_ingress"); err == nil {
		t.Fatal("expected LoadProgram to fail after Close")
	}
	if err := r.AttachCgroup("cgroup_count_ingress", "/sys/fs/cgroup"); err == nil {
		t.Fatal("expected AttachCgroup to fail after Close")
	}
	if _, err := r.GetMap("ipv4_connection_tracker"); err == nil {
		t.Fatal("expected GetMap to fail after Close")
	}
	if _, err := r.InitRingBuf("dns_events", make(chan []byte, 1)); err == nil {
		t.Fatal("expected InitRingBuf to fail after Close")
	}
}
