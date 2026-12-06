package bpf

import (
	"errors"
	"fmt"
	"sync"

	libbpf "github.com/aquasecurity/libbpfgo"
)

// Runner manages a loaded BPF ELF module, its programs, and attached links.
type Runner struct {
	mu     sync.Mutex
	module *libbpf.Module
	probes map[string]*libbpf.BPFProg
	links  []*libbpf.BPFLink
	closed bool
}

// NewRunner loads and verifies the BPF ELF object at bpfElfPath.
func NewRunner(bpfElfPath string) (*Runner, error) {
	bpfModule, err := libbpf.NewModuleFromFile(bpfElfPath)
	if err != nil {
		return nil, fmt.Errorf("open bpf module %s: %w", bpfElfPath, err)
	}
	if err := bpfModule.BPFLoadObject(); err != nil {
		bpfModule.Close()
		return nil, fmt.Errorf("load bpf module %s: %w", bpfElfPath, err)
	}

	return &Runner{
		module: bpfModule,
		probes: make(map[string]*libbpf.BPFProg),
		links:  make([]*libbpf.BPFLink, 0),
	}, nil
}

func (r *Runner) LoadProgram(programName string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("bpf runner is closed")
	}
	prog, err := r.module.GetProgram(programName)
	if err != nil {
		return fmt.Errorf("get bpf program %s: %w", programName, err)
	}
	r.probes[programName] = prog
	return nil
}

func (r *Runner) AttachCgroup(programName, cgroupPath string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("bpf runner is closed")
	}
	prog, ok := r.probes[programName]
	if !ok {
		return fmt.Errorf("program %s not loaded", programName)
	}

	link, err := prog.AttachCgroup(cgroupPath)
	if err != nil {
		return fmt.Errorf("attach cgroup %s to %s: %w", cgroupPath, programName, err)
	}
	r.links = append(r.links, link)
	return nil
}

func (r *Runner) GetMap(mapName string) (*libbpf.BPFMap, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("bpf runner is closed")
	}
	bpfMap, err := r.module.GetMap(mapName)
	if err != nil {
		return nil, fmt.Errorf("get bpf map %s: %w", mapName, err)
	}
	return bpfMap, nil
}

// InitRingBuf initializes a libbpf ring buffer reader for mapName.
// Callers MUST call Close() on the returned RingBuffer before Runner.Close().
func (r *Runner) InitRingBuf(mapName string, eventsChan chan []byte) (*libbpf.RingBuffer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("bpf runner is closed")
	}
	rb, err := r.module.InitRingBuf(mapName, eventsChan)
	if err != nil {
		return nil, fmt.Errorf("init ringbuf %s: %w", mapName, err)
	}
	return rb, nil
}

// Close detaches all links and releases the underlying BPF module. Safe to call multiple times.
func (r *Runner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true

	for _, link := range r.links {
		if link != nil {
			_ = link.Destroy()
		}
	}
	r.links = nil
	r.probes = nil
	if r.module != nil {
		r.module.Close()
		r.module = nil
	}
}
