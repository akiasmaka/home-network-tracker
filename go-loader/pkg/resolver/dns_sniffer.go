package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"
	bpf "github.com/aquasecurity/libbpfgo"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

const (
	// RFC 1035 maximum FQDN length is 253 characters.
	maxDNSHostnameLen  = 253
	dnsPort            = 53
	mdnsPort           = 5353
	arphrdNone         = 65534
	arphrdVoid         = 65535
	maxConsecutiveErrs = 20
	recvBufferSize     = 65536

	// Binary layout constants matching struct dns_event in probe/cgroup_tracker.bpf.c.
	DNSEventHeaderSize = 16
	DNSEventFlagTCP    = 1
	DNSEventFlagMDNS   = 2
)

// DNSRecord represents a single IP -> hostname mapping extracted from a DNS or mDNS message.
type DNSRecord struct {
	IP       net.IP
	Hostname string
	FromPTR  bool
}

// ParseDNSEvent decodes a raw ring buffer sample emitted by probe/cgroup_tracker.bpf.c.
func ParseDNSEvent(raw []byte) (cgroupID uint64, payload []byte, isTCP bool, ok bool) {
	if len(raw) < DNSEventHeaderSize {
		return 0, nil, false, false
	}

	cgroupID = binary.NativeEndian.Uint64(raw[0:8])
	payloadLen := binary.NativeEndian.Uint32(raw[8:12])
	flags := binary.NativeEndian.Uint16(raw[14:16])

	avail := uint32(len(raw) - DNSEventHeaderSize)
	if payloadLen == 0 || payloadLen > avail {
		return 0, nil, false, false
	}

	payload = raw[DNSEventHeaderSize : DNSEventHeaderSize+payloadLen]
	isTCP = flags&DNSEventFlagTCP != 0
	return cgroupID, payload, isTCP, true
}

// unwrapTCPDNS strips the 2-byte big-endian RFC 1035 TCP DNS length prefix from a single segment.
func unwrapTCPDNS(payload []byte) ([]byte, bool) {
	if len(payload) < 14 {
		return nil, false
	}
	msgLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if msgLen < 12 || 2+msgLen > len(payload) {
		return nil, false
	}
	return payload[2 : 2+msgLen], true
}

// DNSSniffer loads and manages the passive DNS BPF socket filter.
type DNSSniffer struct {
	resolver *Resolver
	logger   *zap.Logger
	iface    string

	mu      sync.Mutex
	module  *bpf.Module
	prog    *bpf.BPFProg
	sockFd  int
	wakeR   int
	wakeW   int
	stopped bool

	done chan struct{}
}

// NewDNSSniffer creates a new DNS sniffer. If iface is empty, it listens on all interfaces (ifindex=0).
func NewDNSSniffer(resolver *Resolver, iface string, logger *zap.Logger) *DNSSniffer {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &DNSSniffer{
		resolver: resolver,
		logger:   logger,
		iface:    iface,
		sockFd:   -1,
		wakeR:    -1,
		wakeW:    -1,
	}
}

// Start loads the BPF filter program, attaches it to an AF_PACKET raw socket before binding,
// and starts a background goroutine to parse DNS responses into the Resolver's passive cache.
func (s *DNSSniffer) Start(ctx context.Context, bpfPath string) error {
	module, err := bpf.NewModuleFromFile(bpfPath)
	if err != nil {
		return fmt.Errorf("open dns bpf module: %w", err)
	}
	if err := module.BPFLoadObject(); err != nil {
		module.Close()
		return fmt.Errorf("load dns bpf module: %w", err)
	}

	prog, err := module.GetProgram("dns_filter")
	if err != nil {
		module.Close()
		return fmt.Errorf("get dns_filter program: %w", err)
	}

	// Open with protocol 0 first so no packets are queued before the BPF filter is attached.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		module.Close()
		return fmt.Errorf("create AF_PACKET socket: %w", err)
	}

	// Attach BPF filter BEFORE binding to ETH_P_ALL to prevent queuing unfiltered packets.
	progFd := prog.FileDescriptor()
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, unix.SO_ATTACH_BPF, progFd); err != nil {
		_ = syscall.Close(fd)
		module.Close()
		return fmt.Errorf("attach dns bpf filter: %w", err)
	}

	// Configure read timeout once so run() wakes periodically to check ctx.Done().
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1}); err != nil {
		_ = syscall.Close(fd)
		module.Close()
		return fmt.Errorf("set socket read timeout: %w", err)
	}

	ifindex := 0
	if s.iface != "" {
		iface, err := net.InterfaceByName(s.iface)
		if err != nil {
			_ = syscall.Close(fd)
			module.Close()
			return fmt.Errorf("lookup interface %s: %w", s.iface, err)
		}
		ifindex = iface.Index
	}

	addr := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifindex,
	}
	if err := syscall.Bind(fd, &addr); err != nil {
		_ = syscall.Close(fd)
		module.Close()
		return fmt.Errorf("bind dns sniffer socket (ifindex=%d): %w", ifindex, err)
	}

	// Create a non-blocking wakeup pipe so Stop() can interrupt Poll() immediately
	// without closing sockFd while run() is still alive (prevents Linux FD reuse race).
	var wakeFds [2]int
	if err := unix.Pipe2(wakeFds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = syscall.Close(fd)
		module.Close()
		return fmt.Errorf("create dns sniffer wakeup pipe: %w", err)
	}

	done := make(chan struct{})
	s.mu.Lock()
	if s.done != nil && !s.stopped {
		s.mu.Unlock()
		_ = syscall.Close(wakeFds[0])
		_ = syscall.Close(wakeFds[1])
		_ = syscall.Close(fd)
		module.Close()
		return errors.New("dns sniffer already started")
	}
	s.module = module
	s.prog = prog
	s.sockFd = fd
	s.wakeR = wakeFds[0]
	s.wakeW = wakeFds[1]
	s.stopped = false
	s.done = done
	s.mu.Unlock()

	target := s.iface
	if target == "" {
		target = "all"
	}
	s.logger.Info("DNS sniffer BPF program loaded and attached",
		zap.String("interface", target),
		zap.String("bpf_path", bpfPath))

	go s.run(ctx, fd, wakeFds[0], done)
	return nil
}

func (s *DNSSniffer) run(ctx context.Context, fd int, wakeR int, done chan struct{}) {
	defer close(done)
	defer s.closeResources()

	buf := make([]byte, recvBufferSize)
	consecutiveErrs := 0
	pfds := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wakeR), Events: unix.POLLIN},
	}

	for {
		if ctx.Err() != nil || s.isStopped() {
			s.logger.Info("DNS sniffer stopping")
			return
		}

		pfds[0].Revents = 0
		pfds[1].Revents = 0
		ready, pollErr := unix.Poll(pfds, 250)
		if pollErr != nil {
			if errors.Is(pollErr, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil || s.isStopped() {
				return
			}
			s.logger.Warn("DNS sniffer poll error; stopping", zap.Error(pollErr))
			return
		}
		if ctx.Err() != nil || s.isStopped() || pfds[1].Revents != 0 {
			s.logger.Info("DNS sniffer stopping")
			return
		}
		if ready == 0 || pfds[0].Revents == 0 {
			continue
		}
		if pfds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 && pfds[0].Revents&unix.POLLIN == 0 {
			s.logger.Warn("DNS sniffer socket closed or interface down; stopping")
			return
		}

		n, from, err := syscall.Recvfrom(fd, buf, syscall.MSG_DONTWAIT)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				consecutiveErrs = 0
				continue
			}
			if ctx.Err() != nil || s.isStopped() {
				return
			}
			// Exit cleanly on fatal socket/interface errors instead of busy-spinning at 100% CPU.
			if errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.ENODEV) ||
				errors.Is(err, syscall.ENXIO) || errors.Is(err, syscall.ENETDOWN) {
				s.logger.Warn("DNS sniffer socket closed or interface down; stopping", zap.Error(err))
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= maxConsecutiveErrs {
				s.logger.Warn("DNS sniffer encountered repeated errors; stopping", zap.Error(err))
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}

		consecutiveErrs = 0
		if n > 0 {
			var hatype uint16
			if sll, ok := from.(*syscall.SockaddrLinklayer); ok {
				hatype = sll.Hatype
			}
			s.processPacket(buf[:n], hatype)
		}
	}
}

func (s *DNSSniffer) isStopped() bool {
	s.mu.Lock()
	stopped := s.stopped
	s.mu.Unlock()
	return stopped
}

func (s *DNSSniffer) closeResources() {
	s.mu.Lock()
	fd := s.sockFd
	wakeR := s.wakeR
	wakeW := s.wakeW
	mod := s.module
	s.sockFd = -1
	s.wakeR = -1
	s.wakeW = -1
	s.module = nil
	s.prog = nil
	s.stopped = true
	s.mu.Unlock()

	if fd >= 0 {
		_ = syscall.Close(fd)
	}
	if wakeR >= 0 {
		_ = syscall.Close(wakeR)
	}
	if wakeW >= 0 {
		_ = syscall.Close(wakeW)
	}
	if mod != nil {
		mod.Close()
	}
}

// Stop signals the sniffer loop via the wakeup pipe and waits for run() to exit and
// close its own socket FD and BPF module, eliminating any Linux FD reuse race.
func (s *DNSSniffer) Stop() {
	s.mu.Lock()
	s.stopped = true
	wakeW := s.wakeW
	done := s.done
	s.mu.Unlock()

	if wakeW >= 0 {
		_, _ = syscall.Write(wakeW, []byte{1})
	}

	if done != nil {
		<-done
	} else {
		s.closeResources()
	}
}

func (s *DNSSniffer) processPacket(packet []byte, hatype uint16) {
	dnsPayload := parseUDPDNSPayload(packet, hatype)
	if len(dnsPayload) == 0 {
		return
	}
	s.resolver.IngestDNSPayload(0, dnsPayload, false)
}

func parseUDPDNSPayload(packet []byte, hatype uint16) []byte {
	if len(packet) == 0 {
		return nil
	}

	opts := gopacket.DecodeOptions{
		Lazy:   true,
		NoCopy: true,
	}

	// L3-only devices (e.g. WireGuard, TUN) have no Ethernet header.
	if hatype == arphrdNone || hatype == arphrdVoid {
		return decodeL3UDPDNS(packet, opts)
	}

	if payload := decodePacketUDPDNS(packet, layers.LayerTypeEthernet, opts); payload != nil {
		return payload
	}

	// Fallback to raw L3 for tunnel/raw-IP interfaces regardless of ARPHRD type.
	return decodeL3UDPDNS(packet, opts)
}

func decodeL3UDPDNS(packet []byte, opts gopacket.DecodeOptions) []byte {
	version := packet[0] >> 4
	switch version {
	case 4:
		return decodePacketUDPDNS(packet, layers.LayerTypeIPv4, opts)
	case 6:
		return decodePacketUDPDNS(packet, layers.LayerTypeIPv6, opts)
	default:
		return nil
	}
}

func decodePacketUDPDNS(packet []byte, firstLayer gopacket.LayerType, opts gopacket.DecodeOptions) []byte {
	pkt := gopacket.NewPacket(packet, firstLayer, opts)
	udpLayer := pkt.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return nil
	}
	udp, ok := udpLayer.(*layers.UDP)
	if !ok || (udp.SrcPort != dnsPort && udp.SrcPort != mdnsPort) {
		return nil
	}
	return udp.Payload
}

// ParseDNSRecords extracts IP -> hostname mappings from DNS and mDNS responses,
// covering A, AAAA, HTTPS/SVCB IP hints, and PTR records across Answer and Extra sections.
func ParseDNSRecords(msg []byte) []DNSRecord {
	var parsed dns.Msg
	parsed.Data = msg
	if err := parsed.Unpack(); err != nil {
		return nil
	}

	if !parsed.Response || parsed.Rcode != dns.RcodeSuccess {
		return nil
	}

	if len(parsed.Answer) == 0 && len(parsed.Extra) == 0 {
		return nil
	}

	var qname string
	if len(parsed.Question) > 0 {
		candidate := normalizeHostname(parsed.Question[0].Header().Name)
		if !isServiceOrReverseName(candidate) {
			qname = candidate
		}
	}

	records := make([]DNSRecord, 0, len(parsed.Answer)+len(parsed.Extra))
	for _, rr := range parsed.Answer {
		extractRecordsFromRR(rr, qname, &records)
	}
	for _, rr := range parsed.Extra {
		// Extra/Additional records (e.g. SRV/mDNS glue) belong to their own RR owner name.
		extractRecordsFromRR(rr, "", &records)
	}

	if len(records) == 0 {
		return nil
	}
	return records
}

func extractRecordsFromRR(rr dns.RR, preferredName string, out *[]DNSRecord) {
	switch v := rr.(type) {
	case *dns.A:
		addr := v.A.Addr
		if !addr.Is4() {
			return
		}
		name := preferredName
		if name == "" {
			name = normalizeHostname(v.Hdr.Name)
		}
		if name == "" || isServiceOrReverseName(name) {
			return
		}
		ip4 := addr.As4()
		ipCopy := make(net.IP, 4)
		copy(ipCopy, ip4[:])
		*out = append(*out, DNSRecord{IP: ipCopy, Hostname: name})

	case *dns.AAAA:
		addr := v.AAAA.Addr
		if !addr.Is6() {
			return
		}
		name := preferredName
		if name == "" {
			name = normalizeHostname(v.Hdr.Name)
		}
		if name == "" || isServiceOrReverseName(name) {
			return
		}
		ip6 := addr.As16()
		ipCopy := make(net.IP, 16)
		copy(ipCopy, ip6[:])
		*out = append(*out, DNSRecord{IP: ipCopy, Hostname: name})

	case *dns.HTTPS:
		extractSVCBHints(v.Hdr.Name, v.Value, preferredName, out)

	case *dns.SVCB:
		extractSVCBHints(v.Hdr.Name, v.Value, preferredName, out)

	case *dns.PTR:
		ip := parseReverseDNSName(v.Hdr.Name)
		if ip == nil {
			return
		}
		target := normalizeHostname(v.Ptr)
		if target == "" || isServiceOrReverseName(target) {
			return
		}
		*out = append(*out, DNSRecord{IP: ip, Hostname: target, FromPTR: true})
	}
}

func extractSVCBHints(rrName string, pairs []svcb.Pair, preferredName string, out *[]DNSRecord) {
	name := preferredName
	if name == "" {
		name = normalizeHostname(rrName)
	}
	if name == "" || isServiceOrReverseName(name) {
		return
	}
	for _, pair := range pairs {
		switch hint := pair.(type) {
		case *svcb.IPV4HINT:
			for _, addr := range hint.Hint {
				if addr.Is4() {
					ip4 := addr.As4()
					ipCopy := make(net.IP, 4)
					copy(ipCopy, ip4[:])
					*out = append(*out, DNSRecord{IP: ipCopy, Hostname: name})
				}
			}
		case *svcb.IPV6HINT:
			for _, addr := range hint.Hint {
				if addr.Is6() {
					ip6 := addr.As16()
					ipCopy := make(net.IP, 16)
					copy(ipCopy, ip6[:])
					*out = append(*out, DNSRecord{IP: ipCopy, Hostname: name})
				}
			}
		}
	}
}

func parseDNSResponse(msg []byte) (string, []net.IP) {
	records := ParseDNSRecords(msg)
	if len(records) == 0 {
		return "", nil
	}
	host := records[0].Hostname
	ips := make([]net.IP, 0, len(records))
	for _, rec := range records {
		if rec.Hostname == host {
			ips = append(ips, rec.IP)
		}
	}
	return host, ips
}

// parseReverseDNSName converts an in-addr.arpa or ip6.arpa owner name back into a net.IP.
func parseReverseDNSName(name string) net.IP {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if strings.HasSuffix(lower, ".in-addr.arpa") {
		prefix := strings.TrimSuffix(lower, ".in-addr.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) != 4 {
			return nil
		}
		var b [4]byte
		for i := 0; i < 4; i++ {
			v, err := strconv.Atoi(parts[3-i])
			if err != nil || v < 0 || v > 255 {
				return nil
			}
			b[i] = byte(v)
		}
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}

	if strings.HasSuffix(lower, ".ip6.arpa") {
		prefix := strings.TrimSuffix(lower, ".ip6.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) != 32 {
			return nil
		}
		ip := make(net.IP, 16)
		for i := 0; i < 16; i++ {
			hiStr := parts[31-(2*i)]
			loStr := parts[30-(2*i)]
			if len(hiStr) != 1 || len(loStr) != 1 {
				return nil
			}
			hi, err1 := strconv.ParseUint(hiStr, 16, 8)
			lo, err2 := strconv.ParseUint(loStr, 16, 8)
			if err1 != nil || err2 != nil {
				return nil
			}
			ip[i] = byte((hi << 4) | lo)
		}
		return ip
	}

	return nil
}

func normalizeHostname(raw string) string {
	h := strings.TrimSpace(raw)
	h = strings.TrimSuffix(h, ".")
	if len(h) > maxDNSHostnameLen {
		h = h[:maxDNSHostnameLen]
	}
	return h
}

func isServiceOrReverseName(name string) bool {
	if name == "" {
		return true
	}
	if strings.HasPrefix(name, "_") {
		return true
	}
	// Reject IP literals echoed back by local/Docker DNS resolvers (e.g. "172.20.0.5").
	if net.ParseIP(name) != nil {
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".in-addr.arpa") ||
		strings.HasSuffix(lower, ".ip6.arpa") ||
		lower == "in-addr.arpa" ||
		lower == "ip6.arpa"
}

// htons converts a uint16 from host byte order to network (big-endian) byte order
// in a platform-endianness-independent way.
func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}
