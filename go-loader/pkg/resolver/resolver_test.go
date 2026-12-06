package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"codeberg.org/miekg/dns/svcb"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"go.uber.org/zap"
)

func TestLookupHierarchyAndNegativeCache(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ptrCalls atomic.Int32
	r := newResolverWithLookup(ctx, zap.NewNop(), 100, func(_ context.Context, ip string) ([]string, error) {
		ptrCalls.Add(1)
		if ip == "1.2.3.4" {
			return []string{"ptr.example.net."}, nil
		}
		return nil, errors.New("nxdomain")
	})
	defer r.Close()

	// 1. Passive DNS takes precedence over live PTR lookups.
	r.RecordPassiveDNS(net.ParseIP("1.2.3.4"), "app.example.com.")
	hosts, err := r.LookupAddr(ctx, "1.2.3.4")
	if err != nil {
		t.Fatalf("LookupAddr failed: %v", err)
	}
	if len(hosts) != 1 || hosts[0] != "app.example.com" {
		t.Fatalf("expected normalized passive DNS result, got %v", hosts)
	}
	if ptrCalls.Load() != 0 {
		t.Fatalf("expected 0 PTR calls when passive DNS hit, got %d", ptrCalls.Load())
	}

	// 2. Cache hit prevents repeated PTR lookups and trailing dots are stripped.
	r.passiveCache.clear()
	hosts, err = r.LookupAddr(ctx, "1.2.3.4")
	if err != nil || len(hosts) != 1 || hosts[0] != "ptr.example.net" {
		t.Fatalf("expected normalized PTR result, got hosts=%v err=%v", hosts, err)
	}
	hosts, err = r.LookupAddr(ctx, "1.2.3.4")
	if err != nil || len(hosts) != 1 || hosts[0] != "ptr.example.net" {
		t.Fatalf("expected cached PTR result, got hosts=%v err=%v", hosts, err)
	}
	if ptrCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 PTR call (2nd must hit cache), got %d", ptrCalls.Load())
	}

	// 3. Negative lookup is cached and does not hammer PTR again.
	if _, err := r.LookupAddr(ctx, "10.99.99.99"); err == nil {
		t.Fatal("expected error for unresolvable IP")
	}
	if _, err := r.LookupAddr(ctx, "10.99.99.99"); err == nil {
		t.Fatal("expected cached negative error for unresolvable IP")
	}
	if ptrCalls.Load() != 2 {
		t.Fatalf("expected negative cache to block repeat PTR lookup, got %d total PTR calls", ptrCalls.Load())
	}
}

func TestPerCgroupPassiveDNSIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newResolverWithLookup(ctx, zap.NewNop(), 100, func(context.Context, string) ([]string, error) {
		return nil, errors.New("unused")
	})
	defer r.Close()

	sharedIP := net.ParseIP("203.0.113.21")
	r.RecordPassiveDNSForCgroup(1001, sharedIP, "alpha.example.com")
	r.RecordPassiveDNSForCgroup(2002, sharedIP, "beta.example.com")

	h1, ok1 := r.LookupCachedForCgroup(1001, "203.0.113.21")
	if !ok1 || len(h1) != 1 || h1[0] != "alpha.example.com" {
		t.Fatalf("cgroup 1001 expected alpha.example.com, got %v (ok=%v)", h1, ok1)
	}

	h2, ok2 := r.LookupCachedForCgroup(2002, "203.0.113.21")
	if !ok2 || len(h2) != 1 || h2[0] != "beta.example.com" {
		t.Fatalf("cgroup 2002 expected beta.example.com, got %v (ok=%v)", h2, ok2)
	}

	// Unknown cgroup falls back to global passive cache.
	h3, ok3 := r.LookupCachedForCgroup(9999, "203.0.113.21")
	if !ok3 || len(h3) != 1 || h3[0] != "beta.example.com" {
		t.Fatalf("cgroup 9999 expected global fallback beta.example.com, got %v (ok=%v)", h3, ok3)
	}
}

func TestPriorityPTRNotStarvedBySlowPublicIPs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	releaseSlow := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSlow) }) }
	defer release()

	privateResolved := make(chan string, 1)

	r := newResolverWithLookup(ctx, zap.NewNop(), 1000, func(c context.Context, ip string) ([]string, error) {
		if ip == "192.168.1.50" {
			return []string{"workstation.local."}, nil
		}
		select {
		case <-releaseSlow:
			return nil, errors.New("nxdomain")
		case <-c.Done():
			return nil, c.Err()
		}
	})
	defer r.Close()

	r.SetCallbacks(func(ip string, hostnames []string, _ bool) {
		if ip == "192.168.1.50" && len(hostnames) > 0 {
			select {
			case privateResolved <- hostnames[0]:
			default:
			}
		}
	}, nil)

	// Enqueue many public IPs first to saturate workers and queue.
	for i := 1; i <= 200; i++ {
		ip := net.IPv4(198, 51, byte(i/250), byte((i%250)+1)).String()
		_, _ = r.EnqueueLookup(ip)
	}

	// Enqueue private LAN IP — must use priorityPtrQueue and jump ahead of queued public IPs.
	_, status := r.EnqueueLookup("192.168.1.50")
	if status != EnqueueQueued {
		t.Fatalf("expected EnqueueQueued for private IP, got %v", status)
	}

	time.Sleep(15 * time.Millisecond)
	release()

	select {
	case host := <-privateResolved:
		if host != "workstation.local" {
			t.Fatalf("expected workstation.local, got %q", host)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("priority private IP lookup timed out behind public IPs")
	}
}

func TestSpecialUnresolvableIPsSkipPTRWorkers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ptrCalls atomic.Int32
	r := newResolverWithLookup(ctx, zap.NewNop(), 100, func(_ context.Context, _ string) ([]string, error) {
		ptrCalls.Add(1)
		return []string{"should-not-run"}, nil
	})
	defer r.Close()

	for _, ip := range []string{"0.0.0.0", "::", "fe80::1", "169.254.1.10", "255.255.255.255", "ff02::fb"} {
		hosts, resolved := r.LookupCached(ip)
		if !resolved || len(hosts) != 0 {
			t.Fatalf("expected %s to be immediately skipped (resolved=true, hosts=nil), got hosts=%v resolved=%v", ip, hosts, resolved)
		}
		_, status := r.EnqueueLookup(ip)
		if status != EnqueueCached {
			t.Fatalf("expected EnqueueCached for %s, got %v", ip, status)
		}
	}
	if ptrCalls.Load() != 0 {
		t.Fatalf("expected 0 PTR calls for special IPs, got %d", ptrCalls.Load())
	}
}

func TestNormalizeHostnamesFiltersReverseArpaAndDedupes(t *testing.T) {
	got := normalizeHostnames([]string{
		"example-host.",
		"example-host",
		"example-host.local.",
		"10.0.2.192.in-addr.arpa.",
		"1.0.0.0.ip6.arpa.",
		"_http._tcp.local.",
		"172.20.0.5",
		"2001:db8::1",
		"",
		"   ",
	})
	if len(got) != 2 || got[0] != "example-host" || got[1] != "example-host.local" {
		t.Fatalf("unexpected normalized hostnames: %v", got)
	}
}

func TestTTLCacheBoundedEviction(t *testing.T) {
	cache := newTTLCache(10)
	base := time.Now()
	for i := 0; i < 35; i++ {
		ip := net.IPv4(10, 0, 0, byte(i+1)).String()
		cache.set(ip, []string{"host"}, time.Duration(i+1)*time.Minute, false, base)
	}
	if cache.len() > 10 {
		t.Fatalf("cache exceeded maxEntries: got %d, want <= 10", cache.len())
	}
}

func TestLongHostnameNotTruncatedAt64(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newResolverWithLookup(ctx, zap.NewNop(), 100, func(context.Context, string) ([]string, error) {
		return nil, errors.New("unused")
	})
	defer r.Close()

	longHost := "very-long-subdomain-name.ec2-us-east-1.compute-internal.example-service.com"
	r.RecordPassiveDNS(net.ParseIP("198.51.100.7"), longHost)

	got, ok := r.LookupCached("198.51.100.7")
	if !ok || len(got) != 1 || got[0] != longHost {
		t.Fatalf("hostname truncated or missing: got=%v want=%q", got, longHost)
	}
}

func TestParseDNSPacketsEthernetVLANRawL3AndMDNS(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Rcode = dns.RcodeSuccess
	msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "api.example.com.", Class: dns.ClassINET}}}
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.Header{Name: "api.example.com.", Class: dns.ClassINET, TTL: 60},
			A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
		},
	}
	if err := msg.Pack(); err != nil {
		t.Fatalf("pack dns msg: %v", err)
	}

	serialize := func(ls ...gopacket.SerializableLayer) []byte {
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
			t.Fatalf("serialize layers: %v", err)
		}
		return buf.Bytes()
	}

	ipv4 := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.IPv4(1, 1, 1, 1),
		DstIP:    net.IPv4(10, 0, 0, 2),
	}
	udp53 := &layers.UDP{SrcPort: 53, DstPort: 54321}
	_ = udp53.SetNetworkLayerForChecksum(ipv4)
	udp5353 := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp5353.SetNetworkLayerForChecksum(ipv4)
	payload := gopacket.Payload(msg.Data)

	ethPkt := serialize(
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
			DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeIPv4,
		},
		ipv4, udp53, payload,
	)
	vlanPkt := serialize(
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
			DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeDot1Q,
		},
		&layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeIPv4},
		ipv4, udp53, payload,
	)
	rawL3Pkt := serialize(ipv4, udp53, payload)
	mdnsPkt := serialize(
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
			DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeIPv4,
		},
		ipv4, udp5353, payload,
	)

	for _, tc := range []struct {
		name   string
		pkt    []byte
		hatype uint16
	}{
		{"ethernet", ethPkt, 1},
		{"vlan", vlanPkt, 1},
		{"raw-l3-wireguard", rawL3Pkt, arphrdNone},
		{"raw-l3-unknown-hatype", rawL3Pkt, 519},
		{"mdns-5353", mdnsPkt, 1},
	} {
		dnsBytes := parseUDPDNSPayload(tc.pkt, tc.hatype)
		if len(dnsBytes) == 0 {
			t.Fatalf("%s: expected non-empty DNS payload", tc.name)
		}
		host, ips := parseDNSResponse(dnsBytes)
		if host != "api.example.com" || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
			t.Fatalf("%s: unexpected DNS parse result host=%q ips=%v", tc.name, host, ips)
		}
	}
}

func TestParseDNSRecordsExtraHTTPSPTRAndUnsolicitedMDNS(t *testing.T) {
	// 1. SRV response with AAAA glue records in Extra section (e.g. tunnel SRV glue).
	srvMsg := new(dns.Msg)
	srvMsg.Response = true
	srvMsg.Rcode = dns.RcodeSuccess
	srvMsg.Question = []dns.RR{&dns.SRV{Hdr: dns.Header{Name: "_tunnel._tcp.service.example.", Class: dns.ClassINET}}}
	srvMsg.Extra = []dns.RR{
		&dns.AAAA{
			Hdr:  dns.Header{Name: "edge1.service.example.", Class: dns.ClassINET, TTL: 60},
			AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2001:db8:a8::2")},
		},
	}
	if err := srvMsg.Pack(); err != nil {
		t.Fatalf("pack srv msg: %v", err)
	}
	recs := ParseDNSRecords(srvMsg.Data)
	if len(recs) != 1 || recs[0].Hostname != "edge1.service.example" || recs[0].IP.String() != "2001:db8:a8::2" {
		t.Fatalf("unexpected SRV Extra records: %+v", recs)
	}

	// 2. HTTPS record with ipv4hint + ipv6hint.
	httpsMsg := new(dns.Msg)
	httpsMsg.Response = true
	httpsMsg.Rcode = dns.RcodeSuccess
	httpsMsg.Question = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{Hdr: dns.Header{Name: "cdn.example.com.", Class: dns.ClassINET}}}}
	httpsMsg.Answer = []dns.RR{
		&dns.HTTPS{
			SVCB: dns.SVCB{
				Hdr: dns.Header{Name: "cdn.example.com.", Class: dns.ClassINET, TTL: 60},
				SVCB: rdata.SVCB{
					Priority: 1,
					Target:   ".",
					Value: []svcb.Pair{
						&svcb.IPV4HINT{Hint: []netip.Addr{netip.MustParseAddr("203.0.113.40")}},
						&svcb.IPV6HINT{Hint: []netip.Addr{netip.MustParseAddr("2001:db8::40")}},
					},
				},
			},
		},
	}
	if err := httpsMsg.Pack(); err != nil {
		t.Fatalf("pack https msg: %v", err)
	}
	recs = ParseDNSRecords(httpsMsg.Data)
	if len(recs) != 2 || recs[0].Hostname != "cdn.example.com" || recs[0].IP.String() != "203.0.113.40" ||
		recs[1].IP.String() != "2001:db8::40" {
		t.Fatalf("unexpected HTTPS hint records: %+v", recs)
	}

	// 3. Unsolicited mDNS announcement (0 Questions, A record in Answer).
	mdnsMsg := new(dns.Msg)
	mdnsMsg.Response = true
	mdnsMsg.Rcode = dns.RcodeSuccess
	mdnsMsg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.Header{Name: "laptop.local.", Class: dns.ClassINET, TTL: 120},
			A:   rdata.A{Addr: netip.MustParseAddr("192.168.0.25")},
		},
	}
	if err := mdnsMsg.Pack(); err != nil {
		t.Fatalf("pack mdns msg: %v", err)
	}
	recs = ParseDNSRecords(mdnsMsg.Data)
	if len(recs) != 1 || recs[0].Hostname != "laptop.local" || recs[0].IP.String() != "192.168.0.25" {
		t.Fatalf("unexpected unsolicited mDNS records: %+v", recs)
	}

	// 4. Passive PTR responses (both IPv4 in-addr.arpa and IPv6 ip6.arpa).
	ptrMsg := new(dns.Msg)
	ptrMsg.Response = true
	ptrMsg.Rcode = dns.RcodeSuccess
	ptrMsg.Answer = []dns.RR{
		&dns.PTR{
			Hdr: dns.Header{Name: "1.1.1.1.in-addr.arpa.", Class: dns.ClassINET, TTL: 60},
			PTR: rdata.PTR{Ptr: "one.one.one.one."},
		},
		&dns.PTR{
			Hdr: dns.Header{Name: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", Class: dns.ClassINET, TTL: 60},
			PTR: rdata.PTR{Ptr: "v6.example.org."},
		},
	}
	if err := ptrMsg.Pack(); err != nil {
		t.Fatalf("pack ptr msg: %v", err)
	}
	recs = ParseDNSRecords(ptrMsg.Data)
	if len(recs) != 2 || !recs[0].FromPTR || recs[0].IP.String() != "1.1.1.1" || recs[0].Hostname != "one.one.one.one" ||
		!recs[1].FromPTR || recs[1].IP.String() != "2001:db8::1" || recs[1].Hostname != "v6.example.org" {
		t.Fatalf("unexpected PTR records: %+v", recs)
	}
}

func TestParseDNSEventAndIngestTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newResolverWithLookup(ctx, zap.NewNop(), 100, func(context.Context, string) ([]string, error) {
		return nil, errors.New("unused")
	})
	defer r.Close()

	msg := new(dns.Msg)
	msg.Response = true
	msg.Rcode = dns.RcodeSuccess
	msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "tcp-dns.example.com.", Class: dns.ClassINET}}}
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.Header{Name: "tcp-dns.example.com.", Class: dns.ClassINET, TTL: 60},
			A:   rdata.A{Addr: netip.MustParseAddr("198.51.100.42")},
		},
	}
	if err := msg.Pack(); err != nil {
		t.Fatalf("pack msg: %v", err)
	}

	// Build TCP DNS framed payload (2-byte length prefix + DNS message) inside struct dns_event.
	tcpPayload := make([]byte, 2+len(msg.Data))
	binary.BigEndian.PutUint16(tcpPayload[0:2], uint16(len(msg.Data)))
	copy(tcpPayload[2:], msg.Data)

	rawEvent := make([]byte, DNSEventHeaderSize+len(tcpPayload))
	binary.NativeEndian.PutUint64(rawEvent[0:8], 77777)
	binary.NativeEndian.PutUint32(rawEvent[8:12], uint32(len(tcpPayload)))
	binary.NativeEndian.PutUint16(rawEvent[12:14], dnsPort)
	binary.NativeEndian.PutUint16(rawEvent[14:16], DNSEventFlagTCP)
	copy(rawEvent[DNSEventHeaderSize:], tcpPayload)

	cgID, payload, isTCP, ok := ParseDNSEvent(rawEvent)
	if !ok || cgID != 77777 || !isTCP {
		t.Fatalf("ParseDNSEvent unexpected: cgID=%d isTCP=%v ok=%v", cgID, isTCP, ok)
	}

	r.IngestDNSPayload(cgID, payload, isTCP)

	got, found := r.LookupCachedForCgroup(77777, "198.51.100.42")
	if !found || len(got) != 1 || got[0] != "tcp-dns.example.com" {
		t.Fatalf("expected TCP DNS event to populate cgroup passive cache, got %v (found=%v)", got, found)
	}
}

func TestResolverConcurrentAccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newResolverWithLookup(ctx, zap.NewNop(), 64, func(_ context.Context, ip string) ([]string, error) {
		return []string{"host-" + ip}, nil
	})
	defer r.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ip := net.IPv4(10, byte(id), 0, byte(i+1))
				r.RecordPassiveDNSForCgroup(uint64(id+1), ip, "svc.local")
				r.LookupCachedForCgroup(uint64(id+1), ip.String())
				_, _ = r.EnqueueLookup(net.IPv4(172, 16, byte(id), byte(i+1)).String())
			}
		}(g)
	}
	wg.Wait()
}

func TestEnqueueLookupAtomicDropNeverLeavesInflight(t *testing.T) {
	// Construct a deterministic Resolver without background workers so queue capacity
	// is exercised cleanly without data races.
	r := &Resolver{
		hosts:              make(map[string][]string),
		localIPs:           make(map[string]struct{}),
		cgroupPassiveCache: newTTLCache(16),
		passiveCache:       newTTLCache(16),
		ptrCache:           newTTLCache(16),
		logger:             zap.NewNop(),
		inflight:           make(map[string]uint64),
		priorityPtrQueue:   make(chan ptrJob, 1),
		ptrQueue:           make(chan ptrJob, 1),
	}

	if _, status := r.EnqueueLookup("198.51.100.1"); status != EnqueueQueued {
		t.Fatalf("expected first public IP to queue, got %v", status)
	}
	if !r.IsInflight("198.51.100.1") {
		t.Fatal("queued IP must be marked inflight")
	}

	// Queue is now full; a second public IP must be dropped atomically without leaking inflight.
	if _, status := r.EnqueueLookup("198.51.100.2"); status != EnqueueDropped {
		t.Fatalf("expected EnqueueDropped when queue is full, got %v", status)
	}
	if r.IsInflight("198.51.100.2") {
		t.Fatal("dropped IP must never remain marked inflight")
	}

	// Stale generation clearInflight must NOT clear a newer generation entry.
	job := <-r.ptrQueue
	r.inflightMu.Lock()
	r.inflight[job.ip] = job.gen + 1
	r.inflightMu.Unlock()
	r.clearInflight(job.ip, job.gen)
	if !r.IsInflight(job.ip) {
		t.Fatal("stale generation clearInflight cleared newer inflight entry")
	}
	r.clearInflight(job.ip, job.gen+1)
	if r.IsInflight(job.ip) {
		t.Fatal("matching generation clearInflight did not clear inflight entry")
	}
}

func TestResolverStartDNSSnifferAfterCloseRejected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newResolverWithLookup(ctx, zap.NewNop(), 16, func(context.Context, string) ([]string, error) {
		return nil, errors.New("unused")
	})
	r.Close()

	if err := r.StartDNSSniffer(ctx, "", "/nonexistent.bpf.o"); err == nil {
		t.Fatal("expected StartDNSSniffer to fail after Resolver.Close()")
	}
}
