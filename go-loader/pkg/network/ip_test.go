package network

import (
	"net"
	"testing"
)

func TestEncodeAndParseIPv4Key(t *testing.T) {
	in := IPKey{
		CgroupID:  0x1122334455667788,
		Saddr:     "192.168.1.10",
		Daddr:     "8.8.8.8",
		IfIndex:   4,
		Proto:     6,
		Direction: DirectionEgress,
		Type:      IPV4,
	}

	raw, err := EncodeIPKey(in)
	if err != nil {
		t.Fatalf("EncodeIPKey failed: %v", err)
	}

	parsed, err := ParseIPv4Key(raw[:IPv4KeySize])
	if err != nil {
		t.Fatalf("ParseIPv4Key failed: %v", err)
	}

	if parsed.CgroupID != in.CgroupID {
		t.Fatalf("CgroupID mismatch: got %x want %x", parsed.CgroupID, in.CgroupID)
	}
	if IntToIPv4(parsed.Saddr).String() != in.Saddr {
		t.Fatalf("Saddr mismatch: got %s want %s", IntToIPv4(parsed.Saddr), in.Saddr)
	}
	if IntToIPv4(parsed.Daddr).String() != in.Daddr {
		t.Fatalf("Daddr mismatch: got %s want %s", IntToIPv4(parsed.Daddr), in.Daddr)
	}
	if parsed.IfIndex != in.IfIndex {
		t.Fatalf("IfIndex mismatch: got %d want %d", parsed.IfIndex, in.IfIndex)
	}
	if parsed.Proto != in.Proto {
		t.Fatalf("Proto mismatch: got %d want %d", parsed.Proto, in.Proto)
	}
	if parsed.Direction != in.Direction {
		t.Fatalf("Direction mismatch: got %d want %d", parsed.Direction, in.Direction)
	}
}

func TestEncodeAndParseIPv6Key(t *testing.T) {
	in := IPKey{
		CgroupID:  987654321,
		Saddr:     "2001:db8::1",
		Daddr:     "2606:4700:4700::1111",
		IfIndex:   12,
		Proto:     17,
		Direction: DirectionIngress,
		Type:      IPV6,
	}

	raw, err := EncodeIPKey(in)
	if err != nil {
		t.Fatalf("EncodeIPKey failed: %v", err)
	}

	parsed, err := ParseIPv6Key(raw[:IPv6KeySize])
	if err != nil {
		t.Fatalf("ParseIPv6Key failed: %v", err)
	}

	if parsed.CgroupID != in.CgroupID {
		t.Fatalf("CgroupID mismatch: got %d want %d", parsed.CgroupID, in.CgroupID)
	}
	if net.IP(parsed.Saddr.Addr[:]).String() != in.Saddr {
		t.Fatalf("Saddr mismatch: got %s want %s", net.IP(parsed.Saddr.Addr[:]), in.Saddr)
	}
	if net.IP(parsed.Daddr.Addr[:]).String() != in.Daddr {
		t.Fatalf("Daddr mismatch: got %s want %s", net.IP(parsed.Daddr.Addr[:]), in.Daddr)
	}
	if parsed.IfIndex != in.IfIndex || parsed.Proto != in.Proto || parsed.Direction != in.Direction {
		t.Fatalf("metadata mismatch: %+v", parsed)
	}
}

func TestEncodeIPKeyRejectsInvalidAddresses(t *testing.T) {
	cases := []IPKey{
		{Type: IPV4, Saddr: "not-an-ip", Daddr: "1.1.1.1"},
		{Type: IPV4, Saddr: "2001:db8::1", Daddr: "1.1.1.1"},
		{Type: IPV6, Saddr: "", Daddr: "::1"},
		{Type: 99, Saddr: "1.1.1.1", Daddr: "8.8.8.8"},
	}
	for _, tc := range cases {
		if _, err := EncodeIPKey(tc); err == nil {
			t.Errorf("expected error for %+v, got nil", tc)
		}
	}
}

func TestNormalizeAndSetIfIndex(t *testing.T) {
	rawV4 := make([]byte, 40)
	for i := range rawV4 {
		rawV4[i] = 0xAA
	}
	normV4, err := NormalizeKernelKey(rawV4, IPV4)
	if err != nil {
		t.Fatalf("NormalizeKernelKey v4 failed: %v", err)
	}
	if normV4[22] != 0 || normV4[23] != 0 {
		t.Fatalf("expected v4 pad bytes to be zeroed, got %x %x", normV4[22], normV4[23])
	}
	for i := IPv4KeySize; i < len(normV4); i++ {
		if normV4[i] != 0 {
			t.Fatalf("expected trailing byte %d to be 0, got %x", i, normV4[i])
		}
	}

	if err := SetIfIndexInKey(&normV4, IPV4, 42); err != nil {
		t.Fatalf("SetIfIndexInKey failed: %v", err)
	}
	parsed, err := ParseIPv4Key(normV4[:IPv4KeySize])
	if err != nil {
		t.Fatalf("ParseIPv4Key failed: %v", err)
	}
	if parsed.IfIndex != 42 {
		t.Fatalf("expected ifindex 42, got %d", parsed.IfIndex)
	}

	if _, err := NormalizeKernelKey(make([]byte, 10), IPV4); err == nil {
		t.Fatal("expected error for short v4 key")
	}
	if _, err := NormalizeKernelKey(make([]byte, 24), IPV6); err == nil {
		t.Fatal("expected error for short v6 key")
	}
}

func TestLabels(t *testing.T) {
	if DirectionLabel(DirectionIngress) != "ingress" || DirectionLabel(DirectionEgress) != "egress" || DirectionLabel(0) != "unknown" {
		t.Fatal("unexpected DirectionLabel result")
	}
	if ProtocolLabel(6) != "tcp" || ProtocolLabel(17) != "udp" || ProtocolLabel(1) != "other" {
		t.Fatal("unexpected ProtocolLabel result")
	}
}
