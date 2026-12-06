package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	IPV4 = 4
	IPV6 = 6

	DirectionUnknown uint8 = 0
	DirectionIngress uint8 = 1
	DirectionEgress  uint8 = 2

	// Exact C struct sizes matching probe/cgroup_tracker.bpf.c (zero implicit holes).
	IPv4KeySize = 24
	IPv6KeySize = 48
)

type IPKey struct {
	CgroupID  uint64 `json:"cgroupId"`
	Saddr     string `json:"saddr"`
	Daddr     string `json:"daddr"`
	IfIndex   uint32 `json:"ifindex"`
	Proto     uint8  `json:"proto"`
	Direction uint8  `json:"direction"`
	Type      int    `json:"type"`
}

// IPv4Key mirrors struct ipv4_key in probe/cgroup_tracker.bpf.c.
type IPv4Key struct {
	CgroupID  uint64 `json:"cgroupId"`
	Saddr     uint32 `json:"saddr"`
	Daddr     uint32 `json:"daddr"`
	IfIndex   uint32 `json:"ifindex"`
	Proto     uint8  `json:"proto"`
	Direction uint8  `json:"direction"`
	Pad       [2]byte
}

type In6Addr struct {
	Addr [16]byte `json:"addr"`
}

// IPv6Key mirrors struct ipv6_key in probe/cgroup_tracker.bpf.c.
type IPv6Key struct {
	CgroupID  uint64  `json:"cgroupId"`
	Saddr     In6Addr `json:"saddr"`
	Daddr     In6Addr `json:"daddr"`
	IfIndex   uint32  `json:"ifindex"`
	Proto     uint8   `json:"proto"`
	Direction uint8   `json:"direction"`
	Pad       [2]byte
}

func (k IPv4Key) String() string {
	return IntToIPv4(k.Saddr).String() + " -> " + IntToIPv4(k.Daddr).String()
}

func (k IPv6Key) String() string {
	return net.IP(k.Saddr.Addr[:]).String() + " -> " + net.IP(k.Daddr.Addr[:]).String()
}

func IntToIPv4(ipaddr uint32) net.IP {
	ip := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(ip, ipaddr)
	return ip
}

func ParseIPv4Key(key []byte) (IPv4Key, error) {
	var d IPv4Key
	if len(key) < IPv4KeySize {
		return d, io.ErrUnexpectedEOF
	}
	d.CgroupID = binary.NativeEndian.Uint64(key[0:8])
	d.Saddr = binary.BigEndian.Uint32(key[8:12])
	d.Daddr = binary.BigEndian.Uint32(key[12:16])
	d.IfIndex = binary.NativeEndian.Uint32(key[16:20])
	d.Proto = key[20]
	d.Direction = key[21]
	copy(d.Pad[:], key[22:24])
	return d, nil
}

func ParseIPv6Key(key []byte) (IPv6Key, error) {
	var d IPv6Key
	if len(key) < IPv6KeySize {
		return d, io.ErrUnexpectedEOF
	}
	d.CgroupID = binary.NativeEndian.Uint64(key[0:8])
	copy(d.Saddr.Addr[:], key[8:24])
	copy(d.Daddr.Addr[:], key[24:40])
	d.IfIndex = binary.NativeEndian.Uint32(key[40:44])
	d.Proto = key[44]
	d.Direction = key[45]
	copy(d.Pad[:], key[46:48])
	return d, nil
}

// EncodeIPKey validates and encodes a high-level IPKey into a normalized 64-byte map key.
func EncodeIPKey(ipKey IPKey) ([64]byte, error) {
	var key [64]byte
	switch ipKey.Type {
	case IPV4:
		sIP := net.ParseIP(ipKey.Saddr)
		dIP := net.ParseIP(ipKey.Daddr)
		if sIP == nil || dIP == nil {
			return key, fmt.Errorf("invalid IPv4 address: saddr=%q daddr=%q", ipKey.Saddr, ipKey.Daddr)
		}
		s4 := sIP.To4()
		d4 := dIP.To4()
		if s4 == nil || d4 == nil {
			return key, fmt.Errorf("address is not IPv4: saddr=%q daddr=%q", ipKey.Saddr, ipKey.Daddr)
		}
		binary.NativeEndian.PutUint64(key[0:8], ipKey.CgroupID)
		copy(key[8:12], s4)
		copy(key[12:16], d4)
		binary.NativeEndian.PutUint32(key[16:20], ipKey.IfIndex)
		key[20] = ipKey.Proto
		key[21] = ipKey.Direction
		return key, nil

	case IPV6:
		sIP := net.ParseIP(ipKey.Saddr)
		dIP := net.ParseIP(ipKey.Daddr)
		if sIP == nil || dIP == nil {
			return key, fmt.Errorf("invalid IPv6 address: saddr=%q daddr=%q", ipKey.Saddr, ipKey.Daddr)
		}
		s16 := sIP.To16()
		d16 := dIP.To16()
		if s16 == nil || d16 == nil {
			return key, fmt.Errorf("address is not IPv6: saddr=%q daddr=%q", ipKey.Saddr, ipKey.Daddr)
		}
		binary.NativeEndian.PutUint64(key[0:8], ipKey.CgroupID)
		copy(key[8:24], s16)
		copy(key[24:40], d16)
		binary.NativeEndian.PutUint32(key[40:44], ipKey.IfIndex)
		key[44] = ipKey.Proto
		key[45] = ipKey.Direction
		return key, nil

	default:
		return key, fmt.Errorf("unknown connection type %d", ipKey.Type)
	}
}

// NormalizeKernelKey copies the exact struct bytes into a zero-padded 64-byte key
// and clears the explicit padding bytes.
func NormalizeKernelKey(raw []byte, connType int) ([64]byte, error) {
	var key [64]byte
	switch connType {
	case IPV4:
		if len(raw) < IPv4KeySize {
			return key, io.ErrUnexpectedEOF
		}
		copy(key[:IPv4KeySize], raw[:IPv4KeySize])
		key[22] = 0
		key[23] = 0
	case IPV6:
		if len(raw) < IPv6KeySize {
			return key, io.ErrUnexpectedEOF
		}
		copy(key[:IPv6KeySize], raw[:IPv6KeySize])
		key[46] = 0
		key[47] = 0
	default:
		return key, errors.New("unknown connection type")
	}
	return key, nil
}

// SetIfIndexInKey updates the ifindex field inside an already-normalized 64-byte key.
func SetIfIndexInKey(key *[64]byte, connType int, ifIndex uint32) error {
	if key == nil {
		return errors.New("nil key")
	}
	switch connType {
	case IPV4:
		binary.NativeEndian.PutUint32(key[16:20], ifIndex)
	case IPV6:
		binary.NativeEndian.PutUint32(key[40:44], ifIndex)
	default:
		return errors.New("unknown connection type")
	}
	return nil
}

func DirectionLabel(direction uint8) string {
	switch direction {
	case DirectionIngress:
		return "ingress"
	case DirectionEgress:
		return "egress"
	default:
		return "unknown"
	}
}

func ProtocolLabel(proto uint8) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return "other"
	}
}
