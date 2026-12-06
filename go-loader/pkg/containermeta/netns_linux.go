//go:build linux

package containermeta

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// NetNSLink describes a network link observed inside a container network namespace.
type NetNSLink struct {
	IfIndex     uint32
	IfName      string
	PeerIfIndex uint32
	CrossNetNS  bool
}

// HostVethInfo describes a host-side veth interface paired with a container interface.
type HostVethInfo struct {
	IfIndex uint32
	IfName  string
}

// NetNSLinkKey uniquely identifies an interface index inside a specific network namespace.
type NetNSLinkKey struct {
	NetNSInode uint64
	IfIndex    uint32
}

// inspectNetNSLinks dumps links inside /proc/<pid>/ns/net via NETLINK_ROUTE RTM_GETLINK
// without leaking network namespace state onto caller goroutines.
func inspectNetNSLinks(procRoot string, pid int) ([]NetNSLink, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid %d", pid)
	}
	netnsPath := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "ns", "net")
	sockFd, err := openNetlinkInNetNS(netnsPath)
	if err != nil {
		return nil, err
	}
	defer unix.Close(sockFd)

	tv := unix.Timeval{Sec: 1, Usec: 0}
	_ = unix.SetsockoptTimeval(sockFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(sockFd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)

	if err := unix.Bind(sockFd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("bind netlink socket: %w", err)
	}

	req := buildGetLinkDumpRequest(1)
	if err := unix.Sendto(sockFd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("send RTM_GETLINK: %w", err)
	}

	buf := make([]byte, 65536)
	var links []NetNSLink
	for {
		n, _, err := unix.Recvfrom(sockFd, buf, 0)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return nil, fmt.Errorf("recv RTM_GETLINK: %w", err)
		}
		if n == 0 {
			break
		}
		batch, done, err := parseNetlinkLinks(buf[:n])
		if err != nil {
			return nil, err
		}
		links = append(links, batch...)
		if done {
			break
		}
	}
	return links, nil
}

// openNetlinkInNetNS briefly switches a dedicated locked OS thread into netnsPath,
// creates a NETLINK_ROUTE socket bound to that namespace, and immediately restores
// the original network namespace.
func openNetlinkInNetNS(netnsPath string) (int, error) {
	type result struct {
		fd  int
		err error
	}
	ch := make(chan result, 1)

	go func() {
		runtime.LockOSThread()

		origFd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			origFd, err = unix.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("open current netns: %w", err)}
			return
		}
		defer unix.Close(origFd)

		targetFd, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("open target netns %s: %w", netnsPath, err)}
			return
		}
		defer unix.Close(targetFd)

		if err := unix.Setns(targetFd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("setns target %s: %w", netnsPath, err)}
			return
		}

		sockFd, sockErr := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)

		restoreErr := unix.Setns(origFd, unix.CLONE_NEWNET)
		if restoreErr == nil {
			runtime.UnlockOSThread()
		}
		// If restoreErr != nil, intentionally keep the thread locked so the Go runtime
		// discards the OS thread on goroutine exit rather than reusing it in a foreign netns.

		if sockErr != nil {
			ch <- result{err: fmt.Errorf("open netlink socket: %w", sockErr)}
			return
		}
		ch <- result{fd: sockFd}
	}()

	res := <-ch
	return res.fd, res.err
}

func buildGetLinkDumpRequest(seq uint32) []byte {
	const msgLen = unix.NLMSG_HDRLEN + unix.SizeofIfInfomsg
	buf := make([]byte, msgLen)

	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = msgLen
	hdr.Type = unix.RTM_GETLINK
	hdr.Flags = unix.NLM_F_REQUEST | unix.NLM_F_DUMP
	hdr.Seq = seq
	hdr.Pid = 0

	ifi := (*unix.IfInfomsg)(unsafe.Pointer(&buf[unix.NLMSG_HDRLEN]))
	ifi.Family = unix.AF_UNSPEC
	return buf
}

// parseNetlinkLinks extracts RTM_NEWLINK entries from a raw netlink receive buffer.
func parseNetlinkLinks(raw []byte) (links []NetNSLink, done bool, err error) {
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, false, fmt.Errorf("parse netlink messages: %w", err)
	}

	for _, msg := range msgs {
		switch msg.Header.Type {
		case unix.NLMSG_DONE:
			return links, true, nil
		case unix.NLMSG_ERROR:
			if len(msg.Data) >= 4 {
				errno := int32(binary.NativeEndian.Uint32(msg.Data[:4]))
				if errno != 0 {
					return nil, false, syscall.Errno(-errno)
				}
			}
		case unix.RTM_NEWLINK:
			if len(msg.Data) < unix.SizeofIfInfomsg {
				continue
			}
			ifIndex := int32(binary.NativeEndian.Uint32(msg.Data[4:8]))
			if ifIndex <= 0 {
				continue
			}
			link := NetNSLink{IfIndex: uint32(ifIndex)}
			parseLinkAttrs(msg.Data[unix.SizeofIfInfomsg:], &link)
			links = append(links, link)
		}
	}
	return links, false, nil
}

func parseLinkAttrs(attrs []byte, link *NetNSLink) {
	for len(attrs) >= unix.SizeofRtAttr {
		attrLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
		attrType := binary.NativeEndian.Uint16(attrs[2:4]) & 0x3fff
		if attrLen < unix.SizeofRtAttr || attrLen > len(attrs) {
			break
		}
		val := attrs[unix.SizeofRtAttr:attrLen]
		switch attrType {
		case unix.IFLA_IFNAME:
			link.IfName = strings.TrimRight(string(val), "\x00")
		case unix.IFLA_LINK:
			if len(val) >= 4 {
				link.PeerIfIndex = binary.NativeEndian.Uint32(val[:4])
			}
		case unix.IFLA_LINK_NETNSID:
			if len(val) >= 4 {
				link.CrossNetNS = true
			}
		}
		step := (attrLen + 3) &^ 3
		if step <= 0 || step > len(attrs) {
			break
		}
		attrs = attrs[step:]
	}
}
