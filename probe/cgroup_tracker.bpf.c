// SPDX-License-Identifier: GPL-2.0
// clang-format off
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
// clang-format on

#define MAX_IPV6_EXT_HDRS 4
#define MAX_TRACKED_FLOWS 16384
#define DNS_PORT 53
#define MDNS_PORT 5353
#define MAX_DNS_PAYLOAD 1504
#define DNS_EVENT_HDR_SIZE 16
#define DNS_EVENT_FLAG_TCP 1
#define DNS_EVENT_FLAG_MDNS 2
#define DNS_RINGBUF_SIZE (256 * 1024)

struct connection_stats {
    __u64 packets;
    __u64 bytes;
};

struct dns_event {
    __u64 cgroup_id;
    __u32 payload_len;
    __u16 src_port;
    __u16 flags;
    __u8 payload[MAX_DNS_PAYLOAD];
};

_Static_assert(sizeof(struct dns_event) == DNS_EVENT_HDR_SIZE + MAX_DNS_PAYLOAD,
               "dns_event must have zero implicit padding holes");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, DNS_RINGBUF_SIZE);
} dns_events SEC(".maps");

enum direction_type {
    DIR_UNKNOWN = 0,
    DIR_INGRESS = 1,
    DIR_EGRESS = 2,
};

// Ordered largest-alignment-first with explicit padding so there are zero
// compiler-inserted padding holes (exact size: 24 bytes).
struct ipv4_key {
    __u64 cgroup_id;
    __be32 saddr;
    __be32 daddr;
    __u32 ifindex;
    __u8 proto;
    __u8 direction;
    __u8 pad[2];
};

_Static_assert(sizeof(struct ipv4_key) == 24, "ipv4_key must be 24 bytes without holes");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, MAX_TRACKED_FLOWS);
    __type(key, struct ipv4_key);
    __type(value, struct connection_stats);
} ipv4_connection_tracker SEC(".maps");

// Ordered largest-alignment-first with explicit padding so there are zero
// compiler-inserted padding holes (exact size: 48 bytes).
struct ipv6_key {
    __u64 cgroup_id;
    struct in6_addr saddr;
    struct in6_addr daddr;
    __u32 ifindex;
    __u8 proto;
    __u8 direction;
    __u8 pad[2];
};

_Static_assert(sizeof(struct ipv6_key) == 48, "ipv6_key must be 48 bytes without holes");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, MAX_TRACKED_FLOWS);
    __type(key, struct ipv6_key);
    __type(value, struct connection_stats);
} ipv6_connection_tracker SEC(".maps");

static __always_inline int is_ipv6_loopback(const struct in6_addr* addr) {
    const __u8* b = addr->s6_addr;

    // Check ::1
    if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
        b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 &&
        b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1) {
        return 1;
    }

    // Check IPv4-mapped loopback ::ffff:127.0.0.0/104
    if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
        b[8] == 0 && b[9] == 0 && b[10] == 0xff && b[11] == 0xff &&
        b[12] == 127) {
        return 1;
    }

    return 0;
}

static __always_inline int resolve_ipv6_l4_proto(const struct __sk_buff* skb,
                                                 __u8 nexthdr,
                                                 __u8* out_proto,
                                                 __u32* out_offset) {
    __u32 offset = sizeof(struct ipv6hdr);
    __u8 cur = nexthdr;

#pragma unroll
    for (int i = 0; i < MAX_IPV6_EXT_HDRS; i++) {
        if (cur == IPPROTO_TCP || cur == IPPROTO_UDP) {
            *out_proto = cur;
            *out_offset = offset;
            return 0;
        }

        if (cur == IPPROTO_HOPOPTS || cur == IPPROTO_ROUTING || cur == IPPROTO_DSTOPTS) {
            struct ipv6_opt_hdr opt;
            if (bpf_skb_load_bytes(skb, offset, &opt, sizeof(opt)) < 0) {
                return -1;
            }
            cur = opt.nexthdr;
            offset += ((__u32)opt.hdrlen + 1) * 8;
        } else if (cur == IPPROTO_FRAGMENT) {
            __u8 frag_next = 0;
            if (bpf_skb_load_bytes(skb, offset, &frag_next, sizeof(frag_next)) < 0) {
                return -1;
            }
            cur = frag_next;
            offset += 8;
        } else {
            return -1;
        }
    }

    if (cur == IPPROTO_TCP || cur == IPPROTO_UDP) {
        *out_proto = cur;
        *out_offset = offset;
        return 0;
    }
    return -1;
}

static __always_inline void submit_dns_payload(const struct __sk_buff* skb,
                                               __u64 cgroup_id,
                                               __u32 payload_off,
                                               __u16 src_port,
                                               __u16 flags) {
    __u32 skb_len = skb->len;
    if (payload_off >= skb_len) {
        return;
    }

    __u32 copy_len = skb_len - payload_off;
    __u32 min_len = (flags & DNS_EVENT_FLAG_TCP) ? 14 : 12;
    if (copy_len < min_len) {
        return;
    }
    if (copy_len > MAX_DNS_PAYLOAD) {
        copy_len = MAX_DNS_PAYLOAD;
    }

    struct dns_event* evt = bpf_ringbuf_reserve(&dns_events, sizeof(*evt), 0);
    if (!evt) {
        return;
    }

    evt->cgroup_id = cgroup_id;
    evt->payload_len = copy_len;
    evt->src_port = src_port;
    evt->flags = flags;

    // Force clang to emit explicit bounds checks on the exact register passed to
    // bpf_skb_load_bytes so the verifier proves load_len is in [12, MAX_DNS_PAYLOAD].
    __u32 load_len = copy_len;
    asm volatile("" : "+r"(load_len));
    load_len &= 0x7ff;
    if (load_len < 12 || load_len > MAX_DNS_PAYLOAD) {
        bpf_ringbuf_discard(evt, 0);
        return;
    }
    if (bpf_skb_load_bytes(skb, payload_off, evt->payload, load_len) < 0) {
        bpf_ringbuf_discard(evt, 0);
        return;
    }

    bpf_ringbuf_submit(evt, 0);
}

static __always_inline void maybe_capture_udp_dns(const struct __sk_buff* skb,
                                                  __u64 cgroup_id,
                                                  __u32 l4_offset) {
    struct udphdr udp;
    if (bpf_skb_load_bytes(skb, l4_offset, &udp, sizeof(udp)) < 0) {
        return;
    }
    __u16 src_port = bpf_ntohs(udp.source);
    if (src_port != DNS_PORT && src_port != MDNS_PORT) {
        return;
    }
    __u16 flags = (src_port == MDNS_PORT) ? DNS_EVENT_FLAG_MDNS : 0;
    submit_dns_payload(skb, cgroup_id, l4_offset + (__u32)sizeof(struct udphdr), src_port, flags);
}

static __always_inline void maybe_capture_tcp_dns(const struct __sk_buff* skb,
                                                  __u64 cgroup_id,
                                                  __u32 l4_offset) {
    struct tcphdr tcp;
    if (bpf_skb_load_bytes(skb, l4_offset, &tcp, sizeof(tcp)) < 0) {
        return;
    }
    __u16 src_port = bpf_ntohs(tcp.source);
    if (src_port != DNS_PORT) {
        return;
    }
    if (tcp.doff < 5) {
        return;
    }
    __u32 payload_off = l4_offset + ((__u32)tcp.doff * 4);
    submit_dns_payload(skb, cgroup_id, payload_off, src_port, DNS_EVENT_FLAG_TCP);
}

static __always_inline void update_percpu_stats(void* map, const void* key, __u64 pkt_len) {
    struct connection_stats* stats = bpf_map_lookup_elem(map, key);
    if (stats != NULL) {
        stats->packets += 1;
        stats->bytes += pkt_len;
        return;
    }

    struct connection_stats init_stats = {
        .packets = 1,
        .bytes = pkt_len,
    };

    // If another CPU inserted concurrently, retry lookup and accumulate into our per-CPU slot.
    if (bpf_map_update_elem(map, key, &init_stats, BPF_NOEXIST) < 0) {
        stats = bpf_map_lookup_elem(map, key);
        if (stats != NULL) {
            stats->packets += 1;
            stats->bytes += pkt_len;
            return;
        }
        // If userspace deleted the key between -EEXIST and our retry lookup, re-insert once.
        if (bpf_map_update_elem(map, key, &init_stats, BPF_NOEXIST) < 0) {
            stats = bpf_map_lookup_elem(map, key);
            if (stats != NULL) {
                stats->packets += 1;
                stats->bytes += pkt_len;
            }
        }
    }
}

static __always_inline int count_cgroup_packet(struct __sk_buff* skb, __u8 direction) {
    __u16 proto = bpf_ntohs(skb->protocol);
    __u64 pkt_len = (__u64)skb->len;
    if (pkt_len == 0) {
        return 1;
    }

    // Use the owning socket's cgroup ID (valid in softirq/ingress and async egress),
    // NOT bpf_get_current_cgroup_id() which returns whichever task was interrupted.
    __u64 cgroup_id = bpf_skb_cgroup_id(skb);

    if (proto == ETH_P_IP) {
        struct iphdr iph;
        if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0) {
            return 1;
        }

        if (iph.ihl < 5) {
            return 1;
        }

        __u8 l4_proto = iph.protocol;
        // Capture ingress DNS/mDNS responses across all network namespaces (including
        // 127.0.0.53 systemd-resolved, 127.0.0.11 Docker DNS, and container WireGuard tunnels)
        // BEFORE skipping loopback traffic from connection accounting.
        if (direction == DIR_INGRESS) {
            __u32 l4_offset = (__u32)iph.ihl * 4;
            if (l4_proto == IPPROTO_UDP) {
                maybe_capture_udp_dns(skb, cgroup_id, l4_offset);
            } else if (l4_proto == IPPROTO_TCP) {
                maybe_capture_tcp_dns(skb, cgroup_id, l4_offset);
            }
        }

        __u32 saddr = bpf_ntohl(iph.saddr);
        __u32 daddr = bpf_ntohl(iph.daddr);
        if ((saddr & 0xff000000) == 0x7f000000 || (daddr & 0xff000000) == 0x7f000000) {
            return 1;
        }

        if (l4_proto != IPPROTO_TCP && l4_proto != IPPROTO_UDP) {
            return 1;
        }

        struct ipv4_key key;
        __builtin_memset(&key, 0, sizeof(key));
        key.cgroup_id = cgroup_id;
        key.saddr = iph.saddr;
        key.daddr = iph.daddr;
        key.ifindex = skb->ifindex;
        key.proto = l4_proto;
        key.direction = direction;

        update_percpu_stats(&ipv4_connection_tracker, &key, pkt_len);
    } else if (proto == ETH_P_IPV6) {
        struct ipv6hdr ip6h;
        if (bpf_skb_load_bytes(skb, 0, &ip6h, sizeof(ip6h)) < 0) {
            return 1;
        }

        __u8 l4_proto = 0;
        __u32 l4_offset = 0;
        if (resolve_ipv6_l4_proto(skb, ip6h.nexthdr, &l4_proto, &l4_offset) < 0) {
            return 1;
        }

        if (direction == DIR_INGRESS) {
            if (l4_proto == IPPROTO_UDP) {
                maybe_capture_udp_dns(skb, cgroup_id, l4_offset);
            } else if (l4_proto == IPPROTO_TCP) {
                maybe_capture_tcp_dns(skb, cgroup_id, l4_offset);
            }
        }

        if (is_ipv6_loopback(&ip6h.saddr) || is_ipv6_loopback(&ip6h.daddr)) {
            return 1;
        }

        struct ipv6_key key;
        __builtin_memset(&key, 0, sizeof(key));
        key.cgroup_id = cgroup_id;
        key.saddr = ip6h.saddr;
        key.daddr = ip6h.daddr;
        key.ifindex = skb->ifindex;
        key.proto = l4_proto;
        key.direction = direction;

        update_percpu_stats(&ipv6_connection_tracker, &key, pkt_len);
    }

    return 1;
}

SEC("cgroup_skb/ingress")
int cgroup_count_ingress(struct __sk_buff* skb) {
    return count_cgroup_packet(skb, DIR_INGRESS);
}

SEC("cgroup_skb/egress")
int cgroup_count_egress(struct __sk_buff* skb) {
    return count_cgroup_packet(skb, DIR_EGRESS);
}

char _license[] SEC("license") = "GPL";
