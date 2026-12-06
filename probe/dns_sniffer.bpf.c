// SPDX-License-Identifier: GPL-2.0
// clang-format off
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
// clang-format on

#define DNS_PORT 53
#define MDNS_PORT 5353
#define MAX_VLAN_DEPTH 2
#define MAX_IPV6_EXT_HDRS 4

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

static __always_inline int skb_read_bytes(const struct __sk_buff* skb, int offset,
                                          void* dst, int len) {
    if (offset < 0 || len <= 0)
        return -1;

    __u32 skb_len = skb->len;
    if ((__u32)offset > skb_len || (__u32)len > skb_len - (__u32)offset)
        return -1;

    if (bpf_skb_load_bytes(skb, offset, dst, len) < 0)
        return -1;

    return 0;
}

static __always_inline int check_ipv4_dns(const struct __sk_buff* skb, int l3_offset) {
    struct iphdr ip = {};
    if (skb_read_bytes(skb, l3_offset, &ip, sizeof(ip)) < 0)
        return 0;

    if (ip.version != 4 || ip.ihl < 5)
        return 0;

    if (ip.protocol != IPPROTO_UDP)
        return 0;

    int udp_offset = l3_offset + (ip.ihl * 4);
    struct udphdr udp = {};
    if (skb_read_bytes(skb, udp_offset, &udp, sizeof(udp)) < 0)
        return 0;

    __u16 src_port = bpf_ntohs(udp.source);
    if (src_port != DNS_PORT && src_port != MDNS_PORT)
        return 0;

    return skb->len;
}

static __always_inline int resolve_ipv6_udp_offset(const struct __sk_buff* skb,
                                                   int l3_offset,
                                                   __u8 nexthdr,
                                                   int* out_offset) {
    __u8 cur = nexthdr;
    int offset = l3_offset + (int)sizeof(struct ipv6hdr);

#pragma unroll
    for (int i = 0; i < MAX_IPV6_EXT_HDRS; i++) {
        if (cur == IPPROTO_UDP) {
            *out_offset = offset;
            return 0;
        }
        if (cur == IPPROTO_HOPOPTS || cur == IPPROTO_ROUTING || cur == IPPROTO_DSTOPTS) {
            struct ipv6_opt_hdr opt = {};
            if (skb_read_bytes(skb, offset, &opt, sizeof(opt)) < 0)
                return -1;
            cur = opt.nexthdr;
            offset += ((int)opt.hdrlen + 1) * 8;
        } else if (cur == IPPROTO_FRAGMENT) {
            __u8 frag_next = 0;
            if (skb_read_bytes(skb, offset, &frag_next, sizeof(frag_next)) < 0)
                return -1;
            cur = frag_next;
            offset += 8;
        } else {
            return -1;
        }
    }

    if (cur == IPPROTO_UDP) {
        *out_offset = offset;
        return 0;
    }
    return -1;
}

static __always_inline int check_ipv6_dns(const struct __sk_buff* skb, int l3_offset) {
    struct ipv6hdr ip6 = {};
    if (skb_read_bytes(skb, l3_offset, &ip6, sizeof(ip6)) < 0)
        return 0;

    if (ip6.version != 6)
        return 0;

    int udp_offset = 0;
    if (resolve_ipv6_udp_offset(skb, l3_offset, ip6.nexthdr, &udp_offset) < 0)
        return 0;

    struct udphdr udp = {};
    if (skb_read_bytes(skb, udp_offset, &udp, sizeof(udp)) < 0)
        return 0;

    __u16 src_port = bpf_ntohs(udp.source);
    if (src_port != DNS_PORT && src_port != MDNS_PORT)
        return 0;

    return skb->len;
}

SEC("socket")
int dns_filter(struct __sk_buff* skb) {
    // First attempt Ethernet (+ optional 802.1Q / 802.1AD VLAN tags).
    struct ethhdr eth = {};
    if (skb_read_bytes(skb, 0, &eth, sizeof(eth)) == 0) {
        int offset = sizeof(eth);
        __u16 eth_proto = bpf_ntohs(eth.h_proto);

#pragma unroll
        for (int i = 0; i < MAX_VLAN_DEPTH; i++) {
            if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
                struct vlan_hdr vhdr = {};
                if (skb_read_bytes(skb, offset, &vhdr, sizeof(vhdr)) < 0)
                    return 0;
                eth_proto = bpf_ntohs(vhdr.h_vlan_encapsulated_proto);
                offset += sizeof(vhdr);
            }
        }

        if (eth_proto == ETH_P_IP) {
            int matched = check_ipv4_dns(skb, offset);
            if (matched > 0)
                return matched;
        } else if (eth_proto == ETH_P_IPV6) {
            int matched = check_ipv6_dns(skb, offset);
            if (matched > 0)
                return matched;
        }
    }

    // Fallback for L3-only interfaces (e.g. WireGuard/TUN with no Ethernet header).
    __u16 skb_proto = bpf_ntohs(skb->protocol);
    if (skb_proto == ETH_P_IP) {
        return check_ipv4_dns(skb, 0);
    }
    if (skb_proto == ETH_P_IPV6) {
        return check_ipv6_dns(skb, 0);
    }

    return 0;
}

char _license[] SEC("license") = "GPL";
