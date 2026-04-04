/*
 * CRAB QUIC Load Balancer - XDP eBPF program
 *
 * Adapts the CRAB (Connection Redirect Load Balancer) mechanism for QUIC.
 * QUIC runs over UDP and uses Connection IDs for connection tracking.
 *
 * Approach:
 *   1. Intercept QUIC Initial packets (first long-header packet of a connection)
 *   2. Select a backend server (round-robin or random)
 *   3. Create a connection tracking entry keyed by (src_ip, src_port, dst_port)
 *   4. Rewrite destination IP/MAC to the selected backend, forward via XDP_TX
 *   5. Subsequent handshake packets (Handshake, 0-RTT) use the conn tracking entry
 *   6. Short-header (post-handshake) packets also use conn tracking until client
 *      migrates via QUIC preferred_address, after which LRU eviction cleans up
 *
 * The server should advertise its real IP via QUIC preferred_address transport
 * parameter so the client can migrate and bypass the LB after the handshake.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/libbpf_legacy.h>
#include "../headers/bpf_legacy.h"
#include <bpf/bpf_endian.h>
#include <linux/in.h>

#include "../common/parsing_helpers.h"

#define MAX_TARGET_COUNT 64
#define MAX_CONN_ENTRIES 65536

/* QUIC header constants */
#define QUIC_LONG_HEADER_BIT  0x80  /* Bit 7: Header Form (1=Long) */
#define QUIC_FIXED_BIT        0x40  /* Bit 6: Fixed Bit (must be 1) */
#define QUIC_LONG_TYPE_MASK   0x30  /* Bits 5-4: Long Packet Type */
#define QUIC_LONG_TYPE_SHIFT  4

/* QUIC long header packet types */
#define QUIC_PKT_INITIAL    0x00
#define QUIC_PKT_0RTT       0x01
#define QUIC_PKT_HANDSHAKE  0x02
#define QUIC_PKT_RETRY      0x03

/* Max Connection ID length we handle */
#define MAX_CID_LEN 20

/* ---- Data structures ---- */

struct __attribute__((packed)) eth_addr {
	unsigned char addr[ETH_ALEN];
};

struct ipv4_psd_header {
	__u32 src_addr;
	__u32 dst_addr;
	__u8  zero;
	__u8  proto;
	__u16 len;
};

/* Connection tracking key: identifies a QUIC flow */
struct conn_key {
	__u32 src_ip;
	__u16 src_port;
	__u16 dst_port;
};

/* Connection tracking value */
struct conn_val {
	__u32 backend_ip;
};

/* ---- BPF Maps ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
	__uint(max_entries, MAX_TARGET_COUNT);
} targets_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct eth_addr));
	__uint(max_entries, MAX_TARGET_COUNT);
} macs_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
	__uint(max_entries, 1);
} targets_count SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
	__uint(max_entries, 1);
} cpu_rr_idx SEC(".maps");

/* QUIC connection tracking map (LRU automatically evicts stale entries) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(key_size, sizeof(struct conn_key));
	__uint(value_size, sizeof(struct conn_val));
	__uint(max_entries, MAX_CONN_ENTRIES);
} quic_conn_map SEC(".maps");

/* ---- Helper functions ---- */

#ifdef RAND
static __always_inline int get_target_idx_rand(void)
{
	void *count;
	int key = 0;
	__u32 idx = bpf_get_prandom_u32();

	count = bpf_map_lookup_elem(&targets_count, &key);
	if (!count)
		return idx;
	return idx % *((__u32 *)count);
}
#else
static __always_inline int get_target_idx_rr(void)
{
	void *count, *rr_idx;
	int key = 0, idx = 0;

	count = bpf_map_lookup_elem(&targets_count, &key);
	if (!count)
		return idx;
	rr_idx = bpf_map_lookup_elem(&cpu_rr_idx, &key);
	if (!rr_idx)
		return idx;
	return (*((__u32 *)rr_idx))++ % *((__u32 *)count);
}
#endif

static __always_inline int get_target(__u32 *daddr)
{
	void *target;
#ifdef RAND
	int key = get_target_idx_rand();
#else
	int key = get_target_idx_rr();
#endif

	target = bpf_map_lookup_elem(&targets_map, &key);
	if (!target)
		return -1;
	__builtin_memcpy(daddr, target, sizeof(__u32));
	return 0;
}

static __always_inline int update_macs(__u32 *dst_ip, struct ethhdr *ethh)
{
	void *target;

	__builtin_memcpy(ethh->h_source, ethh->h_dest, sizeof(struct eth_addr));
	target = bpf_map_lookup_elem(&macs_map, dst_ip);
	if (!target)
		return -1;
	__builtin_memcpy(ethh->h_dest, target, sizeof(struct eth_addr));
	return 0;
}

/*
 * Incrementally update a checksum when a 4-byte field changes.
 * ~HC' = ~HC + ~m + m'  (RFC 1624)
 */
static __always_inline __u16 csum_update_u32(__u16 old_csum, __u32 old_val,
					     __u32 new_val)
{
	__u32 csum = (~old_csum & 0xffff);
	csum += (~old_val >> 16) + (~old_val & 0xffff);
	csum += (new_val >> 16) + (new_val & 0xffff);
	csum = (csum >> 16) + (csum & 0xffff);
	csum += (csum >> 16);
	return ~csum & 0xffff;
}

/*
 * Check if the first byte of the UDP payload indicates a QUIC long header.
 * Long header: bit 7 = 1, bit 6 = 1
 * Returns the packet type (0-3) or -1 if not a long header.
 */
static __always_inline int quic_get_long_pkt_type(__u8 first_byte)
{
	if ((first_byte & QUIC_LONG_HEADER_BIT) == 0)
		return -1; /* Short header */
	if ((first_byte & QUIC_FIXED_BIT) == 0)
		return -1; /* Invalid: fixed bit must be 1 */
	return (first_byte & QUIC_LONG_TYPE_MASK) >> QUIC_LONG_TYPE_SHIFT;
}

/*
 * Forward a QUIC packet to the given backend, rewriting IP dst + Ethernet.
 * Performs incremental checksum updates on IP and UDP headers.
 */
static __always_inline int forward_to_backend(struct ethhdr *ethh,
					      struct iphdr *iph,
					      struct udphdr *udph,
					      __u32 new_daddr)
{
	__u32 old_daddr = iph->daddr;

	/* Update MAC addresses */
	if (update_macs(&new_daddr, ethh))
		return XDP_ABORTED;

	/* Update IP destination */
	iph->daddr = new_daddr;

	/* Incremental IP header checksum update */
	iph->check = csum_update_u32(iph->check, old_daddr, new_daddr);

	/* Incremental UDP checksum update (if checksum is nonzero) */
	if (udph->check)
		udph->check = csum_update_u32(udph->check, old_daddr, new_daddr);

	return XDP_TX;
}

/*
 * Handle a QUIC Initial packet: select a backend, create a connection
 * tracking entry, and forward the packet.
 */
static __always_inline int handle_quic_initial(struct ethhdr *ethh,
					       struct iphdr *iph,
					       struct udphdr *udph)
{
	struct conn_key key = {};
	struct conn_val val = {};
	__u32 backend_ip;

	/* Select a backend server */
	if (get_target(&backend_ip))
		return XDP_ABORTED;

	/* Create connection tracking entry */
	key.src_ip   = iph->saddr;
	key.src_port = udph->source;
	key.dst_port = udph->dest;
	val.backend_ip = backend_ip;
	bpf_map_update_elem(&quic_conn_map, &key, &val, BPF_ANY);

	/* Forward to backend */
	return forward_to_backend(ethh, iph, udph, backend_ip);
}

/*
 * Handle subsequent QUIC handshake packets (Handshake, 0-RTT) or short-header
 * packets that still arrive at the VIP: look up the connection tracking entry
 * and forward to the same backend.
 */
static __always_inline int handle_quic_tracked(struct ethhdr *ethh,
					       struct iphdr *iph,
					       struct udphdr *udph)
{
	struct conn_key key = {};
	struct conn_val *val;

	key.src_ip   = iph->saddr;
	key.src_port = udph->source;
	key.dst_port = udph->dest;

	val = bpf_map_lookup_elem(&quic_conn_map, &key);
	if (!val)
		return XDP_PASS; /* Unknown connection, let kernel handle */

	return forward_to_backend(ethh, iph, udph, val->backend_ip);
}

/* ---- Main XDP program ---- */

SEC("xdp")
int xdp_quic_lb(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct ethhdr *ethh;
	struct iphdr *iph;
	struct udphdr *udph;
	struct hdr_cursor nh;
	int nh_type, ip_type;
	__u8 *quic_first_byte;
	int pkt_type;

	/* Suppress unused-function warnings from parsing_helpers.h */
	(void)parse_ip6hdr;
	(void)parse_icmp6hdr;
	(void)parse_icmphdr;
	(void)parse_icmphdr_common;
	(void)parse_tcphdr;

	nh.pos = data;

	/* Parse Ethernet header */
	nh_type = parse_ethhdr(&nh, data_end, &ethh);
	if (nh_type != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	/* Parse IP header */
	ip_type = parse_iphdr(&nh, data_end, &iph);
	if (ip_type != IPPROTO_UDP)
		return XDP_PASS;

	/* Parse UDP header */
	if (parse_udphdr(&nh, data_end, &udph) < 0)
		return XDP_ABORTED;

	/* Read the first byte of the QUIC payload */
	quic_first_byte = nh.pos;
	if ((void *)(quic_first_byte + 1) > data_end)
		return XDP_PASS;

	/* Check if this is a QUIC long-header packet */
	pkt_type = quic_get_long_pkt_type(*quic_first_byte);

	if (pkt_type == QUIC_PKT_INITIAL) {
		/* QUIC Initial: new connection, select backend */
		return handle_quic_initial(ethh, iph, udph);
	}

	if (pkt_type == QUIC_PKT_HANDSHAKE || pkt_type == QUIC_PKT_0RTT) {
		/* Handshake/0-RTT: lookup existing connection */
		return handle_quic_tracked(ethh, iph, udph);
	}

	if (pkt_type < 0) {
		/* Short header (1-RTT data): lookup connection tracking.
		 * These packets still arrive at VIP if client hasn't migrated yet.
		 * After migration via preferred_address, these stop arriving.
		 */
		return handle_quic_tracked(ethh, iph, udph);
	}

	/* QUIC Retry or unknown: pass to kernel */
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
