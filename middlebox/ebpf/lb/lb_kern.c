#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/libbpf_legacy.h>
#include "../headers/bpf_legacy.h"
#include <bpf/bpf_endian.h>
#include <linux/in.h>

#include "../common/parsing_helpers.h"

#define MAX_TARGET_COUNT 64 /* max number of target servers for LB */
#define QUIC_UDP_PORT 4433  /* test QUIC port; adjust as needed */
#define MAX_CID_LEN 16      /* we truncate DCID to this length */

struct __attribute__((packed)) eth_addr {
	unsigned char addr[ETH_ALEN];
};

/* IPv4 pseudo header, used for checksum adjustments */
struct __attribute__((packed)) ipv4_psd_header {
	__u32 src_addr; /* IP address of source host. */
	__u32 dst_addr; /* IP address of destination host. */
	__u8  zero;     /* zero. */
	__u8  proto;    /* L4 protocol type. */
	__u16 len;      /* L4 length. */
};

/* Key used for mapping QUIC Destination Connection IDs (DCID) to targets.
 * We approximate by using a fixed MAX_CID_LEN-byte prefix starting at the
 * DCID position in the QUIC long header.
 */
struct cid_key {
	__u8 cid[MAX_CID_LEN];
};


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

/* Map QUIC DCID (truncated) to target index in targets_map */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(struct cid_key));
	__uint(value_size, sizeof(__u32));
	__uint(max_entries, 4096);
} cid_map SEC(".maps");

/* Learn client MACs dynamically, keyed by client IPv4 address */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(struct eth_addr));
	__uint(max_entries, 65536);
} client_macs_map SEC(".maps");

/* Key/value used to remember original client IP for replies.
 * We key the flow by (backend_ip, client_udp_port).
 */
struct conn_key {
	__u32 backend_ip;
	__u16 client_port;
	__u16 pad;
};

struct conn_val {
	__u32 client_ip;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(struct conn_key));
	__uint(value_size, sizeof(struct conn_val));
	__uint(max_entries, 16384);
} conn_map SEC(".maps");

static __always_inline __u16 csum_reduce_helper(__u32 csum)
{
	csum = ((csum & 0xffff0000) >> 16) + (csum & 0xffff);
	csum = ((csum & 0xffff0000) >> 16) + (csum & 0xffff);

	return csum;
}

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

/* Select a backend for a given QUIC DCID, creating a mapping if needed */
static __always_inline int select_target_for_cid(struct cid_key *key, __u32 *out_idx)
{
	__u32 *existing;
	__u32 idx;

	existing = bpf_map_lookup_elem(&cid_map, key);
	if (existing) {
		*out_idx = *existing;
		return 0;
	}

	idx = get_target_idx_rr();
	(void)bpf_map_update_elem(&cid_map, key, &idx, BPF_ANY);
	*out_idx = idx;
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
SEC("xdp")
int  xdp_prog_simple(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct ethhdr *ethh;
	struct iphdr *iph;
	struct udphdr *udph;
	__u32 action = XDP_PASS; /* Default action */
	struct hdr_cursor nh;
	int nh_type;
	int l4_len;
	void *payload;
	__u8 *p;
	__u8 first_byte;
	__u8 dcid_len;
	struct cid_key key = {};
	__u32 target_idx;
	__u32 *dip;
	__u32 old_daddr;
	__u32 old_saddr;
	__u32 csum;
	struct conn_key ckey = {};
	struct conn_val cval = {};
	struct conn_val *cvalp;
	struct eth_addr *client_mac;
	struct eth_addr learned_mac;

	nh.pos = data;

	nh_type = parse_ethhdr(&nh, data_end, &ethh);
	if (nh_type != bpf_htons(ETH_P_IP))
		goto OUT;
	if (parse_iphdr(&nh, data_end, &iph) != IPPROTO_UDP)
		goto OUT;

	l4_len = parse_udphdr(&nh, data_end, &udph);
	if (l4_len < 0)
		goto OUT;

	/* Client -> VIP (initial QUIC packet): dest port is QUIC_UDP_PORT */
	if (udph->dest == bpf_htons(QUIC_UDP_PORT)) {
		payload = nh.pos;
		if (payload + 1 > data_end)
			goto OUT;
		p = payload;
		first_byte = *p;
		/* QUIC long header: first bit set */
		if (!(first_byte & 0x80))
			goto OUT;
		/* Need flags(1) + version(4) + dcid_len(1) */
		if (p + 6 > (__u8 *)data_end)
			goto OUT;
		dcid_len = *(p + 5);
		if (dcid_len == 0)
			goto OUT;
		/* Copy a fixed prefix starting at DCID; require enough bytes */
		if (p + 6 + MAX_CID_LEN > (__u8 *)data_end)
			goto OUT;
		__builtin_memcpy(key.cid, p + 6, MAX_CID_LEN);

		/* Decide backend based on DCID */
		if (select_target_for_cid(&key, &target_idx)) {
			action = XDP_ABORTED;
			goto OUT;
		}
		dip = bpf_map_lookup_elem(&targets_map, &target_idx);
		if (!dip) {
			action = XDP_ABORTED;
			goto OUT;
		}

		/* Remember original client IP for reply path */
		old_saddr = iph->saddr;
		ckey.backend_ip = *dip;
		ckey.client_port = udph->source;
		cval.client_ip = old_saddr;
		(void)bpf_map_update_elem(&conn_map, &ckey, &cval, BPF_ANY);

		/* Learn client MAC for reverse direction */
		__builtin_memcpy(learned_mac.addr, ethh->h_source, sizeof(learned_mac.addr));
		(void)bpf_map_update_elem(&client_macs_map, &old_saddr, &learned_mac, BPF_ANY);

		/* Rewrite source IP to VIP (old dst),
		 * and destination IP/MAC to chosen backend
		 */
		old_daddr = iph->daddr; /* VIP */
		iph->daddr = *dip;
		iph->saddr = old_daddr;
		if (update_macs(&iph->daddr, ethh)) {
			action = XDP_ABORTED;
			goto OUT;
		}

		/* Recalculate IPv4 header checksum */
		iph->check = 0;
		csum = bpf_csum_diff(0, 0, (__be32 *)iph, sizeof(struct iphdr), 0);
		iph->check = ~csum_reduce_helper(csum);

		/* Adjust UDP checksum for changed source/destination IPs (if non-zero) */
		if (udph->check) {
			csum = ~udph->check;
			csum = bpf_csum_diff((__be32 *)&old_saddr, sizeof(old_saddr),
					(__be32 *)&iph->saddr, sizeof(iph->saddr), csum);
			csum = bpf_csum_diff((__be32 *)&old_daddr, sizeof(old_daddr),
					(__be32 *)&iph->daddr, sizeof(iph->daddr), csum);
			udph->check = ~csum_reduce_helper(csum);
		}

		action = XDP_TX;
	} else if (udph->source == bpf_htons(QUIC_UDP_PORT)) {
		/* Server -> VIP reply packet: src port is QUIC_UDP_PORT */
		ckey.backend_ip = iph->saddr;
		ckey.client_port = udph->dest;
		cvalp = bpf_map_lookup_elem(&conn_map, &ckey);
		if (!cvalp)
			goto OUT;

		/* NAT back to client: src=VIP (old dst), dst=client_ip */
		old_saddr = iph->saddr; /* backend IP */
		old_daddr = iph->daddr; /* VIP */
		iph->saddr = old_daddr;          /* VIP */
		iph->daddr = cvalp->client_ip;   /* original client */

		/* Set MACs using learned client MAC instead of static backend map */
		client_mac = bpf_map_lookup_elem(&client_macs_map, &cvalp->client_ip);
		if (!client_mac)
			goto OUT;
		__builtin_memcpy(ethh->h_source, ethh->h_dest, sizeof(struct eth_addr));
		__builtin_memcpy(ethh->h_dest, client_mac, sizeof(struct eth_addr));

		/* Recalculate IPv4 header checksum */
		iph->check = 0;
		csum = bpf_csum_diff(0, 0, (__be32 *)iph, sizeof(struct iphdr), 0);
		iph->check = ~csum_reduce_helper(csum);

		/* Adjust UDP checksum for changed source/destination IPs (if non-zero) */
		if (udph->check) {
			csum = ~udph->check;
			csum = bpf_csum_diff((__be32 *)&old_saddr, sizeof(old_saddr),
					(__be32 *)&iph->saddr, sizeof(iph->saddr), csum);
			csum = bpf_csum_diff((__be32 *)&old_daddr, sizeof(old_daddr),
					(__be32 *)&iph->daddr, sizeof(iph->daddr), csum);
			udph->check = ~csum_reduce_helper(csum);
		}

		action = XDP_TX;
	}

OUT:
	return action;
}

char _license[] SEC("license") = "GPL";
