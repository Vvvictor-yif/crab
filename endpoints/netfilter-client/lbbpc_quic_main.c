/*
 * CRAB QUIC Load Balancer Bypass - Client-side Netfilter Module
 *
 * Adapts the CRAB client endpoint for QUIC traffic. In the TCP version, the
 * client netfilter module rewires the kernel TCP socket (daddr) so subsequent
 * packets bypass the LB. For QUIC (UDP), we implement per-flow NAT:
 *
 *   - Intercept incoming QUIC packets carrying the CRAB IP option
 *   - Extract the LB/VIP address from the option
 *   - Learn the mapping: server_real_ip <-> VIP for this flow
 *   - On incoming packets from server_real_ip: SNAT src to VIP
 *   - On outgoing packets to VIP for tracked flows: DNAT dst to server_real_ip
 *
 * This allows the QUIC connection (in userspace) to transparently communicate
 * with the backend server directly, bypassing the LB after the initial
 * handshake redirect.
 *
 * Flow redirect entries are stored in a hash table and expire after a
 * configurable timeout.
 */

#include <linux/init.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <net/ip.h>
#include <net/udp.h>
#include <net/checksum.h>
#include <linux/hashtable.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("CRAB QUIC");
MODULE_DESCRIPTION("Load Balancer ByPass Client for QUIC - Netfilter");
MODULE_VERSION("0.01");

/* Must match the server-side definition */
#define CRAB_IPOPT_TYPE   0x9A

/* QUIC header detection */
#define QUIC_LONG_HEADER_BIT  0x80
#define QUIC_FIXED_BIT        0x40

/* Flow entry timeout in seconds */
#define FLOW_TIMEOUT_SEC  300

/* Hash table for flow redirect entries (2^10 = 1024 buckets) */
#define FLOW_HASH_BITS 10
static DEFINE_HASHTABLE(flow_table, FLOW_HASH_BITS);
static DEFINE_SPINLOCK(flow_lock);

/*
 * Per-flow redirect entry.
 * Key: (local_port, remote_port, server_real_ip)
 * Value: vip (the original LB address to masquerade)
 */
struct flow_entry {
	__be32 server_real_ip;   /* Backend server's real IP */
	__be16 local_port;       /* Client's UDP port */
	__be16 remote_port;      /* Server's UDP port */
	__be32 vip;              /* Original VIP/LB address */
	unsigned long expires;   /* Jiffies when entry expires */
	struct hlist_node node;
};

static inline u32 flow_hash_key(__be32 server_ip, __be16 local_port,
				__be16 remote_port)
{
	return jhash_3words((__force u32)server_ip,
			    (__force u32)local_port,
			    (__force u32)remote_port, 0);
}

static struct flow_entry *flow_lookup(__be32 server_ip, __be16 local_port,
				      __be16 remote_port)
{
	struct flow_entry *entry;
	u32 key = flow_hash_key(server_ip, local_port, remote_port);

	hash_for_each_possible(flow_table, entry, node, key) {
		if (entry->server_real_ip == server_ip &&
		    entry->local_port == local_port &&
		    entry->remote_port == remote_port) {
			if (time_after(jiffies, entry->expires)) {
				/* Expired, remove it */
				hash_del(&entry->node);
				kfree(entry);
				return NULL;
			}
			return entry;
		}
	}
	return NULL;
}

static void flow_insert(__be32 server_ip, __be16 local_port,
			__be16 remote_port, __be32 vip)
{
	struct flow_entry *entry;
	u32 key = flow_hash_key(server_ip, local_port, remote_port);

	/* Check if already exists */
	entry = flow_lookup(server_ip, local_port, remote_port);
	if (entry) {
		entry->expires = jiffies + FLOW_TIMEOUT_SEC * HZ;
		return;
	}

	entry = kmalloc(sizeof(*entry), GFP_ATOMIC);
	if (!entry)
		return;

	entry->server_real_ip = server_ip;
	entry->local_port     = local_port;
	entry->remote_port    = remote_port;
	entry->vip            = vip;
	entry->expires        = jiffies + FLOW_TIMEOUT_SEC * HZ;

	hash_add(flow_table, &entry->node, key);
}

/*
 * Find the CRAB IP option in the IP header options.
 * Returns the VIP address (in network byte order) or 0 if not found.
 */
static __be32 find_crab_ip_option(struct iphdr *iph)
{
	unsigned char *opt;
	int opt_len;
	__be32 vip = 0;

	if (iph->ihl <= 5)
		return 0; /* No options */

	opt = (unsigned char *)(iph + 1);
	opt_len = (iph->ihl * 4) - sizeof(struct iphdr);

	while (opt_len > 0) {
		if (*opt == 0)       /* End of options */
			break;
		if (*opt == 1) {     /* NOP */
			opt++;
			opt_len--;
			continue;
		}
		if (*opt == CRAB_IPOPT_TYPE && opt_len >= 6) {
			/* Found our option: type(1) + len(1) + ip(4) */
			memcpy(&vip, opt + 2, 4);
			return vip;
		}
		/* Skip this option (type + length + data) */
		if (opt_len < 2 || *(opt + 1) < 2)
			break;
		opt_len -= *(opt + 1);
		opt += *(opt + 1);
	}
	return 0;
}

/*
 * Incrementally update checksum when a 4-byte field changes.
 */
static inline void csum_replace4(__sum16 *sum, __be32 from, __be32 to)
{
	__be32 diff[] = { ~from, to };

	*sum = csum_fold(csum_partial((char *)diff, sizeof(diff),
				      ~csum_unfold(*sum)));
}

/*
 * PRE_ROUTING hook: intercept incoming QUIC packets.
 *
 * 1. If packet carries the CRAB IP option: learn the flow mapping
 *    (server_real_ip -> VIP) and NAT the source IP to VIP.
 * 2. If packet matches a known flow entry: NAT source IP to VIP.
 */
static unsigned int lbbp_quic_in_hookfn(void *priv, struct sk_buff *skb,
					const struct nf_hook_state *state)
{
	struct iphdr *iph;
	struct udphdr *udph;
	__be32 vip;
	struct flow_entry *entry;

	if (!skb)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;

	if (skb_is_nonlinear(skb))
		skb_linearize(skb);

	iph = ip_hdr(skb);
	udph = (struct udphdr *)((unsigned char *)iph + iph->ihl * 4);

	/* Check for CRAB IP option first (handshake packets from server) */
	vip = find_crab_ip_option(iph);
	if (vip) {
		__be32 old_saddr = iph->saddr;

		/* Learn the flow: this server's real IP maps to VIP */
		spin_lock(&flow_lock);
		flow_insert(iph->saddr, udph->dest, udph->source, vip);
		spin_unlock(&flow_lock);

		/* NAT source IP: server_real_ip → VIP
		 * This makes the packet appear to come from the VIP,
		 * so the QUIC stack (connected to VIP) accepts it.
		 */
		iph->saddr = vip;

		/* Fix IP checksum */
		iph->check = 0;
		iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

		/* Fix UDP checksum */
		if (udph->check)
			csum_replace4(&udph->check, old_saddr, vip);

		return NF_ACCEPT;
	}

	/* Check if this packet belongs to a known redirected flow */
	spin_lock(&flow_lock);
	entry = flow_lookup(iph->saddr, udph->dest, udph->source);
	if (entry) {
		__be32 old_saddr = iph->saddr;

		vip = entry->vip;
		/* Refresh timeout */
		entry->expires = jiffies + FLOW_TIMEOUT_SEC * HZ;
		spin_unlock(&flow_lock);

		/* NAT source: server_real_ip → VIP */
		iph->saddr = vip;
		iph->check = 0;
		iph->check = ip_fast_csum((u8 *)iph, iph->ihl);
		if (udph->check)
			csum_replace4(&udph->check, old_saddr, vip);
	} else {
		spin_unlock(&flow_lock);
	}

	return NF_ACCEPT;
}

/*
 * LOCAL_OUT hook: intercept outgoing QUIC packets.
 *
 * For known redirected flows, DNAT destination VIP → server_real_ip,
 * so packets go directly to the backend, bypassing the LB.
 */
static unsigned int lbbp_quic_out_hookfn(void *priv, struct sk_buff *skb,
					 const struct nf_hook_state *state)
{
	struct iphdr *iph;
	struct udphdr *udph;
	struct flow_entry *entry;

	if (!skb)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;

	udph = (struct udphdr *)((unsigned char *)iph + iph->ihl * 4);

	/*
	 * Look up by VIP as dst: we need to find if this VIP should be
	 * redirected to a real server. We iterate over flow entries
	 * matching (local_port, remote_port), checking if VIP matches.
	 */
	{
		struct flow_entry *e;
		u32 bkt;

		spin_lock(&flow_lock);
		hash_for_each(flow_table, bkt, e, node) {
			if (e->vip == iph->daddr &&
			    e->local_port == udph->source &&
			    e->remote_port == udph->dest) {
				if (time_after(jiffies, e->expires)) {
					hash_del(&e->node);
					kfree(e);
					spin_unlock(&flow_lock);
					return NF_ACCEPT;
				}
				entry = e;
				entry->expires = jiffies + FLOW_TIMEOUT_SEC * HZ;
				goto found;
			}
		}
		spin_unlock(&flow_lock);
		return NF_ACCEPT;

found:
		{
			__be32 old_daddr = iph->daddr;
			__be32 real_ip = entry->server_real_ip;

			spin_unlock(&flow_lock);

			/* DNAT: VIP → server_real_ip */
			iph->daddr = real_ip;
			iph->check = 0;
			iph->check = ip_fast_csum((u8 *)iph, iph->ihl);
			if (udph->check)
				csum_replace4(&udph->check, old_daddr, real_ip);
		}
	}

	return NF_ACCEPT;
}

static struct nf_hook_ops lbbp_quic_hooks[] = {
	{
		.hook     = lbbp_quic_in_hookfn,
		.pf       = PF_INET,
		.hooknum  = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_FIRST,
	},
	{
		.hook     = lbbp_quic_out_hookfn,
		.pf       = PF_INET,
		.hooknum  = NF_INET_LOCAL_OUT,
		.priority = NF_IP_PRI_FIRST,
	},
};

static int __init lbbp_quic_client_init(void)
{
	int ret;

	printk(KERN_INFO "CRAB QUIC client module loaded\n");
	hash_init(flow_table);

	ret = nf_register_net_hooks(&init_net, lbbp_quic_hooks,
				    ARRAY_SIZE(lbbp_quic_hooks));
	if (ret)
		return ret;

	return 0;
}

static void __exit lbbp_quic_client_exit(void)
{
	struct flow_entry *entry;
	struct hlist_node *tmp;
	u32 bkt;

	printk(KERN_INFO "CRAB QUIC client module unloaded\n");
	nf_unregister_net_hooks(&init_net, lbbp_quic_hooks,
				ARRAY_SIZE(lbbp_quic_hooks));

	/* Clean up flow table */
	spin_lock(&flow_lock);
	hash_for_each_safe(flow_table, bkt, tmp, entry, node) {
		hash_del(&entry->node);
		kfree(entry);
	}
	spin_unlock(&flow_lock);
}

module_init(lbbp_quic_client_init);
module_exit(lbbp_quic_client_exit);
