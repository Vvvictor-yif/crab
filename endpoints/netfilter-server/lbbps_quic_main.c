/*
 * CRAB QUIC Load Balancer Bypass - Server-side Netfilter Module
 *
 * Adapts the CRAB server endpoint for QUIC traffic. Since QUIC runs over UDP
 * and payloads are encrypted, we cannot inject TCP-style options. Instead, this
 * module uses IP options (IPOPT_RA-style custom option) to carry the VIP/LB
 * address in outgoing QUIC handshake packets.
 *
 * The client-side module reads this IP option to learn the VIP address, then
 * sets up per-flow NAT entries so subsequent packets bypass the LB.
 *
 * Operation:
 *   - Hooks NF_INET_LOCAL_OUT (outgoing packets)
 *   - Intercepts UDP packets matching the configured subnet and port
 *   - Identifies QUIC long-header packets (Initial, Handshake responses)
 *   - Expands the IP header to add a custom option carrying the LB/VIP address
 *   - Recalculates IP and UDP checksums
 *
 * Configuration via ioctl on /dev/lbbp_quic:
 *   cfg_lbbps_quic <vip> <port> <mask>
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <net/ip.h>
#include <net/udp.h>
#include <net/checksum.h>
#include <linux/skbuff.h>

#include "lbbp_quic.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("CRAB QUIC");
MODULE_DESCRIPTION("Load Balancer ByPass Server for QUIC - Netfilter");
MODULE_VERSION("0.01");

/*
 * Custom IP option type for CRAB redirect.
 * Type byte: copy=1, class=0 (control), number=0x1A (26)
 * This gives 0x9A. We use a "copied" option so it survives fragmentation.
 */
#define CRAB_IPOPT_TYPE   0x9A
#define CRAB_IPOPT_LEN    8  /* 1(type) + 1(len) + 4(ip) + 2(padding) */

/* QUIC header detection */
#define QUIC_LONG_HEADER_BIT  0x80
#define QUIC_FIXED_BIT        0x40
#define QUIC_LONG_TYPE_MASK   0x30
#define QUIC_LONG_TYPE_SHIFT  4
#define QUIC_PKT_INITIAL      0x00
#define QUIC_PKT_HANDSHAKE    0x02

static uint32_t net_address = 0x0a5a2c00;
static uint32_t lb_address  = 0x0a5a2cd9;
static uint16_t quic_port   = 443;
static uint32_t mask        = 0xFFFFFFF0;

static inline int is_quic_long_header(unsigned char first_byte)
{
	return (first_byte & QUIC_LONG_HEADER_BIT) &&
	       (first_byte & QUIC_FIXED_BIT);
}

static inline int get_quic_pkt_type(unsigned char first_byte)
{
	return (first_byte & QUIC_LONG_TYPE_MASK) >> QUIC_LONG_TYPE_SHIFT;
}

/*
 * Add custom IP option carrying the LB/VIP address to the IP header.
 * We expand the IP header by CRAB_IPOPT_LEN bytes.
 */
static int add_crab_ip_option(struct sk_buff *skb, struct iphdr *iph)
{
	unsigned char opt_buf[CRAB_IPOPT_LEN];
	int old_ihl, new_ihl;
	__be32 lb_ip_be;

	old_ihl = iph->ihl * 4;
	new_ihl = old_ihl + CRAB_IPOPT_LEN;

	/* IP header cannot exceed 60 bytes */
	if (new_ihl > 60)
		return -1;

	/* Build the option */
	lb_ip_be = htonl(lb_address);
	opt_buf[0] = CRAB_IPOPT_TYPE;
	opt_buf[1] = 6; /* length: type(1) + len(1) + ip(4) */
	memcpy(&opt_buf[2], &lb_ip_be, 4);
	opt_buf[6] = 0x01; /* NOP padding */
	opt_buf[7] = 0x01; /* NOP padding */

	/* Make room in the IP header for the option */
	if (skb_cow(skb, CRAB_IPOPT_LEN + skb_headroom(skb)))
		return -1;

	/* Expand headroom and shift the existing headers */
	if (pskb_expand_head(skb, CRAB_IPOPT_LEN, 0, GFP_ATOMIC))
		return -1;

	/* Shift the Ethernet + IP header data to make room after IP header */
	iph = ip_hdr(skb);

	/* We need to insert the option at the end of the current IP header.
	 * Move the UDP payload + everything after IP header by CRAB_IPOPT_LEN bytes.
	 */
	{
		unsigned char *ip_end = (unsigned char *)iph + old_ihl;
		int payload_len = ntohs(iph->tot_len) - old_ihl;

		memmove(ip_end + CRAB_IPOPT_LEN, ip_end, payload_len);
		memcpy(ip_end, opt_buf, CRAB_IPOPT_LEN);
	}

	/* Update IP header fields */
	iph->ihl = new_ihl / 4;
	iph->tot_len = htons(ntohs(iph->tot_len) + CRAB_IPOPT_LEN);

	/* Update skb length */
	skb->len += CRAB_IPOPT_LEN;

	/* Recalculate IP checksum */
	skb->ip_summed = CHECKSUM_NONE;
	skb->csum_valid = 0;
	iph->check = 0;
	iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

	/* Recalculate UDP checksum */
	{
		struct udphdr *udph;
		int udplen;

		udph = (struct udphdr *)((unsigned char *)iph + new_ihl);
		udplen = ntohs(udph->len);
		udph->check = 0;
		udph->check = csum_tcpudp_magic(iph->saddr, iph->daddr,
						 udplen, IPPROTO_UDP,
						 csum_partial((char *)udph,
							      udplen, 0));
		if (!udph->check)
			udph->check = CSUM_MANGLED_0;
	}

	return 0;
}

static unsigned int lbbp_quic_out_hookfn(void *priv, struct sk_buff *skb,
					 const struct nf_hook_state *state)
{
	struct iphdr *iph;
	struct udphdr *udph;
	unsigned char *quic_payload;
	int pkt_type;

	if (!skb)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;

	/* Filter: only match traffic to the configured subnet and port */
	if ((ntohl(iph->daddr) & mask) != net_address)
		return NF_ACCEPT;

	udph = (struct udphdr *)((unsigned char *)iph + iph->ihl * 4);
	if (ntohs(udph->source) != quic_port)
		return NF_ACCEPT;

	/* Check if this is a QUIC long-header packet (Initial or Handshake) */
	quic_payload = (unsigned char *)udph + sizeof(struct udphdr);

	/* Bounds check */
	if (skb->len < (unsigned int)((unsigned char *)quic_payload -
				      (unsigned char *)iph + 1))
		return NF_ACCEPT;

	if (skb_is_nonlinear(skb))
		skb_linearize(skb);

	/* Re-fetch pointers after linearize */
	iph = ip_hdr(skb);
	udph = (struct udphdr *)((unsigned char *)iph + iph->ihl * 4);
	quic_payload = (unsigned char *)udph + sizeof(struct udphdr);

	if (!is_quic_long_header(*quic_payload))
		return NF_ACCEPT;

	pkt_type = get_quic_pkt_type(*quic_payload);

	/* Only add option to Initial and Handshake responses */
	if (pkt_type != QUIC_PKT_INITIAL && pkt_type != QUIC_PKT_HANDSHAKE)
		return NF_ACCEPT;

	/* Add the CRAB IP option with the LB/VIP address */
	add_crab_ip_option(skb, iph);

	return NF_ACCEPT;
}

static long lbbp_quic_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	struct lbbp_quic_cfg_params params;
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case LBBP_QUIC_CFG:
		if (copy_from_user(&params, argp,
				   sizeof(struct lbbp_quic_cfg_params)))
			return -EFAULT;
		printk(KERN_INFO "CRAB QUIC server: lb_ip=%x mask=%x port=%u\n",
		       params.lb_ip, params.mask, params.port);
		mask = params.mask;
		lb_address = params.lb_ip;
		quic_port = params.port;
		net_address = lb_address & mask;
		return 0;
	default:
		return -ENOTTY;
	}
}

static struct nf_hook_ops lbbp_quic_hook_ops = {
	.hook     = lbbp_quic_out_hookfn,
	.pf       = PF_INET,
	.hooknum  = NF_INET_LOCAL_OUT,
	.priority = NF_IP_PRI_FIRST,
};

static const struct file_operations lbbp_quic_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = lbbp_quic_ioctl,
};

static struct miscdevice lbbp_quic_dev = {
	MISC_DYNAMIC_MINOR,
	"lbbp_quic",
	&lbbp_quic_fops,
};

static int __init lbbp_quic_init(void)
{
	int ret;

	printk(KERN_INFO "CRAB QUIC server module loaded\n");
	ret = nf_register_net_hook(&init_net, &lbbp_quic_hook_ops);
	if (ret)
		return ret;

	ret = misc_register(&lbbp_quic_dev);
	if (ret) {
		nf_unregister_net_hook(&init_net, &lbbp_quic_hook_ops);
		return ret;
	}

	return 0;
}

static void __exit lbbp_quic_exit(void)
{
	printk(KERN_INFO "CRAB QUIC server module unloaded\n");
	nf_unregister_net_hook(&init_net, &lbbp_quic_hook_ops);
	misc_deregister(&lbbp_quic_dev);
}

module_init(lbbp_quic_init);
module_exit(lbbp_quic_exit);
