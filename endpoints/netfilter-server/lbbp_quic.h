#pragma once

struct lbbp_quic_cfg_params {
	unsigned int lb_ip;   /* VIP address (network byte order after conversion) */
	unsigned int mask;    /* Subnet mask for matching */
	unsigned int port;    /* QUIC UDP port to match */
};

#define LBBP_QUIC_CFG _IOR('b', 0x01, struct lbbp_quic_cfg_params)
