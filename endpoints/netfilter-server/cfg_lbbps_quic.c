#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <string.h>
#include <fcntl.h>

#include "lbbp_quic.h"

int main(int argc, char **argv)
{
	int fd;
	struct lbbp_quic_cfg_params params;
	struct sockaddr_in sa;

	if (argc != 4) {
		printf("Usage: ./cfg_lbbps_quic <vip> <port> <mask>\n");
		printf("  vip:  Virtual IP address of the LB\n");
		printf("  port: QUIC UDP port (e.g., 443)\n");
		printf("  mask: Subnet mask in hex (e.g., 0xFFFFFFF0)\n");
		return -1;
	}

	/* Parse VIP */
	inet_pton(AF_INET, argv[1], &(sa.sin_addr));
	params.lb_ip = ntohl(sa.sin_addr.s_addr);

	/* Parse port */
	params.port = atoi(argv[2]);

	/* Parse mask */
	params.mask = strtol(argv[3], NULL, 16);

	fd = open("/dev/lbbp_quic", O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "Error opening /dev/lbbp_quic: ");
		perror("");
		return -1;
	}

	if (ioctl(fd, LBBP_QUIC_CFG, &params) < 0) {
		perror("ioctl LBBP_QUIC_CFG");
		close(fd);
		return -1;
	}

	printf("CRAB QUIC server configured: vip=%s port=%u mask=0x%x\n",
	       argv[1], params.port, params.mask);
	close(fd);
	return 0;
}
