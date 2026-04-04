# CRAB Endpoints

CRAB requires modifications to the TCP stacks of servers and clients. We provide two ways to do so:

- ```linux-4.19.114-mods``` includes a patch to the 4.19.114 kernel that implements support for CRAB. To use that you should download, patch, and build the 4.14.114 Linux kernel.
- ```netfilter-client``` and ```netfilter-server``` extend the currently running kernel through Netfilter modules, thus avoiding the need for building a new kernel.

## TCP CRAB support with Netfilter

### Client
This netfilter module runs in functionality in the context of a  ```PRE_ROUTING``` hook. It intercepts ```SYN-ACK``` packets and if they carry the Connection Redirect option it update the connection state.

To build and insert the module:

```
cd client-netfilter
make
sudo insmod lbbpc_main
```

### Server
The server netfilter module does not implement exactly the same functionality as the modified Linux kernel. Instead of echoing back the Connection Redirect option only for as part of ```SYN-ACK```s whose corresponding ```SYN``` included this option, it inserts the Connection Redirect option to all outgoing ```SYN-ACK``` packets targetting a specifc subnet and port.

To build and insert the module:


```
cd server-netfilter
make
sudo insmod lbbps_main
```

To configure the module:

```
sudo ./cfg_lbbs vip port net_mask # e.g. sudo ./cfg_lbbps 10.90.44.217 8080 0xFFFFFFF0
```

## QUIC CRAB support with Netfilter

For QUIC traffic, since payloads are encrypted, the bypass mechanism uses custom
IP options to signal the VIP address between endpoints, and per-flow NAT on the
client side to transparently redirect traffic to the backend.

### Server (QUIC)
The server module adds a custom IP option carrying the VIP/LB address to outgoing
QUIC handshake packets (Initial and Handshake responses).

```
cd netfilter-server
make
sudo insmod lbbps_quic_main.ko
sudo ./cfg_lbbps_quic <vip> <port> <mask>
# e.g. sudo ./cfg_lbbps_quic 10.90.44.217 443 0xFFFFFFF0
```

### Client (QUIC)
The client module intercepts incoming QUIC packets, detects the CRAB IP option,
and sets up per-flow DNAT/SNAT so subsequent packets go directly to the backend
(bypassing the LB).

```
cd netfilter-client
make
sudo insmod lbbpc_quic_main.ko
```

No configuration needed—the client module automatically learns bypass routes
from the IP options in incoming handshake packets.
