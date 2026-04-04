// view_maps.c
// Robust viewer for CRAB pinned BPF maps.
// - Tries well-known paths first, then scans /sys/fs/bpf for pinned maps.
// - Correctly iterates keys (does not assume key=0 exists).
// - Prints IPv4 values in a readable way (handles common endianness cases).

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

// Detect if a file path exists (any type)
static int path_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

// Join path safely: out = a + "/" + b
static void join_path(char *out, size_t out_sz, const char *a, const char *b) {
    if (!a || !b) {
        snprintf(out, out_sz, "%s", "");
        return;
    }
    if (a[strlen(a) - 1] == '/')
        snprintf(out, out_sz, "%s%s", a, b);
    else
        snprintf(out, out_sz, "%s/%s", a, b);
}

// Convert u32 to dotted IPv4.
// CRAB code sometimes stores IPv4 as raw u32 in little-endian, sometimes in big-endian.
// We'll print both interpretations if they differ, to avoid confusion.
static void print_ipv4_dual(__u32 v) {
    unsigned char b0 = (v >> 24) & 0xFF;
    unsigned char b1 = (v >> 16) & 0xFF;
    unsigned char b2 = (v >> 8) & 0xFF;
    unsigned char b3 = (v) & 0xFF;

    // Little-endian interpretation (bytes reversed)
    unsigned char l0 = (v) & 0xFF;
    unsigned char l1 = (v >> 8) & 0xFF;
    unsigned char l2 = (v >> 16) & 0xFF;
    unsigned char l3 = (v >> 24) & 0xFF;

    // If same, print once, else print both.
    if (b0 == l0 && b1 == l1 && b2 == l2 && b3 == l3) {
        printf("%u.%u.%u.%u", b0, b1, b2, b3);
    } else {
        printf("%u.%u.%u.%u  (alt: %u.%u.%u.%u)",
               b0, b1, b2, b3,
               l0, l1, l2, l3);
    }
}

// Recursively scan /sys/fs/bpf up to max_depth for a pinned object named `want_name`
// and return the first matching full path in `out`.
// We only look for regular files (pins are usually regular files).
static int scan_bpf_fs_for(const char *root, const char *want_name,
                           int max_depth, char *out, size_t out_sz) {
    if (max_depth < 0) return -1;

    DIR *d = opendir(root);
    if (!d) return -1;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;

        char p[512];
        join_path(p, sizeof(p), root, de->d_name);

        struct stat st;
        if (lstat(p, &st) != 0)
            continue;

        if (S_ISDIR(st.st_mode)) {
            if (scan_bpf_fs_for(p, want_name, max_depth - 1, out, out_sz) == 0) {
                closedir(d);
                return 0;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (strcmp(de->d_name, want_name) == 0) {
                snprintf(out, out_sz, "%s", p);
                closedir(d);
                return 0;
            }
        }
    }

    closedir(d);
    return -1;
}

static int open_pinned_map_smart(const char *ifname, const char *map_name,
                                 char *resolved_path, size_t resolved_sz) {
    const char *bpf_root = "/sys/fs/bpf";
    char candidate[512];

    // 1) Common CRAB pin path: /sys/fs/bpf/<ifname>/<map_name>
    if (ifname && ifname[0]) {
        snprintf(candidate, sizeof(candidate), "%s/%s/%s", bpf_root, ifname, map_name);
        if (path_exists(candidate)) {
            int fd = bpf_obj_get(candidate);
            if (fd >= 0) {
                snprintf(resolved_path, resolved_sz, "%s", candidate);
                return fd;
            }
        }
    }

    // 2) Sometimes pinned under generic folder or ifindex; scan up to depth 4.
    char found[512] = {0};
    if (scan_bpf_fs_for(bpf_root, map_name, 4, found, sizeof(found)) == 0) {
        int fd = bpf_obj_get(found);
        if (fd >= 0) {
            snprintf(resolved_path, resolved_sz, "%s", found);
            return fd;
        }
    }

    errno = ENOENT;
    return -1;
}

static void dump_targets_map(const char *ifname) {
    char path[512] = {0};
    int fd = open_pinned_map_smart(ifname, "targets_map", path, sizeof(path));
    if (fd < 0) {
        printf("targets_map: NOT FOUND (tried /sys/fs/bpf/%s/targets_map and scanning)\n",
               ifname ? ifname : "(null)");
        return;
    }

    printf("Targets Map (opened: %s)\n", path);

    __u32 key, next_key;
    __u32 value;

    // Correct iteration: get first key with NULL
    int ret = bpf_map_get_next_key(fd, NULL, &key);
    if (ret != 0) {
        printf("  (empty)\n");
        close(fd);
        return;
    }

    while (ret == 0) {
        if (bpf_map_lookup_elem(fd, &key, &value) == 0) {
            printf("  Key: %u, Value: ", key);
            print_ipv4_dual(value);
            printf(" (raw=0x%08x)\n", value);
        } else {
            printf("  Key: %u, Value: <lookup failed: %s>\n", key, strerror(errno));
        }

        ret = bpf_map_get_next_key(fd, &key, &next_key);
        key = next_key;
    }

    close(fd);
}

static void dump_macs_map(const char *ifname) {
    char path[512] = {0};
    int fd = open_pinned_map_smart(ifname, "macs_map", path, sizeof(path));
    if (fd < 0) {
        printf("macs_map: NOT FOUND\n");
        return;
    }

    printf("\nMACs Map (opened: %s)\n", path);

    __u32 key, next_key;
    unsigned char mac[6];

    int ret = bpf_map_get_next_key(fd, NULL, &key);
    if (ret != 0) {
        printf("  (empty)\n");
        close(fd);
        return;
    }

    while (ret == 0) {
        if (bpf_map_lookup_elem(fd, &key, mac) == 0) {
            printf("  IP: ");
            print_ipv4_dual(key);
            printf(" (raw=0x%08x) -> MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   key, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        } else {
            printf("  Key: 0x%08x, MAC: <lookup failed: %s>\n", key, strerror(errno));
        }

        ret = bpf_map_get_next_key(fd, &key, &next_key);
        key = next_key;
    }

    close(fd);
}

static void dump_single_u32_map(const char *ifname, const char *map_name, const char *title) {
    char path[512] = {0};
    int fd = open_pinned_map_smart(ifname, map_name, path, sizeof(path));
    if (fd < 0) {
        printf("\n%s: NOT FOUND\n", title);
        return;
    }

    printf("\n%s (opened: %s)\n", title, path);

    __u32 key = 0;
    __u32 value = 0;
    if (bpf_map_lookup_elem(fd, &key, &value) == 0) {
        printf("  key=0 -> %u (0x%08x)\n", value, value);
    } else {
        printf("  lookup key=0 failed: %s\n", strerror(errno));
    }

    close(fd);
}

int main(int argc, char **argv) {
    // Default to ens256 if not provided
    const char *ifname = "ens256";
    if (argc >= 2 && argv[1] && argv[1][0]) {
        ifname = argv[1];
    }

    printf("=== CRAB BPF map viewer ===\n");
    printf("Interface hint: %s\n\n", ifname);

    dump_targets_map(ifname);
    dump_macs_map(ifname);
    dump_single_u32_map(ifname, "targets_count", "Targets Count Map");
    dump_single_u32_map(ifname, "cpu_rr_idx", "CPU RR Index Map");

    /* QUIC connection tracking map */
    {
        char path[512] = {0};
        int fd = open_pinned_map_smart(ifname, "quic_conn_map", path, sizeof(path));
        if (fd >= 0) {
            struct {
                __u32 src_ip;
                __u16 src_port;
                __u16 dst_port;
            } key, next_key;
            struct {
                __u32 backend_ip;
            } val;
            int ret;

            printf("\nQUIC Connection Tracking Map (opened: %s)\n", path);
            ret = bpf_map_get_next_key(fd, NULL, &key);
            if (ret != 0) {
                printf("  (empty)\n");
            }
            while (ret == 0) {
                if (bpf_map_lookup_elem(fd, &key, &val) == 0) {
                    printf("  src=");
                    print_ipv4_dual(key.src_ip);
                    printf(":%u dst_port=%u -> backend=",
                           ntohs(key.src_port), ntohs(key.dst_port));
                    print_ipv4_dual(val.backend_ip);
                    printf("\n");
                }
                ret = bpf_map_get_next_key(fd, &key, &next_key);
                key = next_key;
            }
            close(fd);
        } else {
            printf("\nQUIC Connection Tracking Map: NOT FOUND (no QUIC LB loaded)\n");
        }
    }

    return 0;
}