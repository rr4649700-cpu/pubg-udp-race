#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_INTERVAL_MS 20000
#define MIN_INTERVAL_MS 5000
#define MAX_INTERVAL_MS 120000
#define FRAME_CAP 2048
#define ARP_ETH_IPV4 0x0800
#define ARP_REQUEST 1
#define ARP_REPLY 2
#define V6_DISH_FIRST 40001
#define V6_DISH_LAST 40128
#define V6_LTE_FIRST 40129
#define V6_LTE_LAST 40256

typedef struct {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    const unsigned char *payload;
    size_t payload_len;
} udp_view;

static volatile sig_atomic_t stopping;
static uint16_t dns_id = 0x4b42;
static uint64_t ka_sent, ka_replies, ka_rtt_sum_ms;
static uint64_t ka_last_rtt_ms, ka_consec_no_reply, ka_max_consec_no_reply;
static uint16_t outstanding_id;
static uint64_t outstanding_at_ms;
static int outstanding;

static void on_signal(int sig) { (void)sig; stopping = 1; }

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int parse_port(const char *s, uint16_t *out) {
    char *end = NULL;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || end == s || *end || n < 1 || n > 65535) return -1;
    *out = (uint16_t)n;
    return 0;
}

static int parse_interval(const char *s, unsigned int *out) {
    char *end = NULL;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || end == s || *end || n < MIN_INTERVAL_MS || n > MAX_INTERVAL_MS) return -1;
    *out = (unsigned int)n;
    return 0;
}

static int read_ip_forward(void) {
    FILE *fp = fopen("/proc/sys/net/ipv4/ip_forward", "r");
    int value = -1;
    if (!fp) return -1;
    if (fscanf(fp, "%d", &value) != 1) value = -1;
    fclose(fp);
    return value;
}

static uint16_t checksum(const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += ((uint16_t)p[0] << 8) | p[1];
        p += 2; len -= 2;
    }
    if (len) sum += (uint16_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t udp_checksum(uint32_t src, uint32_t dst,
                             const unsigned char *udp, size_t len) {
    uint32_t sum = 0;
    const unsigned char *s = (const unsigned char *)&src;
    const unsigned char *d = (const unsigned char *)&dst;
    sum += ((uint16_t)s[0] << 8) | s[1];
    sum += ((uint16_t)s[2] << 8) | s[3];
    sum += ((uint16_t)d[0] << 8) | d[1];
    sum += ((uint16_t)d[2] << 8) | d[3];
    sum += IPPROTO_UDP;
    sum += (uint16_t)len;
    const unsigned char *p = udp;
    size_t n = len;
    while (n > 1) {
        sum += ((uint16_t)p[0] << 8) | p[1];
        p += 2; n -= 2;
    }
    if (n) sum += (uint16_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    uint16_t result = (uint16_t)~sum;
    return result ? result : 0xffffu;
}

static size_t build_udp_frame(unsigned char *out, size_t cap,
                              const unsigned char *src_mac, const unsigned char *dst_mac,
                              uint32_t src_ip, uint32_t dst_ip,
                              uint16_t src_port, uint16_t dst_port,
                              const unsigned char *payload, size_t payload_len) {
    size_t udp_len = sizeof(struct udphdr) + payload_len;
    size_t ip_len = sizeof(struct iphdr) + udp_len;
    size_t frame_len = ETH_HLEN + ip_len;
    if (frame_len > cap || ip_len > 65535u || udp_len > 65535u) return 0;
    memset(out, 0, frame_len);
    memcpy(out, dst_mac, ETH_ALEN);
    memcpy(out + ETH_ALEN, src_mac, ETH_ALEN);
    out[12] = (unsigned char)(ETH_P_IP >> 8);
    out[13] = (unsigned char)ETH_P_IP;

    struct iphdr *ip = (struct iphdr *)(out + ETH_HLEN);
    ip->version = 4; ip->ihl = 5; ip->tot_len = htons((uint16_t)ip_len);
    ip->id = htons(++dns_id); ip->frag_off = htons(0x4000);
    ip->ttl = 64; ip->protocol = IPPROTO_UDP;
    ip->saddr = src_ip; ip->daddr = dst_ip;
    ip->check = htons(checksum(ip, sizeof(*ip)));

    struct udphdr *uh = (struct udphdr *)(out + ETH_HLEN + sizeof(*ip));
    uh->source = htons(src_port); uh->dest = htons(dst_port);
    uh->len = htons((uint16_t)udp_len); uh->check = 0;
    if (payload_len) memcpy((unsigned char *)uh + sizeof(*uh), payload, payload_len);
    uh->check = htons(udp_checksum(src_ip, dst_ip, (const unsigned char *)uh, udp_len));
    return frame_len;
}

static int parse_udp_frame(const unsigned char *frame, size_t len, udp_view *v) {
    if (len < ETH_HLEN || frame[12] != 0x08 || frame[13] != 0x00) return -1;
    if (len < ETH_HLEN + sizeof(struct iphdr)) return -1;
    const struct iphdr *ip = (const struct iphdr *)(frame + ETH_HLEN);
    size_t ihl = (size_t)ip->ihl * 4u;
    size_t total = ntohs(ip->tot_len);
    if (ip->version != 4 || ihl < sizeof(*ip) || ip->protocol != IPPROTO_UDP ||
        total < ihl + sizeof(struct udphdr) || total > len - ETH_HLEN) return -1;
    if (ntohs(ip->frag_off) & 0x3fffu) return -1;
    const struct udphdr *uh = (const struct udphdr *)(frame + ETH_HLEN + ihl);
    size_t ulen = ntohs(uh->len);
    if (ulen < sizeof(*uh) || ulen > total - ihl) return -1;
    v->src_ip = ip->saddr; v->dst_ip = ip->daddr;
    v->src_port = ntohs(uh->source); v->dst_port = ntohs(uh->dest);
    v->payload = frame + ETH_HLEN + ihl + sizeof(*uh);
    v->payload_len = ulen - sizeof(*uh);
    return 0;
}

static size_t make_dns_query(unsigned char *out, size_t cap, uint16_t id) {
    static const unsigned char qname[] = {
        1,'a',1,'b',0, 0,1, 0,1
    };
    const size_t n = 12u + sizeof(qname);
    if (cap < n) return 0;
    memset(out, 0, n);
    out[0] = (unsigned char)(id >> 8); out[1] = (unsigned char)id;
    out[2] = 0x01; out[5] = 0x01; /* recursion desired; QDCOUNT=1 */
    memcpy(out + 12, qname, sizeof(qname));
    return n;
}

static int is_v6_port(uint16_t p) {
    return (p >= V6_DISH_FIRST && p <= V6_DISH_LAST) ||
           (p >= V6_LTE_FIRST && p <= V6_LTE_LAST);
}

static int is_keepalive_reply(const udp_view *v, uint32_t container_ip,
                              uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    if (is_v6_port(v->dst_port)) return 0;
    return v->src_ip == dst_ip && v->src_port == dst_port &&
           v->dst_ip == container_ip && v->dst_port == src_port &&
           v->payload_len >= 12 && (v->payload[2] & 0x80u) != 0;
}

static int update_reply(const udp_view *v, uint32_t container_ip,
                        uint16_t src_port, uint32_t dst_ip, uint16_t dst_port) {
    if (!is_keepalive_reply(v, container_ip, src_port, dst_ip, dst_port)) return 0;
    uint16_t id = (uint16_t)(((uint16_t)v->payload[0] << 8) | v->payload[1]);
    if (!outstanding || id != outstanding_id) return 0;
    uint64_t now = now_ms();
    ka_last_rtt_ms = now >= outstanding_at_ms ? now - outstanding_at_ms : 0;
    ka_rtt_sum_ms += ka_last_rtt_ms;
    ka_replies++;
    ka_consec_no_reply = 0;
    outstanding = 0;
    return 1;
}

static int get_interface(int fd, const char *name, int *ifindex,
                         unsigned char *mac, size_t *mtu) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    if (strlen(name) >= IFNAMSIZ) { errno = EINVAL; return -1; }
    strcpy(ifr.ifr_name, name);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) return -1;
    *ifindex = ifr.ifr_ifindex;
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) return -1;
    memcpy(mac, ifr.ifr_hwaddr.sa_data, ETH_ALEN);
    if (ioctl(fd, SIOCGIFMTU, &ifr) < 0) return -1;
    *mtu = (size_t)ifr.ifr_mtu;
    return 0;
}

static int send_arp_request(int fd, int ifindex, const unsigned char *own_mac,
                            uint32_t own_ip, uint32_t gateway_ip) {
    unsigned char frame[ETH_HLEN + 28];
    memset(frame, 0, sizeof(frame));
    memset(frame, 0xff, ETH_ALEN);
    memcpy(frame + ETH_ALEN, own_mac, ETH_ALEN);
    frame[12] = 0x08; frame[13] = 0x06;
    unsigned char *a = frame + ETH_HLEN;
    a[0]=0; a[1]=1; a[2]=0x08; a[3]=0; a[4]=6; a[5]=4;
    a[6]=0; a[7]=ARP_REQUEST;
    memcpy(a+8, own_mac, ETH_ALEN);
    memcpy(a+14, &own_ip, 4);
    memset(a+18, 0, ETH_ALEN);
    memcpy(a+24, &gateway_ip, 4);
    struct sockaddr_ll to;
    memset(&to, 0, sizeof(to));
    to.sll_family=AF_PACKET; to.sll_protocol=htons(ETH_P_ARP);
    to.sll_ifindex=ifindex; to.sll_halen=ETH_ALEN;
    memset(to.sll_addr, 0xff, ETH_ALEN);
    return sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&to, sizeof(to)) ==
           (ssize_t)sizeof(frame) ? 0 : -1;
}

static int learn_gateway_mac(int fd, int ifindex, const unsigned char *own_mac,
                             uint32_t own_ip, uint32_t gateway_ip,
                             unsigned char *gateway_mac) {
    unsigned char frame[FRAME_CAP];
    uint64_t deadline = now_ms() + 10000u;
    uint64_t next_arp = 0;
    while (!stopping && now_ms() < deadline) {
        uint64_t now = now_ms();
        if (now >= next_arp) {
            if (send_arp_request(fd, ifindex, own_mac, own_ip, gateway_ip) < 0)
                perror("ARP request");
            next_arp = now + 1000u;
        }
        struct pollfd pfd = { fd, POLLIN, 0 };
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) { if (errno == EINTR) continue; return -1; }
        if (!pr || !(pfd.revents & POLLIN)) continue;
        struct sockaddr_ll from; socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, frame, sizeof(frame), MSG_DONTWAIT,
                             (struct sockaddr *)&from, &fl);
        if (n < 0) { if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue; return -1; }
        if (from.sll_pkttype == PACKET_OUTGOING || (size_t)n < ETH_HLEN + 28) continue;
        if (frame[12] != 0x08 || frame[13] != 0x06) continue;
        const unsigned char *a = frame + ETH_HLEN;
        if (a[0] != 0 || a[1] != 1 || a[2] != 0x08 || a[3] != 0 ||
            a[4] != 6 || a[5] != 4 || a[6] != 0 || a[7] != ARP_REPLY) continue;
        uint32_t sender_ip, target_ip;
        memcpy(&sender_ip, a+14, 4); memcpy(&target_ip, a+24, 4);
        if (sender_ip == gateway_ip && target_ip == own_ip) {
            memcpy(gateway_mac, a+8, ETH_ALEN);
            return 0;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}

static int send_probe(int fd, int ifindex, const unsigned char *own_mac,
                      const unsigned char *gateway_mac, uint32_t own_ip,
                      uint16_t own_port, uint32_t dst_ip, uint16_t dst_port,
                      size_t mtu) {
    unsigned char payload[64], frame[FRAME_CAP];
    uint16_t id = ++dns_id;
    if (!id) id = ++dns_id;
    size_t plen = make_dns_query(payload, sizeof(payload), id);
    if (!plen || plen + sizeof(struct iphdr) + sizeof(struct udphdr) > mtu) {
        errno = EMSGSIZE; return -1;
    }
    size_t n = build_udp_frame(frame, sizeof(frame), own_mac, gateway_mac,
                               own_ip, dst_ip, own_port, dst_port, payload, plen);
    if (!n) { errno = EMSGSIZE; return -1; }
    struct sockaddr_ll to;
    memset(&to, 0, sizeof(to));
    to.sll_family=AF_PACKET; to.sll_protocol=htons(ETH_P_IP);
    to.sll_ifindex=ifindex; to.sll_halen=ETH_ALEN;
    memcpy(to.sll_addr, gateway_mac, ETH_ALEN);
    if (sendto(fd, frame, n, 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)n) return -1;
    if (outstanding) {
        ka_consec_no_reply++;
        if (ka_consec_no_reply > ka_max_consec_no_reply)
            ka_max_consec_no_reply = ka_consec_no_reply;
    }
    outstanding = 1;
    outstanding_id = id;
    outstanding_at_ms = now_ms();
    ka_sent++;
    if (ka_sent % 100u == 0u) {
        uint64_t avg = ka_replies ? ka_rtt_sum_ms / ka_replies : 0;
        fprintf(stderr, "KSTAT sent=%llu replies=%llu avg_rtt_ms=%llu consec_no_reply=%llu\n",
                (unsigned long long)ka_sent, (unsigned long long)ka_replies,
                (unsigned long long)avg, (unsigned long long)ka_consec_no_reply);
    }
    return 0;
}

static int probe_interface(const char *name) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("AF_PACKET probe (CAP_NET_RAW required)"); return 1; }
    int ifindex = 0; size_t mtu = 0; unsigned char mac[ETH_ALEN];
    if (get_interface(fd, name, &ifindex, mac, &mtu) < 0) {
        perror("interface probe"); close(fd); return 1;
    }
    int forwarding = read_ip_forward();
    printf("AF_PACKET available iface=%s ifindex=%d mtu=%zu ip_forward=%d mac=",
           name, ifindex, mtu, forwarding);
    for (int i=0; i<ETH_ALEN; i++) printf("%s%02x", i ? ":" : "", mac[i]);
    printf("\n");
    close(fd);
    if (forwarding != 0) {
        fprintf(stderr, "FAIL ip_forward must be 0\n");
        return 2;
    }
    printf("PASS AF_PACKET capability and ip_forward guard\n");
    return 0;
}

static int selftest(void) {
    unsigned char sm[ETH_ALEN]={2,0,0,0,0,1}, dm[ETH_ALEN]={2,0,0,0,0,2};
    unsigned char frame[FRAME_CAP], query[64];
    uint32_t sip, dip;
    if (inet_pton(AF_INET, "172.31.255.2", &sip) != 1 ||
        inet_pton(AF_INET, "1.1.1.1", &dip) != 1) return 1;
    size_t qn = make_dns_query(query, sizeof(query), 0x1234);
    if (qn < 12 || query[0] != 0x12 || query[1] != 0x34) return 2;
    size_t n = build_udp_frame(frame, sizeof(frame), sm, dm, sip, dip,
                               40257, 53, query, qn);
    if (!n) return 3;
    udp_view v;
    if (parse_udp_frame(frame, n, &v) || v.src_ip != sip || v.dst_ip != dip ||
        v.src_port != 40257 || v.dst_port != 53 || v.payload_len != qn) return 4;
    const struct iphdr *ip = (const struct iphdr *)(frame + ETH_HLEN);
    if (checksum(ip, sizeof(*ip)) != 0) return 5;
    const struct udphdr *uh = (const struct udphdr *)(frame + ETH_HLEN + sizeof(*ip));
    if (udp_checksum(sip, dip, (const unsigned char *)uh, ntohs(uh->len)) != 0xffffu) return 6;

    unsigned char fake_dns[64];
    memcpy(fake_dns, query, qn);
    fake_dns[2] = 0x81; fake_dns[3] = 0x80; /* QR + standard successful response */
    size_t rn = build_udp_frame(frame, sizeof(frame), dm, sm, dip, sip,
                                53, 40257, fake_dns, qn);
    if (!rn || parse_udp_frame(frame, rn, &v)) return 7;
    outstanding = 1; outstanding_id = 0x1234; outstanding_at_ms = now_ms();
    uint64_t before = ka_replies;
    if (!update_reply(&v, sip, 40257, dip, 53) || ka_replies != before + 1) return 8;

    v.dst_port = 40001;
    if (is_keepalive_reply(&v, sip, 40257, dip, 53)) return 9;
    v.dst_port = 40257;
    if (is_keepalive_reply(&v, sip, 40257, dip, 53) != 1) return 10;
    outstanding = 0;
    printf("PASS K-BETA: UDP frame/checksums + DNS query/reply + V6 port isolation\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) return selftest();
    if (argc == 3 && strcmp(argv[1], "--probe") == 0) return probe_interface(argv[2]);
    if (argc < 6 || argc > 7) {
        fprintf(stderr, "Usage: %s IFACE CONTAINER_IP SRC_PORT DST_IP DST_PORT [INTERVAL_MS]\n", argv[0]);
        return 2;
    }

    uint16_t src_port, dst_port;
    unsigned int interval = DEFAULT_INTERVAL_MS;
    uint32_t own_ip, dst_ip;
    if (inet_pton(AF_INET, argv[2], &own_ip) != 1 ||
        inet_pton(AF_INET, argv[4], &dst_ip) != 1 ||
        parse_port(argv[3], &src_port) || parse_port(argv[5], &dst_port) ||
        (argc == 7 && parse_interval(argv[6], &interval))) {
        fprintf(stderr, "Invalid IPv4/port/interval (interval range %d..%d ms)\n",
                MIN_INTERVAL_MS, MAX_INTERVAL_MS);
        return 2;
    }
    if (src_port >= V6_DISH_FIRST && src_port <= V6_LTE_LAST) {
        fprintf(stderr, "Refusing source port inside V6 reserved ranges\n");
        return 2;
    }
    int forwarding = read_ip_forward();
    if (forwarding != 0) {
        fprintf(stderr, "Refusing to start: ip_forward must be 0 (read=%d)\n", forwarding);
        return 1;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("AF_PACKET socket (CAP_NET_RAW required)"); return 1; }
    int ifindex = 0; size_t mtu = 0; unsigned char own_mac[ETH_ALEN], gateway_mac[ETH_ALEN];
    if (get_interface(fd, argv[1], &ifindex, own_mac, &mtu) < 0) {
        perror("interface"); close(fd); return 1;
    }
    struct sockaddr_ll bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sll_family=AF_PACKET; bind_addr.sll_protocol=htons(ETH_P_ALL);
    bind_addr.sll_ifindex=ifindex;
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        perror("packet bind"); close(fd); return 1;
    }

    /* This project uses 172.31.255.2/30; the bridge peer is 172.31.255.1. */
    uint32_t gateway_ip = htonl(ntohl(own_ip) - 1u);
    if (learn_gateway_mac(fd, ifindex, own_mac, own_ip, gateway_ip, gateway_mac) < 0) {
        perror("Could not learn bridge gateway MAC via ARP");
        close(fd); return 1;
    }

    char src_text[INET_ADDRSTRLEN], dst_text[INET_ADDRSTRLEN];
    (void)inet_ntop(AF_INET, &own_ip, src_text, sizeof(src_text));
    (void)inet_ntop(AF_INET, &dst_ip, dst_text, sizeof(dst_text));
    fprintf(stderr, "K-BETA v0.1 iface=%s ifindex=%d mtu=%zu src=%s:%u dst=%s:%u interval=%ums ",
            argv[1], ifindex, mtu, src_text, src_port, dst_text, dst_port, interval);
    fprintf(stderr, "gateway_mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            gateway_mac[0],gateway_mac[1],gateway_mac[2],
            gateway_mac[3],gateway_mac[4],gateway_mac[5]);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    uint64_t next_send = now_ms();
    unsigned char frame[FRAME_CAP];
    while (!stopping) {
        uint64_t now = now_ms();
        if (now >= next_send) {
            if (send_probe(fd, ifindex, own_mac, gateway_mac, own_ip,
                           src_port, dst_ip, dst_port, mtu) < 0)
                perror("keepalive send");
            next_send = now + interval;
        }
        struct pollfd pfd = { fd, POLLIN, 0 };
        int timeout = 100;
        now = now_ms();
        if (next_send > now && next_send - now < (uint64_t)timeout)
            timeout = (int)(next_send - now);
        int pr = poll(&pfd, 1, timeout);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll"); break;
        }
        if (!pr || !(pfd.revents & POLLIN)) continue;
        for (;;) {
            struct sockaddr_ll from; socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(fd, frame, sizeof(frame), MSG_DONTWAIT,
                                 (struct sockaddr *)&from, &fl);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                perror("recvfrom"); stopping = 1; break;
            }
            if (from.sll_pkttype == PACKET_OUTGOING) continue;
            udp_view v;
            if (parse_udp_frame(frame, (size_t)n, &v) == 0 &&
                update_reply(&v, own_ip, src_port, dst_ip, dst_port)) {
                fprintf(stderr, "KREPLY rtt_ms=%llu replies=%llu\n",
                        (unsigned long long)ka_last_rtt_ms,
                        (unsigned long long)ka_replies);
            }
        }
    }

    fprintf(stderr,
        "STOP ka_sent=%llu ka_replies=%llu ka_last_rtt_ms=%llu ka_rtt_avg_ms=%llu "
        "ka_consec_no_reply=%llu ka_max_consec_no_reply=%llu\n",
        (unsigned long long)ka_sent, (unsigned long long)ka_replies,
        (unsigned long long)ka_last_rtt_ms,
        (unsigned long long)(ka_replies ? ka_rtt_sum_ms / ka_replies : 0),
        (unsigned long long)ka_consec_no_reply,
        (unsigned long long)ka_max_consec_no_reply);
    close(fd);
    return 0;
}
