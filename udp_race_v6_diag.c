#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <limits.h>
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

#define MAX_FLOWS 128
#define DEDUP_SLOTS 64
#define DEFAULT_DEDUP_MS 10
#define MIN_DEDUP_MS 5
#define MAX_DEDUP_MS 1000
#define RACE_WINDOW_MS 1000
#define RACE_SLOTS 256
#define DEFAULT_MAX_RX_BATCH 128
#define DELTA_BUCKETS 16
#define PROC_SAMPLE_EVERY 4
#define PROC_SAMPLE_CAP 64
#define DIAG_SLOTS 2
#define DIAG_PAYLOAD_MAX 1500
#define DIAG_WINDOW_NS 1000000000ull
static uint32_t max_rx_batch_cfg = DEFAULT_MAX_RX_BATCH;
#define DEFAULT_IDLE_MS 120000
#define PORT_COOLDOWN_MS 30000
#define POLL_MS 100
#define FRAME_CAP 65536
#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFSET 0x1fff
#define VLAN_8021Q 0x8100
#define VLAN_8021AD 0x88a8

typedef struct { uint32_t hash; uint16_t len; long long at; unsigned char prefix[16]; unsigned char path; } fingerprint;
typedef fingerprint race_fingerprint;
typedef struct {
    uint64_t at_ns;
    uint16_t len;
    unsigned char path, valid;
    unsigned char payload[DIAG_PAYLOAD_MAX];
} diag_record;
typedef struct {
    int active, a_port, b_port;
    uint32_t client_ip, server_ip;
    uint16_t client_port, server_port;
    long long last_seen;
    fingerprint seen[DEDUP_SLOTS];
    unsigned int seen_next;
    race_fingerprint race_seen[RACE_SLOTS];
    unsigned int race_next;
    uint64_t race_matched, dish_first, lte_first, race_gap_sum_ms, race_gap_max_ms;
    uint32_t delta_hist[DELTA_BUCKETS], delta_count, delta_max_ms;
    uint64_t same_path_pass;
    diag_record diag[DIAG_SLOTS];
    unsigned int diag_next;
    uint64_t diag_candidates, diag_exact, diag_different, diag_length_different, diag_diff_bytes;
    uint64_t diag_gap_sum_us, diag_gap_max_us;
    uint64_t rx_client, tx_a, tx_b, rx_a, rx_b, tx_client, dup_drop;
} flow;
typedef struct {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    const unsigned char *payload;
    size_t payload_len;
    size_t l2_len;
    const unsigned char *src_mac;
} udp_view;

static volatile sig_atomic_t stopping;
static unsigned char router_mac[ETH_ALEN];
static int have_router_mac;
static unsigned int packet_id = 1;
static uint64_t drop_oversize, drop_fragment, drop_unmatched, rx_other;
static uint64_t rx_frames_seen, rx_outgoing_ignored, tx_errors, rx_batches, max_rx_batch, drops_flow_full, drops_port_exhausted;
static uint64_t kernel_tp_packets, packet_socket_drops;
static int actual_rcvbuf;
static unsigned int dedup_window_ms = DEFAULT_DEDUP_MS;
static uint64_t race_total, race_dish_first, race_lte_first;
static uint64_t g_expired_flows, g_exp_tx_a, g_exp_tx_b, g_exp_rx_a, g_exp_rx_b;
static uint64_t g_exp_forwarded, g_exp_dup, g_exp_a_first, g_exp_b_first, g_exp_same_path_pass;
static uint64_t g_exp_delta_hist[DELTA_BUCKETS];
static uint64_t proc_ns_samples[PROC_SAMPLE_CAP];
static uint32_t proc_ns_count, proc_sample_counter;
static uint64_t cpu_busy_ns, cpu_total_ns;
static uint64_t g_diag_candidates,g_diag_exact,g_diag_different,g_diag_length_different,g_diag_diff_bytes,g_diag_gap_sum_us,g_diag_gap_max_us;

static void on_signal(int sig) { (void)sig; stopping = 1; }

static uint64_t now_ns(void) { struct timespec ts; if(clock_gettime(CLOCK_MONOTONIC,&ts))return 0; return (uint64_t)ts.tv_sec*1000000000ull+(uint64_t)ts.tv_nsec; }
static void record_proc_sample(uint64_t t0) { uint64_t t1=now_ns(); if((proc_sample_counter++&(PROC_SAMPLE_EVERY-1u))==0u&&proc_ns_count<PROC_SAMPLE_CAP)proc_ns_samples[proc_ns_count++]=t1>=t0?t1-t0:0; }
static int parse_batch(const char *s,uint32_t *v){char *e=NULL;errno=0;long n=strtol(s,&e,10);if(errno||e==s||*e||n<8||n>512)return -1;*v=(uint32_t)n;return 0;}
static unsigned int delta_bucket(uint64_t ms){static const uint32_t u[15]={5,10,20,30,40,60,80,100,150,200,300,500,750,1000,2000};for(unsigned int i=0;i<15;i++)if(ms<=u[i])return i;return 15;}
static uint64_t hist_sum64(const uint64_t *h){uint64_t n=0;for(unsigned int i=0;i<16;i++)n+=h[i];return n;}
static uint32_t hist_quantile(const uint64_t *h,uint64_t n,unsigned int pct){static const uint32_t u[16]={5,10,20,30,40,60,80,100,150,200,300,500,750,1000,2000,2001};if(!n)return 0;uint64_t t=(n*pct+99u)/100u,a=0;for(unsigned int i=0;i<16;i++){a+=h[i];if(a>=t)return u[i];}return 2001;}
static long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int parse_port(const char *s, int *v) {
    char *e = NULL; errno = 0; long n = strtol(s, &e, 10);
    if (errno || e == s || *e || n < 1 || n > 65535) return -1;
    *v = (int)n; return 0;
}
static int parse_dedup(const char *s,unsigned int *v) { char *e=NULL; errno=0; long n=strtol(s,&e,10); if(errno||e==s||*e||n<MIN_DEDUP_MS||n>MAX_DEDUP_MS)return -1; *v=(unsigned int)n; return 0; }
static int parse_idle(const char *s, int *v) {
    char *e = NULL; errno = 0; long n = strtol(s, &e, 10);
    if (errno || e == s || *e || n < 1000 || n > 3600000) return -1;
    *v = (int)n; return 0;
}
static uint16_t checksum(const void *data, size_t len) {
    const unsigned char *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += ((uint16_t)p[0] << 8) | p[1]; p += 2; len -= 2; }
    if (len) sum += (uint16_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}
static uint16_t udp_checksum(uint32_t src, uint32_t dst,
                             const unsigned char *udp, size_t udp_len) {
    uint32_t sum = 0;
    const unsigned char *s = (const unsigned char *)&src;
    const unsigned char *d = (const unsigned char *)&dst;
    sum += ((uint16_t)s[0] << 8) | s[1]; sum += ((uint16_t)s[2] << 8) | s[3];
    sum += ((uint16_t)d[0] << 8) | d[1]; sum += ((uint16_t)d[2] << 8) | d[3];
    sum += IPPROTO_UDP; sum += (uint16_t)udp_len;
    const unsigned char *p = udp; size_t n = udp_len;
    while (n > 1) { sum += ((uint16_t)p[0] << 8) | p[1]; p += 2; n -= 2; }
    if (n) sum += (uint16_t)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    uint16_t out = (uint16_t)~sum;
    return out ? out : 0xffffu;
}
static int parse_udp_frame(const unsigned char *f, size_t n, udp_view *v) {
    if (n < ETH_HLEN) return -1;
    size_t off = ETH_HLEN;
    uint16_t proto = (uint16_t)((f[12] << 8) | f[13]);
    for (int tags = 0; tags < 2 && (proto == VLAN_8021Q || proto == VLAN_8021AD); tags++) {
        if (n < off + 4) return -1;
        proto = (uint16_t)((f[off + 2] << 8) | f[off + 3]);
        off += 4;
    }
    if (proto != ETH_P_IP || n < off + sizeof(struct iphdr)) return -1;
    const struct iphdr *ip = (const struct iphdr *)(f + off);
    size_t ihl = (size_t)ip->ihl * 4u;
    size_t total = ntohs(ip->tot_len);
    if (ip->version != 4 || ihl < sizeof(*ip) || total < ihl + sizeof(struct udphdr) ||
        total > n - off || ip->protocol != IPPROTO_UDP) return -1;
    if (ntohs(ip->frag_off) & (IP_MF | IP_OFFSET)) return -2;
    const struct udphdr *uh = (const struct udphdr *)(f + off + ihl);
    size_t ulen = ntohs(uh->len);
    if (ulen < sizeof(*uh) || ulen > total - ihl) return -1;
    v->src_ip = ip->saddr; v->dst_ip = ip->daddr;
    v->src_port = ntohs(uh->source); v->dst_port = ntohs(uh->dest);
    v->payload = f + off + ihl + sizeof(*uh);
    v->payload_len = ulen - sizeof(*uh);
    v->l2_len = off; v->src_mac = f + 6;
    return 0;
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
    memcpy(out, dst_mac, ETH_ALEN); memcpy(out + ETH_ALEN, src_mac, ETH_ALEN);
    out[12] = (unsigned char)(ETH_P_IP >> 8); out[13] = (unsigned char)ETH_P_IP;
    struct iphdr *ip = (struct iphdr *)(out + ETH_HLEN);
    ip->version = 4; ip->ihl = 5; ip->tos = 0; ip->tot_len = htons((uint16_t)ip_len);
    ip->id = htons((uint16_t)packet_id++); ip->frag_off = htons(IP_DF);
    ip->ttl = 64; ip->protocol = IPPROTO_UDP; ip->saddr = src_ip; ip->daddr = dst_ip;
    ip->check = htons(checksum(ip, sizeof(*ip)));
    struct udphdr *uh = (struct udphdr *)(out + ETH_HLEN + sizeof(*ip));
    uh->source = htons(src_port); uh->dest = htons(dst_port); uh->len = htons((uint16_t)udp_len);
    uh->check = 0;
    if (payload_len) memcpy((unsigned char *)uh + sizeof(*uh), payload, payload_len);
    uh->check = htons(udp_checksum(src_ip, dst_ip, (const unsigned char *)uh, udp_len));
    return frame_len;
}
static int send_udp_frame(int fd, int ifindex, const unsigned char *own_mac,
                          const unsigned char *gw_mac, uint32_t src_ip, uint32_t dst_ip,
                          uint16_t src_port, uint16_t dst_port,
                          const unsigned char *payload, size_t payload_len,
                          size_t mtu) {
    unsigned char frame[FRAME_CAP];
    if (payload_len + sizeof(struct iphdr) + sizeof(struct udphdr) > mtu) {
        drop_oversize++; return -1;
    }
    size_t n = build_udp_frame(frame, sizeof(frame), own_mac, gw_mac, src_ip, dst_ip,
                               src_port, dst_port, payload, payload_len);
    if (!n) { errno = EMSGSIZE; return -1; }
    struct sockaddr_ll to; memset(&to, 0, sizeof(to));
    to.sll_family = AF_PACKET; to.sll_protocol = htons(ETH_P_IP);
    to.sll_ifindex = ifindex; to.sll_halen = ETH_ALEN;
    memcpy(to.sll_addr, gw_mac, ETH_ALEN);
    ssize_t sent = sendto(fd, frame, n, 0, (struct sockaddr *)&to, sizeof(to));
    return sent == (ssize_t)n ? 0 : -1;
}
static uint32_t packet_hash(const unsigned char *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
static void observe_race(flow *f,const unsigned char *p,size_t n,long long now,unsigned char path) { uint32_t h=packet_hash(p,n); for(int i=0;i<RACE_SLOTS;i++){ fingerprint *x=&f->race_seen[i]; if(x->at&&x->path!=path&&now>=x->at&&now-x->at<=RACE_WINDOW_MS&&x->hash==h&&x->len==n&&!memcmp(x->prefix,p,n<sizeof(x->prefix)?n:sizeof(x->prefix))){ uint64_t g=(uint64_t)(now-x->at); f->race_matched++; if(x->path==1){f->dish_first++;race_dish_first++;}else{f->lte_first++;race_lte_first++;} f->race_gap_sum_ms+=g; if(g>f->race_gap_max_ms)f->race_gap_max_ms=g; race_total++; x->at=0; return; }} fingerprint *x=&f->race_seen[f->race_next++%RACE_SLOTS]; x->hash=h;x->len=(uint16_t)n;x->at=now;x->path=path;memset(x->prefix,0,sizeof(x->prefix));memcpy(x->prefix,p,n<sizeof(x->prefix)?n:sizeof(x->prefix)); }
/* Byte comparison with the nearest prior opposite-path payload in a 1s window.
 * A temporal candidate is not proof of causal request/response pairing. */
static void diagnose_payload(flow *f,const unsigned char *p,size_t n,uint64_t at_ns,unsigned char path) {
    diag_record *best=NULL; uint64_t bg=UINT64_MAX;
    for(unsigned int i=0;i<DIAG_SLOTS;i++){diag_record *r=&f->diag[i];
        if(!r->valid||r->path==path||at_ns<r->at_ns)continue;
        uint64_t g=at_ns-r->at_ns;if(g<=DIAG_WINDOW_NS&&g<bg){best=r;bg=g;}}
    if(best){size_t m=n<best->len?n:best->len;uint64_t d=0;
        for(size_t i=0;i<m;i++)if(p[i]!=best->payload[i])d++;
        f->diag_candidates++;f->diag_gap_sum_us+=bg/1000ull;
        if(bg/1000ull>f->diag_gap_max_us)f->diag_gap_max_us=bg/1000ull;
        f->diag_diff_bytes+=d;if(n!=best->len)f->diag_length_different++;
        if(n==best->len&&d==0)f->diag_exact++;else f->diag_different++;}
    if(n<=DIAG_PAYLOAD_MAX){diag_record *r=&f->diag[f->diag_next++%DIAG_SLOTS];
        r->at_ns=at_ns;r->len=(uint16_t)n;r->path=path;r->valid=1;if(n)memcpy(r->payload,p,n);}
}
static int duplicate_reply(flow *f, const unsigned char *p, size_t n, long long now, unsigned char path) {
    uint32_t h = packet_hash(p, n);
    for (int i = 0; i < DEDUP_SLOTS; i++) {
        fingerprint *x = &f->seen[i];
        if (x->at && now >= x->at && x->hash == h && x->len == n && !memcmp(x->prefix, p, n < sizeof(x->prefix) ? n : sizeof(x->prefix))) {
            uint64_t d=(uint64_t)(now-x->at);
            if (x->path != path && d <= dedup_window_ms) {
                unsigned int b=delta_bucket(d); f->delta_hist[b]++; f->delta_count++;
                if(d>f->delta_max_ms) f->delta_max_ms=d>UINT32_MAX?UINT32_MAX:(uint32_t)d;
                return 1;
            }
            if (x->path == path && d <= RACE_WINDOW_MS) f->same_path_pass++;
        }
    }
    fingerprint *x = &f->seen[f->seen_next++ % DEDUP_SLOTS];
    x->hash = h; x->len = (uint16_t)n; x->at = now; x->path = path; memset(x->prefix, 0, sizeof(x->prefix)); memcpy(x->prefix, p, n < sizeof(x->prefix) ? n : sizeof(x->prefix));
    return 0;
}
static int same_flow(const flow *f, const udp_view *v) {
    return f->active && f->client_ip == v->src_ip && f->client_port == v->src_port &&
           f->server_ip == v->dst_ip && f->server_port == v->dst_port;
}
static int find_client_flow(flow *fs, const udp_view *v) {
    for (int i=0;i<MAX_FLOWS;i++) if (same_flow(&fs[i],v)) return i;
    return -1;
}
static int find_reply_flow(flow *fs, const udp_view *v, int af, int al, int bf, int bl) {
    for (int i=0;i<MAX_FLOWS;i++) {
        flow *f=&fs[i];
        if (!f->active || f->server_ip != v->src_ip) continue;
        if (f->a_port == v->dst_port || f->b_port == v->dst_port) return i;
    }
    (void)af; (void)al; (void)bf; (void)bl;
    return -1;
}
static int alloc_port(int first, int last, int *next, long long *used, long long now) {
    int count=last-first+1;
    for(int i=0;i<count;i++) {
        int p=*next; (*next)++; if(*next>last) *next=first;
        if(used[p]<=now) return p;
    }
    return -1;
}
static int create_flow(flow *f, const udp_view *v, int af, int al, int bf, int bl,
                       int *na, int *nb, long long *au, long long *bu, long long now) {
    int pa=alloc_port(af,al,na,au,now), pb=alloc_port(bf,bl,nb,bu,now);
    if(pa<0 || pb<0) { if(pa>=0) au[pa]=now+PORT_COOLDOWN_MS; if(pb>=0) bu[pb]=now+PORT_COOLDOWN_MS; errno=EADDRNOTAVAIL; return -1; }
    au[pa]=LLONG_MAX; bu[pb]=LLONG_MAX;
    memset(f,0,sizeof(*f)); f->active=1; f->a_port=pa; f->b_port=pb;
    f->client_ip=v->src_ip; f->client_port=v->src_port;
    f->server_ip=v->dst_ip; f->server_port=v->dst_port; f->last_seen=now;
    return 0;
}
static void log_flow_stats(const char *event,const flow *f) {
    uint64_t h[DELTA_BUCKETS]; for(unsigned int i=0;i<DELTA_BUCKETS;i++)h[i]=f->delta_hist[i];
    uint64_t hn=hist_sum64(h);
    fprintf(stderr,"%s client_port=%u server_port=%u tx=%llu/%llu rx=%llu/%llu forwarded=%llu dup=%llu race=%llu dish_first=%llu lte_first=%llu gap_avg_ms=%llu gap_max_ms=%llu delta_p50=%ums delta_p95=%ums delta_max=%ums delta_n=%u same_path_pass=%llu\n",
        event,f->client_port,f->server_port,(unsigned long long)f->tx_a,(unsigned long long)f->tx_b,
        (unsigned long long)f->rx_a,(unsigned long long)f->rx_b,(unsigned long long)f->tx_client,
        (unsigned long long)f->dup_drop,(unsigned long long)f->race_matched,
        (unsigned long long)f->dish_first,(unsigned long long)f->lte_first,
        (unsigned long long)(f->race_matched?f->race_gap_sum_ms/f->race_matched:0),
        (unsigned long long)f->race_gap_max_ms,hist_quantile(h,hn,50),hist_quantile(h,hn,95),
        f->delta_max_ms,f->delta_count,(unsigned long long)f->same_path_pass);
    fprintf(stderr,"DIAG_FLOW candidates=%llu exact=%llu different=%llu length_different=%llu diff_bytes=%llu gap_avg_us=%llu gap_max_us=%llu\n",
        (unsigned long long)f->diag_candidates,(unsigned long long)f->diag_exact,
        (unsigned long long)f->diag_different,(unsigned long long)f->diag_length_different,
        (unsigned long long)f->diag_diff_bytes,
        (unsigned long long)(f->diag_candidates?f->diag_gap_sum_us/f->diag_candidates:0),
        (unsigned long long)f->diag_gap_max_us);
}
static void expire_flows(flow *fs, long long *au, long long *bu, long long now, int idle) {
    for(int i=0;i<MAX_FLOWS;i++) if(fs[i].active && now-fs[i].last_seen>=idle) {
        au[fs[i].a_port]=now+PORT_COOLDOWN_MS; bu[fs[i].b_port]=now+PORT_COOLDOWN_MS;
        log_flow_stats("FLOW_EXPIRE",&fs[i]);
        g_expired_flows++; g_exp_tx_a+=fs[i].tx_a; g_exp_tx_b+=fs[i].tx_b;
        g_exp_rx_a+=fs[i].rx_a; g_exp_rx_b+=fs[i].rx_b; g_exp_forwarded+=fs[i].tx_client;
        g_exp_dup+=fs[i].dup_drop; g_exp_a_first+=fs[i].dish_first; g_exp_b_first+=fs[i].lte_first;
        g_exp_same_path_pass+=fs[i].same_path_pass;
        g_diag_candidates+=fs[i].diag_candidates; g_diag_exact+=fs[i].diag_exact;
        g_diag_different+=fs[i].diag_different; g_diag_length_different+=fs[i].diag_length_different;
        g_diag_diff_bytes+=fs[i].diag_diff_bytes; g_diag_gap_sum_us+=fs[i].diag_gap_sum_us;
        if(fs[i].diag_gap_max_us>g_diag_gap_max_us)g_diag_gap_max_us=fs[i].diag_gap_max_us;
        for(unsigned int k=0;k<DELTA_BUCKETS;k++)g_exp_delta_hist[k]+=fs[i].delta_hist[k];
        memset(&fs[i],0,sizeof(fs[i]));
    }
}
static int read_ip_forward(void) {
    FILE *fp=fopen("/proc/sys/net/ipv4/ip_forward","r");
    if(!fp) return -1;
    int v=-1; if(fscanf(fp,"%d",&v)!=1) v=-1; fclose(fp); return v;
}
static int get_interface(int fd, const char *name, int *ifindex,
                         unsigned char *mac, size_t *mtu) {
    struct ifreq ifr; memset(&ifr,0,sizeof(ifr));
    if(strlen(name)>=IFNAMSIZ) { errno=EINVAL; return -1; }
    strcpy(ifr.ifr_name,name);
    if(ioctl(fd,SIOCGIFINDEX,&ifr)<0) return -1;
    *ifindex=ifr.ifr_ifindex;
    if(ioctl(fd,SIOCGIFHWADDR,&ifr)<0) return -1;
    memcpy(mac,ifr.ifr_hwaddr.sa_data,ETH_ALEN);
    if(ioctl(fd,SIOCGIFMTU,&ifr)<0) return -1;
    *mtu=(size_t)ifr.ifr_mtu;
    return 0;
}
static void log_mac(const char *label, const unsigned char *m) {
    fprintf(stderr,"%s=%02x:%02x:%02x:%02x:%02x:%02x ",label,m[0],m[1],m[2],m[3],m[4],m[5]);
}
static int probe_interface(const char *name) {
    int fd=socket(AF_PACKET,SOCK_RAW,htons(ETH_P_ALL));
    if(fd<0) { perror("AF_PACKET probe (CAP_NET_RAW required)"); return 1; }
    int ifindex=0; size_t mtu=0; unsigned char mac[ETH_ALEN];
    if(get_interface(fd,name,&ifindex,mac,&mtu)<0) { perror("interface probe"); close(fd); return 1; }
    int forwarding=read_ip_forward();
    printf("AF_PACKET raw socket available; interface=%s ifindex=%d mtu=%zu ip_forward=%d ",name,ifindex,mtu,forwarding);
    for(int i=0;i<ETH_ALEN;i++) printf("%s%02x",i?":":"",mac[i]);
    printf("\n");
    close(fd);
    if(forwarding!=0) { fprintf(stderr,"Probe failed: ip_forward must be 0\n"); return 2; }
    printf("PASS raw-socket capability and safe forwarding state\n");
    return 0;
}
static int selftest(void) {
    unsigned char sm[ETH_ALEN]={2,0,0,0,0,1}, dm[ETH_ALEN]={2,0,0,0,0,2};
    unsigned char frame[2048]; uint32_t sip,dip;
    inet_pton(AF_INET,"172.31.255.2",&sip); inet_pton(AF_INET,"203.0.113.9",&dip);
    const unsigned char payload[]={0x50,0x55,0x42,0x47,0x00,0x7f};
    size_t n=build_udp_frame(frame,sizeof(frame),sm,dm,sip,dip,40001,27015,payload,sizeof(payload));
    if(!n) return 1;
    udp_view v; if(parse_udp_frame(frame,n,&v)) return 2;
    if(v.src_ip!=sip || v.dst_ip!=dip || v.src_port!=40001 || v.dst_port!=27015 ||
       v.payload_len!=sizeof(payload) || memcmp(v.payload,payload,sizeof(payload))) return 3;
    const struct iphdr *ip=(const struct iphdr *)(frame+ETH_HLEN);
    if(checksum(ip,sizeof(*ip))!=0) return 4;
    const struct udphdr *uh=(const struct udphdr *)(frame+ETH_HLEN+sizeof(*ip));
    if(udp_checksum(sip,dip,(const unsigned char *)uh,ntohs(uh->len))!=0xffffu) return 5;
    unsigned char vlan[2048];
    memcpy(vlan,frame,12); vlan[12]=0x81; vlan[13]=0x00; vlan[14]=0; vlan[15]=1; vlan[16]=0x08; vlan[17]=0x00;
    memcpy(vlan+18,frame+ETH_HLEN,n-ETH_HLEN);
    if(parse_udp_frame(vlan,n+4,&v)) return 13;
    if(v.src_port!=40001 || v.dst_port!=27015) return 14;
    struct iphdr *vip=(struct iphdr *)(vlan+18); vip->frag_off=htons(IP_MF);
    if(parse_udp_frame(vlan,n+4,&v)!=-2) return 15;
    static long long au[65536],bu[65536];
    static flow f1,f2; memset(&f1,0,sizeof(f1)); memset(&f2,0,sizeof(f2));
    udp_view v1; memset(&v1,0,sizeof(v1));
    inet_pton(AF_INET,"172.16.0.254",&v1.src_ip); inet_pton(AF_INET,"203.0.113.9",&v1.dst_ip);
    v1.src_port=50000; v1.dst_port=27015;
    int na=40001,nb=40065;
    if(create_flow(&f1,&v1,40001,40064,40065,40128,&na,&nb,au,bu,1000)) return 6;
    v1.src_port=50001;
    if(create_flow(&f2,&v1,40001,40064,40065,40128,&na,&nb,au,bu,1000)) return 7;
    if(f1.a_port==f2.a_port || f1.b_port==f2.b_port || au[f1.a_port]!=LLONG_MAX || bu[f1.b_port]!=LLONG_MAX) return 8;
    udp_view reply; memset(&reply,0,sizeof(reply)); reply.src_ip=f1.server_ip; reply.src_port=f1.server_port; reply.dst_port=(uint16_t)f1.a_port;
    if(find_reply_flow((flow[]){f1,f2},&reply,40001,40064,40065,40128)!=0) return 9;
    reply.src_port=(uint16_t)(f1.server_port+1);
    if(find_reply_flow((flow[]){f1,f2},&reply,40001,40064,40065,40128)!=0) return 16;
    const unsigned char response[]={1,2,3,4};
    if(duplicate_reply(&f1,response,sizeof(response),1000,1)) return 10;
    if(!duplicate_reply(&f1,response,sizeof(response),1005,2)) return 11;
    if(duplicate_reply(&f1,response,sizeof(response),1020,2)) return 12;
    /* V2.1: boundary, same-path pass, full-payload hash, histogram, argv, expiry aggregates. */
    static flow t; memset(&t,0,sizeof(t));
    const unsigned char p1[24]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24};
    unsigned char p2[24]; memcpy(p2,p1,sizeof(p1)); p2[23]^=1;
    if(duplicate_reply(&t,p1,sizeof(p1),2000,1)) return 17;
    if(!duplicate_reply(&t,p1,sizeof(p1),2010,2) || t.delta_count!=1) return 18;
    memset(&t,0,sizeof(t));
    if(duplicate_reply(&t,p1,sizeof(p1),3000,1)) return 19;
    if(duplicate_reply(&t,p1,sizeof(p1),3011,2) || t.dup_drop!=0) return 20;
    memset(&t,0,sizeof(t));
    if(duplicate_reply(&t,p1,sizeof(p1),4000,1)) return 21;
    if(duplicate_reply(&t,p1,sizeof(p1),4050,1) || t.same_path_pass!=1) return 22;
    memset(&t,0,sizeof(t));
    if(duplicate_reply(&t,p1,sizeof(p1),5000,1)) return 23;
    if(duplicate_reply(&t,p2,sizeof(p2),5001,2)) return 24;
    memset(&t,0,sizeof(t));
    { const uint64_t ds[5]={5,15,25,50,150}; uint64_t hh[16]={0};
      for(unsigned int k=0;k<5;k++)hh[delta_bucket(ds[k])]++;
      if(hist_quantile(hh,5,50)!=30 || hist_quantile(hh,5,95)!=150) return 25; }
    { uint32_t q; if(parse_batch("7",&q)==0 || parse_batch("513",&q)==0 ||
          parse_batch("64",&q)||q!=64 || parse_batch("128",&q)||q!=128 ||
          parse_batch("256",&q)||q!=256) return 26; }
    { static flow tmp[MAX_FLOWS]; memset(tmp,0,sizeof(tmp)); static long long u[65536],w[65536]; memset(u,0,sizeof(u)); memset(w,0,sizeof(w));
      for(int k=0;k<3;k++){tmp[k].active=1;tmp[k].a_port=40001+k;tmp[k].b_port=40129+k;tmp[k].last_seen=1;
        tmp[k].tx_a=10+k;tmp[k].tx_b=20+k;tmp[k].rx_a=3+k;tmp[k].rx_b=4+k;tmp[k].tx_client=5+k;
        tmp[k].dup_drop=2;tmp[k].dish_first=1;tmp[k].lte_first=2;tmp[k].same_path_pass=3;}
      uint64_t prior=g_expired_flows;expire_flows(tmp,u,w,50000,1000);
      if(g_expired_flows!=prior+3 || g_exp_tx_a<33 || g_exp_tx_b<63 || g_exp_forwarded<18) return 27; }
    { static flow dt; memset(&dt,0,sizeof(dt));
      const unsigned char da[]={0x10,0x20,0x30,0x40};
      const unsigned char db[]={0x10,0x20,0x30,0x40};
      const unsigned char dc[]={0x10,0x20,0x30,0x41};
      diagnose_payload(&dt,da,sizeof(da),1000000ull,1);
      diagnose_payload(&dt,db,sizeof(db),1500000ull,2);
      diagnose_payload(&dt,dc,sizeof(dc),1600000ull,1);
      if(dt.diag_candidates!=2 || dt.diag_exact!=1 || dt.diag_different!=1 ||
         dt.diag_length_different!=0 || dt.diag_diff_bytes!=1) return 28;
    }
    printf("PASS V6.0 DIAG: parser/checksum + dedup + same-path + hash + histogram + batch + aggregates + byte-level diagnostics\n");
    return 0;
}
int main(int argc, char **argv) {
    if(argc==2 && !strcmp(argv[1],"--selftest")) return selftest();
    if(argc==3 && !strcmp(argv[1],"--probe")) return probe_interface(argv[2]);
    if(argc<8 || argc>11) {
        fprintf(stderr,"Usage: %s IFACE CONTAINER_IP IPAD_IP A_FIRST A_LAST B_FIRST B_LAST [IDLE_MS [DEDUP_MS [MAX_RX_BATCH]]]\n",argv[0]); return 2;
    }
    int af,al,bf,bl,idle=DEFAULT_IDLE_MS;
    if(parse_port(argv[4],&af)||parse_port(argv[5],&al)||parse_port(argv[6],&bf)||
       parse_port(argv[7],&bl)||(argc>=9&&parse_idle(argv[8],&idle))||(argc>=10&&parse_dedup(argv[9],&dedup_window_ms))||(argc==11&&parse_batch(argv[10],&max_rx_batch_cfg))||
       af>al||bf>bl||(af<=bl&&bf<=al)||al-af+1<MAX_FLOWS||bl-bf+1<MAX_FLOWS) {
        fprintf(stderr,"Invalid ranges: disjoint pools, each at least %d ports; idle 1000..3600000ms\n",MAX_FLOWS); return 2;
    }
    uint32_t container_ip, ipad_ip;
    if(inet_pton(AF_INET,argv[2],&container_ip)!=1||inet_pton(AF_INET,argv[3],&ipad_ip)!=1) {
        fprintf(stderr,"Container and iPad addresses must be IPv4\n"); return 2;
    }
    int forwarding=read_ip_forward();
    if(forwarding!=0) {
        fprintf(stderr,"Refusing to start: /proc/sys/net/ipv4/ip_forward must be 0 (read=%d)\n",forwarding); return 1;
    }
    int fd=socket(AF_PACKET,SOCK_RAW,htons(ETH_P_ALL));
    if(fd<0) { perror("AF_PACKET socket (CAP_NET_RAW required)"); return 1; }
    int ifindex=0; size_t mtu=0; unsigned char own_mac[ETH_ALEN];
    if(get_interface(fd,argv[1],&ifindex,own_mac,&mtu)<0) { perror("interface"); close(fd); return 1; }
    struct sockaddr_ll bind_addr; memset(&bind_addr,0,sizeof(bind_addr));
    bind_addr.sll_family=AF_PACKET; bind_addr.sll_protocol=htons(ETH_P_ALL); bind_addr.sll_ifindex=ifindex;
    if(bind(fd,(struct sockaddr *)&bind_addr,sizeof(bind_addr))<0) { perror("packet bind"); close(fd); return 1; }
    int rcvbuf=4*1024*1024; (void)setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&rcvbuf,sizeof(rcvbuf));
    socklen_t rcvlen=sizeof(actual_rcvbuf); (void)getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&actual_rcvbuf,&rcvlen);
    static flow fs[MAX_FLOWS]; memset(fs,0,sizeof(fs));
    long long au[65536]={0},bu[65536]={0}; int na=af,nb=bf;
    signal(SIGINT,on_signal); signal(SIGTERM,on_signal);
    fprintf(stderr,"UDP Race V5 PRO RAW iface=%s ifindex=%d mtu=%zu flows=%d idle=%d dedup_ms=%u rcvbuf=%d ",argv[1],ifindex,mtu,MAX_FLOWS,idle,dedup_window_ms,actual_rcvbuf);
    log_mac("container-mac",own_mac); fprintf(stderr,"container=%s iPad=%s Dish=%d-%d LTE=%d-%d\n",argv[2],argv[3],af,al,bf,bl);
    unsigned char frame[FRAME_CAP];
    while(!stopping) {
        uint64_t iter_start_ns=now_ns();
        struct pollfd pfd={fd,POLLIN,0}; int pr=poll(&pfd,1,POLL_MS);
        long long poll_now=now_ms(); expire_flows(fs,au,bu,poll_now,idle);
        if(pr<0) {
            uint64_t end_ns=now_ns(); if(end_ns>=iter_start_ns)cpu_total_ns+=end_ns-iter_start_ns;
            if(errno==EINTR) { continue; }
            perror("poll");
            break;
        }
        if(!pr || !(pfd.revents&POLLIN)) {
            uint64_t end_ns=now_ns(); if(end_ns>=iter_start_ns)cpu_total_ns+=end_ns-iter_start_ns;
            continue;
        }
        unsigned int batch=0;
        while(batch<max_rx_batch_cfg && !stopping) {
        struct sockaddr_ll from; socklen_t fl=sizeof(from);
        ssize_t n=recvfrom(fd,frame,sizeof(frame),MSG_DONTWAIT,(struct sockaddr *)&from,&fl);
        if(n<0) { if(errno==EAGAIN||errno==EWOULDBLOCK) break; if(errno==EINTR) continue; perror("recvfrom"); stopping=1; break; }
        batch++; rx_frames_seen++;
        uint64_t packet_t0_ns=now_ns();
        long long now=now_ms();
        if(from.sll_pkttype==PACKET_OUTGOING) { rx_outgoing_ignored++; continue; }
        if((size_t)n<ETH_HLEN) continue;
        udp_view v; int parsed=parse_udp_frame(frame,(size_t)n,&v);
        if(parsed==-2) { drop_fragment++; continue; }
        if(parsed) { rx_other++; continue; }
        if(!have_router_mac) { memcpy(router_mac,v.src_mac,ETH_ALEN); have_router_mac=1; }
        if(v.src_ip==ipad_ip && v.dst_ip!=container_ip) {
            int i=find_client_flow(fs,&v);
            if(i<0) {
                for(int j=0;j<MAX_FLOWS;j++) if(!fs[j].active) { i=j; break; }
                if(i<0) { drops_flow_full++; continue; }
                if(create_flow(&fs[i],&v,af,al,bf,bl,&na,&nb,au,bu,now)<0) { drops_port_exhausted++; continue; }
                char server_ip[INET_ADDRSTRLEN]="?";
                (void)inet_ntop(AF_INET,&v.dst_ip,server_ip,sizeof(server_ip));
                fprintf(stderr,"FLOW_NEW client_port=%u server=%s:%u path_ports=%d/%d\n",
                    v.src_port,server_ip,v.dst_port,fs[i].a_port,fs[i].b_port);
            }
            flow *f=&fs[i]; f->last_seen=now; f->rx_client++;
            int sa=send_udp_frame(fd,ifindex,own_mac,router_mac,container_ip,f->server_ip,
                                  (uint16_t)f->a_port,f->server_port,v.payload,v.payload_len,mtu);
            if(!sa) f->tx_a++; else tx_errors++;
            int sb=send_udp_frame(fd,ifindex,own_mac,router_mac,container_ip,f->server_ip,
                                  (uint16_t)f->b_port,f->server_port,v.payload,v.payload_len,mtu);
            if(!sb) f->tx_b++; else tx_errors++;
            if(sa<0&&sb<0) fprintf(stderr,"DROP both-path-send-failed client_port=%u\n",f->client_port);
            else { if(sa<0||sb<0) fprintf(stderr,"PATH_DEGRADED client_port=%u A=%d B=%d\n",f->client_port,sa,sb); record_proc_sample(packet_t0_ns); }
            continue;
        }
        if(v.dst_ip==container_ip && ((v.dst_port>=af&&v.dst_port<=al)||(v.dst_port>=bf&&v.dst_port<=bl))) {
            int i=find_reply_flow(fs,&v,af,al,bf,bl);
            if(i<0) { drop_unmatched++; continue; }
            flow *f=&fs[i]; f->last_seen=now;
            unsigned char path=(v.dst_port==f->a_port)?1:2;
            if(path==1) f->rx_a++; else if(path==2) f->rx_b++; else continue;
            observe_race(f,v.payload,v.payload_len,now,path);
            diagnose_payload(f,v.payload,v.payload_len,packet_t0_ns,path);
            if(duplicate_reply(f,v.payload,v.payload_len,now,path)) { f->dup_drop++; continue; }
            int sent=send_udp_frame(fd,ifindex,own_mac,router_mac,v.src_ip,f->client_ip,
                                    v.src_port,f->client_port,v.payload,v.payload_len,mtu);
            if(!sent) { f->tx_client++; record_proc_sample(packet_t0_ns); }
            else { tx_errors++; fprintf(stderr,"DROP reply-forward-failed client_port=%u\n",f->client_port); }
            continue;
        }
        rx_other++;
        }
        if(batch) { rx_batches++; if(batch>max_rx_batch) max_rx_batch=batch; }
        uint64_t iter_end_ns=now_ns();
        if(iter_end_ns>=iter_start_ns){uint64_t elapsed=iter_end_ns-iter_start_ns;cpu_total_ns+=elapsed;
            uint64_t wait_est=(pr==0)?(uint64_t)POLL_MS*1000000ull:0;
            cpu_busy_ns+=elapsed>wait_est?elapsed-wait_est:0;}
    }
    for(int i=0;i<MAX_FLOWS;i++) if(fs[i].active) log_flow_stats("FLOW_END",&fs[i]);
    fprintf(stderr,"AGGREGATES expired_flows=%llu tx=%llu/%llu rx=%llu/%llu forwarded=%llu dup=%llu a_first=%llu b_first=%llu same_path_pass=%llu agg_delta_p50=%ums agg_delta_p95=%ums\n",
        (unsigned long long)g_expired_flows,(unsigned long long)g_exp_tx_a,(unsigned long long)g_exp_tx_b,
        (unsigned long long)g_exp_rx_a,(unsigned long long)g_exp_rx_b,(unsigned long long)g_exp_forwarded,
        (unsigned long long)g_exp_dup,(unsigned long long)g_exp_a_first,(unsigned long long)g_exp_b_first,
        (unsigned long long)g_exp_same_path_pass,hist_quantile(g_exp_delta_hist,hist_sum64(g_exp_delta_hist),50),
        hist_quantile(g_exp_delta_hist,hist_sum64(g_exp_delta_hist),95));
    fprintf(stderr,"RACE_TOTAL matched=%llu dish_first=%llu lte_first=%llu\n",(unsigned long long)race_total,(unsigned long long)race_dish_first,(unsigned long long)race_lte_first);
    uint64_t dc=0,de=0,dd=0,dl=0,db=0,dgs=0,dgm=0;
    for(int i=0;i<MAX_FLOWS;i++)if(fs[i].active){dc+=fs[i].diag_candidates;de+=fs[i].diag_exact;dd+=fs[i].diag_different;dl+=fs[i].diag_length_different;db+=fs[i].diag_diff_bytes;dgs+=fs[i].diag_gap_sum_us;if(fs[i].diag_gap_max_us>dgm)dgm=fs[i].diag_gap_max_us;}
    fprintf(stderr,"DIAG_TOTAL temporal_candidates=%llu byte_exact=%llu byte_different=%llu length_different=%llu differing_byte_positions=%llu nearest_gap_avg_us=%llu nearest_gap_max_us=%llu window_ms=1000 note=temporal_candidates_not_causal_pairs\n",
        (unsigned long long)dc,(unsigned long long)de,(unsigned long long)dd,(unsigned long long)dl,(unsigned long long)db,(unsigned long long)(dc?dgs/dc:0),(unsigned long long)dgm);
    if(proc_ns_count<10) fprintf(stderr,"PROC_US n=%u (too few)\n",proc_ns_count);
    else {
        uint64_t vals[PROC_SAMPLE_CAP],sum=0,mn=UINT64_MAX,mx=0;
        for(uint32_t i=0;i<proc_ns_count;i++){vals[i]=proc_ns_samples[i]/1000ull;sum+=vals[i];if(vals[i]<mn)mn=vals[i];if(vals[i]>mx)mx=vals[i];}
        for(uint32_t i=0;i<proc_ns_count;i++)for(uint32_t j=i+1;j<proc_ns_count;j++)if(vals[j]<vals[i]){uint64_t t=vals[i];vals[i]=vals[j];vals[j]=t;}
        uint32_t p95=(uint32_t)(((uint64_t)proc_ns_count*95u+99u)/100u-1u);
        fprintf(stderr,"PROC_US n=%u min=%llu avg=%llu p95=%llu max=%llu\n",proc_ns_count,(unsigned long long)mn,(unsigned long long)(sum/proc_ns_count),(unsigned long long)vals[p95],(unsigned long long)mx);
    }
    fprintf(stderr,"CPU_BUSY_PCT busy_ms=%llu total_ms=%llu pct=%.2f\n",
        (unsigned long long)(cpu_busy_ns/1000000ull),(unsigned long long)(cpu_total_ns/1000000ull),
        cpu_total_ns?100.0*(double)cpu_busy_ns/(double)cpu_total_ns:0.0);
    fprintf(stderr,"max_rx_batch_cfg=%u max_rx_batch_seen=%llu\n",max_rx_batch_cfg,(unsigned long long)max_rx_batch);
    struct tpacket_stats stats; socklen_t stats_len=sizeof(stats); memset(&stats,0,sizeof(stats));
    if(getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&stats,&stats_len)==0) { kernel_tp_packets=stats.tp_packets; packet_socket_drops=stats.tp_drops; }
    fprintf(stderr,"STOP rx_frames_seen=%llu rx_outgoing_ignored=%llu rx_batches=%llu max_rx_batch=%llu packet_socket_tp_packets=%llu packet_socket_drops=%llu tx_errors=%llu drops_oversize=%llu drops_fragment=%llu drops_unmatched=%llu drops_flow_full=%llu drops_port_exhausted=%llu other=%llu\n",
        (unsigned long long)rx_frames_seen,(unsigned long long)rx_outgoing_ignored,(unsigned long long)rx_batches,(unsigned long long)max_rx_batch,(unsigned long long)kernel_tp_packets,(unsigned long long)packet_socket_drops,(unsigned long long)tx_errors,(unsigned long long)drop_oversize,(unsigned long long)drop_fragment,(unsigned long long)drop_unmatched,(unsigned long long)drops_flow_full,(unsigned long long)drops_port_exhausted,(unsigned long long)rx_other);
    close(fd); return 0;
}
